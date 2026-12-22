// Copyright 2026 Salesforce, Inc. All rights reserved.

//! Request filter: gate-task operations, approver decisions, continuation and evaluation.
//!
//! Everything the gate does is expressed in A2A v1.0: a held request answers with a
//! `TASK_STATE_INPUT_REQUIRED` task, an approver decides with a `SendMessage` that names the gate
//! task and carries a data part, and the caller resumes with a follow-up message on the same task.

use crate::a2a::{self, Classified, Fail, Op, Wire};
use crate::approval::{self, AuditEvent, Decision, Notice};
use crate::generated::config::Config;
use crate::judge::{self, JudgeSettings, PromptCtx};
use crate::rules::{self, Severity};
use crate::settings::{Mode, Settings, TimeoutAction};
use crate::store::{self, HitlStore, Record, State, StoreError, Updated, Write};
use crate::time::now_unix_secs;
use pdk::authentication::{Authentication, AuthenticationHandler};
use pdk::data_storage::DataStorage;
use pdk::hl::*;
use pdk::logger;
use serde_json::{json, Value};
use std::time::Duration;
use uuid::Uuid;

// ── HTTP helper ─────────────────────────────────────────────────────────────────────────────

async fn post_json(
    http: &HttpClient,
    service: &Service,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout_ms: u64,
) -> Result<(u32, Vec<u8>), String> {
    let hdrs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let resp = http
        .request(service)
        .path(path)
        .headers(hdrs)
        .body(body)
        .timeout(Duration::from_millis(timeout_ms))
        .post()
        .await
        .map_err(|e| format!("{}", e))?;
    Ok((resp.status_code(), resp.body().to_vec()))
}

fn json_headers() -> Vec<(String, String)> {
    vec![("content-type".to_string(), "application/json".to_string())]
}

// ── parties ─────────────────────────────────────────────────────────────────────────────────

/// A party seen by the gate: the principal-header fingerprint (which binds continuations) and the
/// identity an upstream authentication policy attached to the request.
///
/// The identity is only as trustworthy as that policy. The gate never reads credentials itself,
/// so an approver is recognised by the `client_id` (or principal) an authentication policy set
/// upstream of this policy.
struct Party {
    /// SHA-256 fingerprint of the principal-header value (`anon` when absent).
    principal: String,
    /// True when the principal header was present; distinguishes a real credential from `anon`.
    credential: bool,
    client_id: Option<String>,
    /// Authentication principal. May be a raw credential: never logged or echoed.
    auth_principal: Option<String>,
}

impl Party {
    fn new(principal_raw: Option<&str>, authentication: &Authentication) -> Party {
        let present = |s: Option<String>| s.filter(|v| !v.trim().is_empty());
        let (client_id, auth_principal) = match authentication.authentication() {
            Some(a) => (present(a.client_id), present(a.principal)),
            None => (None, None),
        };
        Party {
            principal: store::principal_fingerprint(principal_raw),
            credential: principal_raw.is_some_and(|v| !v.trim().is_empty()),
            client_id,
            auth_principal,
        }
    }
}

/// Whether `party` is on the approvers list. The entry matches the client id or the principal.
/// The label recorded for the decision is the client id, else a fingerprint of the principal.
fn approver_label(settings: &Settings, party: &Party) -> Option<String> {
    let listed = settings.approval.approvers.iter().any(|entry| {
        party.client_id.as_deref() == Some(entry.as_str())
            || party.auth_principal.as_deref() == Some(entry.as_str())
    });
    if !listed {
        return None;
    }
    Some(match &party.client_id {
        Some(id) => id.clone(),
        None => format!(
            "principal:{}",
            store::principal_fingerprint(party.auth_principal.as_deref())
        ),
    })
}

/// True when `party` is the party that submitted the held request, by credential or by client
/// id. An approver may never decide a request they submitted.
fn same_party(rec: &Record, party: &Party) -> bool {
    (party.credential && rec.principal == party.principal)
        || party
            .client_id
            .as_deref()
            .is_some_and(|c| c == rec.caller_client_id)
}

// ── audit ───────────────────────────────────────────────────────────────────────────────────

struct Audit<'a> {
    event: &'a str,
    approval_id: Option<&'a str>,
    method: &'a str,
    transport: &'a str,
    principal: &'a str,
    matched: &'a [String],
    reasons: &'a [String],
    approver: Option<&'a str>,
}

async fn audit(http: &HttpClient, config: &Config, settings: &Settings, a: Audit<'_>) {
    let Some(sink) = config.audit_sink.as_ref().and_then(|s| s.service.as_ref()) else {
        return;
    };
    let body = approval::audit_body(&AuditEvent {
        event: a.event,
        ts: now_unix_secs(),
        approval_id: a.approval_id,
        method: a.method,
        transport: a.transport,
        principal: a.principal,
        matched: a.matched,
        reasons: a.reasons,
        approver: a.approver,
    });
    if let Err(e) = post_json(
        http,
        sink,
        &settings.audit_path,
        &json_headers(),
        &body,
        settings.audit_timeout_ms,
    )
    .await
    {
        logger::warn!("[a2a-hitl] audit sink call failed: {}", e);
    }
}

// ── gate task rendering ─────────────────────────────────────────────────────────────────────

/// The gate task as A2A v1.0 Task JSON. `approver_view` carries the approver-only metadata
/// (why the request was held, and a preview of it); callers never receive it.
fn gate_task(rec: &Record, approver_view: Option<Value>) -> Value {
    let (state, text, ts) = match rec.state {
        State::Pending => (
            "TASK_STATE_INPUT_REQUIRED",
            // Caller-facing: no rule names or judge output. Those go to the approver and the audit sink.
            "Human approval required before this request can proceed. Poll GetTask with this task id; once approved, resend the message with message.taskId set to this task id.".to_string(),
            rec.created_at,
        ),
        State::Approved => (
            "TASK_STATE_INPUT_REQUIRED",
            "Approved. Resend the original message with message.taskId set to this task id to proceed.".to_string(),
            rec.decided_at,
        ),
        State::Rejected => ("TASK_STATE_REJECTED", "Rejected.".to_string(), rec.decided_at.max(rec.created_at)),
        State::Expired => ("TASK_STATE_REJECTED", "Approval timed out.".to_string(), rec.expires_at),
        State::Canceled => ("TASK_STATE_CANCELED", "Canceled by the caller.".to_string(), rec.decided_at.max(rec.created_at)),
        State::Consumed => ("TASK_STATE_COMPLETED", "Approved and forwarded.".to_string(), rec.decided_at.max(rec.created_at)),
    };
    a2a::task_json(
        &rec.approval_id,
        &rec.context_id,
        state,
        &text,
        ts,
        approver_view,
    )
}

/// The approver's view of a gate task: the caller view plus the reason and a request preview.
fn approver_view(rec: &Record, settings: &Settings) -> Value {
    let mut view = approval::approver_preview(
        &rec.op,
        if rec.rpc { "jsonrpc" } else { "http+json" },
        &rec.reason,
        &rec.matched,
        settings
            .approval
            .include_request
            .then_some(rec.body.as_slice()),
    );
    view["requesterClientId"] = json!(rec.caller_client_id);
    view
}

fn task_reply(wire: &Wire, op: Op, task: Value) -> Response {
    match op {
        Op::SendStreaming => a2a::task_sse_response(wire, task),
        _ => a2a::task_response(wire, op, task),
    }
}

fn store_fail(wire: &Wire, e: &StoreError) -> Response {
    logger::error!("[a2a-hitl] approval store error: {:?}", e);
    a2a::error_response(wire, Fail::StoreUnavailable, "approval store unavailable")
}

fn channel_service(config: &Config) -> Option<&Service> {
    config
        .approval_channel
        .as_ref()
        .and_then(|c| c.service.as_ref())
}

// ── entry ───────────────────────────────────────────────────────────────────────────────────

pub async fn request_filter<S: DataStorage>(
    request_state: RequestState,
    http: HttpClient,
    authentication: Authentication,
    config: &Config,
    settings: &Settings,
    storage: &S,
) -> Flow<()> {
    // Combined headers+body state so the request is held here until the gate decides.
    let state = request_state.into_headers_body_state().await;
    let method = state.handler().header(":method").unwrap_or_default();
    let path = state.handler().header(":path").unwrap_or_default();
    let content_type = state.handler().header("content-type").unwrap_or_default();
    let principal_raw = state.handler().header(&settings.principal_header);
    let party = Party::new(principal_raw.as_deref(), &authentication);
    // Canonical path (decoded, dot-segments resolved): used for routing and for route binding.
    let route = a2a::normalize_path(&path);

    let hitl = HitlStore::new(storage);

    // 1. Classify.
    let body = if state.contains_body() {
        state.handler().body()
    } else {
        Vec::new()
    };
    let classified = a2a::classify(&method, &path, &content_type, &body);
    let (wire, op, params, task_id) = match classified {
        Classified::Pass => return Flow::Continue(()),
        Classified::Legacy(wire) => {
            return Flow::Break(a2a::error_response(
                &wire,
                Fail::VersionNotSupported,
                "this gateway accepts A2A protocol v1.0 only",
            ));
        }
        Classified::Malformed(wire) => {
            return Flow::Break(a2a::error_response(
                &wire,
                Fail::ParseError,
                "request body is not a well-formed A2A JSON message",
            ));
        }
        Classified::GrpcSend => {
            return Flow::Break(a2a::send_denied_response(
                &content_type,
                "A2A message sending over gRPC is not supported by the HITL gate",
            ));
        }
        Classified::A2a {
            wire,
            op,
            params,
            task_id,
        } => (wire, op, params, task_id),
    };
    let now = now_unix_secs();

    // 2. Task operations addressed to a gate task are answered locally.
    if !op.is_send() {
        return match task_id {
            Some(id) if a2a::is_gate_id(&id) => Flow::Break(
                handle_gate_task_op(&hitl, &http, config, settings, &wire, op, &id, &party, now)
                    .await,
            ),
            _ => Flow::Continue(()),
        };
    }

    if body.len() > settings.max_request_bytes {
        return Flow::Break(a2a::error_response(
            &wire,
            Fail::TooLarge,
            "request body exceeds maxRequestBytes",
        ));
    }

    // 3. A message that names a gate task and carries a decision is an approver's decision.
    //    It is never forwarded: the approver's message is answered by the gate itself.
    if let Some(id) = a2a::message_task_id(&params).filter(|id| a2a::is_gate_id(id)) {
        if let Some(decision) = a2a::message_decision(&params) {
            return Flow::Break(
                handle_decision(
                    &hitl, &http, config, settings, &wire, op, &id, &decision, &party, now,
                )
                .await,
            );
        }
    }

    // 4. Continuation of a gate task by the caller.
    if let Some(id) = a2a::message_task_id(&params).filter(|id| a2a::is_gate_id(id)) {
        return match handle_continuation(
            &hitl, &http, config, settings, &wire, op, &id, &route, &party, now,
        )
        .await
        {
            Continuation::Respond(resp) => Flow::Break(resp),
            Continuation::Forward(stored) => {
                let new_body = prepare_forward_body(&wire, &stored);
                if let Err(e) = state.handler().set_sized_body(&new_body) {
                    logger::error!("[a2a-hitl] cannot replay approved request body: {:?}", e);
                    return Flow::Break(a2a::error_response(
                        &wire,
                        Fail::StoreUnavailable,
                        "approved request could not be forwarded",
                    ));
                }
                Flow::Continue(())
            }
        };
    }

    // 5. New request: evaluate.
    let verdict = evaluate(
        &http,
        config,
        settings,
        &wire,
        &Subject {
            op,
            params: &params,
            body: &body,
            principal: &party.principal,
        },
    )
    .await;
    match verdict.severity {
        Severity::Allow => {
            audit(
                &http,
                config,
                settings,
                Audit {
                    event: "allowed",
                    approval_id: None,
                    method: op.name(),
                    transport: wire.label(),
                    principal: &party.principal,
                    matched: &verdict.matched,
                    reasons: &verdict.judge_reasons,
                    approver: None,
                },
            )
            .await;
            Flow::Continue(())
        }
        Severity::Block => {
            audit(
                &http,
                config,
                settings,
                Audit {
                    event: "blocked",
                    approval_id: None,
                    method: op.name(),
                    transport: wire.label(),
                    principal: &party.principal,
                    matched: &verdict.matched,
                    reasons: &verdict.judge_reasons,
                    approver: None,
                },
            )
            .await;
            // The rule names and judge reasons are kept for the audit event above and the approver;
            // the caller learns only that the request was refused (no policy catalogue, no judge state).
            Flow::Break(a2a::error_response(
                &wire,
                Fail::Blocked,
                "blocked by policy",
            ))
        }
        Severity::Escalate => Flow::Break(
            escalate(
                &hitl, &http, config, settings, &wire, op, &params, &body, &route, &party, now,
                &verdict,
            )
            .await,
        ),
    }
}

/// Replay body for an approved continuation: the stored original request, with the JSON-RPC
/// `id` replaced by the id of the request currently being answered.
fn prepare_forward_body(wire: &Wire, stored: &Record) -> Vec<u8> {
    match wire {
        Wire::Rpc(id) => match serde_json::from_slice::<Value>(&stored.body) {
            Ok(mut v) => {
                v["id"] = id.clone();
                serde_json::to_vec(&v).unwrap_or_else(|_| stored.body.clone())
            }
            Err(_) => stored.body.clone(),
        },
        Wire::Http => stored.body.clone(),
    }
}

// ── evaluation ──────────────────────────────────────────────────────────────────────────────

pub struct Verdict {
    pub severity: Severity,
    pub matched: Vec<String>,
    pub judge_reasons: Vec<String>,
}

impl Verdict {
    fn reason(&self) -> String {
        let mut parts = Vec::new();
        if !self.matched.is_empty() {
            parts.push(format!("rules: {}", self.matched.join(", ")));
        }
        if !self.judge_reasons.is_empty() {
            parts.push(format!("judge: {}", self.judge_reasons.join("; ")));
        }
        if parts.is_empty() {
            "policy".to_string()
        } else {
            parts.join(" | ")
        }
    }
}

/// The request being assessed: operation, parsed params, raw body and the calling principal.
struct Subject<'a> {
    op: Op,
    params: &'a Value,
    body: &'a [u8],
    principal: &'a str,
}

async fn evaluate(
    http: &HttpClient,
    config: &Config,
    settings: &Settings,
    wire: &Wire,
    subject: &Subject<'_>,
) -> Verdict {
    let Subject {
        op,
        params,
        body,
        principal,
    } = *subject;
    let mut verdict = Verdict {
        severity: Severity::Allow,
        matched: Vec::new(),
        judge_reasons: Vec::new(),
    };

    if matches!(settings.mode, Mode::Rules | Mode::Both) {
        let (sev, matched) = rules::evaluate(&settings.rules, params);
        verdict.severity = sev;
        verdict.matched = matched;
        if sev == Severity::Block {
            return verdict;
        }
    }

    if matches!(settings.mode, Mode::LlmJudge | Mode::Both) {
        if let (Some(js), Some(jc)) = (settings.judge.as_ref(), config.judge.as_ref()) {
            let input = select_input(
                jc.prompt.as_ref().and_then(|p| p.input_selector.as_ref()),
                body,
                params,
            );
            let ctx = PromptCtx {
                method: op.name().to_string(),
                transport: wire.label().to_string(),
                context_id: a2a::message_context_id(params).unwrap_or_default(),
                principal: principal.to_string(),
                matched_rules: verdict.matched.join(", "),
            };
            let (sev, reasons) = run_judge(http, jc.service.as_ref(), js, &ctx, &input).await;
            verdict.judge_reasons = reasons;
            if sev > verdict.severity {
                verdict.severity = sev;
            }
        }
    }
    verdict
}

/// What the judge sees: the configured selector's result, or the request params when the
/// selector is unset or yields null.
fn select_input(script: Option<&pdk::script::Script>, body: &[u8], params: &Value) -> Value {
    let Some(script) = script else {
        return params.clone();
    };
    let mut evaluator = script.evaluator();
    let payload: &[u8] = body;
    evaluator.bind_payload(&payload);
    match evaluator.eval() {
        Ok(v) => match serde_json::to_value(&v) {
            Ok(Value::Null) | Err(_) => params.clone(),
            Ok(json) => json,
        },
        Err(e) => {
            logger::warn!(
                "[a2a-hitl] judge inputSelector failed ({:?}); using request params",
                e
            );
            params.clone()
        }
    }
}

async fn run_judge(
    http: &HttpClient,
    service: Option<&Service>,
    js: &JudgeSettings,
    ctx: &PromptCtx,
    input: &Value,
) -> (Severity, Vec<String>) {
    let fail = |why: String| -> (Severity, Vec<String>) {
        logger::warn!("[a2a-hitl] judge unavailable, applying failMode: {}", why);
        (js.fail_mode, vec![format!("judge unavailable ({})", why)])
    };
    let Some(service) = service else {
        return fail("no judge service".into());
    };
    // The judge only sees a bounded prefix of an oversized input, so a benign "allow" says
    // nothing about the rest. Never let padding blind the judge: such a request is at least
    // escalated, whatever the judge answers (a judge "block" on the prefix still blocks).
    let truncated = judge::input_exceeds_limit(js, input);
    let req = judge::build_request(js, ctx, input);
    let (sev, mut reasons) = match post_json(
        http,
        service,
        &req.path,
        &req.headers,
        &req.body,
        js.timeout_ms,
    )
    .await
    {
        Err(e) => fail(e),
        Ok((status, body)) => match judge::parse_response(js, status, &body) {
            Ok(v) => (v.severity, v.reasons),
            Err(e) => fail(e),
        },
    };
    if truncated && sev < Severity::Escalate {
        reasons.push("input exceeded judge.maxInputBytes and was only partly assessed".to_string());
        return (Severity::Escalate, reasons);
    }
    (sev, reasons)
}

// ── escalation ──────────────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn escalate<S: DataStorage>(
    hitl: &HitlStore<'_, S>,
    http: &HttpClient,
    config: &Config,
    settings: &Settings,
    wire: &Wire,
    op: Op,
    params: &Value,
    body: &[u8],
    route: &str,
    party: &Party,
    now: u64,
    verdict: &Verdict,
) -> Response {
    let id = format!("{}{}", a2a::GATE_ID_PREFIX, Uuid::new_v4());
    let context_id = a2a::message_context_id(params).unwrap_or_else(|| Uuid::new_v4().to_string());
    let reason = verdict.reason();
    let record = Record {
        approval_id: id.clone(),
        context_id: context_id.clone(),
        principal: party.principal.clone(),
        caller_client_id: party.client_id.clone().unwrap_or_default(),
        op: op.name().to_string(),
        rpc: matches!(wire, Wire::Rpc(_)),
        body: body.to_vec(),
        path: route.to_string(),
        state: State::Pending,
        created_at: now,
        expires_at: now + settings.approval.ttl_secs,
        reason: reason.clone(),
        matched: verdict.matched.clone(),
        approver: String::new(),
        decided_at: 0,
    };
    if let Err(e) = hitl.create(&record).await {
        return store_fail(wire, &e);
    }

    // Out-of-band notification is optional and not part of A2A. When it is configured and fails,
    // the request fails closed: nobody was told, so the record must not stay pending.
    if let (Some(svc), Some(_)) = (channel_service(config), config.approval_channel.as_ref()) {
        let payload = approval::notification_body(&Notice {
            approval_id: &id,
            context_id: &context_id,
            principal: &party.principal,
            method: op.name(),
            transport: wire.label(),
            reason: &reason,
            matched: &verdict.matched,
            judge_reasons: &verdict.judge_reasons,
            expires_at: record.expires_at,
            request: settings.approval.include_request.then_some(body),
        });
        let delivered = match post_json(
            http,
            svc,
            &settings.approval.path,
            &json_headers(),
            &payload,
            settings.approval.timeout_ms,
        )
        .await
        {
            Ok((status, _)) if (200..300).contains(&status) => true,
            Ok((status, _)) => {
                logger::warn!("[a2a-hitl] approval channel returned HTTP {}", status);
                false
            }
            Err(e) => {
                logger::warn!("[a2a-hitl] approval channel call failed: {}", e);
                false
            }
        };
        if !delivered {
            let _ = hitl
                .update(&id, now, |r| {
                    r.state = State::Rejected;
                    r.reason = "approval channel unavailable".into();
                    r.decided_at = now;
                    Write::Save
                })
                .await;
            return a2a::error_response(
                wire,
                Fail::ChannelUnavailable,
                "could not reach the approval channel",
            );
        }
    }

    audit(
        http,
        config,
        settings,
        Audit {
            event: "escalated",
            approval_id: Some(&id),
            method: op.name(),
            transport: wire.label(),
            principal: &party.principal,
            matched: &verdict.matched,
            reasons: &verdict.judge_reasons,
            approver: None,
        },
    )
    .await;
    task_reply(wire, op, gate_task(&record, None))
}

// ── approver decisions ──────────────────────────────────────────────────────────────────────

/// An approver's `SendMessage` naming a gate task and carrying a decision. Order of checks:
/// allow-list first (so a non-approver learns nothing about the gate task), then the decision
/// value, then the task, then the self-approval rule. The decision is recorded with a CAS, so
/// concurrent replicas agree on a single outcome.
#[allow(clippy::too_many_arguments)]
async fn handle_decision<S: DataStorage>(
    hitl: &HitlStore<'_, S>,
    http: &HttpClient,
    config: &Config,
    settings: &Settings,
    wire: &Wire,
    op: Op,
    id: &str,
    decision: &Value,
    party: &Party,
    now: u64,
) -> Response {
    let Some(label) = approver_label(settings, party) else {
        return a2a::error_response(
            wire,
            Fail::NotAnApprover,
            "caller is not on the approvers list",
        );
    };
    let Some(decision) = Decision::parse(decision) else {
        return a2a::error_response(
            wire,
            Fail::InvalidRequest,
            "decision must be \"approve\" or \"reject\"",
        );
    };
    let rec = match hitl.get(id, now).await {
        Err(e) => return store_fail(wire, &e),
        Ok(None) => return a2a::error_response(wire, Fail::TaskNotFound, "task not found"),
        Ok(Some(r)) => r,
    };
    if same_party(&rec, party) {
        return a2a::error_response(
            wire,
            Fail::SelfApproval,
            "an approver cannot decide a request they submitted",
        );
    }
    let want = match decision {
        Decision::Approve => State::Approved,
        Decision::Reject => State::Rejected,
    };
    let out = hitl
        .update(id, now, |r| {
            if r.state == State::Pending {
                r.state = want;
                r.approver = label.clone();
                r.decided_at = now;
                if want == State::Rejected {
                    r.reason = "rejected by approver".into();
                }
                Write::Save
            } else {
                Write::Skip
            }
        })
        .await;
    match out {
        Err(e) => store_fail(wire, &e),
        Ok(Updated::NotFound) => a2a::error_response(wire, Fail::TaskNotFound, "task not found"),
        Ok(Updated::Saved(r)) => {
            audit(
                http,
                config,
                settings,
                Audit {
                    event: if want == State::Approved {
                        "approved"
                    } else {
                        "rejected"
                    },
                    approval_id: Some(id),
                    method: &r.op,
                    transport: wire.label(),
                    principal: &r.principal,
                    matched: &r.matched,
                    reasons: &[],
                    approver: Some(&r.approver),
                },
            )
            .await;
            task_reply(wire, op, gate_task(&r, None))
        }
        // The same decision again (retry or a second approver agreeing): answer with the task.
        Ok(Updated::Unchanged(r)) if r.state == want => task_reply(wire, op, gate_task(&r, None)),
        Ok(Updated::Unchanged(r)) if r.state == State::Expired => {
            a2a::error_response(wire, Fail::ApprovalTimedOut, "approval timed out")
        }
        Ok(Updated::Unchanged(r)) => a2a::error_response(
            wire,
            Fail::AlreadyDecided,
            &format!("task already decided: {}", r.state.label()),
        ),
    }
}

// ── continuation ────────────────────────────────────────────────────────────────────────────

enum Continuation {
    Respond(Response),
    /// Approved and consumed: forward this stored request.
    Forward(Record),
}

#[allow(clippy::too_many_arguments)]
async fn handle_continuation<S: DataStorage>(
    hitl: &HitlStore<'_, S>,
    http: &HttpClient,
    config: &Config,
    settings: &Settings,
    wire: &Wire,
    op: Op,
    id: &str,
    route: &str,
    party: &Party,
    now: u64,
) -> Continuation {
    let allow_on_timeout = settings.approval.timeout_action == TimeoutAction::Allow;
    let outcome = hitl
        .update(id, now, |r| {
            if r.principal != party.principal
                || r.op != op.name()
                || r.rpc != matches!(wire, Wire::Rpc(_))
                || r.path != route
            {
                return Write::Skip;
            }
            match r.state {
                State::Approved => {
                    r.state = State::Consumed;
                    r.decided_at = now;
                    Write::Save
                }
                State::Expired if allow_on_timeout => {
                    r.state = State::Consumed;
                    r.decided_at = now;
                    r.approver = "timeout-allow".into();
                    Write::Save
                }
                _ => Write::Skip,
            }
        })
        .await;

    let (rec, consumed) = match outcome {
        Err(e) => return Continuation::Respond(store_fail(wire, &e)),
        Ok(Updated::NotFound) => {
            return Continuation::Respond(a2a::error_response(
                wire,
                Fail::TaskNotFound,
                "task not found",
            ))
        }
        Ok(Updated::Saved(r)) => (r, true),
        Ok(Updated::Unchanged(r)) => (r, false),
    };
    if rec.principal != party.principal {
        return Continuation::Respond(a2a::error_response(
            wire,
            Fail::TaskNotFound,
            "task not found",
        ));
    }
    if rec.op != op.name() || rec.rpc != matches!(wire, Wire::Rpc(_)) {
        return Continuation::Respond(a2a::error_response(
            wire,
            Fail::InvalidRequest,
            "continuation must use the same operation and binding as the original request",
        ));
    }
    if rec.path != route {
        return Continuation::Respond(a2a::error_response(
            wire,
            Fail::InvalidRequest,
            "continuation must be sent to the same route as the original request",
        ));
    }
    if consumed {
        let method = rec.op.clone();
        audit(
            http,
            config,
            settings,
            Audit {
                event: if rec.approver == "timeout-allow" {
                    "forwarded_on_timeout"
                } else {
                    "forwarded"
                },
                approval_id: Some(id),
                method: &method,
                transport: wire.label(),
                principal: &party.principal,
                matched: &rec.matched,
                reasons: &[],
                approver: Some(&rec.approver),
            },
        )
        .await;
        return Continuation::Forward(rec);
    }
    Continuation::Respond(match rec.state {
        // Rejected and canceled tasks answer with their terminal Task, not an error: the caller
        // reads the state the same way it reads any A2A task.
        State::Pending | State::Rejected | State::Canceled => {
            task_reply(wire, op, gate_task(&rec, None))
        }
        State::Expired => a2a::error_response(wire, Fail::ApprovalTimedOut, "approval timed out"),
        State::Consumed => {
            a2a::error_response(wire, Fail::ApprovalConsumed, "approval was already used")
        }
        // Approved is consumed above; seeing it here would mean a lost CAS race that re-read as Approved.
        State::Approved => a2a::error_response(
            wire,
            Fail::StoreUnavailable,
            "approval state changed; retry",
        ),
    })
}

// ── gate task operations ────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn handle_gate_task_op<S: DataStorage>(
    hitl: &HitlStore<'_, S>,
    http: &HttpClient,
    config: &Config,
    settings: &Settings,
    wire: &Wire,
    op: Op,
    id: &str,
    party: &Party,
    now: u64,
) -> Response {
    let rec = match hitl.get(id, now).await {
        Err(e) => return store_fail(wire, &e),
        Ok(None) => return a2a::error_response(wire, Fail::TaskNotFound, "task not found"),
        Ok(Some(r)) => r,
    };
    if rec.principal != party.principal {
        // Approvers other than the requester may read the gate task, including the preview, so
        // they can decide it. Everyone else gets the same answer as for an unknown task id.
        let approver = approver_label(settings, party).is_some() && !same_party(&rec, party);
        if !(approver && matches!(op, Op::GetTask)) {
            return a2a::error_response(wire, Fail::TaskNotFound, "task not found");
        }
        return a2a::task_response(
            wire,
            op,
            gate_task(&rec, Some(approver_view(&rec, settings))),
        );
    }
    match op {
        Op::GetTask => a2a::task_response(wire, op, gate_task(&rec, None)),
        Op::Subscribe => a2a::error_response(
            wire,
            Fail::Unsupported,
            "gate tasks cannot be subscribed to; poll GetTask",
        ),
        Op::CancelTask => {
            let out = hitl
                .update(id, now, |r| {
                    if matches!(r.state, State::Pending | State::Approved) {
                        r.state = State::Canceled;
                        r.reason = "canceled by caller".into();
                        r.decided_at = now;
                        Write::Save
                    } else {
                        Write::Skip
                    }
                })
                .await;
            match out {
                Err(e) => store_fail(wire, &e),
                Ok(Updated::NotFound) => {
                    a2a::error_response(wire, Fail::TaskNotFound, "task not found")
                }
                Ok(Updated::Saved(r)) => {
                    audit(
                        http,
                        config,
                        settings,
                        Audit {
                            event: "canceled",
                            approval_id: Some(id),
                            method: op.name(),
                            transport: wire.label(),
                            principal: &party.principal,
                            matched: &r.matched,
                            reasons: &[],
                            approver: None,
                        },
                    )
                    .await;
                    a2a::task_response(wire, op, gate_task(&r, None))
                }
                Ok(Updated::Unchanged(r)) if r.state == State::Canceled => {
                    a2a::task_response(wire, op, gate_task(&r, None))
                }
                Ok(Updated::Unchanged(_)) => a2a::error_response(
                    wire,
                    Fail::NotCancellable,
                    "task is already in a terminal state",
                ),
            }
        }
        // Send operations never reach here.
        _ => a2a::error_response(wire, Fail::InvalidRequest, "unsupported operation"),
    }
}
