// Copyright 2026 Salesforce, Inc. All rights reserved.

//! Request filter: callback endpoint, gate-task operations, continuation and evaluation.

use crate::a2a::{self, Classified, Fail, Op, Wire};
use crate::approval::{self, AuditEvent, Decision, Notice};
use crate::generated::config::Config;
use crate::judge::{self, JudgeSettings, PromptCtx};
use crate::rules::{self, Severity};
use crate::settings::{Mode, Settings, TimeoutAction};
use crate::store::{self, HitlStore, Record, State, StoreError, Updated, Write};
use crate::time::now_unix_secs;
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

fn json_ok(status: u32, body: &Value) -> Response {
    Response::new(status)
        .with_headers(json_headers())
        .with_body(serde_json::to_vec(body).unwrap_or_default())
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

fn gate_task(rec: &Record) -> Value {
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
    a2a::task_json(&rec.approval_id, &rec.context_id, state, &text, ts)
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

// ── entry ───────────────────────────────────────────────────────────────────────────────────

pub async fn request_filter<S: DataStorage>(
    request_state: RequestState,
    http: HttpClient,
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
    let authorization = state.handler().header("authorization");
    let principal = store::principal_fingerprint(principal_raw.as_deref());
    // Canonical path (decoded, dot-segments resolved): used for routing and for route binding.
    let route = a2a::normalize_path(&path);

    let hitl = HitlStore::new(storage);

    // 1. Approval callback endpoint.
    if let Some(id) = route
        .strip_prefix(settings.approval.callback_path.as_str())
        .and_then(|rest| rest.strip_prefix('/'))
    {
        if method != "POST" {
            return Flow::Break(json_ok(405, &json!({"error": "method not allowed"})));
        }
        let resp =
            handle_callback(&hitl, &http, config, settings, id, authorization.as_deref()).await;
        return Flow::Break(resp);
    }

    // 2. Classify.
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

    // 3. Task operations addressed to a gate task are answered locally.
    if !op.is_send() {
        return match task_id {
            Some(id) if a2a::is_gate_id(&id) => Flow::Break(
                handle_gate_task_op(
                    &hitl, &http, config, settings, &wire, op, &id, &principal, now,
                )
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

    // 4. Continuation of a gate task.
    if let Some(id) = a2a::message_task_id(&params).filter(|id| a2a::is_gate_id(id)) {
        return match handle_continuation(
            &hitl, &http, config, settings, &wire, op, &id, &route, &principal, now,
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
            principal: &principal,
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
                    principal: &principal,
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
                    principal: &principal,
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
                &hitl, &http, config, settings, &wire, op, &params, &body, &route, &principal, now,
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
    principal: &str,
    now: u64,
    verdict: &Verdict,
) -> Response {
    let id = format!("{}{}", a2a::GATE_ID_PREFIX, Uuid::new_v4());
    let context_id = a2a::message_context_id(params).unwrap_or_else(|| Uuid::new_v4().to_string());
    let reason = verdict.reason();
    let record = Record {
        approval_id: id.clone(),
        context_id: context_id.clone(),
        principal: principal.to_string(),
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

    let notice = Notice {
        approval_id: &id,
        context_id: &context_id,
        principal,
        method: op.name(),
        transport: wire.label(),
        reason: &reason,
        matched: &verdict.matched,
        judge_reasons: &verdict.judge_reasons,
        expires_at: record.expires_at,
        callback_path: &settings.approval.callback_path,
        request: settings.approval.include_request.then_some(body),
    };
    let payload = approval::notification_body(&notice);
    let delivered = match config.approval_channel.service.as_ref() {
        Some(svc) => match post_json(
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
        },
        None => false,
    };
    if !delivered {
        // Nobody can ever approve this; do not leave a pending record behind.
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

    audit(
        http,
        config,
        settings,
        Audit {
            event: "escalated",
            approval_id: Some(&id),
            method: op.name(),
            transport: wire.label(),
            principal,
            matched: &verdict.matched,
            reasons: &verdict.judge_reasons,
            approver: None,
        },
    )
    .await;
    task_reply(wire, op, gate_task(&record))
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
    principal: &str,
    now: u64,
) -> Continuation {
    let allow_on_timeout = settings.approval.timeout_action == TimeoutAction::Allow;
    let outcome = hitl
        .update(id, now, |r| {
            if r.principal != principal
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
    if rec.principal != principal {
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
                principal,
                matched: &rec.matched,
                reasons: &[],
                approver: Some(&rec.approver),
            },
        )
        .await;
        return Continuation::Forward(rec);
    }
    Continuation::Respond(match rec.state {
        State::Pending => task_reply(wire, op, gate_task(&rec)),
        State::Rejected | State::Canceled => {
            a2a::error_response(wire, Fail::ApprovalRejected, "approval was not granted")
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
    principal: &str,
    now: u64,
) -> Response {
    let rec = match hitl.get(id, now).await {
        Err(e) => return store_fail(wire, &e),
        Ok(None) => return a2a::error_response(wire, Fail::TaskNotFound, "task not found"),
        Ok(Some(r)) if r.principal != principal => {
            return a2a::error_response(wire, Fail::TaskNotFound, "task not found")
        }
        Ok(Some(r)) => r,
    };
    match op {
        Op::GetTask => a2a::task_response(wire, op, gate_task(&rec)),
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
                            principal,
                            matched: &r.matched,
                            reasons: &[],
                            approver: None,
                        },
                    )
                    .await;
                    a2a::task_response(wire, op, gate_task(&r))
                }
                Ok(Updated::Unchanged(r)) if r.state == State::Canceled => {
                    a2a::task_response(wire, op, gate_task(&r))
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

// ── approval callback ───────────────────────────────────────────────────────────────────────

fn callback_reply(status: u32, state: Option<&str>, message: &str) -> Response {
    json_ok(status, &json!({ "state": state, "message": message }))
}

async fn handle_callback<S: DataStorage>(
    hitl: &HitlStore<'_, S>,
    http: &HttpClient,
    config: &Config,
    settings: &Settings,
    id: &str,
    authorization: Option<&str>,
) -> Response {
    let now = now_unix_secs();
    let verified =
        match approval::verify_callback(&settings.approval.callback_secret, authorization, id, now)
        {
            Ok(v) => v,
            Err(e) => {
                logger::warn!("[a2a-hitl] callback rejected: {}", e);
                return callback_reply(401, None, "invalid or missing callback token");
            }
        };
    let want = match verified.decision {
        Decision::Approve => State::Approved,
        Decision::Reject => State::Rejected,
    };
    let out = hitl
        .update(id, now, |r| {
            if r.state == State::Pending {
                r.state = want;
                r.approver = verified.approver.clone();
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
        Err(e) => {
            logger::error!("[a2a-hitl] callback storage error: {:?}", e);
            callback_reply(503, None, "approval store unavailable")
        }
        Ok(Updated::NotFound) => callback_reply(404, None, "unknown approval"),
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
                    transport: if r.rpc { "jsonrpc" } else { "http+json" },
                    principal: &r.principal,
                    matched: &r.matched,
                    reasons: &[],
                    approver: Some(&r.approver),
                },
            )
            .await;
            callback_reply(200, Some(r.state.label()), "decision recorded")
        }
        Ok(Updated::Unchanged(r)) if r.state == want => {
            callback_reply(200, Some(r.state.label()), "decision already recorded")
        }
        Ok(Updated::Unchanged(r)) if r.state == State::Expired => {
            callback_reply(410, Some(r.state.label()), "approval expired")
        }
        Ok(Updated::Unchanged(r)) => callback_reply(
            409,
            Some(r.state.label()),
            "approval already decided differently",
        ),
    }
}
