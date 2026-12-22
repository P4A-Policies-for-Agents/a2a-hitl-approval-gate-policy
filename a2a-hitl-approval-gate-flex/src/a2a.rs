// Copyright 2026 Salesforce, Inc. All rights reserved.

//! A2A v1.0 wire handling: classification, error envelopes and gate-task rendering.
//!
//! Only A2A **v1.0** is supported. Legacy (v0.3) slash-style JSON-RPC methods are rejected with
//! `VERSION_NOT_SUPPORTED`; the gRPC binding is denied for the two message-sending operations.

use pdk::hl::Response;
use serde_json::{json, Value};

pub const GATE_ID_PREFIX: &str = "hitl-";
pub const ERROR_DOMAIN: &str = "a2a-hitl-gate.p4a.ai";
const ERROR_INFO_TYPE: &str = "type.googleapis.com/google.rpc.ErrorInfo";

/// JSON-RPC code used for every policy-owned denial (the reason carries the specifics).
pub const POLICY_RPC_CODE: i64 = -32020;

/// Service name the A2A v1 proto declares (`service A2AService`, in package `lf.a2a.v1` or any other).
const A2A_GRPC_SERVICE: &str = "A2AService";

// v1 JSON-RPC method names.
pub const SEND_MESSAGE: &str = "SendMessage";
pub const SEND_STREAMING_MESSAGE: &str = "SendStreamingMessage";
pub const GET_TASK: &str = "GetTask";
pub const CANCEL_TASK: &str = "CancelTask";
pub const SUBSCRIBE_TO_TASK: &str = "SubscribeToTask";

/// Legacy (v0.3) method names. Recognised only so they can be rejected explicitly.
const LEGACY_METHODS: &[&str] = &[
    "message/send",
    "message/stream",
    "tasks/get",
    "tasks/cancel",
    "tasks/resubscribe",
    "tasks/stream",
    "tasks/pushNotificationConfig/set",
    "tasks/pushNotificationConfig/get",
    "tasks/pushNotificationConfig/list",
    "tasks/pushNotificationConfig/delete",
    "agent/getAuthenticatedExtendedCard",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    SendMessage,
    SendStreaming,
    GetTask,
    CancelTask,
    Subscribe,
}

impl Op {
    pub fn name(&self) -> &'static str {
        match self {
            Op::SendMessage => SEND_MESSAGE,
            Op::SendStreaming => SEND_STREAMING_MESSAGE,
            Op::GetTask => GET_TASK,
            Op::CancelTask => CANCEL_TASK,
            Op::Subscribe => SUBSCRIBE_TO_TASK,
        }
    }

    pub fn is_send(&self) -> bool {
        matches!(self, Op::SendMessage | Op::SendStreaming)
    }

    fn from_method(m: &str) -> Option<Op> {
        match m {
            SEND_MESSAGE => Some(Op::SendMessage),
            SEND_STREAMING_MESSAGE => Some(Op::SendStreaming),
            GET_TASK => Some(Op::GetTask),
            CANCEL_TASK => Some(Op::CancelTask),
            SUBSCRIBE_TO_TASK => Some(Op::Subscribe),
            _ => None,
        }
    }
}

/// Which wire binding a request arrived on (also selects the error/response shape).
#[derive(Clone, Debug, PartialEq)]
pub enum Wire {
    /// JSON-RPC 2.0 over HTTP; carries the request `id` (any JSON value, `Null` if absent).
    Rpc(Value),
    /// HTTP+JSON binding (REST-style routes).
    Http,
}

impl Wire {
    pub fn label(&self) -> &'static str {
        match self {
            Wire::Rpc(_) => "jsonrpc",
            Wire::Http => "http+json",
        }
    }
}

#[derive(Debug)]
pub enum Classified {
    /// Not A2A v1 traffic this policy acts on: let it through untouched.
    Pass,
    /// A recognisable A2A v0.3 request: reject (v1.0 only).
    Legacy(Wire),
    /// gRPC `SendMessage` / `SendStreamingMessage`: deny.
    GrpcSend,
    /// Looks like A2A traffic but the body cannot be read strictly (invalid JSON, a BOM-less
    /// non-object, an empty send body, ...). Rejected, because a lenient backend parser could
    /// still act on it while this policy could not classify it.
    Malformed(Wire),
    /// An A2A v1 operation.
    A2a {
        wire: Wire,
        op: Op,
        /// JSON-RPC `params`, or the whole body for HTTP+JSON. `Null` when absent (task ops only;
        /// an unparseable body is `Classified::Malformed`).
        params: Value,
        /// Task id from the route (`/tasks/{id}...`) or from `params.id` (JSON-RPC task ops).
        task_id: Option<String>,
    },
}

fn strip_query(path: &str) -> &str {
    path.split('?').next().unwrap_or(path)
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Canonical form of a request path used for every routing decision and for route binding:
/// query dropped, percent-decoded (repeatedly, so double encoding cannot hide a route),
/// `.`/`..` segments resolved, empty segments removed. Always starts with `/`.
pub fn normalize_path(path: &str) -> String {
    let mut p = strip_query(path).to_string();
    for _ in 0..3 {
        let d = percent_decode_once(&p);
        if d == p {
            break;
        }
        p = d;
    }
    // A decoded `?` or `#` is data in the original request, not a delimiter, but treating it as
    // one here only over-matches (more traffic is classified), which is the safe direction.
    let p = strip_query(&p).to_string();
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    format!("/{}", out.join("/"))
}

/// A body this policy cannot read strictly is still a threat when a lenient backend parser could
/// read it: it is treated as A2A-shaped when it opens like a JSON object/array (after an optional
/// BOM and whitespace) or mentions the `jsonrpc` key. Anything else (plain text, form data, ...)
/// is not A2A traffic and passes untouched.
fn mentions_jsonrpc(body: &[u8]) -> bool {
    body.windows(7).any(|w| w == b"jsonrpc")
}

fn looks_like_json_message(body: &[u8]) -> bool {
    let b = body.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(body);
    let first = b.iter().find(|c| !c.is_ascii_whitespace());
    matches!(first, Some(b'{') | Some(b'[')) || mentions_jsonrpc(b)
}

/// Strict parse. A UTF-8 byte-order mark is stripped (lenient backends accept it). Anything
/// serde_json rejects (NaN/Infinity, nesting deeper than its limit, trailing garbage, ...) is an
/// error, never an empty value.
fn parse_body(body: &[u8]) -> Option<Value> {
    let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(body);
    serde_json::from_slice::<Value>(body).ok()
}

/// Classify a request by method name and path (never by the `A2A-Version` header).
pub fn classify(http_method: &str, path: &str, content_type: &str, body: &[u8]) -> Classified {
    let path = normalize_path(path);
    let ct = content_type.to_ascii_lowercase();

    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let last = segs.last().copied().unwrap_or("");
    let prev = if segs.len() >= 2 {
        segs[segs.len() - 2]
    } else {
        ""
    };

    // gRPC (and Connect / gRPC-Web, which share the `/<service>/<method>` path shape) for the
    // A2A service. Matched on the spec's service name (`service A2AService`, in any proto
    // package) and the message-sending methods, whatever the content type, so a plain-JSON
    // Connect unary call cannot slip past the gate. Other services are not A2A traffic.
    if prev.ends_with(A2A_GRPC_SERVICE) && (last == "SendMessage" || last == "SendStreamingMessage")
    {
        return Classified::GrpcSend;
    }
    if ct.starts_with("application/grpc") {
        return Classified::Pass;
    }

    // HTTP+JSON routes. A tenant prefix may precede the route, so match on the tail.
    if http_method == "POST" && last == "message:send" {
        return http_op(Op::SendMessage, body, None);
    }
    if http_method == "POST" && last == "message:stream" {
        return http_op(Op::SendStreaming, body, None);
    }
    if prev == "tasks" {
        if http_method == "GET" {
            return http_op(Op::GetTask, body, Some(last.to_string()));
        }
        if http_method == "POST" {
            if let Some(id) = last.strip_suffix(":cancel") {
                return http_op(Op::CancelTask, body, Some(id.to_string()));
            }
            if let Some(id) = last.strip_suffix(":subscribe") {
                return http_op(Op::Subscribe, body, Some(id.to_string()));
            }
        }
    }

    // JSON-RPC.
    if http_method == "POST" && !body.is_empty() {
        return match parse_body(body) {
            Some(Value::Object(obj)) => {
                if obj.contains_key("jsonrpc") {
                    if let Some(Value::String(m)) = obj.get("method") {
                        let id = obj.get("id").cloned().unwrap_or(Value::Null);
                        if let Some(op) = Op::from_method(m) {
                            let params = obj.get("params").cloned().unwrap_or(Value::Null);
                            let task_id = if op.is_send() {
                                None
                            } else {
                                params.get("id").and_then(|v| v.as_str()).map(String::from)
                            };
                            return Classified::A2a {
                                wire: Wire::Rpc(id),
                                op,
                                params,
                                task_id,
                            };
                        }
                        if LEGACY_METHODS.contains(&m.as_str()) {
                            return Classified::Legacy(Wire::Rpc(id));
                        }
                    }
                }
                Classified::Pass
            }
            // Valid JSON that is not an object: only a JSON-RPC batch matters here.
            Some(_) if mentions_jsonrpc(body) => Classified::Malformed(Wire::Rpc(Value::Null)),
            Some(_) => Classified::Pass,
            // JSON this parser rejects but a lenient backend parser may accept.
            None if looks_like_json_message(body) => Classified::Malformed(Wire::Rpc(Value::Null)),
            None => Classified::Pass,
        };
    }
    Classified::Pass
}

fn http_op(op: Op, body: &[u8], task_id: Option<String>) -> Classified {
    // Send operations carry a required JSON object; task operations may have no body at all.
    let params = if body.is_empty() {
        if op.is_send() {
            return Classified::Malformed(Wire::Http);
        }
        Value::Null
    } else {
        match parse_body(body) {
            Some(v @ Value::Object(_)) => v,
            _ => return Classified::Malformed(Wire::Http),
        }
    };
    Classified::A2a {
        wire: Wire::Http,
        op,
        params,
        task_id,
    }
}

/// `message.taskId` of a send operation's params (the continuation reference), if any.
pub fn message_task_id(params: &Value) -> Option<String> {
    params
        .pointer("/message/taskId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

pub fn message_context_id(params: &Value) -> Option<String> {
    params
        .pointer("/message/contextId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// The decision carried by an approver's message: the `decision` member of the first data part
/// (`{"data": {"decision": "approve" | "reject"}}`). `None` when the message carries no data part
/// with a decision, in which case it is treated as an ordinary message.
pub fn message_decision(params: &Value) -> Option<Value> {
    params
        .pointer("/message/parts")
        .and_then(Value::as_array)?
        .iter()
        .find_map(|part| part.pointer("/data/decision").cloned())
}

pub fn is_gate_id(id: &str) -> bool {
    id.starts_with(GATE_ID_PREFIX)
}

// ── error envelopes ─────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    Blocked,
    NotAnApprover,
    SelfApproval,
    AlreadyDecided,
    ApprovalTimedOut,
    ApprovalConsumed,
    StoreUnavailable,
    ChannelUnavailable,
    TaskNotFound,
    NotCancellable,
    Unsupported,
    VersionNotSupported,
    TooLarge,
    InvalidRequest,
    ParseError,
}

struct FailInfo {
    rpc_code: i64,
    http_status: u16,
    reason: &'static str,
}

impl Fail {
    fn info(&self) -> FailInfo {
        let (rpc_code, http_status, reason) = match self {
            Fail::Blocked => (POLICY_RPC_CODE, 403, "BLOCKED_BY_POLICY"),
            Fail::NotAnApprover => (POLICY_RPC_CODE, 403, "NOT_AN_APPROVER"),
            Fail::SelfApproval => (POLICY_RPC_CODE, 403, "SELF_APPROVAL_REFUSED"),
            Fail::AlreadyDecided => (POLICY_RPC_CODE, 409, "APPROVAL_ALREADY_DECIDED"),
            Fail::ApprovalTimedOut => (POLICY_RPC_CODE, 403, "APPROVAL_TIMED_OUT"),
            Fail::ApprovalConsumed => (POLICY_RPC_CODE, 403, "APPROVAL_ALREADY_USED"),
            Fail::StoreUnavailable => (POLICY_RPC_CODE, 503, "APPROVAL_STORE_UNAVAILABLE"),
            Fail::ChannelUnavailable => (POLICY_RPC_CODE, 503, "APPROVAL_CHANNEL_UNAVAILABLE"),
            Fail::TaskNotFound => (-32001, 404, "TASK_NOT_FOUND"),
            Fail::NotCancellable => (-32002, 409, "TASK_NOT_CANCELLABLE"),
            Fail::Unsupported => (-32004, 400, "UNSUPPORTED_OPERATION"),
            Fail::VersionNotSupported => (-32009, 400, "VERSION_NOT_SUPPORTED"),
            Fail::TooLarge => (-32600, 413, "REQUEST_TOO_LARGE"),
            Fail::InvalidRequest => (-32600, 400, "INVALID_REQUEST"),
            Fail::ParseError => (-32700, 400, "PARSE_ERROR"),
        };
        FailInfo {
            rpc_code,
            http_status,
            reason,
        }
    }
}

fn error_info(reason: &str, detail: &str) -> Value {
    json!({
        "@type": ERROR_INFO_TYPE,
        "reason": reason,
        "domain": ERROR_DOMAIN,
        "metadata": { "detail": detail },
    })
}

fn json_response(status: u16, body: &Value) -> Response {
    Response::new(status as u32)
        .with_headers(vec![(
            "content-type".to_string(),
            "application/json".to_string(),
        )])
        .with_body(serde_json::to_vec(body).unwrap_or_default())
}

/// Build the wire-appropriate error response: JSON-RPC errors are HTTP 200 with the error
/// in-band (`error.data` is a one-element `ErrorInfo` array); HTTP+JSON errors use the native
/// status with a `google.rpc.Status`-shaped body.
pub fn error_response(wire: &Wire, fail: Fail, detail: &str) -> Response {
    let info = fail.info();
    match wire {
        Wire::Rpc(id) => json_response(
            200,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": info.rpc_code,
                    "message": detail,
                    "data": [error_info(info.reason, detail)],
                },
            }),
        ),
        Wire::Http => json_response(
            info.http_status,
            &json!({
                "error": {
                    "code": info.http_status,
                    "message": detail,
                    "details": [error_info(info.reason, detail)],
                },
            }),
        ),
    }
}

/// Denial of a message-sending call on the A2A gRPC service, in the caller's own framing:
/// gRPC and gRPC-Web get a trailers-only `PERMISSION_DENIED`; anything else (Connect unary or
/// streaming, or a plain-JSON Connect call) gets HTTP 403 with a Connect error body.
pub fn send_denied_response(content_type: &str, detail: &str) -> Response {
    if content_type
        .to_ascii_lowercase()
        .starts_with("application/grpc")
    {
        return grpc_denied_response(detail);
    }
    json_response(
        403,
        &json!({ "code": "permission_denied", "message": detail }),
    )
}

/// gRPC trailers-only denial (`PERMISSION_DENIED`).
fn grpc_denied_response(detail: &str) -> Response {
    Response::new(200).with_headers(vec![
        ("content-type".to_string(), "application/grpc".to_string()),
        ("grpc-status".to_string(), "7".to_string()),
        (
            "grpc-message".to_string(),
            detail.replace(['\r', '\n'], " "),
        ),
    ])
}

// ── gate task rendering ─────────────────────────────────────────────────────────────────────

/// Render the v1 Task JSON for a gate task. `metadata` is attached only for approver views.
pub fn task_json(
    gate_id: &str,
    context_id: &str,
    state: &str,
    text: &str,
    ts: u64,
    metadata: Option<Value>,
) -> Value {
    let mut task = json!({
        "id": gate_id,
        "contextId": context_id,
        "status": {
            "state": state,
            "timestamp": crate::time::unix_secs_to_iso(ts),
            "message": {
                "messageId": format!("{}-msg", gate_id),
                "role": "ROLE_AGENT",
                "contextId": context_id,
                "taskId": gate_id,
                "parts": [{ "text": text, "mediaType": "text/plain" }],
            },
        },
    });
    if let Some(m) = metadata {
        task["metadata"] = m;
    }
    task
}

/// Wrap a Task for the response to `op` on `wire`.
///
/// `SendMessage` returns `{"task": …}`; `GetTask` / `CancelTask` return the bare Task.
pub fn task_response(wire: &Wire, op: Op, task: Value) -> Response {
    let result = match op {
        Op::SendMessage | Op::SendStreaming => json!({ "task": task }),
        _ => task,
    };
    match wire {
        Wire::Rpc(id) => json_response(
            200,
            &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        ),
        Wire::Http => json_response(200, &result),
    }
}

/// A single-event SSE response carrying the Task (used for an escalated streaming request).
pub fn task_sse_response(wire: &Wire, task: Value) -> Response {
    let payload = match wire {
        Wire::Rpc(id) => json!({ "jsonrpc": "2.0", "id": id, "result": { "task": task } }),
        Wire::Http => json!({ "task": task }),
    };
    let data = serde_json::to_string(&payload).unwrap_or_default();
    Response::new(200)
        .with_headers(vec![
            ("content-type".to_string(), "text/event-stream".to_string()),
            ("cache-control".to_string(), "no-cache".to_string()),
        ])
        .with_body(format!("data: {}\n\n", data).into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpc(method: &str) -> Vec<u8> {
        serde_json::to_vec(
            &json!({"jsonrpc":"2.0","id":7,"method":method,"params":{"message":{"taskId":"t1"}}}),
        )
        .unwrap()
    }

    #[test]
    fn classifies_v1_jsonrpc() {
        match classify("POST", "/a2a", "application/json", &rpc("SendMessage")) {
            Classified::A2a {
                wire: Wire::Rpc(id),
                op,
                ..
            } => {
                assert_eq!(id, json!(7));
                assert_eq!(op, Op::SendMessage);
            }
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn rejects_legacy_methods() {
        assert!(matches!(
            classify("POST", "/", "application/json", &rpc("message/send")),
            Classified::Legacy(Wire::Rpc(_))
        ));
    }

    #[test]
    fn other_jsonrpc_passes_through() {
        assert!(matches!(
            classify("POST", "/mcp", "application/json", &rpc("tools/call")),
            Classified::Pass
        ));
        assert!(matches!(
            classify("POST", "/x", "application/json", b"not json"),
            Classified::Pass
        ));
        assert!(matches!(
            classify("POST", "/x", "application/json", b"[1,2]"),
            Classified::Pass
        ));
        assert!(matches!(
            classify("POST", "/x", "text/plain", b"hello"),
            Classified::Pass
        ));
    }

    #[test]
    fn unreadable_a2a_shaped_bodies_are_malformed() {
        let ok = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{}}"#;
        // BOM is tolerated by lenient backends: strip it and classify normally.
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(ok);
        assert!(matches!(
            classify("POST", "/", "application/json", &bom),
            Classified::A2a { .. }
        ));
        // NaN, trailing garbage, deep nesting: strict parser fails -> rejected, not passed.
        for bad in [
            &br#"{"jsonrpc":"2.0","id":NaN,"method":"SendMessage","params":{}}"#[..],
            &br#"{"jsonrpc":"2.0","method":"SendMessage","params":{}} trailing"#[..],
            &b"{\"a\": "[..],
        ] {
            assert!(matches!(
                classify("POST", "/", "application/json", bad),
                Classified::Malformed(Wire::Rpc(_))
            ));
        }
        let deep = format!("{}{}", "[".repeat(300), "]".repeat(300));
        let body = format!(
            r#"{{"jsonrpc":"2.0","method":"SendMessage","params":{}}}"#,
            deep
        );
        assert!(matches!(
            classify("POST", "/", "text/plain", body.as_bytes()),
            Classified::Malformed(_)
        ));
        // A JSON-RPC batch is not supported.
        assert!(matches!(
            classify(
                "POST",
                "/",
                "application/json",
                format!("[{}]", String::from_utf8_lossy(ok)).as_bytes()
            ),
            Classified::Malformed(_)
        ));
    }

    #[test]
    fn http_send_needs_a_json_object_body() {
        for path in ["/message:send", "/message:stream", "/t/message:send"] {
            for body in [&b""[..], b"nope", b"[1]", b"\"s\"", b"{\"a\":NaN}"] {
                assert!(
                    matches!(
                        classify("POST", path, "application/json", body),
                        Classified::Malformed(Wire::Http)
                    ),
                    "{path} {:?}",
                    String::from_utf8_lossy(body)
                );
            }
        }
        // Task operations may legitimately have no body.
        assert!(matches!(
            classify("POST", "/tasks/t1:cancel", "", b""),
            Classified::A2a { .. }
        ));
        assert!(matches!(
            classify("POST", "/tasks/t1:cancel", "application/json", b"{x"),
            Classified::Malformed(_)
        ));
    }

    #[test]
    fn encoded_and_dotted_paths_classify_like_the_plain_route() {
        for path in [
            "/message%3Asend",
            "/message%3asend",
            "/%6Dessage:send",
            "/a/../message:send",
            "/./message:send",
            "//message:send",
            "/message%253Asend",
            "/x/%2e%2e/message:send?q=1",
        ] {
            assert!(
                matches!(
                    classify("POST", path, "application/json", b"{}"),
                    Classified::A2a {
                        op: Op::SendMessage,
                        ..
                    }
                ),
                "{path}"
            );
        }
        match classify(
            "POST",
            "/tasks/hitl-ab%63:cancel",
            "application/json",
            b"{}",
        ) {
            Classified::A2a {
                op: Op::CancelTask,
                task_id,
                ..
            } => assert_eq!(task_id.as_deref(), Some("hitl-abc")),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            classify(
                "POST",
                "/lf.a2a.v1.A2AService/Send%4Dessage",
                "application/grpc",
                b""
            ),
            Classified::GrpcSend
        ));
        // Bad escapes and invalid UTF-8 never panic.
        let _ = classify("POST", "/%zz/%/%f", "", b"");
        let _ = classify("POST", "/%ff%fe/message:send", "", b"{}");
    }

    #[test]
    fn normalize_path_is_canonical() {
        assert_eq!(normalize_path("/a/b/../c/?x=1"), "/a/c");
        assert_eq!(normalize_path("/%61/./b//"), "/a/b");
        assert_eq!(normalize_path(""), "/");
        assert_eq!(normalize_path("/.."), "/");
        assert_eq!(normalize_path("/a\\b"), "/a/b");
    }

    #[test]
    fn classifies_http_routes_with_tenant_prefix() {
        assert!(matches!(
            classify("POST", "/acme/message:send?x=1", "application/json", b"{}"),
            Classified::A2a {
                op: Op::SendMessage,
                wire: Wire::Http,
                ..
            }
        ));
        match classify("GET", "/tasks/hitl-abc", "", b"") {
            Classified::A2a {
                op: Op::GetTask,
                task_id: Some(id),
                ..
            } => assert_eq!(id, "hitl-abc"),
            other => panic!("unexpected {:?}", other),
        }
        match classify("POST", "/v1/tasks/hitl-abc:cancel", "application/json", b"") {
            Classified::A2a {
                op: Op::CancelTask,
                task_id: Some(id),
                ..
            } => assert_eq!(id, "hitl-abc"),
            other => panic!("unexpected {:?}", other),
        }
        assert!(matches!(
            classify("GET", "/tasks", "", b""),
            Classified::Pass
        ));
        assert!(matches!(
            classify("GET", "/tasks/t1/pushNotificationConfigs/c1", "", b""),
            Classified::Pass
        ));
    }

    #[test]
    fn grpc_send_is_denied_others_pass() {
        // A2A service sends are denied in every framing: gRPC, Connect (unary and streaming, JSON or proto).
        for (path, ct) in [
            (
                "/lf.a2a.v1.A2AService/SendMessage",
                "application/grpc+proto",
            ),
            ("/lf.a2a.v1.A2AService/SendMessage", "application/json"),
            (
                "/lf.a2a.v1.A2AService/SendMessage",
                "application/connect+json",
            ),
            (
                "/lf.a2a.v1.A2AService/SendStreamingMessage",
                "application/connect+proto",
            ),
            ("/a2a.v1.A2AService/SendMessage", "application/grpc-web"),
        ] {
            assert!(
                matches!(classify("POST", path, ct, b"{}"), Classified::GrpcSend),
                "{path} {ct}"
            );
        }
        // Other methods on the A2A service, and a same-named method on another service, are not gated.
        assert!(matches!(
            classify(
                "POST",
                "/lf.a2a.v1.A2AService/GetTask",
                "application/grpc",
                b""
            ),
            Classified::Pass
        ));
        assert!(matches!(
            classify(
                "POST",
                "/acme.chat.v1.Chat/SendMessage",
                "application/grpc",
                b""
            ),
            Classified::Pass
        ));
        assert!(matches!(
            classify(
                "POST",
                "/acme.chat.v1.Chat/SendMessage",
                "application/json",
                b"{}"
            ),
            Classified::Pass
        ));
    }

    #[test]
    fn error_shapes() {
        let r = error_response(&Wire::Rpc(json!("x")), Fail::NotAnApprover, "no");
        assert_eq!(r.status_code(), 200);
        let r = error_response(&Wire::Http, Fail::NotAnApprover, "no");
        assert_eq!(r.status_code(), 403);
        let r = error_response(&Wire::Http, Fail::AlreadyDecided, "no");
        assert_eq!(r.status_code(), 409);
    }

    #[test]
    fn decision_is_read_from_a_data_part() {
        let msg = |parts: Value| json!({"message": {"taskId": "hitl-1", "parts": parts}});
        assert_eq!(
            message_decision(&msg(json!([{"data": {"decision": "approve"}}]))),
            Some(json!("approve"))
        );
        // First part carrying a decision wins; text-only messages carry none.
        assert_eq!(
            message_decision(&msg(
                json!([{"text": "ok"}, {"data": {"decision": "reject"}}])
            )),
            Some(json!("reject"))
        );
        assert_eq!(message_decision(&msg(json!([{"text": "approve"}]))), None);
        assert_eq!(message_decision(&json!({})), None);
    }

    #[test]
    fn send_denied_response_follows_the_callers_framing() {
        // gRPC trailers-only (HTTP 200, grpc-status in headers); Connect errors are HTTP 403.
        assert_eq!(
            send_denied_response("application/grpc+proto", "no").status_code(),
            200
        );
        assert_eq!(
            send_denied_response("application/connect+json", "no").status_code(),
            403
        );
    }
}
