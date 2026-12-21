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
    /// An A2A v1 operation.
    A2a {
        wire: Wire,
        op: Op,
        /// JSON-RPC `params`, or the whole body for HTTP+JSON. `Null` when absent/unparseable.
        params: Value,
        /// Task id from the route (`/tasks/{id}...`) or from `params.id` (JSON-RPC task ops).
        task_id: Option<String>,
    },
}

fn strip_query(path: &str) -> &str {
    path.split('?').next().unwrap_or(path)
}

/// Classify a request by method name and path (never by the `A2A-Version` header).
pub fn classify(http_method: &str, path: &str, content_type: &str, body: &[u8]) -> Classified {
    let path = strip_query(path);
    let ct = content_type.to_ascii_lowercase();

    if ct.starts_with("application/grpc") {
        return if path.ends_with("/SendMessage") || path.ends_with("/SendStreamingMessage") {
            Classified::GrpcSend
        } else {
            Classified::Pass
        };
    }

    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let last = segs.last().copied().unwrap_or("");
    let prev = if segs.len() >= 2 { segs[segs.len() - 2] } else { "" };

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
    if http_method == "POST" {
        if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(body) {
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
                        return Classified::A2a { wire: Wire::Rpc(id), op, params, task_id };
                    }
                    if LEGACY_METHODS.contains(&m.as_str()) {
                        return Classified::Legacy(Wire::Rpc(id));
                    }
                }
            }
        }
    }
    Classified::Pass
}

fn http_op(op: Op, body: &[u8], task_id: Option<String>) -> Classified {
    let params = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice::<Value>(body).unwrap_or(Value::Null)
    };
    Classified::A2a { wire: Wire::Http, op, params, task_id }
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

pub fn is_gate_id(id: &str) -> bool {
    id.starts_with(GATE_ID_PREFIX)
}

// ── error envelopes ─────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    Blocked,
    ApprovalRejected,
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
            Fail::ApprovalRejected => (POLICY_RPC_CODE, 403, "APPROVAL_REJECTED"),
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
        };
        FailInfo { rpc_code, http_status, reason }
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
        .with_headers(vec![("content-type".to_string(), "application/json".to_string())])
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

/// gRPC trailers-only denial (`PERMISSION_DENIED`).
pub fn grpc_denied_response(detail: &str) -> Response {
    Response::new(200).with_headers(vec![
        ("content-type".to_string(), "application/grpc".to_string()),
        ("grpc-status".to_string(), "7".to_string()),
        ("grpc-message".to_string(), detail.replace(['\r', '\n'], " ")),
    ])
}

// ── gate task rendering ─────────────────────────────────────────────────────────────────────

/// Render the v1 Task JSON for a gate task.
pub fn task_json(gate_id: &str, context_id: &str, state: &str, text: &str, ts: u64) -> Value {
    json!({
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
    })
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
        Wire::Rpc(id) => json_response(200, &json!({ "jsonrpc": "2.0", "id": id, "result": result })),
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
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":7,"method":method,"params":{"message":{"taskId":"t1"}}}))
            .unwrap()
    }

    #[test]
    fn classifies_v1_jsonrpc() {
        match classify("POST", "/a2a", "application/json", &rpc("SendMessage")) {
            Classified::A2a { wire: Wire::Rpc(id), op, .. } => {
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
        assert!(matches!(classify("POST", "/x", "application/json", b"not json"), Classified::Pass));
    }

    #[test]
    fn classifies_http_routes_with_tenant_prefix() {
        assert!(matches!(
            classify("POST", "/acme/message:send?x=1", "application/json", b"{}"),
            Classified::A2a { op: Op::SendMessage, wire: Wire::Http, .. }
        ));
        match classify("GET", "/tasks/hitl-abc", "", b"") {
            Classified::A2a { op: Op::GetTask, task_id: Some(id), .. } => assert_eq!(id, "hitl-abc"),
            other => panic!("unexpected {:?}", other),
        }
        match classify("POST", "/v1/tasks/hitl-abc:cancel", "application/json", b"") {
            Classified::A2a { op: Op::CancelTask, task_id: Some(id), .. } => assert_eq!(id, "hitl-abc"),
            other => panic!("unexpected {:?}", other),
        }
        assert!(matches!(classify("GET", "/tasks", "", b""), Classified::Pass));
        assert!(matches!(
            classify("GET", "/tasks/t1/pushNotificationConfigs/c1", "", b""),
            Classified::Pass
        ));
    }

    #[test]
    fn grpc_send_is_denied_others_pass() {
        assert!(matches!(
            classify("POST", "/lf.a2a.v1.A2AService/SendMessage", "application/grpc+proto", b""),
            Classified::GrpcSend
        ));
        assert!(matches!(
            classify("POST", "/lf.a2a.v1.A2AService/GetTask", "application/grpc", b""),
            Classified::Pass
        ));
    }

    #[test]
    fn error_shapes() {
        let r = error_response(&Wire::Rpc(json!("x")), Fail::ApprovalRejected, "no");
        assert_eq!(r.status_code(), 200);
        let r = error_response(&Wire::Http, Fail::ApprovalRejected, "no");
        assert_eq!(r.status_code(), 403);
    }
}
