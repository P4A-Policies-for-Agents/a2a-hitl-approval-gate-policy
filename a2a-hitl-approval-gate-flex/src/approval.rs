// Copyright 2026 Salesforce, Inc. All rights reserved.

//! Approval plumbing: decision parsing, the approver's preview, the optional notification
//! payload, and audit events.
//!
//! Decisions travel in-band as A2A messages (see `a2a::message_decision`). Pure functions only;
//! the HTTP calls are made from `filter.rs`.

use crate::time::unix_secs_to_iso;
use serde_json::{json, Value};

/// An approver's decision on a gate task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
}

impl Decision {
    /// Parse the `decision` member of an approver's data part.
    pub fn parse(v: &Value) -> Option<Decision> {
        match v.as_str()? {
            "approve" => Some(Decision::Approve),
            "reject" => Some(Decision::Reject),
            _ => None,
        }
    }
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Request preview size, shared by the approver's task metadata and the notification.
pub const PREVIEW_BYTES: usize = 4096;

/// Metadata attached to the gate task for approvers only: why it was held and what it contains.
pub fn approver_preview(
    op: &str,
    transport: &str,
    reason: &str,
    matched: &[String],
    request: Option<&[u8]>,
) -> Value {
    let mut m = json!({
        "method": op,
        "transport": transport,
        "reason": reason,
        "matchedRules": matched,
    });
    if let Some(req) = request {
        let text = String::from_utf8_lossy(req);
        m["request"] = Value::String(truncate(&text, PREVIEW_BYTES));
        m["requestTruncated"] = Value::Bool(text.len() > PREVIEW_BYTES);
    }
    m
}

/// Optional out-of-band notification to the configured `approvalChannel`. Not part of A2A: the
/// approver can also be told the gate task id by the caller and decide with an A2A message.
pub struct Notice<'a> {
    pub approval_id: &'a str,
    pub context_id: &'a str,
    pub principal: &'a str,
    pub method: &'a str,
    pub transport: &'a str,
    pub reason: &'a str,
    pub matched: &'a [String],
    pub judge_reasons: &'a [String],
    pub expires_at: u64,
    /// Raw request body; included (truncated) only when `include_request` is set.
    pub request: Option<&'a [u8]>,
}

pub fn notification_body(n: &Notice) -> Vec<u8> {
    let mut v = json!({
        "event": "approval_required",
        "approvalId": n.approval_id,
        "gateTaskId": n.approval_id,
        "contextId": n.context_id,
        "principal": n.principal,
        "method": n.method,
        "transport": n.transport,
        "reason": n.reason,
        "matchedRules": n.matched,
        "judgeReasons": n.judge_reasons,
        "expiresAt": unix_secs_to_iso(n.expires_at),
    });
    if let Some(req) = n.request {
        let text = String::from_utf8_lossy(req);
        v["request"] = Value::String(truncate(&text, PREVIEW_BYTES));
        v["requestTruncated"] = Value::Bool(text.len() > PREVIEW_BYTES);
    }
    serde_json::to_vec(&v).unwrap_or_default()
}

pub struct AuditEvent<'a> {
    pub event: &'a str,
    pub ts: u64,
    pub approval_id: Option<&'a str>,
    pub method: &'a str,
    pub transport: &'a str,
    pub principal: &'a str,
    pub matched: &'a [String],
    pub reasons: &'a [String],
    pub approver: Option<&'a str>,
}

pub fn audit_body(a: &AuditEvent) -> Vec<u8> {
    let v = json!({
        "event": a.event,
        "timestamp": unix_secs_to_iso(a.ts),
        "approvalId": a.approval_id,
        "method": a.method,
        "transport": a.transport,
        "principal": a.principal,
        "matchedRules": a.matched,
        "reasons": a.reasons,
        "approver": a.approver,
    });
    serde_json::to_vec(&v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_parses_only_the_two_verbs() {
        assert_eq!(Decision::parse(&json!("approve")), Some(Decision::Approve));
        assert_eq!(Decision::parse(&json!("reject")), Some(Decision::Reject));
        for bad in [json!("Approve"), json!("maybe"), json!(true), json!(null)] {
            assert_eq!(Decision::parse(&bad), None, "{bad}");
        }
    }

    #[test]
    fn notification_carries_gate_id_and_optional_preview() {
        let matched = vec!["delete-rule".to_string()];
        let n = Notice {
            approval_id: "hitl-1",
            context_id: "ctx",
            principal: "abc",
            method: "SendMessage",
            transport: "jsonrpc",
            reason: "rule matched",
            matched: &matched,
            judge_reasons: &[],
            expires_at: 1_700_000_000,
            request: Some(b"{\"hello\":\"world\"}"),
        };
        let v: Value = serde_json::from_slice(&notification_body(&n)).unwrap();
        assert!(v.get("callback").is_none());
        assert_eq!(v["gateTaskId"], "hitl-1");
        assert_eq!(v["request"], "{\"hello\":\"world\"}");
        assert_eq!(v["requestTruncated"], false);
        let n2 = Notice { request: None, ..n };
        let v: Value = serde_json::from_slice(&notification_body(&n2)).unwrap();
        assert!(v.get("request").is_none());
    }

    #[test]
    fn preview_is_truncated() {
        let big = vec![b'a'; 10_000];
        let n = Notice {
            approval_id: "h",
            context_id: "c",
            principal: "p",
            method: "m",
            transport: "t",
            reason: "r",
            matched: &[],
            judge_reasons: &[],
            expires_at: 0,
            request: Some(&big),
        };
        let v: Value = serde_json::from_slice(&notification_body(&n)).unwrap();
        assert_eq!(v["request"].as_str().unwrap().len(), PREVIEW_BYTES);
        assert_eq!(v["requestTruncated"], true);

        let p = approver_preview("SendMessage", "jsonrpc", "r", &[], Some(&big));
        assert_eq!(p["request"].as_str().unwrap().len(), PREVIEW_BYTES);
        assert_eq!(p["requestTruncated"], true);
        assert!(approver_preview("SendMessage", "http", "r", &[], None)
            .get("request")
            .is_none());
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("ééé", 3), "é");
        assert_eq!(truncate("abc", 10), "abc");
    }
}
