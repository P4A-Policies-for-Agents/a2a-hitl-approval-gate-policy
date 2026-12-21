// Copyright 2026 Salesforce, Inc. All rights reserved.

//! Approval plumbing: callback token verification, approval notification payload, audit events.
//!
//! Pure functions only; the HTTP calls are made from `lib.rs`.

use crate::time::unix_secs_to_iso;
use pdk::jwt::model::{SigningAlgorithm, SigningKeyLength};
use pdk::jwt::SignatureValidator;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub decision: Decision,
    pub approver: String,
}

/// Verify the callback bearer token: HS256 signature, `sub` equals the approval id, a valid
/// `decision` claim, and an explicit unexpired `exp` (tokens without `exp` are refused so a
/// leaked token cannot be replayed forever).
pub fn verify_callback(
    secret: &str,
    authorization: Option<&str>,
    approval_id: &str,
    now: u64,
) -> Result<Verified, String> {
    let header = authorization.ok_or("missing Authorization header")?.trim();
    let token = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .ok_or("Authorization must be a Bearer token")?
        .trim();
    if token.is_empty() {
        return Err("empty bearer token".into());
    }
    let validator = SignatureValidator::new(SigningAlgorithm::Hmac, SigningKeyLength::Len256, secret.to_string())
        .map_err(|e| format!("callback verifier unavailable: {:?}", e))?;
    let claims = validator.validate(token.to_string()).map_err(|e| format!("invalid token: {:?}", e))?;

    let exp = claims.expiration().ok_or("token has no exp")?;
    if exp.timestamp() <= now as i64 {
        return Err("token expired".into());
    }
    if claims.subject().as_deref() != Some(approval_id) {
        return Err("token subject does not match approval id".into());
    }
    let decision = match claims.get_claim::<String>("decision").as_deref() {
        Some("approve") => Decision::Approve,
        Some("reject") => Decision::Reject,
        _ => return Err("token decision must be 'approve' or 'reject'".into()),
    };
    let approver = claims.get_claim::<String>("approver").unwrap_or_default();
    Ok(Verified { decision, approver: truncate(&approver, 200) })
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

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
    pub callback_path: &'a str,
    /// Raw request body; included (truncated) only when `include_request` is set.
    pub request: Option<&'a [u8]>,
}

const PREVIEW_BYTES: usize = 4096;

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
        "callback": { "method": "POST", "path": format!("{}/{}", n.callback_path, n.approval_id) },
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
pub mod tests {
    use super::*;
    use pdk::jwt::model::JWTClaims;
    use pdk::jwt::JwtGenerator;
    use std::collections::HashMap;

    pub const SECRET: &str = "0123456789abcdef0123456789abcdef";

    pub fn mint(secret: &str, sub: &str, decision: &str, exp: Option<i64>) -> String {
        let mut claims: HashMap<String, Value> = HashMap::new();
        claims.insert("sub".into(), json!(sub));
        claims.insert("decision".into(), json!(decision));
        claims.insert("approver".into(), json!("alice@example.com"));
        let exp = exp.and_then(|e| chrono::DateTime::from_timestamp(e, 0));
        let jwt = JWTClaims::new(exp, None, None, claims, HashMap::new()).expect("claims");
        JwtGenerator::new(SigningAlgorithm::Hmac, SigningKeyLength::Len256, secret)
            .expect("generator")
            .jwt(jwt)
            .expect("jwt")
    }

    fn bearer(t: &str) -> String {
        format!("Bearer {}", t)
    }

    #[test]
    fn valid_token_is_accepted() {
        let t = mint(SECRET, "hitl-1", "approve", Some(2_000));
        let v = verify_callback(SECRET, Some(&bearer(&t)), "hitl-1", 1_000).unwrap();
        assert_eq!(v, Verified { decision: Decision::Approve, approver: "alice@example.com".into() });
        let t = mint(SECRET, "hitl-1", "reject", Some(2_000));
        assert_eq!(
            verify_callback(SECRET, Some(&bearer(&t)), "hitl-1", 1_000).unwrap().decision,
            Decision::Reject
        );
    }

    #[test]
    fn bad_tokens_are_refused() {
        let good = mint(SECRET, "hitl-1", "approve", Some(2_000));
        assert!(verify_callback(SECRET, None, "hitl-1", 1_000).is_err());
        assert!(verify_callback(SECRET, Some(&good), "hitl-1", 1_000).is_err()); // not Bearer
        assert!(verify_callback(SECRET, Some(&bearer(&good)), "hitl-2", 1_000).is_err()); // wrong sub
        assert!(verify_callback(SECRET, Some(&bearer(&good)), "hitl-1", 3_000).is_err()); // expired
        let other = mint("ffffffffffffffffffffffffffffffff", "hitl-1", "approve", Some(2_000));
        assert!(verify_callback(SECRET, Some(&bearer(&other)), "hitl-1", 1_000).is_err()); // wrong key
        let noexp = mint(SECRET, "hitl-1", "approve", None);
        assert!(verify_callback(SECRET, Some(&bearer(&noexp)), "hitl-1", 1_000).is_err());
        let baddec = mint(SECRET, "hitl-1", "maybe", Some(2_000));
        assert!(verify_callback(SECRET, Some(&bearer(&baddec)), "hitl-1", 1_000).is_err());
        assert!(verify_callback(SECRET, Some("Bearer not.a.jwt"), "hitl-1", 1_000).is_err());
    }

    #[test]
    fn notification_contains_callback_and_optional_preview() {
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
            callback_path: "/a2a-hitl/decision",
            request: Some(b"{\"hello\":\"world\"}"),
        };
        let v: Value = serde_json::from_slice(&notification_body(&n)).unwrap();
        assert_eq!(v["callback"]["path"], "/a2a-hitl/decision/hitl-1");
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
            callback_path: "/cb",
            request: Some(&big),
        };
        let v: Value = serde_json::from_slice(&notification_body(&n)).unwrap();
        assert_eq!(v["request"].as_str().unwrap().len(), PREVIEW_BYTES);
        assert_eq!(v["requestTruncated"], true);
    }
}
