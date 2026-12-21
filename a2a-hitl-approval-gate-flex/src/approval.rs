// Copyright 2026 Salesforce, Inc. All rights reserved.

//! Approval plumbing: callback token verification, approval notification payload, audit events.
//!
//! Pure functions only; the HTTP calls are made from `lib.rs`.

use crate::time::unix_secs_to_iso;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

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
    let claims = verify_hs256(secret, token)?;

    let exp = claims
        .get("exp")
        .and_then(number_as_secs)
        .ok_or("token has no exp")?;
    if exp <= now as i64 {
        return Err("token expired".into());
    }
    if claims.get("sub").and_then(Value::as_str) != Some(approval_id) {
        return Err("token subject does not match approval id".into());
    }
    let decision = match claims.get("decision").and_then(Value::as_str) {
        Some("approve") => Decision::Approve,
        Some("reject") => Decision::Reject,
        _ => return Err("token decision must be 'approve' or 'reject'".into()),
    };
    let approver = claims
        .get("approver")
        .and_then(Value::as_str)
        .unwrap_or_default();
    Ok(Verified {
        decision,
        approver: truncate(approver, 200),
    })
}

/// A JWT NumericDate (integer or fractional seconds) as whole seconds.
fn number_as_secs(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| {
        v.as_f64()
            .filter(|f| f.is_finite())
            .map(|f| f.floor() as i64)
    })
}

/// Check a compact JWS: exactly three base64url segments, a header that declares `HS256`
/// (anything else, including `none`, is refused), and a signature that matches `secret` under a
/// constant-time comparison. Returns the claims object.
fn verify_hs256(secret: &str, token: &str) -> Result<Value, String> {
    let (Some((signing_input, signature)), true) =
        (token.rsplit_once('.'), token.matches('.').count() == 2)
    else {
        return Err("invalid token: not a compact JWT".into());
    };
    let (header, payload) = signing_input.split_once('.').unwrap_or_default();
    let decode = |segment: &str| {
        URL_SAFE_NO_PAD
            .decode(segment)
            .map_err(|_| "invalid token: bad encoding".to_string())
    };
    let header: Value = serde_json::from_slice(&decode(header)?)
        .map_err(|_| "invalid token: bad header".to_string())?;
    if header.get("alg").and_then(Value::as_str) != Some("HS256") {
        return Err("invalid token: alg must be HS256".into());
    }
    let signature = decode(signature)?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| "callback verifier unavailable".to_string())?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&signature)
        .map_err(|_| "invalid token: bad signature".to_string())?;
    let claims: Value = serde_json::from_slice(&decode(payload)?)
        .map_err(|_| "invalid token: bad claims".to_string())?;
    if !claims.is_object() {
        return Err("invalid token: claims must be an object".into());
    }
    Ok(claims)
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

    pub const SECRET: &str = "0123456789abcdef0123456789abcdef";

    /// Compact HS256 JWT with the given claims.
    pub fn mint_with(secret: &str, alg: &str, claims: Value) -> String {
        let seg = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        let signing_input = format!(
            "{}.{}",
            seg(&json!({"alg": alg, "typ": "JWT"})),
            seg(&claims)
        );
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(signing_input.as_bytes());
        format!(
            "{}.{}",
            signing_input,
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        )
    }

    pub fn mint(secret: &str, sub: &str, decision: &str, exp: Option<i64>) -> String {
        let mut claims = json!({"sub": sub, "decision": decision, "approver": "alice@example.com"});
        if let Some(exp) = exp {
            claims["exp"] = json!(exp);
        }
        mint_with(secret, "HS256", claims)
    }

    fn bearer(t: &str) -> String {
        format!("Bearer {}", t)
    }

    #[test]
    fn valid_token_is_accepted() {
        let t = mint(SECRET, "hitl-1", "approve", Some(2_000));
        let v = verify_callback(SECRET, Some(&bearer(&t)), "hitl-1", 1_000).unwrap();
        assert_eq!(
            v,
            Verified {
                decision: Decision::Approve,
                approver: "alice@example.com".into()
            }
        );
        let t = mint(SECRET, "hitl-1", "reject", Some(2_000));
        assert_eq!(
            verify_callback(SECRET, Some(&bearer(&t)), "hitl-1", 1_000)
                .unwrap()
                .decision,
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
        let other = mint(
            "ffffffffffffffffffffffffffffffff",
            "hitl-1",
            "approve",
            Some(2_000),
        );
        assert!(verify_callback(SECRET, Some(&bearer(&other)), "hitl-1", 1_000).is_err()); // wrong key
        let noexp = mint(SECRET, "hitl-1", "approve", None);
        assert!(verify_callback(SECRET, Some(&bearer(&noexp)), "hitl-1", 1_000).is_err());
        let baddec = mint(SECRET, "hitl-1", "maybe", Some(2_000));
        assert!(verify_callback(SECRET, Some(&bearer(&baddec)), "hitl-1", 1_000).is_err());
        assert!(verify_callback(SECRET, Some("Bearer not.a.jwt"), "hitl-1", 1_000).is_err());
        assert!(verify_callback(SECRET, Some("Bearer a.b.c.d"), "hitl-1", 1_000).is_err());
        assert!(verify_callback(SECRET, Some("Bearer a.b"), "hitl-1", 1_000).is_err());
    }

    #[test]
    fn only_hs256_is_accepted() {
        let claims = json!({"sub": "hitl-1", "decision": "approve", "exp": 2_000});
        for alg in ["none", "HS384", "HS512", "RS256", "hs256"] {
            let t = mint_with(SECRET, alg, claims.clone());
            assert!(
                verify_callback(SECRET, Some(&bearer(&t)), "hitl-1", 1_000).is_err(),
                "{alg}"
            );
        }
        // alg=none with an empty signature segment
        let unsigned = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        assert!(verify_callback(SECRET, Some(&bearer(&unsigned)), "hitl-1", 1_000).is_err());
        let ok = mint_with(SECRET, "HS256", claims);
        assert!(verify_callback(SECRET, Some(&bearer(&ok)), "hitl-1", 1_000).is_ok());
    }

    #[test]
    fn tampered_claims_are_refused() {
        let t = mint(SECRET, "hitl-1", "reject", Some(2_000));
        let forged = mint(SECRET, "hitl-1", "approve", Some(2_000));
        let (f_head, f_rest) = forged.split_once('.').unwrap();
        let f_payload = f_rest.split_once('.').unwrap().0;
        let sig = t.rsplit_once('.').unwrap().1;
        let spliced = format!("{f_head}.{f_payload}.{sig}");
        assert!(verify_callback(SECRET, Some(&bearer(&spliced)), "hitl-1", 1_000).is_err());
    }

    #[test]
    fn fractional_exp_is_floored() {
        let t = mint_with(
            SECRET,
            "HS256",
            json!({"sub": "hitl-1", "decision": "approve", "exp": 2000.9}),
        );
        assert!(verify_callback(SECRET, Some(&bearer(&t)), "hitl-1", 1_999).is_ok());
        assert!(verify_callback(SECRET, Some(&bearer(&t)), "hitl-1", 2_000).is_err());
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
