// Copyright 2026 Salesforce, Inc. All rights reserved.

//! Validated runtime settings derived from the generated `Config`.
//!
//! Services and scripts (non-`Clone`-friendly PDK handles) stay in `lib.rs`; this module only
//! carries plain data so it can be unit tested without a gateway.

use crate::generated::config::Config;
use crate::judge::{self, JudgeSettings, Provider, Question};
use crate::rules::{self, CompiledRule, Severity};

pub const MIN_APPROVAL_TTL_SECS: u64 = 30;
/// Longest caller-facing status text accepted from configuration.
pub const MAX_CALLER_TEXT_CHARS: usize = 1024;
pub const DEFAULT_PENDING_TEXT: &str = "Human approval required before this request can proceed. Poll GetTask with this task id; once approved, resend the message with message.taskId set to this task id.";
pub const DEFAULT_APPROVED_TEXT: &str =
    "Approved. Resend the original message with message.taskId set to this task id to proceed.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Rules,
    LlmJudge,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeoutAction {
    Deny,
    Allow,
}

#[derive(Clone, Debug)]
pub struct ApprovalSettings {
    /// Approval-channel path, used only when an `approvalChannel` is configured.
    pub path: String,
    pub timeout_ms: u64,
    pub ttl_secs: u64,
    pub include_request: bool,
    pub timeout_action: TimeoutAction,
    /// Client ids (or principals) allowed to decide gate tasks. Never empty.
    pub approvers: Vec<String>,
    /// Caller-facing status text while a request is held. Never empty.
    pub pending_text: String,
    /// Caller-facing status text once a held request is approved. Never empty.
    pub approved_text: String,
}

#[derive(Clone, Debug)]
pub struct StorageSettings {
    pub remote: bool,
    pub name: String,
    pub encrypt: bool,
}

#[derive(Debug)]
pub struct Settings {
    pub mode: Mode,
    pub rules: Vec<CompiledRule>,
    pub judge: Option<JudgeSettings>,
    pub approval: ApprovalSettings,
    pub storage: StorageSettings,
    pub audit_path: String,
    pub audit_timeout_ms: u64,
    pub principal_header: String,
    pub max_request_bytes: usize,
}

fn norm_path(p: &str, default: &str) -> String {
    let p = p.trim();
    if p.is_empty() {
        return default.to_string();
    }
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{}", p)
    }
}

fn positive(v: Option<i64>, default: u64, min: u64) -> u64 {
    match v {
        Some(n) if n > 0 => (n as u64).max(min),
        _ => default,
    }
}

impl Settings {
    pub fn from_config(c: &Config) -> Result<Settings, String> {
        let mode = match c.mode.as_deref().unwrap_or("rules") {
            "rules" => Mode::Rules,
            "llm-judge" => Mode::LlmJudge,
            "both" => Mode::Both,
            other => return Err(format!("unknown mode '{}'", other)),
        };

        let compiled = rules::compile(c.rules.as_deref().unwrap_or(&[]))?;
        if mode == Mode::Rules && compiled.is_empty() {
            return Err("mode 'rules' needs at least one rule".into());
        }

        let judge = match (mode, &c.judge) {
            (Mode::Rules, _) => None,
            (_, None) => return Err("mode requires a 'judge' configuration".into()),
            (_, Some(j)) => Some(Self::judge_settings(j)?),
        };

        let approvers: Vec<String> = c
            .approvers
            .iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        if approvers.is_empty() {
            return Err("approvers must list at least one client id or principal".into());
        }
        if let Some(ac) = &c.approval_channel {
            if ac.service.is_none() {
                return Err(
                    "approvalChannel.service is required when approvalChannel is set".into(),
                );
            }
        }
        let timeout_action = match c.timeout_action.as_deref().unwrap_or("deny") {
            "deny" => TimeoutAction::Deny,
            "allow" => TimeoutAction::Allow,
            other => return Err(format!("unknown timeoutAction '{}'", other)),
        };
        let channel = c.approval_channel.as_ref();
        let caller_text = |v: &Option<String>, default: &str| -> Result<String, String> {
            let text = v.as_deref().map(str::trim).unwrap_or("");
            if text.is_empty() {
                return Ok(default.to_string());
            }
            if text.chars().count() > MAX_CALLER_TEXT_CHARS {
                return Err(format!(
                    "caller text must be at most {} characters",
                    MAX_CALLER_TEXT_CHARS
                ));
            }
            Ok(text.to_string())
        };
        let approval = ApprovalSettings {
            pending_text: caller_text(&c.pending_message, DEFAULT_PENDING_TEXT)?,
            approved_text: caller_text(&c.approved_message, DEFAULT_APPROVED_TEXT)?,
            path: norm_path(
                channel.and_then(|ac| ac.path.as_deref()).unwrap_or("/"),
                "/",
            ),
            timeout_ms: positive(channel.and_then(|ac| ac.timeout_ms), 5000, 1),
            ttl_secs: positive(c.approval_ttl_seconds, 3600, MIN_APPROVAL_TTL_SECS),
            include_request: c.include_request.unwrap_or(true),
            timeout_action,
            approvers,
        };

        let storage = match &c.storage {
            None => StorageSettings {
                remote: true,
                name: "a2a-hitl".into(),
                encrypt: false,
            },
            Some(s) => StorageSettings {
                remote: match s.mode.as_deref().unwrap_or("remote") {
                    "remote" => true,
                    "local" => false,
                    other => return Err(format!("unknown storage.mode '{}'", other)),
                },
                name: s
                    .name
                    .clone()
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| "a2a-hitl".into()),
                encrypt: s.encrypt_stored_body.unwrap_or(false),
            },
        };

        let (audit_path, audit_timeout_ms) = match &c.audit_sink {
            Some(a) => (
                norm_path(a.path.as_deref().unwrap_or("/"), "/"),
                positive(a.timeout_ms, 2000, 1),
            ),
            None => ("/".to_string(), 2000),
        };

        Ok(Settings {
            mode,
            rules: compiled,
            judge,
            approval,
            storage,
            audit_path,
            audit_timeout_ms,
            principal_header: c
                .principal_header
                .clone()
                .filter(|h| !h.trim().is_empty())
                .unwrap_or_else(|| "authorization".into())
                .to_ascii_lowercase(),
            max_request_bytes: positive(c.max_request_bytes, 262_144, 1024) as usize,
        })
    }

    fn judge_settings(j: &crate::generated::config::JudgeConfig) -> Result<JudgeSettings, String> {
        let provider = Provider::parse(j.provider.as_deref().unwrap_or("openai-decisions"))?;
        if j.service.is_none() {
            return Err("judge.service is required".into());
        }
        let model = match (&j.model, provider) {
            (Some(m), _) if !m.trim().is_empty() => m.trim().to_string(),
            (_, Provider::OpenAiDecisions) => "gpt-6-luna".to_string(),
            (_, Provider::GeminiDecisions) => "gemini-decision-2".to_string(),
            _ => return Err("judge.model is required for this provider".into()),
        };
        let fail_mode = match j.fail_mode.as_deref().unwrap_or("escalate") {
            "escalate" => Severity::Escalate,
            "block" => Severity::Block,
            "allow" => Severity::Allow,
            other => return Err(format!("unknown judge.failMode '{}'", other)),
        };

        let questions: Vec<Question> = match &j.questions {
            Some(qs) if !qs.is_empty() => {
                let mut out = Vec::new();
                for q in qs {
                    if q.name.trim().is_empty() || q.instructions.trim().is_empty() {
                        return Err("judge.questions entries need a name and instructions".into());
                    }
                    // Gemini Decisions keys answers by question id: [A-Za-z0-9_-]+, up to 64 chars.
                    if provider == Provider::GeminiDecisions
                        && (q.name.len() > 64
                            || !q
                                .name
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                    {
                        return Err(format!(
                            "question '{}': gemini-decisions names must match [A-Za-z0-9_-]+ (max 64 chars)",
                            q.name
                        ));
                    }
                    let escalate_at = q.escalate_at.unwrap_or(0.5);
                    if !(0.0..=1.0).contains(&escalate_at) {
                        return Err(format!(
                            "question '{}': escalateAt must be within 0..1",
                            q.name
                        ));
                    }
                    if let Some(b) = q.block_at {
                        if !(0.0..=1.0).contains(&b) || b < escalate_at {
                            return Err(format!(
                                "question '{}': blockAt must be within escalateAt..1",
                                q.name
                            ));
                        }
                    }
                    out.push(Question {
                        name: q.name.clone(),
                        instructions: q.instructions.clone(),
                        escalate_at,
                        block_at: q.block_at,
                    });
                }
                out
            }
            _ => judge::default_questions(),
        };

        let prompt = j.prompt.as_ref();
        let prefix = prompt
            .and_then(|p| p.prefix.clone())
            .unwrap_or_else(|| judge::DEFAULT_PREFIX.to_string());
        let default_instr = if provider.is_decisions() {
            judge::DEFAULT_DECISIONS_INSTRUCTIONS
        } else {
            judge::DEFAULT_CHAT_INSTRUCTIONS
        };
        let instructions = prompt
            .and_then(|p| p.instructions.clone())
            .unwrap_or_else(|| default_instr.to_string());
        let suffix = prompt.and_then(|p| p.suffix.clone()).unwrap_or_default();
        for (label, t) in [
            ("prefix", &prefix),
            ("instructions", &instructions),
            ("suffix", &suffix),
        ] {
            judge::validate_template(t).map_err(|e| format!("judge.prompt.{}: {}", label, e))?;
        }

        let path = match j.path.as_deref().map(str::trim) {
            Some(p) if !p.is_empty() => norm_path(p, "/"),
            _ => provider.default_path(&model),
        };

        Ok(JudgeSettings {
            provider,
            path,
            model,
            api_key: j.api_key.clone().filter(|k| !k.is_empty()),
            timeout_ms: positive(j.timeout_ms, 5000, 1),
            fail_mode,
            questions,
            prefix,
            instructions,
            suffix,
            max_input_bytes: positive(prompt.and_then(|p| p.max_input_bytes), 16384, 256) as usize,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Config validation (empty rules, short secret, ...) is covered end to end by the pdk-unit
    // tests in tests.rs, since `Service` fields can only be built by the gateway.
    #[test]
    fn path_normalisation() {
        assert_eq!(norm_path("", "/x"), "/x");
        assert_eq!(norm_path("abc", "/x"), "/abc");
        assert_eq!(norm_path("/abc", "/x"), "/abc");
    }

    #[test]
    fn positive_clamps() {
        assert_eq!(positive(None, 10, 1), 10);
        assert_eq!(positive(Some(-4), 10, 1), 10);
        assert_eq!(positive(Some(5), 10, 30), 30);
        assert_eq!(positive(Some(500), 10, 30), 500);
    }
}
