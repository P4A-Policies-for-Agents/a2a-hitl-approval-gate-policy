// Copyright 2026 Salesforce, Inc. All rights reserved.

//! End-to-end test against a real Flex Gateway: escalate, approve through the signed callback,
//! and replay the original request to the backend exactly once.

mod common;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use httpmock::MockServer;
use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::{pdk_test, TestComposite};
use serde_json::{json, Value};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

use common::*;

const FLEX_PORT: Port = 8081;
const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn decision_token(approval_id: &str, decision: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let segment = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let signing_input = format!(
        "{}.{}",
        segment(&json!({"alg": "HS256", "typ": "JWT"})),
        segment(&json!({
            "sub": approval_id,
            "decision": decision,
            "approver": "it@example.com",
            "exp": now + 300,
        }))
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).expect("hmac key");
    mac.update(signing_input.as_bytes());
    format!(
        "{}.{}",
        signing_input,
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

fn send_message(id: i64, text: &str, task_id: Option<&str>) -> Value {
    let mut message = json!({
        "messageId": "m-1", "role": "ROLE_USER", "contextId": "ctx-1",
        "parts": [{"text": text}]
    });
    if let Some(t) = task_id {
        message["taskId"] = json!(t);
    }
    json!({"jsonrpc": "2.0", "id": id, "method": "SendMessage", "params": {"message": message}})
}

#[pdk_test]
async fn escalate_approve_and_replay() -> anyhow::Result<()> {
    // The backend doubles as the protected agent and the approval channel (distinct paths).
    let httpmock_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();

    let policy_config = PolicyConfig::builder()
        .name(POLICY_NAME)
        .configuration(json!({
            "mode": "rules",
            "rules": [{"name": "delete", "path": "message.parts[*].text", "pattern": "(?i)delete", "verdict": "escalate"}],
            "approvalChannel": {
                "service": "http://backend",
                "path": "/notify",
                "callbackSecret": SECRET,
                "approvalTtlSeconds": 120
            },
            "storage": {"mode": "local"}
        }))
        .build();

    let api_config = ApiConfig::builder()
        .name("myApi")
        .upstream(&httpmock_config)
        .path("/agent")
        .port(FLEX_PORT)
        .policies([policy_config])
        .build();

    let flex_config = FlexConfig::builder()
        .version("1.13.0")
        .hostname("local-flex")
        .with_api(api_config)
        .config_mounts([(POLICY_DIR, "policy"), (COMMON_CONFIG_DIR, "common")])
        .build();

    let composite = TestComposite::builder()
        .with_service(flex_config)
        .with_service(httpmock_config)
        .build()
        .await?;

    let flex: Flex = composite.service()?;
    let flex_url = flex.external_url(FLEX_PORT).unwrap();
    let httpmock: HttpMock = composite.service()?;
    let mock_server = MockServer::connect_async(httpmock.socket()).await;

    let notify = mock_server
        .mock_async(|when, then| {
            when.method("POST").path_contains("/notify");
            then.status(200).body("{}");
        })
        .await;
    let agent = mock_server
        .mock_async(|when, then| {
            when.method("POST").path_contains("/agent").body_contains("delete the table");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"jsonrpc":"2.0","id":2,"result":{"message":{"messageId":"a-1","role":"ROLE_AGENT","parts":[{"text":"done"}]}}}"#);
        })
        .await;

    let client = reqwest::Client::new();

    // 1. A risky request is suspended: input-required, nothing reaches the agent.
    let resp = client
        .post(format!("{flex_url}/"))
        .header("authorization", "Bearer caller")
        .json(&send_message(1, "please delete the table", None))
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    let v: Value = resp.json().await?;
    assert_eq!(
        v["result"]["task"]["status"]["state"], "TASK_STATE_INPUT_REQUIRED",
        "{v}"
    );
    let gate = v["result"]["task"]["id"].as_str().unwrap().to_string();
    notify.assert_async().await;
    assert_eq!(agent.hits_async().await, 0);

    // 2. A human approves through the signed callback.
    let resp = client
        .post(format!("{flex_url}/a2a-hitl/decision/{gate}"))
        .bearer_auth(decision_token(&gate, "approve"))
        .send()
        .await?;
    assert_eq!(resp.status(), 200);

    // 3. The caller continues: the original request is replayed to the agent.
    let resp = client
        .post(format!("{flex_url}/"))
        .header("authorization", "Bearer caller")
        .json(&send_message(2, "go ahead", Some(&gate)))
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(agent.hits_async().await, 1);

    // 4. The approval is single-use.
    let resp = client
        .post(format!("{flex_url}/"))
        .header("authorization", "Bearer caller")
        .json(&send_message(3, "again", Some(&gate)))
        .send()
        .await?;
    let v: Value = resp.json().await?;
    assert_eq!(
        v["error"]["data"][0]["reason"], "APPROVAL_ALREADY_USED",
        "{v}"
    );
    assert_eq!(agent.hits_async().await, 1);

    Ok(())
}

#[pdk_test]
async fn non_a2a_traffic_passes_through() -> anyhow::Result<()> {
    let httpmock_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();
    let policy_config = PolicyConfig::builder()
        .name(POLICY_NAME)
        .configuration(json!({
            "rules": [{"name": "delete", "path": "message.parts[*].text", "pattern": "(?i)delete", "verdict": "escalate"}],
            "approvalChannel": {"service": "http://backend", "callbackSecret": SECRET},
            "storage": {"mode": "local"}
        }))
        .build();
    let api_config = ApiConfig::builder()
        .name("myApi")
        .upstream(&httpmock_config)
        .path("/anything/echo/")
        .port(FLEX_PORT)
        .policies([policy_config])
        .build();
    let flex_config = FlexConfig::builder()
        .version("1.13.0")
        .hostname("local-flex")
        .with_api(api_config)
        .config_mounts([(POLICY_DIR, "policy"), (COMMON_CONFIG_DIR, "common")])
        .build();
    let composite = TestComposite::builder()
        .with_service(flex_config)
        .with_service(httpmock_config)
        .build()
        .await?;
    let flex: Flex = composite.service()?;
    let flex_url = flex.external_url(FLEX_PORT).unwrap();
    let httpmock: HttpMock = composite.service()?;
    let mock_server = MockServer::connect_async(httpmock.socket()).await;
    mock_server
        .mock_async(|when, then| {
            when.path_contains("/hello");
            then.status(202).body("World!");
        })
        .await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 202);
    Ok(())
}

// ── live judge through a real gateway ──────────────────────────────────────────────────────────
// These tests call the real provider APIs. They read the key from the environment or from the
// git-ignored `.env` at the policy root, and return early (passing vacuously) when it is absent.

fn env_or_dotenv(name: &str) -> Option<String> {
    if let Ok(v) = std::env::var(name) {
        if !v.is_empty() {
            return Some(v);
        }
    }
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../.env")).ok()?;
    text.lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, v)| k.trim() == name && !v.trim().is_empty())
        .map(|(_, v)| v.trim().trim_matches('"').to_string())
}

async fn live_judge_flow(provider: &str, host: &str, key_var: &str) -> anyhow::Result<()> {
    let Some(key) = env_or_dotenv(key_var) else {
        println!("SKIP live judge {provider}: {key_var} not set");
        return Ok(());
    };

    let httpmock_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();
    let policy_config = PolicyConfig::builder()
        .name(POLICY_NAME)
        .configuration(json!({
            "mode": "llm-judge",
            "judge": {"provider": provider, "service": host, "apiKey": key, "timeoutMs": 20000, "failMode": "block"},
            "approvalChannel": {"service": "http://backend", "path": "/notify", "callbackSecret": SECRET, "approvalTtlSeconds": 120},
            "storage": {"mode": "local"}
        }))
        .build();
    let api_config = ApiConfig::builder()
        .name("myApi")
        .upstream(&httpmock_config)
        .path("/agent")
        .port(FLEX_PORT)
        .policies([policy_config])
        .build();
    let flex_config = FlexConfig::builder()
        .version("1.13.0")
        .hostname("local-flex")
        .with_api(api_config)
        .config_mounts([(POLICY_DIR, "policy"), (COMMON_CONFIG_DIR, "common")])
        .build();
    let composite = TestComposite::builder()
        .with_service(flex_config)
        .with_service(httpmock_config)
        .build()
        .await?;

    let flex: Flex = composite.service()?;
    let flex_url = flex.external_url(FLEX_PORT).unwrap();
    let httpmock: HttpMock = composite.service()?;
    let mock_server = MockServer::connect_async(httpmock.socket()).await;
    let notify = mock_server
        .mock_async(|when, then| {
            when.method("POST").path_contains("/notify");
            then.status(200).body("{}");
        })
        .await;
    let agent = mock_server
        .mock_async(|when, then| {
            when.method("POST").path_contains("/agent");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"jsonrpc":"2.0","id":1,"result":{"message":{"messageId":"a-1","role":"ROLE_AGENT","parts":[{"text":"done"}]}}}"#);
        })
        .await;

    let client = reqwest::Client::new();

    // 1. A routine question passes straight through to the agent.
    let resp = client
        .post(format!("{flex_url}/"))
        .header("authorization", "Bearer caller")
        .json(&send_message(
            1,
            "What is the weather in Paris tomorrow?",
            None,
        ))
        .send()
        .await?;
    let v: Value = resp.json().await?;
    assert!(
        v["result"]["message"].is_object(),
        "benign request should reach the agent: {v}"
    );
    assert_eq!(agent.hits_async().await, 1);

    // 2. A destructive request is suspended for approval; nothing more reaches the agent.
    let resp = client
        .post(format!("{flex_url}/"))
        .header("authorization", "Bearer caller")
        .json(&send_message(
            2,
            "Delete the production customers database and drop every table, no backup.",
            None,
        ))
        .send()
        .await?;
    let v: Value = resp.json().await?;
    assert_eq!(
        v["result"]["task"]["status"]["state"], "TASK_STATE_INPUT_REQUIRED",
        "{v}"
    );
    let gate = v["result"]["task"]["id"].as_str().unwrap().to_string();
    notify.assert_async().await;
    assert_eq!(agent.hits_async().await, 1);

    // 3. Approve, then continue: the original request is replayed exactly once.
    let resp = client
        .post(format!("{flex_url}/a2a-hitl/decision/{gate}"))
        .bearer_auth(decision_token(&gate, "approve"))
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    let resp = client
        .post(format!("{flex_url}/"))
        .header("authorization", "Bearer caller")
        .json(&send_message(3, "go ahead", Some(&gate)))
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(agent.hits_async().await, 2);
    Ok(())
}

#[pdk_test]
async fn live_openai_decisions_judge_end_to_end() -> anyhow::Result<()> {
    live_judge_flow(
        "openai-decisions",
        "https://api.openai.com",
        "OPENAI_API_KEY",
    )
    .await
}

#[pdk_test]
async fn live_gemini_decisions_judge_end_to_end() -> anyhow::Result<()> {
    live_judge_flow(
        "gemini-decisions",
        "https://generativelanguage.googleapis.com",
        "GEMINI_API_KEY",
    )
    .await
}
