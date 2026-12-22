// Copyright 2026 Salesforce, Inc. All rights reserved.

//! End-to-end tests against a real Flex Gateway.
//!
//! A risky SendMessage is held as TASK_STATE_INPUT_REQUIRED, the approval channel is notified,
//! an unidentified approver is refused, and the held request never reaches the agent.
//!
//! Approving needs an approver identity set by an upstream authentication policy. This rig has
//! none, so the approval happy path (approve, single-use replay, reject, self-approval) is covered
//! by the pdk-unit tests in `src/tests.rs`, and by the live A2D run with an authentication policy
//! in front of the gate.

mod common;

use httpmock::MockServer;
use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::{pdk_test, TestComposite};
use serde_json::{json, Value};

use common::*;

const FLEX_PORT: Port = 8081;
/// A caller presenting a credential, but no upstream authentication policy in this rig sets an
/// approver identity for it, so it is refused as a non-approver.
const APPROVER: &str = "Bearer approver-token";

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

fn decision_message(gate: &str, decision: &str) -> Value {
    json!({
        "jsonrpc": "2.0", "id": 9, "method": "SendMessage",
        "params": {"message": {
            "messageId": "d-1", "role": "ROLE_USER", "contextId": "ctx-1",
            "taskId": gate, "parts": [{"data": {"decision": decision}}]
        }}
    })
}

fn rule_config() -> Value {
    json!({
        "mode": "rules",
        "rules": [{"name": "delete", "path": "message.parts[*].text", "pattern": "(?i)delete", "verdict": "escalate"}],
        "approvers": ["approver-1"],
        "approvalTtlSeconds": 120,
        "approvalChannel": {"service": "http://backend", "path": "/notify"},
        "storage": {"mode": "local"}
    })
}

#[pdk_test]
async fn escalate_is_held_and_unidentified_approver_is_refused() -> anyhow::Result<()> {
    // The backend doubles as the protected agent and the approval channel (distinct paths).
    let httpmock_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();

    let policy_config = PolicyConfig::builder()
        .name(POLICY_NAME)
        .configuration(rule_config())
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

    // 2. A decision without an upstream approver identity is refused (fail closed).
    let resp = client
        .post(format!("{flex_url}/"))
        .header("authorization", APPROVER)
        .json(&decision_message(&gate, "approve"))
        .send()
        .await?;
    let v: Value = resp.json().await?;
    assert_eq!(v["error"]["data"][0]["reason"], "NOT_AN_APPROVER", "{v}");

    // 3. The caller resumes: still held, and the agent has not been reached.
    let resp = client
        .post(format!("{flex_url}/"))
        .header("authorization", "Bearer caller")
        .json(&send_message(2, "go ahead", Some(&gate)))
        .send()
        .await?;
    let v: Value = resp.json().await?;
    assert_eq!(
        v["result"]["task"]["status"]["state"], "TASK_STATE_INPUT_REQUIRED",
        "{v}"
    );
    assert_eq!(agent.hits_async().await, 0);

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
        .configuration(rule_config())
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
            "approvers": ["approver-1"],
            "approvalTtlSeconds": 120,
            "approvalChannel": {"service": "http://backend", "path": "/notify"},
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

    // 3. An unidentified approver cannot release it.
    let resp = client
        .post(format!("{flex_url}/"))
        .header("authorization", APPROVER)
        .json(&decision_message(&gate, "approve"))
        .send()
        .await?;
    let v: Value = resp.json().await?;
    assert_eq!(v["error"]["data"][0]["reason"], "NOT_AN_APPROVER", "{v}");
    assert_eq!(agent.hits_async().await, 1);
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
