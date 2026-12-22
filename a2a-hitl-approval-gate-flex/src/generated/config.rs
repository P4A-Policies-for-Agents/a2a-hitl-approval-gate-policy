use serde::Deserialize;
#[derive(Deserialize, Clone, Debug)]
pub struct ApprovalChannelConfig {
    #[serde(alias = "path")]
    pub path: Option<String>,
    #[serde(
        alias = "service",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub service: Option<pdk::hl::Service>,
    #[serde(alias = "timeoutMs")]
    pub timeout_ms: Option<i64>,
}
#[derive(Deserialize, Clone, Debug)]
pub struct AuditSinkConfig {
    #[serde(alias = "path")]
    pub path: Option<String>,
    #[serde(
        alias = "service",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub service: Option<pdk::hl::Service>,
    #[serde(alias = "timeoutMs")]
    pub timeout_ms: Option<i64>,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Prompt1Config {
    #[serde(alias = "inputSelector", default, deserialize_with = "de_input_selector_0")]
    pub input_selector: Option<pdk::script::Script>,
    #[serde(alias = "instructions")]
    pub instructions: Option<String>,
    #[serde(alias = "maxInputBytes")]
    pub max_input_bytes: Option<i64>,
    #[serde(alias = "prefix")]
    pub prefix: Option<String>,
    #[serde(alias = "suffix")]
    pub suffix: Option<String>,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Questions0Config {
    #[serde(alias = "blockAt")]
    pub block_at: Option<f64>,
    #[serde(alias = "escalateAt")]
    pub escalate_at: Option<f64>,
    #[serde(alias = "instructions")]
    pub instructions: String,
    #[serde(alias = "name")]
    pub name: String,
}
#[derive(Deserialize, Clone, Debug)]
pub struct JudgeConfig {
    #[serde(alias = "apiKey")]
    pub api_key: Option<String>,
    #[serde(alias = "failMode")]
    pub fail_mode: Option<String>,
    #[serde(alias = "model")]
    pub model: Option<String>,
    #[serde(alias = "path")]
    pub path: Option<String>,
    #[serde(alias = "prompt")]
    pub prompt: Option<Prompt1Config>,
    #[serde(alias = "provider")]
    pub provider: Option<String>,
    #[serde(alias = "questions")]
    pub questions: Option<Vec<Questions0Config>>,
    #[serde(
        alias = "service",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub service: Option<pdk::hl::Service>,
    #[serde(alias = "timeoutMs")]
    pub timeout_ms: Option<i64>,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Rules0Config {
    #[serde(alias = "name")]
    pub name: String,
    #[serde(alias = "path")]
    pub path: Option<String>,
    #[serde(alias = "pattern")]
    pub pattern: Option<String>,
    #[serde(alias = "verdict")]
    pub verdict: String,
}
#[derive(Deserialize, Clone, Debug)]
pub struct StorageConfig {
    #[serde(alias = "encryptStoredBody")]
    pub encrypt_stored_body: Option<bool>,
    #[serde(alias = "mode")]
    pub mode: Option<String>,
    #[serde(alias = "name")]
    pub name: Option<String>,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(alias = "approvalChannel")]
    pub approval_channel: Option<ApprovalChannelConfig>,
    #[serde(alias = "approvalTtlSeconds")]
    pub approval_ttl_seconds: Option<i64>,
    #[serde(alias = "approvedMessage")]
    pub approved_message: Option<String>,
    #[serde(alias = "approvers")]
    pub approvers: Vec<String>,
    #[serde(alias = "auditSink")]
    pub audit_sink: Option<AuditSinkConfig>,
    #[serde(alias = "includeRequest")]
    pub include_request: Option<bool>,
    #[serde(alias = "judge")]
    pub judge: Option<JudgeConfig>,
    #[serde(alias = "maxRequestBytes")]
    pub max_request_bytes: Option<i64>,
    #[serde(alias = "mode")]
    pub mode: Option<String>,
    #[serde(alias = "pendingMessage")]
    pub pending_message: Option<String>,
    #[serde(alias = "principalHeader")]
    pub principal_header: Option<String>,
    #[serde(alias = "rules")]
    pub rules: Option<Vec<Rules0Config>>,
    #[serde(alias = "storage")]
    pub storage: Option<StorageConfig>,
    #[serde(alias = "timeoutAction")]
    pub timeout_action: Option<String>,
}
#[pdk::hl::entrypoint_flex]
fn init(abi: &dyn pdk::flex_abi::api::FlexAbi) -> Result<(), anyhow::Error> {
    let config: Config = serde_json::from_slice(abi.get_configuration())
        .map_err(|err| {
            anyhow::anyhow!(
                "Failed to parse configuration '{}'. Cause: {}",
                String::from_utf8_lossy(abi.get_configuration()), err
            )
        })?;
    if config.approval_channel.is_some() {
        let current = config.approval_channel.clone().unwrap();
        if current.service.is_some() {
            let service = current.service.unwrap();
            abi.service_create(service)?;
        }
    }
    if config.audit_sink.is_some() {
        let current = config.audit_sink.clone().unwrap();
        if current.service.is_some() {
            let service = current.service.unwrap();
            abi.service_create(service)?;
        }
    }
    if config.judge.is_some() {
        let current = config.judge.clone().unwrap();
        if current.service.is_some() {
            let service = current.service.unwrap();
            abi.service_create(service)?;
        }
    }
    abi.setup()?;
    Ok(())
}
fn de_input_selector_0<'de, D>(
    deserializer: D,
) -> Result<Option<pdk::script::Script>, D::Error>
where
    D: serde::de::Deserializer<'de>,
{
    let exp: Option<pdk::script::Expression> = serde::de::Deserialize::deserialize(
        deserializer,
    )?;
    exp.map(|exp| {
            pdk::script::ScriptingEngine::script(&exp)
                .input(pdk::script::Input::Payload(pdk::script::Format::Json))
                .compile()
                .map_err(serde::de::Error::custom)
        })
        .transpose()
}
