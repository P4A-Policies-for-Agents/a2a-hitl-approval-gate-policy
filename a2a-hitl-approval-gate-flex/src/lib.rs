// Copyright 2026 Salesforce, Inc. All rights reserved.

//! A2A Human-in-the-Loop approval gate (A2A v1.0 only).
//!
//! Classifies A2A `SendMessage` / `SendStreamingMessage` requests (rules and/or an LLM judge),
//! lets safe ones through, blocks clearly bad ones, and parks risky ones as an input-required
//! gate task. An approver on the configured `approvers` list decides by sending an A2A message
//! that names the gate task and carries a decision; the caller then resumes on the same task.
//! Only A2A v1.0 is defined here: nothing outside A2A (callbacks, tokens) is part of the gate.

mod a2a;
mod approval;
mod filter;
mod generated;
mod judge;
mod rules;
mod settings;
mod store;
mod time;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;

use anyhow::{anyhow, Result};
use pdk::data_storage::{DataStorage, DataStorageBuilder};
use pdk::hl::*;

use crate::generated::config::Config;
use crate::settings::Settings;

/// Extra lifetime a record keeps in storage beyond its approval window, so terminal states
/// (rejected / consumed / expired) remain answerable to polling clients.
const RETENTION_SECS: u64 = 86_400;

async fn run<S: DataStorage>(
    launcher: Launcher,
    config: &Config,
    settings: &Settings,
    storage: S,
) -> Result<()> {
    let filter = on_request(|rs, http_client, authentication| {
        filter::request_filter(rs, http_client, authentication, config, settings, &storage)
    });
    launcher.launch(filter).await?;
    Ok(())
}

#[entrypoint]
async fn configure(
    launcher: Launcher,
    Configuration(bytes): Configuration,
    store_builder: DataStorageBuilder,
) -> Result<()> {
    // Never echo the raw bytes: they carry the judge API key.
    let config: Config = serde_json::from_slice(&bytes)
        .map_err(|e| anyhow!("Failed to parse policy configuration: {}", e))?;
    let settings = Settings::from_config(&config)
        .map_err(|e| anyhow!("Invalid policy configuration: {}", e))?;

    let ttl_millis = ((settings.approval.ttl_secs + RETENTION_SECS).saturating_mul(1000))
        .min(u32::MAX as u64) as u32;
    if settings.storage.remote {
        let remote = store_builder
            .remote(settings.storage.name.clone(), ttl_millis)
            .encrypted(settings.storage.encrypt);
        run(launcher, &config, &settings, remote).await
    } else {
        let local = store_builder.local(settings.storage.name.clone());
        run(launcher, &config, &settings, local).await
    }
}
