// Copyright 2026 Salesforce, Inc. All rights reserved.

//! Persistence of pending approvals (the "input-required" memory of the gate).
//!
//! One record per gate task, key `hitl:{gateId}`. Records are bincode-serialised by the PDK
//! DataStorage layer, so they use only fixed-shape types (no `serde_json::Value`, no
//! `skip_serializing_if`); the original request body is kept as raw bytes.
//!
//! Every state transition is a compare-and-swap with a bounded retry loop, which makes the
//! approve → consume step single-use even with several gateway replicas.

use pdk::data_storage::{DataStorage, DataStorageError, StoreMode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const CAS_RETRIES: usize = 5;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Approved,
    Rejected,
    Consumed,
    Expired,
    Canceled,
}

impl State {
    pub fn label(&self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Approved => "approved",
            State::Rejected => "rejected",
            State::Consumed => "consumed",
            State::Expired => "expired",
            State::Canceled => "canceled",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Record {
    /// Equals the gate task id (`hitl-<uuid>`).
    pub approval_id: String,
    pub context_id: String,
    /// SHA-256 hex of the principal header value (`anon` when absent).
    pub principal: String,
    /// Client id the upstream authentication policy set for the caller ("" when absent). Shown
    /// to approvers as `requesterClientId`.
    pub caller_client_id: String,
    /// A2A operation name of the stored request (`SendMessage` / `SendStreamingMessage`).
    pub op: String,
    /// True when the stored request arrived as JSON-RPC (false: HTTP+JSON).
    pub rpc: bool,
    /// Canonical request path (`a2a::normalize_path`, tenant prefix included) the request was
    /// escalated on; a continuation must arrive on the same route.
    pub path: String,
    /// Original request body, replayed on approved continuation.
    pub body: Vec<u8>,
    pub state: State,
    pub created_at: u64,
    pub expires_at: u64,
    pub reason: String,
    pub matched: Vec<String>,
    /// Approver label (client id, or `principal:<fingerprint>`) once decided.
    pub approver: String,
    pub decided_at: u64,
}

impl Record {
    /// State as seen at `now`: an undecided or undelivered approval past its deadline is Expired.
    pub fn effective_state(&self, now: u64) -> State {
        match self.state {
            State::Pending | State::Approved if now >= self.expires_at => State::Expired,
            s => s,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    /// Storage unavailable or returned an unexpected failure (callers fail closed).
    Unavailable(String),
    /// A record with that id already exists.
    Exists,
    /// CAS kept losing.
    Contended,
}

impl From<DataStorageError> for StoreError {
    fn from(e: DataStorageError) -> Self {
        match e {
            DataStorageError::CasMismatch => StoreError::Contended,
            other => StoreError::Unavailable(format!("{:?}", other)),
        }
    }
}

/// What an update closure decided.
pub enum Write {
    /// Persist the (mutated) record.
    Save,
    /// Leave the stored record alone.
    Skip,
}

pub enum Updated {
    /// Closure asked to save and the CAS succeeded.
    Saved(Record),
    /// Closure asked to skip; carries the record as observed.
    Unchanged(Record),
    NotFound,
}

pub fn key(approval_id: &str) -> String {
    format!("hitl:{}", approval_id)
}

pub fn principal_fingerprint(value: Option<&str>) -> String {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => "anon".to_string(),
        Some(v) => {
            let mut h = Sha256::new();
            h.update(v.as_bytes());
            h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
        }
    }
}

pub struct HitlStore<'a, S: DataStorage> {
    storage: &'a S,
}

impl<'a, S: DataStorage> HitlStore<'a, S> {
    pub fn new(storage: &'a S) -> Self {
        Self { storage }
    }

    pub async fn create(&self, record: &Record) -> Result<(), StoreError> {
        match self
            .storage
            .store(&key(&record.approval_id), &StoreMode::Absent, record)
            .await
        {
            Ok(()) => Ok(()),
            Err(DataStorageError::CasMismatch) => Err(StoreError::Exists),
            Err(e) => Err(e.into()),
        }
    }

    /// Read a record with lazy expiry applied to its `state`.
    pub async fn get(&self, approval_id: &str, now: u64) -> Result<Option<Record>, StoreError> {
        match self.storage.get::<Record>(&key(approval_id)).await? {
            None => Ok(None),
            Some((mut r, _)) => {
                r.state = r.effective_state(now);
                Ok(Some(r))
            }
        }
    }

    /// Read-modify-write with CAS retries. The closure sees the record with lazy expiry
    /// applied and returns whether to persist its mutation.
    pub async fn update<F>(
        &self,
        approval_id: &str,
        now: u64,
        mut f: F,
    ) -> Result<Updated, StoreError>
    where
        F: FnMut(&mut Record) -> Write,
    {
        let k = key(approval_id);
        for _ in 0..CAS_RETRIES {
            let (mut rec, version) = match self.storage.get::<Record>(&k).await? {
                None => return Ok(Updated::NotFound),
                Some(x) => x,
            };
            rec.state = rec.effective_state(now);
            match f(&mut rec) {
                Write::Skip => return Ok(Updated::Unchanged(rec)),
                Write::Save => match self.storage.store(&k, &StoreMode::Cas(version), &rec).await {
                    Ok(()) => return Ok(Updated::Saved(rec)),
                    Err(DataStorageError::CasMismatch) => continue,
                    Err(e) => return Err(e.into()),
                },
            }
        }
        Err(StoreError::Contended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FailingStorage, MockStorage};

    fn rec(id: &str, expires_at: u64) -> Record {
        Record {
            approval_id: id.into(),
            context_id: "ctx".into(),
            principal: principal_fingerprint(Some("Bearer abc")),
            caller_client_id: "caller-app".into(),
            op: "SendMessage".into(),
            rpc: true,
            path: "/".into(),
            body: b"{\"x\":1}".to_vec(),
            state: State::Pending,
            created_at: 100,
            expires_at,
            reason: "r".into(),
            matched: vec!["rule".into()],
            approver: String::new(),
            decided_at: 0,
        }
    }

    #[test]
    fn fingerprint_is_stable_and_hides_value() {
        let a = principal_fingerprint(Some("Bearer secret"));
        assert_eq!(a, principal_fingerprint(Some("Bearer secret")));
        assert_ne!(a, principal_fingerprint(Some("Bearer other")));
        assert!(!a.contains("secret"));
        assert_eq!(a.len(), 64);
        assert_eq!(principal_fingerprint(None), "anon");
        assert_eq!(principal_fingerprint(Some("  ")), "anon");
    }

    #[test]
    fn record_roundtrips_through_json() {
        let r = rec("hitl-1", 200);
        let bytes = serde_json::to_vec(&r).unwrap();
        let back: Record = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(r, back);
    }

    #[tokio::test]
    async fn create_get_and_duplicate() {
        let s = MockStorage::new();
        let st = HitlStore::new(&s);
        st.create(&rec("hitl-1", 200)).await.unwrap();
        assert_eq!(
            st.create(&rec("hitl-1", 200)).await,
            Err(StoreError::Exists)
        );
        let got = st.get("hitl-1", 150).await.unwrap().unwrap();
        assert_eq!(got.state, State::Pending);
        assert!(st.get("nope", 150).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn lazy_expiry_applies_to_pending_and_approved_only() {
        let s = MockStorage::new();
        let st = HitlStore::new(&s);
        st.create(&rec("hitl-1", 200)).await.unwrap();
        assert_eq!(
            st.get("hitl-1", 200).await.unwrap().unwrap().state,
            State::Expired
        );
        let mut r = rec("hitl-2", 200);
        r.state = State::Consumed;
        st.create(&r).await.unwrap();
        assert_eq!(
            st.get("hitl-2", 999).await.unwrap().unwrap().state,
            State::Consumed
        );
    }

    #[tokio::test]
    async fn update_saves_skips_and_reports_missing() {
        let s = MockStorage::new();
        let st = HitlStore::new(&s);
        st.create(&rec("hitl-1", 200)).await.unwrap();
        match st
            .update("hitl-1", 150, |r| {
                r.state = State::Approved;
                Write::Save
            })
            .await
            .unwrap()
        {
            Updated::Saved(r) => assert_eq!(r.state, State::Approved),
            _ => panic!("expected save"),
        }
        match st.update("hitl-1", 150, |_| Write::Skip).await.unwrap() {
            Updated::Unchanged(r) => assert_eq!(r.state, State::Approved),
            _ => panic!("expected unchanged"),
        }
        assert!(matches!(
            st.update("zzz", 150, |_| Write::Save).await.unwrap(),
            Updated::NotFound
        ));
    }

    #[tokio::test]
    async fn consume_is_single_use() {
        let s = MockStorage::new();
        let st = HitlStore::new(&s);
        let mut r = rec("hitl-1", 200);
        r.state = State::Approved;
        st.create(&r).await.unwrap();
        let consume = |r: &mut Record| {
            if r.state == State::Approved {
                r.state = State::Consumed;
                Write::Save
            } else {
                Write::Skip
            }
        };
        assert!(matches!(
            st.update("hitl-1", 150, consume).await.unwrap(),
            Updated::Saved(_)
        ));
        assert!(matches!(
            st.update("hitl-1", 150, consume).await.unwrap(),
            Updated::Unchanged(_)
        ));
    }

    #[tokio::test]
    async fn cas_retries_through_a_racing_writer() {
        let s = MockStorage::new();
        s.bump_version_on_next_get("hitl:hitl-1");
        let st = HitlStore::new(&s);
        st.create(&rec("hitl-1", 200)).await.unwrap();
        let mut calls = 0;
        let out = st
            .update("hitl-1", 150, |r| {
                calls += 1;
                r.state = State::Approved;
                Write::Save
            })
            .await
            .unwrap();
        assert!(matches!(out, Updated::Saved(_)));
        assert_eq!(calls, 2);
    }

    #[tokio::test]
    async fn storage_failures_surface_as_unavailable() {
        let s = FailingStorage;
        let st = HitlStore::new(&s);
        assert!(matches!(
            st.create(&rec("a", 1)).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            st.get("a", 1).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            st.update("a", 1, |_| Write::Save).await,
            Err(StoreError::Unavailable(_))
        ));
    }
}
