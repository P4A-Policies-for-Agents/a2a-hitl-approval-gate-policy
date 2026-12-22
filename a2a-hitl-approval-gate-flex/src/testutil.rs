// Copyright 2026 Salesforce, Inc. All rights reserved.

//! In-memory `DataStorage` doubles for unit tests.

use pdk::data_storage::{DataStorage, DataStorageError, StoreMode};
use std::collections::HashMap;
use std::sync::Mutex;

pub struct MockStorage {
    data: Mutex<HashMap<String, (Vec<u8>, u64)>>,
    /// Keys whose version is bumped right after the next `get`, simulating a racing writer.
    race_on_get: Mutex<Vec<String>>,
}

impl MockStorage {
    pub fn new() -> Self {
        Self {
            data: Mutex::new(HashMap::new()),
            race_on_get: Mutex::new(Vec::new()),
        }
    }

    pub fn bump_version_on_next_get(&self, key: &str) {
        self.race_on_get
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(key.to_string());
    }
}

impl DataStorage for MockStorage {
    async fn get_keys(&self) -> Result<Vec<String>, DataStorageError> {
        Ok(self
            .data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .keys()
            .cloned()
            .collect())
    }

    async fn store<T: serde::Serialize>(
        &self,
        key: &str,
        mode: &StoreMode,
        item: &T,
    ) -> Result<(), DataStorageError> {
        let bytes =
            serde_json::to_vec(item).map_err(|e| DataStorageError::Unexpected(e.to_string()))?;
        let mut map = self
            .data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match mode {
            StoreMode::Always => {
                let v = map.get(key).map(|(_, v)| v + 1).unwrap_or(1);
                map.insert(key.to_string(), (bytes, v));
                Ok(())
            }
            StoreMode::Absent => {
                if map.contains_key(key) {
                    Err(DataStorageError::CasMismatch)
                } else {
                    map.insert(key.to_string(), (bytes, 1));
                    Ok(())
                }
            }
            StoreMode::Cas(expected) => {
                let expected: u64 = expected.parse().unwrap_or(0);
                match map.get(key) {
                    Some((_, v)) if *v == expected => {
                        map.insert(key.to_string(), (bytes, expected + 1));
                        Ok(())
                    }
                    _ => Err(DataStorageError::CasMismatch),
                }
            }
        }
    }

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<(T, String)>, DataStorageError> {
        let result = {
            let map = self
                .data
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match map.get(key) {
                Some((bytes, v)) => {
                    let item: T = serde_json::from_slice(bytes)
                        .map_err(|e| DataStorageError::Unexpected(e.to_string()))?;
                    Some((item, v.to_string()))
                }
                None => None,
            }
        };
        // Simulate a concurrent writer landing between our read and our CAS.
        let mut race = self
            .race_on_get
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if result.is_some() {
            if let Some(pos) = race.iter().position(|k| k == key) {
                race.remove(pos);
                if let Some(entry) = self
                    .data
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get_mut(key)
                {
                    entry.1 += 1;
                }
            }
        }
        Ok(result)
    }

    async fn delete(&self, key: &str) -> Result<(), DataStorageError> {
        self.data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(key);
        Ok(())
    }

    async fn delete_all(&self) -> Result<(), DataStorageError> {
        self.data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        Ok(())
    }
}

pub struct FailingStorage;

impl DataStorage for FailingStorage {
    async fn get_keys(&self) -> Result<Vec<String>, DataStorageError> {
        Err(DataStorageError::Unexpected("fail".into()))
    }
    async fn store<T: serde::Serialize>(
        &self,
        _k: &str,
        _m: &StoreMode,
        _i: &T,
    ) -> Result<(), DataStorageError> {
        Err(DataStorageError::Unexpected("fail".into()))
    }
    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        _k: &str,
    ) -> Result<Option<(T, String)>, DataStorageError> {
        Err(DataStorageError::Unexpected("fail".into()))
    }
    async fn delete(&self, _k: &str) -> Result<(), DataStorageError> {
        Err(DataStorageError::Unexpected("fail".into()))
    }
    async fn delete_all(&self) -> Result<(), DataStorageError> {
        Err(DataStorageError::Unexpected("fail".into()))
    }
}
