// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::Error;
use consensus_types::{common::Author, safety_data::SafetyData};
use diem_crypto::{
    hash::CryptoHash, PrivateKey, SigningKey, ValidCryptoMaterial,
};
use diem_global_constants::{
    CONSENSUS_KEY, EXECUTION_KEY, OWNER_ACCOUNT, SAFETY_DATA,
};
use diem_logger::prelude::*;
use diem_secure_storage::{CryptoStorage, KVStorage, OnDiskStorage};
use diem_types::validator_config::{
    ConsensusPrivateKey, ConsensusPublicKey, ConsensusSignature,
};
use serde::Serialize;
use std::{convert::TryFrom, fs, mem, path::Path};

// The handoff file can leave this machine. The operator's stop must stay here.
const SAVED_SUFFIX: &str = "json.save";
const STOPPED_SUFFIX: &str = "json.stopped";

/// Wraps `OnDiskStorage` with the safety-rules-specific schema
/// (`SAFETY_DATA`, `OWNER_ACCOUNT`) and a single-key in-memory cache over the
/// hot `SAFETY_DATA` read.
///
/// `cached_safety_data` is a local copy of the `SafetyData` entry. Every vote
/// reads it; caching at this layer keeps the per-vote path off of disk. On
/// writes, both the cache and the on-disk file are updated; on write error
/// the cache is invalidated so the next read goes back through to disk.
pub struct PersistentSafetyStorage {
    configured_author: Author,
    enable_cached_safety_data: bool,
    cached_safety_data: Option<SafetyData>,
    internal_store: OnDiskStorage,
    private_key: ConsensusPrivateKey,
}

impl PersistentSafetyStorage {
    /// Use this to instantiate a PersistentStorage for a new data store, one
    /// that has no SafetyRules values set.
    pub fn initialize(
        internal_store: OnDiskStorage, author: Author,
        private_key: ConsensusPrivateKey, enable_cached_safety_data: bool,
    ) -> Self {
        let mut storage = Self {
            configured_author: author,
            enable_cached_safety_data,
            cached_safety_data: None,
            internal_store,
            private_key,
        };
        // OnDiskStorage creates an empty file on open. Do not seed it with
        // new signing history while the original is away.
        if !storage.handoff_pending() {
            storage.cached_safety_data = Some(
                Self::initialize_(
                    &mut storage.internal_store,
                    SafetyData::new(1, 0, 0, None),
                    author,
                )
                .expect("Unable to initialize backend storage"),
            );
        }
        storage
    }

    pub(crate) fn handoff_pending(&self) -> bool {
        let path = self.internal_store.file_path();
        [STOPPED_SUFFIX, SAVED_SUFFIX].iter().any(|suffix| {
            path.with_extension(suffix).try_exists().unwrap_or(true)
        })
    }

    pub(crate) fn invalidate_cache(&mut self) {
        self.cached_safety_data = None;
    }

    pub(crate) fn sync_all(&self) -> Result<(), Error> {
        Ok(self.internal_store.sync_all()?)
    }

    pub(crate) fn begin_restore(&mut self) -> Result<OnDiskStorage, Error> {
        self.invalidate_cache();
        let current_path = self.internal_store.file_path();
        let saved = current_path.with_extension(SAVED_SUFFIX);
        let stopped = current_path.with_extension(STOPPED_SUFFIX);
        // After an interrupted install the marker holds the validated file.
        // An empty marker is never sufficient to resume voting.
        let staged = has_data(&stopped)?;
        if staged && saved.try_exists().map_err(io_error)? {
            return Err(Error::InternalError(
                "Voting restore already in progress".into(),
            ));
        }
        let source = if staged { &stopped } else { &saved };
        if !source.is_file() {
            return Err(Error::SecureStorageMissingDataError(
                "Missing saved voting state".into(),
            ));
        }
        let new_disk_storage = OnDiskStorage::from_existing(source.clone());
        let new_account: Author = new_disk_storage.get(OWNER_ACCOUNT)?.value;
        if new_account != self.configured_author {
            return Err(Error::SecureStorageUnexpectedError(
                "Saved voting state belongs to another validator".into(),
            ));
        }
        let restored = new_disk_storage.get::<SafetyData>(SAFETY_DATA)?.value;
        // A standby can already have signing history for this validator.
        // Check it before staging or advancing the incoming epoch.
        if has_data(current_path)? {
            self.author()?;
            let local =
                self.internal_store.get::<SafetyData>(SAFETY_DATA)?.value;
            if !preserves_history(&local, &restored) {
                return Err(Error::SecureStorageUnexpectedError(
                    "Saved voting state conflicts with local signing history"
                        .into(),
                ));
            }
        }
        // Keep the stop in place throughout epoch initialization. Either
        // rename failing leaves the handoff available for a retry.
        if !staged {
            fs::rename(&saved, &stopped).map_err(io_error)?;
        }
        self.cached_safety_data = Some(restored);
        Ok(mem::replace(
            &mut self.internal_store,
            OnDiskStorage::from_existing(stopped),
        ))
    }

    pub(crate) fn finish_restore(
        &mut self, current: OnDiskStorage, initialized: Result<(), Error>,
    ) -> Result<(), Error> {
        let staged = mem::replace(&mut self.internal_store, current);
        self.cached_safety_data = None;
        initialized?;
        // Install the initialized state and clear the stop atomically.
        let path = self.internal_store.file_path();
        fs::rename(staged.file_path(), path).map_err(io_error)?;
        Ok(self.internal_store.sync_parent()?)
    }

    pub(crate) fn save_for_handoff(&mut self) -> Result<(), Error> {
        self.invalidate_cache();
        let current_path = self.internal_store.file_path();
        let new_path = current_path.with_extension(SAVED_SUFFIX);
        fs::File::create_new(current_path.with_extension(STOPPED_SUFFIX))
            .and_then(|file| file.sync_all())
            .map_err(io_error)?;
        // Make the stop durable before the operator can move the export.
        self.internal_store.sync_parent()?;
        if new_path.try_exists().map_err(io_error)? {
            return Err(Error::InternalError(
                "Voting handoff already pending".into(),
            ));
        }
        fs::rename(current_path, new_path).map_err(io_error)?;
        Ok(self.internal_store.sync_parent()?)
    }

    fn initialize_(
        internal_store: &mut OnDiskStorage, safety_data: SafetyData,
        author: Author,
    ) -> Result<SafetyData, Error> {
        // Never overwrite signing history on an I/O or decoding error.
        match internal_store.get::<SafetyData>(SAFETY_DATA) {
            Ok(existing) => {
                diem_warn!("Attempted to re-initialize existing storage");
                return Ok(existing.value);
            }
            Err(diem_secure_storage::Error::KeyNotSet(_)) => {}
            Err(error) => return Err(error.into()),
        }

        internal_store.set(SAFETY_DATA, safety_data.clone())?;
        internal_store.set(OWNER_ACCOUNT, author)?;
        Ok(safety_data)
    }

    pub fn author(&self) -> Result<Author, Error> {
        let author = self.internal_store.get::<Author>(OWNER_ACCOUNT)?.value;
        if author != self.configured_author {
            return Err(Error::SecureStorageUnexpectedError(
                "Voting state belongs to another validator".into(),
            ));
        }
        Ok(author)
    }

    pub fn consensus_key_for_version(
        &self, version: ConsensusPublicKey,
    ) -> Result<ConsensusPrivateKey, Error> {
        if self.private_key.public_key() == version {
            let serialized: &[u8] = &(self.private_key.to_bytes());
            let cloned = ConsensusPrivateKey::try_from(serialized).unwrap();
            Ok(cloned)
        } else {
            Ok(self
                .internal_store
                .export_private_key_for_version(CONSENSUS_KEY, version)?)
        }
    }

    pub fn sign<T: Serialize + CryptoHash>(
        &self, key_name: String, key_version: ConsensusPublicKey, message: &T,
    ) -> Result<ConsensusSignature, Error> {
        if key_name == CONSENSUS_KEY || key_name == EXECUTION_KEY {
            Ok(self.private_key.sign(message))
        } else {
            Ok(self.internal_store.sign_using_version(
                &key_name,
                key_version,
                message,
            )?)
        }
    }

    pub fn safety_data(&mut self) -> Result<SafetyData, Error> {
        if !self.enable_cached_safety_data {
            return Ok(self.internal_store.get(SAFETY_DATA)?.value);
        }

        if let Some(cached_safety_data) = self.cached_safety_data.clone() {
            Ok(cached_safety_data)
        } else {
            let safety_data: SafetyData =
                self.internal_store.get(SAFETY_DATA).map(|v| v.value)?;
            self.cached_safety_data = Some(safety_data.clone());
            Ok(safety_data)
        }
    }

    pub fn set_safety_data(&mut self, data: SafetyData) -> Result<(), Error> {
        match self.internal_store.set(SAFETY_DATA, data.clone()) {
            Ok(_) => {
                self.cached_safety_data = Some(data);
                Ok(())
            }
            Err(error) => {
                self.cached_safety_data = None;
                Err(Error::SecureStorageUnexpectedError(error.to_string()))
            }
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn internal_store(&mut self) -> &mut OnDiskStorage {
        &mut self.internal_store
    }
}

fn has_data(path: &Path) -> Result<bool, Error> {
    match path.metadata() {
        Ok(meta) => Ok(meta.len() != 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_error(e)),
    }
}

fn preserves_history(local: &SafetyData, incoming: &SafetyData) -> bool {
    if incoming.epoch != local.epoch {
        return incoming.epoch > local.epoch;
    }
    // A timeout may advance last_voted_round without replacing last_vote.
    let preserves_vote = match (&local.last_vote, &incoming.last_vote) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(old), Some(new)) => {
            new.vote_data().proposed().round()
                > old.vote_data().proposed().round()
                || new == old
        }
    };
    preserves_vote
        && incoming.last_voted_round >= local.last_voted_round
        && incoming.last_proposed_round >= local.last_proposed_round
        && incoming.preferred_round >= local.preferred_round
}

fn io_error(error: std::io::Error) -> Error {
    Error::InternalError(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::test_storage;
    use diem_types::validator_signer::ValidatorSigner;

    #[test]
    fn reject_invalid_or_older_handoffs_before_replacing_local_history() {
        let signer = ValidatorSigner::from_int(0);
        let (_dir, mut storage) = test_storage(&signer);
        let path = storage.internal_store.file_path().clone();
        let mut saved = OnDiskStorage::new(path.with_extension(SAVED_SUFFIX));
        let mut local = SafetyData::new(3, 7, 4, None);
        local.last_proposed_round = 8;
        storage.set_safety_data(local.clone()).unwrap();
        saved
            .set(OWNER_ACCOUNT, ValidatorSigner::from_int(1).author())
            .unwrap();
        saved.set(SAFETY_DATA, local.clone()).unwrap();
        assert!(storage.begin_restore().is_err());
        saved.set(OWNER_ACCOUNT, signer.author()).unwrap();
        saved.set(SAFETY_DATA, "invalid").unwrap();
        assert!(storage.begin_restore().is_err());

        for (epoch, vote, preferred, proposal) in
            [(2, 10, 9, 11), (3, 6, 5, 9), (3, 8, 3, 9), (3, 8, 5, 7)]
        {
            let mut data = SafetyData::new(epoch, vote, preferred, None);
            data.last_proposed_round = proposal;
            saved.set(SAFETY_DATA, data).unwrap();
            assert!(storage.begin_restore().is_err());
        }
        assert_eq!(storage.safety_data().unwrap(), local);
        assert!(saved.file_path().is_file());
    }

    #[test]
    fn test() {
        let signer = ValidatorSigner::from_int(0);
        let (_dir, mut safety_storage) = test_storage(&signer);

        let safety_data = safety_storage.safety_data().unwrap();
        assert_eq!(safety_data.epoch, 1);
        assert_eq!(safety_data.last_voted_round, 0);
        assert_eq!(safety_data.preferred_round, 0);

        safety_storage
            .set_safety_data(SafetyData::new(9, 8, 1, None))
            .unwrap();

        let safety_data = safety_storage.safety_data().unwrap();
        assert_eq!(safety_data.epoch, 9);
        assert_eq!(safety_data.last_voted_round, 8);
        assert_eq!(safety_data.preferred_round, 1);
    }
}
