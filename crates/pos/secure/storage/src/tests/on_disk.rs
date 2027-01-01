// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{tests::suite, OnDiskStorage};
use tempfile::TempDir;

#[test]
fn on_disk() {
    let dir = TempDir::new().unwrap();
    let mut storage = OnDiskStorage::new(dir.path().join("storage.json"));
    suite::execute_all_storage_tests(&mut storage);
}

#[test]
fn reopening_preserves_contents_and_recovery_never_creates_a_file() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("storage.json");
    let missing = OnDiskStorage::from_existing(path.clone());
    assert!(missing.sync_all().is_err());
    assert!(!path.exists());
    std::fs::write(&path, b"existing history").unwrap();
    OnDiskStorage::new(path.clone()).sync_all().unwrap();
    assert_eq!(std::fs::read(path).unwrap(), b"existing history");
}
