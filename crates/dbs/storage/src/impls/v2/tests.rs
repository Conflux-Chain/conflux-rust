// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{fs, path::PathBuf, sync::Arc};

use primitives::{EpochId, MerkleHash, StorageKey};

use super::delta_mpt::V2DeltaMpt;
use crate::{
    impls::state_manager::StateManager,
    state_manager::{StateIndex, StateManagerTrait},
    StorageConfiguration, StorageEngine,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "cfx_v2_test_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &std::path::Path { &self.0 }
}

impl Drop for TempDir {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn epoch_id_from_u64(n: u64) -> EpochId {
    let mut h = EpochId::zero();
    h.as_bytes_mut()[24..32].copy_from_slice(&n.to_be_bytes());
    h
}

fn addr_bytes(i: u64) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[0] = (i & 0x0f) as u8;
    b[1] = ((i >> 4) & 0xff) as u8;
    b[12..20].copy_from_slice(&i.to_be_bytes());
    b
}

fn slot_bytes(i: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..32].copy_from_slice(&i.to_be_bytes());
    b
}

fn make_manager(dir: &str, engine: StorageEngine, snapshot_epoch_count: u32, staged: bool) -> Arc<StateManager> {
    let mut conf = StorageConfiguration::new_default(dir, snapshot_epoch_count, snapshot_epoch_count as u64 * 10);
    conf.storage_engine = engine;
    conf.v2_staged_sync_window = staged;
    conf.delta_mpts_cache_size = 2_000_000;
    conf.delta_mpts_cache_start_size = 100_000;
    conf.delta_mpts_node_map_vec_size = 2_000_000;
    conf.delta_mpts_slab_idle_size = 100_000;
    Arc::new(StateManager::new(conf).expect("create state manager"))
}

#[test]
fn test_v2_delta_mpt_bit_exact_vs_v1() {
    let d1 = TempDir::new();
    let d2 = TempDir::new();
    let m1 = make_manager(d1.path().to_str().unwrap(), StorageEngine::V1, 200, false);
    let m2 = make_manager(d2.path().to_str().unwrap(), StorageEngine::V2, 200, false);

    let mut s1 = m1.get_state_for_genesis_write();
    let mut s2 = m2.get_state_for_genesis_write();

    // Insert 400 accounts + storage slots + updates + deletes.
    let addrs: Vec<[u8; 20]> = (0..100).map(addr_bytes).collect();
    for (i, a) in addrs.iter().enumerate() {
        let val = format!("acct-{}", i).into_bytes().into_boxed_slice();
        s1.set(StorageKey::AccountKey(a).with_native_space(), val.clone()).unwrap();
        s2.set(StorageKey::AccountKey(a).with_native_space(), val).unwrap();
        for s in 0..3u64 {
            let slot = slot_bytes(s);
            let sv = format!("slot-{}-{}", i, s).into_bytes().into_boxed_slice();
            s1.set(StorageKey::StorageKey { address_bytes: a, storage_key: &slot }.with_native_space(), sv.clone()).unwrap();
            s2.set(StorageKey::StorageKey { address_bytes: a, storage_key: &slot }.with_native_space(), sv).unwrap();
        }
    }

    // Overwrite, tombstone delete, delete_test_only, delete_all.
    s1.delete(StorageKey::AccountKey(&addrs[10]).with_native_space()).unwrap();
    s2.delete(StorageKey::AccountKey(&addrs[10]).with_native_space()).unwrap();

    let dt1 = s1.delete_test_only(StorageKey::AccountKey(&addrs[20]).with_native_space()).unwrap();
    let dt2 = s2.delete_test_only(StorageKey::AccountKey(&addrs[20]).with_native_space()).unwrap();
    assert_eq!(dt1, dt2);

    let da1 = s1.delete_all(StorageKey::StorageKey { address_bytes: &addrs[30], storage_key: &[] }.with_native_space()).unwrap();
    let da2 = s2.delete_all(StorageKey::StorageKey { address_bytes: &addrs[30], storage_key: &[] }.with_native_space()).unwrap();
    assert_eq!(da1.as_ref().map(|v| v.len()), da2.as_ref().map(|v| v.len()));

    let r1 = s1.compute_state_root().unwrap();
    let r2 = s2.compute_state_root().unwrap();
    assert_eq!(r1.state_root, r2.state_root, "delta_mpt root mismatch vs v1");

    let e0 = epoch_id_from_u64(1);
    s1.commit(e0).unwrap();
    s2.commit(e0).unwrap();

    // Check serial vs parallel merkle equality directly on V2DeltaMpt.
    let v2 = m2.get_v2_manager().unwrap();
    let root_arc = v2.epochs.read().get(&e0).unwrap().delta_root.clone();
    let mut serial_root = root_arc.clone();
    let mut par_root = root_arc;
    let clear = |opt: &mut Option<Arc<super::delta_mpt::V2TrieNode>>| {
        fn rec(n: &mut Arc<super::delta_mpt::V2TrieNode>) {
            let m = Arc::make_mut(n);
            m.merkle = None;
            for c in m.children.iter_mut().flatten() {
                rec(c);
            }
        }
        if let Some(r) = opt.as_mut() {
            rec(r);
        }
    };
    clear(&mut serial_root);
    clear(&mut par_root);
    assert_eq!(
        V2DeltaMpt::compute_merkle(&mut serial_root, false),
        V2DeltaMpt::compute_merkle(&mut par_root, true),
    );
}

#[test]
fn test_v2_multi_window_snapshot_parity_vs_v1() {
    let d1 = TempDir::new();
    let d2 = TempDir::new();
    let snap = 10u32;
    let m1 = make_manager(d1.path().to_str().unwrap(), StorageEngine::V1, snap, false);
    let m2 = make_manager(d2.path().to_str().unwrap(), StorageEngine::V2, snap, false);

    let g1_hash = epoch_id_from_u64(1);
    let mut s1 = m1.get_state_for_genesis_write();
    let mut s2 = m2.get_state_for_genesis_write();
    let init_a = addr_bytes(0);
    s1.set(StorageKey::AccountKey(&init_a).with_native_space(), b"genesis".to_vec().into_boxed_slice()).unwrap();
    s2.set(StorageKey::AccountKey(&init_a).with_native_space(), b"genesis".to_vec().into_boxed_slice()).unwrap();
    let mut sr1 = s1.compute_state_root().unwrap();
    let mut sr2 = s2.compute_state_root().unwrap();
    assert_eq!(sr1.state_root, sr2.state_root);
    s1.commit(g1_hash).unwrap();
    s2.commit(g1_hash).unwrap();

    let mut parent = g1_hash;
    for height in 2..=36u64 {
        let idx1 = StateIndex::new_for_next_epoch(&parent, &sr1, height - 1, snap);
        let idx2 = StateIndex::new_for_next_epoch(&parent, &sr2, height - 1, snap);
        let mut st1 = m1.get_state_for_next_epoch(idx1, false).unwrap().unwrap();
        let mut st2 = m2.get_state_for_next_epoch(idx2, false).unwrap().unwrap();

        let a = addr_bytes(height % 15);
        let val = format!("v-{}", height).into_bytes().into_boxed_slice();
        st1.set(StorageKey::AccountKey(&a).with_native_space(), val.clone()).unwrap();
        st2.set(StorageKey::AccountKey(&a).with_native_space(), val).unwrap();

        let slot = slot_bytes(height % 7);
        let sv = format!("sv-{}", height).into_bytes().into_boxed_slice();
        st1.set(StorageKey::StorageKey { address_bytes: &a, storage_key: &slot }.with_native_space(), sv.clone()).unwrap();
        st2.set(StorageKey::StorageKey { address_bytes: &a, storage_key: &slot }.with_native_space(), sv).unwrap();

        if height % 5 == 0 {
            let del_a = addr_bytes((height - 2) % 15);
            let del_slot = slot_bytes((height - 2) % 7);
            st1.delete(StorageKey::StorageKey { address_bytes: &del_a, storage_key: &del_slot }.with_native_space()).unwrap();
            st2.delete(StorageKey::StorageKey { address_bytes: &del_a, storage_key: &del_slot }.with_native_space()).unwrap();
        }
        if height % 11 == 0 {
            let del_a = addr_bytes(height % 15);
            let r1 = st1.delete_all(StorageKey::StorageKey { address_bytes: &del_a, storage_key: &[] }.with_native_space()).unwrap();
            let r2 = st2.delete_all(StorageKey::StorageKey { address_bytes: &del_a, storage_key: &[] }.with_native_space()).unwrap();
            assert_eq!(r1.as_ref().map(|v| v.len()), r2.as_ref().map(|v| v.len()));
        }

        // Verify read consistency.
        let read_a = addr_bytes((height - 1) % 15);
        assert_eq!(
            st1.get(StorageKey::AccountKey(&read_a).with_native_space()).unwrap(),
            st2.get(StorageKey::AccountKey(&read_a).with_native_space()).unwrap(),
            "read mismatch at height {}",
            height
        );

        sr1 = st1.compute_state_root().unwrap();
        sr2 = st2.compute_state_root().unwrap();
        assert_eq!(
            sr1.state_root, sr2.state_root,
            "StateRoot mismatch at height {} (v1={:?}, v2={:?})",
            height, sr1.state_root, sr2.state_root
        );

        let ep = epoch_id_from_u64(height);
        st1.commit(ep).unwrap();
        st2.commit(ep).unwrap();
        parent = ep;
    }
}

#[test]
fn test_v2_fork_and_reorg_flat_state_consistency() {
    let d1 = TempDir::new();
    let d2 = TempDir::new();
    let snap = 20u32;
    let m1 = make_manager(d1.path().to_str().unwrap(), StorageEngine::V1, snap, false);
    let m2 = make_manager(d2.path().to_str().unwrap(), StorageEngine::V2, snap, false);

    let g = epoch_id_from_u64(1);
    let mut s1 = m1.get_state_for_genesis_write();
    let mut s2 = m2.get_state_for_genesis_write();
    let a = addr_bytes(1);
    s1.set(StorageKey::AccountKey(&a).with_native_space(), b"base".to_vec().into_boxed_slice()).unwrap();
    s2.set(StorageKey::AccountKey(&a).with_native_space(), b"base".to_vec().into_boxed_slice()).unwrap();
    let base_sr1 = s1.compute_state_root().unwrap();
    let base_sr2 = s2.compute_state_root().unwrap();
    s1.commit(g).unwrap();
    s2.commit(g).unwrap();

    // Branch A: epochs 101 -> 102
    let mut sa1 = m1.get_state_for_next_epoch(StateIndex::new_for_next_epoch(&g, &base_sr1, 1, snap), false).unwrap().unwrap();
    let mut sa2 = m2.get_state_for_next_epoch(StateIndex::new_for_next_epoch(&g, &base_sr2, 1, snap), false).unwrap().unwrap();
    sa1.set(StorageKey::AccountKey(&a).with_native_space(), b"branchA".to_vec().into_boxed_slice()).unwrap();
    sa2.set(StorageKey::AccountKey(&a).with_native_space(), b"branchA".to_vec().into_boxed_slice()).unwrap();
    let sra1 = sa1.compute_state_root().unwrap();
    let sra2 = sa2.compute_state_root().unwrap();
    assert_eq!(sra1.state_root, sra2.state_root);
    sa1.commit(epoch_id_from_u64(101)).unwrap();
    sa2.commit(epoch_id_from_u64(101)).unwrap();

    // Branch B forked from g: epoch 201
    let mut sb1 = m1.get_state_for_next_epoch(StateIndex::new_for_next_epoch(&g, &base_sr1, 1, snap), false).unwrap().unwrap();
    let mut sb2 = m2.get_state_for_next_epoch(StateIndex::new_for_next_epoch(&g, &base_sr2, 1, snap), false).unwrap().unwrap();
    assert_eq!(
        sb1.get(StorageKey::AccountKey(&a).with_native_space()).unwrap(),
        sb2.get(StorageKey::AccountKey(&a).with_native_space()).unwrap(),
    );
    assert_eq!(
        sb2.get(StorageKey::AccountKey(&a).with_native_space()).unwrap().as_deref(),
        Some(b"base".as_slice()),
    );
    sb1.set(StorageKey::AccountKey(&a).with_native_space(), b"branchB".to_vec().into_boxed_slice()).unwrap();
    sb2.set(StorageKey::AccountKey(&a).with_native_space(), b"branchB".to_vec().into_boxed_slice()).unwrap();
    let srb1 = sb1.compute_state_root().unwrap();
    let srb2 = sb2.compute_state_root().unwrap();
    assert_eq!(srb1.state_root, srb2.state_root);
    sb1.commit(epoch_id_from_u64(201)).unwrap();
    sb2.commit(epoch_id_from_u64(201)).unwrap();

    // Re-read branch A tip after branch B committed.
    let ra = m2.get_state_no_commit(StateIndex::new_for_readonly(&epoch_id_from_u64(101), &sra2), false, None).unwrap().unwrap();
    assert_eq!(ra.get(StorageKey::AccountKey(&a).with_native_space()).unwrap().as_deref(), Some(b"branchA".as_slice()));
}

#[test]
fn test_v2_staged_sync_window_boundary_and_bisect() {
    let d_exact = TempDir::new();
    let d_staged = TempDir::new();
    let snap = 10u32;
    let m_exact = make_manager(d_exact.path().to_str().unwrap(), StorageEngine::V2, snap, false);
    let m_staged = make_manager(d_staged.path().to_str().unwrap(), StorageEngine::V2, snap, true);

    let g = epoch_id_from_u64(1);
    let mut se = m_exact.get_state_for_genesis_write();
    let mut ss = m_staged.get_state_for_genesis_write();
    se.set(StorageKey::AccountKey(&addr_bytes(1)).with_native_space(), b"g".to_vec().into_boxed_slice()).unwrap();
    ss.set(StorageKey::AccountKey(&addr_bytes(1)).with_native_space(), b"g".to_vec().into_boxed_slice()).unwrap();
    let mut sre = se.compute_state_root().unwrap();
    let mut srs = ss.compute_state_root().unwrap();
    se.commit(g).unwrap();
    ss.commit(g).unwrap();

    let mut parent = g;
    let mut window_expected: Vec<(EpochId, MerkleHash)> = Vec::new();
    for height in 2..=snap as u64 {
        let mut ste = m_exact.get_state_for_next_epoch(StateIndex::new_for_next_epoch(&parent, &sre, height - 1, snap), false).unwrap().unwrap();
        let mut sts = m_staged.get_state_for_next_epoch(StateIndex::new_for_next_epoch(&parent, &srs, height - 1, snap), false).unwrap().unwrap();
        let a = addr_bytes(height);
        let v = format!("w-{}", height).into_bytes().into_boxed_slice();
        ste.set(StorageKey::AccountKey(&a).with_native_space(), v.clone()).unwrap();
        sts.set(StorageKey::AccountKey(&a).with_native_space(), v).unwrap();
        sre = ste.compute_state_root().unwrap();
        srs = sts.compute_state_root().unwrap();
        if height == snap as u64 {
            assert_eq!(sre.state_root.delta_root, srs.state_root.delta_root, "boundary delta_root must match");
        } else {
            assert_eq!(srs.state_root.delta_root, primitives::MERKLE_NULL_NODE, "intermediate hash should be deferred");
        }
        let ep = epoch_id_from_u64(height);
        ste.commit(ep).unwrap();
        sts.commit(ep).unwrap();
        window_expected.push((ep, sre.state_root.delta_root));
        parent = ep;
    }

    let v2s = m_staged.get_v2_manager().unwrap();
    assert_eq!(v2s.verify_or_bisect_window(&window_expected).unwrap(), None);

    // Corrupt expectation at epoch 6 and verify bisect pinpoints epoch 6.
    let mut corrupted = window_expected.clone();
    for (ep, root) in corrupted.iter_mut().skip(4) {
        let _ = ep;
        *root = MerkleHash::from_low_u64_be(0xdeadbeef);
    }
    let bad = v2s.verify_or_bisect_window(&corrupted).unwrap();
    assert_eq!(bad, Some(epoch_id_from_u64(6)));
}

#[test]
fn test_v2_persistence_and_restart_recovery() {
    let dir = TempDir::new();
    let dir_str = dir.path().to_str().unwrap().to_string();
    let snap = 8u32;

    let (last_parent, last_sr) = {
        let m = make_manager(&dir_str, StorageEngine::V2, snap, false);
        let g = epoch_id_from_u64(1);
        let mut s = m.get_state_for_genesis_write();
        s.set(StorageKey::AccountKey(&addr_bytes(0)).with_native_space(), b"init".to_vec().into_boxed_slice()).unwrap();
        let mut sr = s.compute_state_root().unwrap();
        s.commit(g).unwrap();
        let mut parent = g;
        for h in 2..=18u64 {
            let mut st = m.get_state_for_next_epoch(StateIndex::new_for_next_epoch(&parent, &sr, h - 1, snap), false).unwrap().unwrap();
            let a = addr_bytes(h);
            st.set(StorageKey::AccountKey(&a).with_native_space(), format!("p-{}", h).into_bytes().into_boxed_slice()).unwrap();
            sr = st.compute_state_root().unwrap();
            let ep = epoch_id_from_u64(h);
            st.commit(ep).unwrap();
            parent = ep;
        }
        (parent, sr)
    }; // StateManager dropped -> graceful_shutdown persists window_delta + flat_state.

    // Reopen and verify we can read historical keys and continue executing.
    let m_reopen = make_manager(&dir_str, StorageEngine::V2, snap, false);
    let mut st = m_reopen
        .get_state_for_next_epoch(StateIndex::new_for_next_epoch(&last_parent, &last_sr, 18, snap), false)
        .unwrap()
        .expect("reopened state must continue cleanly");
    assert_eq!(
        st.get(StorageKey::AccountKey(&addr_bytes(0)).with_native_space()).unwrap().as_deref(),
        Some(b"init".as_slice())
    );
    assert_eq!(
        st.get(StorageKey::AccountKey(&addr_bytes(18)).with_native_space()).unwrap().as_deref(),
        Some(b"p-18".as_slice())
    );
    st.set(StorageKey::AccountKey(&addr_bytes(19)).with_native_space(), b"after-restart".to_vec().into_boxed_slice()).unwrap();
    let sr19 = st.compute_state_root().unwrap();
    st.commit(epoch_id_from_u64(19)).unwrap();

    // Verify exact parity against a fresh run from 0.
    let dir2 = TempDir::new();
    let m_fresh = make_manager(dir2.path().to_str().unwrap(), StorageEngine::V2, snap, false);
    let g = epoch_id_from_u64(1);
    let mut s = m_fresh.get_state_for_genesis_write();
    s.set(StorageKey::AccountKey(&addr_bytes(0)).with_native_space(), b"init".to_vec().into_boxed_slice()).unwrap();
    let mut sr = s.compute_state_root().unwrap();
    s.commit(g).unwrap();
    let mut parent = g;
    for h in 2..=19u64 {
        let mut stf = m_fresh.get_state_for_next_epoch(StateIndex::new_for_next_epoch(&parent, &sr, h - 1, snap), false).unwrap().unwrap();
        let val = if h == 19 { b"after-restart".to_vec() } else { format!("p-{}", h).into_bytes() };
        stf.set(StorageKey::AccountKey(&addr_bytes(h)).with_native_space(), val.into_boxed_slice()).unwrap();
        sr = stf.compute_state_root().unwrap();
        let ep = epoch_id_from_u64(h);
        stf.commit(ep).unwrap();
        parent = ep;
    }
    assert_eq!(sr19.state_root, sr.state_root);
}

fn make_archive_manager(dir: &str, snapshot_epoch_count: u32) -> Arc<StateManager> {
    let mut conf = StorageConfiguration::new_default(
        dir,
        snapshot_epoch_count,
        snapshot_epoch_count as u64 * 10,
    );
    conf.storage_engine = StorageEngine::V2;
    conf.v2_archive_history = true;
    Arc::new(StateManager::new(conf).expect("create v2 archive state manager"))
}

#[test]
fn test_v2_archive_historical_point_in_time_across_windows() {
    use std::collections::BTreeMap;

    let dir = TempDir::new();
    let dir_str = dir.path().to_str().unwrap().to_string();
    let snap = 4u32;

    let shared_addr = addr_bytes(7);
    let slot0 = slot_bytes(0);
    let slot1 = slot_bytes(1);
    let other_addr = addr_bytes(8);

    let key_acct = StorageKey::AccountKey(&shared_addr).with_native_space();
    let key_slot0 = StorageKey::StorageKey {
        address_bytes: &shared_addr,
        storage_key: &slot0,
    }
    .with_native_space();
    let key_slot1 = StorageKey::StorageKey {
        address_bytes: &shared_addr,
        storage_key: &slot1,
    }
    .with_native_space();
    let key_other = StorageKey::AccountKey(&other_addr).with_native_space();

    let all_keys = [key_acct, key_slot0, key_slot1, key_other];
    let mut expected_snapshots: Vec<(EpochId, StateIndex, BTreeMap<Vec<u8>, Vec<u8>>)> =
        Vec::new();
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    {
        let m = make_archive_manager(&dir_str, snap);
        let mut parent = epoch_id_from_u64(1);
        let mut sr;

        // Height 1 (genesis).
        {
            let mut s = m.get_state_for_genesis_write();
            s.set(key_acct, b"acct-h1".to_vec().into_boxed_slice()).unwrap();
            model.insert(key_acct.to_key_bytes(), b"acct-h1".to_vec());
            sr = s.compute_state_root().unwrap();
            s.commit(parent).unwrap();
            let ro_idx = StateIndex::new_for_readonly(&parent, &sr);
            expected_snapshots.push((parent, ro_idx, model.clone()));
        }

        // Heights 2..=12 (3 full snapshot windows; early epochs get pruned from hot memory).
        for h in 2..=12u64 {
            let mut st = m
                .get_state_for_next_epoch(
                    StateIndex::new_for_next_epoch(&parent, &sr, h - 1, snap),
                    false,
                )
                .unwrap()
                .unwrap();

            match h {
                2 => {
                    let v = b"slot0-h2".to_vec();
                    st.set(key_slot0, v.clone().into_boxed_slice()).unwrap();
                    model.insert(key_slot0.to_key_bytes(), v);
                }
                3 => {
                    let v = b"acct-h3".to_vec();
                    st.set(key_acct, v.clone().into_boxed_slice()).unwrap();
                    model.insert(key_acct.to_key_bytes(), v);
                    let v2 = b"other-h3".to_vec();
                    st.set(key_other, v2.clone().into_boxed_slice()).unwrap();
                    model.insert(key_other.to_key_bytes(), v2);
                }
                4 => {
                    st.delete(key_slot0).unwrap();
                    model.remove(&key_slot0.to_key_bytes());
                }
                5 => {
                    let v = b"slot1-h5".to_vec();
                    st.set(key_slot1, v.clone().into_boxed_slice()).unwrap();
                    model.insert(key_slot1.to_key_bytes(), v);
                }
                6 => {
                    // Re-create previously deleted key.
                    let v = b"slot0-h6".to_vec();
                    st.set(key_slot0, v.clone().into_boxed_slice()).unwrap();
                    model.insert(key_slot0.to_key_bytes(), v);
                }
                7 => {
                    st.delete(key_acct).unwrap();
                    model.remove(&key_acct.to_key_bytes());
                }
                9 => {
                    let v = b"acct-h9".to_vec();
                    st.set(key_acct, v.clone().into_boxed_slice()).unwrap();
                    model.insert(key_acct.to_key_bytes(), v);
                }
                _ => {
                    let v = format!("slot1-h{}", h).into_bytes();
                    st.set(key_slot1, v.clone().into_boxed_slice()).unwrap();
                    model.insert(key_slot1.to_key_bytes(), v);
                }
            }

            sr = st.compute_state_root().unwrap();
            let ep = epoch_id_from_u64(h);
            st.commit(ep).unwrap();
            let ro_idx = StateIndex::new_for_readonly(&ep, &sr);
            expected_snapshots.push((ep, ro_idx, model.clone()));
            parent = ep;
        }

        // Verify before restart (mix of hot V2State and historical V2ArchiveState).
        for (h_idx, (ep, ro_idx, exp)) in expected_snapshots.iter().enumerate() {
            let h = h_idx + 1;
            let mut st = m
                .get_state_no_commit(
                    StateIndex::new_for_readonly(ep, &cfx_internal_common::StateRootWithAuxInfo {
                        state_root: primitives::StateRoot {
                            snapshot_root: ro_idx.snapshot_merkle_root,
                            intermediate_delta_root: ro_idx.intermediate_trie_root_merkle,
                            delta_root: MerkleHash::zero(),
                        },
                        aux_info: cfx_internal_common::StateRootAuxInfo {
                            snapshot_epoch_id: ro_idx.snapshot_epoch_id,
                            intermediate_epoch_id: ro_idx.intermediate_epoch_id,
                            maybe_intermediate_mpt_key_padding: ro_idx
                                .maybe_intermediate_mpt_key_padding
                                .clone(),
                            delta_mpt_key_padding: ro_idx.delta_mpt_key_padding.clone(),
                            state_root_hash: MerkleHash::zero(),
                        },
                    }),
                    false,
                    None,
                )
                .unwrap()
                .unwrap_or_else(|| panic!("missing state at height {}", h));
            for k in &all_keys {
                let got = st.get(*k).unwrap().map(|b| b.to_vec());
                let want = exp.get(&k.to_key_bytes()).cloned();
                assert_eq!(got, want, "mismatch before restart at h={} key={:?}", h, k.to_key_bytes());
            }
            let prefix = StorageKey::StorageRootKey(&shared_addr).with_native_space();
            let got_all: BTreeMap<Vec<u8>, Vec<u8>> = st
                .read_all(prefix)
                .unwrap()
                .unwrap_or_default()
                .into_iter()
                .map(|(k, v)| (k, v.to_vec()))
                .collect();
            let prefix_bytes = prefix.to_key_bytes();
            let want_all: BTreeMap<Vec<u8>, Vec<u8>> = exp
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix_bytes))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            assert_eq!(got_all, want_all, "read_all mismatch before restart at h={}", h);
        }
    }

    // Reopen and verify all historical heights persist cleanly via archive store.
    let m_reopen = make_archive_manager(&dir_str, snap);
    for (h_idx, (ep, ro_idx, exp)) in expected_snapshots.iter().enumerate() {
        let h = h_idx + 1;
        let idx = StateIndex {
            snapshot_epoch_id: ro_idx.snapshot_epoch_id,
            snapshot_merkle_root: ro_idx.snapshot_merkle_root,
            intermediate_epoch_id: ro_idx.intermediate_epoch_id,
            intermediate_trie_root_merkle: ro_idx.intermediate_trie_root_merkle,
            maybe_intermediate_mpt_key_padding: ro_idx
                .maybe_intermediate_mpt_key_padding
                .clone(),
            epoch_id: *ep,
            delta_mpt_key_padding: ro_idx.delta_mpt_key_padding.clone(),
            maybe_delta_trie_height: None,
            maybe_height: None, // force lookup via CF_META epoch->height map
        };
        let st = m_reopen
            .get_state_no_commit(idx, false, None)
            .unwrap()
            .unwrap_or_else(|| panic!("missing state after reopen at height {}", h));
        for k in &all_keys {
            let got = st.get(*k).unwrap().map(|b| b.to_vec());
            let want = exp.get(&k.to_key_bytes()).cloned();
            assert_eq!(got, want, "mismatch after reopen at h={}", h);
        }
    }
}

#[test]
fn test_v2_archive_reorg_rewinds_changesets() {
    let dir = TempDir::new();
    let m = make_archive_manager(dir.path().to_str().unwrap(), 20);
    let v2 = m.get_v2_manager().unwrap();
    let a = addr_bytes(42);
    let ka = StorageKey::AccountKey(&a).with_native_space();

    let e1 = epoch_id_from_u64(1);
    let mut s1 = m.get_state_for_genesis_write();
    s1.set(ka, b"v1".to_vec().into_boxed_slice()).unwrap();
    let sr1 = s1.compute_state_root().unwrap();
    s1.commit(e1).unwrap();

    let e2 = epoch_id_from_u64(2);
    let mut s2 = m
        .get_state_for_next_epoch(StateIndex::new_for_next_epoch(&e1, &sr1, 1, 20), false)
        .unwrap()
        .unwrap();
    s2.set(ka, b"v2".to_vec().into_boxed_slice()).unwrap();
    let sr2 = s2.compute_state_root().unwrap();
    s2.commit(e2).unwrap();

    // Fork A: 2 -> 3A -> 4A, flushed to RocksDB before reorg.
    let e3a = epoch_id_from_u64(301);
    let mut s3a = m
        .get_state_for_next_epoch(StateIndex::new_for_next_epoch(&e2, &sr2, 2, 20), false)
        .unwrap()
        .unwrap();
    s3a.set(ka, b"v3A".to_vec().into_boxed_slice()).unwrap();
    let sr3a = s3a.compute_state_root().unwrap();
    s3a.commit(e3a).unwrap();

    let e4a = epoch_id_from_u64(401);
    let mut s4a = m
        .get_state_for_next_epoch(StateIndex::new_for_next_epoch(&e3a, &sr3a, 3, 20), false)
        .unwrap()
        .unwrap();
    s4a.set(ka, b"v4A".to_vec().into_boxed_slice()).unwrap();
    let _sr4a = s4a.compute_state_root().unwrap();
    s4a.commit(e4a).unwrap();

    // Force flush of fork A into CF_CHANGE_SETS / CF_HISTORY_INDEX.
    v2.archive.as_ref().unwrap().write().flush().unwrap();

    // Reorg to Fork B: 2 -> 3B -> 4B.
    let e3b = epoch_id_from_u64(302);
    let mut s3b = m
        .get_state_for_next_epoch(StateIndex::new_for_next_epoch(&e2, &sr2, 2, 20), false)
        .unwrap()
        .unwrap();
    s3b.set(ka, b"v3B".to_vec().into_boxed_slice()).unwrap();
    let sr3b = s3b.compute_state_root().unwrap();
    s3b.commit(e3b).unwrap();

    let e4b = epoch_id_from_u64(402);
    let mut s4b = m
        .get_state_for_next_epoch(StateIndex::new_for_next_epoch(&e3b, &sr3b, 3, 20), false)
        .unwrap()
        .unwrap();
    s4b.set(ka, b"v4B".to_vec().into_boxed_slice()).unwrap();
    let _sr4b = s4b.compute_state_root().unwrap();
    s4b.commit(e4b).unwrap();

    let raw_ka = ka.to_key_bytes();
    assert_eq!(v2.archive_get_at_height(1, &raw_ka).unwrap().as_deref(), Some(b"v1".as_slice()));
    assert_eq!(v2.archive_get_at_height(2, &raw_ka).unwrap().as_deref(), Some(b"v2".as_slice()));
    assert_eq!(v2.archive_get_at_height(3, &raw_ka).unwrap().as_deref(), Some(b"v3B".as_slice()));
    assert_eq!(v2.archive_get_at_height(4, &raw_ka).unwrap().as_deref(), Some(b"v4B".as_slice()));

    // Flush fork B and re-verify persisted view.
    v2.archive.as_ref().unwrap().write().flush().unwrap();
    assert_eq!(v2.archive_get_at_height(1, &raw_ka).unwrap().as_deref(), Some(b"v1".as_slice()));
    assert_eq!(v2.archive_get_at_height(2, &raw_ka).unwrap().as_deref(), Some(b"v2".as_slice()));
    assert_eq!(v2.archive_get_at_height(3, &raw_ka).unwrap().as_deref(), Some(b"v3B".as_slice()));
    assert_eq!(v2.archive_get_at_height(4, &raw_ka).unwrap().as_deref(), Some(b"v4B".as_slice()));
}

#[test]
fn test_v2_archive_history_index_shard_split() {
    use super::archive::{
        decode_height_list, encode_height_list, V2ArchiveStore, HISTORY_SHARD_SIZE,
    };
    use super::flat_state::FlatCommitRecord;
    use super::rocksdb_store::V2RocksDb;

    // 1. Round-trip delta-varint encoding.
    let heights: Vec<u64> = (1..=2500u64).map(|i| i * 3).collect();
    let encoded = encode_height_list(&heights);
    let decoded = decode_height_list(&encoded).unwrap();
    assert_eq!(decoded, heights);
    assert!(encoded.len() < heights.len() * 8);

    // 2. Verify shard splitting across > HISTORY_SHARD_SIZE heights.
    let dir = TempDir::new();
    let db = Arc::new(V2RocksDb::open(dir.path()).unwrap());
    let mut store = V2ArchiveStore::open(db).unwrap();
    let key = b"hot-account-key".to_vec();

    let total = (HISTORY_SHARD_SIZE as u64) + 452; // 2500
    for h in 1..=total {
        let rec = FlatCommitRecord {
            rewound_epochs: Vec::new(),
            applied: vec![(
                epoch_id_from_u64(h),
                h,
                vec![(key.clone(), Some(format!("old-{}", h).into_bytes().into_boxed_slice()))],
            )],
        };
        store.apply_commit_record(rec).unwrap();
    }
    store.flush().unwrap();

    assert_eq!(store.find_first_change_after(&key, 0).unwrap(), Some(1));
    assert_eq!(store.find_first_change_after(&key, 1).unwrap(), Some(2));
    assert_eq!(store.find_first_change_after(&key, 2047).unwrap(), Some(2048));
    assert_eq!(store.find_first_change_after(&key, 2048).unwrap(), Some(2049));
    assert_eq!(store.find_first_change_after(&key, 2049).unwrap(), Some(2050));
    assert_eq!(store.find_first_change_after(&key, total - 1).unwrap(), Some(total));
    assert_eq!(store.find_first_change_after(&key, total).unwrap(), None);
}

#[test]
fn test_v2_streaming_snapshot_restore_matches_merkle_root() {
    use primitives::MERKLE_NULL_NODE;

    // 1. Build reference snapshot via v2 normal execution and capture root + KVs.
    let d_ref = TempDir::new();
    let m_ref = make_manager(d_ref.path().to_str().unwrap(), StorageEngine::V2, 10, false);
    let mut s = m_ref.get_state_for_genesis_write();
    for i in 0..40u64 {
        let a = addr_bytes(i);
        s.set(
            StorageKey::AccountKey(&a).with_native_space(),
            format!("acct-val-{}", i).into_bytes().into_boxed_slice(),
        )
        .unwrap();
        let slot = slot_bytes(i % 5);
        s.set(
            StorageKey::StorageKey {
                address_bytes: &a,
                storage_key: &slot,
            }
            .with_native_space(),
            format!("slot-val-{}", i).into_bytes().into_boxed_slice(),
        )
        .unwrap();
    }
    let sr_ref = s.compute_state_root().unwrap();
    let ep1 = epoch_id_from_u64(1);
    s.commit(ep1).unwrap();

    // Advance snapshot windows through height 22 so snapshot 1 (epoch 10) is
    // materialized into CF_SNAPSHOT_KV/MPT.
    let mut parent = ep1;
    let mut cur_sr = sr_ref;
    for h in 2..=22u64 {
        let mut st = m_ref
            .get_state_for_next_epoch(
                StateIndex::new_for_next_epoch(&parent, &cur_sr, h - 1, 10),
                false,
            )
            .unwrap()
            .unwrap();
        cur_sr = st.compute_state_root().unwrap();
        let ep = epoch_id_from_u64(h);
        st.commit(ep).unwrap();
        parent = ep;
    }

    let v2_ref = m_ref.get_v2_manager().unwrap();
    let snap_root = *v2_ref.current_snapshot_root.read();
    let snap_epoch = *v2_ref.current_snapshot_epoch.read();
    assert_ne!(snap_root, MERKLE_NULL_NODE);
    let all_kvs = v2_ref.db.scan_snapshot_kv_range(&[], None).unwrap();
    assert!(!all_kvs.is_empty());

    // 2. Stream those KVs in out-of-order chunks into a brand-new v2 manager.
    let d_new = TempDir::new();
    let m_new = make_manager(d_new.path().to_str().unwrap(), StorageEngine::V2, 10, false);
    let v2_new = m_new.get_v2_manager().unwrap();
    let mut restorer = v2_new
        .begin_streaming_snapshot_restore(snap_epoch, snap_root)
        .unwrap();

    let mid = all_kvs.len() / 2;
    let (part1, part2) = all_kvs.split_at(mid);
    // Feed second half first to verify parallel sorting in finalize.
    let keys2: Vec<Vec<u8>> = part2.iter().map(|(k, _)| k.clone()).collect();
    let vals2: Vec<Vec<u8>> = part2.iter().map(|(_, v)| v.to_vec()).collect();
    restorer.append_chunk(&keys2, &vals2).unwrap();

    let keys1: Vec<Vec<u8>> = part1.iter().map(|(k, _)| k.clone()).collect();
    let vals1: Vec<Vec<u8>> = part1.iter().map(|(_, v)| v.to_vec()).collect();
    restorer.append_chunk(&keys1, &vals1).unwrap();

    let restored_root = restorer.finalize().unwrap();
    assert_eq!(restored_root, snap_root);
    assert_eq!(*v2_new.current_snapshot_epoch.read(), snap_epoch);
    assert_eq!(*v2_new.current_snapshot_root.read(), snap_root);
    for (k, v) in &all_kvs {
        assert_eq!(v2_new.db.get_snapshot_kv(k).unwrap().as_deref(), Some(v.as_ref()));
        assert_eq!(v2_new.db.get_flat(k).unwrap().as_deref(), Some(v.as_ref()));
    }

    // 3. Wrong expected root must return Err.
    let bad_root = MerkleHash::from_low_u64_be(0xdead_beef);
    let mut bad_restorer = v2_new
        .begin_streaming_snapshot_restore(snap_epoch, bad_root)
        .unwrap();
    bad_restorer.append_chunk(&keys1, &vals1).unwrap();
    assert!(bad_restorer.finalize().is_err());
}

#[test]
fn test_v2_reverse_diff_pruned_and_no_snapshot_kv_duplication() {
    use super::rocksdb_store::{CF_REVERSE_DIFF, CF_SNAPSHOT_KV};

    let dir = TempDir::new();
    let dir_str = dir.path().to_str().unwrap();
    let snap = 5u32;

    let last_sr;
    let last_ep;
    let addr = addr_bytes(7);
    let key_a = StorageKey::AccountKey(&addr).with_native_space();
    let key_raw = key_a.to_key_bytes();
    let expected_val: Box<[u8]>;
    {
        let mut conf =
            StorageConfiguration::new_default(dir_str, snap, snap as u64 * 10);
        conf.storage_engine = StorageEngine::V2;
        conf.v2_archive_history = true;
        let m = Arc::new(StateManager::new(conf).unwrap());

        let g = epoch_id_from_u64(1);
        let mut st = m.get_state_for_genesis_write();
        st.set(key_a, b"v1".to_vec().into_boxed_slice()).unwrap();
        let mut sr = st.compute_state_root().unwrap();
        st.commit(g).unwrap();

        let mut parent = g;
        let mut final_val = b"v1".to_vec().into_boxed_slice();
        // Run 40 epochs (8 snapshot windows of size 5 -> 6+ transitions).
        for h in 2..=40u64 {
            let mut s = m
                .get_state_for_next_epoch(
                    StateIndex::new_for_next_epoch(&parent, &sr, h - 1, snap),
                    false,
                )
                .unwrap()
                .unwrap();
            let v = format!("val-h{}", h).into_bytes().into_boxed_slice();
            s.set(key_a, v.clone()).unwrap();
            final_val = v;
            sr = s.compute_state_root().unwrap();
            let ep = epoch_id_from_u64(h);
            s.commit(ep).unwrap();
            parent = ep;
        }
        last_sr = sr;
        last_ep = parent;
        expected_val = final_val;

        let v2 = m.get_v2_manager().unwrap();
        // CF_SNAPSHOT_KV must stay completely empty (no 2x duplication).
        let snap_kv_entries = v2.db.scan_prefix_cf(CF_SNAPSHOT_KV, &[]).unwrap();
        assert!(
            snap_kv_entries.is_empty(),
            "CF_SNAPSHOT_KV must remain empty, got {} entries",
            snap_kv_entries.len()
        );

        // CF_REVERSE_DIFF must be bounded to the last 2 snapshot windows.
        let retained_eps = v2.reverse_diff_epochs.read().clone();
        assert_eq!(retained_eps.len(), 2);
        let rev_entries = v2.db.scan_prefix_cf(CF_REVERSE_DIFF, &[]).unwrap();
        assert!(!rev_entries.is_empty());
        for (rk, _) in &rev_entries {
            let prefix = &rk[..32];
            assert!(
                retained_eps.iter().any(|ep| ep.as_bytes() == prefix),
                "stale reverse_diff prefix found"
            );
        }
    }

    // Reopen and verify tip overlay, state reads, and archive history survive restart.
    let mut conf =
        StorageConfiguration::new_default(dir_str, snap, snap as u64 * 10);
    conf.storage_engine = StorageEngine::V2;
    conf.v2_archive_history = true;
    let m2 = Arc::new(StateManager::new(conf).unwrap());
    let ro = m2
        .get_state_no_commit(
            StateIndex::new_for_readonly(&last_ep, &last_sr),
            false,
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        ro.get(key_a).unwrap().as_deref(),
        Some(expected_val.as_ref())
    );
    let v2 = m2.get_v2_manager().unwrap();
    assert_eq!(
        v2.archive_get_at_height(1, &key_raw).unwrap().as_deref(),
        Some(b"v1".as_slice())
    );
    assert_eq!(
        v2.archive_get_at_height(40, &key_raw).unwrap().as_deref(),
        Some(expected_val.as_ref())
    );
}
