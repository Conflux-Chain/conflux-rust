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
