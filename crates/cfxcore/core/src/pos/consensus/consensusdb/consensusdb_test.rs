// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::*;
use consensus_types::block::block_test_utils::certificate_for_genesis;
use tempfile::TempDir;

#[test]
fn committed_child_updates_parent_signatures_across_batches() -> Result<()> {
    use cached_pos_ledger_db::CachedPosLedgerDB;
    use consensus_types::{executed_block::ExecutedBlock, vote_data::VoteData};
    use diem_crypto::{hash::CryptoHash, PrivateKey, Uniform};
    use diem_types::{
        ledger_info::LedgerInfoWithSignatures,
        term_state::{
            pos_state_config::{PosStateConfig, POS_STATE_CONFIG},
            NodeID, ROUND_PER_TERM,
        },
        transaction::Transaction,
        validator_config::{ConsensusPrivateKey, ConsensusVRFPrivateKey},
        validator_signer::ValidatorSigner,
    };
    use executor::{db_bootstrapper::maybe_bootstrap, Executor};
    use executor_types::BlockExecutor;
    use pos_ledger_db::PosLedgerDB;
    use safety_rules::SafetyRules;
    use std::sync::Arc;
    use storage_interface::{DBReaderForPoW, DbReader, DbReaderWriter};

    POS_STATE_CONFIG.get_or_init(PosStateConfig::default);
    let dir = TempDir::new()?;
    let consensus = Arc::new(ConsensusDB::new(&dir));
    let (ledger, db) = DbReaderWriter::wrap(PosLedgerDB::open(
        &dir,
        false,
        Default::default(),
    )?);
    let (nodes, signers): (Vec<_>, Vec<_>) = (0..4)
        .map(|_| {
            let key = ConsensusPrivateKey::generate_for_testing();
            let vrf = ConsensusVRFPrivateKey::generate_for_testing();
            let node = NodeID::new(key.public_key(), vrf.public_key());
            let signer = ValidatorSigner::new(node.addr, key, Some(vrf));
            ((node, 1), signer)
        })
        .unzip();
    let committee = signers.iter().map(|s| (s.author(), 1)).collect();
    maybe_bootstrap(&db, Some(Default::default()), vec![], nodes, committee)?;
    let executor = Executor::new(
        Arc::new(CachedPosLedgerDB::new(db)),
        Arc::new(pow_types::FakePowHandler {}),
        consensus.clone(),
    );
    let genesis = executor.committed_block_id();
    let state = ledger.get_latest_pos_state();
    let verifier = state.epoch_state().verifier();
    let mut qcs = vec![QuorumCert::certificate_for_genesis_from_ledger_info(
        ledger.get_latest_ledger_info()?.ledger_info(),
        genesis,
    )];
    let mut blocks = Vec::new();
    // Genesis took view one. Two more certified rounds commit the epoch end.
    let end = (ROUND_PER_TERM - 1) as usize;
    // The local QC has three votes. Each child includes a fourth valid vote.
    for round in 1..=ROUND_PER_TERM + 1 {
        let parent = qcs.last().unwrap();
        let timestamp = if parent.certified_block().has_reconfiguration() {
            parent.certified_block().timestamp_usecs()
        } else {
            round
        };
        let block = Block::new_proposal(
            vec![],
            round,
            timestamp,
            parent.clone(),
            &signers[0],
        );
        let result = executor.execute_block(
            (
                block.id(),
                vec![Transaction::BlockMetadata((&block).into())],
            ),
            block.parent_id(),
            false,
        )?;
        let executed = ExecutedBlock::new(block, result);
        let data = VoteData::new(
            executed.block_info(),
            parent.certified_block().clone(),
        );
        let info =
            SafetyRules::construct_ledger_info(executed.block(), data.hash())?;
        let signatures = signers[..3]
            .iter()
            .map(|s| (s.author(), s.sign(&info)))
            .collect();
        let extra = signers[3].sign(&info);
        let mut signed = LedgerInfoWithSignatures::new(info, signatures);
        let local = QuorumCert::new(data.clone(), signed.clone());
        local.verify(verifier)?;
        consensus.save_blocks_and_quorum_certificates(vec![], vec![local])?;
        signed.add_signature(signers[3].author(), extra);
        let embedded = QuorumCert::new(data, signed);
        embedded.verify(verifier)?;
        qcs.push(embedded);
        blocks.push(executed.block().clone());
    }

    let commit = |batch: &[Block]| -> Result<()> {
        consensus.save_ledger_blocks(batch.to_vec())?;
        let tip = batch.last().unwrap().round() as usize;
        executor.commit_blocks(
            batch.iter().map(Block::id).collect(),
            qcs[tip + 2].ledger_info().clone(),
        )?;
        Ok(())
    };
    let read =
        |block: &Block| ledger.get_ledger_info_by_voted_block(&block.id());
    commit(&blocks[..1])?;
    assert!(ledger.get_ledger_info_by_voted_block(&genesis).is_err());
    assert_eq!(read(&blocks[0])?.signatures().len(), 3);

    commit(&blocks[1..end])?;
    for pair in blocks[..end].windows(2) {
        assert_eq!(&read(&pair[0])?, pair[1].quorum_cert().ledger_info());
    }
    // The epoch tip has no committed child. Its local QC stays available,
    // but is not part of the epoch's reward calculation.
    assert_eq!(read(&blocks[end - 1])?.signatures().len(), 3);
    let rewards = ledger.get_reward_event(1)?;
    let voter = H256::from_slice(signers[3].author().as_ref());
    assert_eq!(rewards.elected[&voter].vote_count, ROUND_PER_TERM - 2);
    Ok(())
}

#[test]
fn test_put_get() {
    let tmp_dir = TempDir::new().unwrap();
    let db = ConsensusDB::new(&tmp_dir);

    let block = Block::make_genesis_block();
    let blocks = vec![block];

    assert_eq!(db.get_blocks().unwrap().len(), 0);
    assert_eq!(db.get_quorum_certificates().unwrap().len(), 0);

    let qcs = vec![certificate_for_genesis()];
    db.save_blocks_and_quorum_certificates(blocks.clone(), qcs.clone())
        .unwrap();

    assert_eq!(db.get_blocks().unwrap().len(), 1);
    assert_eq!(db.get_quorum_certificates().unwrap().len(), 1);

    let tc = vec![0u8, 1, 2];
    db.save_highest_timeout_certificate(tc.clone()).unwrap();

    let vote = vec![2u8, 1, 0];
    db.save_vote(vote.clone()).unwrap();

    let (vote_1, tc_1, blocks_1, qc_1) = db.get_data().unwrap();
    assert_eq!(blocks, blocks_1);
    assert_eq!(qcs, qc_1);
    assert_eq!(Some(tc), tc_1);
    assert_eq!(Some(vote), vote_1);

    db.delete_highest_timeout_certificate().unwrap();
    db.delete_last_vote_msg().unwrap();
    assert!(db.get_highest_timeout_certificate().unwrap().is_none());
    assert!(db.get_last_vote().unwrap().is_none());
}

#[test]
fn test_delete_block_and_qc() {
    let tmp_dir = TempDir::new().unwrap();
    let db = ConsensusDB::new(&tmp_dir);

    assert_eq!(db.get_blocks().unwrap().len(), 0);
    assert_eq!(db.get_quorum_certificates().unwrap().len(), 0);

    let blocks = vec![Block::make_genesis_block()];
    let block_id = blocks[0].id();

    let qcs = vec![certificate_for_genesis()];
    let qc_id = qcs[0].certified_block().id();

    db.save_blocks_and_quorum_certificates(blocks, qcs).unwrap();
    assert_eq!(db.get_blocks().unwrap().len(), 1);
    assert_eq!(db.get_quorum_certificates().unwrap().len(), 1);

    // Start to delete
    db.delete_blocks_and_quorum_certificates(vec![block_id, qc_id])
        .unwrap();
    assert_eq!(db.get_blocks().unwrap().len(), 0);
    assert_eq!(db.get_quorum_certificates().unwrap().len(), 0);
}
