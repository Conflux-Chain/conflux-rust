// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{test_utils, tests::suite, Error, SafetyRules};
use consensus_types::{safety_data::SafetyData, timeout::Timeout, vote::Vote};
use diem_config::config::SafetyRulesConfig;
use diem_types::validator_signer::ValidatorSigner;
use std::fs;
use tempfile::TempDir;

#[test]
fn signing_history_survives_restart_and_handoff() {
    let dir = TempDir::new().unwrap();
    let mut config = SafetyRulesConfig::default();
    config.set_data_dir(dir.path().to_owned());
    let signer = ValidatorSigner::from_int(0);
    let (epoch, qc) = test_utils::make_genesis(&signer);
    let request = test_utils::make_proposal_with_qc(1, qc, &signer, None);
    let proposal = request.block().block_data();
    let open = || {
        let mut rules = crate::create_safety_rules(
            &config,
            signer.author(),
            signer.private_key().clone(),
            None,
            true,
        );
        rules.initialize(&epoch).unwrap();
        rules
    };

    open().sign_proposal(proposal.clone()).unwrap();
    let mut restarted = open();
    assert!(matches!(
        restarted.sign_proposal(proposal.clone()),
        Err(Error::InvalidProposal(_))
    ));
    let vote = restarted.construct_and_sign_vote(&request).unwrap();
    restarted.stop_voting().unwrap();
    drop(restarted);

    // The handoff can leave the machine while it is stopped.
    let saved = config.backend.path().with_extension("json.save");
    let away = dir.path().join("away");
    fs::rename(&saved, &away).unwrap();
    let mut standby = open();
    assert!(!standby.is_voting());
    assert!(standby.start_voting(true, &epoch).is_err());
    assert!(standby.start_voting(false, &epoch).is_err());
    fs::rename(away, saved).unwrap();
    standby.start_voting(false, &epoch).unwrap();
    assert_eq!(standby.recovered_vote(1).unwrap(), Some(vote.clone()));
    assert_eq!(open().construct_and_sign_vote(&request).unwrap(), vote);
}

#[test]
fn handoff_waits_for_the_right_epoch() {
    let (_dir, mut rules) = test_utils::test_safety_rules();
    let (epoch, _) = test_utils::make_genesis(&ValidatorSigner::from_int(0));
    let mut next = epoch.clone();
    next.epoch += 1;
    rules.stop_voting().unwrap();
    rules.initialize(&next).unwrap();
    assert!(!rules.is_voting());
    rules.start_voting(false, &next).unwrap();
    rules.sign_timeout(&Timeout::new(next.epoch, 5)).unwrap();
    rules.stop_voting().unwrap();
    assert!(rules.start_voting(false, &epoch).is_err());
    assert!(!rules.is_voting());
    rules.start_voting(false, &next).unwrap();
    assert_eq!(rules.consensus_state().unwrap().last_voted_round(), 5);
}

#[test]
fn failed_stop_disables_all_signing_until_explicit_start() {
    let (dir, mut rules) = test_utils::test_safety_rules();
    let signer = ValidatorSigner::from_int(0);
    let (epoch, qc) = test_utils::make_genesis(&signer);
    let request = test_utils::make_proposal_with_qc(1, qc, &signer, None);
    let marker = dir.path().join("storage.json.stopped");
    fs::create_dir(&marker).unwrap();
    assert!(rules.stop_voting().is_err());
    fs::remove_dir(marker).unwrap();
    rules.initialize(&epoch).unwrap();
    assert!(!rules.is_voting());
    assert!(rules.construct_and_sign_vote(&request).is_err());
    assert!(rules
        .sign_proposal(request.block().block_data().clone())
        .is_err());
    assert!(rules.sign_timeout(&Timeout::new(epoch.epoch, 1)).is_err());
    assert!(rules.start_voting(false, &epoch).is_err());
    rules.start_voting(true, &epoch).unwrap();
    rules.construct_and_sign_vote(&request).unwrap();
}

#[test]
fn write_failure_requires_explicit_recovery_from_disk() {
    let (dir, mut rules) = test_utils::test_safety_rules();
    let (epoch, _) = test_utils::make_genesis(&ValidatorSigner::from_int(0));
    let path = dir.path().join("storage.json");
    let away = dir.path().join("away");
    fs::rename(&path, &away).unwrap();
    assert!(rules.sign_timeout(&Timeout::new(epoch.epoch, 1)).is_err());
    assert!(!rules.is_voting());
    assert!(rules.consensus_state().is_err());
    assert!(rules.start_voting(true, &epoch).is_err());
    fs::rename(away, path).unwrap();
    rules.start_voting(true, &epoch).unwrap();
    assert_eq!(rules.consensus_state().unwrap().last_voted_round(), 0);
}

#[test]
fn reject_inconsistent_recovered_votes() {
    let (_dir, mut rules) = test_utils::test_safety_rules();
    let signer = ValidatorSigner::from_int(0);
    let other = ValidatorSigner::random([0x71; 32]);
    let (mut epoch, qc) = test_utils::make_genesis(&signer);
    let request = test_utils::make_proposal_with_qc(1, qc, &signer, None);
    let signed = rules.construct_and_sign_vote(&request).unwrap();
    for (author, key, number) in [
        (other.author(), &other, 1),
        (signer.author(), &other, 1),
        (signer.author(), &signer, 2),
    ] {
        let (_dir, mut storage) = test_utils::test_storage(&signer);
        let vote = Vote::new(
            signed.vote_data().clone(),
            author,
            signed.ledger_info().clone(),
            key,
        );
        storage
            .set_safety_data(SafetyData::new(number, 1, 0, Some(vote)))
            .unwrap();
        let mut restored =
            SafetyRules::new(storage, true, None, signer.author());
        epoch.epoch = number;
        restored.initialize(&epoch).unwrap();
        assert!(restored.recovered_vote(1).is_err());
        assert!(restored.construct_and_sign_vote(&request).is_err());
    }
}

#[test]
fn test() {
    for export_consensus_key in &[false, true] {
        suite::run_test_suite(&safety_rules(*export_consensus_key));
    }
}

fn safety_rules(export_consensus_key: bool) -> suite::Callback {
    Box::new(move || {
        let signer = ValidatorSigner::from_int(0);
        let (dir, storage) = test_utils::test_storage(&signer);
        let safety_rules = SafetyRules::new(
            storage,
            export_consensus_key,
            None,
            Default::default(),
        );
        (dir, safety_rules, signer, None)
    })
}
