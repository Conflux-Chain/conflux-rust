// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{test_utils, tests::suite, Error, SafetyRules};
use diem_config::config::SafetyRulesConfig;
use diem_types::validator_signer::ValidatorSigner;
use tempfile::TempDir;

#[test]
fn proposal_round_survives_restart_before_voting() {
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
    restarted.construct_and_sign_vote(&request).unwrap();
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
