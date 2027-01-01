// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    configurable_validator_signer::ConfigurableValidatorSigner,
    consensus_state::ConsensusState,
    error::Error,
    logging::{LogEntry, LogEvent, SafetyLogSchema},
    persistent_safety_storage::PersistentSafetyStorage,
};
use consensus_types::{
    block::Block,
    block_data::BlockData,
    common::{Author, Round},
    quorum_cert::QuorumCert,
    safety_data::SafetyData,
    timeout::Timeout,
    vote::Vote,
    vote_data::VoteData,
    vote_proposal::{MaybeSignedVoteProposal, VoteProposal},
};
use diem_crypto::{
    hash::{CryptoHash, HashValue},
    traits::Signature,
    PrivateKey,
};
use diem_logger::prelude::*;
use diem_types::{
    account_address::AccountAddress,
    block_info::BlockInfo,
    epoch_state::EpochState,
    ledger_info::LedgerInfo,
    validator_config::{ConsensusSignature, ConsensusVRFPrivateKey},
};
use log::error;
use serde::Serialize;
use std::cmp::Ordering;

/// @TODO consider a cache of verified QCs to cut down on verification costs
pub struct SafetyRules {
    persistent_storage: PersistentSafetyStorage,
    export_consensus_key: bool,
    // Voting may be enabled outside the committee (e.g. for elections).
    // A disabled voter never retains a signer.
    voting_enabled: bool,
    validator_signer: Option<ConfigurableValidatorSigner>,
    epoch_state: Option<EpochState>,
    vrf_private_key: Option<ConsensusVRFPrivateKey>,
}

impl SafetyRules {
    /// Constructs a new instance of SafetyRules with the given persistent
    /// storage and the consensus private keys
    pub fn new(
        persistent_storage: PersistentSafetyStorage,
        export_consensus_key: bool,
        vrf_private_key: Option<ConsensusVRFPrivateKey>,
        author: AccountAddress,
    ) -> Self {
        if let Ok(storage_author) = persistent_storage.author() {
            if storage_author != author {
                // TODO: After we allow non-voting nodes to not have a pos key,
                // we can panic here so pos-voting nodes can be aware of this
                // issue.
                diem_error!(
                    "author in secure_storage does not match PoS keys!"
                );
                error!("author in secure_storage does not match PoS keys!");
            }
        }
        Self {
            voting_enabled: !persistent_storage.handoff_pending(),
            persistent_storage,
            export_consensus_key,
            validator_signer: None,
            epoch_state: None,
            vrf_private_key,
        }
    }

    fn sign<T: Serialize + CryptoHash>(
        &self, message: &T,
    ) -> Result<ConsensusSignature, Error> {
        let signer = self.signer()?;
        signer.sign(message, &self.persistent_storage)
    }

    fn signer(&self) -> Result<&ConfigurableValidatorSigner, Error> {
        self.validator_signer
            .as_ref()
            .ok_or_else(|| Error::NotInitialized("validator_signer".into()))
    }

    fn epoch_state(&self) -> Result<&EpochState, Error> {
        self.epoch_state
            .as_ref()
            .ok_or_else(|| Error::NotInitialized("epoch_state".into()))
    }

    /// Check if the executed result extends the parent result.
    pub fn extension_check(
        vote_proposal: &VoteProposal,
    ) -> Result<VoteData, Error> {
        let proposed_block = vote_proposal.block();
        let new_tree = vote_proposal
            .accumulator_extension_proof()
            .verify(
                proposed_block
                    .quorum_cert()
                    .certified_block()
                    .executed_state_id(),
            )
            .map_err(|e| Error::InvalidAccumulatorExtension(e.to_string()))?;
        Ok(VoteData::new(
            proposed_block.gen_block_info(
                Default::default(),
                new_tree.version(),
                vote_proposal.next_epoch_state().cloned(),
                vote_proposal.pivot_decision().clone(),
            ),
            proposed_block.quorum_cert().certified_block().clone(),
        ))
    }

    /// Produces a LedgerInfo that either commits a block based upon the 3-chain
    /// commit rule or an empty LedgerInfo for no commit. The 3-chain commit
    /// rule is: B0 and its prefixes can be committed if there exist
    /// certified blocks B1 and B2 that satisfy: 1) B0 <- B1 <- B2 <--
    /// 2) round(B0) + 1 = round(B1), and
    /// 3) round(B1) + 1 = round(B2).
    pub fn construct_ledger_info(
        proposed_block: &Block, consensus_data_hash: HashValue,
    ) -> Result<LedgerInfo, Error> {
        let block2 = proposed_block.round();
        let block1 = proposed_block.quorum_cert().certified_block().round();
        let block0 = proposed_block.quorum_cert().parent_block().round();

        // verify 3-chain rule
        let next_round = |round: u64| {
            u64::checked_add(round, 1).ok_or(Error::IncorrectRound(round))
        };
        let commit =
            next_round(block0)? == block1 && next_round(block1)? == block2;

        // create a ledger info
        let commit_info = if commit {
            proposed_block.quorum_cert().parent_block().clone()
        } else {
            BlockInfo::empty()
        };

        Ok(LedgerInfo::new(commit_info, consensus_data_hash))
    }

    /// Second voting rule
    fn verify_and_update_preferred_round(
        &mut self, quorum_cert: &QuorumCert, safety_data: &mut SafetyData,
    ) -> Result<(), Error> {
        let preferred_round = safety_data.preferred_round;
        let one_chain_round = quorum_cert.certified_block().round();
        let two_chain_round = quorum_cert.parent_block().round();

        if one_chain_round < preferred_round {
            return Err(Error::IncorrectPreferredRound(
                one_chain_round,
                preferred_round,
            ));
        }

        match two_chain_round.cmp(&preferred_round) {
            Ordering::Greater => {
                safety_data.preferred_round = two_chain_round;
                diem_info!(SafetyLogSchema::new(
                    LogEntry::PreferredRound,
                    LogEvent::Update
                )
                .preferred_round(safety_data.preferred_round));
            }
            Ordering::Less => {
                diem_trace!(
                "2-chain round {} is lower than preferred round {} but 1-chain round {} is higher.",
                two_chain_round, preferred_round, one_chain_round
            );
            }
            Ordering::Equal => {}
        }
        Ok(())
    }

    /// This verifies whether the author of one proposal is the validator signer
    fn verify_author(&self, author: Option<Author>) -> Result<(), Error> {
        let validator_signer_author = &self.signer()?.author();
        let author = author.ok_or_else(|| {
            Error::InvalidProposal("No author found in the proposal".into())
        })?;
        if validator_signer_author != &author {
            return Err(Error::InvalidProposal(
                "Proposal author is not validator signer!".into(),
            ));
        }
        Ok(())
    }

    /// This verifies the epoch given against storage for consistent
    /// verification
    fn verify_epoch(
        &self, epoch: u64, safety_data: &SafetyData,
    ) -> Result<(), Error> {
        if epoch != safety_data.epoch {
            return Err(Error::IncorrectEpoch(epoch, safety_data.epoch));
        }

        Ok(())
    }

    /// First voting rule
    fn verify_and_update_last_vote_round(
        &self, round: Round, safety_data: &mut SafetyData,
    ) -> Result<(), Error> {
        if round <= safety_data.last_voted_round {
            return Err(Error::IncorrectLastVotedRound(
                round,
                safety_data.last_voted_round,
            ));
        }

        safety_data.last_voted_round = round;
        diem_info!(SafetyLogSchema::new(
            LogEntry::LastVotedRound,
            LogEvent::Update
        )
        .last_voted_round(safety_data.last_voted_round));

        Ok(())
    }

    /// This verifies a QC has valid signatures.
    fn verify_qc(&self, qc: &QuorumCert) -> Result<(), Error> {
        let epoch_state = self.epoch_state()?;

        qc.verify(&epoch_state.verifier())
            .map_err(|e| Error::InvalidQuorumCertificate(e.to_string()))?;
        Ok(())
    }

    // Internal functions mapped to the public interface to enable exhaustive
    // logging and metrics

    fn guarded_consensus_state(&mut self) -> Result<ConsensusState, Error> {
        let safety_data = self.safety_data()?;

        diem_info!(SafetyLogSchema::new(LogEntry::State, LogEvent::Update)
            .author(self.persistent_storage.author()?)
            .epoch(safety_data.epoch)
            .last_voted_round(safety_data.last_voted_round)
            .preferred_round(safety_data.preferred_round));

        Ok(ConsensusState::new(safety_data, self.signer().is_ok()))
    }

    fn guarded_initialize(
        &mut self, epoch_state: &EpochState,
    ) -> Result<(), Error> {
        let author = self.persistent_storage.author()?;
        let current_epoch = self.safety_data()?.epoch;

        if current_epoch > epoch_state.epoch {
            return Err(Error::IncorrectEpoch(
                epoch_state.epoch,
                current_epoch,
            ));
        }
        if current_epoch < epoch_state.epoch {
            self.set_safety_data(SafetyData::new(
                epoch_state.epoch,
                0,
                0,
                None,
            ))?;

            diem_info!(SafetyLogSchema::new(LogEntry::Epoch, LogEvent::Update)
                .epoch(epoch_state.epoch));
        } else {
            // A readable file may have been renamed but not yet synced.
            // Advancing the epoch above already syncs the replacement.
            self.persistent_storage.sync_all()?;
        }
        self.epoch_state = Some(epoch_state.clone());

        let expected_key = epoch_state.verifier().get_public_key(&author);
        let initialize_result = match expected_key {
            None => {
                diem_debug!(
                    "guarded_initialize: not a validator in epoch_set={:?}",
                    epoch_state
                );
                self.validator_signer = None;
                Ok(())
            }
            Some(expected_key) => {
                let current_key = self.signer().ok().map(|s| s.public_key());
                if current_key == Some(expected_key.clone()) {
                    diem_debug!(
                        SafetyLogSchema::new(
                            LogEntry::KeyReconciliation,
                            LogEvent::Success
                        ),
                        "in set",
                    );
                    Ok(())
                } else if self.export_consensus_key {
                    // Try to export the consensus key directly from storage.
                    match self
                        .persistent_storage
                        .consensus_key_for_version(expected_key.clone())
                    {
                        Ok(consensus_key) => {
                            if consensus_key.public_key() != expected_key {
                                Err(Error::ValidatorKeyNotFound("exported key does not match the expected key".into()))
                            } else {
                                self.validator_signer = Some(
                                    ConfigurableValidatorSigner::new_signer(
                                        author,
                                        consensus_key,
                                        self.vrf_private_key.clone(),
                                    ),
                                );
                                Ok(())
                            }
                        }
                        Err(Error::SecureStorageMissingDataError(error)) => {
                            Err(Error::ValidatorKeyNotFound(error))
                        }
                        Err(error) => Err(error),
                    }
                } else {
                    // Try to generate a signature over a test message to ensure
                    // the expected key is actually held in
                    // storage.
                    self.validator_signer =
                        Some(ConfigurableValidatorSigner::new_handle(
                            author,
                            expected_key.clone(),
                        ));
                    self.sign(&Timeout::new(0, 0)).and_then(|signature| {
                        signature
                            .verify(&Timeout::new(0, 0), &expected_key)
                            .map_err(|error| {
                                Error::ValidatorKeyNotFound(error.to_string())
                            })
                    })
                }
            }
        };
        initialize_result.map_err(|error| {
            diem_info!(SafetyLogSchema::new(
                LogEntry::KeyReconciliation,
                LogEvent::Error
            )
            .error(&error),);
            self.validator_signer = None;
            error
        })
    }

    fn guarded_construct_and_sign_vote(
        &mut self, maybe_signed_vote_proposal: &MaybeSignedVoteProposal,
    ) -> Result<Vote, Error> {
        // Exit early if we cannot sign
        self.signer()?;

        let vote_proposal = &maybe_signed_vote_proposal.vote_proposal;
        let proposed_block = vote_proposal.block();
        let mut safety_data = self.safety_data()?;

        self.verify_epoch(proposed_block.epoch(), &safety_data)?;

        // A retry must describe exactly the execution and commit we signed.
        // Timeout recovery has no new proposal and uses recovered_vote
        // directly.
        if let Some(vote) =
            self.verified_vote(&safety_data, proposed_block.round())?
        {
            let expected = Self::extension_check(vote_proposal)?;
            if vote.vote_data() != &expected
                || vote.ledger_info()
                    != &Self::construct_ledger_info(
                        proposed_block,
                        vote.ledger_info().consensus_data_hash(),
                    )?
            {
                return Err(Error::InvalidProposal(
                    "Proposal differs from the signed vote".into(),
                ));
            }
            return Ok(vote.clone());
        }

        self.verify_qc(proposed_block.quorum_cert())?;
        proposed_block
            .validate_signature(&self.epoch_state()?.verifier())
            .map_err(|error| Error::InternalError(error.to_string()))?;

        self.verify_and_update_preferred_round(
            proposed_block.quorum_cert(),
            &mut safety_data,
        )?;
        self.verify_and_update_last_vote_round(
            proposed_block.block_data().round(),
            &mut safety_data,
        )?;

        // Construct and sign vote
        let vote_data = Self::extension_check(vote_proposal)?;
        vote_data
            .verify()
            .map_err(|e| Error::InvalidProposal(e.to_string()))?;
        let author = self.signer()?.author();
        let ledger_info =
            Self::construct_ledger_info(proposed_block, vote_data.hash())?;
        let signature = self.sign(&ledger_info)?;
        let vote =
            Vote::new_with_signature(vote_data, author, ledger_info, signature);

        safety_data.last_vote = Some(vote.clone());
        self.set_safety_data(safety_data)?;

        Ok(vote)
    }

    fn verified_vote<'a>(
        &self, data: &'a SafetyData, round: Round,
    ) -> Result<Option<&'a Vote>, Error> {
        let Some(vote) = data
            .last_vote
            .as_ref()
            .filter(|v| v.vote_data().proposed().round() == round)
        else {
            return Ok(None);
        };
        self.verify_epoch(vote.epoch(), data)?;
        if vote.author() != self.signer()?.author()
            || round > data.last_voted_round
        {
            return Err(Error::InvalidProposal(
                "Vote inconsistent with signing history".into(),
            ));
        }
        vote.verify(self.epoch_state()?.verifier())
            .map_err(|e| Error::InvalidProposal(e.to_string()))?;
        Ok(Some(vote))
    }

    /// Recover a local vote for a timeout, even if the node stopped before
    /// writing the second copy to ConsensusDB or took over from another node.
    pub fn recovered_vote(
        &mut self, round: Round,
    ) -> Result<Option<Vote>, Error> {
        self.signer()?;
        let data = self.safety_data()?;
        self.verify_epoch(self.epoch_state()?.epoch, &data)?;
        Ok(self.verified_vote(&data, round)?.cloned())
    }

    fn guarded_sign_proposal(
        &mut self, block_data: BlockData,
    ) -> Result<Block, Error> {
        self.signer()?;
        self.verify_author(block_data.author())?;

        let mut safety_data = self.safety_data()?;
        self.verify_epoch(block_data.epoch(), &safety_data)?;

        if block_data.round() <= safety_data.last_voted_round {
            return Err(Error::InvalidProposal(format!(
                "Proposed round {} is not higher than last voted round {}",
                block_data.round(),
                safety_data.last_voted_round
            )));
        }

        if block_data.round() <= safety_data.last_proposed_round {
            return Err(Error::InvalidProposal(format!(
                "Proposed round {} is not higher than last proposed round {}",
                block_data.round(),
                safety_data.last_proposed_round
            )));
        }

        self.verify_qc(block_data.quorum_cert())?;
        self.verify_and_update_preferred_round(
            block_data.quorum_cert(),
            &mut safety_data,
        )?;

        // Reserve the round before signing, even if the preferred round did
        // not advance. Voting in this round must remain possible.
        safety_data.last_proposed_round = block_data.round();
        self.set_safety_data(safety_data)?;

        let signature = self.sign(&block_data)?;
        Ok(Block::new_proposal_from_block_data_and_signature(
            block_data, signature, None,
        ))
    }

    fn guarded_sign_timeout(
        &mut self, timeout: &Timeout,
    ) -> Result<ConsensusSignature, Error> {
        self.signer()?;

        let mut safety_data = self.safety_data()?;
        self.verify_epoch(timeout.epoch(), &safety_data)?;

        if timeout.round() <= safety_data.preferred_round {
            return Err(Error::IncorrectPreferredRound(
                timeout.round(),
                safety_data.preferred_round,
            ));
        }
        if timeout.round() < safety_data.last_voted_round {
            return Err(Error::IncorrectLastVotedRound(
                timeout.round(),
                safety_data.last_voted_round,
            ));
        }
        if timeout.round() > safety_data.last_voted_round {
            self.verify_and_update_last_vote_round(
                timeout.round(),
                &mut safety_data,
            )?;
            self.set_safety_data(safety_data)?;
        }

        let signature = self.sign(timeout)?;
        Ok(signature)
    }

    pub fn is_voting(&self) -> bool { self.voting_enabled }

    pub fn disable_voting(&mut self) {
        self.voting_enabled = false;
        self.validator_signer = None;
    }

    fn safety_data(&mut self) -> Result<SafetyData, Error> {
        self.persistent_storage
            .safety_data()
            .inspect_err(|_| self.disable_voting())
    }

    fn set_safety_data(&mut self, data: SafetyData) -> Result<(), Error> {
        self.persistent_storage
            .set_safety_data(data)
            .inspect_err(|_| self.disable_voting())
    }

    pub fn start_voting(
        &mut self, initialize: bool, epoch: &EpochState,
    ) -> Result<(), Error> {
        let previous = if initialize {
            if self.persistent_storage.handoff_pending() {
                return Err(Error::InternalError(
                    "Restore the saved voting state before starting".into(),
                ));
            }
            self.persistent_storage.invalidate_cache();
            None
        } else {
            if self.is_voting() {
                return Err(Error::InternalError(
                    "Cannot replace active voting history".into(),
                ));
            }
            Some(self.persistent_storage.begin_restore()?)
        };
        let initialized = self.guarded_initialize(epoch);
        match previous {
            Some(current) => {
                self.persistent_storage.finish_restore(current, initialized)
            }
            None => initialized,
        }
        .inspect_err(|_| self.disable_voting())?;
        self.voting_enabled = true;
        Ok(())
    }

    pub fn stop_voting(&mut self) -> Result<(), Error> {
        self.disable_voting();
        self.persistent_storage.save_for_handoff()
    }

    pub fn consensus_state(&mut self) -> Result<ConsensusState, Error> {
        let cb = || self.guarded_consensus_state();
        run_and_log(cb, |log| log, LogEntry::ConsensusState)
    }

    pub fn initialize(
        &mut self, epoch_state: &EpochState,
    ) -> Result<(), Error> {
        // Epoch changes must not recreate signing history during a handoff.
        if !self.is_voting() {
            return Ok(());
        }
        let cb = || self.guarded_initialize(epoch_state);
        run_and_log(cb, |log| log, LogEntry::Initialize)
            .inspect_err(|_| self.disable_voting())
    }

    pub fn construct_and_sign_vote(
        &mut self, maybe_signed_vote_proposal: &MaybeSignedVoteProposal,
    ) -> Result<Vote, Error> {
        let round = maybe_signed_vote_proposal.vote_proposal.block().round();
        let cb =
            || self.guarded_construct_and_sign_vote(maybe_signed_vote_proposal);
        run_and_log(cb, |log| log.round(round), LogEntry::ConstructAndSignVote)
    }

    pub fn sign_proposal(
        &mut self, block_data: BlockData,
    ) -> Result<Block, Error> {
        let round = block_data.round();
        let cb = || self.guarded_sign_proposal(block_data);
        run_and_log(cb, |log| log.round(round), LogEntry::SignProposal)
    }

    pub fn sign_timeout(
        &mut self, timeout: &Timeout,
    ) -> Result<ConsensusSignature, Error> {
        let cb = || self.guarded_sign_timeout(timeout);
        run_and_log(cb, |log| log.round(timeout.round()), LogEntry::SignTimeout)
    }
}

fn run_and_log<F, L, R>(
    callback: F, log_cb: L, log_entry: LogEntry,
) -> Result<R, Error>
where
    F: FnOnce() -> Result<R, Error>,
    L: for<'a> Fn(SafetyLogSchema<'a>) -> SafetyLogSchema<'a>,
{
    diem_debug!(log_cb(SafetyLogSchema::new(log_entry, LogEvent::Request)));
    callback()
        .map(|v| {
            diem_info!(log_cb(SafetyLogSchema::new(
                log_entry,
                LogEvent::Success
            )));
            v
        })
        .map_err(|err| {
            diem_error!(log_cb(SafetyLogSchema::new(
                log_entry,
                LogEvent::Error
            ))
            .error(&err));
            err
        })
}
