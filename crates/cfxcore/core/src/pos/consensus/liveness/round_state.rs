// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{fmt, sync::Arc, time::Duration};

use futures::channel::mpsc;
use serde::Serialize;

use consensus_types::{
    common::Round, quorum_cert::QuorumCert, sync_info::SyncInfo, vote::Vote,
};
use diem_logger::{prelude::*, Schema};
use diem_types::{
    ledger_info::LedgerInfoWithSignatures,
    validator_verifier::ValidatorVerifier,
};

use crate::pos::consensus::{
    pending_votes::{PendingVotes, VoteReceptionResult},
    util::time_service::{SendTask, TimeService},
};

/// A reason for starting a new round: introduced for monitoring / debug
/// purposes.
#[derive(Serialize, Eq, Debug, PartialEq)]
pub enum NewRoundReason {
    QCReady,
    Timeout,
}

impl fmt::Display for NewRoundReason {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            NewRoundReason::QCReady => write!(f, "QCReady"),
            NewRoundReason::Timeout => write!(f, "TCReady"),
        }
    }
}

/// NewRoundEvents produced by RoundState are guaranteed to be monotonically
/// increasing. NewRoundEvents are consumed by the rest of the system: they can
/// cause sending new proposals or voting for some proposals that wouldn't have
/// been voted otherwise. The duration is populated for debugging and testing
#[derive(Debug, PartialEq, Eq)]
pub struct NewRoundEvent {
    pub round: Round,
    pub reason: NewRoundReason,
    pub timeout: Duration,
    proposal_votes: Option<LedgerInfoWithSignatures>,
}

impl NewRoundEvent {
    /// A synced QC can advance the round before local vote collection ends.
    /// Only add verified votes for the exact ledger info in the proposal QC.
    pub(super) fn proposal_quorum_cert(self, hqc: &QuorumCert) -> QuorumCert {
        let Some(votes) = self.proposal_votes.filter(|votes| {
            votes.ledger_info() == hqc.ledger_info().ledger_info()
        }) else {
            return hqc.clone();
        };
        let mut signed = hqc.ledger_info().clone();
        for (author, signature) in votes.signatures() {
            if !signed.signatures().contains_key(author) {
                signed.add_signature(*author, signature.clone());
            }
        }
        QuorumCert::new(hqc.vote_data().clone(), signed)
    }
}

impl fmt::Display for NewRoundEvent {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "NewRoundEvent: [round: {}, reason: {}, timeout: {:?}]",
            self.round, self.reason, self.timeout
        )
    }
}

/// Determines the maximum round duration based on the round difference between
/// the current round and the committed round
pub trait RoundTimeInterval: Send + Sync + 'static {
    /// Use the index of the round after the highest quorum certificate to
    /// commit a block and return the duration for this round
    ///
    /// Round indices start at 0 (round index = 0 is the first round after the
    /// round that led to the highest committed round).  Given that round r
    /// is the highest round to commit a block, then round index 0 is round
    /// r+1.  Note that for genesis does not follow the 3-chain rule for
    /// commits, so round 1 has round index 0.  For example, if one wants to
    /// calculate the round duration of round 6 and the highest committed round
    /// is 3 (meaning the highest round to commit a block is round 5, then
    /// the round index is 0.
    fn get_round_duration(
        &self, round_index_after_committed_qc: usize,
    ) -> Duration;
}

/// Round durations increase exponentially
/// Basically time interval is base * mul^power
/// Where power=max(rounds_since_qc, max_exponent)
#[derive(Clone)]
pub struct ExponentialTimeInterval {
    // Initial time interval duration after a successful quorum commit.
    base_ms: u64,
    // By how much we increase interval every time
    exponent_base: f64,
    // Maximum time interval won't exceed base * mul^max_pow.
    // Theoretically, setting it means
    // that we rely on synchrony assumptions when the known max messaging delay
    // is max_interval.  Alternatively, we can consider using max_interval
    // to meet partial synchrony assumptions where while delta is unknown,
    // it is <= max_interval.
    max_exponent: usize,
}

impl ExponentialTimeInterval {
    #[cfg(any(test, feature = "fuzzing"))]
    #[allow(unused)]
    pub fn fixed(duration: Duration) -> Self { Self::new(duration, 1.0, 0) }

    pub fn new(
        base: Duration, exponent_base: f64, max_exponent: usize,
    ) -> Self {
        assert!(
            max_exponent < 32,
            "max_exponent for RoundStateTimeInterval should be <32"
        );
        assert!(
            exponent_base.powf(max_exponent as f64).ceil()
                < f64::from(u32::MAX),
            "Maximum interval multiplier should be less then u32::Max"
        );
        ExponentialTimeInterval {
            base_ms: base.as_millis() as u64, /* any reasonable ms timeout
                                               * fits u64 perfectly */
            exponent_base,
            max_exponent,
        }
    }
}

impl RoundTimeInterval for ExponentialTimeInterval {
    fn get_round_duration(
        &self, round_index_after_committed_qc: usize,
    ) -> Duration {
        let pow = round_index_after_committed_qc.min(self.max_exponent) as u32;
        let base_multiplier = self.exponent_base.powf(f64::from(pow));
        let duration_ms =
            ((self.base_ms as f64) * base_multiplier).ceil() as u64;
        Duration::from_millis(duration_ms)
    }
}

/// `RoundState` contains information about a specific round and moves forward
/// when receives new certificates.
///
/// A round `r` starts in the following cases:
/// * there is a QuorumCert for round `r-1`,
/// * there is a TimeoutCertificate for round `r-1`.
///
/// Round interval calculation is the responsibility of the
/// RoundStateTimeoutInterval trait. It depends on the delta between the current
/// round and the highest committed round (the intuition is that we want to
/// exponentially grow the interval the further the current round is from the
/// last committed round).
///
/// Whenever a new round starts a local timeout is set following the round
/// interval. This local timeout is going to send the timeout events once in
/// interval until the new round starts.
pub struct RoundState {
    // Determines the time interval for a round given the number of
    // non-committed rounds since last commit.
    time_interval: Box<dyn RoundTimeInterval>,
    // Highest known committed round as reported by the caller. The caller
    // might choose not to inform the RoundState about certain committed
    // rounds (e.g., NIL blocks): in this case the committed round in
    // RoundState might lag behind the committed round of a block tree.
    highest_committed_round: Round,
    // Current round is max{highest_qc, highest_tc} + 1.
    current_round: Round,
    // The deadline for the next local timeout event. It is reset every time a
    // new round start, or a previous deadline expires.
    // Represents as Duration since UNIX_EPOCH.
    current_round_deadline: Duration,
    // Service for timer
    time_service: Arc<dyn TimeService>,
    // To send local timeout events to the subscriber (e.g., SMR)
    timeout_sender: mpsc::Sender<(u64, Round)>,
    // To send timeout events for proposal selection to the subscriber (e.g.,
    // SMR)
    proposal_timeout_sender: mpsc::Sender<(u64, Round)>,
    new_round_timeout_sender: mpsc::Sender<(u64, Round)>,
    new_round_sent: bool,
    // Votes received for the current round.
    pending_votes: PendingVotes,
    // Vote sent locally for the current round.
    vote_sent: Option<Vote>,
}

#[derive(Default, Schema)]
pub struct RoundStateLogSchema<'a> {
    round: Option<Round>,
    committed_round: Option<Round>,
    #[schema(display)]
    pending_votes: Option<&'a PendingVotes>,
    #[schema(display)]
    self_vote: Option<&'a Vote>,
}

impl<'a> RoundStateLogSchema<'a> {
    pub fn new(round_state: Option<&'a RoundState>) -> Self {
        match round_state {
            Some(state) => Self {
                round: Some(state.current_round),
                committed_round: Some(state.highest_committed_round),
                pending_votes: Some(&state.pending_votes),
                self_vote: state.vote_sent.as_ref(),
            },
            None => Self::default(),
        }
    }
}

impl RoundState {
    pub fn new(
        time_interval: Box<dyn RoundTimeInterval>,
        time_service: Arc<dyn TimeService>,
        timeout_sender: mpsc::Sender<(u64, Round)>,
        proposal_timeout_sender: mpsc::Sender<(u64, Round)>,
        new_round_timeout_sender: mpsc::Sender<(u64, Round)>,
    ) -> Self {
        Self {
            time_interval,
            highest_committed_round: 0,
            current_round: 0,
            current_round_deadline: time_service.get_current_timestamp(),
            time_service,
            timeout_sender,
            proposal_timeout_sender,
            new_round_timeout_sender,
            new_round_sent: false,
            pending_votes: PendingVotes::new(),
            vote_sent: None,
        }
    }

    /// Return the current round.
    pub fn current_round(&self) -> Round { self.current_round }

    /// Returns deadline for current round
    pub fn current_round_deadline(&self) -> Duration {
        self.current_round_deadline
    }

    /// In case the local timeout corresponds to the current round, reset the
    /// timeout and return true. Otherwise ignore and return false.
    pub fn process_local_timeout(&mut self, epoch_round: (u64, Round)) -> bool {
        diem_info!(round = epoch_round.1, "Local timeout");
        self.setup_timeout(epoch_round.0);
        true
    }

    /// Notify the RoundState about the potentially new QC, TC, and highest
    /// committed round. Note that some of these values might not be
    /// available by the caller.
    pub fn process_certificates(
        &mut self, sync_info: SyncInfo,
    ) -> Option<NewRoundEvent> {
        if sync_info.highest_commit_round() > self.highest_committed_round {
            self.highest_committed_round = sync_info.highest_commit_round();
        }
        let new_round = sync_info.highest_round() + 1;
        if new_round > self.current_round {
            // Start a new round.
            self.current_round = new_round;
            self.new_round_sent = false;
            let votes =
                std::mem::replace(&mut self.pending_votes, PendingVotes::new());
            self.clear_vote();
            let timeout = self.setup_timeout(sync_info.epoch());
            // The new round reason is QCReady in case both QC and TC are equal
            let new_round_reason =
                if sync_info.highest_timeout_certificate().is_none() {
                    NewRoundReason::QCReady
                } else {
                    NewRoundReason::Timeout
                };
            let new_round_event = NewRoundEvent {
                round: self.current_round,
                reason: new_round_reason,
                timeout,
                proposal_votes: votes
                    .into_votes_for(sync_info.highest_quorum_cert()),
            };
            diem_debug!(
                round = new_round,
                "Starting new round: {}",
                new_round_event
            );
            return Some(new_round_event);
        }
        None
    }

    pub fn insert_vote(
        &mut self, vote: &Vote, verifier: &ValidatorVerifier,
    ) -> VoteReceptionResult {
        if vote.vote_data().proposed().round() == self.current_round {
            self.pending_votes.insert_vote(vote, verifier)
        } else {
            VoteReceptionResult::UnexpectedRound(
                vote.vote_data().proposed().round(),
                self.current_round,
            )
        }
    }

    pub fn record_vote(&mut self, vote: Vote) {
        if vote.vote_data().proposed().round() == self.current_round {
            self.vote_sent = Some(vote);
        }
    }

    pub fn vote_sent(&self) -> Option<Vote> { self.vote_sent.clone() }

    pub fn clear_vote(&mut self) { self.vote_sent = None; }

    pub fn get_round_certificate(
        &self, verifier: &ValidatorVerifier,
    ) -> VoteReceptionResult {
        self.pending_votes.get_certificate(verifier)
    }

    /// Setup the timeout task and return the duration of the current timeout
    fn setup_timeout(&mut self, epoch: u64) -> Duration {
        let timeout_sender = self.timeout_sender.clone();
        let timeout = self.setup_deadline();
        diem_trace!(
            "Scheduling timeout of {} ms for round {}",
            timeout.as_millis(),
            self.current_round
        );
        self.time_service.run_after(
            timeout,
            SendTask::make(timeout_sender, (epoch, self.current_round)),
        );
        timeout
    }

    /// Setup the current round deadline and return the duration of the current
    /// round
    fn setup_deadline(&mut self) -> Duration {
        let round_index_after_committed_round =
            self.get_round_index_after_committed_round();
        let timeout = self
            .time_interval
            .get_round_duration(round_index_after_committed_round);
        let now = self.time_service.get_current_timestamp();
        diem_debug!(
            round = self.current_round,
            "{:?} passed since the previous deadline.",
            now.checked_sub(self.current_round_deadline)
                .map_or("0 ms".to_string(), |v| format!("{:?}", v))
        );
        diem_debug!(
            round = self.current_round,
            "Set round deadline to {:?} from now",
            timeout
        );
        self.current_round_deadline = now + timeout;
        timeout
    }

    /// Setup the timeout task and return the duration of the current timeout
    pub fn setup_proposal_timeout(&self, epoch: u64) -> Duration {
        let proposal_timeout_sender = self.proposal_timeout_sender.clone();
        let timeout = self.setup_proposal_deadline();
        diem_trace!(
            "Scheduling proposal selection timeout of {} ms for round {}",
            timeout.as_millis(),
            self.current_round
        );
        self.time_service.run_after(
            timeout,
            SendTask::make(
                proposal_timeout_sender,
                (epoch, self.current_round),
            ),
        );
        timeout
    }

    /// Setup the timeout task and return the duration of the current timeout
    pub fn setup_new_round_timeout(&mut self, epoch: u64) -> Option<Duration> {
        if self.new_round_sent {
            return None;
        }
        let new_round_timeout_sender = self.new_round_timeout_sender.clone();
        let timeout = self.setup_new_round_deadline();
        diem_trace!(
            "Scheduling new round timeout of {} ms for round {}",
            timeout.as_millis(),
            self.current_round
        );
        self.time_service.run_after(
            timeout,
            SendTask::make(
                new_round_timeout_sender,
                (epoch, self.current_round),
            ),
        );
        self.new_round_sent = true;
        Some(timeout)
    }

    /// TODO(lpl): Decide a proper timeout setting.
    /// Currently it's set to half the round timeout.
    fn setup_proposal_deadline(&self) -> Duration {
        let round_index_after_committed_round =
            self.get_round_index_after_committed_round();
        let timeout = self
            .time_interval
            .get_round_duration(round_index_after_committed_round)
            / 2;
        diem_debug!(
            round = self.current_round,
            "Set proposal selection deadline to {:?} from now",
            timeout
        );
        timeout
    }

    fn setup_new_round_deadline(&self) -> Duration {
        let round_index_after_committed_round =
            self.get_round_index_after_committed_round();
        let timeout = self
            .time_interval
            .get_round_duration(round_index_after_committed_round)
            / 2;
        diem_debug!(
            round = self.current_round,
            "Set proposal selection deadline to {:?} from now",
            timeout
        );
        timeout
    }

    fn get_round_index_after_committed_round(&self) -> usize {
        let round_index_after_committed_round = {
            if self.highest_committed_round == 0 {
                // Genesis doesn't require the 3-chain rule for commit, hence
                // start the index at the round after genesis.
                self.current_round - 1
            } else if self.current_round < self.highest_committed_round + 3 {
                0
            } else {
                self.current_round - self.highest_committed_round - 3
            }
        } as usize;
        round_index_after_committed_round
    }

    pub fn vote_received(&self, vote: &Vote) -> bool {
        self.pending_votes.vote_received(vote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pos::consensus::util::mock_time_service::SimulatedTimeService;
    use consensus_types::{
        block::Block, proposal_msg::ProposalMsg, vote_data::VoteData,
    };
    use diem_crypto::hash::CryptoHash;
    use diem_types::{
        block_info::BlockInfo, ledger_info::LedgerInfo,
        validator_signer::ValidatorSigner,
        validator_verifier::random_validator_verifier,
    };

    fn certificate(round: Round, signers: &[ValidatorSigner]) -> QuorumCert {
        let data = VoteData::new(
            BlockInfo::random(round),
            BlockInfo::random(round - 1),
        );
        let info = LedgerInfo::new(BlockInfo::random(round - 2), data.hash());
        let signatures = signers
            .iter()
            .map(|s| (s.author(), s.sign(&info)))
            .collect();
        QuorumCert::new(data, LedgerInfoWithSignatures::new(info, signatures))
    }

    #[test]
    fn proposal_includes_matching_votes_across_round_change() {
        let (signers, verifier) = random_validator_verifier(4, None, false);
        let qc = certificate(3, &signers[..3]);
        let sync = SyncInfo::new(qc.clone(), qc.clone(), None);
        sync.verify(&verifier).unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let mut state = RoundState::new(
            Box::new(ExponentialTimeInterval::fixed(Duration::from_secs(1))),
            Arc::new(SimulatedTimeService::new()),
            tx.clone(),
            tx.clone(),
            tx,
        );
        state.current_round = 3;
        // Local votes overlap the QC but need not form a quorum of their own.
        for signer in &signers[2..] {
            let vote = Vote::new(
                qc.vote_data().clone(),
                signer.author(),
                qc.ledger_info().ledger_info().clone(),
                signer,
            );
            vote.verify(&verifier).unwrap();
            assert!(matches!(
                state.insert_vote(&vote, &verifier),
                VoteReceptionResult::VoteAdded(_)
            ));
        }

        let event = state.process_certificates(sync.clone()).unwrap();
        assert_eq!(event.round, 4);
        let proposed = event.proposal_quorum_cert(&qc);
        assert_eq!(proposed.vote_data(), qc.vote_data());
        assert_eq!(
            proposed.ledger_info().ledger_info(),
            qc.ledger_info().ledger_info()
        );
        assert_eq!(qc.ledger_info().signatures().len(), 3);
        let signatures = proposed.ledger_info().signatures();
        assert_eq!(signatures.len(), 4);
        assert_eq!(verifier.extra_vote_count(signatures.keys()).unwrap(), 1);

        let block = Block::new_proposal(vec![], 4, 1, proposed, &signers[0]);
        ProposalMsg::new(block, sync)
            .verify(&verifier, &[])
            .unwrap();
    }

    #[test]
    fn proposal_keeps_a_different_highest_certificate_unchanged() {
        let (signers, verifier) = random_validator_verifier(4, None, false);
        let previous = certificate(3, &signers);
        let hqc = certificate(4, &signers[..3]);
        let event = NewRoundEvent {
            round: 5,
            reason: NewRoundReason::Timeout,
            timeout: Duration::from_secs(1),
            proposal_votes: Some(previous.ledger_info().clone()),
        };
        let proposed = event.proposal_quorum_cert(&hqc);
        assert_eq!(proposed, hqc);
        proposed.verify(&verifier).unwrap();
    }
}
