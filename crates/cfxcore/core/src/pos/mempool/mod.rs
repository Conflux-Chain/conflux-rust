// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

#![forbid(unsafe_code)]
// Increase recursion limit to allow for use of select! macro.

//! Mempool is used to hold transactions that have been submitted but not yet
//! agreed upon and executed.
//!
//! **Flow**: AC sends transactions into mempool which holds them for a period
//! of time before sending them into consensus.  When a new transaction is
//! added, Mempool shares this transaction with other nodes in the system.  This
//! is a form of “shared mempool” in that transactions between mempools are
//! shared with other validators.  This helps maintain a pseudo global ordering
//! since when a validator receives a transaction from another mempool, it will
//! be ordered when added in the ordered queue of the recipient validator. To
//! reduce network consumption, in “shared mempool” each validator is
//! responsible for delivery of its own transactions (we don't rebroadcast
//! transactions originated on a different peer). Also we only broadcast
//! transactions that have some chance to be included in next block: their
//! sequence number equals to the next sequence number of account or sequential
//! to it. For example, if the current sequence number for an account is 2 and
//! local mempool contains transactions with sequence numbers 2,3,4,7,8, then
//! only transactions 2, 3 and 4 will be broadcast.
//!
//! Consensus pulls transactions from mempool rather than mempool pushing into
//! consensus. Mempool doesn't track which transactions have already been sent
//! to Consensus; on each `get_block` request Consensus forwards a set of
//! transactions that were pulled from Mempool but not yet committed, so
//! Mempool can stay agnostic about Consensus proposal branches. Once a
//! transaction is fully executed and written to storage, Consensus notifies
//! Mempool and the transaction is dropped.
//!
//! **Internals**: Mempool is modeled as
//! `HashMap<AccountAddress, AccountTransactions>` plus a TTL index used only
//! for expiration/GC. There is no priority ordering — the PoS mempool carries
//! only PoS-specific transactions (Election, PivotDecision, BLS signatures),
//! not user traffic, so gas-price ranking does not apply. `get_block` iterates
//! accounts, returning sequence-number-ordered transactions per account while
//! skipping those that Consensus has already seen.
//!
//! Mempool caps both total transaction count and per-account count to bound
//! memory use.
//!
//! Transactions in Mempool have two types of expirations: systemTTL and
//! client-specified expiration. Once we hit either of those, the transaction is
//! removed from Mempool. SystemTTL is checked periodically in the background,
//! while the client-specified expiration is checked on every Consensus commit
//! request. We use a separate system TTL to ensure that a transaction won't
//! remain stuck in Mempool forever, even if Consensus doesn't make progress

pub use shared_mempool::{
    bootstrap, network,
    types::{
        CommitNotification, CommitResponse, CommittedTransaction,
        ConsensusRequest, ConsensusResponse, MempoolClientSender,
        SubmissionStatus, TransactionExclusion,
    },
};

mod core_mempool;
mod logging;
mod shared_mempool;

// Leave 7.5 MiB of the packet budget for staking events, certificates and
// framing beyond the signed transactions selected from the pool.
pub(super) const MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;

#[cfg(test)]
pub(super) fn test_disputes() -> (
    diem_types::term_state::NodeID,
    [diem_types::transaction::SignedTransaction; 2],
) {
    use consensus_types::block::{
        block_test_utils::{certificate_for_genesis, random_payload},
        Block,
    };
    use diem_types::{
        term_state::NodeID,
        transaction::{ConflictSignature, DisputePayload, RawTransaction},
        validator_signer::ValidatorSigner,
    };

    let keys = ValidatorSigner::from_int(1);
    let node = NodeID::new(keys.public_key(), keys.vrf_public_key().unwrap());
    let signer =
        ValidatorSigner::new(node.addr, keys.private_key().clone(), None);
    let reporter = ValidatorSigner::from_int(2);
    let qc = certificate_for_genesis();
    let proposal = |payload, time| {
        let block = Block::new_proposal(payload, 1, time, qc.clone(), &signer);
        bcs::to_bytes(&block).unwrap()
    };
    let first = proposal(vec![], 1);
    let disputes = [vec![], random_payload(1)].map(|payload| {
        let evidence = DisputePayload {
            address: node.addr,
            bls_pub_key: node.public_key.clone(),
            vrf_pub_key: node.vrf_public_key.clone(),
            conflicting_votes: ConflictSignature::Proposal((
                first.clone(),
                proposal(payload, 2),
            )),
        };
        RawTransaction::new_dispute(reporter.author(), evidence)
            .sign(reporter.private_key())
            .unwrap()
            .into_inner()
    });
    (node, disputes)
}
