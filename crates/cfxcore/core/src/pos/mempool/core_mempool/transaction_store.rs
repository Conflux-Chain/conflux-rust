// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::pos::mempool::{
    core_mempool::{
        index::{
            AccountTransactionIter, AccountTransactions, TTLIndex,
            TimelineIndex,
        },
        transaction::MempoolTransaction,
    },
    logging::{LogEntry, LogEvent, LogSchema, TxnsLog},
    MAX_BATCH_BYTES,
};
use diem_config::config::MempoolConfig;
use diem_crypto::{hash::CryptoHash, HashValue};
use diem_logger::prelude::*;
use diem_types::{
    account_address::AccountAddress,
    mempool_status::{MempoolStatus, MempoolStatusCode},
    transaction::{SignedTransaction, TransactionPayload},
};
use std::{
    collections::{hash_map::Values, HashMap, HashSet},
    time::Duration,
};

// With the default limits, a signed block with 300 QC signatures, 999
// election transactions and one aggregated pivot is about 522 KiB.
// A signed dispute carrying two such blocks needs just over 1 MiB.
// Allow 2 MiB for headroom while limiting one dispute to a quarter of
// the 8 MiB batch budget. This cap applies only to local mempool admission
// and does not affect block validation.
const MAX_DISPUTE_BYTES: usize = 2 * 1024 * 1024;

/// TransactionStore is in-memory storage for all transactions in mempool.
pub struct TransactionStore {
    // normal transactions
    transactions: AccountTransactions,
    // pivot decision helper structure
    pivot_decisions: HashMap<HashValue, HashSet<(AccountAddress, HashValue)>>,

    // Evicts txns after `system_transaction_timeout` so stalled commit
    // callbacks cannot clog the mempool indefinitely.
    system_ttl_index: TTLIndex,
    timeline_index: TimelineIndex,

    // Per-sender cap against Byzantine spam. Invariant: every removal
    // of `self.transactions` must route through `index_remove`.
    per_sender_count: HashMap<AccountAddress, usize>,
    capacity_per_sender: usize,
}

pub type PivotDecisionIter<'a> =
    Values<'a, HashValue, HashSet<(AccountAddress, HashValue)>>;

impl TransactionStore {
    pub(crate) fn new(config: &MempoolConfig) -> Self {
        assert!(
            config.capacity_per_sender > 0,
            "mempool.capacity_per_sender must be > 0",
        );
        Self {
            // main DS
            transactions: AccountTransactions::new(),
            pivot_decisions: HashMap::new(),

            // various indexes
            system_ttl_index: TTLIndex::new(Box::new(
                |t: &MempoolTransaction| t.expiration_time,
            )),
            timeline_index: TimelineIndex::new(),

            per_sender_count: HashMap::new(),
            capacity_per_sender: config.capacity_per_sender,
        }
    }

    /// Fetch transaction by account address + hash.
    pub(crate) fn get(&self, hash: &HashValue) -> Option<SignedTransaction> {
        if let Some(txn) = self.transactions.get(hash) {
            return Some(txn.txn.clone());
        }
        None
    }

    /// Fetch pivot decisions by pivot hash.
    pub(crate) fn get_pivot_decisions(
        &self, hash: &HashValue,
    ) -> Vec<HashValue> {
        if let Some(decisions) = self.pivot_decisions.get(hash) {
            decisions
                .iter()
                .map(|(_, tx_hash)| tx_hash.clone())
                .collect::<_>()
        } else {
            vec![]
        }
    }

    /// Insert transaction into TransactionStore. Performs validation checks and
    /// updates indexes.
    pub(crate) fn insert(
        &mut self, mut txn: MempoolTransaction,
    ) -> MempoolStatus {
        // Every timeline entry must fit in a fresh broadcast on its own.
        let limit = match txn.txn.payload() {
            TransactionPayload::Dispute(_) => MAX_DISPUTE_BYTES,
            _ => MAX_BATCH_BYTES,
        };
        if txn.encoded_size > limit {
            return MempoolStatus::new(MempoolStatusCode::VmError)
                .with_message(format!(
                    "Signed PoS transaction exceeds {limit} bytes"
                ));
        }
        let address = txn.get_sender();
        let hash = txn.get_hash();
        let has_tx = self.get(&hash).is_some();

        if has_tx {
            return MempoolStatus::new(MempoolStatusCode::Accepted);
        }

        // Only the payload is signed, so a validator could mint distinct-hash
        // duplicates of one vote by varying `chain_id`; keep one per sender.
        if let TransactionPayload::PivotDecision(pivot_decision) =
            txn.txn.payload()
        {
            let already_voted = self
                .pivot_decisions
                .get(&pivot_decision.hash())
                .is_some_and(|set| {
                    set.iter().any(|(addr, _)| *addr == address)
                });
            if already_voted {
                return MempoolStatus::new(MempoolStatusCode::Accepted);
            }
        }

        let sender_entry = self.per_sender_count.entry(address).or_insert(0);
        if *sender_entry >= self.capacity_per_sender {
            let sender_count = *sender_entry;
            // Rate-limited so a sustained attack doesn't flood logs.
            diem_sample!(
                SampleRate::Duration(Duration::from_secs(60)),
                diem_warn!(
                    sender = %address,
                    sender_count = sender_count,
                    cap = self.capacity_per_sender,
                    "mempool: per-sender capacity reached, rejecting txn",
                )
            );
            return MempoolStatus::new(MempoolStatusCode::TooManyTransactions)
                .with_message(format!(
                    "sender {} already has {} transactions (cap {})",
                    address, sender_count, self.capacity_per_sender,
                ));
        }
        *sender_entry += 1;

        self.timeline_index.insert(&mut txn);
        self.system_ttl_index.insert(&txn);

        if let TransactionPayload::PivotDecision(pivot_decision) =
            txn.txn.payload()
        {
            let pivot_decision_hash = pivot_decision.hash();
            self.pivot_decisions
                .entry(pivot_decision_hash)
                .or_insert_with(HashSet::new);
            if let Some(account_decision) =
                self.pivot_decisions.get_mut(&pivot_decision_hash)
            {
                diem_debug!("txpool::insert pivot {:?}", hash);
                account_decision.insert((address, hash));
            }
            self.transactions.insert(hash, txn, true);
        } else {
            self.transactions.insert(hash, txn, false);
        }
        diem_debug!(
            LogSchema::new(LogEntry::AddTxn)
                .txns(TxnsLog::new_txn(address, hash)),
            hash = hash,
            has_tx = has_tx
        );

        MempoolStatus::new(MempoolStatusCode::Accepted)
    }

    /// Handles transaction commit: deletes the transaction and cleans up
    /// its entries in the timeline and TTL indexes.
    pub(crate) fn commit_transaction(&mut self, hash: HashValue) {
        let mut txns_log = TxnsLog::new();
        if let Some(transaction) = self.transactions.remove(&hash) {
            txns_log.add(transaction.get_sender(), transaction.get_hash());
            self.index_remove(&transaction);
            // handle pivot decision
            let payload = transaction.txn.into_raw_transaction().into_payload();
            if let TransactionPayload::PivotDecision(pivot_decision) = payload {
                let pivot_decision_hash = pivot_decision.hash();
                if let Some(indices) =
                    self.pivot_decisions.remove(&pivot_decision_hash)
                {
                    for (_, hash) in indices {
                        if let Some(txn) = self.transactions.remove(&hash) {
                            txns_log.add(txn.get_sender(), txn.get_hash());
                            self.index_remove(&txn);
                        }
                    }
                }
            }
        }
        diem_debug!(LogSchema::new(LogEntry::CleanCommittedTxn).txns(txns_log));
    }

    /// Removes transaction from all indexes.
    fn index_remove(&mut self, txn: &MempoolTransaction) {
        self.system_ttl_index.remove(&txn);
        self.timeline_index.remove(&txn);
        let sender = txn.get_sender();
        debug_assert!(
            self.per_sender_count.contains_key(&sender),
            "per_sender_count missing entry for {} at index_remove",
            sender,
        );
        if let Some(count) = self.per_sender_count.get_mut(&sender) {
            *count -= 1;
            if *count == 0 {
                self.per_sender_count.remove(&sender);
            }
        }
    }

    /// Read `count` transactions from timeline since `timeline_id`.
    /// Returns block of transactions and new last_timeline_id.
    pub(crate) fn read_timeline(
        &self, timeline_id: u64, count: usize, mut remaining_bytes: usize,
    ) -> (Vec<SignedTransaction>, u64) {
        let mut batch = vec![];
        let mut last_timeline_id = timeline_id;
        for (id, hash) in self
            .timeline_index
            .timeline_range(timeline_id, u64::MAX)
            .take(count)
        {
            if let Some(txn) = self.transactions.get(hash) {
                // End at the last included ID so a retry covers exactly
                // this prefix and the next broadcast resumes at the first
                // deferred transaction.
                let Some(left) = remaining_bytes.checked_sub(txn.encoded_size)
                else {
                    break;
                };
                remaining_bytes = left;
                batch.push(txn.txn.clone());
                last_timeline_id = id;
            }
        }
        (batch, last_timeline_id)
    }

    // A retry can only shrink: IDs are never reused, and the original
    // range was selected under the same byte and count limits.
    pub(crate) fn timeline_range(
        &self, start_id: u64, end_id: u64,
    ) -> impl Iterator<Item = &SignedTransaction> {
        self.timeline_index
            .timeline_range(start_id, end_id)
            .filter_map(|(_, hash)| {
                self.transactions.get(hash).map(|txn| &txn.txn)
            })
    }

    /// Garbage collect old transactions by system TTL.
    pub(crate) fn gc_by_system_ttl(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("System time is before UNIX_EPOCH");

        let mut gc_txns = self.system_ttl_index.gc(now);
        gc_txns.sort_by_key(|key| (key.address, key.hash));

        let mut gc_txns_log = TxnsLog::new();
        for key in gc_txns.iter() {
            if let Some(txn) = self.transactions.remove(&key.hash) {
                let sender = txn.get_sender();
                let tx_hash = txn.get_hash();
                gc_txns_log.add(sender, tx_hash);
                self.index_remove(&txn);
                if let TransactionPayload::PivotDecision(pivot_decision) =
                    txn.txn.into_raw_transaction().into_payload()
                {
                    // Drop only this entry: other validators' live votes
                    // share this set.
                    let pivot_decision_hash = pivot_decision.hash();
                    if let Some(account_decision) =
                        self.pivot_decisions.get_mut(&pivot_decision_hash)
                    {
                        account_decision.remove(&(sender, tx_hash));
                        if account_decision.is_empty() {
                            self.pivot_decisions.remove(&pivot_decision_hash);
                        }
                    }
                }
            }
        }

        diem_debug!(LogSchema::event_log(
            LogEntry::GCRemoveTxns,
            LogEvent::SystemTTLExpiration
        )
        .txns(gc_txns_log));
    }

    pub(crate) fn iter(&self) -> AccountTransactionIter<'_> {
        self.transactions.iter()
    }

    pub(crate) fn iter_pivot_decision(&self) -> PivotDecisionIter<'_> {
        self.pivot_decisions.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pos::mempool::core_mempool::TimelineState;
    use cfx_types::H256;
    use diem_crypto::{
        bls::{BLSPrivateKey, BLSPublicKey},
        PrivateKey, SigningKey, Uniform,
    };
    use diem_types::{
        block_info::PivotBlockDecision,
        chain_id::ChainId,
        transaction::{RawTransaction, RetirePayload, TransactionPayload},
    };
    use std::time::Duration;

    fn store_with_cap(cap: usize) -> TransactionStore {
        let mut cfg = MempoolConfig::default();
        cfg.capacity_per_sender = cap;
        TransactionStore::new(&cfg)
    }

    // Address is arbitrary — `per_sender_count` keys on address only.
    fn new_sender() -> (BLSPrivateKey, BLSPublicKey, AccountAddress) {
        let sk = BLSPrivateKey::generate_for_testing();
        let pk = sk.public_key();
        (sk, pk, AccountAddress::random())
    }

    fn mk_txn(
        sk: &BLSPrivateKey, pk: &BLSPublicKey, sender: AccountAddress,
        nonce: u64,
    ) -> MempoolTransaction {
        let payload = TransactionPayload::Retire(RetirePayload {
            node_id: sender,
            votes: nonce,
        });
        let raw =
            RawTransaction::new(sender, payload, u64::MAX, ChainId::test());
        let sig = sk.sign(&raw);
        MempoolTransaction::new(
            SignedTransaction::new(raw, pk.clone(), sig),
            Duration::from_secs(3600),
            TimelineState::NotReady,
        )
        .unwrap()
    }

    fn mk_pivot_txn(
        sk: &BLSPrivateKey, sender: AccountAddress,
        decision: &PivotBlockDecision, chain_id: u64,
    ) -> MempoolTransaction {
        // Only the payload is signed, so varying `chain_id` gives a distinct
        // hash.
        let signed = RawTransaction::new_pivot_decision(
            sender,
            decision.clone(),
            ChainId::new(chain_id),
        )
        .sign(sk)
        .unwrap()
        .into_inner();
        MempoolTransaction::new(
            signed,
            Duration::from_secs(3600),
            TimelineState::NotReady,
        )
        .unwrap()
    }

    #[test]
    fn broadcast_resumes_after_the_last_included_transaction() {
        let (sk, pk, sender) = new_sender();
        let mut store = store_with_cap(3);
        let [a, b, c] = [1, 2, 3].map(|n| {
            let tx = mk_txn(&sk, &pk, sender, n);
            assert_eq!(
                store.insert(tx.clone()).code,
                MempoolStatusCode::Accepted
            );
            tx.txn
        });
        let limit = bcs::to_bytes(&(&a, &b)).unwrap().len();
        assert_eq!(store.read_timeline(0, 1, limit).1, 1);
        assert_eq!(store.read_timeline(0, 3, limit - 1).1, 1);
        let (batch, end) = store.read_timeline(0, 3, limit);
        assert_eq!(batch, [a.clone(), b.clone()]);
        assert_eq!(store.read_timeline(end, 3, limit), (vec![c], 3));
        store.commit_transaction(a.hash());
        assert!(store.timeline_range(0, end).eq([&b]));
    }

    #[test]
    fn rejected_dispute_consumes_neither_capacity_nor_timeline_id() {
        let (_, [tx, _]) = crate::pos::mempool::test_disputes();
        let mut txn = MempoolTransaction::new(
            tx,
            Duration::ZERO,
            TimelineState::NotReady,
        )
        .unwrap();
        let mut store = store_with_cap(1);
        // Vary the cached size to avoid allocating MiB of evidence.
        txn.encoded_size = MAX_DISPUTE_BYTES + 1;
        assert_eq!(store.insert(txn.clone()).code, MempoolStatusCode::VmError);
        txn.encoded_size = MAX_DISPUTE_BYTES;
        assert_eq!(store.insert(txn).code, MempoolStatusCode::Accepted);
        assert_eq!(store.read_timeline(0, 1, MAX_BATCH_BYTES).1, 1);
    }

    #[test]
    fn duplicate_pivot_decision_from_one_validator_stored_once() {
        let mut store = store_with_cap(128);
        let (sk, _pk, sender) = new_sender();
        let decision = PivotBlockDecision {
            block_hash: H256::from([9u8; 32]),
            height: 1,
        };
        let pivot_hash = decision.hash();

        assert_eq!(
            store.insert(mk_pivot_txn(&sk, sender, &decision, 1)).code,
            MempoolStatusCode::Accepted
        );
        assert_eq!(store.per_sender_count[&sender], 1);
        assert_eq!(store.get_pivot_decisions(&pivot_hash).len(), 1);

        // Distinct-hash duplicates (different `chain_id`) must not add entries.
        for chain_id in 2..=5 {
            assert_eq!(
                store
                    .insert(mk_pivot_txn(&sk, sender, &decision, chain_id))
                    .code,
                MempoolStatusCode::Accepted
            );
        }
        assert_eq!(store.per_sender_count[&sender], 1);
        assert_eq!(store.get_pivot_decisions(&pivot_hash).len(), 1);
    }

    #[test]
    fn gc_drops_only_expired_pivot_vote_keeping_other_validators() {
        let mut store = store_with_cap(8);
        let (sk_a, _, sender_a) = new_sender();
        let (sk_b, _, sender_b) = new_sender();
        let decision = PivotBlockDecision {
            block_hash: H256::from([7u8; 32]),
            height: 1,
        };
        let pivot_hash = decision.hash();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();

        // Validator A's vote is already past its system TTL; B's is still live.
        let mut a = mk_pivot_txn(&sk_a, sender_a, &decision, 1);
        a.expiration_time = Duration::from_secs(1);
        let mut b = mk_pivot_txn(&sk_b, sender_b, &decision, 1);
        b.expiration_time = now + Duration::from_secs(3600);
        assert_eq!(store.insert(a).code, MempoolStatusCode::Accepted);
        assert_eq!(store.insert(b).code, MempoolStatusCode::Accepted);
        assert_eq!(store.get_pivot_decisions(&pivot_hash).len(), 2);

        store.gc_by_system_ttl();

        // B's live vote survives; only A's expired entry is removed.
        assert_eq!(store.get_pivot_decisions(&pivot_hash).len(), 1);
        assert_eq!(store.per_sender_count.get(&sender_a), None);
        assert_eq!(store.per_sender_count[&sender_b], 1);

        // Dedup still holds for B afterwards.
        assert_eq!(
            store
                .insert(mk_pivot_txn(&sk_b, sender_b, &decision, 2))
                .code,
            MempoolStatusCode::Accepted
        );
        assert_eq!(store.get_pivot_decisions(&pivot_hash).len(), 1);
        assert_eq!(store.per_sender_count[&sender_b], 1);
    }

    #[test]
    fn per_sender_count_insert_and_commit_lifecycle() {
        let mut store = store_with_cap(3);
        let (sk, pk, sender) = new_sender();
        assert!(!store.per_sender_count.contains_key(&sender));

        let mut hashes = Vec::new();
        for n in 0..3 {
            let txn = mk_txn(&sk, &pk, sender, n);
            hashes.push(txn.get_hash());
            assert_eq!(store.insert(txn).code, MempoolStatusCode::Accepted);
        }
        assert_eq!(store.per_sender_count[&sender], 3);

        for (i, h) in hashes.iter().enumerate() {
            store.commit_transaction(*h);
            let remaining = 3 - (i + 1);
            if remaining == 0 {
                assert!(!store.per_sender_count.contains_key(&sender));
            } else {
                assert_eq!(store.per_sender_count[&sender], remaining);
            }
        }
    }

    #[test]
    fn per_sender_count_cap_rejects_without_growth() {
        let mut store = store_with_cap(2);
        let (sk, pk, sender) = new_sender();

        for n in 0..2 {
            assert_eq!(
                store.insert(mk_txn(&sk, &pk, sender, n)).code,
                MempoolStatusCode::Accepted
            );
        }
        assert_eq!(store.per_sender_count[&sender], 2);

        for n in 2..6 {
            assert_eq!(
                store.insert(mk_txn(&sk, &pk, sender, n)).code,
                MempoolStatusCode::TooManyTransactions
            );
            assert_eq!(store.per_sender_count[&sender], 2);
        }
    }

    #[test]
    fn per_sender_count_duplicate_hash_no_double_count() {
        let mut store = store_with_cap(8);
        let (sk, pk, sender) = new_sender();
        let txn = mk_txn(&sk, &pk, sender, 0);
        let dup = MempoolTransaction::new(
            txn.txn.clone(),
            txn.expiration_time,
            txn.timeline_state,
        )
        .unwrap();

        assert_eq!(store.insert(txn).code, MempoolStatusCode::Accepted);
        assert_eq!(store.per_sender_count[&sender], 1);

        assert_eq!(store.insert(dup).code, MempoolStatusCode::Accepted);
        assert_eq!(store.per_sender_count[&sender], 1);
    }

    #[test]
    #[should_panic(expected = "mempool.capacity_per_sender must be > 0")]
    fn capacity_per_sender_zero_panics_on_construction() {
        let _ = store_with_cap(0);
    }
}
