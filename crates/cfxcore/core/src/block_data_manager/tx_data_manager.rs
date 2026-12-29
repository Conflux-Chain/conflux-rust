use crate::sync::request_manager::tx_handler::TransactionCacheContainer;
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use metrics::{register_queue, Queue};
use parking_lot::{Mutex, RwLock};
use primitives::{
    block::CompactBlock, Block, SignedTransaction, TransactionWithSignature,
};
use rayon::prelude::*;
use rlp::DecoderError;
use std::{sync::Arc, time::Duration};
use threadpool::ThreadPool;

lazy_static! {
    static ref RECOVER_PUB_KEY_QUEUE: Arc<dyn Queue> =
        register_queue("recover_public_key_queue");
}

pub struct TransactionDataManager {
    tx_time_window: RwLock<TransactionCacheContainer>,
    #[allow(dead_code)]
    worker_pool: Arc<Mutex<ThreadPool>>,
}

impl MallocSizeOf for TransactionDataManager {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.tx_time_window.read().size_of(ops)
    }
}

impl TransactionDataManager {
    pub fn new(
        tx_cache_index_maintain_timeout: Duration,
        worker_pool: Arc<Mutex<ThreadPool>>,
    ) -> Self {
        Self {
            tx_time_window: RwLock::new(TransactionCacheContainer::new(
                tx_cache_index_maintain_timeout.as_secs(),
            )),
            worker_pool,
        }
    }

    /// Recover the public keys for uncached transactions in `transactions`.
    /// If a tx is already in the cache, it will be ignored and not included in
    /// the output vec.
    pub fn recover_unsigned_tx(
        &self, transactions: &Vec<TransactionWithSignature>,
    ) -> Result<Vec<Arc<SignedTransaction>>, DecoderError> {
        let uncached_trans = {
            let tx_time_window = self.tx_time_window.read();
            transactions
                .iter()
                .filter(|tx| {
                    let tx_hash = tx.hash();
                    let inserted = tx_time_window.contains_key(&tx_hash);
                    // Sample 1/128 transactions
                    if tx_hash[0] & 254 == 0 {
                        debug!("Sampled transaction {:?} in tx pool", tx_hash);
                    }
                    !inserted
                })
                .map(|tx| (0, tx.clone())) // idx not used
                .collect()
        };
        // Ignore the index and return the recovered tx list
        self.recover_uncached_tx(uncached_trans)
            .map(|tx_vec| tx_vec.into_iter().map(|(_, tx)| tx).collect())
    }

    /// Recover public keys for the transactions in `block`.
    ///
    /// The sender and public key are always re-derived from each
    /// transaction's signature. Any `sender`/`public` metadata in the input
    /// (e.g. from a `GetBlocksWithPublicResponse`) is untrusted and ignored:
    /// `sender` is an independent RLP field the signature does not bind, so
    /// trusting it would let a peer attribute a validly-signed transaction to
    /// an attacker-chosen sender. `block` is left unchanged on error.
    pub fn recover_block(&self, block: &mut Block) -> Result<(), DecoderError> {
        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::EcdsaRecover,
        );
        let (uncached_trans, mut recovered_trans) = {
            let tx_time_window = self.tx_time_window.read();
            let mut uncached_trans = Vec::new();
            let mut recovered_trans = Vec::new();
            for (idx, transaction) in block.transactions.iter().enumerate() {
                let tx_hash = transaction.hash();
                // Sample 1/128 transactions
                if tx_hash[0] & 254 == 0 {
                    debug!("Sampled transaction {:?} in block", tx_hash);
                }
                match tx_time_window.get(&tx_hash) {
                    Some(tx) => recovered_trans.push(Some(tx.clone())),
                    None => {
                        uncached_trans
                            .push((idx, transaction.transaction.clone()));
                        recovered_trans.push(None);
                    }
                }
            }
            (uncached_trans, recovered_trans)
        };
        for (idx, tx) in self.recover_uncached_tx(uncached_trans)? {
            recovered_trans[idx] = Some(tx);
        }
        block.transactions = recovered_trans
            .into_iter()
            .map(|e| e.expect("All tx recovered"))
            .collect();
        Ok(())
    }

    /// Recover public keys across a batch of blocks in a single Rayon pass.
    ///
    /// Preserves the security invariant of `recover_block`: signatures are
    /// always re-derived from each transaction's signature and untrusted
    /// `sender`/`public` metadata is ignored. A bad transaction fails only its
    /// own block, leaving valid sibling blocks recovered and invalid blocks
    /// untouched.
    pub fn recover_blocks_batch(
        &self, blocks: &mut [Block],
    ) -> Vec<Result<(), DecoderError>> {
        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::EcdsaRecover,
        );
        let mut results: Vec<Result<(), DecoderError>> =
            (0..blocks.len()).map(|_| Ok(())).collect();
        let mut recovered_per_block: Vec<Vec<Option<Arc<SignedTransaction>>>> =
            Vec::with_capacity(blocks.len());
        let mut uncached_trans: Vec<(usize, usize, TransactionWithSignature)> =
            Vec::new();

        {
            let tx_time_window = self.tx_time_window.read();
            for (block_idx, block) in blocks.iter().enumerate() {
                let mut slots = Vec::with_capacity(block.transactions.len());
                for (tx_idx, transaction) in
                    block.transactions.iter().enumerate()
                {
                    let tx_hash = transaction.hash();
                    if tx_hash[0] & 254 == 0 {
                        debug!("Sampled transaction {:?} in block", tx_hash);
                    }
                    match tx_time_window.get(&tx_hash) {
                        Some(tx) => slots.push(Some(tx.clone())),
                        None => {
                            uncached_trans.push((
                                block_idx,
                                tx_idx,
                                transaction.transaction.clone(),
                            ));
                            slots.push(None);
                        }
                    }
                }
                recovered_per_block.push(slots);
            }
        }

        let newly_recovered: Vec<(
            usize,
            usize,
            Result<Arc<SignedTransaction>, DecoderError>,
        )> = if uncached_trans.len() < 4 {
            uncached_trans
                .into_iter()
                .map(|(block_idx, tx_idx, tx)| {
                    let res = tx
                        .recover_public()
                        .map(|pk| Arc::new(SignedTransaction::new(pk, tx)))
                        .map_err(|_| {
                            DecoderError::Custom("Cannot recover public key")
                        });
                    (block_idx, tx_idx, res)
                })
                .collect()
        } else {
            RECOVER_PUB_KEY_QUEUE.enqueue(uncached_trans.len());
            let out = uncached_trans
                .into_par_iter()
                .map(|(block_idx, tx_idx, tx)| {
                    let res = tx
                        .recover_public()
                        .map(|pk| Arc::new(SignedTransaction::new(pk, tx)))
                        .map_err(|_| {
                            DecoderError::Custom("Cannot recover public key")
                        });
                    (block_idx, tx_idx, res)
                })
                .collect::<Vec<_>>();
            RECOVER_PUB_KEY_QUEUE.dequeue(out.len());
            out
        };

        let mut cache_entries = Vec::with_capacity(newly_recovered.len());
        for (block_idx, tx_idx, res) in newly_recovered {
            match res {
                Ok(signed) => {
                    cache_entries.push((tx_idx, signed.clone()));
                    recovered_per_block[block_idx][tx_idx] = Some(signed);
                }
                Err(e) => {
                    if results[block_idx].is_ok() {
                        results[block_idx] = Err(e);
                    }
                }
            }
        }

        if !cache_entries.is_empty() {
            self.tx_time_window
                .write()
                .append_transactions(&cache_entries);
        }

        for ((block, slots), res) in blocks
            .iter_mut()
            .zip(recovered_per_block.into_iter())
            .zip(results.iter())
        {
            if res.is_ok() {
                block.transactions = slots
                    .into_iter()
                    .map(|e| e.expect("All tx recovered"))
                    .collect();
            }
        }

        results
    }

    pub fn recover_unsigned_tx_with_order(
        &self, transactions: &Vec<TransactionWithSignature>,
    ) -> Result<Vec<Arc<SignedTransaction>>, DecoderError> {
        let (uncached_trans, mut recovered_trans) = {
            let tx_time_window = self.tx_time_window.read();
            let mut uncached_trans = Vec::new();
            let mut recovered_trans = Vec::new();
            for (idx, transaction) in transactions.iter().enumerate() {
                let tx_hash = transaction.hash();
                // Sample 1/128 transactions
                if tx_hash[0] & 254 == 0 {
                    debug!("Sampled transaction {:?} in block", tx_hash);
                }
                match tx_time_window.get(&tx_hash) {
                    Some(tx) => recovered_trans.push(Some(tx.clone())),
                    None => {
                        uncached_trans.push((idx, transaction.clone()));
                        recovered_trans.push(None);
                    }
                }
            }
            (uncached_trans, recovered_trans)
        };
        for (idx, tx) in self.recover_uncached_tx(uncached_trans)? {
            recovered_trans[idx] = Some(tx);
        }
        Ok(recovered_trans
            .into_iter()
            .map(|e| e.expect("All tx recovered"))
            .collect())
    }

    /// Recover public key for `uncached_trans` and keep the corresponding index
    /// unchanged.
    ///
    /// Note that we release `tx_time_window` lock during pubkey recovery to
    /// allow more parallelism, but we may recover a tx twice if it is
    /// received again before the recovery finishes.
    fn recover_uncached_tx(
        &self, uncached_trans: Vec<(usize, TransactionWithSignature)>,
    ) -> Result<Vec<(usize, Arc<SignedTransaction>)>, DecoderError> {
        let recovered_trans = if uncached_trans.len() < 4 {
            let mut recovered = Vec::with_capacity(uncached_trans.len());
            for (idx, tx) in uncached_trans {
                if let Ok(public) = tx.recover_public() {
                    recovered
                        .push((idx, Arc::new(SignedTransaction::new(public, tx))));
                } else {
                    info!(
                        "Unable to recover the public key of transaction {:?}",
                        tx.hash()
                    );
                    return Err(DecoderError::Custom(
                        "Cannot recover public key",
                    ));
                }
            }
            recovered
        } else {
            let tx_num = uncached_trans.len();
            RECOVER_PUB_KEY_QUEUE.enqueue(tx_num);
            let result = uncached_trans
                .into_par_iter()
                .map(|(idx, tx)| {
                    if let Ok(public) = tx.recover_public() {
                        Ok((idx, Arc::new(SignedTransaction::new(public, tx))))
                    } else {
                        info!(
                            "Unable to recover the public key of transaction {:?}",
                            tx.hash()
                        );
                        Err(DecoderError::Custom("Cannot recover public key"))
                    }
                })
                .collect::<Result<Vec<_>, DecoderError>>();
            RECOVER_PUB_KEY_QUEUE.dequeue(tx_num);
            result?
        };
        if !recovered_trans.is_empty() {
            let mut tx_time_window = self.tx_time_window.write();
            tx_time_window.append_transactions(&recovered_trans);
        }
        Ok(recovered_trans)
    }

    /// Find tx in tx_time_window that matches tx_short_ids to fill in
    /// reconstruced_txns Return the differentially encoded index of missing
    /// transactions Now should only called once after CompactBlock is
    /// decoded
    pub fn find_missing_tx_indices_encoded(
        &self, compact_block: &mut CompactBlock,
    ) -> Vec<usize> {
        compact_block
            .reconstructed_txns
            .resize(compact_block.len(), None);

        let (random_bytes_vector, fixed_bytes_vector) =
            compact_block.get_decomposed_short_ids();
        let (k0, k1) = CompactBlock::get_shortid_key(
            &compact_block.block_header,
            &compact_block.nonce,
        );
        let mut missing_index = Vec::new();
        {
            let tx_time_window = self.tx_time_window.read();
            for i in 0..fixed_bytes_vector.len() {
                match tx_time_window.get_transaction(
                    fixed_bytes_vector[i],
                    random_bytes_vector[i],
                    k0,
                    k1,
                ) {
                    Some(tx) => {
                        compact_block.reconstructed_txns[i] = Some(tx.clone());
                    }
                    None => {
                        missing_index.push(i);
                    }
                }
            }
        }

        let mut last = 0;
        let mut missing_encoded = Vec::new();
        for index in missing_index {
            missing_encoded.push(index - last);
            last = index + 1;
        }
        missing_encoded
    }
}

#[cfg(test)]
mod tests {
    use super::TransactionDataManager;
    use crate::{
        keylib::{Generator, Random},
        sync::message::GetBlocksWithPublicResponse,
    };
    use cfx_types::{AddressSpaceUtil, U256};
    use parking_lot::Mutex;
    use primitives::{
        transaction::native_transaction::NativeTransaction, Action, Block,
        BlockHeaderBuilder, Transaction,
    };
    use std::{sync::Arc, time::Duration};
    use threadpool::ThreadPool;

    #[test]
    fn tx_rlp_size_retry_recovers_the_replacement_body() {
        let tx = Transaction::from(NativeTransaction::default())
            .sign(Random.generate().unwrap().secret());
        let bare = rlp::encode(&tx.transaction);
        let wrapped = rlp::encode(&bare);
        let header = BlockHeaderBuilder::new().build();
        for with_public in [false, true] {
            let cache = TransactionDataManager::new(
                Duration::from_secs(600),
                Arc::new(Mutex::new(ThreadPool::new(1))),
            );
            let decode = |item: &[u8]| -> Block {
                let mut s = rlp::RlpStream::new_list(2);
                s.append(&header).begin_list(1);
                if with_public {
                    s.begin_list(3)
                        .append_raw(item, 1)
                        .append(&tx.sender)
                        .append(&tx.public);
                    Block::decode_with_tx_public(&rlp::Rlp::new(&s.out()))
                        .unwrap()
                } else {
                    s.append_raw(item, 1);
                    rlp::decode(&s.out()).unwrap()
                }
            };
            let original = decode(&wrapped);
            let replacement = decode(&bare);
            assert_eq!(original, replacement);
            for (mut block, received) in
                [(original, wrapped.len()), (replacement, bare.len())]
            {
                cache.recover_block(&mut block).unwrap();
                assert_eq!(block.transactions[0].pre_fork_rlp_size(), received);
                assert_eq!(block.transactions[0].rlp_size(), bare.len());
            }
        }
    }

    /// `recover_block` must re-derive each sender from the signature, not
    /// trust the `sender`/`public` a `GetBlocksWithPublicResponse` peer
    /// supplies.
    #[test]
    fn recover_block_ignores_forged_with_public_sender() {
        let attacker = Random.generate().unwrap();
        let victim = Random.generate().unwrap();
        let recipient = Random.generate().unwrap().address();

        let mut forged = Transaction::from(NativeTransaction {
            nonce: U256::zero(),
            gas_price: U256::one(),
            gas: U256::from(21_000),
            action: Action::Call(recipient),
            value: U256::from(7),
            storage_limit: 0,
            epoch_height: 0,
            chain_id: 1,
            data: Vec::new(),
        })
        .sign(attacker.secret());

        // Forge only `sender`; the attacker's public key still matches the
        // signature, so `verify_public` cannot catch it.
        forged.sender = victim.address();
        assert!(forged.verify_public(false).unwrap());

        // Round-trip through the real with-public wire encoding.
        let response = GetBlocksWithPublicResponse {
            request_id: 1,
            blocks: vec![Block::new(
                BlockHeaderBuilder::new().build(),
                vec![Arc::new(forged)],
            )],
        };
        let decoded: GetBlocksWithPublicResponse =
            rlp::decode(&rlp::encode(&response))
                .expect("with-public response decodes");
        let mut block = decoded.blocks.into_iter().next().unwrap();

        // The forgery must survive decoding, or the test proves nothing.
        assert!(block.transactions[0].public.is_some());
        assert_eq!(
            block.transactions[0].sender(),
            victim.address().with_native_space()
        );

        let tx_manager = TransactionDataManager::new(
            Duration::from_secs(600),
            Arc::new(Mutex::new(ThreadPool::new(1))),
        );
        tx_manager
            .recover_block(&mut block)
            .expect("block transactions recover from their signatures");

        let recovered = block.transactions[0].clone();
        assert_eq!(
            recovered.sender(),
            attacker.address().with_native_space(),
            "sender must be re-derived from the signature, not the forged \
             peer-supplied metadata"
        );
    }
}
