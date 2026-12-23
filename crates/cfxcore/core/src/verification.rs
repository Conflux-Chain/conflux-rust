// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    core_error::{BlockError, CoreError as Error},
    pow::{
        self, nonce_has_non_zero_high_128_bits, nonce_to_lower_bound,
        PowComputer, ProofOfWorkProblem, MAX_POW_HEIGHT,
    },
    sync::Error as SyncError,
};
use cfx_executor::{
    executive::{eip7623_required_gas, gas_required_for},
    machine::Machine,
    spec::TransitionsEpochHeight,
};
use cfx_parameters::{block::*, consensus_internal::ELASTICITY_MULTIPLIER};
use cfx_storage::{
    into_simple_mpt_key, make_simple_mpt, simple_mpt_merkle_root,
    simple_mpt_proof, SimpleMpt, TrieProof, TrieProofKey::SimpleMptIndex,
};
use cfx_types::{
    address_util::AddressUtil, AllChainID, BigEndianHash, Space, SpaceMap,
    H256, U256,
};
use cfx_vm_types::{ConsensusGasSpec, Spec};
use primitives::{
    block::BlockHeight,
    block_header::compute_next_prices,
    transaction::{
        native_transaction::TypedNativeTransaction, TransactionError,
        EIP1559_TYPE, EIP7702_TYPE, LEGACY_TX_TYPE,
    },
    Action, Block, BlockHeader, BlockReceipts, MerkleHash, Receipt,
    SignedTransaction, Transaction, TransactionWithSignature,
};
use rlp::Encodable;
use rlp_derive::{RlpDecodable, RlpEncodable};
use serde_derive::{Deserialize, Serialize};
use std::{collections::HashSet, convert::TryInto, sync::Arc};
use unexpected::{Mismatch, OutOfBounds};

pub(crate) fn latest_acceptable_timestamp(now: u64) -> u64 {
    now.saturating_add(ACCEPTABLE_TIME_DRIFT)
}

#[derive(Clone)]
pub struct VerificationConfig {
    pub verify_timestamp: bool,
    pub referee_bound: usize,
    pub max_block_size_in_bytes: usize,
    pub transaction_epoch_bound: u64,
    pub max_nonce: Option<U256>,
    machine: Arc<Machine>,
    pos_enable_height: u64,
    /// Consensus already requires block difficulty to be no less than
    /// `pow_config.initial_difficulty`: see the difficulty check in
    /// [`SynchronizationGraphInner::verify_header_graph_ready_block`].
    ///
    /// [`SynchronizationGraphInner::verify_header_graph_ready_block`]: crate::sync::SynchronizationGraphInner::verify_header_graph_ready_block
    min_difficulty: U256,
}

/// Create an MPT from the ordered list of block transactions.
/// Keys are transaction indices, values are transaction hashes.
fn transaction_trie(transactions: &Vec<Arc<SignedTransaction>>) -> SimpleMpt {
    make_simple_mpt(
        transactions
            .iter()
            .map(|tx| tx.hash.as_bytes().into())
            .collect(),
    )
}

/// Compute block transaction root.
/// This value is stored in the `transactions_root` header field.
pub fn compute_transaction_root(
    transactions: &Vec<Arc<SignedTransaction>>,
) -> MerkleHash {
    simple_mpt_merkle_root(&mut transaction_trie(transactions))
}

/// Compute a proof for the `tx_index_in_block`-th transaction in a block.
pub fn compute_transaction_proof(
    transactions: &Vec<Arc<SignedTransaction>>, tx_index_in_block: usize,
) -> TrieProof {
    simple_mpt_proof(
        &mut transaction_trie(transactions),
        &into_simple_mpt_key(tx_index_in_block, transactions.len()),
    )
}

/// Create an MPT from the ordered list of block receipts.
/// Keys are receipt indices, values are RLP serialized receipts.
fn block_receipts_trie(block_receipts: &Vec<Receipt>) -> SimpleMpt {
    make_simple_mpt(
        block_receipts
            .iter()
            .map(|receipt| receipt.rlp_bytes().to_vec().into_boxed_slice())
            .collect(),
    )
}

/// Compute block receipts root.
fn compute_block_receipts_root(block_receipts: &Vec<Receipt>) -> MerkleHash {
    simple_mpt_merkle_root(&mut block_receipts_trie(block_receipts))
}

/// Compute a proof for the `tx_index_in_block`-th receipt in a block.
pub fn compute_block_receipt_proof(
    block_receipts: &Vec<Receipt>, tx_index_in_block: usize,
) -> TrieProof {
    simple_mpt_proof(
        &mut block_receipts_trie(block_receipts),
        &into_simple_mpt_key(tx_index_in_block, block_receipts.len()),
    )
}

/// Create an MPT from the ordered list of epoch receipts.
/// Keys are block indices in the epoch, values are block receipts roots.
fn epoch_receipts_trie(epoch_receipts: &Vec<Arc<BlockReceipts>>) -> SimpleMpt {
    make_simple_mpt(
        epoch_receipts
            .iter()
            .map(|block_receipts| &block_receipts.receipts)
            .map(|rs| compute_block_receipts_root(&rs).as_bytes().into())
            .collect(),
    )
}

/// Compute epoch receipts root.
/// This value is stored in the `deferred_receipts_root` header field.
pub fn compute_receipts_root(
    epoch_receipts: &Vec<Arc<BlockReceipts>>,
) -> MerkleHash {
    simple_mpt_merkle_root(&mut epoch_receipts_trie(epoch_receipts))
}

#[derive(
    Clone,
    Debug,
    RlpEncodable,
    RlpDecodable,
    Default,
    PartialEq,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct EpochReceiptProof {
    pub block_index_proof: TrieProof,
    pub block_receipt_proof: TrieProof,
}

/// Compute a proof for the `tx_index_in_block`-th receipt
/// in the `block_index_in_epoch`-th block in an epoch.
pub fn compute_epoch_receipt_proof(
    epoch_receipts: &Vec<Arc<BlockReceipts>>, block_index_in_epoch: usize,
    tx_index_in_block: usize,
) -> EpochReceiptProof {
    let block_receipt_proof = compute_block_receipt_proof(
        &epoch_receipts[block_index_in_epoch].receipts,
        tx_index_in_block,
    );

    let block_index_proof = simple_mpt_proof(
        &mut epoch_receipts_trie(epoch_receipts),
        &into_simple_mpt_key(block_index_in_epoch, epoch_receipts.len()),
    );

    EpochReceiptProof {
        block_index_proof,
        block_receipt_proof,
    }
}

/// Use `proof` to verify that `tx_hash` is indeed the `tx_index_in_block`-th
/// transaction in a block with `num_txs_in_block` transactions and transaction
/// root `block_tx_root`.
pub fn is_valid_tx_inclusion_proof(
    block_tx_root: MerkleHash, tx_index_in_block: usize,
    num_txs_in_block: usize, tx_hash: H256, proof: &TrieProof,
) -> bool {
    let key = SimpleMptIndex {
        index: tx_index_in_block,
        num_keys: num_txs_in_block,
    };
    proof.is_valid_kv(key, Some(tx_hash.as_bytes()), &block_tx_root)
}

/// Use `block_index_proof` to get the correct block receipts trie root for the
/// `block_index_in_epoch`-th block in an epoch with `num_blocks_in_epoch`
/// blocks and receipts root `verified_epoch_receipts_root`.
/// Then, use `block_receipt_proof` to verify that `receipt` is indeed the
/// `tx_index_in_block`-th receipt in a block with `num_txs_in_block`
/// transactions and the transaction root from the previous step.
pub fn is_valid_receipt_inclusion_proof(
    verified_epoch_receipts_root: MerkleHash, block_index_in_epoch: usize,
    num_blocks_in_epoch: usize, block_index_proof: &TrieProof,
    tx_index_in_block: usize, num_txs_in_block: usize, receipt: &Receipt,
    block_receipt_proof: &TrieProof,
) -> bool {
    // get block receipts root from block index trie (proof)
    // traversing along `key` also means we're validating the proof
    let key = SimpleMptIndex {
        index: block_index_in_epoch,
        num_keys: num_blocks_in_epoch,
    };

    let block_receipts_root_bytes =
        match block_index_proof.get_value(key, &verified_epoch_receipts_root) {
            (false, _) => return false,
            (true, None) => return false,
            (true, Some(val)) => val,
        };

    // parse block receipts root as H256
    let block_receipts_root: H256 = match TryInto::<[u8; 32]>::try_into(
        block_receipts_root_bytes,
    ) {
        Ok(hash) => hash.into(),
        Err(e) => {
            // this should not happen
            error!(
                "Invalid content found in valid MPT: key = {:?}, value = {:?}; error = {:?}",
                key, block_receipts_root_bytes, e,
            );
            return false;
        }
    };

    // validate receipt in the block receipts trie
    let key = SimpleMptIndex {
        index: tx_index_in_block,
        num_keys: num_txs_in_block,
    };

    block_receipt_proof.is_valid_kv(
        key,
        Some(&receipt.rlp_bytes()[..]),
        &block_receipts_root,
    )
}

impl VerificationConfig {
    pub fn new(
        test_mode: bool, referee_bound: usize, max_block_size_in_bytes: usize,
        transaction_epoch_bound: u64, tx_pool_nonce_bits: usize,
        pos_enable_height: u64, initial_difficulty: u64, machine: Arc<Machine>,
    ) -> Self {
        let max_nonce = if tx_pool_nonce_bits < 256 {
            Some((U256::one() << tx_pool_nonce_bits) - 1)
        } else {
            None
        };
        VerificationConfig {
            verify_timestamp: !test_mode,
            referee_bound,
            max_block_size_in_bytes,
            transaction_epoch_bound,
            machine,
            pos_enable_height,
            max_nonce,
            // Difficulty 0 has no boundary; guard it even if misconfigured.
            min_difficulty: initial_difficulty.max(1).into(),
        }
    }

    #[inline]
    /// Note that this function returns *pow_hash* of the block, not its quality
    pub fn get_or_fill_header_pow_hash(
        pow: &PowComputer, header: &mut BlockHeader,
    ) -> H256 {
        if header.pow_hash.is_none() {
            header.pow_hash = Some(Self::compute_pow_hash(pow, header));
        }
        header.pow_hash.unwrap()
    }

    pub fn get_or_fill_header_pow_quality(
        pow: &PowComputer, header: &mut BlockHeader,
    ) -> U256 {
        let pow_hash = Self::get_or_fill_header_pow_hash(pow, header);
        pow::pow_hash_to_quality(&pow_hash, &header.nonce())
    }

    pub fn get_or_compute_header_pow_quality(
        pow: &PowComputer, header: &BlockHeader,
    ) -> U256 {
        let pow_hash = header
            .pow_hash
            .unwrap_or_else(|| Self::compute_pow_hash(pow, header));
        pow::pow_hash_to_quality(&pow_hash, &header.nonce())
    }

    fn compute_pow_hash(pow: &PowComputer, header: &BlockHeader) -> H256 {
        let nonce = header.nonce();
        pow.compute(&nonce, &header.problem_hash(), header.height())
    }

    #[inline]
    pub fn verify_pow(
        &self, pow: &PowComputer, header: &mut BlockHeader,
    ) -> Result<(), Error> {
        // Both checks precede the hash computation, which builds a cache
        // sized by the height. The difficulty check is an existing consensus
        // rule (see `min_difficulty`) applied early so that a cheap forgery
        // is not persisted.
        if header.height() > MAX_POW_HEIGHT {
            return Err(BlockError::InvalidHeight(Mismatch {
                expected: MAX_POW_HEIGHT,
                found: header.height(),
            })
            .into());
        }
        if *header.difficulty() < self.min_difficulty {
            return Err(BlockError::InvalidDifficulty(OutOfBounds {
                min: Some(self.min_difficulty),
                max: None,
                found: *header.difficulty(),
            })
            .into());
        }
        if header.height()
            >= self.machine.params().transition_heights.cip_hn_fix
        {
            if nonce_has_non_zero_high_128_bits(&header.nonce()) {
                return Err(From::from(BlockError::InvalidNonce));
            }
        }
        if !pow.accepts_nonce_width(&header.nonce(), header.height()) {
            return Err(BlockError::NonceExceeds64Bits.into());
        }
        let pow_hash = Self::get_or_fill_header_pow_hash(pow, header);
        let boundary = pow::difficulty_to_boundary(header.difficulty());
        if !ProofOfWorkProblem::validate_hash_against_boundary(
            &pow_hash,
            &header.nonce(),
            &boundary,
        ) {
            let lower_bound = nonce_to_lower_bound(&header.nonce());
            // Because the lower_bound first bit is always zero, as long as the
            // difficulty is not 1, this should not overflow.
            // We just use overflowing_add() here to be safe.
            let (upper_bound, _) = lower_bound.overflowing_add(boundary);
            warn!("block {} has invalid proof of work. boundary: [{}, {}), pow_hash: {}",
                  header.hash(), lower_bound.clone(), upper_bound.clone(), pow_hash.clone());
            return Err(From::from(BlockError::InvalidProofOfWork(
                OutOfBounds {
                    min: Some(BigEndianHash::from_uint(&lower_bound)),
                    max: Some(BigEndianHash::from_uint(&upper_bound)),
                    found: pow_hash,
                },
            )));
        }

        assert!(
            Self::get_or_fill_header_pow_quality(pow, header)
                >= *header.difficulty()
        );

        Ok(())
    }

    #[inline]
    pub fn validate_header_timestamp(
        &self, header: &BlockHeader, now: u64,
    ) -> Result<(), SyncError> {
        let invalid_threshold = now.saturating_add(VALID_TIME_DRIFT);
        if header.timestamp() > invalid_threshold {
            warn!("block {} has incorrect timestamp", header.hash());
            return Err(SyncError::InvalidTimestamp.into());
        }
        Ok(())
    }

    fn is_pos_enabled_at_height(&self, height: u64) -> bool {
        height >= self.pos_enable_height
    }

    /// Check basic header parameters.
    /// This does not require header to be graph or parental tree ready.
    #[inline]
    pub fn verify_header_params(
        &self, pow: &PowComputer, header: &mut BlockHeader,
    ) -> Result<(), Error> {
        // Check header custom data length
        let custom_len = header.custom_data_len();
        if custom_len > HEADER_CUSTOM_LENGTH_BOUND {
            return Err(From::from(BlockError::TooLongCustomInHeader(
                OutOfBounds {
                    min: Some(0),
                    max: Some(HEADER_CUSTOM_LENGTH_BOUND),
                    found: custom_len,
                },
            )));
        }

        if self.is_pos_enabled_at_height(header.height()) {
            if header.pos_reference().is_none() {
                bail!(BlockError::MissingPosReference);
            }
        } else {
            if header.pos_reference().is_some() {
                bail!(BlockError::UnexpectedPosReference);
            }
        }

        if header.height() >= self.machine.params().transition_heights.cip1559 {
            if header.base_price().is_none() {
                bail!(BlockError::MissingBaseFee);
            }
        } else {
            if header.base_price().is_some() {
                bail!(BlockError::UnexpectedBaseFee);
            }
        }

        // Note that this is just used to rule out deprecated blocks, so the
        // change of header struct actually happens before the change of
        // reward is reflected in the state root. The first state root
        // including results of new rewards will in the header after another
        // REWARD_EPOCH_COUNT + DEFERRED_STATE_EPOCH_COUNT epochs.
        if let Some(expected_custom_prefix) =
            self.machine.params().custom_prefix(header.height())
        {
            for (i, expected_bytes) in expected_custom_prefix.iter().enumerate()
            {
                // `None` => header custom too short; else prefix mismatch.
                let matches =
                    header.custom_item(i).is_some_and(|b| &b == expected_bytes);
                if !matches {
                    // Bound the error to the compared prefix; the header may
                    // carry a huge number of items.
                    let header_prefix = (0..expected_custom_prefix.len())
                        .filter_map(|j| header.custom_item(j))
                        .collect();
                    return Err(BlockError::InvalidCustom(
                        header_prefix,
                        expected_custom_prefix.clone(),
                    )
                    .into());
                }
            }
        }

        // verify POW
        self.verify_pow(pow, header)?;

        // A block will be invalid if it has more than REFEREE_BOUND referees
        if header.referee_hashes().len() > self.referee_bound {
            return Err(From::from(BlockError::TooManyReferees(OutOfBounds {
                min: Some(0),
                max: Some(self.referee_bound),
                found: header.referee_hashes().len(),
            })));
        }

        // verify non-duplicated parent and referee hashes
        let mut direct_ancestor_hashes = HashSet::new();
        let parent_hash = header.parent_hash();
        direct_ancestor_hashes.insert(parent_hash.clone());
        for referee_hash in header.referee_hashes() {
            if direct_ancestor_hashes.contains(referee_hash) {
                warn!(
                    "block {} has duplicate parent or referee hashes",
                    header.hash()
                );
                return Err(From::from(
                    BlockError::DuplicateParentOrRefereeHashes(
                        referee_hash.clone(),
                    ),
                ));
            }
            direct_ancestor_hashes.insert(referee_hash.clone());
        }

        Ok(())
    }

    /// Verify block data against header: transactions root
    #[inline]
    fn verify_block_integrity(&self, block: &Block) -> Result<(), Error> {
        let expected_root = compute_transaction_root(&block.transactions);
        if &expected_root != block.block_header.transactions_root() {
            warn!("Invalid transaction root");
            bail!(BlockError::InvalidTransactionsRoot(Mismatch {
                expected: expected_root,
                found: *block.block_header.transactions_root(),
            }));
        }
        Ok(())
    }

    /// Phase 1 quick block verification. Only does checks that are cheap.
    /// Operates on a single block.
    /// Note that we should first check whether the block body matches its
    /// header, e.g., check transaction root correctness, and then check the
    /// body itself. If body does not match header, the block may still be
    /// valid but we get the wrong body from evil node. So we try to get
    /// body again from others. However, if the body matches the header and
    /// the body is incorrect, this means the block is invalid, and we
    /// should discard this block and all its descendants.
    #[inline]
    pub fn verify_sync_graph_block_basic(
        &self, block: &Block, chain_id: AllChainID,
    ) -> Result<(), Error> {
        self.verify_block_integrity(block)?;

        let block_height = block.block_header.height();

        let transitions = &self.machine.params().transition_heights;
        let consensus_spec =
            &self.machine.params().consensus_spec(block_height);

        let standard = self.standard_tx_size_active(block_height);
        let mut size = 0usize;
        for tx in &block.transactions {
            self.verify_transaction_common(
                tx,
                chain_id,
                block_height,
                transitions,
                VerifyTxMode::Remote(consensus_spec),
            )?;
            size = size.saturating_add(Self::tx_size(tx, standard));
        }

        let limit = self.max_block_size_in_bytes;
        if size <= limit {
            return Ok(());
        }
        // Only excess framing can disappear on a second download.
        if !standard {
            let removable = block
                .transactions
                .iter()
                .map(|tx| tx.removable_rlp_framing())
                .sum::<usize>();
            if removable >= size - limit {
                bail!(BlockError::AmbiguousTransactionSize);
            }
        }
        bail!(BlockError::InvalidBlockSize(OutOfBounds {
            min: None,
            max: Some(limit as u64),
            found: size as u64,
        }))
    }

    pub fn verify_sync_graph_ready_block(
        &self, block: &Block, parent: &BlockHeader,
    ) -> Result<(), Error> {
        let mut total_gas: SpaceMap<U256> = SpaceMap::default();
        for t in &block.transactions {
            // gas_limit is unbounded on this path, so the per-space sum can
            // exceed U256; a bare `+=` would panic instead of rejecting.
            let acc = &mut total_gas[t.space()];
            *acc = acc.checked_add(*t.gas_limit()).ok_or_else(|| {
                BlockError::InvalidPackedGasLimit(OutOfBounds {
                    min: None,
                    max: Some(*block.block_header.gas_limit()),
                    found: U256::MAX,
                })
            })?;
        }

        if block.block_header.height()
            >= self.machine.params().transition_heights.cip1559
        {
            self.check_base_fee(block, parent, total_gas)?;
        } else {
            self.check_hard_gas_limit(block, total_gas)?;
        }
        Ok(())
    }

    fn check_hard_gas_limit(
        &self, block: &Block, total_gas: SpaceMap<U256>,
    ) -> Result<(), Error> {
        let block_height = block.block_header.height();

        let evm_space_gas_limit =
            if self.machine.params().can_pack_evm_transaction(block_height) {
                *block.block_header.gas_limit()
                    / self.machine.params().evm_transaction_gas_ratio
            } else {
                U256::zero()
            };

        let evm_total_gas = total_gas[Space::Ethereum];
        // native + evm can exceed U256 even when each fits; avoid a
        // panicking sum.
        let block_total_gas = total_gas[Space::Native]
            .checked_add(total_gas[Space::Ethereum])
            .ok_or_else(|| {
                BlockError::InvalidPackedGasLimit(OutOfBounds {
                    min: None,
                    max: Some(*block.block_header.gas_limit()),
                    found: U256::MAX,
                })
            })?;

        if evm_total_gas > evm_space_gas_limit {
            return Err(From::from(BlockError::InvalidPackedGasLimit(
                OutOfBounds {
                    min: None,
                    max: Some(evm_space_gas_limit),
                    found: evm_total_gas,
                },
            )));
        }

        if block_total_gas > *block.block_header.gas_limit() {
            return Err(From::from(BlockError::InvalidPackedGasLimit(
                OutOfBounds {
                    min: None,
                    max: Some(*block.block_header.gas_limit()),
                    found: block_total_gas,
                },
            )));
        }

        Ok(())
    }

    fn check_base_fee(
        &self, block: &Block, parent: &BlockHeader, total_gas: SpaceMap<U256>,
    ) -> Result<(), Error> {
        use Space::*;

        let params = self.machine.params();
        let cip1559_init = params.transition_heights.cip1559;
        let block_height = block.block_header.height();

        assert!(block_height >= cip1559_init);

        let core_gas_limit = block.block_header.core_space_gas_limit();
        let espace_gas_limit = block
            .block_header
            .espace_gas_limit(params.can_pack_evm_transaction(block_height));

        if total_gas[Ethereum] > espace_gas_limit {
            return Err(From::from(BlockError::InvalidPackedGasLimit(
                OutOfBounds {
                    min: None,
                    max: Some(espace_gas_limit),
                    found: total_gas[Ethereum],
                },
            )));
        }

        if total_gas[Native] > core_gas_limit {
            return Err(From::from(BlockError::InvalidPackedGasLimit(
                OutOfBounds {
                    min: None,
                    max: Some(core_gas_limit),
                    found: total_gas[Native],
                },
            )));
        }

        let parent_base_price = if block_height == cip1559_init {
            params.init_base_price()
        } else {
            parent.base_price().unwrap()
        };

        let gas_limit = SpaceMap::new(core_gas_limit, espace_gas_limit);
        let gas_target = gas_limit.map_all(|x| x / ELASTICITY_MULTIPLIER);
        let min_base_price = params.min_base_price();

        let expected_base_price = compute_next_prices(
            gas_target,
            total_gas,
            parent_base_price,
            min_base_price,
        )
        .ok_or(BlockError::BasePriceOverflow)?;

        let actual_base_price = block.block_header.base_price().unwrap();

        if actual_base_price != expected_base_price {
            return Err(From::from(BlockError::InvalidBasePrice(Mismatch {
                expected: expected_base_price,
                found: actual_base_price,
            })));
        }

        Ok(())
    }

    pub fn check_transaction_epoch_bound(
        tx: &TypedNativeTransaction, block_height: u64,
        transaction_epoch_bound: u64,
    ) -> i8 {
        if tx.epoch_height().wrapping_add(transaction_epoch_bound)
            < block_height
        {
            -1
        } else if *tx.epoch_height() > block_height + transaction_epoch_bound {
            1
        } else {
            0
        }
    }

    fn verify_transaction_epoch_height(
        tx: &TypedNativeTransaction, block_height: u64,
        transaction_epoch_bound: u64, mode: &VerifyTxMode,
    ) -> Result<(), TransactionError> {
        let result = Self::check_transaction_epoch_bound(
            tx,
            block_height,
            transaction_epoch_bound,
        );
        let allow_larger_epoch = mode.is_maybe_later();

        if result == 0 || (result > 0 && allow_larger_epoch) {
            Ok(())
        } else {
            bail!(TransactionError::EpochHeightOutOfBound {
                set: *tx.epoch_height(),
                block_height,
                transaction_epoch_bound,
            });
        }
    }

    fn fast_recheck_inner<F>(spec: &Spec, f: F) -> (bool, bool)
    where F: Fn(&VerifyTxMode) -> bool {
        let tx_pool_mode =
            VerifyTxMode::Local(VerifyTxLocalMode::MaybeLater, spec);
        let packing_mode = VerifyTxMode::Local(VerifyTxLocalMode::Full, spec);

        (f(&packing_mode), f(&tx_pool_mode))
    }

    pub fn fast_recheck(
        &self, tx: &TransactionWithSignature, height: BlockHeight,
        transitions: &TransitionsEpochHeight, spec: &Spec,
    ) -> PackingCheckResult {
        let cip90a = height >= transitions.cip90a;
        let cip1559 = height >= transitions.cip1559;
        let cip7702 = height >= transitions.cip7702;
        let cip645 = height >= transitions.cip645;

        let (can_pack, later_pack) = Self::fast_recheck_inner(
            spec,
            |mode: &VerifyTxMode| {
                if !Self::check_eip1559_transaction(tx, cip1559, mode) {
                    trace!(
                        "fast_recheck: EIP-1559 transaction check failed at height {} txhash={:?}",
                        height,
                        tx.hash()
                    );
                    return false;
                }

                if !Self::check_eip7702_transaction(tx, cip7702, mode) {
                    trace!(
                        "fast_recheck: EIP-7702 transaction check failed at height {} txhash={:?}",
                        height,
                        tx.hash()
                    );
                    return false;
                }

                if !Self::check_eip3860(tx, cip645) {
                    trace!(
                        "fast_recheck: EIP-3860 transaction check failed at height {} txhash={:?}",
                        height,
                        tx.hash()
                    );
                    return false;
                }

                if let Transaction::Native(ref tx) = tx.unsigned {
                    Self::verify_transaction_epoch_height(
                        tx,
                        height,
                        self.transaction_epoch_bound,
                        mode,
                    )
                    .is_ok()
                } else {
                    Self::check_eip155_transaction(tx, cip90a, mode)
                }
            },
        );

        match (can_pack, later_pack) {
            (true, _) => PackingCheckResult::Pack,
            (false, true) => PackingCheckResult::Pending,
            (false, false) => PackingCheckResult::Drop,
        }
    }

    // Packing transactions, verifying transaction in sync graph and inserting
    // transactions may have different logics. But they share a lot of similar
    // rules. We combine them together for convenient in the future upgrades..
    pub fn verify_transaction_common(
        &self, tx: &TransactionWithSignature, chain_id: AllChainID,
        height: BlockHeight, transitions: &TransitionsEpochHeight,
        mode: VerifyTxMode,
    ) -> Result<(), TransactionError> {
        tx.check_low_s()?;
        tx.check_y_parity()?;

        // Disallow unsigned transactions
        if tx.is_unsigned() {
            bail!(TransactionError::InvalidSignature(
                "Transaction is unsigned".into()
            ));
        }

        if let Some(tx_chain_id) = tx.chain_id() {
            if tx_chain_id != chain_id.in_space(tx.space()) {
                bail!(TransactionError::ChainIdMismatch {
                    expected: chain_id.in_space(tx.space()),
                    got: tx_chain_id,
                    space: tx.space(),
                });
            }
        }

        // Forbid zero-gas-price tx
        if tx.gas_price().is_zero() {
            bail!(TransactionError::ZeroGasPrice);
        }

        if matches!(mode, VerifyTxMode::Local(..))
            && tx.space() == Space::Native
        {
            if let Action::Call(ref address) = tx.transaction.action() {
                if !address.is_genesis_valid_address() {
                    bail!(TransactionError::InvalidReceiver)
                }
            }
        }

        if let (VerifyTxMode::Local(..), Some(max_nonce)) =
            (mode, self.max_nonce)
        {
            if tx.nonce() > &max_nonce {
                bail!(TransactionError::TooLargeNonce)
            }
        }

        // ******************************************
        // Each constraint depends on a mode or a CIP should be
        // implemented in a seperated function.
        // ******************************************
        let cip76 = height >= transitions.cip76;
        let cip90a = height >= transitions.cip90a;
        let cip130 =
            height >= transitions.cip130 && height < transitions.align_evm;
        let cip1559 = height >= transitions.cip1559;
        let cip7702 = height >= transitions.cip7702;
        let cip645 = height >= transitions.cip645;
        let eip7623 = height >= transitions.eip7623;
        let cip172 = height >= transitions.cip172;
        let post_quantum_signatures =
            height >= transitions.post_quantum_signatures;

        if let Transaction::Native(ref tx) = tx.unsigned {
            Self::verify_transaction_epoch_height(
                tx,
                height,
                self.transaction_epoch_bound,
                &mode,
            )?;
        }

        if !Self::check_eip155_transaction(tx, cip90a, &mode) {
            bail!(TransactionError::FutureTransactionType {
                tx_type: LEGACY_TX_TYPE,
                current_height: height,
                enable_height: transitions.cip90a,
            });
        }

        if !Self::check_eip1559_transaction(tx, cip1559, &mode) {
            bail!(TransactionError::FutureTransactionType {
                tx_type: EIP1559_TYPE,
                current_height: height,
                enable_height: transitions.cip1559,
            })
        }

        if !Self::check_eip7702_transaction(tx, cip7702, &mode) {
            bail!(TransactionError::FutureTransactionType {
                tx_type: EIP7702_TYPE,
                current_height: height,
                enable_height: transitions.cip7702,
            })
        }

        if !Self::check_pq_signature(tx, post_quantum_signatures, &mode) {
            bail!(TransactionError::FutureSignatureScheme {
                current_height: height,
                enable_height: transitions.post_quantum_signatures,
            })
        }

        if !Self::check_eip3860(tx, cip645) {
            bail!(TransactionError::CreateInitCodeSizeLimit)
        }

        Self::check_eip1559_validation(tx, cip645)?;
        Self::check_eip7702_validation(tx)?;

        Self::check_gas_limit(tx, cip76, eip7623, &mode)?;
        Self::check_gas_limit_with_calldata(tx, cip130)?;
        Self::check_canonical_rlp(tx, cip172, &mode)?;

        Ok(())
    }

    /// A non-canonical encoding hashes to a value the canonical re-encoding
    /// won't reproduce, so packing one orphans the block. Local (mempool /
    /// packing / RPC) rejects it outright; as a block-validity rule this is a
    /// consensus change, so Remote only rejects at/after the gate height.
    fn check_canonical_rlp(
        tx: &TransactionWithSignature, cip172: bool, mode: &VerifyTxMode,
    ) -> Result<(), TransactionError> {
        if tx.is_canonical_rlp() {
            return Ok(());
        }
        let rejected = match mode {
            VerifyTxMode::Local(..) => true,
            VerifyTxMode::Remote(_) => cip172,
        };
        if rejected {
            bail!(TransactionError::InvalidRlp(
                "non-canonical transaction RLP encoding".into()
            ));
        }
        Ok(())
    }

    fn check_eip155_transaction(
        tx: &TransactionWithSignature, cip90a: bool, mode: &VerifyTxMode,
    ) -> bool {
        if tx.space() == Space::Native {
            return true;
        }

        use VerifyTxLocalMode::*;
        match mode {
            VerifyTxMode::Local(Full, spec) => cip90a && spec.cip90,
            VerifyTxMode::Local(MaybeLater, _spec) => true,
            VerifyTxMode::Remote(_) => cip90a,
        }
    }

    fn check_eip1559_transaction(
        tx: &TransactionWithSignature, cip1559: bool, mode: &VerifyTxMode,
    ) -> bool {
        if tx.is_legacy() {
            return true;
        }

        use VerifyTxLocalMode::*;
        match mode {
            VerifyTxMode::Local(Full, spec) => cip1559 && spec.cip1559,
            VerifyTxMode::Local(MaybeLater, _spec) => true,
            VerifyTxMode::Remote(_) => cip1559,
        }
    }

    fn check_eip7702_transaction(
        tx: &TransactionWithSignature, cip7702: bool, mode: &VerifyTxMode,
    ) -> bool {
        if !tx.after_7702() {
            return true;
        }

        use VerifyTxLocalMode::*;
        match mode {
            VerifyTxMode::Local(Full, spec) => cip7702 && spec.cip7702,
            VerifyTxMode::Local(MaybeLater, _spec) => true,
            VerifyTxMode::Remote(_) => cip7702,
        }
    }

    fn check_pq_signature(
        tx: &TransactionWithSignature, post_quantum_signatures: bool,
        mode: &VerifyTxMode,
    ) -> bool {
        if tx.pq_signature().is_none() {
            return true;
        }

        use VerifyTxLocalMode::*;
        match mode {
            VerifyTxMode::Local(Full, spec) => {
                post_quantum_signatures && spec.post_quantum_signatures
            }
            VerifyTxMode::Local(MaybeLater, _spec) => true,
            VerifyTxMode::Remote(_) => post_quantum_signatures,
        }
    }

    fn check_eip7702_validation(
        tx: &TransactionWithSignature,
    ) -> Result<(), TransactionError> {
        if let Some(author_list) = tx.authorization_list() {
            if author_list.is_empty() {
                return Err(TransactionError::EmptyAuthorizationList);
            }
        }
        Ok(())
    }

    fn check_eip1559_validation(
        tx: &TransactionWithSignature, cip645: bool,
    ) -> Result<(), TransactionError> {
        if !cip645 || !tx.after_1559() {
            return Ok(());
        }

        if tx.max_priority_gas_price() > tx.gas_price() {
            return Err(TransactionError::PriortyGreaterThanMaxFee);
        }
        Ok(())
    }

    fn check_eip3860(tx: &TransactionWithSignature, cip645: bool) -> bool {
        // TODO: better way to get the specification
        const SPEC: Spec = Spec::genesis_spec();
        if !cip645 {
            return true;
        }
        if tx.action() != Action::Create {
            return true;
        }

        tx.data().len() <= SPEC.init_code_data_limit
    }

    /// Check transaction intrinsic gas. Influenced by CIP-76 and EIP-7623.
    fn check_gas_limit(
        tx: &TransactionWithSignature, cip76: bool, eip7623: bool,
        mode: &VerifyTxMode,
    ) -> Result<(), TransactionError> {
        let consensus_spec = match mode {
            VerifyTxMode::Local(_, spec) => spec.to_consensus_spec(),
            VerifyTxMode::Remote(spec) => {
                if !eip7623 && cip76 {
                    return Ok(());
                } else {
                    (*spec).clone()
                }
            }
        };

        let tx_intrinsic_gas = gas_required_for(
            tx.action() == Action::Create,
            &tx.data(),
            tx.access_list(),
            tx.authorization_len(),
            tx.pq_signature(),
            &consensus_spec,
        );

        if *tx.gas() < tx_intrinsic_gas.into() {
            bail!(TransactionError::NotEnoughBaseGas {
                required: tx_intrinsic_gas.into(),
                got: *tx.gas()
            });
        }

        if eip7623 {
            let floor_gas = eip7623_required_gas(
                &tx.data(),
                tx.pq_signature(),
                &consensus_spec,
            );

            if *tx.gas() < floor_gas.into() {
                bail!(TransactionError::NotEnoughBaseGas {
                    required: floor_gas.into(),
                    got: *tx.gas()
                });
            }
        }

        Ok(())
    }

    fn check_gas_limit_with_calldata(
        tx: &TransactionWithSignature, cip130: bool,
    ) -> Result<(), TransactionError> {
        if !cip130 {
            return Ok(());
        }
        // Post-quantum public key and signature bytes count as calldata.
        let data_length =
            tx.data().len() + tx.pq_signature().map_or(0, |sig| sig.auth_len());
        let min_gas_limit = data_length.saturating_mul(100);
        if tx.gas() < &U256::from(min_gas_limit) {
            bail!(TransactionError::NotEnoughBaseGas {
                required: min_gas_limit.into(),
                got: *tx.gas()
            });
        }
        Ok(())
    }

    fn standard_tx_size_active(&self, height: BlockHeight) -> bool {
        let activation = self.machine.params().transition_heights.tx_rlp_size;
        activation.is_some_and(|h| height >= h)
    }

    // Block recovery can reuse transactions cached during pool admission.
    fn tx_size(tx: &TransactionWithSignature, standard: bool) -> usize {
        if standard {
            tx.rlp_size()
        } else {
            tx.pre_fork_rlp_size()
        }
    }

    pub fn check_tx_size(
        &self, tx: &TransactionWithSignature, best_height: BlockHeight,
    ) -> Result<(), TransactionError> {
        let standard = self.standard_tx_size_active(best_height);
        if Self::tx_size(tx, standard) > self.max_block_size_in_bytes {
            bail!(TransactionError::TooBig)
        } else {
            Ok(())
        }
    }
}

#[derive(Copy, Clone)]
pub enum PackingCheckResult {
    Pack,
    // Transaction can be packed.
    Pending,
    // Transaction may be ready to packed in the future.
    Drop, // Transaction can never be packed.
}

#[derive(Copy, Clone)]
pub enum VerifyTxMode<'a> {
    /// Check transactions in local mode, may have more constraints
    Local(VerifyTxLocalMode, &'a Spec),
    /// Check transactions for received blocks in sync graph, may have less
    /// constraints
    Remote(&'a ConsensusGasSpec),
}

#[derive(Copy, Clone)]
pub enum VerifyTxLocalMode {
    /// Apply all checks
    Full,
    /// If a transaction is not valid now, but can become valid in the future,
    /// the check sould pass
    MaybeLater,
}

impl<'a> VerifyTxMode<'a> {
    fn is_maybe_later(&self) -> bool {
        if let VerifyTxMode::Local(VerifyTxLocalMode::MaybeLater, _) = self {
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod pq_signature_tests {
    //! Post-quantum signature activation gate and intrinsic gas of
    //! post-quantum-signed transactions.

    use super::{VerificationConfig, VerifyTxLocalMode, VerifyTxMode};
    use cfx_executor::{
        executive::{eip7623_required_gas, gas_required_for},
        machine::{Machine, VmFactory},
        spec::CommonParams,
    };
    use cfx_pq_signature::{PqScheme, PqSigningKey};
    use cfx_types::{AllChainID, Space, H256, U256};
    use primitives::{
        transaction::{
            native_transaction::{Cip1559Transaction, TypedNativeTransaction},
            Action, Eip1559Transaction, EthereumTransaction, TransactionError,
        },
        Transaction, TransactionWithSignature,
    };
    use std::sync::Arc;

    const ACTIVATION: u64 = 100;

    fn setup() -> (VerificationConfig, CommonParams, AllChainID) {
        let mut params = CommonParams::default();
        params.transition_heights.post_quantum_signatures = ACTIVATION;
        let chain_id = params.chain_id.read().get_chain_id(1);
        let machine = Arc::new(Machine::new_with_builtin(
            params.clone(),
            VmFactory::new(1024),
        ));
        let config = VerificationConfig::new(
            false,
            200,
            200 * 1024,
            100_000,
            128,
            u64::MAX,
            1,
            machine,
        );
        (config, params, chain_id)
    }

    fn body(space: Space, chain_id: &AllChainID, gas: u64) -> Transaction {
        let to = Action::Call(cfx_types::Address::repeat_byte(0x13));
        match space {
            Space::Native => Transaction::Native(
                TypedNativeTransaction::Cip1559(Cip1559Transaction {
                    nonce: 0.into(),
                    max_priority_fee_per_gas: 1.into(),
                    max_fee_per_gas: 1.into(),
                    gas: gas.into(),
                    action: to,
                    value: 0.into(),
                    storage_limit: 0,
                    epoch_height: ACTIVATION,
                    chain_id: chain_id.in_native_space(),
                    data: vec![],
                    access_list: vec![],
                }),
            ),
            Space::Ethereum => Transaction::Ethereum(
                EthereumTransaction::Eip1559(Eip1559Transaction {
                    chain_id: chain_id.in_space(Space::Ethereum),
                    nonce: 0.into(),
                    max_priority_fee_per_gas: 1.into(),
                    max_fee_per_gas: 1.into(),
                    gas: gas.into(),
                    action: to,
                    value: 0.into(),
                    data: vec![],
                    access_list: vec![],
                }),
            ),
        }
    }

    fn pq_tx(
        space: Space, chain_id: &AllChainID, gas: u64,
    ) -> TransactionWithSignature {
        let body = body(space, chain_id, gas);
        let sig = PqSigningKey::from_seed(PqScheme::FnDsa512, &[1; 32])
            .sign(&body.hash_for_compute_signature());
        body.with_pq_signature(sig).unwrap()
    }

    fn intrinsic(tx: &TransactionWithSignature, params: &CommonParams) -> u64 {
        let spec = params.consensus_spec(ACTIVATION);
        u64::max(
            gas_required_for(
                false,
                tx.data(),
                tx.access_list(),
                0,
                tx.pq_signature(),
                &spec,
            ),
            eip7623_required_gas(tx.data(), tx.pq_signature(), &spec),
        )
    }

    #[test]
    fn remote_mode_follows_activation_height() {
        let (config, params, chain_id) = setup();
        let consensus_spec = params.consensus_spec(ACTIVATION);
        for space in [Space::Native, Space::Ethereum] {
            let tx = pq_tx(space, &chain_id, 2_000_000);
            let verify = |height| {
                config.verify_transaction_common(
                    &tx,
                    chain_id.clone(),
                    height,
                    &params.transition_heights,
                    VerifyTxMode::Remote(&consensus_spec),
                )
            };
            assert_eq!(
                verify(ACTIVATION - 1),
                Err(TransactionError::FutureSignatureScheme {
                    enable_height: ACTIVATION,
                    current_height: ACTIVATION - 1,
                }),
                "{space:?}"
            );
            assert_eq!(verify(ACTIVATION), Ok(()), "{space:?}");
        }
    }

    #[test]
    fn local_mode_requires_spec_flag() {
        let (config, params, chain_id) = setup();
        let tx = pq_tx(Space::Native, &chain_id, 2_000_000);
        let verify = |spec_flag: bool, local: VerifyTxLocalMode| {
            let mut spec = params.spec(ACTIVATION, ACTIVATION);
            spec.post_quantum_signatures = spec_flag;
            config.verify_transaction_common(
                &tx,
                chain_id.clone(),
                ACTIVATION,
                &params.transition_heights,
                VerifyTxMode::Local(local, &spec),
            )
        };
        assert!(verify(true, VerifyTxLocalMode::Full).is_ok());
        assert!(matches!(
            verify(false, VerifyTxLocalMode::Full),
            Err(TransactionError::FutureSignatureScheme { .. })
        ));
        assert!(verify(false, VerifyTxLocalMode::MaybeLater).is_ok());
    }

    #[test]
    fn gas_limit_must_cover_signature() {
        let (config, params, chain_id) = setup();
        let consensus_spec = params.consensus_spec(ACTIVATION);
        for space in [Space::Native, Space::Ethereum] {
            let probe = intrinsic(&pq_tx(space, &chain_id, 0), &params);
            // A plain transfer needs 21000; the signature costs far more.
            assert!(probe > 40_000);
            // The exact requirement depends on the zero bytes of each
            // signature, which depends on the signed gas limit, so compare
            // every candidate with its own requirement.
            let (mut accepted, mut rejected) = (0, 0);
            for gas in probe - 100..probe + 100 {
                let tx = pq_tx(space, &chain_id, gas);
                let required = intrinsic(&tx, &params);
                let result = config.verify_transaction_common(
                    &tx,
                    chain_id.clone(),
                    ACTIVATION,
                    &params.transition_heights,
                    VerifyTxMode::Remote(&consensus_spec),
                );
                if gas >= required {
                    assert_eq!(result, Ok(()), "{space:?} gas {gas}");
                    accepted += 1;
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(TransactionError::NotEnoughBaseGas { required: r, .. })
                                if r == U256::from(required)
                        ),
                        "{space:?} gas {gas}: {result:?}"
                    );
                    rejected += 1;
                }
            }
            assert!(accepted > 0 && rejected > 0);
        }
    }

    #[test]
    fn ecdsa_transactions_ignore_the_gate() {
        let (config, params, chain_id) = setup();
        let consensus_spec = params.consensus_spec(ACTIVATION);
        let secret = cfxkey::Secret::from(H256::repeat_byte(5));
        let tx = body(Space::Native, &chain_id, 2_000_000)
            .sign(&secret)
            .transaction;
        assert!(config
            .verify_transaction_common(
                &tx,
                chain_id.clone(),
                ACTIVATION - 1,
                &params.transition_heights,
                VerifyTxMode::Remote(&consensus_spec),
            )
            .is_ok());
    }
}

#[cfg(test)]
mod tests {
    use crate::verification::EpochReceiptProof;
    use cfx_storage::{
        CompressedPathRaw, TrieProof, TrieProofNode, VanillaChildrenTable,
    };

    #[test]
    fn test_rlp_epoch_receipt_proof() {
        let proof = EpochReceiptProof::default();
        assert_eq!(proof, rlp::decode(&rlp::encode(&proof)).unwrap());

        let serialized = serde_json::to_string(&proof).unwrap();
        let deserialized: EpochReceiptProof =
            serde_json::from_str(&serialized).unwrap();
        assert_eq!(proof, deserialized);

        let node1 = TrieProofNode::new(
            Default::default(),
            Some(Box::new([0x03, 0x04, 0x05])),
            CompressedPathRaw::new(
                &[0x00, 0x01, 0x02],
                CompressedPathRaw::first_nibble_mask(),
            ),
            /* path_without_first_nibble = */ true,
        );

        let root_node = {
            let mut children_table = VanillaChildrenTable::default();
            unsafe {
                *children_table.get_child_mut_unchecked(2) =
                    *node1.get_merkle();
                *children_table.get_children_count_mut() = 1;
            }
            TrieProofNode::new(
                children_table,
                None,
                CompressedPathRaw::default(),
                /* path_without_first_nibble = */ false,
            )
        };
        let nodes = [root_node, node1]
            .iter()
            .cloned()
            .cycle()
            .take(20)
            .collect();
        let proof = TrieProof::new(nodes).unwrap();

        let epoch_proof = EpochReceiptProof {
            block_index_proof: proof.clone(),
            block_receipt_proof: proof,
        };

        assert_eq!(
            epoch_proof,
            rlp::decode(&rlp::encode(&epoch_proof)).unwrap()
        );

        let serialized = serde_json::to_string(&epoch_proof).unwrap();
        let deserialized: EpochReceiptProof =
            serde_json::from_str(&serialized).unwrap();
        assert_eq!(epoch_proof, deserialized);
    }

    #[test]
    fn tx_rlp_size_transition_for_admission_and_blocks() {
        use super::*;
        use cfx_executor::{machine::VmFactory, spec::CommonParams};
        use cfxkey::{Generator, Random};
        use primitives::{
            transaction::{Cip2930Transaction, NativeTransaction},
            BlockHeaderBuilder,
        };

        let mut params = CommonParams::default();
        params.transition_heights.tx_rlp_size = Some(2);
        let chain_id = params.chain_id.read().get_chain_id(1);
        let key = Random.generate().unwrap();
        let typed = Transaction::Native(TypedNativeTransaction::Cip2930(
            Cip2930Transaction {
                chain_id: chain_id.in_native_space(),
                gas_price: 1.into(),
                gas: 100_000.into(),
                ..Default::default()
            },
        ))
        .sign(key.secret())
        .transaction;
        let raw = rlp::encode(&typed.transaction);
        let rpc = TransactionWithSignature::from_raw(&raw).unwrap();
        let wire = rlp::decode(&rlp::encode(&typed)).unwrap();
        let limit = raw.len();
        let machine = Arc::new(Machine::new(params, VmFactory::new(1024)));
        let config = VerificationConfig::new(
            false,
            200,
            limit,
            100_000,
            128,
            u64::MAX,
            1,
            machine,
        );
        let check = |height, limit, txs: &[&TransactionWithSignature]| {
            let config = VerificationConfig {
                max_block_size_in_bytes: limit,
                ..config.clone()
            };
            let txs = txs
                .iter()
                .map(|&tx| {
                    Arc::new(SignedTransaction::new(*key.public(), tx.clone()))
                })
                .collect();
            let header = BlockHeaderBuilder::new()
                .with_height(height)
                .with_transactions_root(compute_transaction_root(&txs))
                .build();
            config.verify_sync_graph_block_basic(
                &Block::new(header, txs),
                chain_id,
            )
        };

        assert!(config.check_tx_size(&rpc, 1).is_ok());
        assert!(matches!(
            config.check_tx_size(&wire, 1),
            Err(TransactionError::TooBig)
        ));
        assert!(check(1, limit, &[&rpc]).is_ok());
        assert!(matches!(
            check(1, limit, &[&wire]),
            Err(Error::Block(BlockError::InvalidBlockSize(_)))
        ));
        for tx in [&rpc, &wire] {
            assert!(matches!(
                config.check_tx_size(tx, 2),
                Err(TransactionError::TooBig)
            ));
            assert!(matches!(
                check(2, limit, &[tx]),
                Err(Error::Block(BlockError::InvalidBlockSize(_)))
            ));
            assert!(check(2, tx.rlp_size(), &[tx]).is_ok());
        }

        let legacy = Transaction::from(NativeTransaction {
            nonce: 1.into(),
            chain_id: chain_id.in_native_space(),
            gas_price: 1.into(),
            gas: 100_000.into(),
            ..Default::default()
        })
        .sign(key.secret());
        let bare = rlp::encode(&legacy.transaction);
        let wrapped: TransactionWithSignature =
            rlp::decode(&rlp::encode(&bare)).unwrap();
        let mixed_limit = limit + bare.len();
        // Only the legacy wrapper can disappear on a second download.
        assert!(matches!(
            check(1, mixed_limit, &[&rpc, &wrapped]),
            Err(Error::Block(BlockError::AmbiguousTransactionSize))
        ));
        assert!(check(1, mixed_limit, &[&rpc, &legacy]).is_ok());
        assert!(matches!(
            check(1, mixed_limit, &[&wire, &wrapped]),
            Err(Error::Block(BlockError::InvalidBlockSize(_)))
        ));
    }

    // A miner can pack transactions whose gas_limit values sum past U256; the
    // summation used to panic instead of rejecting the block.
    #[test]
    fn packed_gas_sum_overflow_is_rejected() {
        use crate::{
            core_error::{BlockError, CoreError as Error},
            verification::{compute_transaction_root, VerificationConfig},
        };
        use cfx_executor::{
            machine::{Machine, VmFactory},
            spec::CommonParams,
        };
        use cfx_types::U256;
        use cfxkey::{Generator, Random};
        use primitives::{
            transaction::native_transaction::{
                NativeTransaction, TypedNativeTransaction,
            },
            Action, Block, BlockHeaderBuilder, Transaction,
        };
        use std::sync::Arc;

        let params = CommonParams::default();
        let chain_id = params.chain_id.read().get_chain_id(1);
        let machine =
            Arc::new(Machine::new_with_builtin(params, VmFactory::new(1024)));
        let config = VerificationConfig::new(
            false,
            200,
            200 * 1024,
            100_000,
            128,
            u64::MAX,
            1,
            machine,
        );

        let keypair = Random.generate().unwrap();
        let tx = |nonce: u64| {
            Arc::new(
                Transaction::Native(TypedNativeTransaction::Cip155(
                    NativeTransaction {
                        nonce: nonce.into(),
                        gas_price: U256::one(),
                        // 2^255; two of these sum to 2^256.
                        gas: U256::one() << 255,
                        action: Action::Create,
                        value: U256::zero(),
                        storage_limit: 0,
                        epoch_height: 1,
                        chain_id: chain_id.in_native_space(),
                        data: vec![],
                    },
                ))
                .sign(keypair.secret()),
            )
        };
        let txs = vec![tx(0), tx(1)];

        let parent = BlockHeaderBuilder::new().with_height(0).build();
        let header = BlockHeaderBuilder::new()
            .with_height(1)
            .with_parent_hash(parent.hash())
            .with_transactions_root(compute_transaction_root(&txs))
            .with_gas_limit(30_000_000.into())
            .build();
        let block = Block::new(header, txs);

        assert!(matches!(
            config.verify_sync_graph_ready_block(&block, &parent),
            Err(Error::Block(BlockError::InvalidPackedGasLimit(_))),
        ));
    }

    // The PoW light cache is sized by the header height and built when the
    // hash is computed. With Octopus enabled, computing the hash for a height
    // of `u64::MAX` would try to allocate an exabyte-scale cache, so this test
    // only passes if the height and difficulty checks run first.
    #[test]
    fn verify_pow_rejects_before_computing_hash() {
        use crate::{
            core_error::{BlockError, CoreError as Error},
            pow::PowComputer,
            verification::VerificationConfig,
        };
        use cfx_executor::{
            machine::{Machine, VmFactory},
            spec::CommonParams,
        };
        use primitives::BlockHeaderBuilder;
        use std::sync::Arc;

        let machine = Arc::new(Machine::new_with_builtin(
            CommonParams::default(),
            VmFactory::new(1024),
        ));
        let config = VerificationConfig::new(
            false,
            200,
            200 * 1024,
            100_000,
            128,
            u64::MAX,
            4, /* initial_difficulty */
            machine,
        );
        let pow = PowComputer::new(true /* use_octopus */);

        let mut header = BlockHeaderBuilder::new()
            .with_height(u64::MAX)
            .with_difficulty(4.into())
            .build();
        assert!(matches!(
            config.verify_pow(&pow, &mut header),
            Err(Error::Block(BlockError::InvalidHeight(_))),
        ));

        let mut header = BlockHeaderBuilder::new()
            .with_height(u64::MAX)
            .with_difficulty(3.into())
            .build();
        assert!(matches!(
            config.verify_pow(&pow, &mut header),
            Err(Error::Block(BlockError::InvalidHeight(_))),
        ));

        let mut header = BlockHeaderBuilder::new()
            .with_height(1)
            .with_difficulty(3.into())
            .build();
        assert!(matches!(
            config.verify_pow(&pow, &mut header),
            Err(Error::Block(BlockError::InvalidDifficulty(_))),
        ));
    }
}
