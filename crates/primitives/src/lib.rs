// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfx_bytes as bytes;
use cfxkey as keylib;
use keccak_hash as hash;

// P2P / DB / trace RLP `bool` encoding. Retarget to `CompatBool06` for
// the Phase 2 transition (issue #3254). `pub use ... as ...` not
// `pub type`, so `CompatBool(x)` tuple-construction still compiles.
pub use rlp_compat::CompatBool04 as CompatBool;

pub mod account;
pub mod block;
pub mod block_header;
pub mod block_number;
pub mod epoch;
pub mod filter;
pub mod is_default;
pub mod log_entry;
pub mod pos;
pub mod receipt;
pub mod state_root;
pub mod static_bool;
pub mod storage;
pub mod storage_key;
pub mod transaction;
pub mod transaction_index;
pub mod zero;

pub use crate::{
    account::{
        Account, CodeInfo, DepositInfo, DepositList, SponsorInfo,
        VoteStakeInfo, VoteStakeList,
    },
    block::{Block, BlockNumber},
    block_header::{BlockHeader, BlockHeaderBuilder},
    block_number::compute_block_number,
    epoch::{BlockHashOrEpochNumber, EpochId, EpochNumber, NULL_EPOCH},
    log_entry::LogEntry,
    receipt::{BlockReceipts, Receipt, TransactionStatus},
    state_root::*,
    static_bool::StaticBool,
    storage::{
        MptValue, NodeMerkleTriplet, StorageLayout, StorageRoot, StorageValue,
    },
    storage_key::*,
    transaction::{
        extract_7702_payload, AccessList, AccessListItem, Action,
        AuthorizationList, AuthorizationListItem, PqScheme, PqSignature,
        SignedTransaction, Transaction, TransactionWithSignature,
        TransactionWithSignatureSerializePart, TxPropagateId, TxSignature,
        AUTH_MAGIC, CODE_PREFIX_7702,
    },
    transaction_index::TransactionIndex,
    zero::Zero,
};
