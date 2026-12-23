// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

// TODO(7702): refactor this file

mod authorization;
pub mod eth_transaction;
pub mod native_transaction;

pub use authorization::{
    extract_7702_payload, AuthorizationList, AuthorizationListItem, AUTH_MAGIC,
    CODE_PREFIX_7702,
};
pub use eth_transaction::{
    Eip1559Transaction, Eip155Transaction, Eip2930Transaction,
    Eip7702Transaction, EthereumTransaction,
};
pub use native_transaction::{
    Cip1559Transaction, Cip2930Transaction, NativeTransaction,
    TypedNativeTransaction,
};
use rlp_derive::{RlpDecodable, RlpEncodable};

use crate::{
    bytes::Bytes,
    hash::keccak,
    keylib::{
        self, public_to_address, recover, verify_public, Public, Secret,
        Signature,
    },
};
pub use cfx_pq_signature::{PqScheme, PqSignature};
use cfx_types::{
    address_util::AddressUtil, cal_contract_address_with_space, Address,
    AddressSpaceUtil, AddressWithSpace, BigEndianHash,
    CreateContractAddressType, Space, H160, H256, U256,
};
use eth_transaction::eip155_signature;
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use rlp::{self, Decodable, DecoderError, Encodable, Rlp, RlpStream};
use serde::{Deserialize, Serialize};
use std::{
    error, fmt,
    ops::{Deref, DerefMut},
};
use unexpected::OutOfBounds;

/// Fake address for unsigned transactions.
pub const UNSIGNED_SENDER: Address = H160([0xff; 20]);

pub const TYPED_NATIVE_TX_PREFIX: &[u8; 3] = b"cfx";
pub const TYPED_NATIVE_TX_PREFIX_BYTE: u8 = TYPED_NATIVE_TX_PREFIX[0];
pub const LEGACY_TX_TYPE: u8 = 0x00;
pub const EIP2930_TYPE: u8 = 0x01;
pub const EIP1559_TYPE: u8 = 0x02;
pub const EIP7702_TYPE: u8 = 0x04;
pub const CIP2930_TYPE: u8 = 0x01;
pub const CIP1559_TYPE: u8 = 0x02;

/// Shorter id for transactions in compact blocks
// TODO should be u48
pub type TxShortId = u64;

pub type TxPropagateId = u32;

// FIXME: Most errors here are bounded for TransactionPool and intended for rpc,
// FIXME: however these are unused, they are not errors for transaction itself.
// FIXME: Transaction verification and consensus related error can be separated.
#[derive(Debug, PartialEq, Clone, Eq)]
/// Errors concerning transaction processing.
pub enum TransactionError {
    /// Transaction is already imported to the queue
    AlreadyImported,
    /// Chain id in the transaction doesn't match the chain id of the network.
    ChainIdMismatch {
        expected: u32,
        got: u32,
        space: Space,
    },
    /// Epoch height out of bound.
    EpochHeightOutOfBound {
        block_height: u64,
        set: u64,
        transaction_epoch_bound: u64,
    },
    /// The gas paid for transaction is lower than base gas.
    NotEnoughBaseGas {
        /// Absolute minimum gas required.
        required: U256,
        /// Gas provided.
        got: U256,
    },
    /// Transaction is not valid anymore (state already has higher nonce)
    Stale,
    /// Transaction has too low fee
    /// (there is already a transaction with the same sender-nonce but higher
    /// gas price)
    TooCheapToReplace,
    /// Transaction was not imported to the queue because limit has been
    /// reached.
    LimitReached,
    /// Transaction's gas price is below threshold.
    InsufficientGasPrice {
        /// Minimal expected gas price
        minimal: U256,
        /// Transaction gas price
        got: U256,
    },
    /// Transaction's gas is below currently set minimal gas requirement.
    InsufficientGas {
        /// Minimal expected gas
        minimal: U256,
        /// Transaction gas
        got: U256,
    },
    /// Sender doesn't have enough funds to pay for this transaction
    InsufficientBalance {
        /// Senders balance
        balance: U256,
        /// Transaction cost
        cost: U256,
    },
    /// Transactions gas is higher then current gas limit
    GasLimitExceeded {
        /// Current gas limit
        limit: U256,
        /// Declared transaction gas
        got: U256,
    },
    /// Transaction's gas limit (aka gas) is invalid.
    InvalidGasLimit(OutOfBounds<U256>),
    /// Signature error
    InvalidSignature(String),
    /// Transaction too big
    TooBig,
    /// Invalid RLP encoding
    InvalidRlp(String),
    ZeroGasPrice,
    /// Transaction types have not been activated
    FutureTransactionType {
        tx_type: u8,
        enable_height: u64,
        current_height: u64,
    },
    /// Create transaction with too large init code size,
    CreateInitCodeSizeLimit,
    /// Receiver with invalid type bit.
    InvalidReceiver,
    /// Transaction nonce exceeds local limit.
    TooLargeNonce,
    /// Empty authorization list (EIP-7702)
    EmptyAuthorizationList,
    /// Max priority fee greater than max fee (EIP-1559)
    PriortyGreaterThanMaxFee,
    /// Post-quantum signatures have not been activated
    FutureSignatureScheme {
        enable_height: u64,
        current_height: u64,
    },
}

impl From<keylib::Error> for TransactionError {
    fn from(err: keylib::Error) -> Self {
        TransactionError::InvalidSignature(format!("{}", err))
    }
}

impl From<rlp::DecoderError> for TransactionError {
    fn from(err: rlp::DecoderError) -> Self {
        TransactionError::InvalidRlp(format!("{}", err))
    }
}

impl fmt::Display for TransactionError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use self::TransactionError::*;
        let msg = match *self {
            AlreadyImported => "Already imported".into(),
            ChainIdMismatch { expected, got, space } => {
                format!("Chain id mismatch, expected {}, got {}, space {:?}", expected, got, space)
            }
            EpochHeightOutOfBound {
                block_height,
                set,
                transaction_epoch_bound,
            } => format!(
                "EpochHeight out of bound:\
                 block_height {}, transaction epoch_height {}, transaction_epoch_bound {}",
                block_height, set, transaction_epoch_bound
            ),
            NotEnoughBaseGas { got, required } => format!(
                "Transaction gas {} less than intrinsic gas {}",
                got, required
            ),
            Stale => "No longer valid".into(),
            TooCheapToReplace => "Gas price too low to replace".into(),
            LimitReached => "Transaction limit reached".into(),
            InsufficientGasPrice { minimal, got } => format!(
                "Insufficient gas price. Min={}, Given={}",
                minimal, got
            ),
            InsufficientGas { minimal, got } => {
                format!("Insufficient gas. Min={}, Given={}", minimal, got)
            }
            InsufficientBalance { balance, cost } => format!(
                "Insufficient balance for transaction. Balance={}, Cost={}",
                balance, cost
            ),
            GasLimitExceeded { limit, got } => {
                format!("Gas limit exceeded. Limit={}, Given={}", limit, got)
            }
            InvalidGasLimit(ref err) => format!("Invalid gas limit. {}", err),
            InvalidSignature(ref err) => {
                format!("Transaction has invalid signature: {}.", err)
            }
            TooBig => "Transaction too big".into(),
            InvalidRlp(ref err) => {
                format!("Transaction has invalid RLP structure: {}.", err)
            }
            ZeroGasPrice => "Zero gas price is not allowed".into(),
            FutureTransactionType {tx_type, current_height, enable_height} => format!("Transaction type {tx_type} is not enabled, current height {current_height}, enable height {enable_height}"),
            InvalidReceiver => "Sending transaction to invalid address. The first four bits of address must be 0x0, 0x1, or 0x8.".into(),
            TooLargeNonce => "Transaction nonce is too large.".into(),
            CreateInitCodeSizeLimit => "Transaction initcode is too large.".into(),
            EmptyAuthorizationList => "Empty authorization list".into(),
            PriortyGreaterThanMaxFee => "Max priority fee greater than max fee".into(),
            FutureSignatureScheme {current_height, enable_height} => format!("Post-quantum signatures are not enabled, current height {current_height}, enable height {enable_height}"),
        };

        f.write_fmt(format_args!("Transaction error ({})", msg))
    }
}

impl error::Error for TransactionError {
    fn description(&self) -> &str { "Transaction error" }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default,
)]
pub enum Action {
    /// Create creates new contract.
    #[default]
    Create,
    /// Calls contract at given address.
    /// In the case of a transfer, this is the receiver's address.'
    Call(Address),
}

impl Decodable for Action {
    fn decode(rlp: &Rlp) -> Result<Self, DecoderError> {
        if rlp.is_empty() {
            Ok(Action::Create)
        } else {
            Ok(Action::Call(rlp.as_val()?))
        }
    }
}

impl Encodable for Action {
    fn rlp_append(&self, stream: &mut RlpStream) {
        match *self {
            Action::Create => stream.append_internal(&""),
            Action::Call(ref address) => stream.append_internal(address),
        };
    }
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    RlpEncodable,
    RlpDecodable,
)]
#[serde(rename_all = "camelCase")]
pub struct AccessListItem {
    pub address: Address,
    pub storage_keys: Vec<H256>,
}

pub type AccessList = Vec<AccessListItem>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transaction {
    Native(TypedNativeTransaction),
    Ethereum(EthereumTransaction),
}

impl Default for Transaction {
    fn default() -> Self {
        Transaction::Native(TypedNativeTransaction::Cip155(Default::default()))
    }
}

impl From<NativeTransaction> for Transaction {
    fn from(tx: NativeTransaction) -> Self {
        Self::Native(TypedNativeTransaction::Cip155(tx))
    }
}

impl From<Eip155Transaction> for Transaction {
    fn from(tx: Eip155Transaction) -> Self {
        Self::Ethereum(EthereumTransaction::Eip155(tx))
    }
}

macro_rules! access_common_ref {
    ($field:ident, $ty:ty) => {
        pub fn $field(&self) -> &$ty {
            match self {
                Transaction::Native(tx) => tx.$field(),
                Transaction::Ethereum(tx) => tx.$field(),
            }
        }
    };
}

macro_rules! access_common {
    ($field:ident, $ty:ident) => {
        pub fn $field(&self) -> $ty {
            match self {
                Transaction::Native(tx) => tx.$field(),
                Transaction::Ethereum(tx) => tx.$field(),
            }
        }
    };
}

impl Transaction {
    access_common_ref!(gas, U256);

    access_common_ref!(gas_price, U256);

    access_common_ref!(max_priority_gas_price, U256);

    access_common_ref!(data, Bytes);

    access_common_ref!(nonce, U256);

    access_common!(action, Action);

    access_common_ref!(value, U256);

    pub fn chain_id(&self) -> Option<u32> {
        match self {
            Transaction::Native(tx) => Some(*tx.chain_id()),
            Transaction::Ethereum(tx) => tx.chain_id(),
        }
    }

    pub fn storage_limit(&self) -> Option<u64> {
        match self {
            Transaction::Native(tx) => Some(*tx.storage_limit()),
            Transaction::Ethereum(_tx) => None,
        }
    }

    pub fn nonce_mut(&mut self) -> &mut U256 {
        match self {
            Transaction::Native(tx) => tx.nonce_mut(),
            Transaction::Ethereum(tx) => tx.nonce_mut(),
        }
    }

    pub fn data_mut(&mut self) -> &mut Vec<u8> {
        match self {
            Transaction::Native(tx) => tx.data_mut(),
            Transaction::Ethereum(tx) => tx.data_mut(),
        }
    }

    pub fn type_id(&self) -> u8 {
        match self {
            Transaction::Native(TypedNativeTransaction::Cip155(_))
            | Transaction::Ethereum(EthereumTransaction::Eip155(_)) => 0,

            Transaction::Native(TypedNativeTransaction::Cip2930(_))
            | Transaction::Ethereum(EthereumTransaction::Eip2930(_)) => 1,

            Transaction::Native(TypedNativeTransaction::Cip1559(_))
            | Transaction::Ethereum(EthereumTransaction::Eip1559(_)) => 2,

            Transaction::Ethereum(EthereumTransaction::Eip7702(_)) => 4,
        }
    }

    pub fn is_legacy(&self) -> bool {
        matches!(
            self,
            Transaction::Native(TypedNativeTransaction::Cip155(_))
                | Transaction::Ethereum(EthereumTransaction::Eip155(_))
        )
    }

    pub fn is_2718(&self) -> bool { !self.is_legacy() }

    pub fn after_1559(&self) -> bool {
        use EthereumTransaction::*;
        use TypedNativeTransaction::*;
        matches!(
            self,
            Transaction::Native(Cip1559(_))
                | Transaction::Ethereum(Eip1559(_) | Eip7702(_))
        )
    }

    pub fn after_7702(&self) -> bool {
        matches!(self, Transaction::Ethereum(EthereumTransaction::Eip7702(_)))
    }

    pub fn access_list(&self) -> Option<&AccessList> {
        match self {
            Transaction::Native(tx) => tx.access_list(),
            Transaction::Ethereum(tx) => tx.access_list(),
        }
    }

    pub fn authorization_list(&self) -> Option<&AuthorizationList> {
        match self {
            Transaction::Native(_tx) => None,
            Transaction::Ethereum(tx) => tx.authorization_list(),
        }
    }

    pub fn authorization_len(&self) -> usize {
        self.authorization_list().map_or(0, Vec::len)
    }
}

impl Transaction {
    pub fn priority_gas_price(&self, base_price: &U256) -> U256 {
        std::cmp::min(
            *self.max_priority_gas_price(),
            self.gas_price() - base_price,
        )
    }

    pub fn effective_gas_price(&self, base_price: &U256) -> U256 {
        base_price + self.priority_gas_price(base_price)
    }

    // This function returns the hash value used in calculating the transaction
    // signature. It is different from transaction hash. The transaction
    // hash also contains signatures.
    pub fn hash_for_compute_signature(&self) -> H256 {
        let mut s = RlpStream::new();
        let mut type_prefix = vec![];
        match self {
            Transaction::Native(TypedNativeTransaction::Cip155(tx)) => {
                s.append(tx);
            }
            Transaction::Native(TypedNativeTransaction::Cip1559(tx)) => {
                s.append(tx);
                type_prefix.extend_from_slice(TYPED_NATIVE_TX_PREFIX);
                type_prefix.push(CIP1559_TYPE);
            }
            Transaction::Native(TypedNativeTransaction::Cip2930(tx)) => {
                s.append(tx);
                type_prefix.extend_from_slice(TYPED_NATIVE_TX_PREFIX);
                type_prefix.push(CIP2930_TYPE);
            }
            Transaction::Ethereum(EthereumTransaction::Eip155(tx)) => {
                s.append(tx);
            }
            Transaction::Ethereum(EthereumTransaction::Eip1559(tx)) => {
                s.append(tx);
                type_prefix.push(EIP1559_TYPE);
            }
            Transaction::Ethereum(EthereumTransaction::Eip2930(tx)) => {
                s.append(tx);
                type_prefix.push(EIP2930_TYPE);
            }
            Transaction::Ethereum(EthereumTransaction::Eip7702(tx)) => {
                s.append(tx);
                type_prefix.push(EIP7702_TYPE);
            }
        };
        let encoded = s.as_raw();
        let mut out = vec![0; type_prefix.len() + encoded.len()];
        out[0..type_prefix.len()].copy_from_slice(&type_prefix);
        out[type_prefix.len()..].copy_from_slice(encoded);
        keccak(&out)
    }

    pub fn space(&self) -> Space {
        match self {
            Transaction::Native(_) => Space::Native,
            Transaction::Ethereum(_) => Space::Ethereum,
        }
    }

    pub fn sign(self, secret: &Secret) -> SignedTransaction {
        let sig =
            crate::keylib::sign(secret, &self.hash_for_compute_signature())
                .expect(
                    "data is valid and context has signing capabilities; qed",
                );
        let tx_with_sig = self.with_signature(sig);
        let public = tx_with_sig
            .recover_public()
            .expect("secret is valid so it's recoverable");
        SignedTransaction::new(public, tx_with_sig)
    }

    /// Signs the transaction with signature.
    pub fn with_signature(self, sig: Signature) -> TransactionWithSignature {
        TransactionWithSignature {
            transaction: TransactionWithSignatureSerializePart {
                unsigned: self,
                signature: TxSignature::Ecdsa {
                    r: U256::from_big_endian(sig.r()),
                    s: U256::from_big_endian(sig.s()),
                    v: sig.v(),
                },
            },
            hash: H256::zero(),
            rlp_size: None,
        }
        .compute_hash()
    }

    /// Whether this transaction type can carry a post-quantum signature.
    pub fn supports_pq_signature(&self) -> bool { self.after_1559() }

    /// Attaches a post-quantum signature, which must sign
    /// `hash_for_compute_signature()`. Only 1559 and 7702 transactions can
    /// carry one; other types return `None`.
    pub fn with_pq_signature(
        self, sig: PqSignature,
    ) -> Option<TransactionWithSignature> {
        if !self.supports_pq_signature() {
            return None;
        }
        Some(
            TransactionWithSignature {
                transaction: TransactionWithSignatureSerializePart {
                    unsigned: self,
                    signature: TxSignature::PostQuantum(sig),
                },
                hash: H256::zero(),
                rlp_size: None,
            }
            .compute_hash(),
        )
    }
}

impl MallocSizeOf for Transaction {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.data().size_of(ops)
    }
}

/// The signature of a transaction.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub enum TxSignature {
    /// secp256k1 ECDSA signature.
    Ecdsa {
        /// The V field of the signature; helps describe which half of the
        /// curve our point falls in.
        v: u8,
        /// The R field of the signature; helps describe the point on the
        /// curve.
        r: U256,
        /// The S field of the signature; helps describe the point on the
        /// curve.
        s: U256,
    },
    /// Post-quantum signature with the signer's public key. Only 1559 and
    /// 7702 transactions carry one. In the RLP encoding it occupies a single
    /// list item in place of the `v, r, s` items.
    PostQuantum(PqSignature),
}

impl TxSignature {
    fn rlp_item_count(&self) -> usize {
        match self {
            TxSignature::Ecdsa { .. } => 3,
            TxSignature::PostQuantum(_) => 1,
        }
    }

    fn rlp_append_items(&self, stream: &mut RlpStream) {
        match self {
            TxSignature::Ecdsa { v, r, s } => {
                stream.append(v);
                stream.append(r);
                stream.append(s);
            }
            TxSignature::PostQuantum(sig) => {
                stream.append(sig);
            }
        }
    }

    /// Decodes the signature items starting at `index`. `ecdsa_count` is the
    /// item count of the whole list when it carries an ECDSA signature.
    fn rlp_decode_items(
        rlp: &Rlp, index: usize, ecdsa_count: usize,
    ) -> Result<Self, DecoderError> {
        let count = rlp.item_count()?;
        if count == ecdsa_count {
            Ok(TxSignature::Ecdsa {
                v: rlp.val_at(index)?,
                r: rlp.val_at(index + 1)?,
                s: rlp.val_at(index + 2)?,
            })
        } else if count == ecdsa_count - 2 {
            Ok(TxSignature::PostQuantum(rlp.val_at(index)?))
        } else {
            Err(DecoderError::RlpIncorrectListLen)
        }
    }
}

/// Signed transaction information without verified signature.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransactionWithSignatureSerializePart {
    /// Plain Transaction.
    pub unsigned: Transaction,
    pub signature: TxSignature,
}

impl Encodable for TransactionWithSignatureSerializePart {
    fn rlp_append(&self, s: &mut RlpStream) {
        let signature = &self.signature;
        match self.unsigned {
            Transaction::Native(TypedNativeTransaction::Cip155(ref tx)) => {
                s.begin_list(1 + signature.rlp_item_count());
                s.append(tx);
                signature.rlp_append_items(s);
            }
            Transaction::Ethereum(EthereumTransaction::Eip155(ref tx)) => {
                let Eip155Transaction {
                    nonce,
                    gas_price,
                    gas,
                    action,
                    value,
                    data,
                    chain_id,
                } = tx;
                s.begin_list(6 + signature.rlp_item_count());
                s.append(nonce);
                s.append(gas_price);
                s.append(gas);
                s.append(action);
                s.append(value);
                s.append(data);
                match signature {
                    TxSignature::Ecdsa { v, r, s: sig_s } => {
                        let legacy_v =
                            eip155_signature::add_chain_replay_protection(
                                *v,
                                chain_id.map(|x| x as u64),
                            );
                        s.append(&legacy_v);
                        s.append(r);
                        s.append(sig_s);
                    }
                    TxSignature::PostQuantum(sig) => {
                        s.append(sig);
                    }
                }
            }
            Transaction::Ethereum(EthereumTransaction::Eip2930(ref tx)) => {
                s.append_raw(&[EIP2930_TYPE], 0);
                s.begin_list(8 + signature.rlp_item_count());
                s.append(&tx.chain_id);
                s.append(&tx.nonce);
                s.append(&tx.gas_price);
                s.append(&tx.gas);
                s.append(&tx.action);
                s.append(&tx.value);
                s.append(&tx.data);
                s.append_list(&tx.access_list);
                signature.rlp_append_items(s);
            }
            Transaction::Ethereum(EthereumTransaction::Eip1559(ref tx)) => {
                s.append_raw(&[EIP1559_TYPE], 0);
                s.begin_list(9 + signature.rlp_item_count());
                s.append(&tx.chain_id);
                s.append(&tx.nonce);
                s.append(&tx.max_priority_fee_per_gas);
                s.append(&tx.max_fee_per_gas);
                s.append(&tx.gas);
                s.append(&tx.action);
                s.append(&tx.value);
                s.append(&tx.data);
                s.append_list(&tx.access_list);
                signature.rlp_append_items(s);
            }
            Transaction::Ethereum(EthereumTransaction::Eip7702(ref tx)) => {
                s.append_raw(&[EIP7702_TYPE], 0);
                s.begin_list(10 + signature.rlp_item_count());
                s.append(&tx.chain_id);
                s.append(&tx.nonce);
                s.append(&tx.max_priority_fee_per_gas);
                s.append(&tx.max_fee_per_gas);
                s.append(&tx.gas);
                s.append(&tx.destination);
                s.append(&tx.value);
                s.append(&tx.data);
                s.append_list(&tx.access_list);
                s.append_list(&tx.authorization_list);
                signature.rlp_append_items(s);
            }
            Transaction::Native(TypedNativeTransaction::Cip2930(ref tx)) => {
                s.append_raw(TYPED_NATIVE_TX_PREFIX, 0);
                s.append_raw(&[CIP2930_TYPE], 0);
                s.begin_list(1 + signature.rlp_item_count());
                s.append(tx);
                signature.rlp_append_items(s);
            }
            Transaction::Native(TypedNativeTransaction::Cip1559(ref tx)) => {
                s.append_raw(TYPED_NATIVE_TX_PREFIX, 0);
                s.append_raw(&[CIP1559_TYPE], 0);
                s.begin_list(1 + signature.rlp_item_count());
                s.append(tx);
                signature.rlp_append_items(s);
            } /* Transaction::Native(TypedNativeTransaction::Cip7702(ref tx))
               * => {     s.append_raw(TYPED_NATIVE_TX_PREFIX,
               * 0);     s.append_raw(&[CIP7702_TYPE], 0);
               *     s.begin_list(4);
               *     s.append(tx);
               *     s.append(&self.v);
               *     s.append(&self.r);
               *     s.append(&self.s);
               * } */
        }
    }
}

// TODO(7702): refactor this implementation.
impl Decodable for TransactionWithSignatureSerializePart {
    fn decode(rlp: &Rlp) -> Result<Self, DecoderError> {
        if rlp.as_raw().is_empty() {
            return Err(DecoderError::RlpInvalidLength);
        }
        if rlp.is_list() {
            match rlp.item_count()? {
                4 => {
                    let unsigned: NativeTransaction = rlp.val_at(0)?;
                    let v: u8 = rlp.val_at(1)?;
                    let r: U256 = rlp.val_at(2)?;
                    let s: U256 = rlp.val_at(3)?;
                    Ok(TransactionWithSignatureSerializePart {
                        unsigned: Transaction::Native(
                            TypedNativeTransaction::Cip155(unsigned),
                        ),
                        signature: TxSignature::Ecdsa { v, r, s },
                    })
                }
                9 => {
                    let nonce: U256 = rlp.val_at(0)?;
                    let gas_price: U256 = rlp.val_at(1)?;
                    let gas: U256 = rlp.val_at(2)?;
                    let action: Action = rlp.val_at(3)?;
                    let value: U256 = rlp.val_at(4)?;
                    let data: Vec<u8> = rlp.val_at(5)?;
                    let legacy_v: u64 = rlp.val_at(6)?;
                    let r: U256 = rlp.val_at(7)?;
                    let s: U256 = rlp.val_at(8)?;

                    let v = eip155_signature::extract_standard_v(legacy_v);
                    let chain_id =
                        match eip155_signature::extract_chain_id_from_legacy_v(
                            legacy_v,
                        ) {
                            Some(chain_id) if chain_id > (u32::MAX as u64) => {
                                return Err(DecoderError::Custom(
                                    "Does not support chain_id >= 2^32",
                                ));
                            }
                            chain_id => chain_id.map(|x| x as u32),
                        };

                    Ok(TransactionWithSignatureSerializePart {
                        unsigned: Transaction::Ethereum(
                            EthereumTransaction::Eip155(Eip155Transaction {
                                nonce,
                                gas_price,
                                gas,
                                action,
                                value,
                                chain_id,
                                data,
                            }),
                        ),
                        signature: TxSignature::Ecdsa { v, r, s },
                    })
                }
                _ => Err(DecoderError::RlpInvalidLength),
            }
        } else {
            match rlp.as_raw()[0] {
                TYPED_NATIVE_TX_PREFIX_BYTE => {
                    if rlp.as_raw().len() <= 4
                        || rlp.as_raw()[0..3] != *TYPED_NATIVE_TX_PREFIX
                    {
                        return Err(DecoderError::RlpInvalidLength);
                    }
                    match rlp.as_raw()[3] {
                        CIP2930_TYPE => {
                            let rlp = Rlp::new(&rlp.as_raw()[4..]);
                            if rlp.item_count()? != 4 {
                                return Err(DecoderError::RlpIncorrectListLen);
                            }

                            let tx = rlp.val_at(0)?;
                            let v = rlp.val_at(1)?;
                            let r = rlp.val_at(2)?;
                            let s = rlp.val_at(3)?;
                            Ok(TransactionWithSignatureSerializePart {
                                unsigned: Transaction::Native(
                                    TypedNativeTransaction::Cip2930(tx),
                                ),
                                signature: TxSignature::Ecdsa { v, r, s },
                            })
                        }
                        CIP1559_TYPE => {
                            let rlp = Rlp::new(&rlp.as_raw()[4..]);
                            let signature =
                                TxSignature::rlp_decode_items(&rlp, 1, 4)?;

                            let tx = rlp.val_at(0)?;
                            Ok(TransactionWithSignatureSerializePart {
                                unsigned: Transaction::Native(
                                    TypedNativeTransaction::Cip1559(tx),
                                ),
                                signature,
                            })
                        }
                        _ => Err(DecoderError::RlpInvalidLength),
                    }
                }
                EIP2930_TYPE => {
                    let rlp = Rlp::new(&rlp.as_raw()[1..]);
                    if rlp.item_count()? != 11 {
                        return Err(DecoderError::RlpIncorrectListLen);
                    }

                    let tx = Eip2930Transaction {
                        chain_id: rlp.val_at(0)?,
                        nonce: rlp.val_at(1)?,
                        gas_price: rlp.val_at(2)?,
                        gas: rlp.val_at(3)?,
                        action: rlp.val_at(4)?,
                        value: rlp.val_at(5)?,
                        data: rlp.val_at(6)?,
                        access_list: rlp.list_at(7)?,
                    };
                    let v = rlp.val_at(8)?;
                    let r = rlp.val_at(9)?;
                    let s = rlp.val_at(10)?;
                    Ok(TransactionWithSignatureSerializePart {
                        unsigned: Transaction::Ethereum(
                            EthereumTransaction::Eip2930(tx),
                        ),
                        signature: TxSignature::Ecdsa { v, r, s },
                    })
                }
                EIP1559_TYPE => {
                    let rlp = Rlp::new(&rlp.as_raw()[1..]);
                    let signature = TxSignature::rlp_decode_items(&rlp, 9, 12)?;

                    let tx = Eip1559Transaction {
                        chain_id: rlp.val_at(0)?,
                        nonce: rlp.val_at(1)?,
                        max_priority_fee_per_gas: rlp.val_at(2)?,
                        max_fee_per_gas: rlp.val_at(3)?,
                        gas: rlp.val_at(4)?,
                        action: rlp.val_at(5)?,
                        value: rlp.val_at(6)?,
                        data: rlp.val_at(7)?,
                        access_list: rlp.list_at(8)?,
                    };
                    Ok(TransactionWithSignatureSerializePart {
                        unsigned: Transaction::Ethereum(
                            EthereumTransaction::Eip1559(tx),
                        ),
                        signature,
                    })
                }
                EIP7702_TYPE => {
                    let rlp = Rlp::new(&rlp.as_raw()[1..]);
                    let signature =
                        TxSignature::rlp_decode_items(&rlp, 10, 13)?;

                    let tx = Eip7702Transaction {
                        chain_id: rlp.val_at(0)?,
                        nonce: rlp.val_at(1)?,
                        max_priority_fee_per_gas: rlp.val_at(2)?,
                        max_fee_per_gas: rlp.val_at(3)?,
                        gas: rlp.val_at(4)?,
                        destination: rlp.val_at(5)?,
                        value: rlp.val_at(6)?,
                        data: rlp.val_at(7)?,
                        access_list: rlp.list_at(8)?,
                        authorization_list: rlp.list_at(9)?,
                    };
                    Ok(TransactionWithSignatureSerializePart {
                        unsigned: Transaction::Ethereum(
                            EthereumTransaction::Eip7702(tx),
                        ),
                        signature,
                    })
                }
                _ => Err(DecoderError::RlpInvalidLength),
            }
        }
    }
}

impl Deref for TransactionWithSignatureSerializePart {
    type Target = Transaction;

    fn deref(&self) -> &Self::Target { &self.unsigned }
}

impl DerefMut for TransactionWithSignatureSerializePart {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.unsigned }
}

#[derive(Debug, Clone, Copy)]
pub struct TransactionRlpSize {
    block_item: usize,
    before_fork: usize,
}

/// Signed transaction information without verified signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionWithSignature {
    /// Serialize part.
    pub transaction: TransactionWithSignatureSerializePart,
    /// Hash of the transaction
    #[serde(skip)]
    pub hash: H256,
    /// Lengths recorded at decode time. The old size can depend on the source.
    #[serde(skip)]
    pub rlp_size: Option<TransactionRlpSize>,
}

impl PartialEq for TransactionWithSignature {
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash && self.transaction == other.transaction
    }
}

impl Eq for TransactionWithSignature {}

impl Deref for TransactionWithSignature {
    type Target = TransactionWithSignatureSerializePart;

    fn deref(&self) -> &Self::Target { &self.transaction }
}

impl DerefMut for TransactionWithSignature {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.transaction }
}

impl Decodable for TransactionWithSignature {
    fn decode(tx_rlp: &Rlp) -> Result<Self, DecoderError> {
        if tx_rlp.is_list() {
            Self::from_raw(tx_rlp.as_raw())
        } else {
            // The outer string can also occur on historical legacy records.
            tx_rlp.decoder().decode_value(|raw| {
                Self::decode_payload(raw, tx_rlp.as_raw().len())
            })
        }
    }
}

impl Encodable for TransactionWithSignature {
    fn rlp_append(&self, s: &mut RlpStream) {
        match &self.transaction.unsigned {
            Transaction::Native(TypedNativeTransaction::Cip155(_))
            | Transaction::Ethereum(EthereumTransaction::Eip155(_)) => {
                s.append_internal(&self.transaction);
            }
            _ => {
                // Typed tx encoding is wrapped as an RLP string.
                s.append_internal(&rlp::encode(&self.transaction));
            }
        }
    }
}

impl TransactionWithSignature {
    pub fn new_unsigned(tx: Transaction) -> Self {
        TransactionWithSignature {
            transaction: TransactionWithSignatureSerializePart {
                unsigned: tx,
                signature: TxSignature::Ecdsa {
                    s: 0.into(),
                    r: 0.into(),
                    v: 0,
                },
            },
            hash: Default::default(),
            rlp_size: None,
        }
    }

    /// keccak of the canonical RLP re-encoding — unlike `hash`, which is over
    /// the (possibly non-canonical) bytes the tx was decoded from.
    pub fn canonical_hash(&self) -> H256 {
        keccak(&*self.transaction.rlp_bytes())
    }

    fn compute_hash(mut self) -> TransactionWithSignature {
        self.hash = self.canonical_hash();
        self
    }

    /// Checks whether signature is empty.
    pub fn is_unsigned(&self) -> bool {
        match &self.signature {
            TxSignature::Ecdsa { r, s, .. } => r.is_zero() && s.is_zero(),
            TxSignature::PostQuantum(_) => false,
        }
    }

    /// The secp256k1 signature, if the transaction is ECDSA-signed.
    pub fn ecdsa_signature(&self) -> Option<Signature> {
        match &self.signature {
            TxSignature::Ecdsa { v, r, s } => {
                let r: H256 = BigEndianHash::from_uint(r);
                let s: H256 = BigEndianHash::from_uint(s);
                Some(Signature::from_rsv(&r, &s, *v))
            }
            TxSignature::PostQuantum(_) => None,
        }
    }

    /// The post-quantum signature, if the transaction carries one.
    pub fn pq_signature(&self) -> Option<&PqSignature> {
        match &self.signature {
            TxSignature::Ecdsa { .. } => None,
            TxSignature::PostQuantum(sig) => Some(sig),
        }
    }

    /// Checks whether an ECDSA signature has a low 's' value.
    pub fn check_low_s(&self) -> Result<(), keylib::Error> {
        match self.ecdsa_signature() {
            Some(sig) if !sig.is_low_s() => {
                Err(keylib::Error::InvalidSignature)
            }
            _ => Ok(()),
        }
    }

    pub fn check_y_parity(&self) -> Result<(), keylib::Error> {
        match self.signature {
            TxSignature::Ecdsa { v, .. } if self.is_2718() && v > 1 => {
                // In Typed transactions (EIP-2718), v means y_parity, which
                // must be 0 or 1
                Err(keylib::Error::InvalidYParity)
            }
            _ => Ok(()),
        }
    }

    pub fn hash(&self) -> H256 { self.hash }

    /// False when the lenient decoder accepted a non-canonical encoding (e.g. a
    /// trailing partial item): same fields, different cached hash.
    pub fn is_canonical_rlp(&self) -> bool {
        self.hash == self.canonical_hash()
    }

    /// Recovers the public key of an ECDSA-signed sender. Post-quantum
    /// signatures have no recoverable key; see [`Self::authenticate`].
    pub fn recover_public(&self) -> Result<Public, keylib::Error> {
        let signature = self
            .ecdsa_signature()
            .ok_or(keylib::Error::InvalidSignature)?;
        recover(&signature, &self.unsigned.hash_for_compute_signature())
    }

    /// Checks the signature without building a [`SignedTransaction`].
    pub fn check_signature(&self) -> Result<(), keylib::Error> {
        match self.pq_signature() {
            None => self.recover_public().map(|_| ()),
            Some(sig) => sig
                .verify(&self.unsigned.hash_for_compute_signature())
                .map_err(|_| keylib::Error::InvalidSignature),
        }
    }

    /// Verifies the signature and derives the sender: recovers the public key
    /// of an ECDSA signature, or verifies a post-quantum signature against
    /// the public key it carries.
    pub fn authenticate(self) -> Result<SignedTransaction, keylib::Error> {
        match self.pq_signature() {
            None => {
                let public = self.recover_public()?;
                Ok(SignedTransaction::new(public, self))
            }
            Some(sig) => {
                sig.verify(&self.unsigned.hash_for_compute_signature())
                    .map_err(|_| keylib::Error::InvalidSignature)?;
                let sender = pq_signer_address(sig, self.space());
                Ok(SignedTransaction {
                    transaction: self,
                    sender,
                    public: None,
                })
            }
        }
    }

    pub fn rlp_size(&self) -> usize {
        self.rlp_size
            .map_or_else(|| self.rlp_bytes().len(), |size| size.block_item)
    }

    pub fn pre_fork_rlp_size(&self) -> usize {
        self.rlp_size
            .map_or_else(|| self.rlp_size(), |size| size.before_fork)
    }

    pub fn removable_rlp_framing(&self) -> usize {
        self.rlp_size
            .map_or(0, |size| size.before_fork.saturating_sub(size.block_item))
    }

    pub fn from_raw(raw: &[u8]) -> Result<Self, DecoderError> {
        Self::decode_payload(raw, raw.len())
    }

    fn decode_payload(
        raw: &[u8], before_fork: usize,
    ) -> Result<Self, DecoderError> {
        let rlp = Rlp::new(raw);
        let transaction: TransactionWithSignatureSerializePart =
            rlp.as_val()?;
        // Only a complete legacy list can stand alone as one block item
        // while preserving every byte of the hash preimage.
        let bare_list = transaction.is_legacy()
            && rlp
                .payload_info()
                .is_ok_and(|info| info.total() == raw.len());
        let block_item = if bare_list {
            raw.len()
        } else {
            alloy_rlp::Encodable::length(raw)
        };
        Ok(TransactionWithSignature {
            transaction,
            hash: keccak(raw),
            rlp_size: Some(TransactionRlpSize {
                block_item,
                before_fork,
            }),
        })
    }
}

impl MallocSizeOf for TransactionWithSignature {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        let signature_heap = self
            .pq_signature()
            .map_or(0, |sig| sig.public_key().len() + sig.signature().len());
        self.unsigned.size_of(ops) + signature_heap
    }
}

/// The sender address of a post-quantum signer in `space`.
fn pq_signer_address(sig: &PqSignature, space: Space) -> Address {
    let mut address = sig.signer_address();
    if space == Space::Native {
        address.set_user_account_type_bits();
    }
    address
}

/// A signed transaction with successfully recovered `sender`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedTransaction {
    pub transaction: TransactionWithSignature,
    pub sender: Address,
    pub public: Option<Public>,
}

// The default encoder for local storage.
impl Encodable for SignedTransaction {
    fn rlp_append(&self, s: &mut RlpStream) {
        s.begin_list(3);
        s.append(&self.transaction);
        s.append(&self.sender);
        s.append(&self.public);
    }
}

impl Decodable for SignedTransaction {
    fn decode(rlp: &Rlp) -> Result<Self, DecoderError> {
        Ok(SignedTransaction {
            transaction: rlp.val_at(0)?,
            sender: rlp.val_at(1)?,
            public: rlp.val_at(2)?,
        })
    }
}

impl Deref for SignedTransaction {
    type Target = TransactionWithSignature;

    fn deref(&self) -> &Self::Target { &self.transaction }
}

impl DerefMut for SignedTransaction {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.transaction }
}

impl From<SignedTransaction> for TransactionWithSignature {
    fn from(tx: SignedTransaction) -> Self { tx.transaction }
}

impl SignedTransaction {
    /// Try to verify transaction and recover sender.
    pub fn new(public: Public, transaction: TransactionWithSignature) -> Self {
        if transaction.is_unsigned() {
            SignedTransaction {
                transaction,
                sender: UNSIGNED_SENDER,
                public: None,
            }
        } else {
            let sender = public_to_address(
                &public,
                transaction.space() == Space::Native,
            );
            SignedTransaction {
                transaction,
                sender,
                public: Some(public),
            }
        }
    }

    pub fn new_unsigned(transaction: TransactionWithSignature) -> Self {
        SignedTransaction {
            transaction,
            sender: UNSIGNED_SENDER,
            public: None,
        }
    }

    pub fn set_public(&mut self, public: Public) {
        let type_nibble = self.unsigned.space() == Space::Native;
        self.sender = public_to_address(&public, type_nibble);
        self.public = Some(public);
    }

    /// Returns transaction sender.
    pub fn sender(&self) -> AddressWithSpace {
        self.sender.with_space(self.space())
    }

    pub fn nonce(&self) -> &U256 { self.transaction.nonce() }

    /// Checks if signature is empty.
    pub fn is_unsigned(&self) -> bool { self.transaction.is_unsigned() }

    pub fn hash(&self) -> H256 { self.transaction.hash() }

    pub fn gas(&self) -> &U256 { self.transaction.gas() }

    pub fn gas_price(&self) -> &U256 { self.transaction.gas_price() }

    pub fn gas_limit(&self) -> &U256 { self.transaction.gas() }

    pub fn storage_limit(&self) -> Option<u64> {
        self.transaction.storage_limit()
    }

    pub fn rlp_size(&self) -> usize { self.transaction.rlp_size() }

    pub fn public(&self) -> &Option<Public> { &self.public }

    /// Checks that the stored sender matches the signature. For ECDSA this
    /// checks the stored public key; a post-quantum signature carries its
    /// public key, so it is verified directly.
    pub fn verify_public(&self, skip: bool) -> Result<bool, keylib::Error> {
        if let Some(sig) = self.transaction.pq_signature() {
            if skip {
                return Ok(true);
            }
            let valid = sig
                .verify(&self.unsigned.hash_for_compute_signature())
                .is_ok();
            return Ok(
                valid && self.sender == pq_signer_address(sig, self.space())
            );
        }

        if self.public.is_none() {
            return Ok(false);
        }

        if !skip {
            let public = self.public.unwrap();
            let signature = self
                .ecdsa_signature()
                .ok_or(keylib::Error::InvalidSignature)?;
            Ok(verify_public(
                &public,
                &signature,
                &self.unsigned.hash_for_compute_signature(),
            )?)
        } else {
            Ok(true)
        }
    }

    // Calculates the created contract address if the transaction is a contract
    // creation.
    pub fn cal_created_address(&self) -> Option<AddressWithSpace> {
        if let Action::Create = self.action() {
            let from = self.sender();
            let nonce = self.nonce();
            let space = self.space();
            let create_type = match space {
                Space::Native => {
                    CreateContractAddressType::FromSenderNonceAndCodeHash
                }
                Space::Ethereum => CreateContractAddressType::FromSenderNonce,
            };
            let code = self.data().as_slice();
            let (created_address, _) = cal_contract_address_with_space(
                create_type,
                &from,
                nonce,
                code,
            );
            Some(created_address)
        } else {
            None
        }
    }
}

impl MallocSizeOf for SignedTransaction {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.transaction.size_of(ops)
    }
}

#[cfg(test)]
mod canonical_rlp_tests {
    use super::*;
    use EthereumTransaction::*;
    use TypedNativeTransaction::*;

    fn part(unsigned: Transaction) -> TransactionWithSignatureSerializePart {
        TransactionWithSignatureSerializePart {
            unsigned,
            signature: TxSignature::Ecdsa {
                v: 1,
                r: U256::from(0x1234u64),
                s: U256::from(0x5678u64),
            },
        }
    }

    fn is_list_form(p: &TransactionWithSignatureSerializePart) -> bool {
        matches!(
            p.unsigned,
            Transaction::Native(Cip155(_)) | Transaction::Ethereum(Eip155(_))
        )
    }

    // `decode` takes a bare list (legacy) or an RLP-string-wrapped
    // `type||list` (typed).
    fn wire(p: &TransactionWithSignatureSerializePart) -> Vec<u8> {
        let s = rlp::encode(p).to_vec();
        if is_list_form(p) {
            s
        } else {
            rlp::encode(&s).to_vec()
        }
    }

    // Non-canonical, same fields: a trailing partial item (0xb8) the decoder
    // tolerates; for a list, bump the header length so it stays inside.
    fn malleate(p: &TransactionWithSignatureSerializePart) -> Vec<u8> {
        let mut s = rlp::encode(p).to_vec();
        if is_list_form(p) {
            // Only short-form list headers (payload <= 55 bytes) — the
            // single-byte length can be bumped. Keep test variants small.
            assert!(
                (0xc0..=0xf7).contains(&s[0]),
                "malleate: long-form list header not supported"
            );
            s[0] += 1;
            s.push(0xb8);
            s
        } else {
            s.push(0xb8);
            rlp::encode(&s).to_vec()
        }
    }

    fn assert_predicate(p: TransactionWithSignatureSerializePart) {
        let item = wire(&p);
        let canon: TransactionWithSignature = rlp::decode(&item).unwrap();
        assert_eq!(canon.transaction, p);
        assert!(canon.is_canonical_rlp());

        let mall: TransactionWithSignature =
            rlp::decode(&malleate(&p)).unwrap();
        assert_eq!(mall.transaction, p);
        assert!(!mall.is_canonical_rlp());

        let mut raw = rlp::encode(&p).to_vec();
        let from_rpc = TransactionWithSignature::from_raw(&raw).unwrap();
        assert_eq!(from_rpc, canon);
        assert_eq!(from_rpc.pre_fork_rlp_size(), raw.len());
        assert_eq!(canon.pre_fork_rlp_size(), item.len());
        assert_eq!(from_rpc.rlp_size(), item.len());
        assert_eq!(canon.rlp_size(), item.len());
        if is_list_form(&p) {
            // Bytes outside the list's declared length require a wrapper.
            raw.push(0xb8);
            let wrapped = rlp::encode(&raw);
            let rpc = TransactionWithSignature::from_raw(&raw).unwrap();
            for tx in [rpc, rlp::decode(&wrapped).unwrap()] {
                assert_eq!(tx.hash(), keccak(&raw));
                assert!(!tx.is_canonical_rlp());
                assert_eq!(tx.rlp_size(), wrapped.len());
                assert_eq!(tx.removable_rlp_framing(), 0);
            }
        }
    }

    // One case per encoded form: list vs typed-string, Ethereum vs native.
    #[test]
    fn is_canonical_rlp_all_variants() {
        let variants = [
            Transaction::Ethereum(Eip155(Eip155Transaction {
                chain_id: Some(1),
                ..Default::default()
            })),
            // pre-155: chain_id None -> v = 27/28.
            Transaction::Ethereum(Eip155(Eip155Transaction {
                chain_id: None,
                ..Default::default()
            })),
            Transaction::Native(Cip155(NativeTransaction {
                chain_id: 1,
                ..Default::default()
            })),
            Transaction::Ethereum(Eip2930(Eip2930Transaction {
                chain_id: 1,
                ..Default::default()
            })),
            Transaction::Ethereum(Eip1559(Eip1559Transaction {
                chain_id: 1,
                data: vec![0; 256],
                ..Default::default()
            })),
            Transaction::Ethereum(Eip7702(Eip7702Transaction {
                chain_id: 1,
                ..Default::default()
            })),
            Transaction::Native(Cip2930(Cip2930Transaction {
                chain_id: 1,
                ..Default::default()
            })),
            Transaction::Native(Cip1559(Cip1559Transaction {
                chain_id: 1,
                ..Default::default()
            })),
        ];
        for unsigned in variants {
            assert_predicate(part(unsigned));
        }
    }
}

#[cfg(test)]
mod signature_tests;
