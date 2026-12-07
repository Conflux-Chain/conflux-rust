//! Wire-format regression for ECDSA transactions and post-quantum
//! signature support.

use super::*;
use crate::transaction::{
    eth_transaction::{
        Eip1559Transaction, Eip155Transaction, Eip2930Transaction,
        Eip7702Transaction,
    },
    native_transaction::{
        Cip1559Transaction, Cip2930Transaction, NativeTransaction,
    },
    AuthorizationListItem,
};
use cfx_types::{Address, U256};
use keylib::Secret;

fn access_list() -> Vec<AccessListItem> {
    vec![AccessListItem {
        address: Address::repeat_byte(0x11),
        storage_keys: vec![H256::repeat_byte(0x22)],
    }]
}

fn ecdsa_samples() -> Vec<SignedTransaction> {
    let secret = Secret::from(keccak(b"conflux pq golden"));
    let to = Action::Call(Address::repeat_byte(0x13));
    let data = vec![0xde, 0xad, 0x00, 0xbe, 0xef];
    let unsigned = vec![
        Transaction::Native(TypedNativeTransaction::Cip155(
            NativeTransaction {
                nonce: 7.into(),
                gas_price: 100.into(),
                gas: 50_000.into(),
                action: to.clone(),
                value: 1_000.into(),
                storage_limit: 64,
                epoch_height: 9,
                chain_id: 1029,
                data: data.clone(),
            },
        )),
        Transaction::Native(TypedNativeTransaction::Cip2930(
            Cip2930Transaction {
                nonce: 7.into(),
                gas_price: 100.into(),
                gas: 50_000.into(),
                action: to.clone(),
                value: 1_000.into(),
                storage_limit: 64,
                epoch_height: 9,
                chain_id: 1029,
                data: data.clone(),
                access_list: access_list(),
            },
        )),
        Transaction::Native(TypedNativeTransaction::Cip1559(
            Cip1559Transaction {
                nonce: 7.into(),
                max_priority_fee_per_gas: 3.into(),
                max_fee_per_gas: 100.into(),
                gas: 50_000.into(),
                action: to.clone(),
                value: 1_000.into(),
                storage_limit: 64,
                epoch_height: 9,
                chain_id: 1029,
                data: data.clone(),
                access_list: access_list(),
            },
        )),
        Transaction::Ethereum(EthereumTransaction::Eip155(Eip155Transaction {
            nonce: 7.into(),
            gas_price: 100.into(),
            gas: 50_000.into(),
            action: to.clone(),
            value: 1_000.into(),
            chain_id: Some(1030),
            data: data.clone(),
        })),
        Transaction::Ethereum(EthereumTransaction::Eip2930(
            Eip2930Transaction {
                chain_id: 1030,
                nonce: 7.into(),
                gas_price: 100.into(),
                gas: 50_000.into(),
                action: to.clone(),
                value: 1_000.into(),
                data: data.clone(),
                access_list: access_list(),
            },
        )),
        Transaction::Ethereum(EthereumTransaction::Eip1559(
            Eip1559Transaction {
                chain_id: 1030,
                nonce: 7.into(),
                max_priority_fee_per_gas: 3.into(),
                max_fee_per_gas: 100.into(),
                gas: 50_000.into(),
                action: to.clone(),
                value: 1_000.into(),
                data: data.clone(),
                access_list: access_list(),
            },
        )),
        Transaction::Ethereum(EthereumTransaction::Eip7702(
            Eip7702Transaction {
                chain_id: 1030,
                nonce: 7.into(),
                max_priority_fee_per_gas: 3.into(),
                max_fee_per_gas: 100.into(),
                gas: 50_000.into(),
                destination: Address::repeat_byte(0x13),
                value: 1_000.into(),
                data: data.clone(),
                access_list: access_list(),
                authorization_list: vec![AuthorizationListItem {
                    chain_id: U256::from(1030),
                    address: Address::repeat_byte(0x44),
                    nonce: 1,
                    y_parity: 1,
                    r: U256::from(0x55),
                    s: U256::from(0x66),
                }],
            },
        )),
    ];
    unsigned.into_iter().map(|tx| tx.sign(&secret)).collect()
}

/// Encodings, hashes and senders produced by upstream master (bc92fa643c)
/// for `ecdsa_samples()`, before post-quantum signatures were added.
const GOLDEN: [(&str, &str, &str); 7] = [
    ("f86ce8076482c3509413131313131313131313131313131313131313138203e8400982040585dead00beef01a0f13901347107cdd7f5eb40994244fcfe76e6d660d89f54cf5dff6b80cf5ef261a059d0f5aeb903c0236cda43bdfc31966ebdb59ebddcf90dfcc34ecfcdd9e6571e",
     "b2073c56deb3264d036f1b64902a9671f59e236c458d57c8ed1eae7b6629624f",
     "19d2475f355a573f315ae88bbc360a6c5e373e5d"),
    ("b8ad63667801f8a7f862076482c3509413131313131313131313131313131313131313138203e8400982040585dead00beeff838f7941111111111111111111111111111111111111111e1a0222222222222222222222222222222222222222222222222222222222222222280a00243925ec6edc8bdb9b3ba45b02bf89e1a2b0b525e2f37d655389685553b2ab0a00fc671225e52381366245905b0d3b832251fb3a77331b6f23e54904fb5351f91",
     "ad5afe16a6033fbada5bedaf7577ae204de7138bd01d0d2f9ae2d01e744a58b3",
     "19d2475f355a573f315ae88bbc360a6c5e373e5d"),
    ("b8ae63667802f8a8f86307036482c3509413131313131313131313131313131313131313138203e8400982040585dead00beeff838f7941111111111111111111111111111111111111111e1a0222222222222222222222222222222222222222222222222222222222222222280a0bace1f80b6e65836d62861f81626a5eb0b95d2ffa5e8bc7bdcad984394b85de8a031edc255720d72a841c979ab1d84ab094a86f03ee53cc7e55ccc370df40f84e7",
     "fcef0f46a09894c5a408f43b3e0e937d6844df8a74563c9e11e890c969dae069",
     "19d2475f355a573f315ae88bbc360a6c5e373e5d"),
    ("f868076482c3509413131313131313131313131313131313131313138203e885dead00beef82082fa0a51347a03d99120b3985db5314d1aaab83bcb2287d25570256fa8a97cd0c6e90a02ddcac3669af375bb09ef4b6b991216351d4710dfeee8eeaf5afab9f880a4e44",
     "285bb759fe27eda7d8d26c764d10c35b896fcd58831766a229537465a25d6fdc",
     "29d2475f355a573f315ae88bbc360a6c5e373e5d"),
    ("b8a601f8a3820406076482c3509413131313131313131313131313131313131313138203e885dead00beeff838f7941111111111111111111111111111111111111111e1a0222222222222222222222222222222222222222222222222222222222222222201a09995abad0f467b8f3677a91ad29e7f713c9b4901acd70c1c5a4e1bdc8a4de88ca066f2da653aed086cc29624fcc5d4d398fb6cbbfe4144ff83330b216604a0a416",
     "4a2fed7c9f62daeb8ff88d3308b2f9dd06a6d5bf23635a566f526fc439115e4b",
     "29d2475f355a573f315ae88bbc360a6c5e373e5d"),
    ("b8a702f8a482040607036482c3509413131313131313131313131313131313131313138203e885dead00beeff838f7941111111111111111111111111111111111111111e1a0222222222222222222222222222222222222222222222222222222222222222201a0a28496f3168d7ab5723163bf5914cd0f2f2bbab587957e12468a5b8005b7af30a0261c2d0352218cf9adf58ff90d0b2e87b45a5a8ce69f03a70da156a7071cfd51",
     "b5bd168393d45d9cbda6e3572e314ba3a0f428e014d1ee8d2f63cbb7735ba348",
     "29d2475f355a573f315ae88bbc360a6c5e373e5d"),
    ("b8c504f8c282040607036482c3509413131313131313131313131313131313131313138203e885dead00beeff838f7941111111111111111111111111111111111111111e1a02222222222222222222222222222222222222222222222222222222222222222dddc8204069444444444444444444444444444444444444444440101556601a0682383dc94ec457f1bdc16661d592352116769a39d6b084a078e60af6f2b59b5a03904a7726c21acb40c0a37d25f42817d58ae346f55f22393d93fc9d159c21352",
     "b043cbe83e7b9a7956b0243c21f2eb6049113983d63589ccc33c19f63cdfae1e",
     "29d2475f355a573f315ae88bbc360a6c5e373e5d"),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[test]
fn ecdsa_wire_format_unchanged() {
    for (tx, (raw, hash, sender)) in ecdsa_samples().into_iter().zip(GOLDEN) {
        let encoded = rlp::encode(&tx.transaction);
        assert_eq!(hex(&encoded), raw);
        assert_eq!(hex(tx.hash().as_bytes()), hash);
        assert_eq!(hex(tx.sender.as_bytes()), sender);

        let decoded: TransactionWithSignature = rlp::decode(&encoded).unwrap();
        assert_eq!(decoded.transaction, tx.transaction.transaction);
        assert_eq!(hex(decoded.hash().as_bytes()), hash);
        let authenticated = decoded.authenticate().unwrap();
        assert_eq!(authenticated.sender, tx.sender);
        assert_eq!(authenticated.public, tx.public);
    }
}

use cfx_pq_signature::{LmsParams, PqSigningKey};

fn pq_key(scheme: PqScheme) -> PqSigningKey {
    PqSigningKey::from_seed(scheme, &[scheme.id(); 32])
}

fn pq_sign(
    tx: Transaction, key: &mut PqSigningKey,
) -> TransactionWithSignature {
    let sig = key.sign(&tx.hash_for_compute_signature());
    tx.with_pq_signature(sig)
        .expect("type supports post-quantum signatures")
}

/// The 1559 and 7702 samples, i.e. the types that accept a post-quantum
/// signature.
fn pq_capable_bodies() -> Vec<Transaction> {
    ecdsa_samples()
        .into_iter()
        .map(|tx| tx.transaction.transaction.unsigned)
        .filter(Transaction::supports_pq_signature)
        .collect()
}

#[test]
fn pq_capable_types_are_1559_and_7702() {
    let types: Vec<(Space, u8)> = pq_capable_bodies()
        .iter()
        .map(|tx| (tx.space(), tx.type_id()))
        .collect();
    assert_eq!(
        types,
        vec![
            (Space::Native, CIP1559_TYPE),
            (Space::Ethereum, EIP1559_TYPE),
            (Space::Ethereum, EIP7702_TYPE)
        ]
    );
}

#[test]
fn pq_round_trip_and_authenticate() {
    for scheme in PqScheme::ALL {
        let mut key = pq_key(scheme);
        for body in pq_capable_bodies() {
            let space = body.space();
            let tx = pq_sign(body, &mut key);
            let raw = rlp::encode(&tx);
            let decoded: TransactionWithSignature = rlp::decode(&raw).unwrap();
            assert_eq!(decoded.transaction, tx.transaction);
            assert_eq!(decoded.hash(), tx.hash());
            assert!(decoded.is_canonical_rlp());
            assert_eq!(decoded.rlp_size(), raw.len());
            assert!(!decoded.is_unsigned());
            assert!(decoded.ecdsa_signature().is_none());
            decoded.check_low_s().unwrap();
            decoded.check_y_parity().unwrap();
            assert!(decoded.recover_public().is_err());

            let sig = decoded.pq_signature().unwrap().clone();
            let signed = decoded.authenticate().unwrap();
            let mut expected = sig.signer_address();
            if space == Space::Native {
                expected.set_user_account_type_bits();
            }
            assert_eq!(signed.sender, expected, "{scheme:?} {space:?}");
            assert_eq!(signed.public, None);
            assert!(signed.verify_public(false).unwrap());
        }
    }
}

#[test]
fn pq_signature_occupies_one_item() {
    let mut key = pq_key(PqScheme::FnDsa512);
    for body in pq_capable_bodies() {
        let ecdsa_items = {
            let sig = Signature::from_rsv(
                &H256::from_low_u64_be(1),
                &H256::from_low_u64_be(2),
                0,
            );
            let raw =
                rlp::encode(&body.clone().with_signature(sig).transaction);
            payload_item_count(&raw)
        };
        let raw = rlp::encode(&pq_sign(body, &mut key).transaction);
        assert_eq!(payload_item_count(&raw), ecdsa_items - 2);
    }
}

/// Item count of the list inside an encoded signed part, skipping the
/// "cfx" + type or type prefix.
fn payload_item_count(raw: &[u8]) -> usize {
    let start = if raw[0] == TYPED_NATIVE_TX_PREFIX_BYTE {
        4
    } else {
        1
    };
    Rlp::new(&raw[start..]).item_count().unwrap()
}

#[test]
fn pq_rejected_for_other_types() {
    let mut key = pq_key(PqScheme::FnDsa512);
    for tx in ecdsa_samples() {
        let body = tx.transaction.transaction.unsigned.clone();
        if body.supports_pq_signature() {
            continue;
        }
        let sig = key.sign(&body.hash_for_compute_signature());
        assert!(body.clone().with_pq_signature(sig.clone()).is_none());

        // Hand-encode the PQ item in the signature slot; decoding must fail.
        let part = TransactionWithSignatureSerializePart {
            unsigned: body,
            signature: TxSignature::PostQuantum(sig),
        };
        let raw = rlp::encode(&part).to_vec();
        let wire = if part.unsigned.is_legacy() {
            raw
        } else {
            rlp::encode(&raw).to_vec()
        };
        assert!(
            rlp::decode::<TransactionWithSignature>(&wire).is_err(),
            "type {} space {:?}",
            part.unsigned.type_id(),
            part.unsigned.space()
        );
    }
}

#[test]
fn pq_tampering_fails_authentication() {
    let mut key = pq_key(PqScheme::MlDsa44);
    for body in pq_capable_bodies() {
        let tx = pq_sign(body, &mut key);

        let mut changed_body = tx.clone();
        *changed_body.transaction.unsigned.nonce_mut() += 1.into();
        assert!(changed_body.authenticate().is_err());

        // A valid signature under another key's public key.
        let sig = tx.pq_signature().unwrap();
        let swapped = PqSignature::new(
            PqScheme::MlDsa44,
            PqSigningKey::from_seed(PqScheme::MlDsa44, &[9; 32]).public_key(),
            sig.signature().to_vec(),
        )
        .unwrap();
        let mut forged = tx.clone();
        forged.transaction.signature = TxSignature::PostQuantum(swapped);
        assert!(forged.authenticate().is_err());
    }
}

#[test]
fn pq_verify_public_checks_sender() {
    let mut key = pq_key(PqScheme::SlhDsaSha2_128s);
    let body = pq_capable_bodies().remove(0);
    let mut signed = pq_sign(body, &mut key).authenticate().unwrap();
    assert!(signed.verify_public(false).unwrap());
    signed.sender = Address::repeat_byte(0x10);
    assert!(!signed.verify_public(false).unwrap());
}

#[test]
fn pq_lms_large_signature_round_trip() {
    let mut key =
        PqSigningKey::lms_from_seed(LmsParams::new(10, 8).unwrap(), &[1; 32]);
    let body = pq_capable_bodies().remove(1);
    let tx = pq_sign(body, &mut key);
    let decoded: TransactionWithSignature =
        rlp::decode(&rlp::encode(&tx)).unwrap();
    decoded.authenticate().unwrap();
}

#[test]
fn local_storage_round_trip() {
    let mut key = pq_key(PqScheme::FnDsa512);
    let signed = pq_sign(pq_capable_bodies().remove(0), &mut key)
        .authenticate()
        .unwrap();
    let decoded: SignedTransaction =
        rlp::decode(&rlp::encode(&signed)).unwrap();
    // `rlp_size` is a decode-time cache, so compare the stored fields.
    assert_eq!(
        decoded.transaction.transaction,
        signed.transaction.transaction
    );
    assert_eq!(decoded.hash(), signed.hash());
    assert_eq!(decoded.sender, signed.sender);
    assert_eq!(decoded.public, signed.public);
}
