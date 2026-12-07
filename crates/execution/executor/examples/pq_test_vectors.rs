//! Generates the post-quantum signature integration test vectors in
//! `integration_tests/tests/transaction/pq_signature/vectors.json`:
//! one post-quantum-signed transfer per scheme and space, and one
//! verification precompile input per scheme.
//!
//! `cargo run --release -p cfx-executor --example pq_test_vectors >
//! vectors.json`

use cfx_executor::{
    executive::{eip7623_required_gas, gas_required_for},
    spec::CommonParams,
};
use cfx_pq_signature::{LmsParams, PqScheme, PqSigningKey};
use cfx_types::{Address, H256};
use primitives::transaction::{
    native_transaction::{Cip1559Transaction, TypedNativeTransaction},
    Action, Eip1559Transaction, EthereumTransaction, Transaction,
};
use rlp::Encodable;

/// Must match the integration test network.
const CORE_CHAIN_ID: u32 = 10;
const EVM_CHAIN_ID: u32 = 11;
const MAX_FEE_PER_GAS: u64 = 1_000_000_000_000;
const RECIPIENT: [u8; 20] = [
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

fn hex(bytes: &[u8]) -> String {
    format!(
        "0x{}",
        bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    )
}

fn key(scheme: PqScheme) -> PqSigningKey {
    let seed = [0x50 + scheme.id(); 32];
    match scheme {
        PqScheme::Lms => {
            PqSigningKey::lms_from_seed(LmsParams::new(10, 4).unwrap(), &seed)
        }
        _ => PqSigningKey::from_seed(scheme, &seed),
    }
}

fn transfer(space: cfx_types::Space, gas: u64) -> Transaction {
    let to = Action::Call(Address::from(RECIPIENT));
    match space {
        cfx_types::Space::Native => Transaction::Native(
            TypedNativeTransaction::Cip1559(Cip1559Transaction {
                nonce: 0.into(),
                max_priority_fee_per_gas: 1.into(),
                max_fee_per_gas: MAX_FEE_PER_GAS.into(),
                gas: gas.into(),
                action: to,
                value: 1.into(),
                storage_limit: 0,
                epoch_height: 0,
                chain_id: CORE_CHAIN_ID,
                data: vec![],
                access_list: vec![],
            }),
        ),
        cfx_types::Space::Ethereum => Transaction::Ethereum(
            EthereumTransaction::Eip1559(Eip1559Transaction {
                chain_id: EVM_CHAIN_ID,
                nonce: 0.into(),
                max_priority_fee_per_gas: 1.into(),
                max_fee_per_gas: MAX_FEE_PER_GAS.into(),
                gas: gas.into(),
                action: to,
                value: 1.into(),
                data: vec![],
                access_list: vec![],
            }),
        ),
    }
}

fn main() {
    // Matches the test network: every transition is active from genesis.
    let spec = CommonParams::default().spec(0, 0).to_consensus_spec();
    let intrinsic = |sig: &cfx_pq_signature::PqSignature| {
        u64::max(
            gas_required_for(false, &[], None, 0, Some(sig), &spec),
            eip7623_required_gas(&[], Some(sig), &spec),
        )
    };
    let mut entries = Vec::new();
    for scheme in PqScheme::ALL {
        let mut key = key(scheme);
        let mut txs = Vec::new();
        for (space, name) in [
            (cfx_types::Space::Native, "core"),
            (cfx_types::Space::Ethereum, "espace"),
        ] {
            // The exact gas depends on the zero bytes of the signature, which
            // depends on the signed gas limit; leave a margin. The test
            // checks `gasUsed` against the signature actually sent.
            let probe = key.sign(&H256::zero());
            // CIP-130 (active until `align_evm`, as in the test network)
            // also requires 100 gas of limit per calldata byte.
            let cip130 = 100 * probe.auth_len() as u64;
            let gas = u64::max(intrinsic(&probe) + 1000, cip130);
            let body = transfer(space, gas);
            let sig = key.sign(&body.hash_for_compute_signature());
            let signed =
                body.with_pq_signature(sig).unwrap().authenticate().unwrap();
            txs.push(format!(
                "\"{name}\": {{\"raw\": \"{}\", \"hash\": \"{}\", \"sender\": \"{}\", \"gas\": {gas}}}",
                // The RPC raw form: typed transactions without the RLP string wrapper.
                hex(&signed.transaction.transaction.rlp_bytes()),
                hex(signed.hash().as_bytes()),
                hex(signed.sender.as_bytes()),
            ));
        }
        let digest = H256::repeat_byte(0xd1);
        let sig = key.sign(&digest);
        let mut input = digest.as_bytes().to_vec();
        input.extend_from_slice(sig.public_key());
        input.extend_from_slice(sig.signature());
        entries.push(format!(
            "  \"{scheme:?}\": {{\n    \"scheme_id\": {},\n    {},\n    \"precompile_input\": \"{}\"\n  }}",
            scheme.id(),
            txs.join(",\n    "),
            hex(&input),
        ));
    }
    println!("{{\n{}\n}}", entries.join(",\n"));
}
