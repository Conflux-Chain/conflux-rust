//! Intrinsic gas and execution of post-quantum-signed transactions.

use super::*;
use crate::{
    machine::{Machine, VmFactory},
    spec::CommonParams,
    state::get_state_for_genesis_write,
};
use cfx_pq_signature::{PqScheme, PqSigningKey};
use cfx_types::{Address, Space, U256};
use cfx_vm_types::{ConsensusGasSpec, Env};
use primitives::{
    transaction::{
        native_transaction::{Cip1559Transaction, TypedNativeTransaction},
        Action, Eip1559Transaction, EthereumTransaction,
    },
    Transaction,
};

fn body(space: Space, gas: u64) -> Transaction {
    let to = Action::Call(Address::repeat_byte(0x13));
    match space {
        Space::Native => Transaction::Native(TypedNativeTransaction::Cip1559(
            Cip1559Transaction {
                nonce: 0.into(),
                max_priority_fee_per_gas: 1.into(),
                max_fee_per_gas: 1.into(),
                gas: gas.into(),
                action: to,
                value: 10.into(),
                storage_limit: 0,
                epoch_height: 0,
                chain_id: 1,
                data: vec![1, 2, 3],
                access_list: vec![],
            },
        )),
        Space::Ethereum => Transaction::Ethereum(EthereumTransaction::Eip1559(
            Eip1559Transaction {
                chain_id: 1,
                nonce: 0.into(),
                max_priority_fee_per_gas: 1.into(),
                max_fee_per_gas: 1.into(),
                gas: gas.into(),
                action: to,
                value: 10.into(),
                data: vec![1, 2, 3],
                access_list: vec![],
            },
        )),
    }
}

fn pq_signed(space: Space, gas: u64, scheme: PqScheme) -> SignedTransaction {
    let body = body(space, gas);
    let sig = PqSigningKey::from_seed(scheme, &[scheme.id(); 32])
        .sign(&body.hash_for_compute_signature());
    body.with_pq_signature(sig).unwrap().authenticate().unwrap()
}

#[test]
fn signature_bytes_priced_as_calldata() {
    let mut spec = ConsensusGasSpec::genesis_spec();
    spec.eip7623 = true;
    spec.cip645 = cfx_vm_types::CIP645Spec::new(true);
    spec.overwrite_gas_plan_by_cip();
    for scheme in PqScheme::ALL {
        let tx = pq_signed(Space::Native, 1_000_000, scheme);
        let sig = tx.pq_signature().unwrap();
        let zeros = pq_signature_bytes(sig).filter(|b| **b == 0).count() as u64;
        let non_zeros = sig.auth_len() as u64 - zeros;

        // Standard intrinsic gas: calldata prices (4 / 16) plus verification.
        let base = |pq| gas_required_for(false, tx.data(), None, 0, pq, &spec);
        assert_eq!(
            base(Some(sig)) - base(None),
            4 * zeros
                + 16 * non_zeros
                + spec.pq_verify_gas.verify_gas(sig.verification_work()),
            "{scheme:?}"
        );

        // EIP-7623 floor: calldata floor prices (10 / 40), no verification.
        let floor = |pq| eip7623_required_gas(tx.data(), pq, &spec);
        assert_eq!(
            floor(Some(sig)) - floor(None),
            10 * zeros + 40 * non_zeros,
            "{scheme:?}"
        );
    }
}

/// The intrinsic gas the executor requires for `tx`.
fn intrinsic(tx: &SignedTransaction, spec: &ConsensusGasSpec) -> (u64, u64) {
    let pq = tx.pq_signature();
    let base = gas_required_for(false, tx.data(), None, 0, pq, spec);
    // EIP-7623 is active by default, so the calldata floor may bind.
    (
        base,
        u64::max(base, eip7623_required_gas(tx.data(), pq, spec)),
    )
}

fn machine() -> Machine {
    let mut params: CommonParams = Default::default();
    params.transition_heights.align_evm = u64::MAX;
    Machine::new_with_builtin(params, VmFactory::new(1024 * 32))
}

fn transact(tx: &SignedTransaction) -> ExecutionOutcome {
    let env = Env::default();
    let machine = machine();
    let spec = machine.spec_for_test(env.number);
    let mut state = get_state_for_genesis_write();
    state
        .add_balance(&tx.sender(), &U256::from(10_000_000_000u64))
        .unwrap();
    state.commit_cache(false);
    let ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
    ex.transact(tx, TransactOptions::default()).unwrap()
}

#[test]
fn pq_transaction_pays_signature_gas() {
    let spec = machine().spec_for_test(0).to_consensus_spec();
    for space in [Space::Native, Space::Ethereum] {
        // Zero bytes are cheaper, so the exact gas depends on the signature,
        // which depends on the gas limit it signs. Leave a margin and check
        // against the signed transaction itself.
        let (_, probe) =
            intrinsic(&pq_signed(space, 0, PqScheme::MlDsa44), &spec);

        let tx = pq_signed(space, probe + 1000, PqScheme::MlDsa44);
        let (base, required) = intrinsic(&tx, &spec);
        assert_eq!(tx.sender().space, space);
        match transact(&tx) {
            ExecutionOutcome::Finished(executed) => {
                assert_eq!(executed.base_gas, base, "{space:?}");
                assert_eq!(executed.gas_used, required.into(), "{space:?}");
            }
            other => panic!("{space:?}: {other:?}"),
        }

        let short = pq_signed(space, probe - 1000, PqScheme::MlDsa44);
        let (_, required) = intrinsic(&short, &spec);
        match transact(&short) {
            ExecutionOutcome::NotExecutedDrop(
                TxDropError::NotEnoughGasLimit { expected, .. },
            ) => assert_eq!(expected, required.into()),
            other => panic!("{space:?}: {other:?}"),
        }
    }
}

#[test]
fn ecdsa_intrinsic_gas_unchanged() {
    let spec = ConsensusGasSpec::genesis_spec();
    let secret = cfxkey::Secret::from(cfx_types::H256::repeat_byte(3));
    let tx = body(Space::Native, 100_000).sign(&secret);
    assert!(tx.pq_signature().is_none());
    // 21000 + 3 non-zero data bytes at the genesis price (68).
    assert_eq!(
        gas_required_for(false, tx.data(), None, 0, tx.pq_signature(), &spec),
        21000 + 3 * 68
    );
}
