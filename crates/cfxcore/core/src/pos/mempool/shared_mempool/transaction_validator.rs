use diem_types::{
    term_state::PosState,
    transaction::{
        authenticator::TransactionAuthenticator, SignedTransaction,
        TransactionPayload,
    },
};
use move_core_types::vm_status::DiscardedVMStatus;

pub struct TransactionValidator {}

impl TransactionValidator {
    pub fn new() -> Self { Self {} }

    /// Returns `None` if the transaction is accepted, or a
    /// `DiscardedVMStatus` describing why it should be rejected.
    pub fn validate_transaction(
        &self, tx: &SignedTransaction, pos_state: &PosState,
    ) -> Option<DiscardedVMStatus> {
        let authenticator = tx.authenticator();
        let auth_pk = match &authenticator {
            TransactionAuthenticator::BLS { public_key, .. } => public_key,
            _ => return Some(DiscardedVMStatus::INVALID_SIGNATURE),
        };

        let sender = tx.sender();
        let result = match tx.payload() {
            TransactionPayload::Election(election_payload) => pos_state
                .validate_election_simple(&sender, auth_pk, election_payload),
            TransactionPayload::PivotDecision(pivot_decision) => pos_state
                .validate_pivot_decision_simple(
                    &sender,
                    auth_pk,
                    pivot_decision,
                ),
            TransactionPayload::Dispute(_) => {
                pos_state.validate_dispute_simple(&sender, auth_pk)
            }
            // Legacy variants preserve BCS indices. Proposers add staking
            // transactions directly from Core Space events.
            TransactionPayload::_LegacyWriteSet
            | TransactionPayload::_LegacyScript
            | TransactionPayload::_LegacyModule
            | TransactionPayload::_LegacyScriptFunction
            | TransactionPayload::Register(_)
            | TransactionPayload::Retire(_)
            | TransactionPayload::UpdateVotingPower(_) => {
                return Some(
                    DiscardedVMStatus::PAYLOAD_NOT_ALLOWED_VIA_MEMPOOL,
                );
            }
        };
        if result.is_some() {
            return result;
        }

        // PoS transactions never expire; `expiration_timestamp_secs` must be
        // u64::MAX. Reject any other value before paying for signature
        // verification.
        if tx.expiration_timestamp_secs() != u64::MAX {
            return Some(DiscardedVMStatus::INVALID_EXPIRATION_TIME);
        }

        if tx.verify_signature().is_err() {
            return Some(DiscardedVMStatus::INVALID_SIGNATURE);
        }

        if tx.expiration_timestamp_secs() != u64::MAX {
            return Some(DiscardedVMStatus::INVALID_EXPIRATION_TIME);
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diem_crypto::Uniform;
    use diem_types::{
        account_address::AccountAddress, chain_id::ChainId,
        transaction::RawTransaction, validator_config::ConsensusPrivateKey,
    };

    #[test]
    fn rejects_legacy_payloads() {
        let validator = TransactionValidator::new();
        let state = PosState::new_empty();
        let key = ConsensusPrivateKey::generate_for_testing();

        for payload in [
            TransactionPayload::_LegacyWriteSet,
            TransactionPayload::_LegacyScript,
            TransactionPayload::_LegacyModule,
            TransactionPayload::_LegacyScriptFunction,
        ] {
            let raw = RawTransaction::new(
                AccountAddress::ZERO,
                payload,
                u64::MAX,
                ChainId::test(),
            );
            let tx = raw.sign(&key).unwrap().into_inner();
            assert_eq!(
                validator.validate_transaction(&tx, &state),
                Some(DiscardedVMStatus::PAYLOAD_NOT_ALLOWED_VIA_MEMPOOL),
                "{:?}",
                tx.payload(),
            );
        }
    }
}
