"""Before post-quantum signature activation, signed transactions may wait in
the transaction pool (like other not-yet-activated transaction types) but
are never packed, and the verification precompile addresses hold no code."""
import pytest
from cfx_address import Base32Address

from integration_tests.conflux.rpc import RpcClient
from integration_tests.test_framework.test_framework import ConfluxTestFramework
from integration_tests.tests.transaction.pq_signature.pq_common import (
    EVM_CHAIN_ID, MIN_NATIVE_BASE_PRICE, VECTORS, precompile_address,
)


@pytest.fixture(scope="module")
def framework_class():
    class PqSignaturePreActivationEnv(ConfluxTestFramework):
        def set_test_params(self):
            self.num_nodes = 1
            self.conf_parameters["evm_chain_id"] = str(EVM_CHAIN_ID)
            self.conf_parameters["min_native_base_price"] = MIN_NATIVE_BASE_PRICE
            self.conf_parameters["evm_transaction_block_ratio"] = str(1)
            self.conf_parameters["public_evm_rpc_apis"] = '"all"'
            self.conf_parameters["post_quantum_signatures_transition_height"] = 10**9

        def setup_network(self):
            self.setup_nodes()

    return PqSignaturePreActivationEnv


def test_transactions_not_packed(network: ConfluxTestFramework, cw3, ew3,
                                 core_accounts, evm_accounts):
    vector = VECTORS["MlDsa44"]
    sender = str(Base32Address(vector["core"]["sender"], network_id=cw3.cfx.chain_id))
    cw3.cfx.send_transaction({
        "to": sender, "value": 10**19, "from": core_accounts[0].address,
    }).executed()
    fund = ew3.eth.send_transaction({
        "to": ew3.to_checksum_address(vector["espace"]["sender"]),
        "value": 10**19, "from": evm_accounts[0].address,
    })
    ew3.eth.wait_for_transaction_receipt(fund)

    cw3.cfx.send_raw_transaction(vector["core"]["raw"])
    ew3.eth.send_raw_transaction(vector["espace"]["raw"])

    rpc = RpcClient(network.nodes[0])
    rpc.generate_blocks(10)
    assert rpc.get_transaction_receipt(vector["core"]["hash"]) is None
    receipt = ew3.provider.make_request(
        "eth_getTransactionReceipt", [vector["espace"]["hash"]])["result"]
    assert receipt is None


def test_precompile_inactive(ew3):
    vector = VECTORS["MlDsa44"]
    address = ew3.to_checksum_address(precompile_address(vector["scheme_id"]))
    data = bytes.fromhex(vector["precompile_input"][2:])
    assert ew3.eth.call({"to": address, "data": data}) == b""
