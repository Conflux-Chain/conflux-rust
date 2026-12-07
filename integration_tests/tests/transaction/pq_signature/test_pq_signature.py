"""Post-quantum-signed 1559 transactions in both spaces and the
verification precompiles, on a two-node network."""
import pytest
from cfx_address import Base32Address
from cfx_utils import CFX

from integration_tests.conflux.rpc import RpcClient
from integration_tests.test_framework.test_framework import ConfluxTestFramework
from integration_tests.test_framework.util import connect_nodes, sync_blocks
from integration_tests.tests.transaction.pq_signature.pq_common import (
    EVM_CHAIN_ID, MIN_NATIVE_BASE_PRICE, PRECOMPILE_DIGEST, RECIPIENT_HEX,
    VECTORS, cip130_min_gas_limit, expected_charged_gas,
    expected_transfer_gas, precompile_address, tx_signature_parts,
)

SCHEMES = list(VECTORS.keys())


@pytest.fixture(scope="module")
def framework_class():
    class PqSignatureTestEnv(ConfluxTestFramework):
        def set_test_params(self):
            self.num_nodes = 2
            self.conf_parameters["evm_chain_id"] = str(EVM_CHAIN_ID)
            self.conf_parameters["min_native_base_price"] = MIN_NATIVE_BASE_PRICE
            self.conf_parameters["evm_transaction_block_ratio"] = str(1)
            self.conf_parameters["public_evm_rpc_apis"] = '"all"'

        def setup_network(self):
            self.setup_nodes()
            connect_nodes(self.nodes, 0, 1)

    return PqSignatureTestEnv


def core_address(cw3, hex_address: str) -> str:
    return str(Base32Address(hex_address, network_id=cw3.cfx.chain_id))


def signature_parts(tx):
    """Public key and signature carried by a vector transaction."""
    _, public_key, signature = tx_signature_parts(tx["raw"])
    return public_key, signature


@pytest.mark.parametrize("scheme", SCHEMES)
def test_core_transfer(network: ConfluxTestFramework, cw3, core_accounts, scheme):
    vector = VECTORS[scheme]
    tx = vector["core"]
    sender = core_address(cw3, tx["sender"])
    cw3.cfx.send_transaction({
        "to": sender, "value": CFX(10), "from": core_accounts[0].address,
    }).executed()

    public_key, signature = signature_parts(tx)
    expected_gas = expected_transfer_gas(vector["scheme_id"], public_key, signature)
    # Signature bytes count as calldata for CIP-130 as well.
    assert tx["gas"] >= max(expected_gas,
                            cip130_min_gas_limit(len(public_key) + len(signature)))

    tx_hash = cw3.cfx.send_raw_transaction(tx["raw"])
    assert tx_hash.to_0x_hex() == tx["hash"]
    receipt = tx_hash.executed()
    assert receipt["outcomeStatus"] == 0
    assert receipt["gasUsed"] == expected_gas
    charged = expected_charged_gas(tx["gas"], expected_gas)
    assert receipt["gasFee"].value == charged * receipt["effectiveGasPrice"].value
    assert cw3.cfx.get_balance(core_address(cw3, RECIPIENT_HEX)).value >= 1

    rpc_tx = RpcClient(network.nodes[0]).get_tx(tx["hash"])
    assert rpc_tx["from"].lower() == tx["sender"]
    assert int(rpc_tx["pqSignature"]["scheme"], 16) == vector["scheme_id"]
    assert rpc_tx["pqSignature"]["publicKey"] == "0x" + public_key.hex()
    assert int(rpc_tx["r"], 16) == 0 and int(rpc_tx["s"], 16) == 0

    # The second node accepts the block through block sync.
    sync_blocks(network.nodes)
    other = RpcClient(network.nodes[1])
    assert other.get_transaction_receipt(tx["hash"])["outcomeStatus"] == "0x0"


@pytest.mark.parametrize("scheme", SCHEMES)
def test_espace_transfer(ew3, evm_accounts, scheme):
    vector = VECTORS[scheme]
    tx = vector["espace"]
    sender = ew3.to_checksum_address(tx["sender"])
    fund = ew3.eth.send_transaction({
        "to": sender, "value": ew3.to_wei(10, "ether"),
        "from": evm_accounts[0].address,
    })
    ew3.eth.wait_for_transaction_receipt(fund)

    public_key, signature = signature_parts(tx)
    expected_gas = expected_transfer_gas(vector["scheme_id"], public_key, signature)
    assert tx["gas"] >= max(expected_gas,
                            cip130_min_gas_limit(len(public_key) + len(signature)))

    balance_before = ew3.eth.get_balance(sender)
    tx_hash = ew3.eth.send_raw_transaction(tx["raw"])
    assert tx_hash.to_0x_hex() == tx["hash"]
    receipt = ew3.eth.wait_for_transaction_receipt(tx_hash)
    assert receipt["status"] == 1
    assert receipt["gasUsed"] == expected_gas
    assert receipt["from"] == sender
    charged = expected_charged_gas(tx["gas"], expected_gas)
    value = 1
    assert balance_before - ew3.eth.get_balance(sender) == \
        value + charged * receipt["effectiveGasPrice"]

    rpc_tx = ew3.provider.make_request(
        "eth_getTransactionByHash", [tx["hash"]])["result"]
    assert ew3.to_checksum_address(rpc_tx["from"]) == sender
    assert int(rpc_tx["pqSignature"]["scheme"], 16) == vector["scheme_id"]
    assert rpc_tx["pqSignature"]["publicKey"] == "0x" + public_key.hex()
    assert int(rpc_tx["r"], 16) == 0 and int(rpc_tx["s"], 16) == 0


@pytest.mark.parametrize("scheme", SCHEMES)
def test_precompile(ew3, cw3, scheme):
    vector = VECTORS[scheme]
    scheme_id = vector["scheme_id"]
    data = bytes.fromhex(vector["precompile_input"][2:])
    assert data[:32] == PRECOMPILE_DIGEST
    one = (1).to_bytes(32, "big")

    address = ew3.to_checksum_address(precompile_address(scheme_id))
    assert ew3.eth.call({"to": address, "data": data}) == one
    tampered = PRECOMPILE_DIGEST[:-1] + b"\x00" + data[32:]
    assert ew3.eth.call({"to": address, "data": tampered}) == b""
    assert ew3.eth.call({"to": address, "data": data[:-1]}) == b""

    core_precompile = core_address(cw3, precompile_address(scheme_id))
    assert bytes(cw3.cfx.call({"to": core_precompile, "data": data})) == one
    assert bytes(cw3.cfx.call({"to": core_precompile, "data": tampered})) == b""


def test_invalid_signature_rejected(cw3, ew3):
    # Flip one byte inside the signature of a not-yet-sent transfer.
    raw = bytearray(bytes.fromhex(VECTORS["FnDsa512"]["espace"]["raw"][2:]))
    raw[-10] ^= 0x01
    with pytest.raises(Exception):
        ew3.eth.send_raw_transaction(bytes(raw))

    raw = bytearray(bytes.fromhex(VECTORS["FnDsa512"]["core"]["raw"][2:]))
    raw[-10] ^= 0x01
    with pytest.raises(Exception):
        cw3.cfx.send_raw_transaction(bytes(raw))
