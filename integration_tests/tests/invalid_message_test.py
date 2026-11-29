from threading import Event

import pytest
from eth_utils import decode_hex

from integration_tests.conflux.messages import (
    GET_BLOCK_HEADERS, GET_BLOCK_HEADERS_RESPONSE, BlockHeaders, GetBlockHeaders,
    NewBlockHashes,
)
from integration_tests.test_framework.blocktools import create_block
from integration_tests.test_framework.mininode import start_p2p_connection
from integration_tests.test_framework.test_framework import ConfluxTestFramework
from integration_tests.test_framework.util import sync_blocks, wait_until


class InvalidMessageTestClass(ConfluxTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        # The test peer builds pre-CIP-1559 headers.
        self.conf_parameters["cip1559_transition_height"] = str(99999999)


@pytest.fixture(scope="module")
def framework_class():
    return InvalidMessageTestClass


def send_requested_header(node, header):
    peer = start_p2p_connection([node])[0]
    sent = Event()
    replies = []

    def respond(peer, request):
        if header.hash in request.hashes:
            peer.send_protocol_msg(BlockHeaders(reqid=request.reqid, headers=[header]))
            # If the peer stays connected, its next request checks whether the
            # node stored the header. A disconnect also completes this exchange.
            peer.send_protocol_msg(GetBlockHeaders(hashes=[header.hash]))
            sent.set()

    peer.set_callback(GET_BLOCK_HEADERS, respond)
    peer.set_callback(GET_BLOCK_HEADERS_RESPONSE, lambda _, msg: replies.append(msg))
    peer.send_protocol_msg(NewBlockHashes([header.hash]))
    assert sent.wait(10), "node did not request the announced header"
    wait_until(lambda: replies or not peer.is_connected, timeout=10)
    if replies:
        assert not replies[0].headers
    node.disconnect_p2ps()


def test_invalid_message(network: InvalidMessageTestClass):
    receiver, producer = network.nodes
    tip = producer.test_generateEmptyBlocks(1)[0]
    sync_blocks(network.nodes)
    assert receiver.best_block_hash() == tip
    count = receiver.test_getBlockCount()
    parent = decode_hex(tip)

    for block in (
        create_block(parent_hash=b"", height=2),
        create_block(parent, height=2, author=b""),
        create_block(parent, height=2, deferred_state_root=b"", deferred_receipts_root=b""),
        create_block(parent, height=1),
    ):
        send_requested_header(receiver, block.block_header)
        assert receiver.best_block_hash() == tip
        assert receiver.test_getBlockCount() == count

    next_tip = producer.test_generateEmptyBlocks(1)[0]
    sync_blocks(network.nodes)
    assert receiver.best_block_hash() == next_tip
    assert receiver.test_getBlockCount() == count + 1
