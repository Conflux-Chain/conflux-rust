import struct

import pytest
import rlp
from eth_utils import decode_hex

from integration_tests.conflux.messages import (
    GET_BLOCK_HEADERS, GET_BLOCK_HEADERS_RESPONSE, GET_BLOCKS_RESPONSE,
    GET_TERMINAL_BLOCK_HASHES_RESPONSE, PACKET_DISCONNECT, PACKET_PROTOCOL,
    GetBlockHeaders, GetBlocks, GetTerminalBlockHashes, NewBlockHashes,
)
from integration_tests.test_framework.blocktools import create_block
from integration_tests.test_framework.test_framework import ConfluxTestFramework
from integration_tests.test_framework.mininode import start_p2p_connection
from integration_tests.test_framework.util import WaitHandler, wait_until


class MessageTestClass(ConfluxTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        # The test peer builds a pre-CIP-1559 header.
        self.conf_parameters["cip1559_transition_height"] = str(99999999)

    def test_socket_msg(self, node):
        self.log.info("testing invalid socket message ...")

        # empty packet
        buf = struct.pack("<L", 0)[:3]
        assert node.p2p.is_connected
        node.p2p.send_data(buf)
        # node should disconnect this p2p connection
        wait_until(lambda: node.p2p.is_connected == False, timeout=3)

        p2p = start_p2p_connection([self.nodes[0]])[0]  # type: ignore
        p2p.send_packet(PACKET_DISCONNECT, b'')
        wait_until(lambda: p2p.is_connected == False, timeout=3)

        p2p = start_p2p_connection([self.nodes[0]])[0]  # type: ignore
        p2p.send_packet(PACKET_PROTOCOL, b'')
        wait_until(lambda: p2p.is_connected == False, timeout=3)

@pytest.fixture(scope="module")
def framework_class():
    return MessageTestClass

def test_message(network: MessageTestClass):
    node = network.nodes[0]
    peer = start_p2p_connection([node])[0]
    parent_hash = decode_hex(node.test_generateEmptyBlocks(1)[0])
    new_block = create_block(parent_hash, 2)

    # A legacy whole-block push is ignored. The same peer can still sync.
    peer.send_protocol_packet(rlp.encode(new_block) + b"\x09")
    peer.send_protocol_packet(rlp.encode([]) + b"\x09")

    def check_headers(_peer, msg):
        assert [header.hash for header in msg.headers] == [parent_hash]

    handler = WaitHandler(peer, GET_BLOCK_HEADERS_RESPONSE, check_headers)
    peer.send_protocol_msg(GetBlockHeaders(hashes=[parent_hash]))
    handler.wait()

    def check_blocks(_peer, msg):
        assert [block.hash for block in msg.blocks] == [parent_hash]

    handler = WaitHandler(peer, GET_BLOCKS_RESPONSE, check_blocks)
    peer.send_protocol_msg(GetBlocks(with_public=False, hashes=[parent_hash]))
    handler.wait()

    # Requesting this header shows that the earlier push did not import it.
    def check_request(_peer, msg):
        assert new_block.hash in msg.hashes

    handler = WaitHandler(peer, GET_BLOCK_HEADERS, check_request)
    peer.send_protocol_msg(NewBlockHashes([new_block.hash]))
    handler.wait()

    handler = WaitHandler(peer, GET_TERMINAL_BLOCK_HASHES_RESPONSE)
    peer.send_protocol_msg(GetTerminalBlockHashes())
    handler.wait()

    network.test_socket_msg(node)
