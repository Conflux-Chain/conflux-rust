#!/usr/bin/env python3
from eth_utils import decode_hex

from conflux.messages import BlockHashes, ChainIdParams, GetBlockHashesByEpoch, Status
from conflux.trie import compute_transaction_root_for_single_transaction
from test_framework.blocktools import create_block, create_transaction, create_chain_of_blocks
from test_framework.mininode import BlockServingNode
from test_framework.test_framework import ConfluxTestFramework
from test_framework.util import connect_nodes, wait_for_block_count, wait_until


CHAIN_LEN = 400


class InvalidBodyNode(BlockServingNode):
    def __init__(self, genesis, correct_chain, invalid_tx):
        invalid_body_block = create_block(parent_hash=decode_hex(genesis), height=1, transactions=[invalid_tx],
                                          transaction_root=compute_transaction_root_for_single_transaction(invalid_tx.hash))
        invalid_chain_suffix = create_chain_of_blocks(parent_hash=invalid_body_block.hash, parent_height=1,
                                                      count=CHAIN_LEN)
        last_block = create_block(parent_hash=invalid_chain_suffix[-1].hash, height=CHAIN_LEN + 2,
                                  referee_hashes=[correct_chain[-1].hash])
        invalid_chain = [invalid_body_block] + invalid_chain_suffix + [last_block]
        super().__init__(genesis, invalid_chain + correct_chain)
        self.epoch_map = {0: [self.genesis]}
        self.epoch_map.update((height, [block.hash]) for height, block in enumerate(invalid_chain, 1))
        self.epoch_map[CHAIN_LEN + 2].extend(block.hash for block in correct_chain)
        self.best_block_hash = last_block.hash

    def on_get_block_hashes_by_epoch(self, msg: GetBlockHashesByEpoch):
        hashes = []
        for epoch in msg.epochs:
            hashes.extend(self.epoch_map[epoch])
        resp = BlockHashes(reqid=msg.reqid, hashes=hashes)
        self.send_protocol_msg(resp)

    def send_status(self):
        status = Status(
            ChainIdParams(self.chain_id),
            self.genesis, CHAIN_LEN + 2, 0, [self.best_block_hash])
        self.send_protocol_msg(status)


class InvalidBodySyncTest(ConfluxTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.conf_parameters["dev_allow_phase_change_without_peer"] = "false"
        # Disable 1559 because the client submit old format data
        self.conf_parameters["cip1559_transition_height"] = str(99999999)

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        for i in range(self.num_nodes):
            self.nodes[i].start(extra_args=["--full"])
            self.nodes[i].wait_for_rpc_connection()
            self.nodes[i].wait_for_nodeid()

    def invalid_tx(self):
        # Rejected by the per-transaction checks when the body arrives.
        return create_transaction(chain_id=0)

    def run_test(self):
        genesis = self.nodes[0].cfx_getBlockByEpochNumber("0x0", False)["hash"]
        correct_chain = create_chain_of_blocks(parent_hash=decode_hex(genesis), parent_height=0, count=CHAIN_LEN)
        conn0 = InvalidBodyNode(genesis, correct_chain, self.invalid_tx())
        conn1 = BlockServingNode(genesis)
        self.nodes[1].add_p2p_connection(conn1)
        conn1.wait_for_status()
        self.nodes[1].wait_for_phase(["NormalSyncPhase"])
        for start in range(0, CHAIN_LEN, 100):
            conn1.announce(*correct_chain[start:start + 100])
        wait_for_block_count(self.nodes[1], CHAIN_LEN + 1, timeout=30)

        self.nodes[0].add_p2p_connection(conn0)
        conn0.wait_for_status()
        connect_nodes(self.nodes, 0, 1)

        self.nodes[0].wait_for_phase(["NormalSyncPhase"], wait_time=120)
        wait_until(lambda: self.nodes[0].best_block_hash() == correct_chain[-1].hash_hex())


if __name__ == "__main__":
    InvalidBodySyncTest().main()
