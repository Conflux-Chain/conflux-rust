#!/usr/bin/env python3
import time

from eth_utils import decode_hex

from test_framework.blocktools import create_block, create_chain_of_blocks
from test_framework.mininode import BlockServingNode
from test_framework.test_framework import ConfluxTestFramework
from test_framework.util import assert_equal, wait_until


class ExpireBlockTest(ConfluxTestFramework):
    def set_test_params(self):
        self.conf_parameters["adaptive_weight_beta"] = "1"
        self.conf_parameters["timer_chain_block_difficulty_ratio"] = "3"
        self.conf_parameters["timer_chain_beta"] = "15"
        self.conf_parameters["era_epoch_count"] = "100"
        self.conf_parameters["dev_snapshot_epoch_count"] = "50"
        self.conf_parameters["anticone_penalty_ratio"] = "10"
        # Disable 1559 as it uses an incompatible old format.
        self.conf_parameters["cip1559_transition_height"] = str(99999999)
        self.num_nodes = 2

    def setup_network(self):
        self.setup_nodes()
        genesis = self.nodes[0].cfx_getBlockByEpochNumber("0x0", False)["hash"]
        for node in self.nodes:
            node.add_p2p_connection(BlockServingNode(genesis))
            node.p2p.wait_for_status()

    def run_test(self):
        self.test_expire_block_gc()
        self.test_recover_expire_block()

    def test_recover_expire_block(self):
        node = self.nodes[1]

        blocks = [node.best_block_hash()]
        for _ in range(400):
            new_hash = node.test_generateFixedBlock(blocks[-1], [], 0, False)
            blocks.append(new_hash)
            self.log.info("generate block={}".format(new_hash))
        wait_until(lambda: node.best_block_hash() == blocks[-1])
        out_block = create_block(parent_hash=decode_hex(blocks[50]), height=51, referee_hashes=[decode_hex(blocks[-1])])
        node.p2p.announce(out_block)
        wait_until(lambda: node.cfx_getBlockByHash(out_block.hash_hex(), False) is not None)
        time.sleep(3)
        node.test_expireBlockGc(2)
        wait_until(lambda: node.test_getBlockCount() == 402)

    def test_expire_block_gc(self):
        node = self.nodes[0]

        anchor, missing_parent, child, grandchild, extension = create_chain_of_blocks(
            parent_hash=node.p2p.genesis, parent_height=0, count=5)
        node.p2p.announce(anchor)
        wait_until(lambda: node.best_block_hash() == anchor.hash_hex())
        connected_count = node.test_getBlockCount()

        dangling_blocks = (child, grandchild)

        def receive_dangling_blocks():
            node.p2p.announce(*dangling_blocks)
            for block in dangling_blocks:
                wait_until(lambda: node.cfx_getBlockByHash(block.hash_hex(), False) is not None)
            assert_equal(node.best_block_hash(), anchor.hash_hex())
            assert_equal(node.test_getBlockCount(), connected_count)

        receive_dangling_blocks()
        time.sleep(3)
        node.test_expireBlockGc(2)
        for block in dangling_blocks:
            assert_equal(node.cfx_getBlockByHash(block.hash_hex(), False), None)

        receive_dangling_blocks()
        node.p2p.announce(missing_parent)
        wait_until(lambda: node.best_block_hash() == grandchild.hash_hex())

        node.p2p.announce(extension)
        wait_until(lambda: node.best_block_hash() == extension.hash_hex())


if __name__ == "__main__":
    ExpireBlockTest().main()
