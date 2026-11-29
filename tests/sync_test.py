#!/usr/bin/env python3
from conflux.rpc import RpcClient
from test_framework.test_framework import ConfluxTestFramework
from test_framework.util import assert_equal, connect_nodes, disconnect_nodes, sync_blocks, wait_for_block_count


class SyncTest(ConfluxTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        # Disable 1559 because it has hardcore execution result not compatible with 1559
        self.conf_parameters["cip1559_transition_height"] = str(99999999)

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        for i in range(self.num_nodes):
            self.start_node(i)

    def run_test(self):
        block_number = 100

        client0, client1 = [RpcClient(node) for node in self.nodes]
        common_parent = self.nodes[1].test_generateEmptyBlocks(1)[0]
        block1 = client1.generate_block_with_parent(common_parent)
        block2 = client1.generate_block_with_parent(common_parent)
        assert block1 != block2
        ref_block, parent = sorted([block1, block2])
        tip = client1.generate_block_with_parent(parent, referee=[ref_block])
        connect_nodes(self.nodes, 0, 1)
        sync_blocks(self.nodes, timeout=5)
        assert_equal(self.nodes[0].best_block_hash(), tip)
        self.log.info("Pass 1")

        disconnect_nodes(self.nodes, 0, 1)
        block1 = client0.generate_block_with_parent(tip)
        block2 = client1.generate_block_with_parent(tip)
        assert block1 != block2
        connect_nodes(self.nodes, 0, 1)
        wait_for_block_count(self.nodes[1], 7)
        sync_blocks(self.nodes, timeout=5)
        self.log.info("Pass 2")

        disconnect_nodes(self.nodes, 0, 1)
        tip = self.nodes[1].test_generateEmptyBlocks(block_number)[-1]
        wait_for_block_count(self.nodes[1], block_number + 7)
        connect_nodes(self.nodes, 0, 1)
        sync_blocks(self.nodes, timeout=30)
        assert_equal(self.nodes[0].best_block_hash(), tip)
        self.log.info("Pass 3")


if __name__ == "__main__":
    SyncTest().main()
