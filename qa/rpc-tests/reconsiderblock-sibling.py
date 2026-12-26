#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# reconsiderblock with a branch beside the one it names.
#
# invalidateblock marks what it disconnects as failed. reconsiderblock clears the
# block it names with its descendants and its ancestors, so a branch that was
# disconnected with an ancestor stays failed until it is named itself. With two
# failure flags that branch was a failed child of no failed block and the node
# stopped in CheckBlockIndex.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *


class ReconsiderBlockSiblingTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir)
        self.is_network_split = False

    def tips(self):
        return sorted((tip['height'], tip['status']) for tip in self.nodes[0].getchaintips())

    def run_test(self):
        node = self.nodes[0]
        node.generate(10)
        parent, first = node.getblockhash(8), node.getblockhash(9)
        tip = node.getbestblockhash()

        # a branch of three beside the two that the first invalidateblock takes away
        node.invalidateblock(first)
        beside = node.generate(3)
        node.invalidateblock(parent)
        assert_equal(node.getblockcount(), 7)

        # the flags are read back from disk as they were written
        stop_nodes(self.nodes)
        self.nodes = start_nodes(1, self.options.tmpdir)
        node = self.nodes[0]
        assert_equal(self.tips(), [(7, 'active'), (10, 'invalid'), (11, 'invalid')])

        # the parent and the branch that was named are valid again, the other is not
        node.reconsiderblock(first)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(self.tips(), [(10, 'active'), (11, 'invalid')])

        # until it is named
        node.reconsiderblock(beside[0])
        assert_equal(node.getbestblockhash(), beside[-1])
        assert_equal(self.tips(), [(10, 'valid-fork'), (11, 'active')])
        node.generate(1)
        assert_equal(node.getblockcount(), 12)


if __name__ == '__main__':
    ReconsiderBlockSiblingTest().main()
