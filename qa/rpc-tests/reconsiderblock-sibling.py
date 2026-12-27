#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# reconsiderblock under a block that was invalidated later.
#
# reconsiderblock clears the block, what is above it and what is below it. A block below it
# that was invalidated has other descendants, which stayed marked failed under no failed
# block: CheckBlockIndex stops a node on that, and a node that does not run it refuses
# every block that builds on them.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.blocktools import create_block, create_coinbase
from test_framework.mininode import ToHex


class ReconsiderBlockSiblingTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir)
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(10)
        parent, first = node.getblockhash(8), node.getblockhash(9)

        # a branch of three beside the two that the first invalidateblock takes away
        node.invalidateblock(first)
        beside = node.generate(3)
        node.invalidateblock(parent)
        assert_equal(node.getblockcount(), 7)

        # the parent is valid again, and so is the longer branch above it
        node.reconsiderblock(first)
        assert_equal(node.getbestblockhash(), beside[-1])
        assert_equal(sorted((tip['height'], tip['status']) for tip in node.getchaintips()), [(10, 'valid-fork'), (11, 'active')])
        node.generate(1)
        assert_equal(node.getblockcount(), 12)

        # an invalid block is named after an ancestor was invalidated: its ancestors are
        # connected again, it fails again, and the tip it leaves is a candidate
        top = node.getbestblockhash()
        coinbase = create_coinbase(13)
        coinbase.vout[0].nValue *= 3
        coinbase.rehash()
        bad = create_block(int(top, 16), coinbase, node.getblockheader(top)['time'] + 1)
        bad.solve()
        assert_equal(node.submitblock(ToHex(bad)), 'bad-cb-amount')
        node.invalidateblock(node.getblockhash(9))
        assert_equal(node.getblockcount(), 10)
        node.reconsiderblock(bad.hash)
        assert_equal(node.getbestblockhash(), top)
        node.generate(1)
        assert_equal(node.getblockcount(), 13)


if __name__ == '__main__':
    ReconsiderBlockSiblingTest().main()
