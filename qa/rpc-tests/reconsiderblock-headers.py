#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Headers after invalidateblock and reconsiderblock.
#
# invalidateblock puts a block in gFailedBlocks and reconsiderblock cleared its flags and
# left it there. AcceptBlockHeader asserts that every member of that set above a parent it
# has not validated is marked failed, so the node stopped at the first headers that came
# more than one at a time.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import time


class ReconsiderBlockHeaders(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def run_test(self):
        n0, n1 = self.nodes
        n0.generate(10)
        sync_blocks(self.nodes)
        tip = n0.getbestblockhash()
        n1.invalidateblock(tip)
        assert_equal(n1.getblockcount(), 9)
        n1.reconsiderblock(tip)
        assert_equal(n1.getbestblockhash(), tip)

        # five blocks node 1 learns of together, so that four headers have a parent it has
        # not validated
        for n in self.nodes:
            n.setnetworkactive(False)
        while n0.getconnectioncount() or n1.getconnectioncount():
            time.sleep(0.2)
        n0.generate(5)
        for n in self.nodes:
            n.setnetworkactive(True)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(n1.getbestblockhash(), n0.getbestblockhash())

        # a block that is invalidated is still refused with what is built on it, and the
        # peer that sent those headers is banned for them
        tip = n0.getbestblockhash()
        n1.invalidateblock(tip)
        n0.generate(2)
        time.sleep(2)
        assert_equal(n1.getblockcount(), 14)
        n1.reconsiderblock(tip)
        n1.clearbanned()
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)


if __name__ == '__main__':
    ReconsiderBlockHeaders().main()
