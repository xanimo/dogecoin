#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# What a join pays.
#
# A peer that relays an extension transaction can join it to a half of its own, and a node
# that takes the join refuses the transaction alone. Relay held the join to the relay floor
# over the sum of its fees, a tenth of what a block asks, so a half that paid 0.00001 joined
# to a default spend was taken at 0.0056 a kB: the spend's owner had paid what a block
# asks, and blocks that take by fee left the join in the mempool in place of the spend.
#
# What carries extension data pays what the node's own blocks ask of its size
# (-blockmintxfee). The first node here has that and its relay floor set to next to
# nothing, so that it holds a half that pays 0.00001 and the half can be read back. The
# other two have the defaults, and the third keeps no room for transactions by priority,
# so that a fee decides what its blocks take.
#
# What this checks:
#   1. The half alone is refused by a node with the default settings, at the relay floor.
#   2. Joined to a default spend it is refused for the block minimum, the spend alone is
#      then taken, and the next block that takes by fee holds it.
#   3. Joined to a spend that pays three times the default it is taken and mined: a join
#      pays over its whole size, whichever half the fee came in.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from decimal import Decimal
import importlib.machinery
import os
import time

joined = importlib.machinery.SourceFileLoader(
    "joined", os.path.join(os.path.dirname(os.path.abspath(__file__)), "mweb-joined-transactions.py")).load_module()
Extension, join = joined.Extension, joined.join

ARGS = ["-blockversion=6", "-fallbackfee=0.001"]
CHEAP = Decimal("0.00001")
# a spend is one output and one kernel, 21 units of weight, and a join of two has both
SPEND_SIZE = 10 + 42 * 21
JOIN_SIZE = 10 + 2 * 42 * 21


class MwebJoinFeeTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 3)

    def together(self):
        for a, b in ((0, 1), (0, 2), (1, 2)):
            connect_nodes_bi(self.nodes, a, b)
        sync_blocks(self.nodes)

    def setup_network(self, split=False):
        low = ["-minrelaytxfee=0.00000001", "-blockmintxfee=0.00000001"]
        self.nodes = [start_node(0, self.options.tmpdir, ARGS + low),
                      start_node(1, self.options.tmpdir, ARGS),
                      start_node(2, self.options.tmpdir, ARGS + ["-blockprioritysize=0"])]
        self.together()
        self.is_network_split = False

    def apart(self):
        for n in self.nodes:
            for peer in n.getpeerinfo():
                try:
                    n.disconnectnode(peer["addr"])
                except JSONRPCException:
                    pass
        for _ in range(100):
            if sum(len(n.getpeerinfo()) for n in self.nodes) == 0:
                return
            time.sleep(0.1)
        raise AssertionError("the nodes are still connected")

    def run_test(self):
        maker, plain, byfee = self.nodes
        maker.generate(960)
        self.sync_all()
        for _ in range(4):
            maker.pegin(20)
        maker.generate(1)
        self.sync_all()

        # the half that pays next to nothing, and a default spend of another output
        self.apart()
        cheap = maker.mwebspend(CHEAP)
        spend = maker.mwebspend()
        assert spend['spent_output'] != cheap['new_output']
        raw_cheap, raw_spend = maker.getrawtransaction(cheap['txid']), maker.getrawtransaction(spend['txid'])
        for node in (plain, byfee):
            assert_raises_jsonrpc(-26, "mweb-fee-too-low", node.sendrawtransaction, raw_cheap)

        # the join pays 0.01001 for 1774 bytes, which is over the relay floor and under what a
        # block asks. it is refused, and the spend alone is taken and mined
        both = join([Extension(raw_spend), Extension(raw_cheap)])
        for node in (plain, byfee):
            assert_raises_jsonrpc(-26, "mweb-fee-below-block-min", node.sendrawtransaction, both.hex())
            assert_equal(node.getrawmempool(), [])
            assert_equal(node.sendrawtransaction(raw_spend), spend['txid'])
            assert_equal(node.getmempoolentry(spend['txid'])['size'], SPEND_SIZE)
        # and a join does not take the place of the spend it was made from
        for node in (plain, byfee):
            try:
                node.sendrawtransaction(both.hex())
            except JSONRPCException:
                pass
            assert_equal(node.getmempoolentry(spend['txid'])['size'], SPEND_SIZE)
        byfee.generate(1)
        assert_equal(byfee.getrawmempool(), [])
        self.together()
        # the block took the spend from every node and left the first the other half
        assert_equal(plain.getrawmempool(), [])
        assert_equal(maker.getrawmempool(), [cheap['txid']])

        # a spend that pays 0.03 carries the half: 0.03001 for 1774 bytes is over what a block asks
        self.apart()
        rich = maker.mwebspend(Decimal("0.03"))
        assert rich['spent_output'] != cheap['new_output']
        both = join([Extension(maker.getrawtransaction(rich['txid'])), Extension(raw_cheap)])
        assert_equal(byfee.sendrawtransaction(both.hex()), both.txid())
        entry = byfee.getmempoolentry(both.txid())
        assert_equal(entry['size'], JOIN_SIZE)
        assert_equal(entry['fee'], Decimal("0.03") + CHEAP)
        byfee.generate(1)
        assert_equal(byfee.getrawmempool(), [])
        self.together()
        self.sync_all()
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [])


if __name__ == '__main__':
    MwebJoinFeeTest().main()
