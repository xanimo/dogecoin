#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# What the mempool takes an extension transaction's fee to be.
#
# A transaction's fee is its ordinary fee and the fees of its kernels. A peg-in's kernel
# fee was left out, so the mempool ranked a peg-in by less than it pays. A block pays its
# miner each fee once.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from decimal import Decimal

BASE = ["-blockversion=6", "-fallbackfee=0.001"]


class MwebMempoolFeesTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 1)

    def setup_network(self, split=False):
        self.nodes = [start_node(0, self.options.tmpdir, BASE)]
        self.is_network_split = False

    def ordinary_fee(self, node, txid):
        tx = node.getrawtransaction(txid, True)
        value = sum(node.gettxout(i['txid'], i['vout'], False)['value'] for i in tx['vin'])
        return value - sum(o['value'] for o in tx['vout'])

    def run_test(self):
        node = self.nodes[0]
        node.generate(1000)
        for _ in range(2):
            node.pegin(20)
        node.generate(1)

        # the fee of a spend and of a peg-in
        spend = node.mwebspend(Decimal("0.02"))
        assert_equal(node.getmempoolentry(spend['txid'])['fee'], Decimal("0.02"))
        peg = node.pegin(5, Decimal("0.03"))
        entry = node.getmempoolentry(peg['txid'])
        ordinary = self.ordinary_fee(node, peg['txid'])
        assert ordinary > 0
        assert_equal(entry['fee'], ordinary + Decimal("0.03"))
        # and a block pays its miner each fee once
        node.generate(1)
        assert_equal(node.getrawmempool(), [])
        empty = node.getblock(node.generate(1)[0])
        spend = node.mwebspend(Decimal("0.02"))
        peg = node.pegin(5, Decimal("0.03"))
        fees = sum(node.getmempoolentry(t)['fee'] for t in (spend['txid'], peg['txid']))
        paid = node.getblock(node.generate(1)[0])
        assert_equal(node.getrawmempool(), [])
        reward = lambda b: sum(o['value'] for o in node.getrawtransaction(b['tx'][0], True)['vout'])
        assert_equal(reward(paid), reward(empty) + fees)


if __name__ == '__main__':
    MwebMempoolFeesTest().main()
