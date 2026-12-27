#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# What the mempool takes an extension transaction's size and fee to be.
#
# Extension weight counts as bytes, 42 for each unit, which is what the relay floor charges
# it, and a transaction's fee is its ordinary fee and the fees of its kernels. A spend
# inside the extension block was 10 bytes, so at the relay floor it outranked every ordinary
# transaction: a block of little room took it first, and a full mempool evicted ordinary
# transactions that paid ten times its rate and then asked that rate of what came after.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from decimal import Decimal

BASE = ["-blockversion=6", "-fallbackfee=0.001", "-limitancestorcount=1000", "-limitdescendantcount=1000"]
# a spend is one output and one kernel, 21 units of weight
SPEND_SIZE = 10 + 42 * 21


class MwebMempoolFeesTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        # the second node makes blocks of 10000 bytes, 4000 of them kept for the coinbase. the
        # first asks of its own blocks what relay asks, so that it takes a spend at the relay floor
        self.nodes = [start_node(0, self.options.tmpdir, BASE + ["-maxmempool=5", "-blockmintxfee=0.001"]),
                      start_node(1, self.options.tmpdir, BASE + ["-blockmaxweight=10000"])]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def ordinary_fee(self, node, txid):
        tx = node.getrawtransaction(txid, True)
        value = sum(node.gettxout(i['txid'], i['vout'], False)['value'] for i in tx['vin'])
        return value - sum(o['value'] for o in tx['vout'])

    def big(self, node, utxo, rate):
        # one coin to 600 outputs, at `rate` a kB
        outs = dict((a, Decimal("1")) for a in self.addrs[:600])
        fee = (Decimal(200 + 34 * 601) / 1000 * rate).quantize(Decimal("0.00000001"))
        outs[self.addrs[600]] = utxo['amount'] - 600 - fee
        raw = node.createrawtransaction([{"txid": utxo['txid'], "vout": utxo['vout']}], outs)
        return node.sendrawtransaction(node.signrawtransaction(raw)['hex'], True)

    def run_test(self):
        node, small = self.nodes
        node.generate(1000)
        for _ in range(16):
            node.pegin(20)
        node.generate(1)
        self.sync_all()

        # the size and the fee of a spend and of a peg-in
        spend = node.mwebspend()
        entry = node.getmempoolentry(spend['txid'])
        assert_equal(entry['size'], SPEND_SIZE)
        assert_equal(entry['fee'], Decimal("0.01"))
        peg = node.pegin(5, Decimal("0.03"))
        entry = node.getmempoolentry(peg['txid'])
        ordinary = self.ordinary_fee(node, peg['txid'])
        assert ordinary > 0
        assert_equal(entry['fee'], ordinary + Decimal("0.03"))
        shorn = node.decoderawtransaction(node.getrawtransaction(peg['txid']))['size']
        assert entry['size'] > SPEND_SIZE and entry['size'] < shorn
        # and a block pays its miner each fee once
        node.generate(1)
        assert_equal(node.getrawmempool(), [])
        empty = node.getblock(node.generate(1)[0])
        spend = node.mwebspend()
        peg = node.pegin(5, Decimal("0.03"))
        fees = sum(node.getmempoolentry(t)['fee'] for t in (spend['txid'], peg['txid']))
        paid = node.getblock(node.generate(1)[0])
        assert_equal(node.getrawmempool(), [])
        reward = lambda b: sum(o['value'] for o in node.getrawtransaction(b['tx'][0], True)['vout'])
        assert_equal(reward(paid), reward(empty) + fees)
        self.sync_all()

        # a block with room for 6000 bytes: an ordinary transaction of about 2900 at 0.05 a kB
        # and five spends at 0.0112. it takes the ordinary one and the two spends that fit
        # after it, where it took four spends and had no room for the ordinary one
        node.settxfee(Decimal("0.05"))
        pays = node.sendmany("", dict((node.getnewaddress(), Decimal("1")) for _ in range(80)))
        node.settxfee(Decimal("0.01"))
        spends = [node.mwebspend()['txid'] for _ in range(5)]
        sync_mempools(self.nodes)
        small.generate(1)
        self.sync_all()
        left = node.getrawmempool()
        assert pays not in left
        assert_equal(len([t for t in spends if t in left]), 3)
        node.generate(1)
        self.sync_all()
        assert_equal(node.getrawmempool(), [])

        # a mempool of 5 MB that ordinary transactions at 0.01 a kB nearly fill, and then
        # spends at a tenth of that. no ordinary transaction is evicted for them, and the
        # rate the mempool asks afterwards is not the ordinary one
        for peer in node.getpeerinfo():
            node.disconnectnode(peer['addr'])
        self.addrs = [node.getnewaddress() for _ in range(601)]
        coins = [u for u in node.listunspent() if u['amount'] > 1000]
        held = []
        while node.getmempoolinfo()['usage'] < 4200000:
            held.append(self.big(node, coins.pop(), Decimal("0.01")))
        sent = 0
        try:
            for _ in range(600):
                node.mwebspend(Decimal("0.001"))
                sent += 1
        except JSONRPCException as e:
            assert "mempool full" in e.error['message'] or "mempool min fee not met" in e.error['message'], e.error['message']
        assert sent > 100
        pool = node.getrawmempool()
        assert_equal([t for t in held if t not in pool], [])
        info = node.getmempoolinfo()
        assert info['usage'] > 4900000
        assert info['mempoolminfee'] < Decimal("0.005")
        last = self.big(node, coins.pop(), Decimal("0.01"))
        pool = node.getrawmempool()
        assert last in pool
        assert_equal([t for t in held if t not in pool], [])


if __name__ == '__main__':
    MwebMempoolFeesTest().main()
