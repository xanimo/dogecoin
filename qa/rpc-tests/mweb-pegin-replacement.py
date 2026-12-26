#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A peg-in replaced in the mempool.
#
# A replacement that pays a higher fee from the same coin carries the kernel and makes
# the output of the peg-in it replaces. The mempool refused it for the kernel, since
# another transaction in it had that kernel, so a peg-in's fee could not be raised and
# bumpfee recorded a transaction that no node took. A transaction that carries the kernel
# and spends another coin is still refused, and an ordinary transaction that replaces a
# peg-in takes the spend of the peg-in's output with it.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from decimal import Decimal
import struct

ARGS = ["-blockversion=6", "-fallbackfee=0.001", "-walletrbf=1", "-mempoolreplacement=1"]


def amount(value):
    return struct.pack('<q', int(value * 100000000)).hex()


class MwebPeginReplacementTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def change(self, node, txid):
        tx = node.getrawtransaction(txid, True)
        outs = [o for o in tx['vout'] if o['scriptPubKey']['type'] != 'mweb_pegin']
        assert_equal(len(outs), 1)
        assert_equal(len(tx['vin']), 1)
        return tx, outs[0]['value']

    def spend_of(self, node, output):
        # the wallet spends its outputs in an order of its own
        for _ in range(8):
            spend = node.mwebspend()
            if spend['spent_output'] == output:
                return spend
        raise AssertionError("no spend of the output")

    def run_test(self):
        node, other = self.nodes
        node.generate(960)
        self.sync_all()

        # the same extension half at a fee one coin higher
        peg = node.pegin(20)
        raw = node.getrawtransaction(peg['txid'])
        tx, value = self.change(node, peg['txid'])
        assert_equal(raw.count(amount(value)), 1)
        fee = node.getmempoolentry(peg['txid'])['fee']
        signed = node.signrawtransaction(raw.replace(amount(value), amount(value - 1)))
        assert signed['complete']
        replacement = node.sendrawtransaction(signed['hex'], True)
        assert replacement != peg['txid']
        sync_mempools(self.nodes)
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [replacement])
        assert_equal(node.getmempoolentry(replacement)['fee'], fee + 1)
        # and the output it makes is the one the first made
        spend = self.spend_of(node, peg['mweb_output_id'])
        assert_equal(node.getmempoolentry(spend['txid'])['depends'], [replacement])
        node.generate(1)
        self.sync_all()
        assert_equal(other.getrawmempool(), [])

        # bumpfee
        peg = node.pegin(20)
        sync_mempools(self.nodes)
        bumped = node.bumpfee(peg['txid'])
        assert_equal(bumped['errors'], [])
        assert bumped['fee'] > bumped['origfee']
        sync_mempools(self.nodes)
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [bumped['txid']])
        node.generate(1)
        self.sync_all()
        assert_equal(node.gettransaction(bumped['txid'])['confirmations'], 1)
        assert node.gettransaction(peg['txid'])['confirmations'] < 0

        # the extension half of a peg-in on another coin is a second transaction with its kernel
        peg = node.pegin(20)
        raw = node.getrawtransaction(peg['txid'])
        tx, value = self.change(node, peg['txid'])
        spent = tx['vin'][0]
        coin = [u for u in node.listunspent() if u['amount'] > 100 and u['txid'] != spent['txid']][0]
        was = bytes.fromhex(spent['txid'])[::-1].hex() + struct.pack('<I', spent['vout']).hex()
        now = bytes.fromhex(coin['txid'])[::-1].hex() + struct.pack('<I', coin['vout']).hex()
        assert_equal(raw.count(was), 1)
        fee = node.gettxout(spent['txid'], spent['vout'], False)['value'] - value - 20
        copy = raw.replace(was, now).replace(amount(value), amount(coin['amount'] - 20 - fee))
        signed = node.signrawtransaction(copy)
        assert signed['complete']
        assert_raises_jsonrpc(-26, "mweb-kernel-conflict", node.sendrawtransaction, signed['hex'], True)
        assert_equal(node.getrawmempool(), [peg['txid']])

        # an ordinary transaction that spends the peg-in's coin at a higher fee replaces it,
        # and the spend of the peg-in's output goes with it
        spend = self.spend_of(node, peg['mweb_output_id'])
        paid = node.gettxout(spent['txid'], spent['vout'], False)['value']
        raw = node.createrawtransaction([{"txid": spent['txid'], "vout": spent['vout'], "sequence": 0xfffffffd}],
                                        {node.getnewaddress(): paid - 2})
        plain = node.sendrawtransaction(node.signrawtransaction(raw)['hex'], True)
        sync_mempools(self.nodes)
        for n in self.nodes:
            pool = n.getrawmempool()
            assert plain in pool
            assert peg['txid'] not in pool and spend['txid'] not in pool
        # the mempool no longer holds the kernel or the output, and takes a peg-in and its spend
        peg = node.pegin(10)
        spend = self.spend_of(node, peg['mweb_output_id'])
        sync_mempools(self.nodes)
        other.generate(1)
        self.sync_all()
        assert_equal(node.getrawmempool(), [])
        self.spend_of(node, spend['new_output'])


if __name__ == '__main__':
    MwebPeginReplacementTest().main()
