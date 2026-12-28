#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import os
import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

LOOKAHEAD = 2
ARGS = ["-acceptnonstdtxn=0", "-walletbroadcast=0", "-pqlookahead=%d" % LOOKAHEAD]


class CheckSigPQWalletReorgTest(BitcoinTestFramework):
    """A payment whose block leaves the chain for good does not put the change of later payments out of a restored wallet's reach."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self, split=False):
        self.nodes = start_nodes(3, self.options.tmpdir, [["-acceptnonstdtxn=0"], ARGS, ["-acceptnonstdtxn=0"]])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        self.is_network_split = False

    def pay(self, back):
        txid = self.nodes[1].sendtoaddress(back, 0.3)
        tx = self.nodes[1].decoderawtransaction(self.nodes[1].gettransaction(txid)['hex'])
        change = [(n, o['scriptPubKey']['hex']) for n, o in enumerate(tx['vout']) if back not in o['scriptPubKey'].get('addresses', [])]
        assert_equal(len(change), 1)
        return txid, change[0][1], change[0][0], [{'txid': i['txid'], 'vout': i['vout']} for i in tx['vin']]

    def run_test(self):
        payer, wallet, other = self.nodes
        payer.generate(200)
        self.sync_all()
        back = payer.getnewaddress()
        walletfile = os.path.join(self.options.tmpdir, 'node1', 'regtest', 'wallet.dat')
        stop_node(wallet, 1)
        shutil.copyfile(walletfile, walletfile + '.before')
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)

        address = wallet.getnewpqaddress('slhdsa128s')
        for _ in range(8):
            payer.sendtoaddress(address, 1)
        payer.generate(1)
        self.sync_all()

        # the third node leaves and will mine another chain
        stop_node(other, 2)
        self.nodes[2] = other = start_node(2, self.options.tmpdir, ["-acceptnonstdtxn=0"])

        # a payment confirms one block deep, and another way to spend its outputs is signed
        first, script, vout, inputs = self.pay(back)
        conflict = wallet.signrawtransaction(wallet.createrawtransaction(inputs, {back: len(inputs) - 0.1}))
        assert conflict['complete']
        payer.sendrawtransaction(wallet.gettransaction(first)['hex'])
        payer.generate(1)
        sync_blocks(self.nodes[:2])
        assert_equal(wallet.gettransaction(first)['confirmations'], 1)
        wallet.lockunspent(False, [{'txid': first, 'vout': vout}])

        # the two made after it stay within -pqlookahead of the keys paid before it
        _, second, _, _ = self.pay(back)
        last, third, _, _ = self.pay(back)
        assert second != script
        assert_equal(third, second)

        # the other chain spends the first payment's outputs another way and confirms the last
        other.sendrawtransaction(conflict['hex'])
        other.generate(1)
        other.sendrawtransaction(wallet.gettransaction(last)['hex'])
        other.generate(1)
        connect_nodes_bi(self.nodes, 0, 2)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.nodes)
        assert wallet.gettransaction(first)['confirmations'] < 0
        assert_equal(wallet.gettransaction(last)['confirmations'], 1)
        assert_equal([u['txid'] for u in wallet.listunspent(1) if u['txid'] == last], [last])

        # and the wallet file from before finds its change
        stop_node(wallet, 1)
        shutil.copyfile(walletfile + '.before', walletfile)
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS + ['-rescan'])
        assert_equal([u['txid'] for u in wallet.listunspent(1) if u['txid'] == last], [last])


if __name__ == '__main__':
    CheckSigPQWalletReorgTest().main()
