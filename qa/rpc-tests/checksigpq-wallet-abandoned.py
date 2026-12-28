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


class CheckSigPQWalletAbandonedTest(BitcoinTestFramework):
    """Payments that are abandoned or conflicted give their change key to the next, so a restored wallet finds its change."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-acceptnonstdtxn=0"], ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def change(self, txid, back):
        tx = self.nodes[1].decoderawtransaction(self.nodes[1].gettransaction(txid)['hex'])
        scripts = [o['scriptPubKey']['hex'] for o in tx['vout'] if back not in o['scriptPubKey'].get('addresses', [])]
        assert_equal(len(scripts), 1)
        return scripts[0], [{'txid': i['txid'], 'vout': i['vout']} for i in tx['vin']]

    def run_test(self):
        payer, wallet = self.nodes
        payer.generate(200)
        self.sync_all()
        back = payer.getnewaddress()
        walletfile = os.path.join(self.options.tmpdir, 'node1', 'regtest', 'wallet.dat')
        stop_node(wallet, 1)
        shutil.copyfile(walletfile, walletfile + '.before')
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)

        address = wallet.getnewpqaddress('slhdsa128s')
        for _ in range(4):
            payer.sendtoaddress(address, 1)
        payer.generate(1)
        self.sync_all()

        # as many payments as -pqlookahead are made and abandoned, and each has the first change key
        first = None
        for _ in range(LOOKAHEAD):
            txid = wallet.sendtoaddress(back, 1.5)
            script, _ = self.change(txid, back)
            first = first or script
            assert_equal(script, first)
            wallet.abandontransaction(txid)

        # one more is conflicted by a block, and the key is still the first
        txid = wallet.sendtoaddress(back, 1.5)
        script, inputs = self.change(txid, back)
        assert_equal(script, first)
        conflict = wallet.signrawtransaction(wallet.createrawtransaction(inputs, {back: 1.9}))
        assert conflict['complete']
        payer.sendrawtransaction(conflict['hex'])
        payer.generate(1)
        self.sync_all()
        assert wallet.gettransaction(txid)['confirmations'] < 0

        # the payment that confirms has it too
        paid = wallet.sendtoaddress(back, 1.5)
        assert_equal(self.change(paid, back)[0], first)
        payer.sendrawtransaction(wallet.gettransaction(paid)['hex'])
        payer.generate(1)
        self.sync_all()
        had = wallet.getbalance()
        assert had > 0
        assert_equal([u['txid'] for u in wallet.listunspent()], [paid])

        # and the wallet file from before finds its change
        stop_node(wallet, 1)
        shutil.copyfile(walletfile + '.before', walletfile)
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS + ['-rescan'])
        assert_equal(wallet.getbalance(), had)
        assert_equal([u['txid'] for u in wallet.listunspent()], [paid])


if __name__ == '__main__':
    CheckSigPQWalletAbandonedTest().main()
