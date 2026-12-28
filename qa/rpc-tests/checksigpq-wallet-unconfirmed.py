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


class CheckSigPQWalletUnconfirmedTest(BitcoinTestFramework):
    """Payments that are not settled in the chain take no change key past the lookahead, so a restored wallet finds the change of whichever confirms."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-acceptnonstdtxn=0"], ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def pay(self, back):
        txid = self.nodes[1].sendtoaddress(back, 0.3)
        tx = self.nodes[1].decoderawtransaction(self.nodes[1].gettransaction(txid)['hex'])
        scripts = [o['scriptPubKey']['hex'] for o in tx['vout'] if back not in o['scriptPubKey'].get('addresses', [])]
        assert_equal(len(scripts), 1)
        return txid, scripts[0]

    def confirm(self, txid):
        self.nodes[0].sendrawtransaction(self.nodes[1].gettransaction(txid)['hex'])
        self.nodes[0].generate(1)
        self.sync_all()
        assert_equal(self.nodes[1].gettransaction(txid)['confirmations'], 1)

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
        for _ in range(14):
            payer.sendtoaddress(address, 1)
        payer.generate(1)
        self.sync_all()

        # payments that are not sent get a key each up to -pqlookahead, and then share the last
        held = [self.pay(back)[1] for _ in range(LOOKAHEAD)]
        assert_equal(len(set(held)), LOOKAHEAD)
        first, script = self.pay(back)
        assert_equal(script, held[-1])

        # one confirms, and while its block may still leave the chain the next shares the key
        self.confirm(first)
        assert_equal(self.pay(back)[1], held[-1])

        # six blocks deep it is settled and the keys after its own are given out
        payer.generate(5)
        self.sync_all()
        more = [self.pay(back)[1] for _ in range(LOOKAHEAD)]
        assert_equal(len(set(held + more)), 2 * LOOKAHEAD)
        second, script = self.pay(back)
        assert_equal(script, more[-1])
        self.confirm(second)
        payer.generate(5)
        self.sync_all()
        paid = [first, second]

        # and the wallet file from before finds the change of both
        stop_node(wallet, 1)
        shutil.copyfile(walletfile + '.before', walletfile)
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS + ['-rescan'])
        assert_equal(len([u for u in wallet.listunspent(1) if u['txid'] in paid]), 2)


if __name__ == '__main__':
    CheckSigPQWalletUnconfirmedTest().main()
