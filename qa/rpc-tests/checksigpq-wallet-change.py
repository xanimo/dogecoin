#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import os
import shutil
import threading
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

LOOKAHEAD = 2
ARGS = ["-acceptnonstdtxn=0", "-rpcthreads=8", "-pqlookahead=%d" % LOOKAHEAD]


class Call(threading.Thread):
    """One RPC on a connection of its own."""

    def __init__(self, node_number, method, *args):
        super().__init__()
        self.rpc = get_rpc_proxy(rpc_url(node_number), node_number, timeout=600)
        self.method, self.args = method, args
        self.result = self.error = None

    def run(self):
        try:
            self.result = getattr(self.rpc, self.method)(*self.args)
        except Exception as e:
            self.error = e


class CheckSigPQWalletChangeTest(BitcoinTestFramework):
    """Payments being signed hold no change key that a restored wallet would not look for, and a refused payment's key goes to the next."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-acceptnonstdtxn=0"], ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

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
        for _ in range(12 * LOOKAHEAD + 2):
            payer.sendtoaddress(address, 1)
        made = payer.generate(1)[0]
        self.sync_all()

        # as many payments as -pqlookahead sign and hold a change key each
        signing = [Call(1, 'sendtoaddress', back, 11) for _ in range(LOOKAHEAD)]
        for call in signing:
            call.start()
            time.sleep(0.5)
        # one more has outputs to spend and no change key
        more = Call(1, 'sendtoaddress', back, 1.5)
        more.start()
        time.sleep(0.5)
        # the block that paid the wallet leaves the chain and those that sign are refused
        wallet.invalidateblock(made)
        for call in signing + [more]:
            call.join()
        for call in signing:
            assert call.result is None and 'changed while the transaction was being signed' in str(call.error), (call.error, call.result)
        assert more.result is None and 'Too many payments are being signed at once' in str(more.error), (more.error, more.result)
        wallet.reconsiderblock(made)
        sync_blocks(self.nodes)

        # the keys they held go to the payments made next
        paid = [wallet.sendtoaddress(back, 1.5), wallet.sendtoaddress(back, 11)]
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()
        change = set(u['txid'] for u in wallet.listunspent() if u['txid'] in paid)
        assert_equal(len(change), 2)
        had = wallet.getbalance()
        assert had > 0

        # and the wallet file from before finds their change
        stop_node(wallet, 1)
        shutil.copyfile(walletfile + '.before', walletfile)
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS + ['-rescan'])
        assert_equal(wallet.getbalance(), had)
        assert_equal(set(u['txid'] for u in wallet.listunspent() if u['txid'] in paid), change)


if __name__ == '__main__':
    CheckSigPQWalletChangeTest().main()
