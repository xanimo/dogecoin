#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import os
import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from decimal import Decimal

SETTLED = 6  # PQ_CHANGE_SETTLED_DEPTH
ARGS = ["-acceptnonstdtxn=0", "-pqlookahead=2", "-pqrescanlookahead=2"]


class CheckSigPQWalletLockedRescanTest(BitcoinTestFramework):
    """An encrypted wallet starts locked and a locked wallet derives no key, so a rescan at
    startup misses payments to keys past those in its file. getwalletinfo says so until a
    rescan runs unlocked, also across a restart."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def add_options(self, parser):
        parser.add_option("--change", dest="change", default=False, action="store_true",
                          help="the missed key is a change key and the address chain moves nothing")

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-acceptnonstdtxn=0"], ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def restart(self, extra=[]):
        stop_node(self.nodes[1], 1)
        self.nodes[1] = start_node(1, self.options.tmpdir, ARGS + extra)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        return self.nodes[1]

    def seen(self, txids):
        """Payments received are seen when the wallet has them, and a payment of 1 it made when its
        change is its own, since a spend is found by its input whether its change is or not."""
        wallet = self.nodes[1]
        if self.options.change:
            return [wallet.gettransaction(t)['amount'] == Decimal('-1') for t in txids]
        have = set(t['txid'] for t in wallet.listtransactions("*", 1000))
        return [t in have for t in txids]

    def warned(self):
        with open(os.path.join(self.options.tmpdir, 'node1', 'regtest', 'debug.log'), encoding='utf-8') as f:
            return f.read().count("payments to later keys may be missed")

    def run_test(self):
        payer, wallet = self.nodes
        payer.generate(101)
        self.sync_all()
        walletfile = os.path.join(self.options.tmpdir, 'node1', 'regtest', 'wallet.dat')

        # an unencrypted wallet rescans with no warning
        address = wallet.getnewpqaddress('slhdsa128s')
        payer.sendtoaddress(address, 1)
        payer.generate(1)
        wallet = self.restart(['-rescan'])
        assert 'pqrescanfrom' not in wallet.getwalletinfo()
        assert_equal(self.warned(), 0)

        wallet.encryptwallet("pass")
        dogecoind_processes[1].wait()
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        wallet.walletpassphrase("pass", 600)
        if self.options.change:
            # the address is given out before the file is taken, so paying it moves nothing
            address = wallet.getnewpqaddress('slhdsa128s')
        wallet = self.restart()
        shutil.copyfile(walletfile, walletfile + '.before')
        wallet.walletpassphrase("pass", 600)

        back = payer.getnewaddress()
        if self.options.change:
            for _ in range(3):
                payer.sendtoaddress(address, 5)
            payer.generate(1)
            sync_blocks(self.nodes)
            # three payments, each settled before the next, take change keys 0, 1 and 2
            paid = []
            for _ in range(3):
                paid.append(wallet.sendtoaddress(back, 1))
                sync_mempools(self.nodes)
                payer.generate(SETTLED)
                sync_blocks(self.nodes)
            wanted = [paid[0], paid[2]]
        else:
            addresses = [wallet.getnewpqaddress('slhdsa128s') for _ in range(3)]
            wanted = []
            for a in (addresses[0], addresses[2]):
                wanted.append(payer.sendtoaddress(a, 5))
                payer.generate(1)
            sync_blocks(self.nodes)
        print("running wallet: %s" % self.seen(wanted))
        assert_equal(self.seen(wanted), [True, True])
        balance = wallet.getbalance()

        # the file from before, rescanned locked at startup
        stop_node(wallet, 1)
        shutil.copyfile(walletfile + '.before', walletfile)
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS + ['-rescan'])
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        print("restored, -rescan locked: %s, pqrescanfrom %s, warnings %d"
              % (self.seen(wanted), wallet.getwalletinfo().get('pqrescanfrom'), self.warned()))
        assert_equal(self.seen(wanted), [True, False])
        assert_equal(wallet.getwalletinfo()['pqrescanfrom'], 0)
        assert_equal(self.warned(), 1)

        # unlocking alone finds nothing more, and the mark survives a restart
        wallet.walletpassphrase("pass", 600)
        assert_equal(self.seen(wanted), [True, False])
        wallet = self.restart()
        assert_equal(wallet.getwalletinfo()['pqrescanfrom'], 0)

        # a locked rescan from a later block keeps the lower start
        wallet.rescan(50)
        assert_equal(wallet.getwalletinfo()['pqrescanfrom'], 0)

        # an unlocked rescan from a later block does not clear it, one from the start does
        wallet.walletpassphrase("pass", 600)
        wallet.rescan(50)
        assert_equal(wallet.getwalletinfo()['pqrescanfrom'], 0)
        wallet.rescan()
        print("rescan unlocked: %s, pqrescanfrom %s" % (self.seen(wanted), wallet.getwalletinfo().get('pqrescanfrom')))
        assert_equal(self.seen(wanted), [True, True])
        assert 'pqrescanfrom' not in wallet.getwalletinfo()
        assert_equal(wallet.getbalance(), balance)
        wallet = self.restart()
        assert 'pqrescanfrom' not in wallet.getwalletinfo()


if __name__ == '__main__':
    CheckSigPQWalletLockedRescanTest().main()
