#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import os
import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

LOOKAHEAD = 2
SETTLED = 6  # PQ_CHANGE_SETTLED_DEPTH
ARGS = ["-acceptnonstdtxn=0", "-walletbroadcast=0", "-pqlookahead=%d" % LOOKAHEAD]


class CheckSigPQWalletDeepReorgTest(BitcoinTestFramework):
    """Change keys counted as settled and then taken out of the chain for good by a deeper
    reorg put the change of later payments out of a restored wallet's reach."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.locked = []

    def add_options(self, parser):
        parser.add_option("--first", dest="first", default=False, action="store_true",
                          help="the reorg strands the first change key and the file is from after the address")

    def setup_network(self, split=False):
        self.nodes = start_nodes(3, self.options.tmpdir,
                                 [["-acceptnonstdtxn=0"], ARGS, ["-acceptnonstdtxn=0"]])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        self.is_network_split = False

    def only(self, funding):
        """Leave one output of the wallet selectable."""
        wallet = self.nodes[1]
        self.release()
        others = [{'txid': o['txid'], 'vout': o['vout']} for o in wallet.listunspent(0)
                  if not (o['txid'] == funding['txid'] and o['vout'] == funding['vout'])]
        if others:
            wallet.lockunspent(False, others)
            self.locked = others

    def release(self):
        if self.locked:
            self.nodes[1].lockunspent(True, self.locked)
            self.locked = []

    def pay(self, back, funding):
        """One payment that spends the given funding output, and its change script."""
        wallet = self.nodes[1]
        self.only(funding)
        txid = wallet.sendtoaddress(back, 0.3)
        self.release()
        tx = wallet.decoderawtransaction(wallet.gettransaction(txid)['hex'])
        change = [o['scriptPubKey']['hex'] for o in tx['vout']
                  if back not in o['scriptPubKey'].get('addresses', [])]
        assert_equal(len(change), 1)
        return txid, change[0]

    def run_test(self):
        payer, wallet, other = self.nodes
        payer.generate(200)
        self.sync_all()
        back = payer.getnewaddress()
        walletfile = os.path.join(self.options.tmpdir, 'node1', 'regtest', 'wallet.dat')

        # the file a restored wallet comes from, taken before any post-quantum key is given out,
        # or with --first once the address is, so paying it moves no key in the rescan
        if self.options.first:
            address = wallet.getnewpqaddress('slhdsa128s')
        stop_node(wallet, 1)
        shutil.copyfile(walletfile, walletfile + '.before')
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)

        if not self.options.first:
            address = wallet.getnewpqaddress('slhdsa128s')
        funding = []
        for _ in range(6):
            funding.append(payer.sendtoaddress(address, 5))
        payer.generate(1)
        self.sync_all()
        outs = {u['txid']: {'txid': u['txid'], 'vout': u['vout']} for u in wallet.listunspent(0)}
        funding = [outs[t] for t in funding]

        # A: the first change key, settled past the depth the count takes as final, unless
        # --first strands it with the others and no change key is left in the chain
        names, stranded, scripts = ("AB", funding[0:2], []) if self.options.first else ("BC", funding[1:3], [])
        if not self.options.first:
            a, script_a = self.pay(back, funding[0])
            payer.sendrawtransaction(wallet.gettransaction(a)['hex'])
            payer.generate(SETTLED + 1)
            self.sync_all()
            assert_greater_than(wallet.gettransaction(a)['confirmations'], SETTLED)
            scripts.append(script_a)
            print("A: change key paid and %d deep" % wallet.gettransaction(a)['confirmations'])

        # another way to spend what the next two will, signed now and kept for the other branch
        conflicts = []
        for f in stranded:
            self.only(f)
            signed = wallet.signrawtransaction(wallet.createrawtransaction([f], {back: 4.5}))
            assert signed['complete']
            conflicts.append(signed['hex'])
        self.release()

        # the third node stops here, so its chain holds no change key past A
        stop_node(other, 2)
        self.nodes[2] = other = start_node(2, self.options.tmpdir, ["-acceptnonstdtxn=0"])
        fork_height = payer.getblockcount()

        # the next two take the next two keys and settle past the same depth
        settled = []
        for n, f in enumerate(stranded):
            txid, script = self.pay(back, f)
            payer.sendrawtransaction(wallet.gettransaction(txid)['hex'])
            payer.generate(SETTLED + 1)
            sync_blocks(self.nodes[:2])
            assert script not in scripts, "key %d repeated one already paid" % n
            settled.append(txid)
            scripts.append(script)
            print("%s: change key paid and %d deep" % (names[n], wallet.gettransaction(txid)['confirmations']))

        # D is made once the two are counted, so its key is two past the last one the chain keeps
        d, script_d = self.pay(back, funding[3])
        assert script_d not in scripts
        print("D: change key %d past the first, not broadcast" % len(scripts))

        # the other branch spends the two's inputs another way, carries D, and is longer
        for hexstr in conflicts:
            other.sendrawtransaction(hexstr)
        made = payer.getblockcount() - fork_height
        other.generate(made + 1)
        other.sendrawtransaction(wallet.gettransaction(d)['hex'])
        other.generate(1)
        connect_nodes_bi(self.nodes, 0, 2)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.nodes)
        for n, txid in enumerate(settled):
            assert_greater_than(0, wallet.gettransaction(txid)['confirmations'])
            print("%s: out of the chain for good after a reorg of %d blocks" % (names[n], made + 2))
        assert_equal(wallet.gettransaction(d)['confirmations'], 1)
        if not self.options.first:
            assert_greater_than(wallet.gettransaction(a)['confirmations'], SETTLED)
        assert_equal([u['txid'] for u in wallet.listunspent(1) if u['txid'] == d], [d])
        print("the wallet that made D has its change")

        # the file from before, rescanned, derives -pqlookahead keys past each one it finds
        stop_node(wallet, 1)
        shutil.copyfile(walletfile + '.before', walletfile)
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ARGS + ['-rescan'])
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes[:2])
        found = [u['txid'] for u in wallet.listunspent(1) if u['txid'] == d]
        print("the restored wallet finds D's change: %s" % bool(found))
        assert_equal(found, [d])


if __name__ == '__main__':
    CheckSigPQWalletDeepReorgTest().main()
