#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# MWEB has an expiry height of its own. SegWit locks in early on both chains.
# One then meets the MWEB threshold for the last block below the MWEB expiry
# height and MWEB applies after the lock-in period. The other meets it one
# block later and MWEB never applies.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

EXPIRY_HEIGHT = 5000    # nMwebExpiryHeight on regtest
REQUIRED = 750          # nDeploymentThreshold on regtest
LOCK_IN = 100           # nDeploymentLockIn on regtest

class MWEBExpiryTest(BitcoinTestFramework):

    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, 4)

    def setup_network(self, split=False):
        # two chains of two nodes each, since getblocktemplate needs a peer
        self.nodes = start_nodes(4, self.options.tmpdir, [["-blockversion=5"], [], ["-blockversion=5"], []])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 2, 3)
        self.is_network_split = True

    def segwit_active(self, n):
        try:
            tmpl = self.nodes[n].getblocktemplate({"rules": ["segwit"]})
        except JSONRPCException:
            tmpl = self.nodes[n].getblocktemplate()
        return "weightlimit" in tmpl

    def mweb_active(self, n):
        # the status is for the block after the tip
        forks = self.nodes[n].getblockchaininfo()["softforks"]
        return any(f.get("id") == "mweb" and f.get("status") == "active" for f in forks)

    def signal_from(self, n, height):
        # version 5 up to height, then the threshold of version 6 and no more
        peer = n + 1
        node = self.nodes[n]
        while node.getblockcount() < height:
            node.generate(min(500, height - node.getblockcount()))
        sync_blocks([self.nodes[n], self.nodes[peer]])
        assert self.segwit_active(n)
        assert not self.mweb_active(n)
        stop_node(self.nodes[n], n)
        self.nodes[n] = start_node(n, self.options.tmpdir, ["-blockversion=6"])
        connect_nodes_bi(self.nodes, n, peer)
        self.nodes[n].generate(REQUIRED)
        tip = self.nodes[n].getblockcount()
        # nothing applies before the lock-in period ends
        self.nodes[n].generate(LOCK_IN - 1)
        assert not self.mweb_active(n)
        self.nodes[n].generate(1)
        return tip

    def run_test(self):
        # the block after the tip is the one the threshold is met for
        tip = self.signal_from(0, EXPIRY_HEIGHT - 2 - REQUIRED)
        assert_equal(tip + 1, EXPIRY_HEIGHT - 1)
        assert self.mweb_active(0)

        tip = self.signal_from(2, EXPIRY_HEIGHT - 1 - REQUIRED)
        assert_equal(tip + 1, EXPIRY_HEIGHT)
        assert not self.mweb_active(2)

        # the threshold is still met in both windows, and SegWit is active on both
        for n in (0, 2):
            self.nodes[n].generate(100)
            sync_blocks([self.nodes[n], self.nodes[n + 1]])
        assert self.mweb_active(0)
        assert not self.mweb_active(2)
        assert self.segwit_active(0)
        assert self.segwit_active(2)
        # an empty block carries a HogEx on the chain where MWEB applies
        assert_equal(len(self.nodes[0].getblock(self.nodes[0].getbestblockhash())["tx"]), 2)
        assert_equal(len(self.nodes[2].getblock(self.nodes[2].getbestblockhash())["tx"]), 1)

if __name__ == '__main__':
    MWEBExpiryTest().main()
