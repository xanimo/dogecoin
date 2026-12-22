#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A deployment that has not activated by its expiry height no longer can.
# One chain meets the threshold for the last block below the expiry height
# and segwit activates and stays active. The other meets it one block later
# and segwit never activates. The blocks signal at version 6, so the same
# holds for MWEB.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

EXPIRY_HEIGHT = 4000
MAJORITY_ENFORCE = 750
LOCK_IN = 100           # nDeploymentLockIn on regtest

class ActivationExpiryTest(BitcoinTestFramework):

    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, 4)

    def setup_network(self, split=False):
        # two chains of two nodes each, since getblocktemplate needs a peer
        self.nodes = start_nodes(4, self.options.tmpdir, [["-blockversion=4"], [], ["-blockversion=4"], []])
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
        # reported for the next block, since a block may leave the extension block out
        forks = self.nodes[n].getblockchaininfo()["softforks"]
        return any(f.get("id") == "mweb" and f.get("status") == "active" for f in forks)

    def status(self, n):
        return [f for f in self.nodes[n].getblockchaininfo()["softforks"] if f["id"] == "segwit"][0]["status"]

    def signal_from(self, n, height):
        # version 4 up to height, then the threshold of version 6 and no more
        peer = n + 1
        node = self.nodes[n]
        while node.getblockcount() < height:
            node.generate(min(500, height - node.getblockcount()))
        stop_node(self.nodes[n], n)
        self.nodes[n] = start_node(n, self.options.tmpdir, ["-blockversion=6"])
        connect_nodes_bi(self.nodes, n, peer)
        self.nodes[n].generate(MAJORITY_ENFORCE - 1)
        self.one_short = self.status(n)
        self.nodes[n].generate(1)
        sync_blocks([self.nodes[n], self.nodes[peer]])
        tip = self.nodes[n].getblockcount()
        # nothing applies before the lock-in period ends
        assert not self.segwit_active(n)
        self.nodes[n].generate(LOCK_IN)
        sync_blocks([self.nodes[n], self.nodes[peer]])
        return tip

    def run_test(self):
        # the block after the tip is the one the threshold is met for
        tip = self.signal_from(0, EXPIRY_HEIGHT - 2 - MAJORITY_ENFORCE)
        assert_equal(tip + 1, EXPIRY_HEIGHT - 1)
        assert self.segwit_active(0)
        # one block short it could still be met, for the last height below the expiry height
        assert_equal(self.one_short, "started")
        assert_equal(self.status(0), "active")

        tip = self.signal_from(2, EXPIRY_HEIGHT - 1 - MAJORITY_ENFORCE)
        assert_equal(tip + 1, EXPIRY_HEIGHT)
        assert not self.segwit_active(2)
        # one block short here it had already failed: the block that would meet it is the
        # one at the expiry height, and it is not below it
        assert_equal(self.one_short, "failed")
        assert_equal(self.status(2), "failed")

        # past the expiry height the first stays active and the second inactive,
        # with the threshold still met in both windows
        for n in (0, 2):
            self.nodes[n].generate(100)
            sync_blocks([self.nodes[n], self.nodes[n + 1]])
        assert self.segwit_active(0)
        assert not self.segwit_active(2)
        assert_equal((self.status(0), self.status(2)), ("active", "failed"))
        # MWEB expires later and its own threshold is met on both, and it needs SegWit
        assert self.mweb_active(0)
        assert not self.mweb_active(2)

if __name__ == '__main__':
    ActivationExpiryTest().main()
