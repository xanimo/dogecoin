#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

START = 100      # nSegwitStartHeight on regtest
REQUIRED = 750   # nDeploymentThreshold on regtest
LOCK_IN = 100    # nDeploymentLockIn on regtest
EXPIRY = 4000    # nSegwitExpiryHeight on regtest


class SegwitSignallingTest(BitcoinTestFramework):
    """Created blocks signal for SegWit and MWEB from the start height, and stop at the expiry height if it has not locked in."""

    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, 4)

    def setup_network(self, split=False):
        # two chains of two nodes, the first signals and the second does not until late
        self.nodes = start_nodes(4, self.options.tmpdir, [["-signaldeployments=1"], [], [], []])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 2, 3)
        self.is_network_split = True

    def versions(self, node, hashes):
        return set(node.getblock(h)['version'] & 0xff for h in hashes)

    def segwit_active(self, n):
        try:
            tmpl = self.nodes[n].getblocktemplate({"rules": ["segwit"]})
        except JSONRPCException:
            tmpl = self.nodes[n].getblocktemplate()
        return "weightlimit" in tmpl

    def run_test(self):
        node = self.nodes[0]
        assert_equal(self.versions(node, node.generate(START - 1)), set([4]))
        # version 6 to the threshold and through the lock-in period, with nothing set by hand
        assert_equal(self.versions(node, node.generate(REQUIRED)), set([6]))
        assert_equal(self.versions(node, node.generate(LOCK_IN - 1)), set([6]))
        sync_blocks(self.nodes[0:2])
        assert not self.segwit_active(0)
        node.generate(1)
        sync_blocks(self.nodes[0:2])
        assert self.segwit_active(0)
        # MWEB shares the lock-in period, and an empty block carries no extension block
        forks = node.getblockchaininfo()["softforks"]
        assert any(f.get("id") == "mweb" and f.get("status") == "active" for f in forks)
        node.generate(1)
        assert_equal(len(node.getblock(node.getbestblockhash())["tx"]), 1)
        # and after it, since a node without the rules warns on the version
        assert_equal(self.versions(node, node.generate(10)), set([6]))

        # a chain that starts signalling too late to lock in stops at the expiry height
        node = self.nodes[2]
        while node.getblockcount() < EXPIRY - 21:
            node.generate(min(500, EXPIRY - 21 - node.getblockcount()))
        stop_node(self.nodes[2], 2)
        node = self.nodes[2] = start_node(2, self.options.tmpdir, ["-signaldeployments=1"])
        connect_nodes_bi(self.nodes, 2, 3)
        assert_equal(self.versions(node, node.generate(10)), set([6]))
        # SegWit alone
        stop_node(self.nodes[2], 2)
        node = self.nodes[2] = start_node(2, self.options.tmpdir, ["-signaldeployments=1", "-signalmweb=0"])
        connect_nodes_bi(self.nodes, 2, 3)
        assert_equal(self.versions(node, node.generate(10)), set([5]))
        assert_equal(node.getblockcount() + 1, EXPIRY)
        # MWEB expires later, and is not signalled for once SegWit has expired
        stop_node(self.nodes[2], 2)
        node = self.nodes[2] = start_node(2, self.options.tmpdir, ["-signaldeployments=1"])
        connect_nodes_bi(self.nodes, 2, 3)
        assert_equal(self.versions(node, node.generate(10)), set([4]))


if __name__ == '__main__':
    SegwitSignallingTest().main()
