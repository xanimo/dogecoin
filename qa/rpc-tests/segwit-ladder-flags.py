#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The base version is a ladder in its low four bits and flags in its high four.
# A flag is not a rung: blocks that set 0x40 on version 4 do not signal segwit,
# and blocks that set it on version 5 do. The same holds a rung up for MWEB.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

FLAG = 0x40
MAJORITY_ENFORCE = 750
LOCK_IN = 100           # nDeploymentLockIn on regtest

class LadderFlagsTest(BitcoinTestFramework):

    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-blockversion=%d" % (4 | FLAG)], []])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def segwit_active(self):
        try:
            tmpl = self.nodes[0].getblocktemplate({"rules": ["segwit"]})
        except JSONRPCException:
            tmpl = self.nodes[0].getblocktemplate()
        return "weightlimit" in tmpl

    def mweb_active(self):
        # reported for the next block, since a block may leave the extension block out
        forks = self.nodes[0].getblockchaininfo()["softforks"]
        return any(f.get("id") == "mweb" and f.get("status") == "active" for f in forks)

    def run_test(self):
        # a full window of version 4 with the flag
        self.nodes[0].generate(1000)
        self.sync_all()
        assert_equal(self.nodes[0].getblock(self.nodes[0].getbestblockhash())["version"] % 256, 4 | FLAG)
        assert not self.segwit_active()
        assert not self.mweb_active()

        # version 5 with the flag: one short of the threshold, then the threshold
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-blockversion=%d" % (5 | FLAG)])
        connect_nodes_bi(self.nodes, 0, 1)
        self.nodes[0].generate(MAJORITY_ENFORCE - 1 + LOCK_IN)
        self.sync_all()
        assert not self.segwit_active()
        self.nodes[0].generate(1)
        self.sync_all()
        assert_equal(self.nodes[0].getblock(self.nodes[0].getbestblockhash())["version"] % 256, 5 | FLAG)
        assert self.segwit_active()

        # version 6 with the flag, for MWEB
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-blockversion=%d" % (6 | FLAG)])
        connect_nodes_bi(self.nodes, 0, 1)
        self.nodes[0].generate(MAJORITY_ENFORCE - 1 + LOCK_IN)
        self.sync_all()
        assert not self.mweb_active()
        self.nodes[0].generate(2)
        self.sync_all()
        assert self.mweb_active()

if __name__ == '__main__':
    LadderFlagsTest().main()
