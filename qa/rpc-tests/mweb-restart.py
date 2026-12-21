#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The extension block state through what a node does to itself.
#
# The state is a database of its own beside the coins, written when a block connects and
# rebuilt from the blocks on disk when it does not end where the chain does. Node 0 is
# taken through an unclean stop with extension blocks the coins database has not been told
# of, a kill with nothing to lose, blocks invalidated and reconsidered with a kill between
# and without, verifychain at level 4, both reindexes, a start at -checklevel=4, a
# reorganisation that swaps two extension blocks for four, and one it is killed before it
# has flushed. After each it has to be on the tip node 1 never left, each node has to take
# a block with a spend the other made, and the wallet's coin has to be the one that spend
# made, on both.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import os, signal, time

MWEB_START_HEIGHT = 100
LOCK_IN = 100
MAJORITY_ENFORCE = 750
ARGS = ["-blockversion=6", "-fallbackfee=0.001", "-acceptnonstdtxn=0"]


class MwebRestartTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS, ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def log(self, n):
        return open(os.path.join(self.options.tmpdir, "node%d" % n, "regtest", "debug.log"), errors="replace").read()

    def kill(self, n):
        # no flush, no shutdown
        dogecoind_processes[n].send_signal(signal.SIGKILL)
        dogecoind_processes[n].wait()
        del dogecoind_processes[n]

    def restart(self, n, extra=[]):
        self.nodes[n] = start_node(n, self.options.tmpdir, ARGS + extra)
        return self.nodes[n]

    def part(self):
        for n in self.nodes:
            n.setnetworkactive(False)
        while any(n.getconnectioncount() for n in self.nodes):
            time.sleep(0.2)
        for n in self.nodes:
            n.setnetworkactive(True)

    def together(self, what):
        # each node mines a block with a spend it made, and the other takes it
        for maker, taker in ((0, 1), (1, 0)):
            a, b = self.nodes[maker], self.nodes[taker]
            sync_blocks(self.nodes)
            sync_mempools(self.nodes)
            spend = a.mwebspend()
            sync_mempools(self.nodes)
            h = a.generate(1)[0]
            sync_blocks(self.nodes)
            assert_equal(b.getbestblockhash(), h)
            assert spend["txid"] not in a.getrawmempool()
            # the wallet's coin is the one that spend made, on both
            assert_equal(b.mwebspend()["spent_output"], spend["new_output"])
            sync_mempools(self.nodes)
            b.generate(1)
            sync_blocks(self.nodes)
        print("%s: both on %s at %d, and each took a spend the other made" % (
            what, self.nodes[0].getbestblockhash()[:16], self.nodes[0].getblockcount()))

    def run_test(self):
        n0, n1 = self.nodes
        n0.generate(MWEB_START_HEIGHT + MAJORITY_ENFORCE + LOCK_IN + 60)
        sync_blocks(self.nodes)
        assert [f for f in n0.getblockchaininfo()["softforks"] if f.get("id") == "mweb"][0]["status"] == "active"
        n0.pegin(25)
        n0.generate(1)
        sync_blocks(self.nodes)
        self.together("start")

        # 1. an unclean stop with extension blocks the coins database has not been told of
        for i in range(3):
            n0.mwebspend()
            n0.generate(1)
        sync_blocks(self.nodes)
        tip = n0.getbestblockhash()
        self.kill(0)
        n0 = self.restart(0)
        after = n0.getblockcount()
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(n0.getbestblockhash(), tip)
        print("killed at %d, restarted at %d. rebuilt from disk: %s" % (
            n1.getblockcount(), after, "MWEB state rebuilt" in self.log(0)))
        self.together("after an unclean stop")

        # 2. the same with nothing lost: a clean stop, then a kill straight after start
        stop_node(n0, 0)
        n0 = self.restart(0)
        self.kill(0)
        n0 = self.restart(0)
        connect_nodes_bi(self.nodes, 0, 1)
        self.together("after a kill with nothing to lose")

        # 3. extension blocks invalidated, a kill, then reconsidered. a clean stop first, so
        # that the blocks are in the index the node comes back with
        sync_blocks(self.nodes)
        stop_node(n0, 0)
        n0 = self.restart(0)
        back = n0.getblockhash(n0.getblockcount() - 3)
        n0.invalidateblock(back)
        assert_equal(n0.getblockcount(), n1.getblockcount() - 4)
        self.kill(0)
        n0 = self.restart(0)
        n0.reconsiderblock(back)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        self.together("after invalidate, kill, reconsider")

        # 4. invalidate and reconsider with no restart between
        back = n0.getblockhash(n0.getblockcount() - 5)
        n0.invalidateblock(back)
        n0.reconsiderblock(back)
        sync_blocks(self.nodes)
        self.together("after invalidate and reconsider")

        # 5. verifychain at level 4 connects blocks again in a view of its own
        assert n0.verifychain(4, 30)
        self.together("after verifychain 4")

        # 6. the two reindexes
        for flag in ("-reindex-chainstate", "-reindex"):
            stop_node(n0, 0)
            n0 = self.restart(0, [flag])
            connect_nodes_bi(self.nodes, 0, 1)
            sync_blocks(self.nodes)
            self.together("after " + flag)

        # 7. a restart with -checklevel=4
        stop_node(n0, 0)
        n0 = self.restart(0, ["-checklevel=4", "-checkblocks=40"])
        connect_nodes_bi(self.nodes, 0, 1)
        self.together("after a start at checklevel 4")

        # 8. a reorganisation that swaps one chain of extension blocks for another
        sync_blocks(self.nodes)
        sync_mempools(self.nodes)
        self.part()
        a = n0.mwebspend()
        n0.generate(1)
        n0.mwebspend()
        n0.generate(1)
        b = n1.mwebspend()
        assert_equal(a["spent_output"], b["spent_output"])
        n1.generate(1)
        for i in range(3):
            n1.mwebspend()
            n1.generate(1)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(n0.getbestblockhash(), n1.getbestblockhash())
        self.together("after a reorganisation of 2 extension blocks for 4")

        # 9. the same, and node 0 is killed before it has flushed the reorganisation
        sync_mempools(self.nodes)
        self.part()
        n0.mwebspend()
        n0.generate(1)
        for i in range(2):
            n1.mwebspend()
            n1.generate(1)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        self.kill(0)
        n0 = self.restart(0)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        self.together("after a reorganisation and a kill")


if __name__ == '__main__':
    MwebRestartTest().main()
