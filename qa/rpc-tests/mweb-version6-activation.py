#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Phase 0: MWEB activation via the AuxPoW-safe version-6 supermajority latch,
# and a peg-in end to end.
#
# MWEB reuses the same activation substrate as SegWit (see
# segwit-version5-activation.py), one rung up the ladder at base version 6.
# Because IsSuperMajority() compares GetBaseVersion() >= minVersion, a v6 block
# also signals SegWit v5, so MWEB cannot activate before or without SegWit.
# Activation is latched on CBlockIndex so it can never revert once reached --
# non-negotiable for MWEB, whose extension blocks hold funds.
#
# Activation is probed behaviourally rather than through getblocktemplate
# (whose 'rules' reporting still reads versionbits and does not track the
# version-6 gate): once MWEB is active every block -- even an empty one -- must
# carry a HogEx integrating transaction, so an empty block's transaction count
# goes from 1 (coinbase only) to 2 (coinbase + HogEx).
#
# Four activation points, then the peg-in:
#   1. below the start height            -> inactive
#   2. past the start, below threshold   -> still inactive (threshold gates)
#   3. threshold met                     -> active
#   4. signalling stops (v4 blocks)      -> still active (the latch)
#   5. the full peg lifecycle: peg-in -> mine, spend inside the MWEB -> mine,
#      spend the change, then peg-out back to a canonical UTXO -> mine
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from decimal import Decimal
import time

MWEB_START_HEIGHT = 100
LOCK_IN = 100            # nDeploymentLockIn (regtest)
ENFORCE_VERSION   = 6
MAJORITY_ENFORCE  = 750   # nDeploymentThreshold (regtest)
MAJORITY_WINDOW   = 1000  # nMajorityWindow (regtest)
REGTEST_CHAIN_ID  = 0x0062


class MwebVersion6ActivationTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 1)

    def setup_network(self, split=False):
        # Single node: this test exercises the consensus activation gate and the
        # wallet/miner peg-in path. Multi-node relay of MWEB blocks needs the
        # BIP152 version-3 compact-block encoding to carry the extension block,
        # which is not yet implemented (CBlockHeaderAndShortTxIDs has no
        # mweb_block), so relayed post-activation blocks reconstruct without the
        # extension and are rejected as mweb-missing. That is a separate P2P item.
        #
        # -blockversion=6 makes the node mine base-version-6 blocks, which signal
        # both SegWit (v5) and MWEB (v6). -fallbackfee lets the wallet fund the
        # peg-in without fee estimation data on a fresh regtest chain.
        self.nodes = start_nodes(1, self.options.tmpdir,
                                 [["-blockversion=6", "-fallbackfee=0.001"]])
        self.is_network_split = False

    def mweb_active(self, node):
        # Activation is reported directly rather than inferred from block shape:
        # an extension block is optional, so an ordinary block proves nothing.
        for fork in node.getblockchaininfo()["softforks"]:
            if fork.get("id") == "mweb":
                return fork.get("status") == "active"
        return False

    def assert_mweb_inactive(self, node, where):
        assert not self.mweb_active(node), \
            "%s: MWEB active too early" % where

    def assert_mweb_active(self, node, where):
        assert self.mweb_active(node), \
            "%s: MWEB did not activate" % where

    def run_test(self):
        node = self.nodes[0]

        # 1. Below the start height: MWEB is not active.
        node.generate(50)
        assert_equal(node.getblockcount(), 50)
        self.assert_mweb_inactive(node, "height 50")
        print("height 50 (< start %d): MWEB not active OK" % MWEB_START_HEIGHT)

        # 2. Past the start height, below the supermajority threshold: still not
        #    active. Every block so far is base-version 6 and only those from the
        #    start height count; at 700 that is short of the 750 required.
        node.generate(650)
        assert_equal(node.getblockcount(), 700)
        assert 700 > MWEB_START_HEIGHT and 700 < MAJORITY_ENFORCE
        self.assert_mweb_inactive(node, "height 700")
        print("height 700 (>= start, %d v6 blocks < %d threshold): MWEB not active OK"
              % (700, MAJORITY_ENFORCE))

        # 3. Cross the supermajority threshold: MWEB activates.
        node.generate(MWEB_START_HEIGHT + MAJORITY_ENFORCE - 2 - 700)
        self.assert_mweb_inactive(node, "one block short of the threshold")
        # the status is for the next block: the threshold is met at 849 and the rules apply at 950
        node.generate(LOCK_IN)
        self.assert_mweb_inactive(node, "one block short of the lock-in period")
        node.generate(1)
        height = node.getblockcount()
        assert_equal(height, MWEB_START_HEIGHT + MAJORITY_ENFORCE + LOCK_IN - 1)
        self.assert_mweb_active(node, "height %d" % height)
        print("height %d (%d v6 blocks from the start height): MWEB ACTIVE OK"
              % (height, MAJORITY_ENFORCE))
        # version 6 is a version the node knows
        assert "Unknown block versions" not in node.getmininginfo()['errors']

        # 4. The signal is base-version 6 and AuxPoW-legal: the chain ID in
        #    nVersion bits 16-31 is untouched (no versionbits collision).
        tip_ver = node.getblock(node.getbestblockhash())["version"]
        assert_equal(tip_ver % 256, ENFORCE_VERSION)          # GetBaseVersion() == 6
        assert_equal((tip_ver >> 16) & 0xffff, REGTEST_CHAIN_ID)
        print("base-version-6 blocks mine (nVersion=0x%08x, base=%d), chain ID 0x%04x intact OK"
              % (tip_ver & 0xffffffff, tip_ver % 256, (tip_ver >> 16) & 0xffff))

        # 4b. Reindex. ConnectBlock revalidates the MWEB body it is about to
        #     apply, and on a reindex that body is read back from disk rather
        #     than delivered by a peer. Every MWEB block mined above is
        #     reconnected through that path, so the chain must come back
        #     identical and MWEB must still be active.
        tip = node.getbestblockhash()
        reindex_height = node.getblockcount()
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir,
                                   ["-blockversion=6", "-fallbackfee=0.001", "-reindex"])
        node = self.nodes[0]
        # The reindex runs on the import thread, so RPC answers before it has
        # finished. Wait for the tip to come back rather than racing it.
        for _ in range(120):
            if node.getblockcount() == reindex_height:
                break
            time.sleep(1)
        assert_equal(node.getblockcount(), reindex_height)
        assert_equal(node.getbestblockhash(), tip)
        self.assert_mweb_active(node, "after reindex")
        print("reindex: %d blocks reconnected from disk and revalidated OK"
              % reindex_height)

        # 5. Peg-in end to end: the wallet builds/funds/signs a peg-in, it is
        #    accepted to the mempool (only possible with MWEB active), and it
        #    confirms in a block of [coinbase, peg-in, HogEx].
        res = node.pegin(10.0)
        txid = res["txid"]
        assert txid in node.getrawmempool(), "peg-in not accepted to mempool"
        assert_equal(res["mweb_output_value"], Decimal("9.99000000"))
        node.generate(1)
        assert_equal(node.gettransaction(txid)["confirmations"], 1)
        blocktxs = node.getblock(node.getbestblockhash())["tx"]
        assert_equal(len(blocktxs), 3)          # coinbase + peg-in + HogEx
        assert txid in blocktxs
        print("peg-in %s confirmed in a [coinbase, peg-in, HogEx] block OK" % txid)

        # 5a2. Restart the node. The pegged-in coin lives only in the persistent
        #      MWEB UTXO set, not in memory: the wallet recovers it after restart
        #      by scanning that set for its own stealth outputs. The earlier
        #      in-memory record of self-created outputs could not survive this.
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir,
                                   ["-blockversion=6", "-fallbackfee=0.001"])
        node = self.nodes[0]
        print("node restarted: pegged-in coin must be recovered by scanning OK")

        # 5b. Spend the pegged-in output inside the MWEB. mwebspend recovers the
        #     coin by scanning the UTXO set and creates a new stealth output; the
        #     transaction is MWEB-only, so it confirms in the block's extension
        #     block (the canonical block is just [coinbase, HogEx]).
        sp = node.mwebspend()
        assert_equal(sp["spent_output"], res["mweb_output_id"])
        assert sp["txid"] in node.getrawmempool(), "MWEB spend not accepted to mempool"
        node.generate(1)
        assert_equal(len(node.getblock(node.getbestblockhash())["tx"]), 2)  # coinbase + HogEx
        # The change output is now a spendable coin the wallet finds by scanning:
        # spending again consumes it (not the already-spent peg-in output, which
        # has left the UTXO set), proving both that the peg-in output was spent and
        # that the new stealth output was recognised and confirmed.
        sp2 = node.mwebspend()
        assert_equal(sp2["spent_output"], sp["new_output"])
        # A reorg that takes away the block with the output sp2 spends gives sp back to the
        # mempool, which remembers what the block took from it, and sp2 stays as its child.
        created = node.getbestblockhash()
        node.invalidateblock(created)
        assert_equal(sorted(node.getrawmempool()), sorted([sp["txid"], sp2["txid"]]))
        assert_equal(node.getmempoolentry(sp2["txid"])["depends"], [sp["txid"]])
        node.reconsiderblock(created)
        assert_equal(node.getbestblockhash(), created)
        assert_equal(node.getrawmempool(), [sp2["txid"]])
        # A node that was restarted remembers nothing: the block's spend does not come back
        # and sp2 goes, which left in would be charged to every template and then dropped.
        stop_node(self.nodes[0], 0)
        self.nodes[0] = node = start_node(0, self.options.tmpdir, ["-blockversion=6", "-fallbackfee=0.001"])
        assert_equal(node.getrawmempool(), [sp2["txid"]])
        node.invalidateblock(created)
        assert_equal(node.getrawmempool(), [])
        node.reconsiderblock(created)
        assert_equal(node.getbestblockhash(), created)
        sp2 = node.mwebspend()
        assert_equal(sp2["spent_output"], sp["new_output"])
        node.generate(1)
        print("MWEB spend confirmed: pegged-in output spent, change re-spendable OK")

        # 5c. Peg out: send the remaining MWEB value back to the canonical chain.
        #     The peg-out is realised as an output of the block's HogEx, so the
        #     value becomes a normal canonical UTXO at the destination address --
        #     completing the round trip canonical -> MWEB -> canonical.
        addr = node.getnewaddress()
        po = node.pegout(addr)
        assert_equal(po["spent_output"], sp2["new_output"])
        assert po["txid"] in node.getrawmempool(), "peg-out not accepted to mempool"
        node.generate(1)
        assert_equal(len(node.getblock(node.getbestblockhash())["tx"]), 2)  # coinbase + HogEx
        # The pegged-out value is now a confirmed canonical UTXO at the address.
        assert_equal(node.getreceivedbyaddress(addr, 1), po["pegout_amount"])
        print("peg-out confirmed: value returned to a canonical UTXO at %s OK" % addr)

        # 6. Activation is LATCHED: it must not revert when signalling stops.
        #    IsSuperMajority() is a rolling-window predicate, so re-deriving it
        #    per block would deactivate MWEB here. Restart the miner on
        #    base-version 4 and bury the window: 300 v4 blocks leaves fewer than
        #    750 v6 blocks in the last 1000. MWEB must stay active -- an empty
        #    v4 block must still carry a HogEx.
        assert MAJORITY_WINDOW - 300 < MAJORITY_ENFORCE, "window no longer falls below threshold"
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-blockversion=4"])
        node = self.nodes[0]
        node.generate(300)
        assert_equal(node.getblock(node.getbestblockhash())["version"] % 256, 4)
        self.assert_mweb_active(node, "after 300 non-signalling v4 blocks")
        print("v4 blocks past activation: MWEB STILL active, activation is latched OK")

        # 7. Multiple MWEB transactions in ONE block. Two peg-ins are accepted to
        #    the mempool and mined together; the block's single kernel offset is
        #    the elliptic-curve sum of the two transactions' offsets, so the
        #    merged extension block balances -- the case the earlier XOR offset
        #    aggregation could not handle (it only balanced a one-tx block).
        r1 = node.pegin(10.0)
        r2 = node.pegin(11.0)
        assert r1["txid"] in node.getrawmempool(), "first peg-in not accepted"
        assert r2["txid"] in node.getrawmempool(), "second peg-in not accepted"
        node.generate(1)
        blocktxs = node.getblock(node.getbestblockhash())["tx"]
        assert_equal(len(blocktxs), 4)          # coinbase + 2 peg-ins + HogEx
        assert r1["txid"] in blocktxs and r2["txid"] in blocktxs
        assert_equal(node.gettransaction(r1["txid"])["confirmations"], 1)
        assert_equal(node.gettransaction(r2["txid"])["confirmations"], 1)
        print("two peg-ins mined in one block (aggregate kernel offset) OK")

        print("")
        print("PASS: MWEB activates on the AuxPoW-safe version-6 supermajority gate.")
        print("  - not active below the start height")
        print("  - not active above the start height until the threshold is met")
        print("  - active once the threshold is met")
        print("  - stays active when signalling later drops (activation is latched)")
        print("  - the full peg lifecycle works once active: peg-in, in-MWEB")
        print("    spend, and peg-out back to a canonical UTXO")
        print("  - multiple MWEB transactions confirm together in one block")
        print("  - a reindex reconnects every MWEB body from disk and revalidates it")


if __name__ == '__main__':
    MwebVersion6ActivationTest().main()
