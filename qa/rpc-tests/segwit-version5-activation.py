#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Phase 0: SegWit activation via AuxPoW-safe version-5 supermajority.
#
# Dogecoin cannot use BIP9 versionbits for activation: the AuxPoW chain ID
# occupies nVersion bits 16-31, and freeing it for versionbits requires an
# out-of-band chain-ID relocation hard fork (proven in auxpow-versionbits.py).
# This test exercises the alternative Phase 0 substrate: the BIP34/65
# IsSuperMajority mechanism, which reads GetBaseVersion() = nVersion %
# VERSION_AUXPOW and therefore never touches the AuxPoW chain ID. No
# versionbits, no collision, no hard fork.
#
# SCOPE OF THIS TEST (what is proven here):
#   * IsWitnessEnabled is rewired to a version-5 supermajority gate
#     (nSegwitStartHeight=100, nSegwitEnforceVersion=5, threshold/window
#     reuse nDeploymentThreshold/nMajorityWindow = 750/1000 regtest).
#   * Below the start height, SegWit is NOT active.
#   * Past the start height but below the supermajority threshold, SegWit is
#     STILL not active -- the threshold gates activation, not just the height.
#   * Once the threshold is met, SegWit IS active.
#   * Activation is LATCHED: it survives signalling falling back below the
#     threshold. IsSuperMajority() is a rolling-window predicate, so a gate
#     that re-derives it per block would silently deactivate SegWit; the
#     latch in IsWitnessEnabled() is what makes activation monotonic.
#   * base-version-5 blocks mine and validate as AuxPoW-legal: the chain ID
#     in nVersion bits 16-31 (0x0062 on regtest) is intact and untouched,
#     and v5 blocks are accepted and synced between peers.
#
# HOW ACTIVATION IS PROBED:
#   Via getblocktemplate's sizelimit/weightlimit/sigoplimit, which flow from
#   fPreSegWit = !IsWitnessEnabled() in rpc/mining.cpp and therefore track the
#   version-5 gate directly, and via what the two RPCs report of it: the
#   template's 'rules' name segwit once it is enforced, as '!segwit' for a
#   client that asked for the rule and 'segwit' for one that did not, and
#   getblockchaininfo's softforks give the deployment's status at each stage,
#   with the count the status is read from and, once the threshold is met,
#   the height it was met for and the height the rules apply from.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, FromHex
from test_framework import scrypt_auxpow

SEGWIT_START_HEIGHT = 100
LOCK_IN             = 100   # nDeploymentLockIn (regtest)
ENFORCE_VERSION     = 5
MAJORITY_ENFORCE    = 750   # nDeploymentThreshold (regtest)
MAJORITY_WINDOW     = 1000  # nMajorityWindow (regtest)
REGTEST_CHAIN_ID    = 0x0062

# consensus.h / primitives/transaction.h
MAX_BLOCK_BASE_SIZE       = 1000000
MAX_BLOCK_SERIALIZED_SIZE = 1000000
MAX_BLOCK_WEIGHT          = 1000000
MAX_BLOCK_SIGOPS_COST     = 20000
WITNESS_SCALE_FACTOR      = 1

class Version5SegwitActivationTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        # -blockversion=5 makes node0 mine base-version-5 blocks (the signal).
        # Two nodes so getblocktemplate has a peer (mining.cpp GetNodeCount>0).
        self.nodes = start_nodes(2, self.options.tmpdir,
                                 [["-blockversion=5"], []])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def get_template(self):
        try:
            return self.nodes[0].getblocktemplate({"rules": ["segwit"]})
        except JSONRPCException:
            return self.nodes[0].getblocktemplate()

    def witness_spend(self, node):
        # a P2SH-P2WPKH output and its spend, left in the pool
        address = node.addwitnessaddress(node.getnewaddress())
        txid = node.sendtoaddress(address, 100)
        node.generate(1)
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                if o['scriptPubKey'].get('addresses') == [address]][0]
        raw = node.createrawtransaction([{'txid': txid, 'vout': vout}], {node.getnewaddress(): 99})
        signed = node.signrawtransaction(raw)
        assert signed['complete']
        assert len(FromHex(CTransaction(), signed['hex']).wit.vtxinwit) > 0
        return node.sendrawtransaction(signed['hex'])

    def status(self):
        return [f for f in self.nodes[0].getblockchaininfo()["softforks"] if f["id"] == "segwit"][0]["status"]

    def assert_counted(self, count, met_for=None):
        # what the status is read from, and once the threshold is met where the rules start
        f = [f for f in self.nodes[0].getblockchaininfo()["softforks"] if f["id"] == "segwit"][0]
        assert_equal((f["window"], f["threshold"], f["lock_in"]), (MAJORITY_WINDOW, MAJORITY_ENFORCE, LOCK_IN))
        assert_equal(f["count"], count)
        assert_equal(f.get("locked_in_height"), met_for)
        assert_equal(f.get("active_height"), None if met_for is None else met_for + LOCK_IN)

    def assert_segwit_inactive(self, where):
        # fPreSegWit = !IsWitnessEnabled(): pre-activation the template is
        # advertised with pre-segwit block limits and no weight limit at all.
        tmpl = self.get_template()
        assert "weightlimit" not in tmpl, \
            "%s: weightlimit present, SegWit active too early" % where
        assert_equal(tmpl["sizelimit"], MAX_BLOCK_BASE_SIZE)
        assert_equal(tmpl["sigoplimit"], MAX_BLOCK_SIGOPS_COST // WITNESS_SCALE_FACTOR)
        assert "segwit" not in tmpl["rules"] and "!segwit" not in tmpl["rules"]
        assert "segwit" not in self.nodes[0].getblocktemplate()["rules"]

    def assert_segwit_active(self, where):
        tmpl = self.get_template()
        assert "weightlimit" in tmpl, \
            "%s: no weightlimit, SegWit did not activate" % where
        assert_equal(tmpl["weightlimit"], MAX_BLOCK_WEIGHT)
        assert_equal(tmpl["sizelimit"], MAX_BLOCK_SERIALIZED_SIZE)
        assert_equal(tmpl["sigoplimit"], MAX_BLOCK_SIGOPS_COST)
        assert "!segwit" in tmpl["rules"]
        plain = self.nodes[0].getblocktemplate()["rules"]
        assert "segwit" in plain and "!segwit" not in plain
        assert_equal(self.status(), "active")

    def run_test(self):
        node = self.nodes[0]

        # 1. Below the start height: SegWit is not active.
        node.generate(50)
        self.sync_all()
        assert_equal(node.getblockcount(), 50)
        self.assert_segwit_inactive("height 50")
        assert_equal(self.status(), "defined")
        self.assert_counted(0)
        print("height 50 (< start %d): SegWit not active OK" % SEGWIT_START_HEIGHT)

        # 2. Every block so far is base-version 5 (-blockversion=5), and only
        #    those from the start height count. Block 848 is the 749th of them,
        #    one short of the 750 required, with 849 version 5 blocks in the chain.
        last_short = SEGWIT_START_HEIGHT + MAJORITY_ENFORCE - 2
        node.generate(last_short - 50)
        self.sync_all()
        assert_equal(node.getblockcount(), last_short)
        self.assert_segwit_inactive("height %d" % last_short)
        assert_equal(self.status(), "started")
        self.assert_counted(MAJORITY_ENFORCE - 1)
        print("height %d (%d v5 blocks from the start height < %d threshold): SegWit not active OK"
              % (last_short, MAJORITY_ENFORCE - 1, MAJORITY_ENFORCE))

        # 3. Cross the supermajority threshold: SegWit activates after the
        #    lock-in period and not a block before.
        #    The threshold is met for the block after the 750th, and the rules
        #    apply LOCK_IN blocks above that one.
        met_for = last_short + 2
        node.generate(1)
        assert_equal(self.status(), "locked_in")
        self.assert_counted(MAJORITY_ENFORCE, met_for)
        node.generate(LOCK_IN - 1)
        self.sync_all()
        self.assert_segwit_inactive("height %d" % node.getblockcount())
        assert_equal(self.status(), "locked_in")
        self.assert_counted(MAJORITY_ENFORCE + LOCK_IN - 1, met_for)
        node.generate(1)
        self.sync_all()
        height = node.getblockcount()
        assert_equal(height, last_short + 1 + LOCK_IN)
        assert_equal(height + 1, met_for + LOCK_IN)
        self.assert_segwit_active("height %d" % height)
        self.assert_counted(MAJORITY_ENFORCE + LOCK_IN, met_for)
        print("height %d (%d v5 blocks from the start height): SegWit ACTIVE OK"
              % (height, MAJORITY_ENFORCE))

        # 4. The signal is base-version 5 and AuxPoW-legal.
        tip = node.getbestblockhash()
        tip_ver = node.getblock(tip)["version"]
        assert_equal(tip_ver % 256, ENFORCE_VERSION)   # GetBaseVersion() == 5
        print("height %d: base-version-5 blocks mining (nVersion=0x%08x, base=%d) OK"
              % (height, tip_ver & 0xffffffff, tip_ver % 256))

        # 5. AuxPoW safety: chain ID in nVersion bits 16-31 untouched;
        #    v5 blocks accepted and synced to the peer.
        chain_id = (tip_ver >> 16) & 0xffff
        assert_equal(chain_id, REGTEST_CHAIN_ID)
        assert_equal(self.nodes[1].getblockcount(), height)
        print("AuxPoW untouched: nVersion bits 16-31 = 0x%04x (chain ID intact); "
              "v5 blocks accepted and synced to peer OK" % chain_id)

        # 5b. Version 5 is a version the node knows, and a witness spend is mined:
        #     by generate, in a template for a client that knows the rule and not
        #     in one for a client that does not, and in a block made for a merged miner.
        assert "Unknown block versions" not in node.getmininginfo()['errors']
        spend = self.witness_spend(node)
        with_rule = node.getblocktemplate({'rules': ['segwit']})
        assert spend in [t['txid'] for t in with_rule['transactions']]
        assert 'default_witness_commitment' in with_rule
        assert spend not in [t['txid'] for t in node.getblocktemplate()['transactions']]
        assert spend in node.getblock(node.generate(1)[0])['tx']
        spend = self.witness_spend(node)
        aux = node.createauxblock(node.getnewaddress())
        apow = scrypt_auxpow.computeAuxpowWithChainId(aux['hash'], scrypt_auxpow.reverseHex(aux['target']), "98", True)
        assert node.submitauxblock(aux['hash'], apow)
        assert spend in node.getblock(aux['hash'])['tx']
        self.sync_all()
        height = node.getblockcount()
        print("height %d: no unknown-version warning, witness spends mined OK" % height)

        # 6. Activation is LATCHED: it must not revert when signalling stops.
        #    IsSuperMajority() is a rolling-window predicate, so re-deriving it
        #    per block would deactivate SegWit here. Restart the miner on
        #    base-version 4 and bury the window: 300 v4 blocks leaves 700 v5 in
        #    the last 1000, below the 750 threshold. SegWit must stay active.
        assert MAJORITY_WINDOW - 300 < MAJORITY_ENFORCE, "window no longer falls below threshold"
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-blockversion=4"])
        connect_nodes_bi(self.nodes, 0, 1)
        node = self.nodes[0]
        node.generate(300)
        self.sync_all()
        assert_equal(node.getblockcount(), height + 300)
        assert_equal(node.getblock(node.getbestblockhash())["version"] % 256, 4)
        self.assert_segwit_active("height %d after 300 non-signalling blocks" % (height + 300))
        self.assert_counted(MAJORITY_WINDOW - 300, met_for)
        print("height %d (last 1000 blocks: 700 v5 < %d threshold): SegWit STILL "
              "active, activation is latched OK" % (height + 300, MAJORITY_ENFORCE))

        print("")
        print("PASS: version-5 supermajority is an AuxPoW-safe SegWit enforcement gate.")
        print("  - not active below the start height")
        print("  - not active above the start height until the supermajority")
        print("    threshold is met")
        print("  - active once the threshold is met")
        print("  - stays active when signalling later drops below the")
        print("    threshold (activation is latched, not rolling)")
        print("  - base-version-5 blocks mine and validate")
        print("  - chain ID (nVersion 16-31) untouched: no versionbits, no")
        print("    nVersion collision, no hard fork")
        print("  - getblocktemplate's rules and getblockchaininfo's softforks")
        print("    report the deployment at each stage")

if __name__ == '__main__':
    Version5SegwitActivationTest().main()
