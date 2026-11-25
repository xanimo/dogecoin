#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Witness transactions are mined once witnesses are on.
#
# generate, getblocktemplate and createauxblock each told block assembly never
# to take a witness transaction, which was right while nothing could turn
# witnesses on. Past the version 5 latch such a transaction was accepted into
# the mempool and stayed there.
#
# What this checks, each with a spend of a P2SH-P2WPKH output made after the
# latch:
#   1. generate mines it.
#   2. getblocktemplate lists it for a caller that names the segwit rule and
#      not for one that does not.
#   3. createauxblock and submitauxblock mine it.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework import scrypt_auxpow as auxpow


class WitnessMinedTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        # Two nodes so getblocktemplate has a peer.
        self.nodes = start_nodes(2, self.options.tmpdir,
                                 [["-blockversion=6", "-fallbackfee=0.001"]] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def witness_spend(self):
        node = self.nodes[0]
        address = node.addwitnessaddress(node.getnewaddress())
        node.sendtoaddress(address, 10)
        node.generate(1)
        coin = node.listunspent(1, 9999, [address])[0]
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                        {node.getnewaddress(): 9})
        txid = node.sendrawtransaction(node.signrawtransaction(raw)["hex"])
        # It has a witness: the hash that covers one is not the txid.
        assert node.getrawtransaction(txid, True)["hash"] != txid
        assert_equal(node.getrawmempool(), [txid])
        return txid

    def run_test(self):
        node = self.nodes[0]
        node.generate(810)

        # 1. generate
        txid = self.witness_spend()
        node.generate(1)
        assert_equal(node.gettransaction(txid)["confirmations"], 1)

        # 2. getblocktemplate
        txid = self.witness_spend()
        self.sync_all()
        listed = [t["txid"] for t in node.getblocktemplate({"rules": ["segwit"]})["transactions"]]
        assert_equal(listed, [txid])
        assert_equal(node.getblocktemplate()["transactions"], [])

        # 3. createauxblock and submitauxblock
        auxblock = node.createauxblock(node.getnewaddress())
        proof = auxpow.computeAuxpowWithChainId(auxblock["hash"], auxpow.reverseHex(auxblock["target"]), "98", True)
        assert node.submitauxblock(auxblock["hash"], proof)
        assert_equal(node.gettransaction(txid)["confirmations"], 1)
        self.sync_all()


if __name__ == '__main__':
    WitnessMinedTest().main()
