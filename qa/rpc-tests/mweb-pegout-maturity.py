#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A peg-out is spent only once it is PEGOUT_MATURITY blocks deep.
#
# A peg-out is an output of its block's HogEx, and a block that replaces that one has
# another HogEx with another id. A spend of a peg-out therefore does not survive a
# reorganisation of one block, where a spend of an ordinary output is mined again, so
# like a coinbase output it is spent only once buried. Litecoin has the rule at this
# depth.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, FromHex, ToHex
from test_framework.blocktools import create_block, create_coinbase

MWEB_START_HEIGHT = 100
LOCK_IN = 100
MAJORITY_ENFORCE = 750
PEGOUT_MATURITY = 6


class MwebPegoutMaturityTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 1)

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, [["-blockversion=6", "-fallbackfee=0.001"]])
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(MWEB_START_HEIGHT + MAJORITY_ENFORCE + LOCK_IN + 60)
        assert [f for f in node.getblockchaininfo()["softforks"] if f.get("id") == "mweb"][0]["status"] == "active"
        node.pegin(50)
        node.generate(1)

        # a peg-out to an address of the wallet's, confirmed in a block's HogEx
        addr = node.getnewaddress()
        node.pegout(addr)
        node.generate(1)
        height = node.getblockcount()
        hogex = node.getblock(node.getbestblockhash())["tx"][-1]
        outs = [o for o in node.getrawtransaction(hogex, 1)["vout"] if o["scriptPubKey"].get("addresses") == [addr]]
        assert_equal(len(outs), 1)
        assert outs[0]["n"] > 0
        coin = {"txid": hogex, "vout": outs[0]["n"]}
        signed = node.signrawtransaction(node.createrawtransaction([coin], {node.getnewaddress(): outs[0]["value"] - 1}))
        assert signed["complete"]

        def offered():
            return any(u["txid"] == hogex and u["vout"] == coin["vout"] for u in node.listunspent(1))

        for depth in range(1, PEGOUT_MATURITY):
            assert_equal(node.getblockcount() + 1 - height, depth)
            assert not offered()
            assert_raises_jsonrpc(-26, "bad-txns-premature-spend-of-pegout", node.sendrawtransaction, signed["hex"])
            if depth == 1:
                # and in a block, from a miner that did not ask the mempool
                tip = node.getbestblockhash()
                block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), node.getblock(tip)["time"] + 1)
                block.nVersion = 0x620006
                block.vtx.append(FromHex(CTransaction(), signed["hex"]))
                block.hashMerkleRoot = block.calc_merkle_root()
                block.solve()
                assert_equal(node.submitblock(ToHex(block)), "bad-txns-premature-spend-of-pegout")
                assert_equal(node.getbestblockhash(), tip)
            node.generate(1)
        print("a peg-out at height %d: its spend refused for blocks %d to %d, in the mempool and in a block" % (
            height, height + 1, height + PEGOUT_MATURITY - 1))

        assert_equal(node.getblockcount() + 1 - height, PEGOUT_MATURITY)
        assert offered()
        txid = node.sendrawtransaction(signed["hex"])

        # A reorganisation that leaves the peg-out a block short again takes the spend out of
        # the mempool, where it would fail every template.
        node.invalidateblock(node.getbestblockhash())
        assert_equal(node.getblockcount() + 1 - height, PEGOUT_MATURITY - 1)
        assert txid not in node.getrawmempool()
        assert_raises_jsonrpc(-26, "bad-txns-premature-spend-of-pegout", node.sendrawtransaction, signed["hex"])
        node.generate(1)
        print("a block disconnected: the spend left the mempool, and the next template was built")

        assert_equal(node.sendrawtransaction(signed["hex"]), txid)
        node.generate(1)
        assert_equal(node.getrawtransaction(txid, 1)["confirmations"], 1)
        print("and mined in block %d" % node.getblockcount())


if __name__ == '__main__':
    MwebPegoutMaturityTest().main()
