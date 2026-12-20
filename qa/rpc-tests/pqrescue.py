#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib
import time

RESCUE_HEIGHT = 100
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    """The 80 bytes of doc/pq-rescue.md, for the secret x and a destination scriptPubKey."""
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueTest(BitcoinTestFramework):
    """Moves pay-to-pubkey-hash outputs under the rescue rule of doc/pq-rescue.md, through two nodes."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS, ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def fund(self, address):
        # an output of 1000 to the address, from node 0
        node = self.nodes[0]
        txid = node.sendtoaddress(address, 1000)
        vouts = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [address]]
        assert_equal(len(vouts), 1)
        return {'txid': txid, 'vout': vouts[0]}

    def spend(self, coin, address, amount):
        # node 0 holds the keys
        raw = self.nodes[0].createrawtransaction([coin], {address: amount})
        signed = self.nodes[0].signrawtransaction(raw)
        assert signed['complete']
        return signed['hex']

    def send_claim(self, node, x, address):
        # paid for by an output that pays to a key, which the rule leaves alone
        script = hex_str_to_bytes(node.validateaddress(address)['scriptPubKey'])
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(claim(x, script)), node.getnewaddress(): coin['amount'] - 1})
        signed = node.signrawtransaction(raw)
        assert signed['complete']
        return node.sendrawtransaction(signed['hex'])

    def run_test(self):
        node0, node1 = self.nodes

        node1.generate(5)
        self.sync_all()
        node0.generate(70)
        self.sync_all()

        owner = node0.getnewaddress()
        x = hex_str_to_bytes(node0.validateaddress(owner)['pubkey'])
        owner2 = node0.getnewaddress()
        x2 = hex_str_to_bytes(node0.validateaddress(owner2)['pubkey'])
        dest = node1.getnewaddress()
        thief = node1.getnewaddress()

        # spent below the height from an address of its own: a key on chain before its claim is under no rule
        before = self.fund(node0.getnewaddress())
        first, second, stale = [self.fund(owner) for _ in range(3)]
        forked = self.fund(owner2)
        node0.generate(1)
        self.sync_all()

        # below the height, an output is spent as it always was
        node0.sendrawtransaction(self.spend(before, thief, 999))
        node0.generate(RESCUE_HEIGHT - 2 - node0.getblockcount())
        self.sync_all()
        assert_equal(node0.getrawmempool(), [])

        # a spend admitted for the block below the height, which that block leaves out
        stop_node(node1, 1)
        txid = node0.sendrawtransaction(self.spend(stale, thief, 999))
        node1 = self.nodes[1] = start_node(1, self.options.tmpdir, ARGS)
        node1.generate(1)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(node0.getblockcount(), RESCUE_HEIGHT - 1)
        assert txid not in node0.getrawmempool()
        node0.getblocktemplate()

        # the next block is at the height
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-noclaim", node.sendrawtransaction, self.spend(first, dest, 999))

        # a claim relays, and counts once it is deep enough on a node that only saw it in a block
        txid = self.send_claim(node0, x, dest)
        sync_mempools(self.nodes)
        node1.generate(1)
        self.sync_all()
        assert_equal(node0.getrawtransaction(txid, 1)['confirmations'], 1)
        # a spend needs its claim twice the depth down
        node1.generate(2 * CLAIM_DEPTH - 2)
        self.sync_all()
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-immature", node.sendrawtransaction, self.spend(first, dest, 999))
        node1.generate(1)
        self.sync_all()

        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(first, thief, 999))
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(first, dest, 998.5))
        txid = node1.sendrawtransaction(self.spend(first, dest, 999))
        sync_mempools(self.nodes)

        # a reorg that takes the claim away takes the rescue spend out of the mempool
        claim_block = node0.getblockhash(node0.getblockcount() - 2 * CLAIM_DEPTH + 1)
        node0.invalidateblock(claim_block)
        assert txid not in node0.getrawmempool()
        node0.getblocktemplate()
        node0.reconsiderblock(claim_block)
        assert_equal(node0.getbestblockhash(), node1.getbestblockhash())

        node1.generate(1)
        self.sync_all()
        assert_equal(node0.getrawtransaction(txid, 1)['confirmations'], 1)

        # the index is on disk: after a restart the claim is still found
        stop_nodes(self.nodes)
        self.nodes = [start_node(i, self.options.tmpdir, ARGS) for i in range(2)]
        node0, node1 = self.nodes
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(second, thief, 999))

        # the nodes are apart. node 0 mines a claim of the second key for the thief
        height = node0.getblockcount()
        self.send_claim(node0, x2, thief)
        node0.generate(1)
        # node 1 mines the owner's a block higher, on a chain with more work
        node1.generate(1)
        self.send_claim(node1, x2, dest)
        node1.generate(1 + 2 * CLAIM_DEPTH)
        assert_equal(node0.getblockcount(), height + 1)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(node0.getbestblockhash(), node1.getbestblockhash())

        # node 0 still has the entry of its abandoned block, at a lower height, and does not read it
        assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node0.sendrawtransaction, self.spend(forked, thief, 999))
        txid = node0.sendrawtransaction(self.spend(forked, dest, 999))
        node0.generate(1)
        sync_blocks(self.nodes)
        assert_equal(node1.getrawtransaction(txid, 1)['confirmations'], 1)

        # a reindex connects the rescue spends again, and rebuilds the index as it goes
        height = node1.getblockcount()
        stop_node(node1, 1)
        node1 = self.nodes[1] = start_node(1, self.options.tmpdir, ARGS + ["-reindex"])
        for _ in range(120):
            if node1.getblockcount() == height:
                break
            time.sleep(0.5)
        assert_equal(node1.getbestblockhash(), node0.getbestblockhash())
        assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node1.sendrawtransaction, self.spend(second, thief, 999))
        txid = node1.sendrawtransaction(self.spend(second, dest, 999))
        node1.generate(1)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(node0.getrawtransaction(txid, 1)['confirmations'], 1)


if __name__ == '__main__':
    PQRescueTest().main()
