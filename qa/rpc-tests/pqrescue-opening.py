#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import base64
import hashlib
import struct

RESCUE_HEIGHT = 120
CLAIM_DEPTH = 4
WINDOW = 40
# priority space would put a deprioritised transaction in a block anyway
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH,
        "-pqrescuewindow=%d" % WINDOW, "-blockprioritysize=0"]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    """The 80 bytes of doc/pq-rescue.md, for the secret x and a destination scriptPubKey."""
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueOpeningTest(BitcoinTestFramework):
    """Opens a claim with the wallet's message signing, as doc/pq-rescue.md describes, so that an
    earlier claim by someone who knew the key but cannot sign under it stops counting, and moves
    a wrapped key hash under the claim of its key."""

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
        node = self.nodes[0]
        txid = node.sendtoaddress(address, 1000)
        vouts = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [address]]
        assert_equal(len(vouts), 1)
        return {'txid': txid, 'vout': vouts[0]}

    def spend(self, coin, address, amount, prevtxs=None, keys=None):
        raw = self.nodes[0].createrawtransaction([coin], {address: amount})
        signed = self.nodes[0].signrawtransaction(raw, prevtxs, keys) if keys else self.nodes[0].signrawtransaction(raw)
        assert signed['complete']
        return signed['hex']

    def send_data(self, node, data):
        # paid for by an output that pays to a key, which the rule leaves alone
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(data), node.getnewaddress(): coin['amount'] - 1})
        signed = node.signrawtransaction(raw)
        assert signed['complete']
        return node.sendrawtransaction(signed['hex'])

    def mine_claim(self, node, x, address):
        data = claim(x, hex_str_to_bytes(node.validateaddress(address)['scriptPubKey']))
        txid = self.send_data(node, data)
        self.sync_all()
        node.generate(1)
        self.sync_all()
        # the position an opening names
        tx = node.getrawtransaction(txid, 1)
        block = node.getblock(tx['blockhash'])
        vout = [o['n'] for o in tx['vout'] if o['scriptPubKey']['hex'] == '6a4c50' + bytes_to_hex_str(data)]
        assert_equal(len(vout), 1)
        return data, (block['height'], block['tx'].index(txid), vout[0])

    def opening(self, node, address, dest, data, position, foreign=False):
        # an opening is hashed under its own magic, so signmessage does not make one and
        # signpqopening does, for the destination the claim pays
        text = "pq-rescue " + bytes_to_hex_str(data[2:16]) + bytes_to_hex_str(data[16:48])
        assert_equal(len(text), 102)
        signature = node.signpqopening(address, dest, foreign)
        assert not node.verifymessage(address, signature, text)
        sig = base64.b64decode(signature)
        assert_equal(len(sig), 65)
        return b"PR" + struct.pack("<III", *position) + sig

    def run_test(self):
        node0, node1 = self.nodes

        node1.generate(5)
        self.sync_all()
        node0.generate(70)
        self.sync_all()

        # node 0 is the owner and node 1 knows the owner's keys, as an extended public key gives
        # them, but cannot sign under them
        owner = node0.getnewaddress()
        x = hex_str_to_bytes(node0.validateaddress(owner)['pubkey'])
        wrapped_owner = node0.getnewaddress()
        wrapped_key = hex_str_to_bytes(node0.validateaddress(wrapped_owner)['pubkey'])
        # a pay-to-script-hash output of the pay-to-pubkey-hash script, which anyone who has seen
        # the plain address can rebuild
        redeem = node0.validateaddress(wrapped_owner)['scriptPubKey']
        wrapped = node0.decodescript(redeem)['p2sh']
        dest = node0.getnewaddress()
        thief = node1.getnewaddress()

        first, second, third = [self.fund(owner) for _ in range(3)]
        wrapped_coin = self.fund(wrapped)
        node0.generate(1)
        self.sync_all()

        # node 1 claims first: the key, and the redeem script of the wrapped key hash
        self.mine_claim(node1, x, thief)
        self.mine_claim(node1, hex_str_to_bytes(redeem), thief)
        # the owner claims after, the key and the wrapped key hash's key
        data, position = self.mine_claim(node0, x, dest)
        self.mine_claim(node0, wrapped_key, dest)

        # an opening less than the depth above its claim is relayed and mined, and opens nothing
        assert node0.getblockcount() - position[0] < CLAIM_DEPTH
        self.send_data(node0, self.opening(node0, owner, dest, data, position))
        self.sync_all()
        node1.generate(CLAIM_DEPTH)
        self.sync_all()

        # node 1 cannot make one: what it signs recovers another key, and the opening is nothing
        assert_raises_jsonrpc(-4, "Private key not available", node1.signpqopening, owner, dest, True)
        forged = self.opening(node1, node1.getnewaddress(), dest, data, position, True)
        self.send_data(node1, forged)
        self.sync_all()
        node1.generate(1)
        self.sync_all()

        # the owner's opening, relayed and mined below the height, counts from it
        # the owner's wallet does not open a claim that pays someone else unless told to
        assert_raises_jsonrpc(-4, "The destination is not this wallet's", node0.signpqopening, owner, thief)
        txid = self.send_data(node0, self.opening(node0, owner, dest, data, position))
        self.sync_all()
        assert txid in node1.getrawmempool()
        node1.generate(1)
        self.sync_all()
        opened = node0.getblockcount()
        assert opened < RESCUE_HEIGHT and opened + WINDOW > RESCUE_HEIGHT
        node1.generate(RESCUE_HEIGHT - 1 - opened)
        self.sync_all()

        # from the height node 1's claim holds until the window ends
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(first, dest, 999))
        to_thief = node0.sendrawtransaction(self.spend(first, thief, 999))
        sync_mempools(self.nodes)
        for node in self.nodes:
            node.prioritisetransaction(to_thief, -1e15, -2 * 10**8)
        node1.generate(opened + WINDOW - 2 - node1.getblockcount())
        self.sync_all()
        for node in self.nodes:
            assert to_thief in node.getrawmempool()

        # and the block that ends it leaves each mempool without the spend to the first claim
        node1.generate(1)
        self.sync_all()
        assert_equal(node0.getblockcount() + 1, opened + WINDOW)
        for node in self.nodes:
            assert to_thief not in node.getrawmempool()
            node.getblocktemplate()
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(second, thief, 999))
        txid = node1.sendrawtransaction(self.spend(first, dest, 999))
        sync_mempools(self.nodes)
        node1.generate(1)
        self.sync_all()
        assert_equal(node0.getrawtransaction(txid, 1)['confirmations'], 1)

        # the wrapped key hash is under the claim of its key, which the signer's spend gives
        # before the redeem script, and node 1's claim of the script it rebuilt is nothing
        prevtxs = [{'txid': wrapped_coin['txid'], 'vout': wrapped_coin['vout'],
                    'scriptPubKey': node0.validateaddress(wrapped)['scriptPubKey'], 'redeemScript': redeem}]
        keys = [node0.dumpprivkey(wrapped_owner)]
        spend = self.spend(wrapped_coin, thief, 999, prevtxs, keys)
        script_sig = node0.decoderawtransaction(spend)['vin'][0]['scriptSig']['asm'].split()
        assert_equal(script_sig[-2:], [bytes_to_hex_str(wrapped_key), redeem])
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, spend)
        txid = node1.sendrawtransaction(self.spend(wrapped_coin, dest, 999, prevtxs, keys))
        sync_mempools(self.nodes)
        node1.generate(1)
        self.sync_all()
        assert_equal(node0.getrawtransaction(txid, 1)['confirmations'], 1)

        # the opening is in the index on disk: after a restart the owner's claim still counts
        stop_nodes(self.nodes)
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS, ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        node0, node1 = self.nodes
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(second, thief, 999))
        node1.sendrawtransaction(self.spend(second, dest, 999))
        sync_mempools(self.nodes)
        node1.generate(1)
        self.sync_all()
        assert_equal(node0.getrawmempool(), [])


if __name__ == '__main__':
    PQRescueOpeningTest().main()
