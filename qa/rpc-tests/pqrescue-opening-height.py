#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import base64
import hashlib
import struct

RESCUE_HEIGHT = 125
CLAIM_DEPTH = 4
WINDOW = 12
# priority space would put a deprioritised transaction in a block anyway
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH,
        "-pqrescuewindow=%d" % WINDOW, "-blockprioritysize=0"]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    """The 80 bytes of doc/pq-rescue.md, for the secret x and a destination scriptPubKey."""
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueOpeningHeightTest(BitcoinTestFramework):
    """From the rescue height a signature no longer shows who holds a key, so an opening there is
    nothing: it does not take back a claim pushed aside, and it does not push the owner's aside."""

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

    def refused(self, raw):
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, raw)

    def run_test(self):
        node0, node1 = self.nodes
        node1.generate(10)
        self.sync_all()
        node0.generate(100)
        self.sync_all()

        owner = node0.getnewaddress()
        x = hex_str_to_bytes(node0.validateaddress(owner)['pubkey'])
        owner2 = node0.getnewaddress()
        x2 = hex_str_to_bytes(node0.validateaddress(owner2)['pubkey'])
        dest, dest2 = node0.getnewaddress(), node0.getnewaddress()
        thief, thief2 = node1.getnewaddress(), node1.getnewaddress()
        coin, coin2 = self.fund(owner), self.fund(owner2)
        node0.generate(1)
        self.sync_all()

        # node 1 knows the first key without holding it and claims first, and the owner claims and
        # opens below the height
        first, first_position = self.mine_claim(node1, x, thief)
        data, position = self.mine_claim(node0, x, dest)
        node0.generate(CLAIM_DEPTH)
        self.sync_all()
        self.send_data(node0, self.opening(node0, owner, dest, data, position))
        self.sync_all()
        node0.generate(1)
        self.sync_all()
        opened = node0.getblockcount()

        # the owner claims the second key first and does not open, and node 1 holds that key and
        # claims after
        self.mine_claim(node0, x2, dest2)
        node1.importprivkey(node0.dumpprivkey(owner2), "", False)
        late, late_position = self.mine_claim(node1, x2, thief2)

        node0.generate(RESCUE_HEIGHT - 1 - node0.getblockcount())
        self.sync_all()
        assert opened + WINDOW > RESCUE_HEIGHT
        # the window of the owner's opening ends above the height
        self.refused(self.spend(coin, dest, 999))

        # from the height node 1 has the first private key, which the owner's opening made
        # derivable, and opens the first claim, and opens its claim of the second key
        node1.importprivkey(node0.dumpprivkey(owner), "", False)
        self.send_data(node1, self.opening(node1, owner, thief, first, first_position))
        self.send_data(node1, self.opening(node1, owner2, thief2, late, late_position))
        sync_mempools(self.nodes)
        node0.generate(1)
        self.sync_all()
        assert_equal(node0.getblockcount(), RESCUE_HEIGHT)
        assert_equal(len(node0.getblock(node0.getbestblockhash())['tx']), 3)
        # past the end of both openings' windows, had they counted
        node0.generate(RESCUE_HEIGHT + WINDOW + 1 - node0.getblockcount())
        self.sync_all()

        # neither opening is anything: each key pays its owner and not node 1
        self.refused(self.spend(coin, thief, 999))
        self.refused(self.spend(coin2, thief2, 999))
        txids = [node0.sendrawtransaction(self.spend(coin, dest, 999)),
                 node0.sendrawtransaction(self.spend(coin2, dest2, 999))]
        sync_mempools(self.nodes)
        node1.generate(1)
        self.sync_all()
        for txid in txids:
            assert_equal(node1.getrawtransaction(txid, 1)['confirmations'], 1)


if __name__ == '__main__':
    PQRescueOpeningHeightTest().main()
