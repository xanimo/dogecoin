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
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH,
        "-pqrescuewindow=%d" % WINDOW, "-blockprioritysize=0"]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueOpeningHarvestTest(BitcoinTestFramework):
    """An opening is a signed message over a text that names the destination, so whoever can get
    the key's holder to sign a text of their choosing opens a claim of their own. Node 1 knows the
    owner's key, as an extended public key gives it, claims it for itself, and has the owner sign
    the text that opens that claim, which is what any service that asks for a signature over a
    string it supplies would obtain."""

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

    def send_data(self, node, data):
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
        tx = node.getrawtransaction(txid, 1)
        block = node.getblock(tx['blockhash'])
        vout = [o['n'] for o in tx['vout'] if o['scriptPubKey']['hex'] == '6a4c50' + bytes_to_hex_str(data)]
        assert_equal(len(vout), 1)
        return data, (block['height'], block['tx'].index(txid), vout[0])

    def opening_text(self, data):
        text = "pq-rescue " + bytes_to_hex_str(data[2:16]) + bytes_to_hex_str(data[16:48])
        assert_equal(len(text), 102)
        return text

    def run_test(self):
        node0, node1 = self.nodes

        node1.generate(5)
        self.sync_all()
        node0.generate(70)
        self.sync_all()

        # node 0 owns the key; node 1 knows it and cannot sign under it
        owner = node0.getnewaddress()
        x = hex_str_to_bytes(node0.validateaddress(owner)['pubkey'])
        thief = node1.getnewaddress()
        coin = self.fund(owner)
        node0.generate(1)
        self.sync_all()

        # node 1 claims the owner's key for itself
        data, position = self.mine_claim(node1, x, thief)
        print("thief's claim of the owner's key is at %s, paying the thief" % (position,))

        text = self.opening_text(data)
        node1.generate(CLAIM_DEPTH)
        self.sync_all()

        # the owner signs the text node 1 supplies, as it would for any service that asks for a
        # signature over a string of the service's choosing. nothing in the text names the signer's
        # own destination: d is the thief's.
        harvested = node0.signmessage(owner, text)
        assert node0.verifymessage(owner, harvested, text)
        print("the owner signed the text that opens the thief's claim")

        good = b"PR" + struct.pack("<III", *position) + base64.b64decode(harvested)
        self.send_data(node1, good)
        self.sync_all()
        node1.generate(1)
        self.sync_all()
        opened_at = node1.getblockcount()

        # the owner answers with a claim of its own, which is later, and opens it
        own_dest = node0.getnewaddress()
        mine_data, mine_position = self.mine_claim(node0, x, own_dest)
        node0.generate(CLAIM_DEPTH)
        self.sync_all()
        # the owner's own opening, made the way an opening is made
        assert_raises_jsonrpc(-4, "The destination is not this wallet's", node0.signpqopening, owner, thief)
        mine_sig = node0.signpqopening(owner, own_dest)
        self.send_data(node0, b"PR" + struct.pack("<III", *mine_position) + base64.b64decode(mine_sig))
        self.sync_all()
        node0.generate(1)
        self.sync_all()
        owner_opened_at = node0.getblockcount()
        assert owner_opened_at < RESCUE_HEIGHT, "the owner must open below the height"
        print("the owner claimed and opened at %d, the thief's opening was at %d"
              % (owner_opened_at, opened_at))

        # run past both windows and the height, so the thief's claim has had every chance to be
        # displaced by the owner's opened one
        while node0.getblockcount() < max(RESCUE_HEIGHT, opened_at + WINDOW, owner_opened_at + WINDOW) + 2:
            node0.generate(10)
            self.sync_all()

        # where the value goes from the height
        print("height %d, thief opened %d, owner opened %d" % (node0.getblockcount(), opened_at, owner_opened_at))
        raw = node0.createrawtransaction([coin], {own_dest: 999})
        signed = node0.signrawtransaction(raw)
        assert signed['complete']
        try:
            node0.sendrawtransaction(signed['hex'])
            to_owner = True
        except JSONRPCException as e:
            to_owner = False
            print("a spend to the owner's own claimed destination: %s" % e.error['message'])
        print("the owner can spend its output to its own destination: %s" % to_owner)
        assert to_owner, "an opening the owner was asked to sign gave the thief the output"


if __name__ == '__main__':
    PQRescueOpeningHarvestTest().main()
