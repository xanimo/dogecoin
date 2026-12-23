#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.address import byte_to_base58, key_to_p2pkh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib, time

RESCUE_HEIGHT = 100
N = 6
P = 2**256 - 2**32 - 977
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % N]

def sha256(b):
    return hashlib.sha256(b).digest()

def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)

def uncompressed(key):
    x = int.from_bytes(key[1:], 'big')
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if y & 1 != key[0] & 1:
        y = P - y
    return b"\x04" + key[1:] + y.to_bytes(32, 'big')

def uncompressed_wif(wif):
    n = 0
    for c in wif:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes(38, 'big')
    return byte_to_base58(raw[1:33], raw[0])

class PQRescueOtherFormTest(BitcoinTestFramework):
    """A spend of an output locked to another form of a key leaves a claim of this form standing."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS, ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def data_tx(self, node, data):
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(data), node.getnewaddress(): coin['amount'] - 1})
        return node.sendrawtransaction(node.signrawtransaction(raw)['hex'])

    def spend(self, coin, address):
        raw = self.nodes[0].createrawtransaction([coin], {address: 999})
        signed = self.nodes[0].signrawtransaction(raw)
        assert signed['complete']
        return signed['hex']

    def refusal(self, node, tx):
        try:
            node.sendrawtransaction(tx)
        except JSONRPCException as e:
            return e.error['message']
        return "ACCEPTED"

    def fund(self, address):
        owner = self.nodes[0]
        txid = owner.sendtoaddress(address, 1000)
        vout = [o['n'] for o in owner.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        owner.lockunspent(False, [{'txid': txid, 'vout': vout}])
        return {'txid': txid, 'vout': vout}

    def run_test(self):
        owner, miner = self.nodes
        miner.generate(10)
        self.sync_all()
        owner.generate(RESCUE_HEIGHT - 10)
        self.sync_all()

        address = owner.getnewaddress()
        x = hex_str_to_bytes(owner.validateaddress(address)['pubkey'])
        full = uncompressed(x)
        owner.importprivkey(uncompressed_wif(owner.dumpprivkey(address)), "", False)
        address_full = key_to_p2pkh(full)
        dest = owner.getnewaddress()
        thief = miner.getnewaddress()
        coin, coin_full = self.fund(address), self.fund(address_full)

        self.data_tx(owner, claim(x, hex_str_to_bytes(owner.validateaddress(dest)['scriptPubKey'])))
        owner.generate(1)
        self.sync_all()
        c = owner.getblockcount()
        to_thief = self.spend(coin, thief)

        # the key is pushed in an OP_RETURN, which puts all three of its forms on chain
        self.data_tx(miner, x)
        miner.generate(1)
        self.sync_all()
        assert_equal(self.refusal(miner, to_thief), "16: bad-txns-pqrescue-immature")

        # the uncompressed form has no claim and is on chain, so its output is under no rule
        assert_equal(self.refusal(miner, self.spend(coin_full, thief)), "ACCEPTED")
        miner.generate(1)
        self.sync_all()
        assert miner.getblockcount() - c < N

        # that spend gave the key in another form, and the claim of this one stands
        assert_equal(self.refusal(miner, to_thief), "16: bad-txns-pqrescue-immature")
        miner.generate(c + N - 1 - miner.getblockcount())
        self.sync_all()
        for node in self.nodes:
            assert_equal(self.refusal(node, to_thief), "16: bad-txns-pqrescue-destination")
        assert_equal(self.refusal(miner, self.spend(coin, dest)), "ACCEPTED")


if __name__ == '__main__':
    PQRescueOtherFormTest().main()
