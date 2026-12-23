#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import ToHex
from test_framework.blocktools import create_block, create_coinbase
from test_framework.script import CScript
import hashlib

RESCUE_HEIGHT = 110
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueCoinbaseTest(BitcoinTestFramework):
    """A key pushed in a coinbase scriptSig is on chain.

    A miner that has learnt a key pushes it in its coinbase, and a node that reads it there
    claims it for itself in a later block. The key was public before that claim, so the claim
    does not count and the owner spends as it always did.
    """

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS, ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        owner, other = self.nodes
        other.generate(10)
        self.sync_all()
        owner.generate(70)
        self.sync_all()

        address = owner.getnewaddress()
        x = hex_str_to_bytes(owner.validateaddress(address)['pubkey'])
        txid = owner.sendtoaddress(address, 1000)
        vout = [o['n'] for o in owner.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        held = {'txid': txid, 'vout': vout}
        owner.lockunspent(False, [held])
        owner.generate(1)
        self.sync_all()

        # a block whose coinbase scriptSig is the height and then the key
        tip = other.getbestblockhash()
        coinbase = create_coinbase(other.getblockcount() + 1)
        coinbase.vin[0].scriptSig = bytes(coinbase.vin[0].scriptSig) + bytes(CScript([x]))
        coinbase.rehash()
        block = create_block(int(tip, 16), coinbase, other.getblock(tip)['time'] + 1)
        block.solve()
        assert_equal(other.submitblock(ToHex(block)), None)
        assert_equal(other.getbestblockhash(), block.hash)
        self.sync_all()
        pushed_at = other.getblockcount()

        # whoever reads it there claims it for an address of its own
        ransom = other.getnewaddress()
        script = hex_str_to_bytes(other.validateaddress(ransom)['scriptPubKey'])
        coin = [u for u in other.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = other.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                         {'data': bytes_to_hex_str(claim(x, script)), other.getnewaddress(): coin['amount'] - 1})
        other.sendrawtransaction(other.signrawtransaction(raw)['hex'])
        other.generate(1)
        self.sync_all()
        print("key pushed in the coinbase at %d, claimed by a node that read it there at %d" % (pushed_at, other.getblockcount()))

        owner.generate(RESCUE_HEIGHT + CLAIM_DEPTH - owner.getblockcount())
        self.sync_all()
        signed = owner.signrawtransaction(owner.createrawtransaction([held], {owner.getnewaddress(): 999}))
        assert signed['complete']
        result = "ACCEPTED"
        try:
            owner.sendrawtransaction(signed['hex'])
        except JSONRPCException as e:
            result = e.error['message']
        print("owner's spend to its own address: %s" % result)
        assert_equal(result, "ACCEPTED")


if __name__ == '__main__':
    PQRescueCoinbaseTest().main()
