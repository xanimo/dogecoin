#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib

RESCUE_HEIGHT = 100
CLAIM_DEPTH = 6
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueLeakTest(BitcoinTestFramework):
    """A key that leaks while its claim is young, and is pushed on chain, leaves the claim standing.

    The owner's wallet broadcasts its spend before the claim has matured. The node it reaches
    refuses it, has read the key all the same, and pushes the key in an OP_RETURN in its next
    block, with no reorganisation. The output still pays only the claimed destination.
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

    def run_test(self):
        owner, miner = self.nodes
        miner.generate(10)
        self.sync_all()
        owner.generate(RESCUE_HEIGHT - 10)
        self.sync_all()

        address = owner.getnewaddress()
        x = hex_str_to_bytes(owner.validateaddress(address)['pubkey'])
        dest = owner.getnewaddress()
        thief = miner.getnewaddress()
        txid = owner.sendtoaddress(address, 1000)
        vout = [o['n'] for o in owner.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        coin = {'txid': txid, 'vout': vout}
        owner.lockunspent(False, [coin])

        self.data_tx(owner, claim(x, hex_str_to_bytes(owner.validateaddress(dest)['scriptPubKey'])))
        owner.generate(1)
        claimed = owner.getblockcount()
        self.sync_all()

        # one block on, the wallet sends its spend to the miner's node, which refuses it
        to_dest, to_thief = self.spend(coin, dest), self.spend(coin, thief)
        assert_equal(self.refusal(miner, to_dest), "16: bad-txns-pqrescue-immature")
        leaked = hex_str_to_bytes(miner.decoderawtransaction(to_dest)['vin'][0]['scriptSig']['asm'].split()[-1])
        assert_equal(leaked, x)
        key_txid = self.data_tx(miner, leaked)
        miner.generate(1)
        self.sync_all()
        height = miner.getblock(miner.getrawtransaction(key_txid, 1)['blockhash'])['height']
        print("claim at %d, key in an OP_RETURN at %d, depth %d" % (claimed, height, CLAIM_DEPTH))
        assert height - claimed < CLAIM_DEPTH

        assert_equal(self.refusal(miner, to_thief), "16: bad-txns-pqrescue-immature")
        miner.generate(claimed + CLAIM_DEPTH - 1 - miner.getblockcount())
        self.sync_all()
        assert_equal(self.refusal(miner, to_thief), "16: bad-txns-pqrescue-destination")
        assert_equal(self.refusal(owner, to_dest), "ACCEPTED")
        sync_mempools(self.nodes)
        miner.generate(1)
        self.sync_all()
        assert_equal(miner.getreceivedbyaddress(thief), 0)
        assert_equal(owner.getreceivedbyaddress(dest), 999)


if __name__ == '__main__':
    PQRescueLeakTest().main()
