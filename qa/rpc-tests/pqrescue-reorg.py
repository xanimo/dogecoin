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
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueReorgTest(BitcoinTestFramework):
    """A key put on chain by a reorganisation, at any depth short of the claim, leaves a claim standing.

    Anyone who has learnt x can push it in a script, so only a spend that gives x for an output
    locked to its hash moves a claim, and such a spend is valid only once the claim has matured.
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
        to_dest, to_thief = self.spend(coin, dest), self.spend(coin, thief)

        owner.generate(CLAIM_DEPTH - 2)
        self.sync_all()
        assert_equal(self.refusal(miner, to_dest), "16: bad-txns-pqrescue-immature")
        owner.generate(1)
        self.sync_all()
        tip = owner.getblockcount()
        assert_equal(tip, claimed + CLAIM_DEPTH - 1)
        assert_equal(self.refusal(miner, to_thief), "16: bad-txns-pqrescue-destination")

        # the owner broadcasts, which makes the key public. the miner works alone from here.
        miner.setnetworkactive(False)
        time.sleep(1)
        assert_equal(self.refusal(owner, to_dest), "ACCEPTED")

        # the miner replaces the last blocks, down to the one after the claim, with the key in an
        # OP_RETURN in the first of them
        key_txid = None
        for replaced in [1, CLAIM_DEPTH - 2, CLAIM_DEPTH - 1]:
            miner.invalidateblock(miner.getblockhash(tip - replaced + 1))
            if key_txid is None:
                key_txid = self.data_tx(miner, x)
            assert key_txid in miner.getrawmempool()
            miner.generate(replaced)
            assert_equal(miner.getblockcount(), tip)
            assert_equal(miner.getrawtransaction(key_txid, 1)['confirmations'], replaced)
            assert_equal(miner.getblock(miner.getrawtransaction(key_txid, 1)['blockhash'])['height'], tip - replaced + 1)
            assert_equal(self.refusal(miner, to_thief), "16: bad-txns-pqrescue-destination")

        # and the owner's spend is still good on the miner's chain
        assert_equal(self.refusal(miner, to_dest), "ACCEPTED")


if __name__ == '__main__':
    PQRescueReorgTest().main()
