#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib

RESCUE_HEIGHT = 100
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueReorgMempoolTest(BitcoinTestFramework):
    """The mempool after a reorganisation takes a claim off the chain.

    A spend that a matured claim allowed waits in the mempool while the node moves to a longer
    branch without the claim. The claim's transaction comes back to the mempool and the spend
    has no claim on chain, so it must leave: kept, it is in the next block the node makes, and
    the node refuses its own block.
    """

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS, ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def run_test(self):
        owner, other = self.nodes
        owner.generate(RESCUE_HEIGHT + 5)
        address = owner.getnewaddress()
        x = hex_str_to_bytes(owner.validateaddress(address)['pubkey'])
        txid = owner.sendtoaddress(address, 1000)
        vout = [o['n'] for o in owner.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        held = {'txid': txid, 'vout': vout}
        owner.lockunspent(False, [held])
        owner.generate(1)
        sync_blocks(self.nodes)
        fork = owner.getblockcount()

        # the other node goes on alone
        stop_node(other, 1)
        dest = owner.getnewaddress()
        script = hex_str_to_bytes(owner.validateaddress(dest)['scriptPubKey'])
        coin = [u for u in owner.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = owner.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                         {'data': bytes_to_hex_str(claim(x, script)), owner.getnewaddress(): coin['amount'] - 1})
        claim_txid = owner.sendrawtransaction(owner.signrawtransaction(raw)['hex'])
        owner.generate(CLAIM_DEPTH)
        spend = owner.sendrawtransaction(owner.signrawtransaction(owner.createrawtransaction([held], {dest: 999}))['hex'])
        assert spend in owner.getrawmempool()

        self.nodes[1] = other = start_node(1, self.options.tmpdir, ARGS)
        assert_equal(other.getblockcount(), fork)
        other.generate(CLAIM_DEPTH + 2)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(owner.getbestblockhash(), other.getbestblockhash())

        pool = owner.getrawmempool()
        print("after the reorganisation: the claim is %s the mempool and the spend is %s it" % (
            "in" if claim_txid in pool else "not in", "in" if spend in pool else "not in"))
        assert claim_txid in pool
        assert spend not in pool
        mined = owner.getblock(owner.generate(1)[0])['tx']
        assert claim_txid in mined
        sync_blocks(self.nodes)


if __name__ == '__main__':
    PQRescueReorgMempoolTest().main()
