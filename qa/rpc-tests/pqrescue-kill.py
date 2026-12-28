#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework import util
import hashlib

CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=90", "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueKillTest(BitcoinTestFramework):
    """A node killed after it connects a block starts again with its index.

    The block the index reaches was written as each block connected, and the block's own entry
    in the block index at the next flush. A node killed between the two found the index naming a
    block it did not know and refused to start until its chain state was rebuilt. Here a node is
    killed right after a block with a claim, and again after a block with its coinbase alone,
    and must start, take the chain of a node that was not killed and honour the claim as that
    node does.
    """

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS, ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def send(self, node, raw):
        try:
            node.sendrawtransaction(raw)
        except JSONRPCException as e:
            return e.error['message']
        return "ACCEPTED"

    def kill_and_start(self):
        util.dogecoind_processes[0].kill()
        util.dogecoind_processes[0].wait()
        self.nodes[0] = start_node(0, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        return self.nodes[0]

    def run_test(self):
        owner, other = self.nodes
        owner.generate(100)
        sync_blocks(self.nodes)

        address = owner.getnewaddress()
        x = hex_str_to_bytes(owner.validateaddress(address)['pubkey'])
        txid = owner.sendtoaddress(address, 1000)
        vout = [o['n'] for o in owner.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        held = {'txid': txid, 'vout': vout}
        owner.lockunspent(False, [held])
        dest = owner.getnewaddress()
        owner.generate(1)
        elsewhere = owner.signrawtransaction(owner.createrawtransaction([held], {other.getnewaddress(): 999}))['hex']
        to_dest = owner.signrawtransaction(owner.createrawtransaction([held], {dest: 999}))['hex']
        coin = [u for u in owner.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        script = hex_str_to_bytes(owner.validateaddress(dest)['scriptPubKey'])
        raw = owner.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                         {'data': bytes_to_hex_str(claim(x, script)), owner.getnewaddress(): coin['amount'] - 1})
        signed_claim = owner.signrawtransaction(raw)['hex']
        sync_blocks(self.nodes)

        # a clean stop, so that what the kill loses is the one block
        stop_node(owner, 0)
        self.nodes[0] = owner = start_node(0, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        owner.sendrawtransaction(signed_claim)
        owner.generate(1)
        claim_height = owner.getblockcount()
        sync_blocks(self.nodes)
        owner = self.kill_and_start()
        print("killed after the block with the claim at %d, started again at %d" % (claim_height, owner.getblockcount()))
        sync_blocks(self.nodes)

        owner.generate(1)
        sync_blocks(self.nodes)
        owner = self.kill_and_start()
        print("killed after a block with its coinbase alone, started again at %d" % owner.getblockcount())
        sync_blocks(self.nodes)

        other.generate(claim_height + CLAIM_DEPTH - other.getblockcount())
        sync_blocks(self.nodes)
        for node in self.nodes:
            assert_equal(self.send(node, elsewhere), "16: bad-txns-pqrescue-destination")
        assert_equal(self.send(owner, to_dest), "ACCEPTED")
        sync_mempools(self.nodes)
        other.generate(1)
        sync_blocks(self.nodes)
        assert_equal(owner.getrawmempool(), [])
        print("both refuse the spend to another address and take the one to the claimed destination at %d" % owner.getblockcount())


if __name__ == '__main__':
    PQRescueKillTest().main()
