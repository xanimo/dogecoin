#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Who answers for a copy of a block that is damaged in its extension data.
#
# One peer announces two blocks and sends the second, which is stored and waits for the
# first. The second has a peg-in. Another peer sends a copy of it in which the peg-in
# carries its extension data, as it does in the mempool and not in a block. The txid
# leaves that data out, so the copy has the block's merkle root and is refused as
# unexpected-mweb-data. The node drops the peer that sent the copy and keeps the one that
# sent the block, and then takes the block.
#

import importlib.machinery
import os
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import NodeConn, NetworkThread, NODE_NETWORK, NODE_WITNESS, wait_until

HERE = os.path.dirname(os.path.abspath(__file__))
body = importlib.machinery.SourceFileLoader("body", os.path.join(HERE, "mweb-changed-body.py")).load_module()
joined = importlib.machinery.SourceFileLoader("joined", os.path.join(HERE, "mweb-joined-transactions.py")).load_module()

ARGS = ["-blockversion=6", "-fallbackfee=0.001"]


def as_in_a_block(pegin):
    """The peg-in without its extension data."""
    r = joined.Reader(pegin)
    version = r.take(4)
    assert_equal(r.take(2), b'\x00\x08')
    start = r.p
    for _ in range(r.size()):
        r.take(36)
        r.var()
        r.take(4)
    for _ in range(r.size()):
        r.take(8)
        r.var()
    return version + pegin[start:r.p] + pegin[-4:]


class MwebMutatedBlockSourceTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def peer(self):
        peer = body.Peer()
        conn = NodeConn('127.0.0.1', p2p_port(1), self.nodes[1], peer, services=NODE_NETWORK | NODE_WITNESS | body.NODE_MWEB)
        peer.add_connection(conn)
        return peer, conn

    def run_test(self):
        miner, node = self.nodes
        miner.generate(965)
        self.sync_all()
        for p in miner.getpeerinfo():
            miner.disconnectnode(p["addr"])
        for _ in range(50):
            if len(node.getpeerinfo()) == 0:
                break
            time.sleep(0.1)
        assert_equal(len(node.getpeerinfo()), 0)

        first = miner.generate(1)[0]
        pegin = hex_str_to_bytes(miner.getrawtransaction(miner.pegin(5)["txid"]))
        second = miner.generate(1)[0]
        block = hex_str_to_bytes(miner.getblock(second, False))
        plain = as_in_a_block(pegin)
        assert_equal(block.count(plain), 1)
        copy = block.replace(plain, pegin)

        honest, honest_conn = self.peer()
        other, other_conn = self.peer()
        NetworkThread().start()
        honest.wait_for_verack()
        other.wait_for_verack()

        headers = b'\x02' + b''.join(hex_str_to_bytes(miner.getblockheader(h, False)) + b'\x00' for h in (first, second))
        honest.send_message(body.Raw(b"headers", headers))
        honest.send_message(body.Raw(b"block", block))
        assert honest.sync_with_ping()
        tip = node.getbestblockhash()
        assert tip not in (first, second)

        other.send_message(body.Raw(b"block", copy))
        assert wait_until(lambda: other_conn.state == "closed", timeout=20)
        assert honest.sync_with_ping()
        assert_equal([p['banscore'] for p in node.getpeerinfo()], [0])
        assert_equal(node.getbestblockhash(), tip)

        honest.send_message(body.Raw(b"block", hex_str_to_bytes(miner.getblock(first, False))))
        assert honest.sync_with_ping()
        assert_equal(node.getbestblockhash(), second)
        assert_equal([t for t in node.getchaintips() if t["status"] == "invalid"], [])
        honest_conn.disconnect_node()


if __name__ == '__main__':
    MwebMutatedBlockSourceTest().main()
