#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Extension data on a transaction whose ordinary inputs are not known yet.
#
# The signatures and range proofs of a transaction's extension data were verified before
# its ordinary inputs were looked up, so an orphan had them verified when it arrived and
# again each time one of its parents did. They are now verified once the inputs are found.
#
# A peg-in is given an input of a transaction the node has not seen and one byte of its
# range proof is changed.
#   1. It is kept as an orphan: no reject, and the peer stays.
#   2. When the parent arrives the orphan is verified and refused, and its peer is dropped.
#

import importlib.machinery
import os
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import NodeConn, NetworkThread, NODE_NETWORK, NODE_WITNESS, mininode_lock, wait_until

HERE = os.path.dirname(os.path.abspath(__file__))
body = importlib.machinery.SourceFileLoader("body", os.path.join(HERE, "mweb-changed-body.py")).load_module()
joined = importlib.machinery.SourceFileLoader("joined", os.path.join(HERE, "mweb-joined-transactions.py")).load_module()

ARGS = ["-blockversion=6", "-fallbackfee=0.001"]


def on_parent(pegin, parent, damage):
    """The peg-in with one input, output 0 of parent, and optionally a damaged range proof."""
    r = joined.Reader(hex_str_to_bytes(pegin))
    version = r.take(4)
    assert_equal(r.take(2), b'\x00\x08')
    for _ in range(r.size()):
        r.take(36)
        r.var()
        r.take(4)
    start = r.p
    for _ in range(r.size()):
        r.take(8)
        r.var()
    outputs = r.b[start:r.p]
    rest = bytearray(r.b[r.p:])
    if damage:
        # 1 flag, two offsets, no inputs, one output: its proof ends 64 bytes before its end
        o = 1 + 64 + 1 + 1
        out = joined.Reader(bytes(rest[o:]))
        raw, _ = joined.read_output(out)
        rest[o + len(raw) - 64 - 20] ^= 1
    vin = b'\x01' + hex_str_to_bytes(parent)[::-1] + b'\x00' * 4 + b'\x00' + b'\xff' * 4
    return version + b'\x00\x08' + vin + outputs + bytes(rest)


class MwebOrphanPayloadTest(BitcoinTestFramework):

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
        wallet, node = self.nodes
        wallet.generate(965)
        wallet.sendtoaddress(node.getnewaddress(), 10)
        wallet.generate(1)
        self.sync_all()
        for p in wallet.getpeerinfo():
            wallet.disconnectnode(p["addr"])
        for _ in range(50):
            if len(node.getpeerinfo()) == 0:
                break
            time.sleep(0.1)
        assert_equal(len(node.getpeerinfo()), 0)

        # a peg-in the node does not see, and a parent it has not seen yet
        pegin = wallet.getrawtransaction(wallet.pegin(5)["txid"])
        coin = node.listunspent()[0]
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {node.getnewaddress(): 9})
        parent = node.signrawtransaction(raw)["hex"]
        parent_id = node.decoderawtransaction(parent)["txid"]
        orphan = on_parent(pegin, parent_id, True)

        first, first_conn = self.peer()
        second, second_conn = self.peer()
        NetworkThread().start()
        first.wait_for_verack()
        second.wait_for_verack()

        # 1. kept: the payload is not looked at while an input is missing
        first.send_message(body.Raw(b"tx", orphan))
        assert first.sync_with_ping()
        with mininode_lock:
            assert_equal(first.rejects, [])
        assert_equal(len(node.getpeerinfo()), 2)

        # 2. the parent arrives from another peer: the orphan is verified and its peer dropped
        second.send_message(body.Raw(b"tx", hex_str_to_bytes(parent)))
        assert second.sync_with_ping()
        wait_until(lambda: first_conn.state == "closed", timeout=20)
        assert_equal(node.getrawmempool(), [parent_id])
        assert_equal(len(node.getpeerinfo()), 1)
        second_conn.disconnect_node()


if __name__ == '__main__':
    MwebOrphanPayloadTest().main()
