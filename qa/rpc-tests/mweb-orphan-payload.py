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
#   1. Nothing of it is verified: no reject, and the peer stays.
#   2. It is not kept as an orphan either, since its txid leaves out the extension data and
#      the node would take the right copy for known: the node asks for the transaction when
#      another peer announces it, and nothing happens to the first peer when the parent arrives.
#

import importlib.machinery
import os
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import NodeConn, NetworkThread, NODE_NETWORK, NODE_WITNESS, CInv, msg_inv, mininode_lock, wait_until

HERE = os.path.dirname(os.path.abspath(__file__))
body = importlib.machinery.SourceFileLoader("body", os.path.join(HERE, "mweb-changed-body.py")).load_module()
joined = importlib.machinery.SourceFileLoader("joined", os.path.join(HERE, "mweb-joined-transactions.py")).load_module()

ARGS = ["-blockversion=6", "-fallbackfee=0.001"]

# the node asks with inventory types the test framework does not name
for flags in (0x20000000, 0x40000000, 0x60000000):
    CInv.typemap[flags | 1] = "TX"


class Asked(body.Peer):
    def __init__(self):
        body.Peer.__init__(self)
        self.asked = []

    def on_getdata(self, conn, message):
        self.asked += [inv.hash for inv in message.inv]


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
        peer = Asked()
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

        # 1. the payload is not looked at while an input is missing
        first.send_message(body.Raw(b"tx", orphan))
        assert first.sync_with_ping()
        with mininode_lock:
            assert_equal(first.rejects, [])
        assert_equal(len(node.getpeerinfo()), 2)

        # 2. and the node does not have the transaction: it asks the next peer that announces it
        txid = int(node.decoderawtransaction(bytes_to_hex_str(orphan))["txid"], 16)
        second.send_message(msg_inv([CInv(1, txid)]))
        assert wait_until(lambda: txid in second.asked, timeout=60)
        second.send_message(body.Raw(b"tx", hex_str_to_bytes(parent)))
        assert second.sync_with_ping()
        assert first.sync_with_ping()
        assert_equal(node.getrawmempool(), [parent_id])
        assert_equal(len(node.getpeerinfo()), 2)
        first_conn.disconnect_node()
        second_conn.disconnect_node()


if __name__ == '__main__':
    MwebOrphanPayloadTest().main()
