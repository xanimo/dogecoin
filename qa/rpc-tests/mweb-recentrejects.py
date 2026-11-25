#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A peg-in sent without its extension data, and the whole one after it.
#
# The txid of a peg-in covers its inputs and outputs and not the extension data
# it is relayed with, so the transaction without that data has the same txid.
# It is refused, as pegin-without-kernel, and the refusal must not be remembered
# under the txid, or the node does not ask for the whole transaction when it is
# announced and anyone who sends the half first keeps the peg-in out. Litecoin
# stopped remembering it in c07d6228c, "net: avoid MWEB recentRejects
# censorship".
#
# What this checks:
#   1. The half alone is refused as pegin-without-kernel.
#   2. Announced by the wallet that made it, the whole transaction then reaches
#      the mempool of the node that was sent the half.
#

from binascii import unhexlify
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import (NodeConn, SingleNodeConnCB, NetworkThread,
                                     NODE_NETWORK, NODE_WITNESS, mininode_lock, wait_until)


def varint(b, o):
    n = b[o]; o += 1
    if n < 0xfd:
        return n, o
    w = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]
    return int.from_bytes(b[o:o + w], 'little'), o + w


def without_extension_data(raw):
    # version, [00 flags], inputs, outputs, [witnesses], [mweb], lock time
    b = unhexlify(raw)
    o = 4
    flags = 0
    if b[o] == 0x00:
        flags = b[o + 1]; o += 2
    assert flags & 8, "the transaction has no extension data to leave off"
    start = o
    nin, o = varint(b, o)
    for _ in range(nin):
        o += 36
        l, o = varint(b, o); o += l + 4
    nout, o = varint(b, o)
    for _ in range(nout):
        o += 8
        l, o = varint(b, o); o += l
    body = b[start:o]
    start = o
    if flags & 1:
        for _ in range(nin):
            n, o = varint(b, o)
            for _ in range(n):
                l, o = varint(b, o); o += l
    wit = b[start:o]
    flags &= ~8
    return b[:4] + (b'\x00' + bytes([flags]) if flags else b'') + body + (wit if flags & 1 else b'') + b[-4:]


class Raw(object):
    def __init__(self, command, payload):
        self.command = command
        self.payload = payload

    def serialize(self):
        return self.payload

    def __repr__(self):
        return "raw %s, %d bytes" % (self.command.decode(), len(self.payload))


class Peer(SingleNodeConnCB):
    def __init__(self):
        SingleNodeConnCB.__init__(self)
        self.rejects = []

    def on_reject(self, conn, message):
        self.rejects.append(message.reason)

    def on_inv(self, conn, message):
        pass


class MwebRecentRejectsTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir,
                                 [["-blockversion=6", "-fallbackfee=0.001"]] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        wallet, node = self.nodes

        wallet.generate(810)
        wallet.pegin(25)
        wallet.generate(1)
        self.sync_all()
        for n in self.nodes:
            for peer in n.getpeerinfo():
                try:
                    n.disconnectnode(peer["addr"])
                except JSONRPCException:
                    pass
        for _ in range(50):
            if all(len(n.getpeerinfo()) == 0 for n in self.nodes):
                break
            time.sleep(0.1)
        assert_equal(len(node.getpeerinfo()), 0)

        made = wallet.pegin(5)
        txid = made["txid"] if isinstance(made, dict) else made
        half = without_extension_data(wallet.getrawtransaction(txid))

        # 1. The half alone.
        peer = Peer()
        conn = NodeConn('127.0.0.1', p2p_port(1), node, peer, services=NODE_NETWORK | NODE_WITNESS)
        peer.add_connection(conn)
        NetworkThread().start()
        peer.wait_for_verack()
        peer.send_message(Raw(b"tx", half))
        wait_until(lambda: len(peer.rejects) > 0, timeout=20)
        with mininode_lock:
            assert_equal(peer.rejects, [b"pegin-without-kernel"])
        assert txid not in node.getrawmempool()
        conn.disconnect_node()

        # 2. The whole transaction, from the wallet.
        connect_nodes_bi(self.nodes, 0, 1)
        assert txid in wallet.resendwallettransactions()
        for _ in range(60):
            if txid in node.getrawmempool():
                break
            time.sleep(0.5)
        assert txid in node.getrawmempool(), "the whole peg-in did not reach the node that was sent the half"


if __name__ == '__main__':
    MwebRecentRejectsTest().main()
