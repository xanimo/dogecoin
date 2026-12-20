#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A peer that relays a spend inside the extension block after a block has confirmed it.
#
# An announcement of a transaction can cross with the block that confirms it. A spend
# inside the extension block has no canonical output, so the node cannot tell from its
# coins that it has been mined, fetches it and finds its input spent. That is no fault of
# the peer. It was scored at 10, and the tenth time the peer was disconnected and, off
# the local network, banned for a day.
#

from binascii import unhexlify
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import (NodeConn, SingleNodeConnCB, NetworkThread,
                                     NODE_NETWORK, NODE_WITNESS, mininode_lock, wait_until)
import time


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


class MwebLateRelayTest(BitcoinTestFramework):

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
        wallet.generate(960)
        wallet.pegin(25)
        wallet.generate(1)
        self.sync_all()

        # a spend inside the extension block, confirmed on both nodes
        spend = wallet.mwebspend()
        raw = unhexlify(wallet.getrawtransaction(spend["txid"]))
        sync_mempools(self.nodes)
        wallet.generate(1)
        self.sync_all()
        assert_equal(node.getrawmempool(), [])
        for n in self.nodes:
            for peer in n.getpeerinfo():
                try:
                    n.disconnectnode(peer["addr"])
                except JSONRPCException:
                    pass
        for _ in range(50):
            if len(node.getpeerinfo()) == 0:
                break
            time.sleep(0.1)
        assert_equal(len(node.getpeerinfo()), 0)

        peer = Peer()
        conn = NodeConn('127.0.0.1', p2p_port(1), node, peer, services=NODE_NETWORK | NODE_WITNESS)
        peer.add_connection(conn)
        NetworkThread().start()
        peer.wait_for_verack()

        # The same spend at each of 12 tips, since a refusal is forgotten when the tip moves.
        for n in range(12):
            peer.send_message(Raw(b"tx", raw))
            wait_until(lambda: len(peer.rejects) > n, timeout=20)
            with mininode_lock:
                assert_equal(peer.rejects[n], b"bad-mweb-missing-input")
            peers = node.getpeerinfo()
            assert_equal(len(peers), 1)
            assert_equal(peers[0]["banscore"], 0)
            node.generate(1)
        assert_equal(node.listbanned(), [])
        print("a confirmed spend relayed at 12 tips: refused each time, the peer still connected at score 0")
        conn.disconnect_node()


if __name__ == '__main__':
    MwebLateRelayTest().main()
