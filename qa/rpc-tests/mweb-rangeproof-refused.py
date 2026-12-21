#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Range proofs that are refused, and the valid one after them.
#
# A range proof names four points by their x coordinates. One that names an x that is on
# no curve point is refused, and the verifier returned from that refusal with a frame
# still on its scratch space. The node kept one scratch space for every range proof, a
# stack with room for five frames, and a valid proof needs four. So two refused proofs,
# each in a transaction from a peer of its own because the peer is disconnected for it,
# and then any valid proof, and the node wrote past the stack and stopped. Nothing else
# about the two transactions had to be valid, and the extension block did not have to be
# active on the node's chain: the proofs of a loose transaction were verified before that
# was asked. Now it is asked first, and where the extension block is not active all three
# are refused for that.
#

from binascii import unhexlify
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import (NodeConn, SingleNodeConnCB, NetworkThread,
                                     NODE_NETWORK, NODE_WITNESS, mininode_lock, wait_until)

P = 2**256 - 2**32 - 977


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


def on_curve(x):
    return x < P and pow((pow(x, 3, P) + 7) % P, (P - 1) // 2, P) == 1


def off_curve(tx, point):
    # the first range proof of the transaction: 675 bytes after their length, which are two
    # scalars, a byte of signs, and the x coordinates of A, S, T1 and T2
    at = tx.index(b"\xfd\xa3\x02") + 3 + 64 + 1 + 32 * point
    x = int.from_bytes(tx[at:at + 32], "big")
    assert on_curve(x)
    while on_curve(x):
        x += 1
    return tx[:at] + x.to_bytes(32, "big") + tx[at + 32:]


class MwebRangeProofRefusedTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        # Two chains to begin with: the extension block is active on the maker's only.
        self.nodes = start_nodes(2, self.options.tmpdir,
                                 [["-blockversion=6", "-fallbackfee=0.001"]] * 2)
        self.is_network_split = True

    def send(self, node, raw, expected):
        peer, conn = self.peers.pop()
        peer.send_message(Raw(b"tx", raw))
        if expected is None:
            return
        wait_until(lambda: len(peer.rejects) > 0, timeout=30)
        with mininode_lock:
            assert_equal(peer.rejects[0], expected)
        # still there to be asked
        node.getblockcount()

    def run_test(self):
        node, maker = self.nodes
        status = lambda n: [f for f in n.getblockchaininfo()["softforks"] if f["id"] == "mweb"][0]["status"]

        node.generate(10)
        maker.generate(960)
        assert_equal(status(node), "defined")
        assert_equal(status(maker), "active")
        maker.pegin(25)
        txid = maker.getrawmempool()[0]
        pegin = unhexlify(maker.getrawtransaction(txid))
        refused = [off_curve(pegin, point) for point in range(4)]

        self.peers = []
        for _ in range(8):
            peer = Peer()
            conn = NodeConn('127.0.0.1', p2p_port(0), node, peer, services=NODE_NETWORK | NODE_WITNESS)
            peer.add_connection(conn)
            self.peers.append((peer, conn))
        connections = [conn for peer, conn in self.peers]
        NetworkThread().start()
        for peer, conn in self.peers:
            peer.wait_for_verack()

        # Where the extension block is not active. One for A and one for T1, which are the
        # two places the verifier returned from, and then the valid one. None is looked at.
        self.send(node, refused[0], b"no-mweb-yet")
        self.send(node, refused[2], b"no-mweb-yet")
        self.send(node, pegin, b"no-mweb-yet")
        assert_equal(node.getrawmempool(), [])
        print("not active: two range proofs that would be refused and a valid one, each no-mweb-yet, and the node is at %d" % node.getblockcount())

        # Where it is: one refused for each of the four points.
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(status(node), "active")
        assert_equal(node.getrawmempool(), [])
        for point in range(4):
            self.send(node, refused[point], b"bad-mweb-txn")
        self.send(node, pegin, None)
        wait_until(lambda: txid in node.getrawmempool(), timeout=30)

        # And a block verifies it again.
        node.generate(1)
        sync_blocks(self.nodes)
        assert_equal(maker.getrawmempool(), [])
        assert "spent_output" in maker.mwebspend()
        print("active: four refused range proofs, the valid one accepted and mined at %d" % node.getblockcount())

        for conn in connections:
            conn.disconnect_node()


if __name__ == '__main__':
    MwebRangeProofRefusedTest().main()
