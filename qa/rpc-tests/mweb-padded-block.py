#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A copy of a block with inputs added to its extension block.
#
# The inputs and outputs of an extension block are tied to its header only by the roots,
# which are checked against the state when the block connects. The signatures, range
# proofs and sums were verified before that, when the block was accepted, with cs_main
# held. So a peer could take a block the node did not have yet, add inputs of its own
# making, each signed by the key it names, and have every signature verified before the
# sums refused the copy as a damaged one: 0.77 s for 6123 inputs in 999909 bytes, the
# block's hash not marked, and the same again from the next connection.
#
# The body is now asked whether it is the one the header commits to before any of that
# work is done, which is lookups and hashing. The three inputs added here are signed by
# the keys they name and spend outputs that do not exist.
#
# What this checks:
#   1. The copy is refused where the block connects (bad-mweb-connect) and not by the
#      sums (bad-blk-mweb), by submitblock and from a peer.
#   2. No tip is marked invalid, and the block itself is then taken.
#   3. The refused copies leave nothing in the block file.
#

from binascii import hexlify, unhexlify
import glob
import hashlib
import importlib.machinery
import os
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import NodeConn, NetworkThread, NODE_NETWORK, NODE_WITNESS, mininode_lock, wait_until

body = importlib.machinery.SourceFileLoader(
    "body", os.path.join(os.path.dirname(os.path.abspath(__file__)), "mweb-changed-body.py")).load_module()

# Input(features 0, output ID, commitment, owner key, signature by that key), 163 bytes each
SIGNED_INPUTS = [
(
    "007f04f6ba438e5c6983c7159f626477628f05827722420d176efbb8f005b752e109c4e88781f1fd3b347cd87ff0d741"
    "9fbd6ed32125973f304ee64d494ff646379f03d2d3b416492780ffcdd5d922318259628daef08e9a54d045e42361504a"
    "d6e6f6d8ff1c434258595abc534019914d7de18f519566e0074b3a1ece51f74b12aca4cc1f2de9587ce6622a7c084a85"
    "0ec42da38b173bcdc0d498db9e156b96777391"),
(
    "0068d32d8d1b9ded341ea02eb8412d5b2d92a705055d1520f3b5133bb887b733c309c4e88781f1fd3b347cd87ff0d741"
    "9fbd6ed32125973f304ee64d494ff646379f02fd082ea8bc19a0f36b53aa25880d4ff5c07edb089c3c3e04e4f9084007"
    "1a281409623f0710f850e257745ccf8fdef31d858c996d071ef5d90bad8c805683cf643b24ecd10cf58e271029107729"
    "77aedb01a6f4732c177f795c8249eee4295846"),
(
    "0071acf50fb7d9cc0c9cdf506ed166aaba21ab7faf3a9b7afc451274cebc613c2b09c4e88781f1fd3b347cd87ff0d741"
    "9fbd6ed32125973f304ee64d494ff646379f026132c13cf5a90ae24dd670d9fd74d3f618a0cc2f36d26212e815b346bf"
    "2ee87530d66c183cb0961cdf34cad11c836c1c1421b0b956f1748f940eba771baa35a25bb01c5deb77ba03df66874558"
    "a7971a44d20ff9240673087c26b6a899181e38")]


def with_inputs(raw):
    """The block with the inputs in its extension block, in the order a block asks."""
    b = unhexlify(raw)
    n, o = body.varint(b, 80)
    for _ in range(n):
        o = body.skip_tx(b, o)
    o += body.MWEB_HEADER_SIZE
    assert_equal(b[o], 0)  # the test block's extension block has no inputs of its own
    ins = sorted((unhexlify(i) for i in SIGNED_INPUTS), key=lambda i: hashlib.sha256(hashlib.sha256(i).digest()).digest())
    return hexlify(b[:o] + bytes([len(ins)]) + b''.join(ins) + b[o + 1:]).decode()


class MwebPaddedBlockTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 3)

    def setup_network(self, split=False):
        # The miner; a node given blocks by submitblock; a node sent them by a peer.
        self.nodes = start_nodes(3, self.options.tmpdir, [["-blockversion=6", "-fallbackfee=0.001"]] * 3)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        self.is_network_split = False
        self.sync_all()

    def stored(self, number):
        """The bytes of the block records in a node's block files."""
        total = 0
        for name in glob.glob(os.path.join(self.options.tmpdir, "node%d" % number, "regtest", "blocks", "blk*.dat")):
            with open(name, "rb") as f:
                data = f.read()
            o = 0
            while data[o:o + 4] == b"\xfa\xbf\xb5\xda":
                o += 8 + int.from_bytes(data[o + 4:o + 8], "little")
            total += o
        return total

    def no_invalid_tip(self, node):
        assert_equal([t for t in node.getchaintips() if t["status"] == "invalid"], [])

    def run_test(self):
        miner, by_rpc, by_peer = self.nodes
        miner.generate(960)
        miner.pegin(25)
        miner.generate(1)
        self.sync_all()
        for peer in miner.getpeerinfo():
            miner.disconnectnode(peer["addr"])
        for _ in range(50):
            if len(miner.getpeerinfo()) == 0:
                break
            time.sleep(0.1)
        assert_equal(len(miner.getpeerinfo()), 0)

        miner.pegin(7)
        new = miner.generate(1)[0]
        whole = miner.getblock(new, False)
        padded = with_inputs(whole)

        # by submitblock
        before = self.stored(1)
        assert_equal(by_rpc.submitblock(padded), "bad-mweb-connect")
        self.no_invalid_tip(by_rpc)
        for _ in range(3):
            by_rpc.submitblock(padded)
        by_rpc.submitblock(whole)
        assert_equal(by_rpc.getbestblockhash(), new)
        # the block is written where the first refused copy was
        assert_equal(self.stored(1), before + 8 + len(whole) // 2)

        # from a peer
        peer = body.Peer()
        conn = NodeConn('127.0.0.1', p2p_port(2), by_peer, peer, services=NODE_NETWORK | NODE_WITNESS | body.NODE_MWEB)
        peer.add_connection(conn)
        NetworkThread().start()
        peer.wait_for_verack()
        peer.send_message(body.Raw(b"block", unhexlify(padded)))
        wait_until(lambda: len(peer.rejects) > 0, timeout=20)
        with mininode_lock:
            assert_equal(peer.rejects, [b"bad-mweb-connect"])
        self.no_invalid_tip(by_peer)
        conn.disconnect_node()
        by_peer.submitblock(whole)
        assert_equal(by_peer.getbestblockhash(), new)


if __name__ == '__main__':
    MwebPaddedBlockTest().main()
