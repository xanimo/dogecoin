#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A valid block whose extension block has been added to.
#
# Nothing under the block hash says which inputs and outputs the extension block
# has: they are tied to its header by roots that are checked against the state
# when the block connects. So a peer can add to the extension block of a valid
# block and the result passes every check made before the block is stored. What
# is added here is one input and one output that no kernel accounts for: the
# input names an output that does not exist, the output has the commitment of
# the input, and one key is the owner key of the first and the sender key of the
# second, so the pair adds nothing to the kernel sum or to the stealth sum. It
# was made once, with the wallet's own calls, and fits any block; both halves
# were ground until their hashes began with two zero bytes, so that each sorts
# first in its list.
#
# Such a copy does not connect. That must be taken for a damaged copy and not
# for the block, and the copy must not be kept, or the block that has this hash
# is a duplicate of an invalid one from then on. Litecoin has it so:
# mweb-connect-failed is BLOCK_MUTATED there and the stored bytes are erased.
#
# What this checks:
#   1. By submitblock: the changed block gets as far as connecting and is
#      refused there (bad-mweb-connect), no tip is marked invalid, and the
#      miner's block is then accepted.
#   2. Sent by a peer to a node: the same, and the node does not pass the
#      changed block on to its own peer before it has connected it.
#   3. Reconnected to the miner, all three nodes take the chain.
#

from binascii import hexlify, unhexlify
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import (NodeConn, SingleNodeConnCB, NetworkThread,
                                     NODE_NETWORK, NODE_WITNESS, mininode_lock, wait_until)

NODE_MWEB = 1 << 24

# Input(features 0, output ID, commitment to 7, owner key, signature), 163 bytes
PAIR_INPUT = (
    "00e5620400e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e309c4e88781f1fd3b347cd87ff0d741"
    "9fbd6ed32125973f304ee64d494ff646379f0225f0f6f900ae144b17d30a5c3a08e648382c21359d659226cbed204c14"
    "2d5a536fd16f8f59b690882297d36f4443211bcdee7813ec7c43b77743728650a4728586c46058bb06630d8d9c3cb64e"
    "fa6bf7062169f57b3ce9679fd097aca11570e8")

# Output(the same commitment, sender key = that owner key, receiver key, empty
# message, range proof, signature), 842 bytes
PAIR_OUTPUT = (
    "09c4e88781f1fd3b347cd87ff0d7419fbd6ed32125973f304ee64d494ff646379f0225f0f6f900ae144b17d30a5c3a08"
    "e648382c21359d659226cbed204c142d5a5302d1de541fc9f484f8a7183c343b3d2250ba6dd1f46a7a8dc87f01c188da"
    "e8904000fda3029870bd53a535113af8894dc390652308eb2b9551d9108bc5be28376f3a0d98da17921dc03c973294bb"
    "30d9e5085b945e2fec4cde4e761a31604f9266caab35f50875dda858d63a3410312a340711c7f94ac738b76c6c4db7fc"
    "ff5ee1fa3a3c9b8718fbd0b5abf1e0acfab0a5460b7b679b2573696514c7fe4af9735e3e0c4d432a2cdfa90133cb4278"
    "5584ced1df95f32512738ee1a445f2194a5bfaf5fa63dfaf1d4b21eb165d3f9404ae7fae38764c2921f4bb18c6590f98"
    "63396853d1add2dbc4b63517ed6c8384b050ae6df6897de63481f0bb440af5a4a8beda3ba7d5a9f978bce2cb1e4d1012"
    "02cf85b845424059589312418d7dfd0000700c28e0bad0af9b0962f328cf4e553ca79a19eeda02013f7c92e320937589"
    "d3f8aeb45fe6c659c69596e39f91fe4391ec95d08e982ab04f6289e0cb22a59692f1aad44a5235bfe802a82906b53413"
    "86aa363a6e1ed36f356fbe89fc97a44ac580b0a37169bd43830379b6798e68006ee8abf2374bd3ce72119263c2e3bf20"
    "8d1127bed20c4baf7dab8bdfc74bd0a604d8f0c423065fba534c3926407d145e2e1103a2447e61277719de37424f3b46"
    "c8a861ef02893498f051c509264348d88c729c0b29d21fd317724444cba78562bd0edbfffca89aad838a2bbd8f82d4cc"
    "f6f7ba20411402cb16aeeb21a7ecc8bed0f1bde3829df30f9c7284cf59a943da2e2e299221fc2ac4396d70fd97979e16"
    "8695cf44835956b5495e93ad8dcb2199a2bd5df390d170da7996860ed06dbb5d71bd884c43562a129b137a8caac38005"
    "c15cbe017501831289c181a2887af1c00826ba60f67787e0b0ab3d821d7a1c0f9f8b2b2eb73e586e1aed6f763d88170b"
    "779263e8feb52ceda7ba9d76c56022368c8b4cdf45aebcc4a4484655a39fb0209afe15aa02f0f6b7b3412368c839f441"
    "4240f98ded393b232afd789a84138fe2030f93b460cc505bc78b18c64c5dbddf6d1de2fecff10ce3611f605679342d75"
    "9f43e6234e42d9ff88411dbca5fe8419a8575017e922a0586e91")

MWEB_HEADER_SIZE = 4 + 5 * 32 + 8 + 8


def varint(b, o):
    n = b[o]; o += 1
    if n < 0xfd:
        return n, o
    w = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]
    return int.from_bytes(b[o:o + w], 'little'), o + w


def skip_tx(b, o):
    # version, [00 flags], inputs, outputs, [witnesses], [mweb], lock time
    o += 4
    flags = 0
    if b[o] == 0x00:
        flags = b[o + 1]; o += 2
    nin, o = varint(b, o)
    for _ in range(nin):
        o += 36
        l, o = varint(b, o); o += l + 4
    nout, o = varint(b, o)
    for _ in range(nout):
        o += 8
        l, o = varint(b, o); o += l
    if flags & 1:
        for _ in range(nin):
            n, o = varint(b, o)
            for _ in range(n):
                l, o = varint(b, o); o += l
    if flags & 8:
        assert b[o] == 0x00  # a HogEx: the flag, and no mweb transaction
        o += 1
    return o + 4


def with_the_pair(raw):
    """The block with the pair added to its extension block, each half first in its list."""
    b = unhexlify(raw)
    n, o = varint(b, 80)
    for _ in range(n):
        o = skip_tx(b, o)
    o += MWEB_HEADER_SIZE
    assert_equal(b[o], 0)  # the test block's extension block has no inputs of its own
    outputs = b[o + 1]
    assert 0 < outputs < 0xfc
    return hexlify(b[:o] + b'\x01' + unhexlify(PAIR_INPUT)
                   + bytes([outputs + 1]) + unhexlify(PAIR_OUTPUT) + b[o + 2:]).decode()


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

    def on_getdata(self, conn, message):
        pass


class MwebChangedBodyTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 4)

    def setup_network(self, split=False):
        # The miner; a node given blocks by submitblock; a node sent them by a
        # peer; and a node whose only peer is that one.
        self.nodes = start_nodes(4, self.options.tmpdir,
                                 [["-blockversion=6", "-fallbackfee=0.001"]] * 4)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        connect_nodes_bi(self.nodes, 2, 3)
        self.is_network_split = False
        self.sync_all()

    def status_of(self, node, block_hash):
        for tip in node.getchaintips():
            if tip["hash"] == block_hash:
                return tip["status"]
        return None

    def no_invalid_tip(self, node):
        assert_equal([t for t in node.getchaintips() if t["status"] == "invalid"], [])

    def pegin_block(self, miner, amount):
        # A block whose extension block has one output and no inputs.
        miner.pegin(amount)
        block_hash = miner.generate(1)[0]
        return block_hash, miner.getblock(block_hash, False)

    def run_test(self):
        miner, by_rpc, by_peer, behind = self.nodes

        miner.generate(810)
        miner.pegin(25)
        miner.generate(1)
        self.sync_all()
        # Blocks one at a time, so the last node has asked the one before it for
        # compact blocks and would be sent the next block as soon as that node
        # had accepted it.
        for _ in range(3):
            miner.generate(1)
            self.sync_all()

        # The miner alone. The last two nodes stay connected to each other.
        for node in (miner, by_rpc):
            for peer in node.getpeerinfo():
                try:
                    node.disconnectnode(peer["addr"])
                except JSONRPCException:
                    pass
        for _ in range(50):
            if len(miner.getpeerinfo()) == 0 and len(by_rpc.getpeerinfo()) == 0 and len(by_peer.getpeerinfo()) == 2:
                break
            time.sleep(0.1)
        assert_equal(len(miner.getpeerinfo()), 0)
        assert_equal(len(by_peer.getpeerinfo()), 2)

        # 1. By submitblock.
        first, whole = self.pegin_block(miner, 7)
        changed = with_the_pair(whole)
        assert_equal(by_rpc.submitblock(changed), "bad-mweb-connect")
        self.no_invalid_tip(by_rpc)
        assert_equal(self.status_of(by_rpc, first), "headers-only")
        by_rpc.submitblock(whole)
        assert_equal(by_rpc.getbestblockhash(), first)

        # 2. By a peer.
        tip = behind.getbestblockhash()
        peer = Peer()
        conn = NodeConn('127.0.0.1', p2p_port(2), by_peer, peer,
                        services=NODE_NETWORK | NODE_WITNESS | NODE_MWEB)
        peer.add_connection(conn)
        NetworkThread().start()
        peer.wait_for_verack()
        peer.send_message(Raw(b"block", unhexlify(changed)))
        wait_until(lambda: len(peer.rejects) > 0, timeout=20)
        with mininode_lock:
            assert_equal(peer.rejects, [b"bad-mweb-connect"])
        self.no_invalid_tip(by_peer)
        assert_equal(self.status_of(by_peer, first), "headers-only")
        time.sleep(3)
        self.no_invalid_tip(behind)
        assert_equal(self.status_of(behind, first), None)
        assert_equal(behind.getbestblockhash(), tip)
        conn.disconnect_node()

        # 3. From the miner.
        miner.generate(1)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        sync_blocks(self.nodes)
        for node in self.nodes:
            self.no_invalid_tip(node)


if __name__ == '__main__':
    MwebChangedBodyTest().main()
