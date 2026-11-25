#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A block that reaches a node without its extension block.
#
# A peer that offers NODE_WITNESS and not NODE_MWEB is served a block written
# with SERIALIZE_NO_MWEB: the extension block is left off and the HogEx is an
# ordinary last transaction. The hash is that of the whole block, since neither
# the marker nor the extension block is under the merkle root. Such a copy must
# be refused as a copy (mweb-missing) and not as the block, or the whole block
# is a duplicate of an invalid one when it arrives.
#
# What this checks:
#   1. By submitblock, for a block whose HogEx only rolls the pool forward and
#      for one with a peg-in: the short copy is refused as mweb-missing, no tip
#      is marked invalid, and the whole block is then accepted.
#   2. A peer that offers no NODE_MWEB announces the header of a block: the node
#      keeps the header and does not ask that peer for the block.
#   3. The same peer sends the short copy unasked: it is refused as mweb-missing
#      and no tip is marked invalid.
#   4. Reconnected to the miner, the node takes the chain.
#   5. A transaction whose first output pays the pool script is not taken into
#      the mempool, so no template ends in one.
#

from binascii import hexlify, unhexlify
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


def read_tx(b, o):
    # version, [00 flags], inputs, outputs, [witnesses], [mweb], lock time
    version = b[o:o + 4]; o += 4
    flags = 0
    if b[o] == 0x00:
        flags = b[o + 1]; o += 2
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
    if flags & 8:
        assert b[o] == 0x00  # a HogEx: the flag, and no mweb transaction
        o += 1
    return (version, flags, body, wit, b[o:o + 4]), o + 4


def write_tx(tx):
    version, flags, body, wit, lock = tx
    flags &= ~8
    out = version + (b'\x00' + bytes([flags]) if flags else b'') + body
    return out + (wit if flags & 1 else b'') + lock


def without_extension(raw):
    """The block as SERIALIZE_NO_MWEB writes it."""
    b = unhexlify(raw)
    n, o = varint(b, 80)
    count = b[80:o]
    txs = []
    for _ in range(n):
        tx, o = read_tx(b, o)
        txs.append(tx)
    assert txs[-1][1] & 8 and len(b) - o > 1, "no extension block to leave off"
    return b[:80] + count + b''.join(write_tx(tx) for tx in txs)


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
        self.asked = []
        self.rejects = []

    def on_getdata(self, conn, message):
        for inv in message.inv:
            self.asked.append("%064x" % inv.hash)

    def on_reject(self, conn, message):
        self.rejects.append(message.reason)

    def on_inv(self, conn, message):
        pass


class MwebShortBlockTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 3)

    def setup_network(self, split=False):
        self.nodes = start_nodes(3, self.options.tmpdir,
                                 [["-blockversion=6", "-fallbackfee=0.001"]] * 3)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        self.is_network_split = False
        self.sync_all()

    def cut(self):
        for node in self.nodes:
            for peer in node.getpeerinfo():
                try:
                    node.disconnectnode(peer["addr"])
                except JSONRPCException:
                    pass
        for _ in range(50):
            if all(len(node.getpeerinfo()) == 0 for node in self.nodes):
                return
            time.sleep(0.1)
        raise AssertionError("the nodes are still connected")

    def status_of(self, node, block_hash):
        for tip in node.getchaintips():
            if tip["hash"] == block_hash:
                return tip["status"]
        return None

    def no_invalid_tip(self, node):
        assert_equal([t for t in node.getchaintips() if t["status"] == "invalid"], [])

    def run_test(self):
        miner, by_rpc, by_peer = self.nodes

        miner.generate(810)
        miner.pegin(25)
        miner.generate(1)
        self.sync_all()
        self.cut()

        # A block whose HogEx only rolls the pool forward, and one with a peg-in.
        miner.mwebspend()
        rolled = miner.generate(1)[0]
        miner.pegin(7)
        pegged = miner.generate(1)[0]
        assert_equal(len(miner.getblock(rolled)["tx"]), 2)
        assert_equal(len(miner.getblock(pegged)["tx"]), 3)

        # 1. By submitblock.
        for block_hash in (rolled, pegged):
            whole = miner.getblock(block_hash, False)
            short = hexlify(without_extension(whole)).decode()
            assert len(short) < len(whole)
            assert_equal(by_rpc.submitblock(short), "mweb-missing")
            self.no_invalid_tip(by_rpc)
            # submitblock calls any block whose header it has a duplicate, so the
            # answer says nothing; the tip does.
            by_rpc.submitblock(whole)
            assert_equal(by_rpc.getbestblockhash(), block_hash)

        # 2. A peer that offers witnesses and not MWEB announces the header.
        whole = unhexlify(miner.getblock(rolled, False))
        short = without_extension(hexlify(whole).decode())
        peer = Peer()
        conn = NodeConn('127.0.0.1', p2p_port(2), by_peer, peer, services=NODE_NETWORK | NODE_WITNESS)
        peer.add_connection(conn)
        NetworkThread().start()
        peer.wait_for_verack()

        peer.send_message(Raw(b"headers", b"\x01" + whole[:80] + b"\x00"))
        peer.sync_with_ping()
        assert_equal(self.status_of(by_peer, rolled), "headers-only")
        time.sleep(3)
        peer.sync_with_ping()
        with mininode_lock:
            assert_equal(peer.asked, [])

        # 3. The same peer sends the short copy without being asked.
        peer.send_message(Raw(b"block", short))
        wait_until(lambda: len(peer.rejects) > 0, timeout=20)
        with mininode_lock:
            assert_equal(peer.rejects, [b"mweb-missing"])
        self.no_invalid_tip(by_peer)
        assert_equal(self.status_of(by_peer, rolled), "headers-only")
        conn.disconnect_node()

        # 4. From the miner, which offers NODE_MWEB, the node takes both blocks.
        connect_nodes_bi(self.nodes, 0, 2)
        sync_blocks([miner, by_peer])
        assert_equal(by_peer.getbestblockhash(), pegged)

        # 5. A transaction whose first output pays the pool script.
        coin = miner.listunspent()[0]
        raw = miner.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                         {miner.getnewaddress(): float(coin["amount"]) - 1})
        at = raw.index("1976a914")
        raw = raw[:at] + "22" + "5820" + "11" * 32 + raw[at + 52:]
        signed = miner.signrawtransaction(raw)
        assert signed["complete"]
        try:
            miner.sendrawtransaction(signed["hex"])
            raise AssertionError("a transaction paying the pool script was accepted")
        except JSONRPCException as e:
            assert "bad-txns-pays-mweb-pool" in e.error["message"], e.error["message"]
        miner.generate(1)


if __name__ == '__main__':
    MwebShortBlockTest().main()
