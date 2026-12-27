#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# getcfilters answered to a peer that reads late.
#
# The filters of a request are sent one at a time for as long as the peer's send buffer
# has room, and the rest when it has read. A peer asks for more filters than the buffer
# holds, sends a ping behind the request and reads nothing for a while. It then gets every
# filter, in order, and the pong after the last of them.
#

import hashlib
import socket
import struct
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTxOut, msg_version, NODE_NETWORK, wait_until
from test_framework.blocktools import create_block, create_coinbase
from test_framework.script import CScript, OP_TRUE

MAGIC = bytes.fromhex("fabfb5da")
BLOCKS = 100
OUTPUTS = 30000


def packet(command, payload):
    check = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return MAGIC + command.ljust(12, b'\x00') + struct.pack("<I", len(payload)) + check + payload


def messages(sock, until, timeout=120):
    """What the node sends, as (command, payload), up to and with the first `until`."""
    sock.settimeout(timeout)
    data = b''
    while True:
        while len(data) < 24 or len(data) < 24 + struct.unpack("<I", data[16:20])[0]:
            more = sock.recv(65536)
            assert more, "the node closed the connection"
            data += more
        size = struct.unpack("<I", data[16:20])[0]
        command = data[4:16].rstrip(b'\x00')
        yield command, data[24:24 + size]
        data = data[24 + size:]
        if command == until:
            return


class PacedCFiltersTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, [["-blockfilterindex", "-peerblockfilters=1", "-maxsendbuffer=1"]])
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(1)
        tip = int(node.getbestblockhash(), 16)
        when = node.getblockheader(node.getbestblockhash())['time']
        hashes = []
        for n in range(BLOCKS):
            coinbase = create_coinbase(2 + n)
            coinbase.vout += [CTxOut(0, CScript([n, i, OP_TRUE])) for i in range(OUTPUTS)]
            coinbase.rehash()
            block = create_block(tip, coinbase, when + 1 + n)
            block.solve()
            assert_equal(node.submitblock(bytes_to_hex_str(block.serialize())), None)
            tip = block.sha256
            hashes.append(block.sha256)
        assert_equal(node.getblockcount(), 1 + BLOCKS)
        assert wait_until(lambda: node.getindexinfo()["basic block filter index"]["synced"], timeout=120)
        size = len(node.getblockfilter(node.getbestblockhash())['filter']) // 2
        assert size * BLOCKS > 6000000  # more than the kernel takes for a peer that does not read

        v = msg_version()
        v.nVersion = 70015
        v.nServices = NODE_NETWORK
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.connect(("127.0.0.1", p2p_port(0)))
        sock.sendall(packet(b"version", v.serialize()) + packet(b"verack", b""))
        time.sleep(0.5)
        request = b'\x00' + struct.pack("<I", 2) + tip.to_bytes(32, 'little')
        sock.sendall(packet(b"getcfilters", request) + packet(b"ping", struct.pack("<Q", 7)))
        time.sleep(3)
        # the node answers others meanwhile
        assert_equal(node.getblockcount(), 1 + BLOCKS)

        got = []
        last = None
        for command, payload in messages(sock, b"pong"):
            last = command
            if command == b"cfilter":
                assert_equal(payload[0], 0)
                got.append(int.from_bytes(payload[1:33], 'little'))
        assert_equal(got, hashes)
        assert_equal(last, b"pong")
        sock.close()


if __name__ == '__main__':
    PacedCFiltersTest().main()
