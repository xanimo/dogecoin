#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Blocks full of extension-only transactions from peers, while rpc threads verify a peg-in.
#
# CheckBlock runs before cs_main is taken and validated the extension data of every
# transaction in a block, so the message thread and an rpc thread verified range proofs
# at once, and on the one scratch space the node kept the node stopped. Each range proof
# now has a scratch space of its own, and a block is refused for carrying such a
# transaction before any of them is validated.
#

from binascii import unhexlify, hexlify
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import *
from test_framework.blocktools import create_block, create_coinbase
from test_framework.script import CScript, OP_TRUE
import threading, time

MWEB_START_HEIGHT = 100
LOCK_IN = 100
MAJORITY_ENFORCE = 750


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
        self.rejects.append(message.reason.decode())


def merkle_root(hashes):
    while len(hashes) > 1:
        if len(hashes) % 2:
            hashes.append(hashes[-1])
        hashes = [hash256(hashes[i] + hashes[i + 1]) for i in range(0, len(hashes), 2)]
    return hashes[0]


class MwebScratchRace(BitcoinTestFramework):

    def add_options(self, parser):
        parser.add_option("--copies", dest="copies", default=600, type="int", help="transactions with extension data in the block")
        parser.add_option("--blocks", dest="blocks", default=3, type="int", help="how many such blocks, each from a new peer")

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        args = ["-blockversion=6", "-fallbackfee=0.001", "-acceptnonstdtxn=0"]
        self.nodes = start_nodes(2, self.options.tmpdir, [args, args])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def run_test(self):
        victim, maker = self.nodes
        victim.generate(MWEB_START_HEIGHT + MAJORITY_ENFORCE + LOCK_IN + 60)
        sync_blocks(self.nodes)
        victim.sendtoaddress(maker.getnewaddress(), 1000)
        victim.generate(1)
        sync_blocks(self.nodes)
        maker.pegin(25)
        sync_mempools(self.nodes)
        victim.generate(1)
        sync_blocks(self.nodes)

        maker.setnetworkactive(False)
        while maker.getconnectioncount() or victim.getconnectioncount():
            time.sleep(0.2)

        # an extension-only transaction: no inputs and no outputs outside the extension data
        spend = maker.mwebspend()
        only = unhexlify(maker.getrawtransaction(spend["txid"]))
        only_id = unhexlify(spend["txid"])[::-1]
        # and a peg-in that stays out of every pool: its lock time is far off, so it is refused as
        # not final, which is decided after its range proof has been verified
        maker.pegin(30)
        pegin_id = [t for t in maker.getrawmempool() if t != spend["txid"]][0]
        pegin = bytearray(unhexlify(maker.getrawtransaction(pegin_id)))
        pegin[-4:] = struct.pack("<I", 400000000)
        pegin = hexlify(bytes(pegin)).decode()

        def block_of_copies(n):
            tip = victim.getbestblockhash()
            height = victim.getblockcount() + 1
            block = create_block(int(tip, 16), create_coinbase(height), victim.getblock(tip)["time"] + 1 + n)
            txs = [block.vtx[0].serialize()]
            ids = [ser_uint256(block.vtx[0].sha256)]
            for i in range(self.options.copies):
                # between two copies, a transaction that is different each time, so that no two
                # equal hashes are paired under the merkle root
                filler = CTransaction()
                filler.vin.append(CTxIn(COutPoint(1 + i + 100000 * n, 0), b"", 0xffffffff))
                filler.vout.append(CTxOut(1 + i, CScript([OP_TRUE])))
                filler.calc_sha256()
                txs += [only, filler.serialize()]
                ids += [only_id, ser_uint256(filler.sha256)]
            block.hashMerkleRoot = uint256_from_str(merkle_root(ids))
            block.solve()
            return CBlockHeader(block).serialize() + ser_compact_size(len(txs)) + b"".join(txs)

        blocks = [block_of_copies(n) for n in range(self.options.blocks)]
        print("%d blocks of %d bytes, each with %d copies of an extension-only transaction of %d bytes" % (
            len(blocks), len(blocks[0]), self.options.copies, len(only)))

        peers = []
        for n in range(self.options.blocks):
            peer = Peer()
            conn = NodeConn('127.0.0.1', p2p_port(0), victim, peer, services=NODE_NETWORK | NODE_WITNESS)
            peer.add_connection(conn)
            peers.append((peer, conn))
        NetworkThread().start()
        for peer, conn in peers:
            peer.wait_for_verack()

        stop = threading.Event()
        counts = {"calls": 0, "answers": {}}

        def rpc_loop(index):
            node = get_rpc_proxy(rpc_url(0), 0, timeout=30)
            while not stop.is_set():
                try:
                    node.sendrawtransaction(pegin)
                    answer = "accepted"
                except JSONRPCException as e:
                    answer = e.error["message"]
                except Exception as e:
                    answer = type(e).__name__
                    stop.wait(0.2)
                counts["calls"] += 1
                counts["answers"][answer] = counts["answers"].get(answer, 0) + 1

        threads = [threading.Thread(target=rpc_loop, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        time.sleep(1)
        print("two rpc threads are sending a peg-in that is not final: %s" % counts["answers"])
        height = victim.getblockcount()

        gone = None
        refused = []
        for n, (peer, conn) in enumerate(peers):
            before = counts["calls"]
            started = time.time()
            peer.send_message(Raw(b"block", blocks[n]))
            while time.time() - started < 120:
                gone = dogecoind_processes[0].poll()
                if gone is not None or conn.state == "closed" or peer.rejects:
                    break
                time.sleep(0.01)
            took = time.time() - started
            if gone is not None:
                print("block %d: the node is gone after %.1f s, exit status %d" % (n + 1, took, gone))
                break
            print("block %d: %s after %.1f s, %d rpc calls answered meanwhile, the node is at %d" % (
                n + 1, peer.rejects[0] if peer.rejects else "peer disconnected", took,
                counts["calls"] - before, victim.getblockcount()))
            refused.append(peer.rejects[0] if peer.rejects else None)

        stop.set()
        for t in threads:
            t.join()
        print("rpc answers in all: %s" % counts["answers"])
        if gone is not None:
            del dogecoind_processes[0]
            self.nodes = self.nodes[1:]
        for peer, conn in peers:
            conn.disconnect_node()

        assert gone is None
        assert_equal(refused, ["unexpected-mweb-data"] * self.options.blocks)
        assert_equal(victim.getblockcount(), height)
        assert_equal(list(counts["answers"]), ["64: non-final"])


if __name__ == '__main__':
    MwebScratchRace().main()
