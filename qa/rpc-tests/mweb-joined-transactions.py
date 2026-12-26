#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Extension transactions that anyone has joined into one.
#
# The inputs, outputs and kernels of two transactions and the sums of their offsets are a
# valid transaction, which carries the kernels of both and has the txid of one of them. A
# node may hold the join where another holds the halves. This sends joins made here to
# one node and the halves to another: the mempool takes a join, refuses what carries a
# kernel or spends an input it already holds, removes a join when a block takes one half
# of it, and after a block leaves the chain each node has again what it held.
#
# A join that leaves out an output one half makes and the other spends is refused, since
# the stealth sums do not balance without it, and so is a join that keeps both, since the
# mempool does not take a transaction that spends what it makes itself.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib
import struct
import time

# no room kept for transactions by priority, so that a fee decides what a block takes
ARGS = ["-blockversion=6", "-fallbackfee=0.001", "-blockprioritysize=0"]
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def hash256(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


class Reader(object):
    def __init__(self, b):
        self.b = b
        self.p = 0

    def take(self, n):
        v = self.b[self.p:self.p + n]
        assert_equal(len(v), n)
        self.p += n
        return v

    def size(self):
        v = self.take(1)[0]
        if v < 253:
            return v
        return int.from_bytes(self.take({253: 2, 254: 4, 255: 8}[v]), 'little')

    def var(self):
        return self.take(self.size())


def compact(n):
    return bytes([n]) if n < 253 else b'\xfd' + struct.pack('<H', n)


def read_input(r):
    start = r.p
    features = r.take(1)[0]
    spent = r.take(32)
    r.take(33)
    if features & 1:
        r.take(33)
    r.take(33)
    if features & 2:
        r.var()
    r.take(64)
    return (r.b[start:r.p], spent)


def read_output(r):
    start = r.p
    r.take(99)
    features = r.take(1)[0]
    if features & 1:
        r.take(50)
    if features & 2:
        r.var()
    r.var()
    r.take(64)
    raw = r.b[start:r.p]
    return (raw, hash256(raw))


def read_kernel(r):
    start = r.p
    features = r.take(1)[0]
    if features & 1:
        r.take(8)
    if features & 2:
        r.take(8)
    if features & 4:
        for _ in range(r.size()):
            r.take(8)
            r.var()
    if features & 8:
        r.take(4)
    if features & 16:
        r.take(33)
    if features & 32:
        r.var()
    r.take(97)
    raw = r.b[start:r.p]
    return (raw, hash256(raw))


class Extension(object):
    """A transaction with no ordinary half: two offsets, inputs, outputs and kernels."""

    def __init__(self, hexstr=None):
        self.offsets = [0, 0]
        self.ins = []
        self.outs = []
        self.kernels = []
        if hexstr is None:
            return
        r = Reader(hex_str_to_bytes(hexstr))
        self.version = r.take(4)
        assert_equal(r.take(5), b'\x00\x08\x00\x00\x01')
        self.offsets = [int.from_bytes(r.take(32), 'big') for _ in range(2)]
        self.ins = [read_input(r) for _ in range(r.size())]
        self.outs = [read_output(r) for _ in range(r.size())]
        self.kernels = [read_kernel(r) for _ in range(r.size())]
        self.locktime = r.take(4)
        assert_equal(r.p, len(r.b))

    def hex(self):
        b = self.version + b'\x00\x08\x00\x00\x01'
        b += b''.join(o.to_bytes(32, 'big') for o in self.offsets)
        b += compact(len(self.ins)) + b''.join(raw for raw, _ in sorted(self.ins, key=lambda i: hash256(i[0])))
        for part in (self.outs, self.kernels):
            b += compact(len(part)) + b''.join(raw for raw, _ in sorted(part, key=lambda x: x[1]))
        return bytes_to_hex_str(b + self.locktime)

    def txid(self):
        return bytes_to_hex_str(min(k for _, k in self.kernels)[::-1])


def join(txs, cut=False):
    t = Extension()
    t.version = txs[0].version
    t.locktime = txs[0].locktime
    for x in txs:
        t.offsets = [(a + b) % ORDER for a, b in zip(t.offsets, x.offsets)]
        t.ins += x.ins
        t.outs += x.outs
        t.kernels += x.kernels
    if cut:
        both = set(o for _, o in t.outs) & set(i for _, i in t.ins)
        t.ins = [i for i in t.ins if i[1] not in both]
        t.outs = [o for o in t.outs if o[1] not in both]
    return t


class MwebJoinedTransactionsTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 3)

    def together(self):
        for a, b in ((0, 1), (0, 2), (1, 2)):
            connect_nodes_bi(self.nodes, a, b)
        sync_blocks(self.nodes)

    def setup_network(self, split=False):
        self.nodes = start_nodes(3, self.options.tmpdir, [ARGS] * 3)
        self.together()
        self.is_network_split = False

    def apart(self):
        for n in self.nodes:
            for peer in n.getpeerinfo():
                try:
                    n.disconnectnode(peer["addr"])
                except JSONRPCException:
                    pass
        for _ in range(100):
            if sum(len(n.getpeerinfo()) for n in self.nodes) == 0:
                return
            time.sleep(0.1)
        raise AssertionError("the nodes are still connected")

    def two(self, wallet):
        # two spends of two outputs that are in the state
        x = wallet.mwebspend()
        y = wallet.mwebspend()
        assert x['new_output'] != y['spent_output']
        return x['txid'], wallet.getrawtransaction(x['txid']), y['txid'], wallet.getrawtransaction(y['txid'])

    def run_test(self):
        wallet, holder, miner = self.nodes
        wallet.generate(960)
        self.sync_all()
        wallet.pegin(20)
        wallet.generate(1)
        self.sync_all()

        # a spend and the spend of its output do not join, with the output or without it
        self.apart()
        a = wallet.mwebspend()
        b = wallet.mwebspend()
        assert_equal(b['spent_output'], a['new_output'])
        raw_a, raw_b = wallet.getrawtransaction(a['txid']), wallet.getrawtransaction(b['txid'])
        chain = [Extension(raw_a), Extension(raw_b)]
        assert_raises_jsonrpc(-26, "bad-mweb-txn", holder.sendrawtransaction, join(chain, cut=True).hex())
        assert_raises_jsonrpc(-26, "bad-mweb-missing-input", holder.sendrawtransaction, join(chain).hex())
        assert_equal(holder.getrawmempool(), [])
        self.together()
        for _ in range(2):
            wallet.pegin(20)
        wallet.generate(1)
        self.sync_all()
        assert_equal(wallet.getrawmempool(), [])

        # a join of two that have nothing to do with one another is taken, and then neither
        # half is: one has its txid and the other its kernel and its input
        self.apart()
        x, raw_x, y, raw_y = self.two(wallet)
        both = join([Extension(raw_x), Extension(raw_y)])
        assert both.txid() in (x, y)
        first, raw_first, second, raw_second = (x, raw_x, y, raw_y) if both.txid() == x else (y, raw_y, x, raw_x)
        assert_equal(holder.sendrawtransaction(both.hex()), first)
        assert_equal(holder.getrawmempool(), [first])
        entry = holder.getmempoolentry(first)
        assert_equal(entry['size'], 10 + 2 * 42 * 21)
        assert_equal(entry['fee'], 2 * wallet.getmempoolentry(x)['fee'])
        assert_raises_jsonrpc(-26, "txn-mempool-conflict", holder.sendrawtransaction, raw_second)
        assert_raises_jsonrpc(-26, "txn-mempool-conflict", holder.sendrawtransaction, join([Extension(raw_second)]).hex())
        # a node that holds a half refuses the join for the kernel when the join has another txid
        miner.sendrawtransaction(raw_second)
        assert_raises_jsonrpc(-26, "txn-mempool-conflict", miner.sendrawtransaction, both.hex())
        # a block takes that half. the join carries its kernel and one more, so it goes, and
        # the half the block left is taken when it is sent alone
        block = miner.generate(1)[0]
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks([holder, miner])
        assert_equal(holder.getrawmempool(), [])
        assert_equal(holder.sendrawtransaction(raw_first), first)
        # the block leaves the chain and the node that held the join has nothing of that half
        holder.invalidateblock(block)
        assert_equal(holder.getrawmempool(), [first])
        holder.reconsiderblock(block)
        assert_equal(holder.getrawmempool(), [first])
        self.together()
        wallet.generate(1)
        self.sync_all()
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [])

        # one node holds the halves and another mines the join. the block's kernels take both
        # halves from the first, and when the block leaves the chain each has what it held
        self.apart()
        x, raw_x, y, raw_y = self.two(wallet)
        both = join([Extension(raw_x), Extension(raw_y)])
        holder.sendrawtransaction(raw_x)
        holder.sendrawtransaction(raw_y)
        miner.sendrawtransaction(both.hex())
        block = miner.generate(1)[0]
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks([holder, miner])
        assert_equal(holder.getrawmempool(), [])
        self.apart()
        for n in (holder, miner):
            n.invalidateblock(block)
        assert_equal(sorted(holder.getrawmempool()), sorted([x, y]))
        assert_equal(miner.getrawmempool(), [both.txid()])
        assert_equal(miner.getmempoolentry(both.txid())['size'], 10 + 2 * 42 * 21)
        # the node with the halves mines one of them on its own, the one that does not have
        # the join's txid. the other node connects that block with the join in its mempool,
        # and the join goes
        holder.prioritisetransaction(both.txid(), 0, -100000000)
        fork = holder.generate(1)[0]
        assert_equal(holder.getrawmempool(), [both.txid()])
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks([holder, miner])
        assert_equal(miner.getbestblockhash(), fork)
        assert_equal(miner.getrawmempool(), [])
        holder.prioritisetransaction(both.txid(), 0, 100000000)
        # and every node ends on one chain with nothing left over
        self.together()
        holder.generate(2)
        self.sync_all()
        wallet.generate(1)
        self.sync_all()
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [])
        last = wallet.mwebspend()
        sync_mempools(self.nodes)
        miner.generate(1)
        self.sync_all()
        assert_equal(wallet.getrawmempool(), [])


if __name__ == '__main__':
    MwebJoinedTransactionsTest().main()
