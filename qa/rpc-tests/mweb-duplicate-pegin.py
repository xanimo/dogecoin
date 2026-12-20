#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A peg-in whose canonical half pays the peg-in script of one kernel twice.
#
# A block takes a peg-in output only with a kernel of its own in the extension block, so
# no block can take this transaction. The mempool matched outputs to kernels through a map
# keyed by kernel, took the two outputs for one, and kept a transaction that could not be
# mined and so never paid the fee it was ranked by.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import time

MWEB_START_HEIGHT = 100
LOCK_IN = 100
MAJORITY_ENFORCE = 750
KERNEL_FEE = Decimal("0.5")
COIN = 100000000


def varint(b, p):
    n = b[p]
    if n < 253:
        return n, p + 1
    size = {253: 2, 254: 4, 255: 8}[n]
    return int.from_bytes(b[p + 1:p + 1 + size], 'little'), p + 1 + size


def split(raw):
    # version, marker, flags and inputs | outputs | extension data and lock time
    assert raw[4] == 0 and raw[5] & 8
    n, p = varint(raw, 6)
    for _ in range(n):
        size, p = varint(raw, p + 36)
        p += size + 4
    head = raw[:p]
    n, p = varint(raw, p)
    outs = []
    for _ in range(n):
        size, q = varint(raw, p + 8)
        outs.append((int.from_bytes(raw[p:p + 8], 'little'), raw[q:q + size]))
        p = q + size
    return head, outs, raw[p:]


def join(head, outs, tail):
    assert len(outs) < 253 and all(len(s) < 253 for v, s in outs)
    body = b''.join(v.to_bytes(8, 'little') + bytes([len(s)]) + s for v, s in outs)
    return head + bytes([len(outs)]) + body + tail


class MwebDuplicatePeginTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        # standardness required, as on mainnet
        self.nodes = start_nodes(2, self.options.tmpdir,
                                 [["-blockversion=6", "-fallbackfee=0.001", "-acceptnonstdtxn=0"]] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        miner, wallet = self.nodes
        wallet.generate(5)
        sync_blocks(self.nodes)
        miner.generate(MWEB_START_HEIGHT + MAJORITY_ENFORCE + LOCK_IN + 60)
        sync_blocks(self.nodes)
        assert [f for f in miner.getblockchaininfo()["softforks"] if f.get("id") == "mweb"][0]["status"] == "active"

        # a peg-in the wallet makes and the miner does not see yet
        wallet.setnetworkactive(False)
        time.sleep(1)
        res = wallet.pegin(10.0, KERNEL_FEE)
        raw = wallet.getrawtransaction(res["txid"])
        head, outs, tail = split(hex_str_to_bytes(raw))
        pegins = [i for i, (v, s) in enumerate(outs) if len(s) == 34 and s[0] == 0x59 and s[1] == 32]
        assert_equal(len(pegins), 1)
        value, script = outs[pegins[0]]
        assert_equal(value, 10 * COIN)

        # the same peg-in output a second time, paid for out of the change
        change = [i for i in range(len(outs)) if i != pegins[0] and outs[i][0] > value][0]
        outs[change] = (outs[change][0] - value, outs[change][1])
        outs.append((value, script))
        signed = wallet.signrawtransaction(bytes_to_hex_str(join(head, outs, tail)))
        assert signed["complete"]
        assert_raises_jsonrpc(-26, "pegin-mismatch", miner.sendrawtransaction, signed["hex"])
        assert_equal(miner.getrawmempool(), [])
        print("a peg-in that pays its kernel's peg-in script twice: refused, pegin-mismatch")

        # the peg-in as the wallet made it is taken and mined
        assert_equal(miner.sendrawtransaction(raw), res["txid"])
        block = miner.generate(1)[0]
        assert res["txid"] in miner.getblock(block)["tx"]
        assert_equal(miner.getrawmempool(), [])
        print("the peg-in as the wallet made it: accepted and mined")


if __name__ == '__main__':
    MwebDuplicatePeginTest().main()
