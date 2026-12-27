#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A copy of a block with a damaged input signature in its extension block.
#
# The header's roots cover the outputs, the kernels and which outputs are spent. They do
# not cover what an input carries beside the output it names, so a copy with one bit of an
# input's signature changed is still the body the header commits to. The signatures are
# verified when the block connects, after that has been asked.
#
# What this checks:
#   1. The copy is refused by the signature (bad-blk-mweb) and not taken.
#   2. No tip is marked invalid, and the block itself is then taken.
#

from binascii import hexlify, unhexlify
import importlib.machinery
import os
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

HERE = os.path.dirname(os.path.abspath(__file__))
body = importlib.machinery.SourceFileLoader("body", os.path.join(HERE, "mweb-changed-body.py")).load_module()
joined = importlib.machinery.SourceFileLoader("joined", os.path.join(HERE, "mweb-joined-transactions.py")).load_module()


def with_damaged_signature(raw):
    """The block with one bit changed in the signature of its extension block's first input."""
    b = bytearray(unhexlify(raw))
    n, o = body.varint(b, 80)
    for _ in range(n):
        o = body.skip_tx(b, o)
    o += body.MWEB_HEADER_SIZE
    assert b[o] > 0  # the extension block spends something
    r = joined.Reader(bytes(b[o + 1:]))
    first, _ = joined.read_input(r)
    b[o + 1 + len(first) - 1] ^= 1
    return hexlify(b).decode()


class MwebInputSignatureTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-blockversion=6", "-fallbackfee=0.001"]] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        miner, node = self.nodes
        miner.generate(960)
        miner.pegin(25)
        miner.generate(2)
        self.sync_all()
        for peer in miner.getpeerinfo():
            miner.disconnectnode(peer["addr"])
        for _ in range(50):
            if len(miner.getpeerinfo()) == 0:
                break
            time.sleep(0.1)
        assert_equal(len(miner.getpeerinfo()), 0)

        miner.mwebspend()
        new = miner.generate(1)[0]
        whole = miner.getblock(new, False)
        tip = node.getbestblockhash()

        assert_equal(node.submitblock(with_damaged_signature(whole)), "bad-blk-mweb")
        assert_equal(node.getbestblockhash(), tip)
        assert_equal([t for t in node.getchaintips() if t["status"] == "invalid"], [])
        node.submitblock(whole)
        assert_equal(node.getbestblockhash(), new)


if __name__ == '__main__':
    MwebInputSignatureTest().main()
