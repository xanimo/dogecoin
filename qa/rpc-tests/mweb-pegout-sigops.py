#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A transaction whose peg-outs carry more signature operations than a block may hold.
#
# A peg-out becomes an output of the HogEx, where its script counts toward the block's
# limit. Nothing counted it before the block was built, so this transaction was accepted,
# where standard transactions are required as well, and every template that staged it
# failed its validity check as bad-blk-sigops for as long as it was in the mempool. It
# could not be mined, so it cost its sender nothing.
#
# The extension data is a peg-in that pegs straight out again, to 1001 bare multisig
# scripts. It spends nothing inside the extension block, so it is valid on any chain where
# MWEB is active. data/mweb-pegout-sigops.hex is what mweb_round2_tests prints for
# a_peg_out_script_is_counted_before_the_block_is_built with PEGOUT_HEX set, and here it
# is given inputs from this chain's wallet.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import os

MWEB_START_HEIGHT = 100
LOCK_IN = 100
MAJORITY_ENFORCE = 750


def varint(b, p):
    n = b[p]
    if n < 253:
        return n, p + 1
    size = {253: 2, 254: 4, 255: 8}[n]
    return int.from_bytes(b[p + 1:p + 1 + size], 'little'), p + 1 + size


def skip_vector(b, p, each):
    n, p = varint(b, p)
    for _ in range(n):
        p = each(b, p)
    return p


def skip_in(b, p):
    size, p = varint(b, p + 36)
    return p + size + 4


def skip_out(b, p):
    size, p = varint(b, p + 8)
    return p + size


class MwebPegoutSigopsTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 1)

    def setup_network(self, split=False):
        # standardness required, as on mainnet
        self.nodes = start_nodes(1, self.options.tmpdir, [["-blockversion=6", "-fallbackfee=0.001", "-acceptnonstdtxn=0"]])
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(MWEB_START_HEIGHT + MAJORITY_ENFORCE + LOCK_IN + 60)
        assert [f for f in node.getblockchaininfo()["softforks"] if f.get("id") == "mweb"][0]["status"] == "active"

        fixture = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "mweb-pegout-sigops.hex")
        made = hex_str_to_bytes(open(fixture).read().strip())
        assert made[4] == 0 and made[5] == 8
        outs = skip_vector(made, 6, skip_in)
        mweb = skip_vector(made, outs, skip_out)
        pegin_output = made[outs + 1:mweb]
        extension, locktime = made[mweb:-4], made[-4:]

        # the peg-in output alone, then inputs and change from this wallet
        bare = made[:4] + b'\x00\x01' + pegin_output + locktime
        funded = node.fundrawtransaction(bytes_to_hex_str(bare))
        signed = hex_str_to_bytes(node.signrawtransaction(funded["hex"])["hex"])
        body_end = skip_vector(signed, skip_vector(signed, 4, skip_in), skip_out)
        whole = signed[:4] + b'\x00\x08' + signed[4:body_end] + extension + signed[body_end:]

        assert_raises_jsonrpc(-26, "bad-txns-too-many-sigops", node.sendrawtransaction, bytes_to_hex_str(whole))
        assert_equal(node.getrawmempool(), [])
        height = node.getblockcount()
        node.generate(1)
        assert_equal(node.getblockcount(), height + 1)
        print("a peg-in of %s that pegs out to 1001 bare multisig scripts, %d bytes: refused, bad-txns-too-many-sigops" % (
            Decimal(int.from_bytes(pegin_output[:8], 'little')) / 100000000, len(whole)))
        print("and the next block is mined")


if __name__ == '__main__':
    MwebPegoutSigopsTest().main()
