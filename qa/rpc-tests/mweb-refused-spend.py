#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Spends inside the extension block that a block cannot take together.
#
# Two spends that make the same output are each valid alone, and a block takes one of them.
# The mempool held them all while the output was in neither the state nor a block. The
# others were counted toward the template, their bytes and their extension weight, and then
# left out of the extension block, and once a block had taken one they stayed until they
# expired. The mempool now takes the first and refuses the rest, since what spends the
# output is the child of the one transaction that makes it.
#
# data/mweb-refused-spend.hex is what mweb_round2_tests prints for
# a_block_takes_one_of_the_spends_that_make_one_output with REFUSED_SPEND_HEX set: a
# peg-in that pays six outputs to one address, a spend of the first, and five spends of
# the others that make the output the first makes and declare a fee of 100. The peg-in is
# given inputs from this chain's wallet.
#
# The template here is made small, with room for two such spends and not for three, so
# that six transactions of 1307 bytes show it. At the default size they are larger.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import os

MWEB_START_HEIGHT = 100
LOCK_IN = 100
MAJORITY_ENFORCE = 750
ARGS = ["-blockversion=6", "-fallbackfee=0.001", "-acceptnonstdtxn=0"]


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


class MwebRefusedSpendTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 1)

    def setup_network(self, split=False):
        # standardness required, as on mainnet
        self.nodes = start_nodes(1, self.options.tmpdir, [ARGS])
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(MWEB_START_HEIGHT + MAJORITY_ENFORCE + LOCK_IN + 60)
        assert [f for f in node.getblockchaininfo()["softforks"] if f.get("id") == "mweb"][0]["status"] == "active"

        fixture = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "mweb-refused-spend.hex")
        lines = open(fixture).read().split()
        assert_equal(len(lines), 7)

        # an output of the wallet's, and the peg-in with inputs and change from the wallet
        node.pegin(25)
        made = hex_str_to_bytes(lines[0])
        assert made[4] == 0 and made[5] == 8
        outs = skip_vector(made, 6, skip_in)
        mweb = skip_vector(made, outs, skip_out)
        pegin_output = made[outs + 1:mweb]
        extension, locktime = made[mweb:-4], made[-4:]
        bare = made[:4] + b'\x00\x01' + pegin_output + locktime
        funded = node.fundrawtransaction(bytes_to_hex_str(bare))
        signed = hex_str_to_bytes(node.signrawtransaction(funded["hex"])["hex"])
        body_end = skip_vector(signed, skip_vector(signed, 4, skip_in), skip_out)
        whole = signed[:4] + b'\x00\x08' + signed[4:body_end] + extension + signed[body_end:]
        node.sendrawtransaction(bytes_to_hex_str(whole))
        node.generate(1)
        assert_equal(node.getrawmempool(), [])

        # a template with room for two of the spends and not for three
        stop_node(node, 0)
        self.nodes[0] = node = start_node(0, self.options.tmpdir, ARGS + ["-blockmaxweight=8000"])

        same = [node.sendrawtransaction(lines[1])]
        for line in lines[2:]:
            assert_raises_jsonrpc(-26, "mweb-output-already-in-mempool", node.sendrawtransaction, line)
        assert_equal(node.getrawmempool(), same)
        size = len(lines[2]) // 2

        # a spend of the wallet's own, at the wallet's fee, which is below what those declare
        honest = node.mwebspend()
        assert_equal(len(node.getrawmempool()), 2)
        print("%d spends that make one output, %d bytes each: the first accepted and the rest refused" % (len(lines) - 1, size))

        # The block takes the one and the wallet's spend with it.
        node.generate(1)
        assert_equal(node.getrawmempool(), [])

        # Which is what each of the six is told now: the one the block took has spent its
        # input, and the other five would make an output the state holds.
        reasons = []
        for line in lines[1:]:
            try:
                node.sendrawtransaction(line)
                reasons.append("accepted")
            except JSONRPCException as e:
                reasons.append(e.error["message"].split(": ")[-1])
        assert_equal(sorted(reasons), ["bad-mweb-missing-input"] + ["bad-mweb-output-exists"] * 5)
        assert_equal(node.mwebspend()["spent_output"], honest["new_output"])
        print("the next block took it and the wallet's spend")


if __name__ == '__main__':
    MwebRefusedSpendTest().main()
