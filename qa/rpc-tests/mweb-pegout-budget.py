#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Spends inside the extension block whose peg-outs are over a block's signature
# operations together.
#
# A spend inside the extension block has no canonical half, and the block assembler
# passed it by before it added a transaction's signature operations to the block's. A
# template therefore took any number of them, each within the limit for one transaction,
# and the HogEx that carried their peg-outs was over the block's limit. The template
# failed its validity check as bad-blk-sigops for as long as they were in the mempool,
# and none was mined, so none paid its fee.
#
# data/mweb-pegout-budget.hex is what mweb_round2_tests prints for
# spends_within_the_limit_are_over_a_block_together with PEGOUT_BUDGET_HEX set: a peg-in
# that pays six outputs to one address, then six spends of one output each, every one
# pegging out to 199 bare multisig scripts. The peg-in is given inputs from this chain's
# wallet. The spends need nothing from the chain but the outputs.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import os

MWEB_START_HEIGHT = 100
LOCK_IN = 100
MAJORITY_ENFORCE = 750
MAX_BLOCK_SIGOPS_COST = 20000
EACH = 199 * 20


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


class MwebPegoutBudgetTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 1)

    def setup_network(self, split=False):
        # standardness required, as on mainnet
        self.nodes = start_nodes(1, self.options.tmpdir, [["-blockversion=6", "-fallbackfee=0.001", "-acceptnonstdtxn=0"]])
        self.is_network_split = False

    def multisig_outputs(self, blockhash):
        node = self.nodes[0]
        hogex = node.getrawtransaction(node.getblock(blockhash)["tx"][-1], 1)
        return len([o for o in hogex["vout"] if o["scriptPubKey"]["type"] == "multisig"])

    def run_test(self):
        node = self.nodes[0]
        node.generate(MWEB_START_HEIGHT + MAJORITY_ENFORCE + LOCK_IN + 60)
        assert [f for f in node.getblockchaininfo()["softforks"] if f.get("id") == "mweb"][0]["status"] == "active"

        fixture = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "mweb-pegout-budget.hex")
        lines = open(fixture).read().split()
        assert_equal(len(lines), 7)

        # the peg-in, with inputs and change from this wallet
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

        spends = [node.sendrawtransaction(line) for line in lines[1:]]
        assert_equal(sorted(node.getrawmempool()), sorted(spends))
        for txid in spends:
            assert_equal(node.getrawmempool(True)[txid]["ancestorcount"], 1)
        print("%d spends inside the extension block, each pegging out to 199 bare multisig scripts, %d bytes each: all accepted" % (
            len(spends), len(lines[1]) // 2))
        assert len(spends) * EACH > MAX_BLOCK_SIGOPS_COST

        # each block takes as many as it has room for, and the rest wait for the next
        height = node.getblockcount()
        mined = []
        while node.getrawmempool():
            before = len(node.getrawmempool())
            block = node.generate(1)[0]
            took = before - len(node.getrawmempool())
            assert took > 0
            assert_equal(self.multisig_outputs(block), took * 199)
            assert took * EACH < MAX_BLOCK_SIGOPS_COST
            mined.append(took)
        assert_equal(sum(mined), len(spends))
        assert_equal(node.getblockcount(), height + len(mined))
        print("mined %s to a block, %s signature operations on each HogEx, the limit %d" % (
            " and ".join(str(n) for n in mined), " and ".join(str(n * EACH) for n in mined), MAX_BLOCK_SIGOPS_COST))


if __name__ == '__main__':
    MwebPegoutBudgetTest().main()
