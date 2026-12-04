#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A transaction accepted before OP_CHECKSIGPQVERIFY activates must carry its
post-quantum sigop cost, or after activation it is unminable and stops block building."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, ToHex
from test_framework.script import CScript, OP_0, OP_IF, OP_ENDIF, OP_1, OP_NOP9

ACTIVATION = 200

class CheckSigPQActivationTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, [["-checksigpqheight=%d" % ACTIVATION]])
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(150)

        # 6 inputs of 199 unexecuted NOP9s count 95520 once the opcode is counted
        redeem = CScript([OP_0, OP_IF] + [OP_NOP9] * 199 + [OP_ENDIF, OP_1])
        addr = node.decodescript(bytes(redeem).hex())['p2sh']
        tx = CTransaction()
        for i in range(6):
            txid = node.sendtoaddress(addr, 10)
            n = [o['n'] for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [addr]][0]
            tx.vin.append(CTxIn(COutPoint(int(txid, 16), n), bytes(CScript([bytes(redeem)])), 0xffffffff))
        dest = node.validateaddress(node.getnewaddress())['scriptPubKey']
        tx.vout.append(CTxOut(58 * 10**8, bytes.fromhex(dest)))
        node.generate(1)

        assert_raises_jsonrpc(-26, "bad-txns-too-many-sigops", node.sendrawtransaction, ToHex(tx))

        node.generate(ACTIVATION - node.getblockcount())
        node.generate(1)
        assert_equal(node.getblockcount(), ACTIVATION + 1)

if __name__ == '__main__':
    CheckSigPQActivationTest().main()
