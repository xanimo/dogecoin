#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# A PSBT input whose output index is past the end of the previous transaction is refused,
# whether the previous transaction comes in the PSBT or from the wallet.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, FromHex
import base64, struct

COIN = 100000000


def compact(n):
    return bytes([n]) if n < 0xfd else b"\xfd" + struct.pack("<H", n)


def kv(key, value):
    return compact(len(key)) + key + compact(len(value)) + value


def psbt(unsigned_tx, inputs, n_outputs):
    out = b"psbt\xff" + kv(b"\x00", unsigned_tx) + b"\x00"
    for fields in inputs:
        out += b"".join(kv(k, v) for k, v in fields) + b"\x00"
    out += b"\x00" * n_outputs
    return base64.b64encode(out).decode()


class PSBTIndexTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir)
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(70)
        txid = node.sendtoaddress(node.getnewaddress(), 1000)
        node.generate(1)
        prev = FromHex(CTransaction(), node.getrawtransaction(txid))

        tx = CTransaction()
        tx.nVersion = 1
        tx.vin.append(CTxIn(COutPoint(int(txid, 16), 0x7ffffff0), b"", 0xffffffff))
        tx.vout.append(CTxOut(1 * COIN, prev.vout[0].scriptPubKey))

        # the previous transaction in the PSBT, which passes the hash check
        attached = psbt(tx.serialize(), [[(b"\x00", prev.serialize())]], 1)
        for call in (node.decodepsbt, node.walletprocesspsbt):
            assert_raises_jsonrpc(-22, "Input specifies output index that does not exist", call, attached)

        # the previous transaction from the wallet
        bare = psbt(tx.serialize(), [[]], 1)
        assert_equal(node.walletprocesspsbt(bare)['complete'], False)
        assert "fee" not in node.decodepsbt(bare)
        assert_equal(node.getblockcount(), 71)


if __name__ == '__main__':
    PSBTIndexTest().main()
