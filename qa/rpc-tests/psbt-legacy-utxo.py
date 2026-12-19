#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# A witness UTXO given for an input that is not a witness input is bound to nothing, and a
# signature for that input does not commit to its amount. It is not read as the input's amount.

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


class PSBTLegacyUTXOTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        owner, cosigner = self.nodes
        owner.generate(70)
        self.sync_all()

        address = owner.getnewaddress()
        txid = owner.sendtoaddress(address, 1000)
        owner.generate(1)
        self.sync_all()
        prev = FromHex(CTransaction(), owner.getrawtransaction(txid))
        n = [i for i, o in enumerate(prev.vout) if o.nValue == 1000 * COIN][0]
        spk = prev.vout[n].scriptPubKey
        # a signer that holds the key and not the transaction that paid it
        cosigner.importprivkey(owner.dumpprivkey(address), "", False)

        # pay 10 back to the owner and say the coin is worth 10.5
        tx = CTransaction()
        tx.nVersion = 1
        tx.vin.append(CTxIn(COutPoint(int(txid, 16), n), b"", 0xffffffff))
        tx.vout.append(CTxOut(10 * COIN, hex_str_to_bytes(owner.validateaddress(owner.getnewaddress())['scriptPubKey'])))
        claimed = CTxOut(int(10.5 * COIN), spk)
        lying = psbt(tx.serialize(), [[(b"\x01", claimed.serialize())]], 1)

        decoded = owner.decodepsbt(lying)
        assert_equal(decoded['inputs'][0]['witness_utxo']['amount'], Decimal('10.5'))
        assert "fee" not in decoded
        assert_equal(cosigner.walletprocesspsbt(lying)['complete'], False)

        # the owner's wallet supplies the transaction, and the PSBT it returns proves the amount
        processed = owner.walletprocesspsbt(lying)
        assert processed['complete']
        assert_equal(owner.decodepsbt(processed['psbt'])['fee'], Decimal('990'))

        # given the previous transaction, the fee is the real one and the signer signs
        honest = psbt(tx.serialize(), [[(b"\x00", prev.serialize())]], 1)
        assert_equal(owner.decodepsbt(honest)['fee'], Decimal('990'))
        assert cosigner.walletprocesspsbt(honest)['complete']


if __name__ == '__main__':
    PSBTLegacyUTXOTest().main()
