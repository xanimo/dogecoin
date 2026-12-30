#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Calls of the PSBT RPCs at their edges: nothing to combine, a PSBT without inputs, a signed
# transaction to convert, text after the base64, fields only the second of two PSBTs has and a
# key given twice whose first value is empty.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxOut, FromHex, ser_compact_size
from test_framework.script import CScript, OP_0, hash160
import base64, struct


def kv(key, value):
    return ser_compact_size(len(key)) + key + ser_compact_size(len(value)) + value


def psbt(tx, glob=b'', ins=None, outs=None):
    s = b'psbt\xff' + kv(b'\x00', tx.serialize_without_witness()) + glob + b'\x00'
    for i in range(len(tx.vin)):
        s += (ins[i] if ins else b'') + b'\x00'
    for i in range(len(tx.vout)):
        s += (outs[i] if outs else b'') + b'\x00'
    return base64.b64encode(s).decode()


class PSBTEdgesTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir)
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(110)
        address = node.getnewaddress()
        coin = node.listunspent()[0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}], {address: float(coin['amount']) - 1})
        tx = FromHex(CTransaction(), raw)

        # an empty list took the node down
        assert_raises_jsonrpc(-8, "Missing transactions", node.combinepsbt, [])

        # no inputs and an output to a witness program of a wallet key took the node down
        key_hash = hash160(hex_str_to_bytes(node.validateaddress(address)['pubkey']))
        no_inputs = CTransaction()
        no_inputs.vout.append(CTxOut(10**8, CScript([OP_0, key_hash])))
        assert_equal(node.walletprocesspsbt(psbt(no_inputs))['complete'], True)

        # a signed transaction is refused unless permitsigdata is true, which was the reverse
        signed = node.signrawtransaction(raw)['hex']
        assert_raises_jsonrpc(-22, "Inputs must not have scriptSigs and scriptWitnesses", node.converttopsbt, signed)
        assert_raises_jsonrpc(-22, "Inputs must not have scriptSigs and scriptWitnesses", node.converttopsbt, signed, False)
        assert_equal(node.converttopsbt(signed, True), node.converttopsbt(raw))

        # text after the base64 was dropped
        good = node.converttopsbt(raw)
        for tail in ("!!junk", " AAAA", "\n", "===="):
            assert_raises_jsonrpc(-22, "invalid base64", node.decodepsbt, good + tail)
        node.decodepsbt(good)

        # a global unknown and a sighash type were kept from the first of two only
        plain = psbt(tx)
        more = psbt(tx, glob=kv(b'\xf0\x01', b'\xaa'), ins=[kv(b'\x03', struct.pack('<I', 3))])
        for order in ([plain, more], [more, plain]):
            merged = node.decodepsbt(node.combinepsbt(order))
            assert_equal(merged['unknown'], {'f001': 'aa'})
            assert_equal(merged['inputs'][0]['sighash'], 'SINGLE')

        # a version other than 0 was kept as an unknown field and the PSBT read as version 0
        for version, ok in ((0, True), (1, False), (2, False)):
            versioned = psbt(tx, glob=kv(b'\xfb', struct.pack('<I', version)))
            if ok:
                assert_equal(node.decodepsbt(versioned)['unknown'], {'fb': '00000000'})
            else:
                assert_raises_jsonrpc(-22, "Unsupported version number", node.decodepsbt, versioned)
                assert_raises_jsonrpc(-22, "Unsupported version number", node.walletprocesspsbt, versioned)

        # a key given twice was read twice when its first value was empty: sighash 0, an empty
        # script, an empty witness or a witness utxo of the null output
        null_output = struct.pack('<q', -1) + b'\x00'
        fields = [('in', b'\x01', null_output), ('in', b'\x03', struct.pack('<I', 0)), ('in', b'\x04', b''),
                  ('in', b'\x05', b''), ('in', b'\x07', b''), ('in', b'\x08', b'\x00'),
                  ('out', b'\x00', b''), ('out', b'\x01', b'')]
        for where, key, value in fields:
            for count in (1, 2):
                field = [kv(key, value) * count]
                given = psbt(tx, ins=field) if where == 'in' else psbt(tx, outs=field)
                if count == 1:
                    node.decodepsbt(given)
                else:
                    assert_raises_jsonrpc(-22, "Duplicate Key", node.decodepsbt, given)
                    assert_raises_jsonrpc(-22, "Duplicate Key", node.combinepsbt, [given])

if __name__ == '__main__':
    PSBTEdgesTest().main()
