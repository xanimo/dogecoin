#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# A PSBT that carries a witness program of a version or a size the node has no type for.
#
# Solver returned for such a script without setting the type, and decodepsbt names the
# type of every script it shows without asking whether one was found. It read a value
# nothing had set, which named no type, and the RPC failed on a null string:
#
#   basic_string: construction from null is not valid
#
# with a standard library that checks for one. So a PSBT with such a script as a redeem
# script, a witness script or the script of a witness output could not be looked at.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import base64, struct


def compact(n):
    return bytes([n]) if n < 0xfd else b"\xfd" + struct.pack("<H", n)


def kv(key, value):
    return compact(len(key)) + key + compact(len(value)) + value


def psbt(input_fields, output_fields):
    tx = struct.pack("<i", 1) + compact(1) + b"\x11" * 32 + struct.pack("<I", 0) + compact(0) + struct.pack("<I", 0xffffffff)
    tx += compact(1) + struct.pack("<q", 1000) + compact(1) + b"\x51" + struct.pack("<I", 0)
    out = b"psbt\xff" + kv(b"\x00", tx) + b"\x00"
    out += b"".join(kv(k, v) for k, v in input_fields) + b"\x00"
    out += b"".join(kv(k, v) for k, v in output_fields) + b"\x00"
    return base64.b64encode(out).decode()


class PSBTWitnessProgramTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir)
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        # version 1 with a 32-byte program, and version 0 with one that is neither 20 nor 32
        for script in (b"\x51\x20" + b"\xab" * 32, b"\x00\x03\xaa\xbb\xcc"):
            utxo = struct.pack("<q", 5000) + compact(len(script)) + script
            shown = node.decodepsbt(psbt([(b"\x04", script)], []))
            assert_equal(shown["inputs"][0]["redeem_script"]["type"], "nonstandard")
            shown = node.decodepsbt(psbt([(b"\x01", utxo)], []))
            assert_equal(shown["inputs"][0]["witness_utxo"]["scriptPubKey"]["type"], "nonstandard")
            assert_equal(shown["inputs"][0]["witness_utxo"]["scriptPubKey"]["hex"], bytes_to_hex_str(script))
            shown = node.decodepsbt(psbt([], [(b"\x00", script)]))
            assert_equal(shown["outputs"][0]["redeem_script"]["type"], "nonstandard")
            shown = node.decodepsbt(psbt([], [(b"\x01", script)]))
            assert_equal(shown["outputs"][0]["witness_script"]["type"], "nonstandard")
            assert_equal(shown["outputs"][0]["witness_script"]["hex"], bytes_to_hex_str(script))
            # and as the previous output of an input to sign, which reads the type the same way
            raw = node.createrawtransaction([{"txid": "11" * 32, "vout": 0}], {node.getnewaddress(): 1})
            signed = node.signrawtransaction(raw, [{"txid": "11" * 32, "vout": 0, "scriptPubKey": bytes_to_hex_str(script), "amount": 2}])
            assert_equal(signed["complete"], False)
        print("decodepsbt shows a witness program of an unknown version or size as nonstandard, in each of the four places")


if __name__ == '__main__':
    PSBTWitnessProgramTest().main()
