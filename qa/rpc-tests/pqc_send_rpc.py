#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""
Integration tests for the PQC wallet RPC commands:
  generatepqccommitment
  sendpqccommitment
  sendpqcreveal

These tests require a running dogecoind node compiled with ENABLE_LIBOQS.
If the node binary does not expose the PQC RPCs the test is skipped
gracefully (exit 0 with a SKIP message).

Test scenarios
--------------
1. generatepqccommitment — correct output format and known-vector values.
2. sendpqccommitment and sendpqcreveal fail closed until the RPC API can
   construct, sign, and verify the version-2 TX_BASE carrier flow.
"""

import hashlib
import sys

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    start_nodes,
    assert_equal,
    JSONRPCException,
)


# Helpers

def _sha256_natural(pubkey_hex: str, sig_hex: str) -> str:
    """SHA256(pubkey||sig) — natural byte order (wire order in scriptPubKey)."""
    return hashlib.sha256(
        bytes.fromhex(pubkey_hex) + bytes.fromhex(sig_hex)
    ).digest().hex()


def _expected_script(algo: str, pubkey_hex: str, sig_hex: str) -> str:
    tag_map = {
        "falcon512": "464c4331", "flc1": "464c4331",
        "mldsa44": "44494c32", "dilithium2": "44494c32", "dil2": "44494c32",
        "raccoong44": "52434734", "rcg4": "52434734",
    }
    tag = tag_map[algo.lower()]
    sha = _sha256_natural(pubkey_hex, sig_hex)
    return "6a24" + tag + sha


# Test class

class PQCSendRPCTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir)
        self.is_network_split = False

    # Helpers

    def _check_pqc_available(self):
        """Return False (and print SKIP) if PQC RPCs are not compiled in."""
        try:
            self.nodes[0].generatepqccommitment("falcon512", "aa55", "bb66")
            return True
        except JSONRPCException as exc:
            if "Method not found" in str(exc) or "method not found" in str(exc):
                print("SKIP: PQC RPCs not available (node not built with ENABLE_LIBOQS)")
                return False
            raise

    # generatepqccommitment

    def _test_generate_commitment(self):
        node = self.nodes[0]

        # known-vector: falcon512
        result = node.generatepqccommitment("falcon512", "aa55", "bb66")
        assert "algorithm" in result, "missing 'algorithm' key"
        assert "commitment" in result, "missing 'commitment' key"
        assert "scriptPubKey" in result, "missing 'scriptPubKey' key"

        assert_equal(result["commitment"], _sha256_natural("aa55", "bb66"))
        assert_equal(result["scriptPubKey"], _expected_script("falcon512", "aa55", "bb66"))
        assert "FLC1" in result["algorithm"].upper()

        # alias flc1 produces the same output
        result_alias = node.generatepqccommitment("flc1", "aa55", "bb66")
        assert_equal(result["commitment"],   result_alias["commitment"])
        assert_equal(result["scriptPubKey"], result_alias["scriptPubKey"])

        # dilithium2 tag
        result_dil = node.generatepqccommitment("dilithium2", "aa55", "bb66")
        assert result_dil["scriptPubKey"].startswith("6a2444494c32"), \
            "dilithium2 script must start with OP_RETURN PUSH36 DIL2"
        assert_equal(result_dil["commitment"], _sha256_natural("aa55", "bb66"))

        # dil2 alias
        result_dil2 = node.generatepqccommitment("dil2", "aabb", "ccdd")
        result_dil_full = node.generatepqccommitment("dilithium2", "aabb", "ccdd")
        assert_equal(result_dil2["commitment"],   result_dil_full["commitment"])
        assert_equal(result_dil2["scriptPubKey"], result_dil_full["scriptPubKey"])
        result_mldsa44 = node.generatepqccommitment("mldsa44", "aabb", "ccdd")
        assert_equal(result_mldsa44["algorithm"], "ML-DSA-44/DIL2")
        assert_equal(result_mldsa44["scriptPubKey"], result_dil_full["scriptPubKey"])

        # script is always 38 bytes (76 hex chars)
        assert_equal(len(result["scriptPubKey"]), 76)

        # commitment is always 32 bytes (64 hex chars)
        assert_equal(len(result["commitment"]), 64)

        # different inputs produce different commitment
        result2 = node.generatepqccommitment("falcon512", "aabb", "ccdd")
        assert result["commitment"] != result2["commitment"], \
            "different inputs must give different commitments"

        # error: unknown algorithm
        try:
            node.generatepqccommitment("unknown_algo", "aa55", "bb66")
            raise AssertionError("expected RPC error for unknown algorithm")
        except JSONRPCException as exc:
            assert "Unknown PQC algorithm" in str(exc) or "unknown" in str(exc).lower(), \
                f"unexpected error message: {exc}"

        # error: non-hex pubkey
        try:
            node.generatepqccommitment("falcon512", "zzzz", "bb66")
            raise AssertionError("expected RPC error for non-hex pubkey")
        except JSONRPCException as exc:
            assert "hex" in str(exc).lower(), f"unexpected error: {exc}"

        # error: non-hex signature
        try:
            node.generatepqccommitment("falcon512", "aa55", "zzzz")
            raise AssertionError("expected RPC error for non-hex signature")
        except JSONRPCException as exc:
            assert "hex" in str(exc).lower(), f"unexpected error: {exc}"

        print("  generatepqccommitment: PASS")

    # sendpqccommitment

    def _test_send_commitment(self):
        node = self.nodes[0]
        mempool_before = set(node.getrawmempool())
        try:
            node.sendpqccommitment(node.getnewaddress(), 4.0, "falcon512", "aa55", "bb66")
            raise AssertionError("legacy sendpqccommitment must fail closed")
        except JSONRPCException as exc:
            assert "disabled" in str(exc).lower(), f"unexpected error: {exc}"
        assert_equal(set(node.getrawmempool()), mempool_before)
        print("  sendpqccommitment fail-closed: PASS")

    # sendpqcreveal

    def _test_send_reveal(self, txc_txid: str):
        node = self.nodes[0]
        mempool_before = set(node.getrawmempool())
        try:
            node.sendpqcreveal(txc_txid, "falcon512", "aa55", "bb66")
            raise AssertionError("legacy sendpqcreveal must fail closed")
        except JSONRPCException as exc:
            assert "disabled" in str(exc).lower(), f"unexpected error: {exc}"
        assert_equal(set(node.getrawmempool()), mempool_before)
        print("  sendpqcreveal fail-closed: PASS")

    # Main entry point

    def run_test(self):
        if not self._check_pqc_available():
            return

        print("Testing generatepqccommitment...")
        self._test_generate_commitment()

        print("Testing sendpqccommitment fail-closed...")
        self._test_send_commitment()

        print("Testing sendpqcreveal fail-closed...")
        self._test_send_reveal("00" * 32)

        print("All PQC send RPC tests PASSED")


if __name__ == "__main__":
    PQCSendRPCTest().main()
