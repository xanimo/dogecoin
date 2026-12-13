#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxOut, COIN, FromHex, ToHex
from test_framework.script import CScript


class CheckSigPQHybridTest(BitcoinTestFramework):
    """Spends outputs that need a post-quantum signature and an ECDSA one."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        # the second node relays standard transactions only
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [[], ["-acceptnonstdtxn=0"]])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def refusal(self, tx):
        try:
            self.nodes[0].sendrawtransaction(ToHex(tx))
        except JSONRPCException as e:
            return e.error['message']
        return None

    def spend(self, alg, p2sh):
        node = self.nodes[0]
        address = node.getnewaddress()
        ecpub = node.validateaddress(address)['pubkey']
        key = node.pqkeygen(alg, ecpub)
        assert key['scriptPubKey'] != node.pqkeygen(alg)['scriptPubKey']
        assert_equal(node.decodescript(key['scriptPubKey'])['type'], 'pq_pubkeyhash')

        script = key['scriptPubKey']
        if p2sh:
            script = node.validateaddress(key['address'])['scriptPubKey']
        tx = CTransaction()
        tx.vout.append(CTxOut(100 * COIN, hex_str_to_bytes(script)))
        txid = node.sendrawtransaction(node.signrawtransaction(node.fundrawtransaction(ToHex(tx))['hex'])['hex'])
        self.sync_all()
        assert txid in self.nodes[1].getrawmempool()
        node.generate(1)
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey']['hex'] == script][0]

        raw = node.createrawtransaction([{'txid': txid, 'vout': vout}], {node.getnewaddress(): 99})
        args = [raw, 0, alg, key['pubkey'], key['seckey']]
        signed = node.pqsignrawtransaction(*args, node.dumpprivkey(address))
        pushes = list(CScript(FromHex(CTransaction(), signed).vin[0].scriptSig))

        # the post-quantum signature alone, made for the script without the ECDSA check
        assert self.refusal(FromHex(CTransaction(), node.pqsignrawtransaction(*args))) is not None
        # both signatures, with the ECDSA one from another key
        other = node.dumpprivkey(node.getnewaddress())
        assert self.refusal(FromHex(CTransaction(), node.pqsignrawtransaction(*args, other))) is not None
        # one bit of each signature flipped
        for i, reason in ((0, ""), (2, "Post-quantum signature check failed")):
            tx = FromHex(CTransaction(), signed)
            bad = bytearray(pushes[i])
            bad[20] ^= 1
            tx.vin[0].scriptSig = bytes(CScript(pushes[:i] + [bytes(bad)] + pushes[i + 1:]))
            refusal = self.refusal(tx)
            assert refusal is not None and reason in refusal, refusal

        # the signed spend is standard, relays and confirms
        spend = node.sendrawtransaction(signed)
        self.sync_all()
        assert spend in self.nodes[1].getrawmempool()
        self.nodes[1].generate(1)
        self.sync_all()
        assert_equal(node.getrawtransaction(spend, 1)['confirmations'], 1)
        return len(script) // 2, len(signed) // 2

    def run_test(self):
        self.nodes[0].generate(70)
        self.sync_all()
        for alg in ['mldsa44', 'mldsa87', 'slhdsa128s', 'falcon512']:
            print("%s with ECDSA: script %d bytes, spend %d bytes" % ((alg,) + self.spend(alg, False)))
            print("%s with ECDSA in P2SH: script %d bytes, spend %d bytes" % ((alg,) + self.spend(alg, True)))


if __name__ == '__main__':
    CheckSigPQHybridTest().main()
