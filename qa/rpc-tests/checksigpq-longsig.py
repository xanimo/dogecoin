#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import hashlib

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, FromHex
from test_framework.script import CScript, OP_NOP9, OP_2DROP, OP_1


class CheckSigPQLongSigTest(BitcoinTestFramework):
    """A scriptSig over 1650 bytes at nodes that relay standard transactions only."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 4

    def setup_network(self, split=False):
        strict = ['-acceptnonstdtxn=0']
        self.nodes = start_nodes(4, self.options.tmpdir, [
            [], strict + ['-checksigpqshrincs=0'], strict + ['-checksigpqraccoong=0'], strict])
        for i in range(1, 4):
            connect_nodes_bi(self.nodes, 0, i)
        self.is_network_split = False
        self.sync_all()

    def fund(self, redeem):
        node = self.nodes[0]
        address = node.decodescript(bytes_to_hex_str(redeem))['p2sh']
        txid = node.sendtoaddress(address, 100)
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                if o['scriptPubKey'].get('addresses') == [address]]
        return node.createrawtransaction([{'txid': txid, 'vout': vout[0]}], {node.getnewaddress(): 99})

    def run_test(self):
        node, no_shrincs, no_raccoong, every = self.nodes
        node.generate(70)

        # a signed SHRINCS spend
        key = node.pqkeygen('shrincs')
        pubkey = hex_str_to_bytes(key['pubkey'])
        redeem = CScript([bytes([0x04]) + hashlib.sha256(pubkey).digest(), OP_NOP9] + [OP_2DROP] * 7 + [OP_1])
        shrincs_raw = self.fund(redeem)

        # and a signed Raccoon-G spend
        rkey = node.pqkeygen('raccoong')
        pubkey = hex_str_to_bytes(rkey['pubkey'])
        redeem = CScript([bytes([0x06]) + hashlib.sha256(pubkey).digest(), OP_NOP9] + [OP_2DROP] * 7 + [OP_1])
        raccoong_raw = self.fund(redeem)

        node.generate(1)
        self.sync_all()
        shrincs = node.pqsignrawtransaction(shrincs_raw, 0, 'shrincs', key['pubkey'], key['seckey'])
        assert len(FromHex(CTransaction(), shrincs).vin[0].scriptSig) > 1650
        raccoong = node.pqsignrawtransaction(raccoong_raw, 0, 'raccoong', rkey['pubkey'], rkey['seckey'])
        assert_equal(len(FromHex(CTransaction(), raccoong).vin[0].scriptSig), 5880)

        # refused for its size where its algorithm is off
        assert_raises_jsonrpc(-26, "bad-txns-nonstandard-inputs", no_shrincs.sendrawtransaction, shrincs)
        assert_raises_jsonrpc(-26, "bad-txns-nonstandard-inputs", no_raccoong.sendrawtransaction, raccoong)

        # and accepted where it is on
        for on, signed in ((no_shrincs, raccoong), (every, raccoong), (no_raccoong, shrincs), (every, shrincs)):
            assert on.sendrawtransaction(signed) in on.getrawmempool()

if __name__ == '__main__':
    CheckSigPQLongSigTest().main()
