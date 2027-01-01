#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import hashlib

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxOut, COIN, FromHex, ToHex
from test_framework.script import CScript, OP_NOP9, OP_2DROP, OP_1


class CheckSigPQRaccoonGTest(BitcoinTestFramework):
    """A Raccoon-G output, bare and P2SH, signed by the node."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        # node 0 does not accept Raccoon-G and node 1 does
        self.nodes = start_nodes(2, self.options.tmpdir, [['-checksigpqraccoong=0'], []])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        off, on = self.nodes
        on.generate(70)
        self.sync_all()

        assert_raises_jsonrpc(-1, "Raccoon-G is not accepted on this chain", off.pqkeygen, 'raccoong')
        key = on.pqkeygen('raccoong')
        pubkey = hex_str_to_bytes(key['pubkey'])
        assert_equal(len(pubkey), 2144)
        assert_equal(len(key['seckey']), 2 * 64)
        redeem = CScript([bytes([0x06]) + hashlib.sha256(pubkey).digest(), OP_NOP9] + [OP_2DROP] * 7 + [OP_1])
        assert_equal(key['redeemScript'], bytes_to_hex_str(redeem))
        address = key['address']

        # one output to the address and one to the script itself
        p2sh = on.sendtoaddress(address, 100)
        tx = CTransaction()
        tx.vout.append(CTxOut(50 * COIN, redeem))
        bare = on.sendrawtransaction(on.signrawtransaction(on.fundrawtransaction(ToHex(tx))['hex'])['hex'])
        on.generate(1)
        self.sync_all()

        for txid, with_redeem in ((p2sh, True), (bare, False)):
            vout = [o['n'] for o in on.getrawtransaction(txid, 1)['vout']
                    if o['scriptPubKey']['hex'] in (bytes_to_hex_str(redeem), on.validateaddress(address)['scriptPubKey'])]
            assert_equal(len(vout), 1)
            value = on.getrawtransaction(txid, 1)['vout'][vout[0]]['value']
            raw = on.createrawtransaction([{'txid': txid, 'vout': vout[0]}], {on.getnewaddress(): value - 1})
            signed = on.pqsignrawtransaction(raw, 0, 'raccoong', key['pubkey'], key['seckey'])
            pushes = list(CScript(FromHex(CTransaction(), signed).vin[0].scriptSig))
            assert_equal([len(p) for p in pushes], [520] * 7 + [17] + [520] * 4 + [64] + ([len(redeem)] if with_redeem else []))
            assert_equal(b''.join(pushes[8:13]), pubkey)

            # a second signature differs, and a changed bit or another key's signature fails
            assert on.pqsignrawtransaction(raw, 0, 'raccoong', key['pubkey'], key['seckey']) != signed
            tx = FromHex(CTransaction(), signed)
            bad = list(pushes)
            bad[3] = bad[3][:100] + bytes([bad[3][100] ^ 1]) + bad[3][101:]
            tx.vin[0].scriptSig = bytes(CScript(bad))
            assert_raises_jsonrpc(-26, "Post-quantum signature check failed", on.sendrawtransaction, ToHex(tx))
            other = on.pqkeygen('raccoong')
            forged = on.pqsignrawtransaction(raw, 0, 'raccoong', key['pubkey'], other['seckey'])
            assert_raises_jsonrpc(-26, "Post-quantum signature check failed", on.sendrawtransaction, forged)

            # the node that does not accept Raccoon-G refuses the commitment, and the block below
            assert_raises_jsonrpc(-26, "Key commitment is not 33 bytes or names no algorithm", off.sendrawtransaction, signed)

            spent = on.sendrawtransaction(signed)
            assert spent in on.getrawmempool()
            on.generate(1)
            assert_equal(on.getrawtransaction(spent, 1)['confirmations'], 1)


if __name__ == '__main__':
    CheckSigPQRaccoonGTest().main()
