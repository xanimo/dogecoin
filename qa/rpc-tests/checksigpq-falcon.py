#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, FromHex, ToHex
from test_framework.script import CScript
from test_framework.blocktools import create_block, create_coinbase


class CheckSigPQFalconTest(BitcoinTestFramework):
    """A Falcon-512 output on a chain that does not accept Falcon-512."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        # node 0 does not accept Falcon-512 and node 1 does
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [['-checksigpqfalcon=0'], []])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        off, on = self.nodes
        off.generate(70)
        self.sync_all()

        assert_raises_jsonrpc(-1, "Falcon-512 is not accepted on this chain", off.pqkeygen, 'falcon512')
        key = on.pqkeygen('falcon512')

        txid = off.sendtoaddress(key['address'], 100)
        off.generate(1)
        self.sync_all()
        vouts = [o['n'] for o in off.getrawtransaction(txid, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [key['address']]]
        assert_equal(len(vouts), 1)
        raw = off.createrawtransaction([{'txid': txid, 'vout': vouts[0]}], {off.getnewaddress(): 99})

        # a signed spend is not relayed where the algorithm is not accepted
        signed = on.pqsignrawtransaction(raw, 0, 'falcon512', key['pubkey'], key['seckey'])
        assert_raises_jsonrpc(-26, "Key commitment reserved for soft-fork upgrades", off.sendrawtransaction, signed)

        # the same spend with the signature zeroed
        tx = FromHex(CTransaction(), signed)
        pushes = list(CScript(tx.vin[0].scriptSig))
        nsig = len(pushes) - (len(key['pubkey']) // 2 + 519) // 520 - 1
        tx.vin[0].scriptSig = bytes(CScript([bytes(len(p)) for p in pushes[:nsig]] + pushes[nsig:]))
        tx.rehash()
        assert_raises_jsonrpc(-26, "Key commitment reserved for soft-fork upgrades", off.sendrawtransaction, ToHex(tx))
        assert_raises_jsonrpc(-26, "Post-quantum signature check failed", on.sendrawtransaction, ToHex(tx))

        # a block carrying it is refused where Falcon-512 is accepted and accepted where it is not
        tip = off.getblock(off.getbestblockhash())
        block = create_block(int(tip['hash'], 16), create_coinbase(tip['height'] + 1), tip['time'] + 1)
        block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        assert on.submitblock(ToHex(block)) is not None
        assert_equal(on.getbestblockhash(), tip['hash'])
        assert_equal(off.submitblock(ToHex(block)), None)
        assert_equal(off.getbestblockhash(), block.hash)
        assert_equal(off.getrawtransaction(tx.hash, 1)['confirmations'], 1)


if __name__ == '__main__':
    CheckSigPQFalconTest().main()
