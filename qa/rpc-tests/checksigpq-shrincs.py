#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import hashlib

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxOut, COIN, FromHex, ToHex
from test_framework.script import CScript, OP_NOP9, OP_2DROP, OP_1
from test_framework.blocktools import create_block, create_coinbase


class CheckSigPQShrincsTest(BitcoinTestFramework):
    """A SHRINCS output on a chain that accepts SHRINCS and on one that does not."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 4

    def setup_network(self, split=False):
        # node 0 does not accept SHRINCS and node 1 does
        self.nodes = start_nodes(2, self.options.tmpdir, [['-checksigpqshrincs=0'], []])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        off, on = self.nodes
        off.generate(70)
        self.sync_all()

        assert_raises_jsonrpc(-1, "SHRINCS is not accepted on this chain", off.pqkeygen, 'shrincs')
        key = on.pqkeygen('shrincs')
        pubkey = hex_str_to_bytes(key['pubkey'])
        assert_equal(len(pubkey), 48)
        assert_equal(len(key['seckey']), 2 * 82)
        redeem = CScript([bytes([0x04]) + hashlib.sha256(pubkey).digest(), OP_NOP9] + [OP_2DROP] * 7 + [OP_1])
        assert_equal(key['redeemScript'], bytes_to_hex_str(redeem))
        address = off.decodescript(bytes_to_hex_str(redeem))['p2sh']
        assert_equal(key['address'], address)
        txid = off.sendtoaddress(address, 100)
        spare = off.sendtoaddress(address, 50)
        off.generate(1)
        self.sync_all()
        vouts = [o['n'] for o in off.getrawtransaction(txid, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [address]]
        assert_equal(len(vouts), 1)
        raw = off.createrawtransaction([{'txid': txid, 'vout': vouts[0]}], {off.getnewaddress(): 99})

        # the shortest signature and its hash type, all zero past the first byte, in twelve pushes
        sig = bytes([254]) + bytes(547) + bytes([1])
        pushes = [sig[:520], sig[520:]] + [b''] * 10
        tx = FromHex(CTransaction(), raw)
        tx.vin[0].scriptSig = bytes(CScript(pushes + [pubkey, bytes(redeem)]))
        tx.rehash()
        assert_raises_jsonrpc(-26, "Key commitment reserved for soft-fork upgrades", off.sendrawtransaction, ToHex(tx))
        assert_raises_jsonrpc(-26, "Post-quantum signature check failed", on.sendrawtransaction, ToHex(tx))

        # a block carrying it is refused where SHRINCS is accepted and accepted where it is not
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

        # the other output, signed: the stateless signature and its hash type in twelve pushes
        off.invalidateblock(block.hash)
        vouts = [o['n'] for o in on.getrawtransaction(spare, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [address]]
        raw = on.createrawtransaction([{'txid': spare, 'vout': vouts[0]}], {on.getnewaddress(): 49})
        signed = on.pqsignrawtransaction(raw, 0, 'shrincs', key['pubkey'], key['seckey'])
        pushes = list(CScript(FromHex(CTransaction(), signed).vin[0].scriptSig))
        assert_equal([len(p) for p in pushes], [520] * 11 + [58, 48, len(redeem)])
        assert_equal(pushes[0][0], 255)
        assert_raises_jsonrpc(-26, "Key commitment reserved for soft-fork upgrades", off.sendrawtransaction, signed)

        # a second signature of the same spend differs, and one changed bit fails
        assert on.pqsignrawtransaction(raw, 0, 'shrincs', key['pubkey'], key['seckey']) != signed
        tx = FromHex(CTransaction(), signed)
        pushes[3] = pushes[3][:100] + bytes([pushes[3][100] ^ 1]) + pushes[3][101:]
        tx.vin[0].scriptSig = bytes(CScript(pushes))
        assert_raises_jsonrpc(-26, "Post-quantum signature check failed", on.sendrawtransaction, ToHex(tx))

        spent = on.sendrawtransaction(signed)
        on.generate(1)
        self.sync_all()
        assert_equal(on.getrawtransaction(spent, 1)['confirmations'], 1)
        assert_equal(off.getbestblockhash(), on.getbestblockhash())

        # a bare SHRINCS output is standard only where SHRINCS is accepted
        tx = CTransaction()
        tx.vout.append(CTxOut(10 * COIN, redeem))
        bare = on.signrawtransaction(on.fundrawtransaction(ToHex(tx))['hex'])['hex']
        self.nodes.append(start_node(2, self.options.tmpdir, ['-checksigpqshrincs=0', '-acceptnonstdtxn=0']))
        self.nodes.append(start_node(3, self.options.tmpdir, ['-acceptnonstdtxn=0']))
        for strict in self.nodes[2:]:
            connect_nodes_bi(self.nodes, 1, self.nodes.index(strict))
        sync_blocks(self.nodes)
        assert_raises_jsonrpc(-26, "scriptpubkey", self.nodes[2].sendrawtransaction, bare)
        txid = self.nodes[3].sendrawtransaction(bare)
        assert txid in self.nodes[3].getrawmempool()


if __name__ == '__main__':
    CheckSigPQShrincsTest().main()
