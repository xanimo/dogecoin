#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxOut, COIN, FromHex, ToHex
from test_framework.script import CScript, OP_NOP9
from test_framework.blocktools import create_block, create_coinbase


class CheckSigPQTest(BitcoinTestFramework):
    """Spends outputs locked to Falcon-512 and SLH-DSA-SHA2-128s keys through a node."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def spend(self, alg):
        node = self.nodes[0]
        key = node.pqkeygen(alg)

        txid = node.sendtoaddress(key['address'], 100)
        node.generate(1)
        vouts = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [key['address']]]
        assert_equal(len(vouts), 1)

        raw = node.createrawtransaction([{'txid': txid, 'vout': vouts[0]}], {node.getnewaddress(): 99})

        signed = node.pqsignrawtransaction(raw, 0, alg, key['pubkey'], key['seckey'])

        # no signature: the pushes are in place and the signature's are zero, so only the
        # opcode refuses it, where a NOP9 would let it through
        tx = FromHex(CTransaction(), signed)
        pushes = list(CScript(tx.vin[0].scriptSig))
        nsig = len(pushes) - (len(key['pubkey']) // 2 + 519) // 520 - 1
        tx.vin[0].scriptSig = bytes(CScript([bytes(len(p)) for p in pushes[:nsig]] + pushes[nsig:]))
        assert_raises_jsonrpc(-26, "Post-quantum signature check failed", node.sendrawtransaction, ToHex(tx))

        # one bit of the signature flipped
        tx = FromHex(CTransaction(), signed)
        script = bytearray(tx.vin[0].scriptSig)
        script[100] ^= 1
        tx.vin[0].scriptSig = bytes(script)
        assert_raises_jsonrpc(-26, "Post-quantum signature check failed", node.sendrawtransaction, ToHex(tx))

        # a signature over a different transaction
        other = node.createrawtransaction([{'txid': txid, 'vout': vouts[0]}], {node.getnewaddress(): 98})
        other = FromHex(CTransaction(), node.pqsignrawtransaction(other, 0, alg, key['pubkey'], key['seckey']))
        tx = FromHex(CTransaction(), raw)
        tx.vin[0].scriptSig = other.vin[0].scriptSig
        assert_raises_jsonrpc(-26, "Post-quantum signature check failed", node.sendrawtransaction, ToHex(tx))

        # the signed spend relays and confirms on both nodes
        spend = node.sendrawtransaction(signed)
        self.sync_all()
        assert spend in self.nodes[1].getrawmempool()
        self.nodes[1].generate(1)
        self.sync_all()
        assert_equal(node.getrawtransaction(spend, 1)['confirmations'], 1)
        return len(signed) // 2

    def unknown_algorithm(self):
        # an algorithm byte left for a soft fork passes in a block and is not relayed
        node = self.nodes[0]
        redeem = CScript([bytes([0x80]) + bytes(32), OP_NOP9])
        address = node.decodescript(bytes_to_hex_str(redeem))['p2sh']
        txid = node.sendtoaddress(address, 100)
        node.generate(1)
        vouts = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [address]]
        tx = FromHex(CTransaction(), node.createrawtransaction([{'txid': txid, 'vout': vouts[0]}], {node.getnewaddress(): 99}))
        tx.vin[0].scriptSig = bytes(CScript([bytes(redeem)]))
        tx.rehash()
        assert_raises_jsonrpc(-26, "Key commitment reserved for soft-fork upgrades", node.sendrawtransaction, ToHex(tx))

        tip = node.getblock(node.getbestblockhash())
        block = create_block(int(tip['hash'], 16), create_coinbase(tip['height'] + 1), tip['time'] + 1)
        block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        assert_equal(node.submitblock(ToHex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash)
        self.sync_all()

    def spend_bare(self, alg):
        # the script pqkeygen gives, in the output itself and not behind its 160-bit hash
        node = self.nodes[0]
        key = node.pqkeygen(alg)
        assert_equal(key['scriptPubKey'], key['redeemScript'])
        tx = CTransaction()
        tx.vout.append(CTxOut(100 * COIN, hex_str_to_bytes(key['scriptPubKey'])))
        funded = node.fundrawtransaction(ToHex(tx))['hex']
        txid = node.sendrawtransaction(node.signrawtransaction(funded)['hex'])
        self.sync_all()
        assert txid in self.nodes[1].getrawmempool()
        node.generate(1)
        vouts = [o['n'] for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey']['hex'] == key['scriptPubKey']]
        assert_equal(len(vouts), 1)
        assert_equal(node.getrawtransaction(txid, 1)['vout'][vouts[0]]['scriptPubKey']['type'], 'pq')

        raw = node.createrawtransaction([{'txid': txid, 'vout': vouts[0]}], {node.getnewaddress(): 99})
        signed = node.pqsignrawtransaction(raw, 0, alg, key['pubkey'], key['seckey'])
        tx = FromHex(CTransaction(), signed)
        pushes = list(CScript(tx.vin[0].scriptSig))
        npub = (len(key['pubkey']) // 2 + 519) // 520
        assert_equal(b''.join(pushes[-npub:]), hex_str_to_bytes(key['pubkey']))

        # no signature, and the script pushed as a P2SH spend would
        tx.vin[0].scriptSig = bytes(CScript([bytes(len(p)) for p in pushes[:-npub]] + pushes[-npub:]))
        assert_raises_jsonrpc(-26, "Post-quantum signature check failed", node.sendrawtransaction, ToHex(tx))
        tx.vin[0].scriptSig = bytes(CScript(pushes + [hex_str_to_bytes(key['scriptPubKey'])]))
        assert_raises_jsonrpc(-26, "", node.sendrawtransaction, ToHex(tx))

        spend = node.sendrawtransaction(signed)
        self.sync_all()
        assert spend in self.nodes[1].getrawmempool()
        self.nodes[1].generate(1)
        self.sync_all()
        assert_equal(node.getrawtransaction(spend, 1)['confirmations'], 1)
        return len(signed) // 2

    def run_test(self):
        self.nodes[0].generate(70)
        self.sync_all()
        for alg in ['falcon512', 'slhdsa128s', 'mldsa44', 'mldsa87']:
            size = self.spend(alg)
            print("%s spend: %d bytes" % (alg, size))
            size = self.spend_bare(alg)
            print("%s bare spend: %d bytes" % (alg, size))
        self.unknown_algorithm()


if __name__ == '__main__':
    CheckSigPQTest().main()
