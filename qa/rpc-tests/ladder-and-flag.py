#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxOut, COIN, FromHex, ToHex
from test_framework.script import CScript, OP_NOP9
from test_framework import scrypt_auxpow

START = 100      # start height of all three on regtest
REQUIRED = 750   # nDeploymentThreshold on regtest
LOCK_IN = 100    # nDeploymentLockIn and nCheckSigPQLockIn on regtest
FLAG = 0x40
OFF = ["-checksigpqheight=1000000"]

ENFORCED = "Key commitment reserved for soft-fork upgrades"
NOP = "NOPx reserved for soft-fork upgrades"


class LadderAndFlagTest(BitcoinTestFramework):
    """The ladder and the flag are counted in one base version and neither counts for the other."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self, split=False):
        # three chains: a node that signals by itself, the flag alone, and the top rung alone
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [
            OFF + ["-signaldeployments=1"],
            OFF + ["-blockversion=%d" % (4 | FLAG)],
            OFF + ["-blockversion=6"]])
        self.is_network_split = True

    def refusal(self, node, tx):
        try:
            node.sendrawtransaction(ToHex(tx))
        except JSONRPCException as e:
            return e.error['message']
        return None

    def spend(self, node):
        # an output that only the opcode treats as a key commitment
        redeem = CScript([bytes([0x06]) + bytes(32), OP_NOP9])
        address = node.decodescript(bytes_to_hex_str(redeem))['p2sh']
        txid = node.sendtoaddress(address, 100)
        node.generate(1)
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                if o['scriptPubKey'].get('addresses') == [address]][0]
        tx = FromHex(CTransaction(), node.createrawtransaction([{'txid': txid, 'vout': vout}], {node.getnewaddress(): 99}))
        tx.vin[0].scriptSig = bytes(CScript([bytes(redeem)]))
        return tx

    def spend_signed(self, node):
        # a bare ML-DSA-44 output, spent in a block that carries a HogEx
        key = node.pqkeygen('mldsa44')
        tx = CTransaction()
        tx.vout.append(CTxOut(100 * COIN, hex_str_to_bytes(key['scriptPubKey'])))
        txid = node.sendrawtransaction(node.signrawtransaction(node.fundrawtransaction(ToHex(tx))['hex'])['hex'])
        node.generate(1)
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey']['hex'] == key['scriptPubKey']][0]
        raw = node.createrawtransaction([{'txid': txid, 'vout': vout}], {node.getnewaddress(): 99})
        signed = node.pqsignrawtransaction(raw, 0, 'mldsa44', key['pubkey'], key['seckey'])
        tx = FromHex(CTransaction(), signed)
        script = bytearray(tx.vin[0].scriptSig)
        script[100] ^= 1
        tx.vin[0].scriptSig = bytes(script)
        assert "Post-quantum signature check failed" in self.refusal(node, tx)
        spend = node.sendrawtransaction(signed)
        block = node.getblock(node.generate(1)[0])
        assert spend in block['tx']
        assert_equal(len(block['tx']), 3)

    def witness_spend(self, node):
        # a P2SH-P2WPKH output and its spend, left in the pool
        address = node.addwitnessaddress(node.getnewaddress())
        txid = node.sendtoaddress(address, 100)
        node.generate(1)
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                if o['scriptPubKey'].get('addresses') == [address]][0]
        raw = node.createrawtransaction([{'txid': txid, 'vout': vout}], {node.getnewaddress(): 99})
        signed = node.signrawtransaction(raw)
        assert signed['complete']
        assert len(FromHex(CTransaction(), signed['hex']).wit.vtxinwit) > 0
        return node.sendrawtransaction(signed['hex'])

    def mine_witness(self, node):
        spend = self.witness_spend(node)
        # a template has it for a client that knows the rule, and not for one that does not
        connect_nodes(node, 1)  # a template is refused without a peer
        with_rule = node.getblocktemplate({'rules': ['segwit']})
        assert spend in [t['txid'] for t in with_rule['transactions']]
        assert 'default_witness_commitment' in with_rule
        assert spend not in [t['txid'] for t in node.getblocktemplate()['transactions']]
        assert spend in node.getblock(node.generate(1)[0])['tx']

        # and a block made for a merged miner has it
        spend = self.witness_spend(node)
        aux = node.createauxblock(node.getnewaddress())
        apow = scrypt_auxpow.computeAuxpowWithChainId(aux['hash'], scrypt_auxpow.reverseHex(aux['target']), "98", True)
        assert node.submitauxblock(aux['hash'], apow)
        assert_equal(node.getbestblockhash(), aux['hash'])
        assert spend in node.getblock(aux['hash'])['tx']

    def mweb_active(self, node):
        # an empty block carries a HogEx once MWEB is active
        return len(node.getblock(node.getbestblockhash())["tx"]) >= 2

    def run_test(self):
        txs = []
        for node in self.nodes:
            node.generate(START - 1)
            txs.append(self.spend(node))
            # two blocks before the rules apply, with every threshold met at START + REQUIRED - 1
            node.generate(START + REQUIRED + LOCK_IN - 2 - node.getblockcount())
            assert not self.mweb_active(node)
        for node, tx in zip(self.nodes, txs):
            assert NOP in self.refusal(node, tx)
            node.generate(2)

        both, flag, rung = self.nodes
        # the node left to itself set the top rung and the flag, and has all three
        assert_equal(both.getblock(both.getbestblockhash())['version'] & 0xff, 6 | FLAG)
        assert self.mweb_active(both)
        assert ENFORCED in self.refusal(both, txs[0])
        self.spend_signed(both)
        # the flag alone is no rung
        assert not self.mweb_active(flag)
        assert ENFORCED in self.refusal(flag, txs[1])
        # and the rung alone is not the flag
        assert self.mweb_active(rung)
        assert NOP in self.refusal(rung, txs[2])
        # every version in these chains is one the nodes know
        for node in self.nodes:
            assert "Unknown block versions" not in node.getmininginfo()['errors']
        self.mine_witness(both)


if __name__ == '__main__':
    LadderAndFlagTest().main()
