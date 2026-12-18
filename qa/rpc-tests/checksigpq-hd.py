#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

ACTIVATION = 120
SEED = '000102030405060708090a0b0c0d0e0f'


class CheckSigPQHDTest(BitcoinTestFramework):
    """Keys derived from a seed, their addresses, and a payment to one and out of it."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, [["-checksigpqheight=%d" % ACTIVATION]])
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(101)

        # a seed and a path give one key, and another path or algorithm gives another
        key = node.pqkeygen('mldsa44', SEED, "m/0'/3'/1'")
        assert_equal(key, node.pqkeygen('mldsa44', SEED, "m/0'/3'/1'"))
        assert_equal(key, node.pqkeygen('mldsa44', SEED, "m/0h/3h/1h"))
        assert key['pubkey'] != node.pqkeygen('mldsa44', SEED, "m/0'/3'/2'")['pubkey']
        assert key['pubkey'] != node.pqkeygen('mldsa44', SEED)['pubkey']
        assert key['pubkey'] != node.pqkeygen('mldsa44', SEED[:-2] + '10', "m/0'/3'/1'")['pubkey']
        assert key['pubkey'] != node.pqkeygen('mldsa44')['pubkey']
        assert_equal(node.pqkeygen('mldsa44', SEED), node.pqkeygen('mldsa44', SEED, 'm'))
        for path in ["m/0", "m/0'/3", "0'", "m/"]:
            assert_raises_jsonrpc(-8, "each of them hardened", node.pqkeygen, 'mldsa44', SEED, path)
        assert_raises_jsonrpc(-8, "seed is 16 to 64 bytes", node.pqkeygen, 'mldsa44', SEED[:-2])

        # the commitments of a run of children are those of the keys, and carry no key
        listed = node.pqcommitments('mldsa44', SEED, "m/0'/3'", 3)
        assert_equal([e['path'] for e in listed], ["m/0'/3'/0'", "m/0'/3'/1'", "m/0'/3'/2'"])
        assert_equal(listed[1], {'path': "m/0'/3'/1'", 'commitment': key['commitment'], 'pqaddress': key['pqaddress']})
        assert_equal(node.pqcommitments('mldsa44', SEED, "m/0'/3'", 1, 1), [listed[1]])
        assert_raises_jsonrpc(-8, "count is 1 to 1000", node.pqcommitments, 'mldsa44', SEED, "m", 0)
        assert_raises_jsonrpc(-8, "count is 1 to 1000", node.pqcommitments, 'mldsa44', SEED, "m", 2, 2**31 - 1)

        # the address is the commitment under the chain's prefix
        address = key['pqaddress']
        assert address.startswith('rdpq1') and len(address) == 64

        # not valid, and no payment to it, before the opcode is enforced, when anyone could spend the output
        assert_equal(node.validateaddress(address), {'isvalid': False})
        assert_raises_jsonrpc(-1, "OP_CHECKSIGPQVERIFY is not enforced yet", node.createrawtransaction, [], {address: 100})
        node.generate(ACTIVATION - 2 - node.getblockcount())
        assert_equal(node.validateaddress(address), {'isvalid': False})
        node.generate(1)
        info = node.validateaddress(address)
        assert_equal(info['isvalid'], True)
        assert_equal(info['scriptPubKey'], key['scriptPubKey'])
        assert_equal(info['commitment'], key['commitment'])
        assert_equal(info['algorithm'], 3)
        assert_equal(node.validateaddress(address.upper())['isvalid'], True)
        assert_equal(node.validateaddress(address[:-1] + ('q' if address[-1] != 'q' else 'p'))['isvalid'], False)
        assert_equal(node.validateaddress('dpq1' + address[5:])['isvalid'], False)

        node.generate(ACTIVATION - node.getblockcount())
        raw = node.createrawtransaction([], {address: 100})
        assert_raises_jsonrpc(-8, "duplicated address", node.createrawtransaction, [], {address: 1, address.upper(): 1})
        funded = node.fundrawtransaction(raw)['hex']
        txid = node.sendrawtransaction(node.signrawtransaction(funded)['hex'])
        node.generate(1)
        vout = [o for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey']['hex'] == key['scriptPubKey']]
        assert_equal(len(vout), 1)
        assert_equal(vout[0]['scriptPubKey']['type'], 'pq')

        # and out of it with the derived key
        raw = node.createrawtransaction([{'txid': txid, 'vout': vout[0]['n']}], {node.getnewaddress(): 99})
        spend = node.sendrawtransaction(node.pqsignrawtransaction(raw, 0, 'mldsa44', key['pubkey'], key['seckey']))
        node.generate(1)
        assert_equal(node.getrawtransaction(spend, 1)['confirmations'], 1)

        # every algorithm has a key at the node, and its address is valid where the chain accepts it
        for alg, byte in [('falcon512', 1), ('slhdsa128s', 2), ('shrincs', 4), ('mldsa87', 5)]:
            other = node.pqkeygen(alg, SEED, "m/0'/3'/1'")
            assert_equal(other, node.pqkeygen(alg, SEED, "m/0'/3'/1'"))
            assert_equal(node.validateaddress(other['pqaddress'])['algorithm'], byte)
            assert_equal(other['commitment'][:2], '%02x' % byte)


if __name__ == '__main__':
    CheckSigPQHDTest().main()
