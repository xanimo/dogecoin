#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

EVERY = "commits to every output the transaction spends"


class CheckSigPQWalletRawTest(BitcoinTestFramework):
    """signrawtransaction signs the wallet's post-quantum inputs beside its other inputs."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-acceptnonstdtxn=0"]] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def paid(self, address, amount):
        """Pay the wallet and return the output as an input."""
        txid = self.nodes[0].sendtoaddress(address, amount)
        self.nodes[0].generate(1)
        self.sync_all()
        for n, out in enumerate(self.nodes[1].getrawtransaction(txid, True)['vout']):
            if out['value'] == amount:
                return {'txid': txid, 'vout': n}, out['scriptPubKey']['hex']

    def run_test(self):
        payer, wallet = self.nodes
        payer.generate(200)
        back = payer.getnewaddress()

        pq, pq_script = self.paid(wallet.getnewpqaddress('mldsa44'), 10)
        slh, _ = self.paid(wallet.getnewpqaddress('slhdsa128s'), 10)
        plain, _ = self.paid(wallet.getnewaddress(), 10)

        # one transaction with inputs of both kinds and of two algorithms
        raw = wallet.createrawtransaction([pq, plain, slh], {back: 29})
        signed = wallet.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        txid = wallet.sendrawtransaction(signed['hex'])
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()
        assert_equal(wallet.gettransaction(txid)['confirmations'], 1)

        # what fundrawtransaction funds from a post-quantum output is signed
        self.paid(wallet.getnewpqaddress('mldsa87'), 10)
        funded = wallet.fundrawtransaction(wallet.createrawtransaction([], {back: 3}))
        signed = wallet.signrawtransaction(funded['hex'])
        assert_equal(signed['complete'], True)
        wallet.sendrawtransaction(signed['hex'])
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()

        # an input of another wallet: each signs its own, and finds the other's signature valid
        mine, _ = self.paid(wallet.getnewpqaddress('mldsa44'), 10)
        theirs, _ = self.paid(payer.getnewpqaddress('mldsa44'), 10)
        raw = wallet.createrawtransaction([mine, theirs], {back: 19})
        signed = wallet.signrawtransaction(raw)
        assert_equal(signed['complete'], False)
        assert_equal([e['txid'] for e in signed['errors']], [theirs['txid']])
        signed = payer.signrawtransaction(signed['hex'])
        assert_equal(signed['complete'], True)
        assert_equal(wallet.signrawtransaction(signed['hex'], [], [])['complete'], True)
        # signed again by either, with ALL or with another hash type, it is the same transaction
        assert_equal(wallet.signrawtransaction(signed['hex']), signed)
        assert_equal(payer.signrawtransaction(signed['hex'], [], None, "NONE"), signed)
        # as it is where the signed and the unsigned are handed in together
        assert_equal(wallet.signrawtransaction(raw + signed['hex']), signed)
        wallet.sendrawtransaction(signed['hex'])
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()

        pq, pq_script = self.paid(wallet.getnewpqaddress('mldsa44'), 10)
        plain, _ = self.paid(wallet.getnewaddress(), 10)
        raw = wallet.createrawtransaction([pq, plain], {back: 19})

        # ALL only: the other input is signed and the post-quantum one is not
        signed = wallet.signrawtransaction(raw, [], None, "NONE")
        assert_equal(signed['complete'], False)
        assert_equal([(e['txid'], e['vout']) for e in signed['errors']], [(pq['txid'], pq['vout'])])
        assert "ALL only" in signed['errors'][0]['error']

        # an input whose output the node does not know
        unknown = {'txid': '11' * 32, 'vout': 0}
        raw = wallet.createrawtransaction([pq, plain, unknown], {back: 24})
        signed = wallet.signrawtransaction(raw)
        assert_equal(signed['complete'], False)
        errors = {e['txid']: e['error'] for e in signed['errors']}
        assert EVERY in errors[pq['txid']]
        assert_equal(errors[unknown['txid']], "Input not found or already spent")
        assert plain['txid'] not in errors

        # given with no amount it is still not enough, and with one it is
        theirs = dict(unknown, scriptPubKey=payer.validateaddress(back)['scriptPubKey'])
        signed = wallet.signrawtransaction(raw, [theirs])
        assert EVERY in {e['txid']: e['error'] for e in signed['errors']}[pq['txid']]
        signed = wallet.signrawtransaction(raw, [dict(theirs, amount=5)])
        assert_equal([e['txid'] for e in signed['errors']], [unknown['txid']])

        # an output the node sees keeps its amount, whatever prevtxs says of it or leaves out
        seen, seen_script = self.paid(wallet.getnewpqaddress('mldsa44'), 10)
        beside, beside_script = self.paid(wallet.getnewaddress(), 10)
        both = wallet.createrawtransaction([seen, beside], {back: 19})
        assert_equal(wallet.signrawtransaction(both, [dict(beside, scriptPubKey=beside_script)])['complete'], True)
        signed = wallet.signrawtransaction(both, [dict(beside, scriptPubKey=beside_script, amount=1000),
                                                  dict(seen, scriptPubKey=seen_script, amount=1000)])
        assert_equal(signed['complete'], True)
        wallet.sendrawtransaction(signed['hex'])
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()

        # a key handed in signs no post-quantum input
        raw = wallet.createrawtransaction([pq, plain], {back: 19})
        key = wallet.dumpprivkey(wallet.getnewaddress())
        signed = wallet.signrawtransaction(raw, [], [key])
        assert_equal(signed['complete'], False)

        # and the wallet's keys sign both
        signed = wallet.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        wallet.sendrawtransaction(signed['hex'])


if __name__ == '__main__':
    CheckSigPQWalletRawTest().main()
