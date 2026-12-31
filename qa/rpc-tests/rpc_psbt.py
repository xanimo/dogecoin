#!/usr/bin/env python3
# Copyright (c) 2018 The Bitcoin Core developers
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

# The PSBT RPCs from creation to a mined transaction, for the inputs this wallet has: pay to
# public key hash and pay to script hash multisig. psbt-bip174-vectors.py runs the BIP's vectors.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *


class PSBTTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = False
        self.num_nodes = 3

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        connect_nodes_bi(self.nodes, 0, 2)
        self.is_network_split = False
        self.sync_all()

    def mine(self, hexstr):
        """Give a transaction to the miner and check the next block has it."""
        miner = self.nodes[0]
        txid = miner.sendrawtransaction(hexstr)
        assert txid in miner.getblock(miner.generate(1)[0])['tx']
        sync_blocks(self.nodes)
        return txid

    def run_test(self):
        funder, one, two = self.nodes

        # create and fund, and a wallet that holds none of the keys returns it as it was
        created = funder.walletcreatefundedpsbt([], {two.getnewaddress(): 10})
        unsigned = one.walletprocesspsbt(created['psbt'])
        assert_equal(unsigned, {'psbt': created['psbt'], 'complete': False})
        signed = funder.walletprocesspsbt(created['psbt'])
        assert_equal(signed['complete'], True)
        before = two.getbalance()
        self.mine(funder.finalizepsbt(signed['psbt'])['hex'])
        assert_equal(two.getbalance() - before, 10)

        # pay a key of node 1 and a 2-of-3 of the three nodes
        pubkeys = [n.validateaddress(n.getnewaddress())['pubkey'] for n in self.nodes]
        for n in self.nodes:
            p2sh = n.addmultisigaddress(2, pubkeys)
        p2pkh = one.getnewaddress()
        raw = funder.fundrawtransaction(funder.createrawtransaction([], {p2sh: 10, p2pkh: 10}))
        txid = self.mine(funder.signrawtransaction(raw['hex'])['hex'])
        pos = {o['scriptPubKey']['addresses'][0]: o['n'] for o in funder.getrawtransaction(txid, 1)['vout']}

        # one key: node 1 completes it alone
        psbt = one.createpsbt([{'txid': txid, 'vout': pos[p2pkh]}], {two.getnewaddress(): 9})
        assert_equal(one.decodepsbt(psbt)['inputs'], [{}])
        done = one.walletprocesspsbt(psbt)
        assert_equal(done['complete'], True)
        self.mine(one.finalizepsbt(done['psbt'])['hex'])

        # multisig: one signature does not complete it, the second does
        psbt = one.createpsbt([{'txid': txid, 'vout': pos[p2sh]}], {two.getnewaddress(): 9})
        half = one.walletprocesspsbt(psbt)
        assert_equal(half['complete'], False)
        assert_equal(len(one.decodepsbt(half['psbt'])['inputs'][0]['partial_signatures']), 1)
        assert_equal(one.finalizepsbt(half['psbt'])['complete'], False)
        done = two.walletprocesspsbt(half['psbt'])
        assert_equal(done['complete'], True)
        self.mine(two.finalizepsbt(done['psbt'])['hex'])

        # a transaction that is not a PSBT is refused, and converted once it has no signatures
        raw = funder.fundrawtransaction(funder.createrawtransaction([], {one.getnewaddress(): 10}))['hex']
        assert_raises_jsonrpc(-22, "TX decode failed", one.walletprocesspsbt, raw)
        assert_equal(funder.decodepsbt(funder.converttopsbt(raw))['tx']['hex'], raw)

        # two inputs of two wallets: each updates its own and the two combine
        ids = [funder.sendtoaddress(n.getnewaddress(), 13) for n in (one, two)]
        funder.generate(1)
        sync_blocks(self.nodes)
        inputs = [{'txid': t, 'vout': find_output(funder, t, 13)} for t in ids]
        address = funder.getnewaddress()
        psbt = funder.createpsbt(inputs, {address: 25})
        assert_equal(funder.createpsbt(inputs, [{address: 25}]), psbt)
        assert_raises_jsonrpc(-8, "outputs must be non-null", funder.createpsbt, inputs, "outputs")
        parts = [n.walletprocesspsbt(psbt)['psbt'] for n in (one, two)]
        for mine, part in enumerate(parts):
            decoded = funder.decodepsbt(part)['inputs']
            assert decoded[mine] and not decoded[1 - mine]
            assert_equal(funder.finalizepsbt(part)['complete'], False)
        self.mine(funder.finalizepsbt(funder.combinepsbt(parts))['hex'])


if __name__ == '__main__':
    PSBTTest().main()
