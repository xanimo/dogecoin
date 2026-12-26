#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import os
import shutil

ALGS = ['falcon512', 'slhdsa128s', 'mldsa44', 'mldsa87', 'shrincs']
ALG_BYTE = {'falcon512': 1, 'slhdsa128s': 2, 'mldsa44': 3, 'shrincs': 4, 'mldsa87': 5}
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def hd_master_key(node, datadir):
    """The 32 bytes of a wallet's HD master key, in hex, from its dump."""
    node.dumpwallet('pqdump')
    with open(os.path.join(datadir, 'regtest', 'backups', 'pqdump')) as dump:
        wif = [line.split()[0] for line in dump if ' hdmaster=1' in line][0]
    n = 0
    for c in wif:
        n = n * 58 + B58.index(c)
    return n.to_bytes(38, 'big')[1:33].hex()


class CheckSigPQWalletTest(BitcoinTestFramework):
    """A wallet gives out post-quantum addresses, counts what they are paid and spends it."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        payer, wallet = self.nodes
        payer.generate(110)
        self.sync_all()
        assert_equal(wallet.getbalance(), 0)

        # a copy of the wallet from before it gives out any address
        walletfile = os.path.join(self.options.tmpdir, 'node1', 'regtest', 'wallet.dat')
        stop_node(wallet, 1)
        shutil.copyfile(walletfile, walletfile + '.before')
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)

        # an address of each algorithm, and a second of one that is another key
        addresses = [wallet.getnewpqaddress(alg) for alg in ALGS]
        assert_equal(len(set(addresses + [wallet.getnewpqaddress('mldsa44')])), 6)
        for address in addresses:
            assert address.startswith('rdpq1')
            assert_equal(wallet.validateaddress(address)['isvalid'], True)
        assert_raises_jsonrpc(-8, "algorithm is", wallet.getnewpqaddress, 'ecdsa')

        # each is the key at m/44'/3'/alg'/0'/0'/index' of the HD master key, and two of mldsa44 are given out
        seed = hd_master_key(wallet, os.path.join(self.options.tmpdir, 'node1'))
        for alg, address in zip(ALGS, addresses):
            assert_equal(wallet.pqkeygen(alg, seed, "m/44'/3'/%d'/0'/0'/0'" % ALG_BYTE[alg])['pqaddress'], address)
        assert_equal(wallet.pqkeygen('mldsa44', seed, "m/44'/3'/3'/0'/0'/2'")['pqaddress'], wallet.getnewpqaddress('mldsa44'))

        # paid by a wallet that holds none of the keys, and counted by the one that does
        txids = [payer.sendtoaddress(address, 10) for address in addresses]
        self.sync_all()
        payer.generate(1)
        self.sync_all()
        assert_equal(wallet.getbalance(), 50)
        unspent = wallet.listunspent()
        assert_equal(sorted(u['txid'] for u in unspent), sorted(txids))
        assert all(u['spendable'] and u['solvable'] for u in unspent)
        assert_equal(payer.getbalance() % 10 != 0, True)

        # the records are on disk
        stop_node(wallet, 1)
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)
        assert_equal(wallet.getbalance(), 50)

        # the copy finds the outputs by the keys it derived ahead, and gives out none of those paid
        stop_node(wallet, 1)
        shutil.copyfile(walletfile + '.before', walletfile)
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ['-rescan'])
        connect_nodes_bi(self.nodes, 0, 1)
        assert_equal(wallet.getbalance(), 50)
        assert_equal(sorted(u['txid'] for u in wallet.listunspent()), sorted(txids))
        assert all(wallet.getnewpqaddress(alg) not in addresses for alg in ALGS)

        # one payment that needs two of the outputs, with change to the next key of the first one's algorithm
        back = payer.getnewaddress()
        txid = wallet.sendtoaddress(back, 15)
        self.sync_all()
        assert txid in payer.getrawmempool()
        payer.generate(1)
        self.sync_all()
        tx = wallet.gettransaction(txid)
        assert_equal(tx['confirmations'], 1)
        spend = wallet.getrawtransaction(txid, 1)
        assert len(spend['vin']) >= 2
        assert_equal(sorted(o['scriptPubKey']['type'] for o in spend['vout']), ['pq', 'pubkeyhash'])
        change = [o['scriptPubKey']['hex'] for o in spend['vout'] if o['scriptPubKey']['type'] == 'pq'][0]
        assert change in [u['scriptPubKey'] for u in wallet.listunspent()]
        # which is the first key of the change chain, m/44'/3'/alg'/0'/1'/0'
        assert change in [wallet.pqkeygen(alg, seed, "m/44'/3'/%d'/0'/1'/0'" % ALG_BYTE[alg])['scriptPubKey'] for alg in ALGS]
        assert_equal(wallet.getbalance(), 50 - 15 + tx['fee'])

        # and one that takes all the rest, so every algorithm signs in one transaction
        balance = wallet.getbalance()
        txid = wallet.sendtoaddress(back, balance, "", "", True)
        self.sync_all()
        assert txid in payer.getrawmempool()
        payer.generate(1)
        self.sync_all()
        assert_equal(wallet.gettransaction(txid)['confirmations'], 1)
        assert_equal(wallet.getbalance(), 0)

        # a wallet pays its own post-quantum address and spends that
        mine = wallet.getnewpqaddress('mldsa87')
        payer.sendtoaddress(wallet.getnewaddress(), 30)
        self.sync_all()
        payer.generate(1)
        self.sync_all()
        wallet.sendtoaddress(mine, 20)
        self.sync_all()
        payer.generate(1)
        self.sync_all()
        txid = wallet.sendtoaddress(back, wallet.getbalance(), "", "", True)
        self.sync_all()
        payer.generate(1)
        self.sync_all()
        assert_equal(wallet.gettransaction(txid)['confirmations'], 1)
        assert_equal(wallet.getbalance(), 0)

        # sendmany and sendfrom pay the address as sendtoaddress does
        first, second = wallet.getnewpqaddress('mldsa44'), wallet.getnewpqaddress('slhdsa128s')
        payer.sendmany("", {first: 3, second: 4, wallet.getnewaddress(): 1})
        payer.sendfrom("", first, 2)
        assert_raises_jsonrpc(-8, "duplicated address", payer.sendmany, "", {first: 1, first.upper(): 1})
        self.sync_all()
        payer.generate(1)
        self.sync_all()
        assert_equal(wallet.getbalance(), 10)
        assert_equal(sorted(u['amount'] for u in wallet.listunspent()), [1, 2, 3, 4])
        txid = wallet.sendtoaddress(back, 10, "", "", True)
        self.sync_all()
        payer.generate(1)
        self.sync_all()
        assert_equal(wallet.gettransaction(txid)['confirmations'], 1)
        assert_equal(wallet.getbalance(), 0)

        # locked, the wallet still knows its outputs and gives out no address and signs nothing.
        # encrypting replaces the HD master key, and the key given out before is still derived from the earlier one
        mine = wallet.getnewpqaddress('mldsa44')
        payer.sendtoaddress(mine, 5)
        self.sync_all()
        payer.generate(1)
        self.sync_all()
        wallet.encryptwallet('pass')
        dogecoind_processes[1].wait()
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)
        assert_equal(wallet.getbalance(), 5)
        assert_raises_jsonrpc(-13, "Please enter the wallet passphrase", wallet.getnewpqaddress, 'mldsa44')
        assert_raises_jsonrpc(-13, "Please enter the wallet passphrase", wallet.sendtoaddress, back, 1)
        wallet.walletpassphrase('pass', 60)
        assert wallet.getnewpqaddress('mldsa44') != mine
        txid = wallet.sendtoaddress(back, 5, "", "", True)
        self.sync_all()
        payer.generate(1)
        self.sync_all()
        assert_equal(wallet.gettransaction(txid)['confirmations'], 1)
        assert_equal(wallet.getbalance(), 0)


if __name__ == '__main__':
    CheckSigPQWalletTest().main()
