#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.authproxy import JSONRPCException


class CheckSigPQWalletInputsTest(BitcoinTestFramework):
    """A wallet with more small post-quantum outputs than one transaction holds pays from a large one."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-acceptnonstdtxn=0"]] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def pay(self, amount):
        """The number of inputs of a payment, or the reason it is refused."""
        wallet = self.nodes[1]
        try:
            txid = wallet.sendtoaddress(self.back, amount)
        except JSONRPCException as e:
            return e.error['message']
        n = len(wallet.decoderawtransaction(wallet.gettransaction(txid)['hex'])['vin'])
        sync_mempools(self.nodes)
        self.nodes[0].generate(1)
        self.sync_all()
        return n

    def run_test(self):
        payer, wallet = self.nodes
        payer.generate(200)
        self.back = payer.getnewaddress()
        address = wallet.getnewpqaddress('mldsa44')
        for i in range(40):
            payer.sendtoaddress(address, 1)
            if i % 10 == 9:
                payer.generate(1)
        self.sync_all()
        assert_equal(len(wallet.listunspent()), 40)

        # 26 ML-DSA-44 inputs fit a standard transaction and 30 do not
        assert_equal(self.pay(30), "Transaction too large")
        # a transaction that is funded and not signed is held to the size it will have once signed
        unfunded = wallet.createrawtransaction([], {self.back: 30})
        assert_raises_jsonrpc(-4, "Transaction too large", wallet.fundrawtransaction, unfunded)

        payer.sendtoaddress(wallet.getnewpqaddress('mldsa44'), 1000)
        payer.generate(1)
        self.sync_all()

        # the small outputs cover these and do not fit, and the large one does
        funded = wallet.fundrawtransaction(unfunded)
        assert_equal(len(wallet.decoderawtransaction(funded['hex'])['vin']), 1)
        assert_equal(self.pay(30), 1)
        assert_equal(self.pay(35), 1)
        # the 40 small outputs are still there, beside the change
        assert_equal(len(wallet.listunspent()), 41)


if __name__ == '__main__':
    CheckSigPQWalletInputsTest().main()
