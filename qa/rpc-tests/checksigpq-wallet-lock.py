#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import threading
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *


class Call(threading.Thread):
    """One RPC on a connection of its own, with when it returned."""

    def __init__(self, node_number, method, *args):
        super().__init__()
        self.rpc = get_rpc_proxy(rpc_url(node_number), node_number, timeout=600)
        self.method, self.args = method, args
        self.result = self.error = None

    def run(self):
        try:
            self.result = getattr(self.rpc, self.method)(*self.args)
        except Exception as e:
            self.error = e
        self.done = time.time()


class CheckSigPQWalletLockTest(BitcoinTestFramework):
    """The node answers while a wallet makes post-quantum signatures, and two payments made at once spend different outputs."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [["-acceptnonstdtxn=0"]] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def fund(self, count):
        address = self.nodes[1].getnewpqaddress('slhdsa128s')
        for _ in range(count):
            self.nodes[0].sendtoaddress(address, 1)
        made = self.nodes[0].generate(1)[0]
        self.sync_all()
        return made

    def answered_while(self, slow):
        """Start a slow call, ask the node its height on another connection and return how long before the slow call ended it answered."""
        slow.start()
        time.sleep(0.5)
        quick = Call(1, 'getblockcount')
        quick.start()
        quick.join()
        slow.join()
        assert quick.error is None and slow.error is None, (quick.error, slow.error)
        return slow.done - quick.done

    def run_test(self):
        payer, wallet = self.nodes
        payer.generate(200)
        back = payer.getnewaddress()

        # twelve SLH-DSA signatures take seconds, and the height is answered at once
        self.fund(12)
        send = Call(1, 'sendtoaddress', back, 11)
        ahead = self.answered_while(send)
        assert_equal(len(wallet.decoderawtransaction(wallet.gettransaction(send.result)['hex'])['vin']), 12)
        assert ahead > 1, ahead
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()

        # the same through signrawtransaction
        self.fund(12)
        inputs = [{'txid': u['txid'], 'vout': u['vout']} for u in wallet.listunspent() if u['amount'] == 1]
        assert_equal(len(inputs), 12)
        sign = Call(1, 'signrawtransaction', wallet.createrawtransaction(inputs, {back: 11}))
        ahead = self.answered_while(sign)
        assert_equal(sign.result['complete'], True)
        assert ahead > 1, ahead
        wallet.sendrawtransaction(sign.result['hex'])
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()

        # two payments at once: the second selects while the first signs, and takes other outputs
        self.fund(8)
        first = Call(1, 'sendtoaddress', back, 3)
        second = Call(1, 'sendtoaddress', back, 3)
        first.start()
        time.sleep(0.3)
        second.start()
        first.join()
        second.join()
        assert first.error is None and second.error is None, (first.error, second.error)
        ins = [(i['txid'], i['vout']) for call in (first, second)
               for i in wallet.decoderawtransaction(wallet.gettransaction(call.result)['hex'])['vin']]
        assert_equal(len(ins), len(set(ins)))
        # nor do they pay their change to one key
        change = [o['scriptPubKey']['hex'] for call in (first, second)
                  for o in wallet.decoderawtransaction(wallet.gettransaction(call.result)['hex'])['vout']
                  if back not in o['scriptPubKey'].get('addresses', [])]
        assert_equal(len(change), 2)
        assert change[0] != change[1], change
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()
        assert_equal(wallet.gettransaction(first.result)['confirmations'], 1)
        assert_equal(wallet.gettransaction(second.result)['confirmations'], 1)
        # nothing is left locked
        assert_equal(wallet.listlockunspent(), [])

        # what a payment holds is not lockunspent's: unlocking everything while it signs does
        # not let a second payment take its outputs, and a lock the user sets then stays
        self.fund(12)
        mine = [{'txid': u['txid'], 'vout': u['vout']} for u in wallet.listunspent() if u['amount'] == 1]
        assert_equal(len(mine), 12)
        first = Call(1, 'sendtoaddress', back, 11)
        second = Call(1, 'sendtoaddress', back, 11)
        first.start()
        time.sleep(1)
        assert_equal(wallet.listlockunspent(), [])
        wallet.lockunspent(True)
        second.start()
        time.sleep(1)
        wallet.lockunspent(False, [mine[0]])
        first.join()
        second.join()
        assert first.error is None, first.error
        assert second.error is not None and 'Insufficient funds while another payment is being signed' in str(second.error), (second.error, second.result)
        assert_equal(wallet.listlockunspent(), [mine[0]])
        wallet.lockunspent(True)
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()

        # the block that paid the wallet leaves the chain while a payment of what it paid is
        # signed: the payment is refused, and is made once the block is back
        made = self.fund(12)
        known = len(wallet.listtransactions("*", 1000))
        first = Call(1, 'sendtoaddress', back, 11)
        first.start()
        time.sleep(1)
        wallet.invalidateblock(made)
        first.join()
        assert first.result is None and 'changed while the transaction was being signed' in str(first.error), (first.error, first.result)
        assert_equal(len(wallet.listtransactions("*", 1000)), known)
        wallet.reconsiderblock(made)
        sync_blocks(self.nodes)
        paid = wallet.sendtoaddress(back, 11)
        assert_equal(len(wallet.decoderawtransaction(wallet.gettransaction(paid)['hex'])['vin']), 12)
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()

        # an account that holds enough for one payment makes one, of two asked for at once
        self.fund(20)
        wallet.move("", "a", 8)
        first = Call(1, 'sendfrom', "a", back, 7)
        second = Call(1, 'sendfrom', "a", back, 7)
        first.start()
        time.sleep(1)
        second.start()
        first.join()
        second.join()
        assert first.error is None, first.error
        assert second.error is not None and 'Account has insufficient funds' in str(second.error), (second.error, second.result)
        assert wallet.getbalance("a") > 0
        sync_mempools(self.nodes)
        payer.generate(1)
        self.sync_all()

        # a wallet locked while signrawtransaction signs says so, and signs nothing by halves
        wallet.encryptwallet("pass")
        dogecoind_processes[1].wait()
        self.nodes[1] = wallet = start_node(1, self.options.tmpdir, ["-acceptnonstdtxn=0"])
        connect_nodes_bi(self.nodes, 0, 1)
        wallet.walletpassphrase("pass", 600)
        for u in wallet.listunspent():
            wallet.lockunspent(False, [{'txid': u['txid'], 'vout': u['vout']}])
        locked = wallet.listlockunspent()
        self.fund(8)
        payer.sendtoaddress(wallet.getnewaddress(), 2)
        payer.generate(1)
        self.sync_all()
        inputs = [{'txid': u['txid'], 'vout': u['vout']} for u in wallet.listunspent()]
        assert_equal(len(inputs), 9)
        raw = wallet.createrawtransaction(inputs, {back: 9})
        sign = Call(1, 'signrawtransaction', raw)
        sign.start()
        time.sleep(1)
        wallet.walletlock()
        sign.join()
        assert sign.result is None and 'walletpassphrase' in str(sign.error), (sign.error, sign.result)
        wallet.walletpassphrase("pass", 600)
        assert_equal(wallet.signrawtransaction(raw)['complete'], True)

        # nor does a wallet locked while a payment is signed make the payment
        known = wallet.getwalletinfo()['txcount']
        pay = Call(1, 'sendtoaddress', back, 7)
        pay.start()
        time.sleep(1)
        wallet.walletlock()
        pay.join()
        assert pay.result is None and 'locked while the transaction was being signed' in str(pay.error), (pay.error, pay.result)
        assert_equal(wallet.getwalletinfo()['txcount'], known)
        assert_equal(wallet.listlockunspent(), locked)
        wallet.walletpassphrase("pass", 600)
        paid = wallet.sendtoaddress(back, 7)
        assert len(wallet.decoderawtransaction(wallet.gettransaction(paid)['hex'])['vin']) > 5


if __name__ == '__main__':
    CheckSigPQWalletLockTest().main()
