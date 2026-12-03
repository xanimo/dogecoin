#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A payment to an address handed out by a wallet that is then locked before any block.

The live scan catches up from its mark once the wallet is unlocked. A payment mined while it
is locked must be credited by the first block after the unlock, with nobody asking for a scan.
"""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (start_node, start_nodes, connect_nodes_bi, sync_blocks,
                                 sync_mempools, rpc_port, dogecoind_processes, assert_equal)
from silentpayments import wait_for_index_sync, wait_for_port_free, wait_for_credit

LIVE = ['-tweakindex', '-usehd=1', '-silentpaymentscan']
PASSPHRASE = 'a passphrase'


class LockedFirst(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        # without the option until it is encrypted, so the live scan has no mark yet
        self.nodes = start_nodes(2, self.options.tmpdir, [['-usehd=1'], ['-tweakindex', '-usehd=1']])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        sender = self.nodes[0]
        sender.generate(200)
        self.sync_all()
        # Coinbases are P2PK, which the rule does not count, so give the sender P2PKH coins.
        sender.sendmany('', dict((sender.getnewaddress(), 100) for _ in range(2)))
        sender.generate(1)
        self.sync_all()

        # encryptwallet stops the node once it has rewritten the wallet.
        self.nodes[1].encryptwallet(PASSPHRASE)
        dogecoind_processes[1].wait()
        wait_for_port_free(rpc_port(1))
        self.nodes[1] = receiver = start_node(1, self.options.tmpdir, LIVE)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        wait_for_index_sync(receiver, 'tweakindex')

        # The address is handed out and the wallet locked before the next block.
        receiver.walletpassphrase(PASSPHRASE, 3600)
        address = receiver.getsilentpaymentaddress()
        receiver.walletlock()

        txid = sender.sendtosilentpaymentaddress(address, 25)
        sync_mempools(self.nodes)
        sender.generate(3)
        sync_blocks(self.nodes)

        receiver.walletpassphrase(PASSPHRASE, 3600)
        sender.generate(1)
        sync_blocks(self.nodes)
        wait_for_index_sync(receiver, 'tweakindex')
        assert_equal(len(wait_for_credit(receiver, txid, 25)), 1)


if __name__ == '__main__':
    LockedFirst().main()
