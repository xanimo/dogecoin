#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A block that fails after its script checks are queued.
#
# ConnectBlock queues a script check for every input and waits for them at the
# end. A queued check points into a vector of per-transaction data, and when
# ConnectBlock returns before waiting, it is the destructor of the queue's
# control that waits. The vector has to be declared before the control to be
# alive then. Only a witness signature hash reads that data, so this needs
# witnesses on and a block that spends witness outputs and fails late: here its
# coinbase pays one koinu too much, which is checked after every check has been
# queued and before the wait.
#
# A read of freed memory faults only if the memory has gone back to the system.
# The nodes are started with MALLOC_MMAP_THRESHOLD_=4096, which makes glibc map
# and unmap an allocation of that size or more; elsewhere the test passes
# whether or not the order is right.
#
# What this checks:
#   1. A block that spends 300 P2SH-P2WPKH outputs and overpays its coinbase by
#      one koinu is refused as bad-cb-amount and the node is still there.
#

import os
os.environ["MALLOC_MMAP_THRESHOLD_"] = "4096"

from io import BytesIO
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CBlock, CTransaction, COIN
from test_framework.blocktools import add_witness_commitment

SPENDS = 300


class WitnessCheckLifetimeTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir,
                                 [["-blockversion=6", "-fallbackfee=0.001"]] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        miner, node = self.nodes

        miner.generate(810)
        addresses = [miner.addwitnessaddress(miner.getnewaddress()) for _ in range(SPENDS)]
        miner.sendmany("", dict((a, 10) for a in addresses))
        miner.generate(1)
        coins = miner.listunspent(1, 9999, addresses)
        assert_equal(len(coins), SPENDS)
        to = miner.getnewaddress()
        spends = []
        for coin in coins:
            raw = miner.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {to: 9})
            signed = miner.signrawtransaction(raw)["hex"]
            miner.sendrawtransaction(signed)
            tx = CTransaction()
            tx.deserialize(BytesIO(hex_str_to_bytes(signed)))
            tx.rehash()
            assert not tx.wit.is_null()
            spends.append(tx)
        self.sync_all()
        for n in self.nodes:
            for peer in n.getpeerinfo():
                try:
                    n.disconnectnode(peer["addr"])
                except JSONRPCException:
                    pass
        for _ in range(50):
            if len(node.getpeerinfo()) == 0:
                break
            time.sleep(0.1)
        assert_equal(len(node.getpeerinfo()), 0)

        # The miner's next block gives the coinbase and the header. The block
        # sent to the other node has that coinbase, every spend, and one koinu
        # more than the subsidy and the fees.
        tip = node.getbestblockhash()
        mined = miner.generate(1)[0]
        block = CBlock()
        block.deserialize(BytesIO(hex_str_to_bytes(miner.getblock(mined, False))))
        claimed = len(block.vtx) - 1
        assert claimed in (0, SPENDS)
        block.vtx = block.vtx[:1] + spends
        add_witness_commitment(block)
        block.vtx[0].vout[0].nValue += (SPENDS - claimed) * COIN + 1
        block.vtx[0].rehash()
        block.hashMerkleRoot = block.calc_merkle_root()
        block.rehash()
        block.solve()

        assert_equal(node.submitblock(bytes_to_hex_str(block.serialize(with_witness=True))), "bad-cb-amount")
        assert_equal(node.getbestblockhash(), tip)


if __name__ == '__main__':
    WitnessCheckLifetimeTest().main()
