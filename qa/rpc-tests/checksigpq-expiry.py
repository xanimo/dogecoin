#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, FromHex, ToHex
from test_framework.script import CScript, OP_NOP9

REQUIRED = 750   # nMajorityEnforceBlockUpgrade on regtest
EXPIRY = 2000    # nCheckSigPQExpiryHeight on regtest
LOCK_IN = 100    # nCheckSigPQLockIn on regtest
START = 100      # nCheckSigPQStartHeight on regtest
FLAG = 0x40
OFF = ["-checksigpqheight=1000000"]


class CheckSigPQExpiryTest(BitcoinTestFramework):
    """Signalling that meets the threshold for the last block below the expiry height
    enforces OP_CHECKSIGPQVERIFY, and one block later it does not and stops."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self, split=False):
        # two chains, neither signalling yet
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [OFF + ["-signalchecksigpq=0"]] * 2 + [OFF + ["-blockversion=%d" % (4 | FLAG)]])
        self.is_network_split = True

    def base_version(self, node, blockhash):
        return node.getblock(blockhash)['version'] & 0xff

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

    def signal_from(self, n, height):
        node = self.nodes[n]
        node.generate(200)
        tx = self.spend(node)
        while node.getblockcount() < height:
            node.generate(min(500, height - node.getblockcount()))
        stop_node(self.nodes[n], n)
        self.nodes[n] = start_node(n, self.options.tmpdir, OFF)
        hashes = self.nodes[n].generate(REQUIRED)
        assert_equal(set(self.base_version(self.nodes[n], h) for h in hashes), set([4 | FLAG]))
        return tx

    def run_test(self):
        # the block after the tip is the one the rule would first apply to
        first = self.signal_from(0, EXPIRY - 2 - REQUIRED)
        assert_equal(self.nodes[0].getblockcount() + 1, EXPIRY - 1)

        second = self.signal_from(1, EXPIRY - 1 - REQUIRED)
        assert_equal(self.nodes[1].getblockcount() + 1, EXPIRY)

        # the first keeps the flag and enforces after the lock-in period, the second drops it and never does
        for node, tx, version in ((self.nodes[0], first, 4 | FLAG), (self.nodes[1], second, 4)):
            hashes = node.generate(LOCK_IN - 1)
            assert_equal(set(self.base_version(node, h) for h in hashes), set([version]))
            assert "NOPx reserved for soft-fork upgrades" in self.refusal(node, tx)
            node.generate(1)
        assert "Key commitment reserved for soft-fork upgrades" in self.refusal(self.nodes[0], first)
        assert "NOPx reserved for soft-fork upgrades" in self.refusal(self.nodes[1], second)

        # a chain that sets the flag from genesis: the blocks below the start height do not count
        node = self.nodes[2]
        node.generate(200)
        tx = self.spend(node)
        node.generate(START + REQUIRED - 2 + LOCK_IN - node.getblockcount())
        assert "NOPx reserved for soft-fork upgrades" in self.refusal(node, tx)
        node.generate(1)
        assert "Key commitment reserved for soft-fork upgrades" in self.refusal(node, tx)


if __name__ == '__main__':
    CheckSigPQExpiryTest().main()
