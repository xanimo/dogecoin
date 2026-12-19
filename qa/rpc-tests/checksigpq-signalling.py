#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, FromHex, ToHex
from test_framework.script import CScript, OP_NOP9

START = 100      # nCheckSigPQStartHeight on regtest
REQUIRED = 750   # nDeploymentThreshold on regtest
LOCK_IN = 100    # nCheckSigPQLockIn on regtest
FLAG = 0x40


class CheckSigPQSignallingTest(BitcoinTestFramework):
    """Created blocks signal for OP_CHECKSIGPQVERIFY from the start height until it is enforced."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        # off by height on both, and the second does not signal
        args = ["-checksigpqheight=1000000"]
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [args, args + ["-signalchecksigpq=0"]])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def base_version(self, node, blockhash):
        return node.getblock(blockhash)['version'] & 0xff

    def refusal(self, node, tx):
        try:
            node.sendrawtransaction(ToHex(tx))
        except JSONRPCException as e:
            return e.error['message']
        return None

    def run_test(self):
        signaller, silent = self.nodes

        # below the start height neither sets the flag
        hashes = signaller.generate(START - 1)
        assert_equal(set(self.base_version(signaller, h) for h in hashes), set([4]))
        assert_equal(signaller.getblockcount(), START - 1)

        # from it, one does and the other does not
        first = signaller.generate(1)[0]
        assert_equal(self.base_version(signaller, first), 4 | FLAG)
        self.sync_all()
        assert_equal(self.base_version(silent, silent.generate(1)[0]), 4)
        self.sync_all()

        # an output that only the opcode treats as a key commitment
        redeem = CScript([bytes([0x06]) + bytes(32), OP_NOP9])
        address = signaller.decodescript(bytes_to_hex_str(redeem))['p2sh']
        txid = signaller.sendtoaddress(address, 100)
        hashes = signaller.generate(1)
        vout = [o['n'] for o in signaller.getrawtransaction(txid, 1)['vout']
                if o['scriptPubKey'].get('addresses') == [address]][0]
        tx = FromHex(CTransaction(), signaller.createrawtransaction([{'txid': txid, 'vout': vout}], {signaller.getnewaddress(): 99}))
        tx.vin[0].scriptSig = bytes(CScript([bytes(redeem)]))
        assert "NOPx reserved for soft-fork upgrades" in self.refusal(signaller, tx)

        # one short of the threshold
        hashes += signaller.generate(REQUIRED - 3)
        # more than half of the last 100 blocks carry the flag, which this node knows
        assert "Unknown block versions" not in signaller.getmininginfo()['errors']
        assert_equal(set(self.base_version(signaller, h) for h in hashes), set([4 | FLAG]))
        assert "NOPx reserved for soft-fork upgrades" in self.refusal(signaller, tx)

        # the block that meets it signals, and so do the ones after
        last = signaller.generate(1)[0]
        assert_equal(self.base_version(signaller, last), 4 | FLAG)
        after = signaller.generate(2)
        assert_equal(set(self.base_version(signaller, h) for h in after), set([4 | FLAG]))

        # nothing is enforced until the lock-in period ends
        signaller.generate(LOCK_IN - 3)
        assert "NOPx reserved for soft-fork upgrades" in self.refusal(signaller, tx)
        address = signaller.pqkeygen('mldsa44')['pqaddress']
        assert_equal(signaller.validateaddress(address), {'isvalid': False})
        assert_raises_jsonrpc(-1, "not enforced yet", signaller.getnewpqaddress, 'mldsa44')
        signaller.generate(1)

        # and then the opcode is enforced on both nodes
        self.sync_all()
        for node in self.nodes:
            assert "Key commitment reserved for soft-fork upgrades" in self.refusal(node, tx)
            assert_equal(node.validateaddress(address)['isvalid'], True)
            assert node.getnewpqaddress('mldsa44').startswith('rdpq1')


if __name__ == '__main__':
    CheckSigPQSignallingTest().main()
