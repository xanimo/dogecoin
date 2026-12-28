#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib

ARGS = ["-pqrescueheight=90"]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueDepthTest(BitcoinTestFramework):
    """The depth of a claim where only the height is set.

    The parameters give 1440 blocks and -pqrescuedepth is the regtest option for another depth.
    With the height set and the depth left out the node took 10. Here a claim 12 blocks deep
    is not yet honoured.
    """

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, [ARGS])
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(100)
        address = node.getnewaddress()
        x = hex_str_to_bytes(node.validateaddress(address)['pubkey'])
        txid = node.sendtoaddress(address, 1000)
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        held = {'txid': txid, 'vout': vout}
        node.lockunspent(False, [held])
        dest = node.getnewaddress()
        node.generate(1)
        to_dest = node.signrawtransaction(node.createrawtransaction([held], {dest: 999}))['hex']
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        script = hex_str_to_bytes(node.validateaddress(dest)['scriptPubKey'])
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(claim(x, script)), node.getnewaddress(): coin['amount'] - 1})
        node.sendrawtransaction(node.signrawtransaction(raw)['hex'])
        node.generate(12)
        try:
            node.sendrawtransaction(to_dest)
            answer = "ACCEPTED"
        except JSONRPCException as e:
            answer = e.error['message']
        print("a spend to the destination of a claim 12 blocks deep: %s" % answer)
        assert_equal(answer, "16: bad-txns-pqrescue-immature")


if __name__ == '__main__':
    PQRescueDepthTest().main()
