#!/usr/bin/env python3
# Below the height a first spend needs no claim, and one that confirms less than the claim
# depth above a claim voids it. An owner claims, waits until the claim is as deep as the claim
# depth and broadcasts a spend, which can then confirm no lower than the depth above the claim.
# A miner that sees it replaces the tip with a block that holds it. The spend is one block
# lower, the claim is not honoured, and from the height the owner's other output at the
# address is spent to any destination. The wait has to be longer than the depth by what the
# owner would wait for a payment.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib

RESCUE_HEIGHT = 82
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueEarlyConfirmTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS])
        self.is_network_split = False

    def fund(self, address):
        node = self.nodes[0]
        txid = node.sendtoaddress(address, 1000)
        vouts = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [address]]
        assert_equal(len(vouts), 1)
        return {'txid': txid, 'vout': vouts[0]}

    def signed(self, coin, address):
        node = self.nodes[0]
        signed = node.signrawtransaction(node.createrawtransaction([coin], {address: 999}))
        assert signed['complete']
        return signed['hex']

    def run_test(self):
        node = self.nodes[0]
        node.generate(70)
        address, dest, elsewhere, other = [node.getnewaddress() for _ in range(4)]
        x = hex_str_to_bytes(node.validateaddress(address)['pubkey'])
        first, second = self.fund(address), self.fund(address)
        node.generate(1)

        # the claim, paid for by an output that is not hashed
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        script = hex_str_to_bytes(node.validateaddress(dest)['scriptPubKey'])
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                       {'data': bytes_to_hex_str(claim(x, script)), node.getnewaddress(): coin['amount'] - 1})
        node.sendrawtransaction(node.signrawtransaction(raw)['hex'])
        node.generate(1)
        claimed = node.getblockcount()
        node.generate(CLAIM_DEPTH - 1)

        # the claim is as deep as the depth, and the owner broadcasts its first spend
        spend = node.sendrawtransaction(self.signed(first, elsewhere))
        theft = self.signed(second, other)

        # confirmed in the next block it is the depth above the claim, and the claim holds
        node.generate(1)
        assert_equal(node.getblockcount() - claimed, CLAIM_DEPTH)
        assert_equal(node.getrawtransaction(spend, 1)['confirmations'], 1)
        node.generate(RESCUE_HEIGHT - 1 - node.getblockcount())
        assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, theft)

        # a block that replaces the tip the owner broadcast at confirms it one block lower
        node.invalidateblock(node.getblockhash(claimed + CLAIM_DEPTH - 1))
        assert_equal(node.getblockcount(), claimed + CLAIM_DEPTH - 2)
        assert spend in node.getrawmempool()
        node.generate(1)
        assert_equal(node.getblockcount() - claimed, CLAIM_DEPTH - 1)
        assert_equal(node.getrawtransaction(spend, 1)['confirmations'], 1)

        # and from the height the other output is anyone's who can sign for the key
        node.generate(RESCUE_HEIGHT - 1 - node.getblockcount())
        txid = node.sendrawtransaction(theft)
        node.generate(1)
        assert_equal(node.getblockcount(), RESCUE_HEIGHT)
        assert_equal(node.getrawtransaction(txid, 1)['confirmations'], 1)


if __name__ == '__main__':
    PQRescueEarlyConfirmTest().main()
