#!/usr/bin/env python3
# A key is public once its spend is broadcast, not once it confirms. A miner who sees the
# spend can confirm a claim for the key a block ahead of it. That claim is below the height
# the key is on chain at by less than the claim depth, so it is not honoured, and the owner's
# other outputs at the address are spent as they were before any claim.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib, time

RESCUE_HEIGHT = 110
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueMempoolRaceTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS, ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def fund(self, address):
        node = self.nodes[0]
        txid = node.sendtoaddress(address, 1000)
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        node.lockunspent(False, [{'txid': txid, 'vout': vout}])
        return {'txid': txid, 'vout': vout}

    def spend(self, coin, address):
        raw = self.nodes[0].createrawtransaction([coin], {address: 999})
        signed = self.nodes[0].signrawtransaction(raw)
        assert signed['complete']
        return signed['hex']

    def send_claim(self, node, x, address):
        script = hex_str_to_bytes(node.validateaddress(address)['scriptPubKey'])
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(claim(x, script)), node.getnewaddress(): coin['amount'] - 1})
        signed = node.signrawtransaction(raw)
        assert signed['complete']
        return node.sendrawtransaction(signed['hex'])

    def race(self, address, hold):
        """The owner spends the first output at address; the miner claims its key and mines hold blocks without the spend."""
        owner, miner = self.nodes
        first, second = self.fund(address), self.fund(address)
        owner.generate(1)
        self.sync_all()
        owner.setnetworkactive(False)
        time.sleep(1)
        raw = self.spend(first, self.home)
        owner.sendrawtransaction(raw)
        x = hex_str_to_bytes(miner.decoderawtransaction(raw)['vin'][0]['scriptSig']['asm'].split()[-1])
        claim_txid = self.send_claim(miner, x, self.ransom)
        miner.generate(hold)
        owner.setnetworkactive(True)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        owner.generate(1)
        self.sync_all()
        height = lambda txid: owner.getblock(owner.getrawtransaction(txid, 1)['blockhash'])['height']
        print("claim confirmed at %d, key on chain at %d" % (height(claim_txid), owner.getblockcount()))
        return second

    def run_test(self):
        owner, miner = self.nodes
        miner.generate(10)
        self.sync_all()
        owner.generate(70)
        self.sync_all()
        self.ransom = miner.getnewaddress()
        self.home = owner.getnewaddress()

        # held back for one block, which any miner can do with its own
        one = self.race(owner.getnewaddress(), 1)
        # held back for the whole claim depth, which takes every block of that span
        whole = self.race(owner.getnewaddress(), CLAIM_DEPTH)

        owner.generate(RESCUE_HEIGHT + CLAIM_DEPTH - owner.getblockcount())
        self.sync_all()

        txid = owner.sendrawtransaction(self.spend(one, self.home))
        print("one block ahead: owner's spend to its own address accepted")
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(whole, self.home))
        print("the whole depth ahead: owner's spend to its own address refused, bad-txns-pqrescue-destination")
        sync_mempools(self.nodes)
        owner.generate(1)
        self.sync_all()
        assert_equal(miner.getrawtransaction(txid, 1)['confirmations'], 1)
        assert_equal(miner.getreceivedbyaddress(self.ransom), 0)


if __name__ == '__main__':
    PQRescueMempoolRaceTest().main()
