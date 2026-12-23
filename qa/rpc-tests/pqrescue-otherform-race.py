#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib, time

RESCUE_HEIGHT = 110
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def sha256(b):
    return hashlib.sha256(b).digest()


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return b'\x00' * (len(s) - len(s.lstrip('1'))) + raw


def b58encode(b):
    n = int.from_bytes(b, 'big')
    out = ''
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return '1' * (len(b) - len(b.lstrip(b'\x00'))) + out


def uncompressed_wif(wif):
    raw = b58decode(wif)[:-4]
    assert len(raw) == 34 and raw[-1] == 1
    body = raw[:-1]
    return b58encode(body + sha256(sha256(body))[:4])


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueOtherFormRaceTest(BitcoinTestFramework):
    """A key's other forms keep the race protection its spend gives the form it gives.

    Before the height an owner who has claimed nothing spends from the compressed address of a key
    it also holds outputs under in uncompressed form. A miner who sees the spend claims the
    uncompressed form and mines the claim a block ahead of it.
    """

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
        return node.sendrawtransaction(node.signrawtransaction(raw)['hex'])

    def run_test(self):
        owner, miner = self.nodes
        miner.generate(10)
        self.sync_all()
        owner.generate(70)
        self.sync_all()
        ransom = miner.getnewaddress()
        home = owner.getnewaddress()

        compressed = owner.getnewaddress()
        before = set(owner.getaddressesbyaccount(""))
        owner.importprivkey(uncompressed_wif(owner.dumpprivkey(compressed)), "", False)
        uncompressed = [a for a in owner.getaddressesbyaccount("") if a not in before][0]
        x_u = hex_str_to_bytes(owner.validateaddress(uncompressed)['pubkey'])
        assert_equal(len(x_u), 65)
        spent, held = self.fund(compressed), self.fund(uncompressed)
        owner.generate(1)
        self.sync_all()

        owner.setnetworkactive(False)
        time.sleep(1)
        raw = self.spend(spent, home)
        owner.sendrawtransaction(raw)
        # the miner reads the compressed key from the broadcast and has the uncompressed form with it
        x_c = hex_str_to_bytes(miner.decoderawtransaction(raw)['vin'][0]['scriptSig']['asm'].split()[-1])
        assert_equal(len(x_c), 33)
        claim_txid = self.send_claim(miner, x_u, ransom)
        miner.generate(1)
        owner.setnetworkactive(True)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        owner.generate(1)
        self.sync_all()
        print("claim of the uncompressed form at %d, compressed key spent at %d" % (
            owner.getblock(owner.getrawtransaction(claim_txid, 1)['blockhash'])['height'], owner.getblockcount()))

        owner.generate(RESCUE_HEIGHT + CLAIM_DEPTH - owner.getblockcount())
        self.sync_all()
        result = "ACCEPTED"
        try:
            owner.sendrawtransaction(self.spend(held, home))
        except JSONRPCException as e:
            result = e.error['message']
        print("owner's spend of the uncompressed output to its own address: %s" % result)
        assert_equal(result, "ACCEPTED")


if __name__ == '__main__':
    PQRescueOtherFormRaceTest().main()
