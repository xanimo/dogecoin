#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import hashlib
import os
import subprocess

CLAIM_DEPTH = 4
NEVER = ["-pqrescueheight=1000000", "-pqrescuedepth=%d" % CLAIM_DEPTH]
RESCUE_HEIGHT = 90
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
SECRET = "fe0bc1c191d60c3c160d59af276c9df953ee794aa74af7cc8453a1d0933fd304"
KEY = "0267a1751cf03de04808f7da6ace7bc560e3f49c695c852a37b36342950be02627"
P = 2**256 - 2**32 - 977


def sha256(b):
    return hashlib.sha256(b).digest()


def hash160(b):
    return hashlib.new('ripemd160', sha256(b)).digest()


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return b'\x00' * (len(s) - len(s.lstrip('1'))) + raw


def b58check(b):
    b += sha256(sha256(b))[:4]
    n = int.from_bytes(b, 'big')
    out = ''
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return '1' * (len(b) - len(b.lstrip(b'\x00'))) + out


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueRebuildTest(BitcoinTestFramework):
    """The index after the chain state is rebuilt under other rules.

    An entry of the index names its block and is read when that block is on the chain, so one a
    disconnected block left is never read. One that other rules wrote for a block still on the
    chain was. A rebuild of the chain state connects every block again and writes what the rules
    now give, and an entry they no longer give stayed.

    Here the other rules are another height. Below the height a spend gives a key in all three of
    its forms, and from the height in the form it was given in. A chain is indexed with the
    height far off: a claim of a key's uncompressed form at 91 and a spend of an output of its
    compressed form at 92, which leaves an entry for the uncompressed form too, one block above
    the claim. The same blocks are valid with the height at 90, where that spend gives the
    compressed form alone and the claim stands. Two nodes are restarted with the height at 90 and
    -reindex-chainstate, and a third that has only ever had it at 90 takes the blocks from them.
    With the entry left in place the two took the claim for void, accepted a signed spend of the
    claimed output to another address, and left the third node's chain when they mined it.

    The height the index was written under is kept with it, and a node started under another
    height without a rebuild does not start. Before that it started, and gave the same answer
    as the two above.
    """

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [NEVER, NEVER])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        sync_blocks(self.nodes)

    def send_claim(self, node, x, address):
        script = hex_str_to_bytes(node.validateaddress(address)['scriptPubKey'])
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(claim(x, script)), node.getnewaddress(): coin['amount'] - 1})
        return node.sendrawtransaction(node.signrawtransaction(raw)['hex'])

    def pay(self, node, address, amount):
        txid = node.sendtoaddress(address, amount)
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        node.lockunspent(False, [{'txid': txid, 'vout': vout}])
        return {'txid': txid, 'vout': vout}

    def signed(self, node, coin, address):
        tx = node.signrawtransaction(node.createrawtransaction([coin], {address: 999}))
        assert tx['complete']
        return tx['hex']

    def send(self, node, raw):
        try:
            node.sendrawtransaction(raw)
        except JSONRPCException as e:
            return e.error['message']
        return "ACCEPTED"

    def run_test(self):
        owner, other = self.nodes
        other.generate(10)
        sync_blocks(self.nodes)
        owner.generate(70)
        sync_blocks(self.nodes)

        # one key, and an output locked to the hash of each of two of its forms
        wif_version = b58decode(owner.dumpprivkey(owner.getnewaddress()))[:1]
        version = b58decode(owner.getnewaddress())[:1]
        owner.importprivkey(b58check(wif_version + hex_str_to_bytes(SECRET) + b'\x01'), "", False)
        owner.importprivkey(b58check(wif_version + hex_str_to_bytes(SECRET)), "", False)
        x_c = hex_str_to_bytes(KEY)
        x = int.from_bytes(x_c[1:], 'big')
        y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
        if y % 2 != x_c[0] % 2:
            y = P - y
        x_u = b'\x04' + x_c[1:] + y.to_bytes(32, 'big')
        address_c = b58check(version + hash160(x_c))
        address_u = b58check(version + hash160(x_u))
        assert_equal(owner.validateaddress(address_c)['pubkey'], bytes_to_hex_str(x_c))
        assert_equal(owner.validateaddress(address_u)['pubkey'], bytes_to_hex_str(x_u))

        held_c = self.pay(owner, address_c, 1000)
        owner.generate(1)
        held_u = self.pay(owner, address_u, 1000)
        owner.generate(1)
        dest_c = owner.getnewaddress()
        dest_u = owner.getnewaddress()
        self.send_claim(owner, x_c, dest_c)
        owner.generate(1)
        sync_blocks(self.nodes)
        assert owner.getblockcount() < RESCUE_HEIGHT - CLAIM_DEPTH

        # from 90 on, nothing but coinbases, the second claim and the one spend, each of which is
        # valid with the height at 90 as well
        owner.generate(RESCUE_HEIGHT - owner.getblockcount())
        self.send_claim(owner, x_u, dest_u)
        owner.generate(1)
        claim_height = owner.getblockcount()
        assert_equal(self.send(owner, self.signed(owner, held_c, dest_c)), "ACCEPTED")
        owner.generate(1)
        spend_height = owner.getblockcount()
        assert_equal(spend_height, claim_height + 1)
        owner.generate(8)
        sync_blocks(self.nodes)
        height = owner.getblockcount()
        tip = owner.getbestblockhash()
        elsewhere = self.signed(owner, held_u, other.getnewaddress())
        to_dest = self.signed(owner, held_u, dest_u)
        print("indexed with the height far off: the uncompressed form claimed at %d, an output of the compressed form spent at %d, chain at %d" % (
            claim_height, spend_height, height))

        # the same datadirs with the height at 90
        stop_nodes(self.nodes)
        # the index was written with the height far off, and is refused as it stands
        refused = subprocess.run([os.getenv("DOGECOIND", "dogecoind"), "-datadir=" + os.path.join(self.options.tmpdir, "node0")] + ARGS,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        assert_equal(refused.returncode, 1)
        assert b"rebuild the database using -reindex-chainstate to index post-quantum claims" in refused.stdout
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS + ["-reindex-chainstate"]] * 2)
        for node in self.nodes:
            for _ in range(240):
                if node.getblockcount() == height:
                    break
                time.sleep(0.5)
            assert_equal(node.getbestblockhash(), tip)
        stop_nodes(self.nodes)
        self.nodes = start_nodes(3, self.options.tmpdir, [ARGS] * 3)
        rebuilt, fresh = self.nodes[1], self.nodes[2]
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.nodes)
        assert_equal(fresh.getbestblockhash(), tip)

        on_fresh = self.send(fresh, elsewhere)
        on_rebuilt = self.send(rebuilt, elsewhere)
        print("a signed spend of the claimed output to another address, with the height at %d" % RESCUE_HEIGHT)
        print("    on the node that has only had that height: %s" % on_fresh)
        print("    on a node rebuilt from the other:          %s" % on_rebuilt)
        assert_equal(on_fresh, "16: bad-txns-pqrescue-destination")
        assert_equal(on_rebuilt, on_fresh)

        assert_equal(self.send(rebuilt, to_dest), "ACCEPTED")
        sync_mempools(self.nodes)
        rebuilt.generate(1)
        sync_blocks(self.nodes)
        assert_equal(fresh.getblockcount(), height + 1)
        print("the spend to the claimed destination is mined at %d and the three nodes are on %s" % (height + 1, fresh.getbestblockhash()[:16]))


if __name__ == '__main__':
    PQRescueRebuildTest().main()
