#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, ToHex, COIN
from test_framework.script import CScript
import hashlib

RESCUE_HEIGHT = 110
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
# the first key from SHA256("pqrescue-alias") upwards whose compressed form is 02, two bytes,
# OP_DROP and one push of the 28 bytes left
SECRET = "fe0bc1c191d60c3c160d59af276c9df953ee794aa74af7cc8453a1d0933fd304"
KEY = "0267a1751cf03de04808f7da6ace7bc560e3f49c695c852a37b36342950be02627"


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


class PQRescueAliasTest(BitcoinTestFramework):
    """A spend that gives a key for a hashed output with no signature under the key.

    A pay-to-script-hash output can carry the hash of a public key. Its redeem script is then
    the key's bytes read as a script, and for one key in about 150 those bytes are a script
    anyone can satisfy. Below the height such a spend needs the public key and nothing else.

    An owner claims a key, and the public key then leaves the wallet some way other than a
    spend. A node that holds no private key spends a script-hash output of the key's hash one
    block above the claim. From the height the claim still holds: a signature under the key pays
    only the claimed destination.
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

    def send_claim(self, node, x, address):
        script = hex_str_to_bytes(node.validateaddress(address)['scriptPubKey'])
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(claim(x, script)), node.getnewaddress(): coin['amount'] - 1})
        return node.sendrawtransaction(node.signrawtransaction(raw)['hex'])

    def spend(self, coin, address, node):
        signed = self.nodes[0].signrawtransaction(self.nodes[0].createrawtransaction([coin], {address: 999}))
        assert signed['complete']
        try:
            node.sendrawtransaction(signed['hex'])
        except JSONRPCException as e:
            return e.error['message']
        return "ACCEPTED"

    def run_test(self):
        owner, other = self.nodes
        other.generate(10)
        self.sync_all()
        owner.generate(70)
        self.sync_all()

        x = hex_str_to_bytes(KEY)
        wif_version = b58decode(owner.dumpprivkey(owner.getnewaddress()))[:1]
        owner.importprivkey(b58check(wif_version + hex_str_to_bytes(SECRET) + b'\x01'), "", False)
        address = b58check(b58decode(owner.getnewaddress())[:1] + hash160(x))
        assert_equal(owner.validateaddress(address)['pubkey'], KEY)
        print("the key as a script: %s" % other.decodescript(KEY)['asm'])

        # the owner is paid at the key's address, and the same hash is put in a script-hash
        # output, which takes the address and nothing else
        dest = owner.getnewaddress()
        txid = owner.sendtoaddress(address, 1000)
        vout = [o['n'] for o in owner.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        held = {'txid': txid, 'vout': vout}
        owner.lockunspent(False, [held])
        p2sh_version = b58decode(other.addmultisigaddress(1, [other.validateaddress(other.getnewaddress())['pubkey']]))[:1]
        alias = b58check(p2sh_version + hash160(x))
        alias_txid = other.sendtoaddress(alias, 10)
        alias_vout = [o['n'] for o in other.getrawtransaction(alias_txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [alias]][0]
        self.sync_all()
        owner.generate(1)
        self.sync_all()
        self.send_claim(owner, x, dest)
        owner.generate(1)
        self.sync_all()
        claim_height = owner.getblockcount()

        # the public key has left the wallet. the other node holds no private key for it, and
        # its spend of the script-hash output carries the key and no signature.
        assert_raises_jsonrpc(-4, "Private key for address", other.dumpprivkey, address)
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(int(alias_txid, 16), alias_vout), CScript([x])))
        tx.vout.append(CTxOut(9 * COIN, hex_str_to_bytes(other.validateaddress(other.getnewaddress())['scriptPubKey'])))
        other.sendrawtransaction(ToHex(tx))
        other.generate(1)
        self.sync_all()
        assert_equal(other.getblockcount(), claim_height + 1)
        assert other.getblockcount() < RESCUE_HEIGHT
        print("claim at %d, key given by a script-hash spend with no signature at %d, where the depth is %d" % (
            claim_height, other.getblockcount(), CLAIM_DEPTH))

        owner.generate(RESCUE_HEIGHT + CLAIM_DEPTH - owner.getblockcount())
        self.sync_all()
        # a signature under the key, which is what breaking the key gives, paying someone else
        result = self.spend(held, other.getnewaddress(), other)
        print("a signed spend of the claimed output to another address: %s" % result)
        assert_equal(result, "16: bad-txns-pqrescue-destination")
        result = self.spend(held, dest, owner)
        print("the owner's spend to the claimed destination: %s" % result)
        assert_equal(result, "ACCEPTED")


if __name__ == '__main__':
    PQRescueAliasTest().main()
