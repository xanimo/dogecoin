#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A payment whose scriptSigs a third party has rewritten.

A P2PKH scriptSig is malleable by whoever relays or mines the transaction, and the receiver reads
the input keys from the scriptSigs that confirm, not from the ones the sender signed. Two
rewrites that consensus accepts are applied: the key pushed again in front, and the key pushed
with OP_PUSHDATA1. The receiver has to find and spend the output under the new txid.

The arithmetic is written out here rather than taken from the node, so that agreement is
between two derivations.
"""
import hashlib

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (start_nodes, connect_nodes_bi, sync_blocks, sync_mempools,
                                 assert_equal)
from test_framework.address import byte_to_base58
from test_framework.ripemd160 import ripemd160
from silentpayments import wait_for_index_sync

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

REGTEST_PUBKEY_ADDRESS = 111
REGTEST_SECRET_KEY = 239


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def point_mul(point, k):
    r = None
    while k:
        if k & 1:
            r = point_add(r, point)
        point = point_add(point, point)
        k >>= 1
    return r


def compressed(point):
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, 'big')


def uncompressed(point):
    return b'\x04' + point[0].to_bytes(32, 'big') + point[1].to_bytes(32, 'big')


def lift(data):
    """The point a 33-byte compressed key stands for."""
    x = int.from_bytes(data[1:], 'big')
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    assert (y * y - pow(x, 3, P) - 7) % P == 0
    return (x, y if (y & 1) == (data[0] & 1) else P - y)


def hash160(data):
    return ripemd160(hashlib.sha256(data).digest())


def tagged_hash(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def bech32m_keys(address):
    """The version and the scan and spend keys of a silent payment address."""
    hrp, data = address.rsplit('1', 1)
    values = [CHARSET.index(c) for c in data]
    chk = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i, g in enumerate([0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]):
            chk ^= g if (top >> i) & 1 else 0
    assert chk == 0x2bc830a3, 'not bech32m'
    acc, bits, payload = 0, 0, bytearray()
    for v in values[1:-6]:
        acc, bits = (acc << 5) | v, bits + 5
        if bits >= 8:
            bits -= 8
            payload.append((acc >> bits) & 0xff)
    return values[0], bytes(payload[:33]), bytes(payload[33:66])


def wif(secret, is_compressed):
    return byte_to_base58(secret.to_bytes(32, 'big') + (b'\x01' if is_compressed else b''), REGTEST_SECRET_KEY)


def p2pkh_address(pubkey):
    return byte_to_base58(hash160(pubkey), REGTEST_PUBKEY_ADDRESS)


def outpoint(txid, vout):
    return bytes.fromhex(txid)[::-1] + vout.to_bytes(4, 'little')


def output_key(scan, spend, secret_sum, pubkey_sum, smallest, k=0):
    """BIP352's P_k for a sender whose eligible keys sum to secret_sum."""
    input_hash = int.from_bytes(tagged_hash('BIP0352/Inputs', smallest + compressed(pubkey_sum)), 'big')
    shared = point_mul(lift(scan), input_hash * secret_sum % N)
    t_k = int.from_bytes(tagged_hash('BIP0352/SharedSecret', compressed(shared) + k.to_bytes(4, 'big')), 'big')
    return point_add(lift(spend), point_mul(G, t_k))


class SilentPaymentsMalleatedTest(BitcoinTestFramework):
    """A P2PKH scriptSig is malleable by whoever relays or mines it. A payment whose scriptSigs
    are rewritten into other consensus-valid shapes, the key pushed twice and the key pushed
    with a longer push than it needs, is still found by the scan and spent."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        # the funder stands in for the miner who rewrites the scriptSigs, so its mempool takes
        # what consensus takes
        self.nodes = start_nodes(2, self.options.tmpdir, [['-usehd=1', '-promiscuousmempoolflags=1'], ['-tweakindex', '-usehd=1']])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        funder, receiver = self.nodes
        funder.generate(200)
        self.sync_all()

        a1 = int.from_bytes(hashlib.sha256(b'the first key').digest(), 'big') % N
        a2 = int.from_bytes(hashlib.sha256(b'the second key').digest(), 'big') % N
        A1, A2 = point_mul(G, a1), point_mul(G, a2)

        def fund(addr):
            txid = funder.sendtoaddress(addr, 60)
            vout = [o['n'] for o in funder.getrawtransaction(txid, 1)['vout']
                    if o['scriptPubKey'].get('addresses') == [addr]]
            assert_equal(len(vout), 1)
            return {'txid': txid, 'vout': vout[0]}

        coins = [fund(p2pkh_address(compressed(A1))), fund(p2pkh_address(compressed(A2)))]
        funder.generate(1)
        self.sync_all()

        address = receiver.getsilentpaymentaddress()
        version, scan, spend = bech32m_keys(address)
        smallest = min(outpoint(c['txid'], c['vout']) for c in coins)
        paid = output_key(scan, spend, (a1 + a2) % N, point_add(A1, A2), smallest)

        raw = funder.createrawtransaction(coins, {p2pkh_address(compressed(paid)): 100,
                                                  funder.getnewaddress(): 19})
        signed = funder.signrawtransaction(raw, [], [wif(a1, True), wif(a2, True)])
        assert_equal(signed['complete'], True)

        # the first input with its key pushed again in front, which leaves a key under the result
        # and is valid where the stack need not be clean; the second with its key pushed by
        # OP_PUSHDATA1, which only the minimal push rule of relay refuses
        tx = bytearray(bytes.fromhex(signed['hex']))
        decoded = funder.decoderawtransaction(signed['hex'])
        sigs = [bytes.fromhex(vin['scriptSig']['hex']) for vin in decoded['vin']]
        k1, k2 = compressed(A1), compressed(A2)
        assert sigs[0].endswith(bytes([33]) + k1) and sigs[1].endswith(bytes([33]) + k2)
        new0 = bytes([33]) + k1 + sigs[0]
        new1 = sigs[1][:-34] + bytes([0x4c, 33]) + k2
        rewritten = signed['hex'].replace(bytes([len(sigs[0])]).hex() + sigs[0].hex(), bytes([len(new0)]).hex() + new0.hex())
        rewritten = rewritten.replace(bytes([len(sigs[1])]).hex() + sigs[1].hex(), bytes([len(new1)]).hex() + new1.hex())
        assert rewritten != signed['hex']
        txid = funder.sendrawtransaction(rewritten)
        assert txid != funder.decoderawtransaction(signed['hex'])['txid']
        # a node with default relay policy refuses both shapes, so it only ever sees them mined
        funder.generate(1)
        sync_blocks(self.nodes)
        height = receiver.getblockcount()
        wait_for_index_sync(receiver, 'tweakindex')

        found = [f for f in receiver.scansilentpayments(height, height)['found'] if f['txid'] == txid]
        print('scriptSigs rewritten, txid %s; the scan of block %d found %d output(s)' % (txid, height, len(found)), flush=True)
        assert_equal(len(found), 1)
        assert_equal(found[0]['amount'], 100)
        assert_equal(found[0]['address'], p2pkh_address(compressed(paid)))

        spent = receiver.sendtoaddress(funder.getnewaddress(), 99)
        sync_mempools(self.nodes)
        funder.generate(1)
        sync_blocks(self.nodes)
        assert_equal(receiver.gettransaction(spent)['confirmations'], 1)


if __name__ == '__main__':
    SilentPaymentsMalleatedTest().main()
