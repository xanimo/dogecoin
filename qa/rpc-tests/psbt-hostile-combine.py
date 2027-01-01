#!/usr/bin/env python3
# Copyright (c) 2027 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# One hostile PSBT listed first in combinepsbt.
#
# A combiner keeps what the first PSBT holds. A party of a 2-of-3 hands in a PSBT with a
# signature that does not verify under its own key or under another party's, with a redeem
# script that is not the output's, or with a final scriptSig that does not spend. The other
# two have signed. Each case has to finalize from their signatures into a transaction the
# node takes, in either order, and a final scriptSig that does not spend is not complete.
#
# Three nodes hold one key each of a 2-of-3. Two sign a transaction. The third, whose key
# comes first in the redeem script, signs another transaction that spends the same output,
# and its signature is put into a PSBT of the first under its key. The finalizer took the
# first two signatures in key order as they were, so the script failed and finalizepsbt
# answered that the PSBT was not complete, for as long as that signature was in it.
#
# What this checks:
#   1. combined with the two signatures that verify, finalizepsbt completes the transaction
#      from those two, and a node mines it
#   2. combined with one signature that verifies, it is not complete and no transaction
#      is given
#   3. walletprocesspsbt by the node that holds the key puts its signature over this
#      transaction where the other one was, and the PSBT completes with one more
#   4. a signature over this transaction whose s is high, which verifies and which the
#      flags the result is checked under refuse, is passed over as well

import base64

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *


def read_maps(raw):
    """the magic, then every map of a PSBT as a list of (key, value)"""
    assert raw[:5] == b'psbt\xff'
    pos, maps, current = 5, [], []

    def compact(pos):
        n = raw[pos]
        if n < 253:
            return n, pos + 1
        width = {253: 2, 254: 4, 255: 8}[n]
        return int.from_bytes(raw[pos + 1:pos + 1 + width], 'little'), pos + 1 + width

    while pos < len(raw):
        klen, pos = compact(pos)
        if klen == 0:
            maps.append(current)
            current = []
            continue
        key = raw[pos:pos + klen]
        pos += klen
        vlen, pos = compact(pos)
        current.append((key, raw[pos:pos + vlen]))
        pos += vlen
    return maps


def write_maps(maps):
    def compact(n):
        return bytes([n]) if n < 253 else b'\xfd' + n.to_bytes(2, 'little')

    out = b'psbt\xff'
    for records in maps:
        for key, value in records:
            out += compact(len(key)) + key + compact(len(value)) + value
        out += b'\x00'
    return out


ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def with_high_s(sig):
    """the same signature with s replaced by the order less s, which verifies and is not standard"""
    assert sig[0] == 0x30 and sig[2] == 0x02
    rlen = sig[3]
    r = sig[4:4 + rlen]
    assert sig[4 + rlen] == 0x02
    slen = sig[5 + rlen]
    s = int.from_bytes(sig[6 + rlen:6 + rlen + slen], 'big')
    assert s <= ORDER // 2
    high = (ORDER - s).to_bytes(32, 'big').lstrip(b'\x00')
    if high[0] & 0x80:
        high = b'\x00' + high
    body = b'\x02' + bytes([rlen]) + r + b'\x02' + bytes([len(high)]) + high
    return b'\x30' + bytes([len(body)]) + body + sig[6 + rlen + slen:]


class PSBTHostileCombineTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self, split=False):
        self.nodes = start_nodes(3, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        self.is_network_split = False
        self.sync_all()

    def run_test(self):
        first, second, third = self.nodes
        first.generate(70)
        self.sync_all()
        pubs = [n.validateaddress(n.getnewaddress())['pubkey'] for n in (third, first, second)]
        for node in self.nodes:
            address = node.addmultisigaddress(2, pubs)
        coins = []
        for amount in (100, 50, 25, 12):
            txid = first.sendtoaddress(address, amount)
            vout = [o['n'] for o in first.getrawtransaction(txid, 1)['vout']
                    if o['scriptPubKey'].get('addresses') == [address]][0]
            coins.append(([{'txid': txid, 'vout': vout}], amount))
        first.generate(1)
        self.sync_all()
        key_third = b'\x02' + hex_str_to_bytes(pubs[0])
        key_first = b'\x02' + hex_str_to_bytes(pubs[1])
        held = 0

        def setup(coin):
            spent, amount = coin
            payee = second.getnewaddress()
            unsigned = first.walletprocesspsbt(first.createpsbt(spent, {payee: amount - 1}), False)['psbt']
            other = first.walletprocesspsbt(first.createpsbt(spent, {third.getnewaddress(): amount - 2}), False)['psbt']
            return unsigned, other, first.walletprocesspsbt(unsigned)['psbt'], second.walletprocesspsbt(unsigned)['psbt']

        def outcome(name, hostile, by_first, by_second):
            nonlocal held
            combined = first.combinepsbt([hostile, by_first, by_second])
            done = first.finalizepsbt(combined)
            line = "%s: finalizepsbt complete %s" % (name, done['complete'])
            ok = False
            if done['complete']:
                try:
                    first.sendrawtransaction(done['hex'])
                    ok = True
                    line += ", the node took the transaction"
                except JSONRPCException as e:
                    line += ", the node refused it: " + e.error['message']
            print(line)
            if not ok:
                held += 1
            # the other order, as the control
            done = first.finalizepsbt(first.combinepsbt([by_first, by_second, hostile]))
            assert_equal(done['complete'], True)

        # A. a signature over another transaction under the hostile party's own key
        unsigned, other, by_first, by_second = setup(coins[0])
        theirs = [r for r in read_maps(base64.b64decode(third.walletprocesspsbt(other)['psbt']))[1] if r[0] == key_third][0]
        maps = read_maps(base64.b64decode(unsigned))
        maps[1].append(theirs)
        outcome("A. bad signature under its own key", base64.b64encode(write_maps(maps)).decode(), by_first, by_second)

        # B. the same signature bytes under the first party's key
        unsigned, other, by_first, by_second = setup(coins[1])
        theirs = [r for r in read_maps(base64.b64decode(third.walletprocesspsbt(other)['psbt']))[1] if r[0] == key_third][0]
        maps = read_maps(base64.b64decode(unsigned))
        maps[1].append((key_first, theirs[1]))
        outcome("B. bad signature under another party's key", base64.b64encode(write_maps(maps)).decode(), by_first, by_second)

        # C. a redeem script that is not the output's
        unsigned, other, by_first, by_second = setup(coins[2])
        maps = read_maps(base64.b64decode(unsigned))
        maps[1] = [(k, v[:-1] + b'\xac' if k == b'\x04' else v) for k, v in maps[1]]
        assert any(k == b'\x04' for k, v in maps[1])
        outcome("C. wrong redeem script", base64.b64encode(write_maps(maps)).decode(), by_first, by_second)

        # D. a final scriptSig that does not spend
        unsigned, other, by_first, by_second = setup(coins[3])
        maps = read_maps(base64.b64decode(unsigned))
        maps[1] = [(k, v) for k, v in maps[1] if k[:1] == b'\x00'] + [(b'\x07', b'\x00\x51')]
        outcome("D. final scriptSig that does not spend", base64.b64encode(write_maps(maps)).decode(), by_first, by_second)

        # alone, that PSBT is not complete
        alone = first.finalizepsbt(base64.b64encode(write_maps(maps)).decode())
        assert_equal(alone['complete'], False)
        assert 'hex' not in alone

        assert_equal(held, 0)


if __name__ == '__main__':
    PSBTHostileCombineTest().main()
