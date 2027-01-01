#!/usr/bin/env python3
# Copyright (c) 2027 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# A partial signature that does not verify.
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


class PSBTBadPartialSignatureTest(BitcoinTestFramework):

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

        # the third node's key comes first in the redeem script
        pubs = [n.validateaddress(n.getnewaddress())['pubkey'] for n in (third, first, second)]
        address = None
        for node in self.nodes:
            address = node.addmultisigaddress(2, pubs)
        txid = first.sendtoaddress(address, 100)
        txid_again = first.sendtoaddress(address, 50)
        txid_last = first.sendtoaddress(address, 25)
        first.generate(1)
        self.sync_all()
        vout = [o['n'] for o in first.getrawtransaction(txid, 1)['vout']
                if o['scriptPubKey'].get('addresses') == [address]][0]
        spent = [{'txid': txid, 'vout': vout}]
        vout = [o['n'] for o in first.getrawtransaction(txid_again, 1)['vout']
                if o['scriptPubKey'].get('addresses') == [address]][0]
        spent_again = [{'txid': txid_again, 'vout': vout}]
        vout = [o['n'] for o in first.getrawtransaction(txid_last, 1)['vout']
                if o['scriptPubKey'].get('addresses') == [address]][0]
        spent_last = [{'txid': txid_last, 'vout': vout}]

        payee = second.getnewaddress()
        unsigned = first.createpsbt(spent, {payee: 99})
        other = first.createpsbt(spent, {third.getnewaddress(): 98})

        # the first node's wallet has the transaction that paid the script, and fills it in
        unsigned = first.walletprocesspsbt(unsigned, False)['psbt']
        other = first.walletprocesspsbt(other, False)['psbt']

        by_first = first.walletprocesspsbt(unsigned)['psbt']
        by_second = second.walletprocesspsbt(unsigned)['psbt']
        over_other = third.walletprocesspsbt(other)['psbt']

        # the third node's signature over the other transaction, under its key in this one
        key = b'\x02' + hex_str_to_bytes(pubs[0])
        theirs = [r for r in read_maps(base64.b64decode(over_other))[1] if r[0] == key]
        assert_equal(len(theirs), 1)
        maps = read_maps(base64.b64decode(unsigned))
        assert_equal([r for r in maps[1] if r[0][:1] == b'\x02'], [])
        maps[1].append(theirs[0])
        by_third = base64.b64encode(write_maps(maps)).decode()

        # 1. with the two that verify
        combined = first.combinepsbt([by_third, by_first, by_second])
        assert_equal(len(first.decodepsbt(combined)['inputs'][0]['partial_signatures']), 3)
        done = first.finalizepsbt(combined)
        assert_equal(done['complete'], True)
        sent = first.sendrawtransaction(done['hex'])
        first.generate(1)
        self.sync_all()
        assert_equal(first.getrawtransaction(sent, 1)['confirmations'], 1)
        assert_equal(second.getreceivedbyaddress(payee), 99)

        # 2. with one that verifies
        short = first.combinepsbt([by_third, by_first])
        assert_equal(len(first.decodepsbt(short)['inputs'][0]['partial_signatures']), 2)
        done = first.finalizepsbt(short)
        assert_equal(done['complete'], False)
        assert 'hex' not in done

        # 3. the holder of that key signs in its place
        other_payee = second.getnewaddress()
        again = first.walletprocesspsbt(first.createpsbt(spent_again, {other_payee: 49}), False)['psbt']
        over_other = third.walletprocesspsbt(first.walletprocesspsbt(first.createpsbt(spent_again, {third.getnewaddress(): 48}), False)['psbt'])['psbt']
        theirs = [r for r in read_maps(base64.b64decode(over_other))[1] if r[0] == key]
        assert_equal(len(theirs), 1)
        maps = read_maps(base64.b64decode(again))
        maps[1].append(theirs[0])
        resigned = third.walletprocesspsbt(base64.b64encode(write_maps(maps)).decode())['psbt']
        mine = [r for r in read_maps(base64.b64decode(resigned))[1] if r[0] == key]
        assert_equal(len(mine), 1)
        assert mine[0][1] != theirs[0][1]
        done = first.finalizepsbt(first.combinepsbt([resigned, first.walletprocesspsbt(again)['psbt']]))
        assert_equal(done['complete'], True)
        first.sendrawtransaction(done['hex'])
        first.generate(1)
        self.sync_all()
        assert_equal(second.getreceivedbyaddress(other_payee), 49)

        # 4. a signature over this transaction with a high s verifies and is not standard
        last_payee = second.getnewaddress()
        unsigned = first.walletprocesspsbt(first.createpsbt(spent_last, {last_payee: 24}), False)['psbt']
        theirs = [r for r in read_maps(base64.b64decode(third.walletprocesspsbt(unsigned)['psbt']))[1] if r[0] == key]
        maps = read_maps(base64.b64decode(unsigned))
        maps[1].append((key, with_high_s(theirs[0][1])))
        combined = first.combinepsbt([base64.b64encode(write_maps(maps)).decode(),
                                      first.walletprocesspsbt(unsigned)['psbt'], second.walletprocesspsbt(unsigned)['psbt']])
        assert_equal(len(first.decodepsbt(combined)['inputs'][0]['partial_signatures']), 3)
        done = first.finalizepsbt(combined)
        assert_equal(done['complete'], True)
        first.sendrawtransaction(done['hex'])
        first.generate(1)
        self.sync_all()
        assert_equal(second.getreceivedbyaddress(last_payee), 24)


if __name__ == '__main__':
    PSBTBadPartialSignatureTest().main()
