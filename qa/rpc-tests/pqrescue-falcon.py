#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, FromHex, ToHex
from test_framework.script import CScript
from test_framework.blocktools import create_block, create_coinbase
import hashlib

RESCUE_HEIGHT = 100
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueFalconTest(BitcoinTestFramework):
    """The rescue rule of doc/pq-rescue.md on a chain that does not accept Falcon-512."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        # node 0 does not accept Falcon-512 and node 1 does
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS + ['-checksigpqfalcon=0'], ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def fund(self, address):
        txid = self.nodes[0].sendtoaddress(address, 1000)
        vouts = [o['n'] for o in self.nodes[0].getrawtransaction(txid, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [address]]
        assert_equal(len(vouts), 1)
        return {'txid': txid, 'vout': vouts[0]}

    def unsigned(self, signed, key):
        # the spend with its signature pushes zeroed
        tx = FromHex(CTransaction(), signed)
        pushes = list(CScript(tx.vin[0].scriptSig))
        nsig = len(pushes) - (len(key['pubkey']) // 2 + 519) // 520 - 1
        tx.vin[0].scriptSig = bytes(CScript([bytes(len(p)) for p in pushes[:nsig]] + pushes[nsig:]))
        tx.rehash()
        return tx

    def submit(self, node, tx):
        tip = node.getblock(node.getbestblockhash())
        block = create_block(int(tip['hash'], 16), create_coinbase(tip['height'] + 1), tip['time'] + 1)
        block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return node.submitblock(ToHex(block)), block.hash

    def run_test(self):
        off, on = self.nodes
        off.generate(70)
        self.sync_all()

        falcon = on.pqkeygen('falcon512')
        slh = off.pqkeygen('slhdsa128s')
        dest = on.getnewaddress()
        thief = on.getnewaddress()
        falcon_coin, falcon_second = self.fund(falcon['address']), self.fund(falcon['address'])
        slh_coin, slh_second = self.fund(slh['address']), self.fund(slh['address'])
        off.generate(RESCUE_HEIGHT - off.getblockcount())
        self.sync_all()

        # an accepted algorithm is exempt: its signed spend needs no claim
        raw = off.createrawtransaction([slh_coin], {dest: 999})
        txid = off.sendrawtransaction(off.pqsignrawtransaction(raw, 0, 'slhdsa128s', slh['pubkey'], slh['seckey']))
        off.generate(1)
        assert_equal(off.getrawtransaction(txid, 1)['confirmations'], 1)
        self.sync_all()

        # Falcon-512 is not: signed or not, its spend needs a claim, in the mempool and in a block
        raw = off.createrawtransaction([falcon_coin], {thief: 999})
        signed = on.pqsignrawtransaction(raw, 0, 'falcon512', falcon['pubkey'], falcon['seckey'])
        assert_raises_jsonrpc(-26, "bad-txns-pqrescue-noclaim", off.sendrawtransaction, signed)
        tip = off.getbestblockhash()
        result, _ = self.submit(off, self.unsigned(signed, falcon))
        assert_equal(result, "bad-txns-pqrescue-noclaim")
        assert_equal(off.getbestblockhash(), tip)

        # where Falcon-512 is accepted the signed spend is exempt
        on_txid = on.sendrawtransaction(signed)
        assert on_txid in on.getrawmempool()
        assert on_txid not in off.getrawmempool()

        # the owner claims the output by its redeem script
        redeem = list(CScript(FromHex(CTransaction(), signed).vin[0].scriptSig))[-1]
        script = hex_str_to_bytes(on.validateaddress(dest)['scriptPubKey'])
        coin = [u for u in off.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = off.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                       {'data': bytes_to_hex_str(claim(redeem, script)), off.getnewaddress(): coin['amount'] - 1})
        off.sendrawtransaction(off.signrawtransaction(raw)['hex'])
        off.generate(CLAIM_DEPTH - 1)
        result, _ = self.submit(off, self.unsigned(signed, falcon))
        assert_equal(result, "bad-txns-pqrescue-immature")
        off.generate(1)

        # then it moves to the claimed destination and nowhere else, with no signature
        result, _ = self.submit(off, self.unsigned(signed, falcon))
        assert_equal(result, "bad-txns-pqrescue-destination")
        raw = off.createrawtransaction([falcon_coin], {dest: 999})
        rescue = self.unsigned(on.pqsignrawtransaction(raw, 0, 'falcon512', falcon['pubkey'], falcon['seckey']), falcon)
        result, blockhash = self.submit(off, rescue)
        assert_equal(result, None)
        assert_equal(off.getbestblockhash(), blockhash)
        assert_equal(off.getrawtransaction(rescue.hash, 1)['confirmations'], 1)

        # beside a rescued input an exempt one is under no rule: its value goes anywhere, and no
        # more than its value does, so what the rescued input may leave unpaid is fee and nothing else
        def both(elsewhere):
            raw = off.createrawtransaction([falcon_second, slh_second], {dest: 999, thief: elsewhere})
            raw = on.pqsignrawtransaction(raw, 0, 'falcon512', falcon['pubkey'], falcon['seckey'])
            return off.pqsignrawtransaction(raw, 1, 'slhdsa128s', slh['pubkey'], slh['seckey'])
        over = both(1000.5)
        assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", off.sendrawtransaction, over)
        result, _ = self.submit(off, FromHex(CTransaction(), over))
        assert_equal(result, "bad-txns-pqrescue-destination")
        exact = FromHex(CTransaction(), both(1000))
        result, blockhash = self.submit(off, exact)
        assert_equal(result, None)
        assert_equal(off.getbestblockhash(), blockhash)
        exact.rehash()
        assert_equal(off.getrawtransaction(exact.hash, 1)['confirmations'], 1)


if __name__ == '__main__':
    PQRescueFalconTest().main()
