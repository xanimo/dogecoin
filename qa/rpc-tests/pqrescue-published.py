#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.address import byte_to_base58, key_to_p2pkh
import hashlib

RESCUE_HEIGHT = 110
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]
P = 2**256 - 2**32 - 977
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


def uncompressed(key):
    x = int.from_bytes(key[1:], 'big')
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if y & 1 != key[0] & 1:
        y = P - y
    return b"\x04" + key[1:] + y.to_bytes(32, 'big')


def uncompressed_wif(wif):
    n = 0
    for c in wif:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes(38, 'big')  # version, key, compressed flag, checksum
    assert raw[33] == 1
    return byte_to_base58(raw[1:33], raw[0])


class PQRescuePublishedTest(BitcoinTestFramework):
    """A claim made once its key or script is on chain is not honoured, and the output is spent as it was."""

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
        vouts = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                 if o['scriptPubKey'].get('addresses') == [address]]
        assert_equal(len(vouts), 1)
        # kept out of the wallet's own payments
        node.lockunspent(False, [{'txid': txid, 'vout': vouts[0]}])
        return {'txid': txid, 'vout': vouts[0]}

    def spend(self, coin, address):
        # node 0 holds the keys
        raw = self.nodes[0].createrawtransaction([coin], {address: 999})
        signed = self.nodes[0].signrawtransaction(raw)
        assert signed['complete']
        return signed['hex']

    def send_claim(self, node, x, address):
        # paid for by an output that pays to a key, which the rule leaves alone
        script = hex_str_to_bytes(node.validateaddress(address)['scriptPubKey'])
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(claim(x, script)), node.getnewaddress(): coin['amount'] - 1})
        signed = node.signrawtransaction(raw)
        assert signed['complete']
        return node.sendrawtransaction(signed['hex'])

    def run_test(self):
        owner, other = self.nodes

        other.generate(10)
        self.sync_all()
        owner.generate(70)
        self.sync_all()
        ransom = other.getnewaddress()

        # spent from once, which is every reused address
        reused = owner.getnewaddress()
        # the same key in its uncompressed form, which the spend of the first gives away
        full = uncompressed(hex_str_to_bytes(owner.validateaddress(reused)['pubkey']))
        owner.importprivkey(uncompressed_wif(owner.dumpprivkey(reused)), "", False)
        reused_full = key_to_p2pkh(full)
        # a key that a coinbase paid, so it is in an output
        mined = hex_str_to_bytes(owner.listunspent()[0]['scriptPubKey'])[1:-1]
        assert_equal(len(mined), 33)
        mined_address = key_to_p2pkh(mined)
        # a key in the redeem script of a spent pay-to-script-hash output
        cosigner = owner.getnewaddress()
        multisig = owner.addmultisigaddress(1, [cosigner])
        # claimed while its key is unpublished, and spent from after
        claimed = owner.getnewaddress()
        claimed_dest = owner.getnewaddress()
        # neither claimed nor published
        fresh = owner.getnewaddress()

        used, used_multisig, used_claimed = self.fund(reused), self.fund(multisig), self.fund(claimed)
        held = {name: self.fund(address) for name, address in [
            ('reused', reused), ('reused again', reused), ('reused a third time', reused), ('uncompressed', reused_full), ('mined', mined_address),
            ('cosigner', cosigner), ('multisig', multisig), ('claimed', claimed), ('fresh', fresh)]}
        owner.generate(1)
        self.sync_all()

        txid = self.send_claim(owner, hex_str_to_bytes(owner.validateaddress(claimed)['pubkey']), claimed_dest)
        # a claim counts only if it is CLAIM_DEPTH below the height its key goes on chain at
        owner.generate(CLAIM_DEPTH)
        self.sync_all()
        assert_equal(other.getrawtransaction(txid, 1)['confirmations'], CLAIM_DEPTH)

        # below the height, each is spent as it always was and its key or script goes on chain
        spent = [owner.sendrawtransaction(self.spend(coin, owner.getnewaddress())) for coin in (used, used_multisig, used_claimed)]
        owner.generate(1)
        self.sync_all()

        # the other node holds none of these keys. it reads them from the chain and claims each for itself.
        for address in (reused, cosigner, mined_address):
            assert not other.validateaddress(address)['ismine']
        x_reused = hex_str_to_bytes(other.getrawtransaction(spent[0], 1)['vin'][0]['scriptSig']['asm'].split()[-1])
        x_multisig = hex_str_to_bytes(other.getrawtransaction(spent[1], 1)['vin'][0]['scriptSig']['asm'].split()[-1])
        x_cosigner = x_multisig[2:35]
        x_claimed = hex_str_to_bytes(other.getrawtransaction(spent[2], 1)['vin'][0]['scriptSig']['asm'].split()[-1])
        assert_equal(key_to_p2pkh(x_cosigner), cosigner)
        for x in (x_reused, uncompressed(x_reused), mined, x_cosigner, x_multisig, x_claimed):
            self.send_claim(other, x, ransom)
        other.generate(1)
        self.sync_all()
        assert_equal(owner.getrawmempool(), [])

        # the owner claims the reused address too, later than its key
        self.send_claim(owner, x_reused, claimed_dest)
        owner.generate(RESCUE_HEIGHT + CLAIM_DEPTH - owner.getblockcount())
        self.sync_all()

        # nothing public before its claim can be held to a destination, by anyone
        free = ['reused', 'uncompressed', 'mined', 'cosigner', 'multisig']
        txids = [other.sendrawtransaction(self.spend(held[name], owner.getnewaddress())) for name in free]

        # a claim earlier than its key still holds, and the later one for the same key is passed over
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(held['claimed'], ransom))
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(held['claimed'], fresh))
        txids.append(other.sendrawtransaction(self.spend(held['claimed'], claimed_dest)))

        # and an output with neither still needs a claim
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-noclaim", node.sendrawtransaction, self.spend(held['fresh'], claimed_dest))

        sync_mempools(self.nodes)
        owner.generate(1)
        self.sync_all()
        for txid in txids:
            assert_equal(other.getrawtransaction(txid, 1)['confirmations'], 1)
        assert_equal(other.getreceivedbyaddress(ransom), 0)

        # the published keys are on disk
        stop_nodes(self.nodes)
        self.nodes = [start_node(i, self.options.tmpdir, ARGS) for i in range(2)]
        connect_nodes_bi(self.nodes, 0, 1)
        owner, other = self.nodes
        txid = other.sendrawtransaction(self.spend(held['reused again'], owner.getnewaddress()))
        sync_mempools(self.nodes)
        owner.generate(1)
        sync_blocks(self.nodes)
        assert_equal(other.getrawtransaction(txid, 1)['confirmations'], 1)

        # and are found again from the blocks
        stop_node(other, 1)
        other = self.nodes[1] = start_node(1, self.options.tmpdir, ARGS + ["-reindex-chainstate"])
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        txid = other.sendrawtransaction(self.spend(held['reused a third time'], owner.getnewaddress()))
        sync_mempools(self.nodes)
        owner.generate(1)
        sync_blocks(self.nodes)
        assert_equal(other.getrawtransaction(txid, 1)['confirmations'], 1)
        assert_raises_jsonrpc(-26, "bad-txns-pqrescue-noclaim", other.sendrawtransaction, self.spend(held['fresh'], claimed_dest))


if __name__ == '__main__':
    PQRescuePublishedTest().main()
