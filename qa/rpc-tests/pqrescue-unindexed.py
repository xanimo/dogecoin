#!/usr/bin/env python3
# A key pushed in a scriptSig beside a redeem script that hashes it, as a wrapped key hash or
# an HTLC does, is on chain from that spend. A claim made from it afterwards is passed over and
# the owner's outputs at the plain address are spent as they were.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.script import CScript, OP_DUP, OP_HASH160, OP_EQUALVERIFY, OP_CHECKSIG, OP_EQUAL, hash160
from test_framework.address import script_to_p2sh
import hashlib

RESCUE_HEIGHT = 110
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueUnindexedTest(BitcoinTestFramework):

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
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout']
                if o['scriptPubKey'].get('addresses') == [address]][0]
        node.lockunspent(False, [{'txid': txid, 'vout': vout}])
        return {'txid': txid, 'vout': vout}

    def spend(self, coin, address, prevtxs=None, keys=None):
        raw = self.nodes[0].createrawtransaction([coin], {address: 999})
        signed = self.nodes[0].signrawtransaction(raw, prevtxs, keys) if prevtxs else self.nodes[0].signrawtransaction(raw)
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

    def run_test(self):
        owner, attacker = self.nodes
        attacker.generate(10)
        self.sync_all()
        owner.generate(70)
        self.sync_all()
        ransom = attacker.getnewaddress()
        home = owner.getnewaddress()

        # 1. one key behind a plain address and behind a pay-to-script-hash of a key hash script.
        # spending the second pushes the key in the scriptSig and not in the redeem script.
        wrapped_addr = owner.getnewaddress()
        k = hex_str_to_bytes(owner.validateaddress(wrapped_addr)['pubkey'])
        redeem = CScript([OP_DUP, OP_HASH160, hash160(k), OP_EQUALVERIFY, OP_CHECKSIG])
        p2sh = script_to_p2sh(redeem)

        # 2. a 1-of-2 whose two keys are each spent from on their own, and which is never spent itself
        a, b = owner.getnewaddress(), owner.getnewaddress()
        multisig = owner.addmultisigaddress(1, [a, b])

        # 3. control: a key that is nowhere
        fresh = owner.getnewaddress()

        used_wrapped, used_a, used_b = self.fund(p2sh), self.fund(a), self.fund(b)
        held = {'plain address of the wrapped key': self.fund(wrapped_addr), 'multisig': self.fund(multisig), 'fresh': self.fund(fresh)}
        owner.generate(1)
        self.sync_all()

        # below the height the owner spends as anyone does today
        spk = bytes_to_hex_str(CScript([OP_HASH160, hash160(redeem), OP_EQUAL]))
        tx_wrapped = owner.sendrawtransaction(self.spend(used_wrapped, home, [{'txid': used_wrapped['txid'], 'vout': used_wrapped['vout'], 'scriptPubKey': spk, 'redeemScript': bytes_to_hex_str(redeem)}], [owner.dumpprivkey(wrapped_addr)]))
        tx_a = owner.sendrawtransaction(self.spend(used_a, home))
        tx_b = owner.sendrawtransaction(self.spend(used_b, home))
        owner.generate(1)
        self.sync_all()

        # the attacker holds no key and reads everything from the chain
        asm = attacker.getrawtransaction(tx_wrapped, 1)['vin'][0]['scriptSig']['asm'].split()
        x_wrapped = hex_str_to_bytes(asm[1])
        assert_equal(x_wrapped, k)
        ka = attacker.getrawtransaction(tx_a, 1)['vin'][0]['scriptSig']['asm'].split()[-1]
        kb = attacker.getrawtransaction(tx_b, 1)['vin'][0]['scriptSig']['asm'].split()[-1]
        # the order the owner's wallet used is the order the keys were given, so one guess
        rebuilt = attacker.addmultisigaddress(1, [ka, kb])
        assert_equal(rebuilt, multisig)
        x_multisig = hex_str_to_bytes(attacker.validateaddress(rebuilt)['hex'])
        for address in (wrapped_addr, multisig, fresh):
            assert not attacker.validateaddress(address)['ismine']

        self.send_claim(attacker, x_wrapped, ransom)
        self.send_claim(attacker, x_multisig, ransom)
        attacker.generate(1)
        self.sync_all()
        self.log_height = owner.getblockcount()

        # the owner, seeing the claims, claims too
        self.send_claim(owner, x_wrapped, home)
        self.send_claim(owner, x_multisig, home)
        owner.generate(RESCUE_HEIGHT + CLAIM_DEPTH - owner.getblockcount())
        self.sync_all()

        # the wrapped key went on chain with the spend of the wrapper, so the attacker's claim of it
        # is passed over, and the owner's later one too: the output is spent as it was
        txid = owner.sendrawtransaction(self.spend(held['plain address of the wrapped key'], home))
        print("plain address of the wrapped key: owner's spend to its own address accepted")
        # a redeem script rebuilt from keys that are each on chain is known to the attacker before
        # it is on chain, which no claim can tell from its owner's knowing it. the first claim holds.
        for node in self.nodes:
            assert_raises_jsonrpc(-26, "bad-txns-pqrescue-destination", node.sendrawtransaction, self.spend(held['multisig'], home))
        print("multisig rebuilt from published keys: owner's spend refused, which this rule cannot prevent")
        assert_raises_jsonrpc(-26, "bad-txns-pqrescue-noclaim", owner.sendrawtransaction, self.spend(held['fresh'], home))
        sync_mempools(self.nodes)
        owner.generate(1)
        self.sync_all()
        assert_equal(attacker.getrawtransaction(txid, 1)['confirmations'], 1)
        assert_equal(attacker.getreceivedbyaddress(ransom), 0)


if __name__ == '__main__':
    PQRescueUnindexedTest().main()
