#!/usr/bin/env python3
# The forms the rule reads, each pinned by what it does to a claim or a spend:
#  - a key-hash output whose 20 bytes are pushed with OP_PUSHDATA1 is a hashed output
#  - a push of 34 to 64 bytes before OP_CHECKSIG is on chain as a pay-to-pubkey key is
#  - a hybrid serialization pushed anywhere puts the key on chain
#  - a claim under OP_PUSHDATA2 is a claim
#  - a key pushed after an opcode that does not parse is not on chain

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxOut, FromHex, ToHex, COIN
from test_framework.blocktools import create_block, create_coinbase
from test_framework.script import CScript
import hashlib

RESCUE_HEIGHT = 115
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]
P = 2**256 - 2**32 - 977


def sha256(b):
    return hashlib.sha256(b).digest()


def hash160(b):
    return hashlib.new('ripemd160', sha256(b)).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


def hybrid(compressed):
    x = int.from_bytes(compressed[1:], 'big')
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if (y & 1) != (compressed[0] & 1):
        y = P - y
    return bytes([6 | (y & 1)]) + compressed[1:] + y.to_bytes(32, 'big')


class PQRescueFormsTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS])
        self.is_network_split = False

    def pay_script(self, script, amount=1000):
        """A signed transaction that pays amount to a script, and the output's place in it."""
        node = self.nodes[0]
        tx = CTransaction()
        tx.vout.append(CTxOut(amount * COIN, script))
        signed = node.signrawtransaction(node.fundrawtransaction(ToHex(tx))['hex'])
        assert signed['complete']
        tx = FromHex(CTransaction(), signed['hex'])
        tx.rehash()
        vout = [i for i, o in enumerate(tx.vout) if o.scriptPubKey == script][0]
        return signed['hex'], {'txid': tx.hash, 'vout': vout, 'scriptPubKey': bytes_to_hex_str(script), 'amount': amount}

    def fund_script(self, script):
        node = self.nodes[0]
        raw, coin = self.pay_script(script)
        node.sendrawtransaction(raw)
        node.lockunspent(False, [{'txid': coin['txid'], 'vout': coin['vout']}])
        return coin

    def fund(self, address):
        node = self.nodes[0]
        script = hex_str_to_bytes(node.validateaddress(address)['scriptPubKey'])
        return self.fund_script(script)

    def mine_with(self, raws):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), node.getblock(tip)['time'] + 1)
        block.vtx.extend(FromHex(CTransaction(), raw) for raw in raws)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.rehash()
        block.solve()
        assert_equal(node.submitblock(ToHex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash)

    def send_claim(self, x, address):
        node = self.nodes[0]
        script = hex_str_to_bytes(node.validateaddress(address)['scriptPubKey'])
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(claim(x, script)), node.getnewaddress(): coin['amount'] - 1})
        signed = node.signrawtransaction(raw)
        assert signed['complete']
        return node.sendrawtransaction(signed['hex'])

    def spend(self, coin, address):
        node = self.nodes[0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}], {address: 999})
        return node.signrawtransaction(raw, [coin])['hex']

    def result(self, coin, address):
        try:
            self.nodes[0].sendrawtransaction(self.spend(coin, address))
            return "accepted"
        except JSONRPCException as e:
            return e.error['message']

    def result_in_block(self, coin, address):
        """For a spend that policy keeps out of the mempool: the non-minimal push in the output it
        spends is refused there, so a miner confirms it or nobody does."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), node.getblock(tip)['time'] + 1)
        block.vtx.append(FromHex(CTransaction(), self.spend(coin, address)))
        block.hashMerkleRoot = block.calc_merkle_root()
        block.rehash()
        block.solve()
        got = node.submitblock(ToHex(block))
        return "accepted" if got is None else "16: " + got

    def new_key(self):
        node = self.nodes[0]
        address = node.getnewaddress()
        return address, hex_str_to_bytes(node.validateaddress(address)['pubkey'])

    def run_test(self):
        node = self.nodes[0]
        node.generate(90)
        self.dest = node.getnewaddress()        # what the claims name
        self.other = node.getnewaddress()

        def long_form(key):
            # OP_DUP OP_HASH160 OP_PUSHDATA1 20 <hash> OP_EQUALVERIFY OP_CHECKSIG
            return CScript(b"\x76\xa9\x4c\x14" + hash160(key) + b"\x88\xac")

        # outputs
        _, key_unclaimed = self.new_key()
        long_unclaimed = self.fund_script(long_form(key_unclaimed))
        _, key_claimed = self.new_key()
        long_claimed = self.fund_script(long_form(key_claimed))
        addr_plain, _ = self.new_key()
        plain_unclaimed = self.fund(addr_plain)

        _, k1 = self.new_key()
        m1 = node.addmultisigaddress(1, [bytes_to_hex_str(k1)])
        r1 = hex_str_to_bytes(node.validateaddress(m1)['hex'])
        _, k2 = self.new_key()
        m2 = node.addmultisigaddress(1, [bytes_to_hex_str(k2)])
        r2 = hex_str_to_bytes(node.validateaddress(m2)['hex'])
        assert_equal(len(r1), 37)
        script_pushed, script_kept = self.fund(m1), self.fund(m2)

        addr_hybrid, key_hybrid = self.new_key()
        addr_kept, key_kept = self.new_key()
        hybrid_pushed, key_not_pushed = self.fund(addr_hybrid), self.fund(addr_kept)

        addr_long_claim, key_long_claim = self.new_key()
        under_pushdata2 = self.fund(addr_long_claim)

        addr_after, key_after = self.new_key()
        after_bad_opcode = self.fund(addr_after)
        node.generate(1)

        # what goes on chain before the claims
        raw, _ = self.pay_script(CScript(bytes([len(r1)]) + r1 + b"\xac"), 1)      # <37 bytes> OP_CHECKSIG
        node.sendrawtransaction(raw)
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {'data': bytes_to_hex_str(hybrid(key_hybrid)), node.getnewaddress(): coin['amount'] - 1})
        node.sendrawtransaction(node.signrawtransaction(raw)['hex'])
        node.generate(1)
        # OP_RETURN, OP_PUSHDATA4 of more bytes than follow, then a push of the key
        raw, _ = self.pay_script(CScript(b"\x6a\x4e\xff\xff\xff\xff\x21" + key_after), 1)
        self.mine_with([raw])

        # the claims
        self.send_claim(key_claimed, self.dest)
        self.send_claim(r1, self.dest)
        self.send_claim(r2, self.dest)
        self.send_claim(key_hybrid, self.dest)
        self.send_claim(key_kept, self.dest)
        self.send_claim(key_after, self.dest)
        node.generate(1)
        dest_script = hex_str_to_bytes(node.validateaddress(self.dest)['scriptPubKey'])
        long_claim = b"\x6a\x4d\x50\x00" + claim(key_long_claim, dest_script)      # OP_RETURN OP_PUSHDATA2 80
        raw, _ = self.pay_script(CScript(long_claim), 1)
        self.mine_with([raw])

        node.generate(RESCUE_HEIGHT + CLAIM_DEPTH - node.getblockcount())
        expect = [
            ("key hash under OP_PUSHDATA1, no claim", long_unclaimed, self.other, "16: bad-txns-pqrescue-noclaim"),
            ("key hash as usual, no claim", plain_unclaimed, self.other, "16: bad-txns-pqrescue-noclaim"),
            ("key hash under OP_PUSHDATA1, claimed, to another address", long_claimed, self.other, "16: bad-txns-pqrescue-destination"),
            ("key hash under OP_PUSHDATA1, claimed, to the claim's address", long_claimed, self.dest, "accepted"),
            ("script pushed before OP_CHECKSIG, then claimed, to another address", script_pushed, self.other, "accepted"),
            ("script not pushed, claimed, to another address", script_kept, self.other, "16: bad-txns-pqrescue-destination"),
            ("key pushed as a hybrid, then claimed, to another address", hybrid_pushed, self.other, "accepted"),
            ("key not pushed, claimed, to another address", key_not_pushed, self.other, "16: bad-txns-pqrescue-destination"),
            ("claim under OP_PUSHDATA2, to another address", under_pushdata2, self.other, "16: bad-txns-pqrescue-destination"),
            ("key pushed after an opcode that does not parse, then claimed, to another address", after_bad_opcode, self.other, "16: bad-txns-pqrescue-destination"),
        ]
        wrong = 0
        for label, coin, address, want in expect:
            got = (self.result_in_block if coin in (long_unclaimed, long_claimed) else self.result)(coin, address)
            print("%-84s %s%s" % (label + ":", got, "" if got == want else "   (expected %s)" % want))
            wrong += got != want
        assert_equal(wrong, 0)
        node.generate(1)


if __name__ == '__main__':
    PQRescueFormsTest().main()
