#!/usr/bin/env python3
# A node reads the claims under a key's tag once and resumes from where it stopped, so an
# unsigned spend of a key with many claims that do not verify costs a walk the first time it
# is refused and a lookup at every tip after that.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, FromHex, ToHex
from test_framework.script import CScript, OP_RETURN
import hashlib, os, time

RESCUE_HEIGHT = 200
CLAIM_DEPTH = 4
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH, "-blockmaxsize=999000"]
PER_TX = 9000


def sha256(b):
    return hashlib.sha256(b).digest()


class PQRescueClaimWalkTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, [ARGS])
        self.is_network_split = False

    def junk_claims(self, node, tag, count):
        # paid from a coinbase output, which pays to a key and is under no rule here
        coin = [u for u in node.listunspent() if len(u['scriptPubKey']) == 70 and u['scriptPubKey'].endswith('ac')][0]
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(int(coin['txid'], 16), coin['vout'])))
        change = hex_str_to_bytes(node.validateaddress(node.getnewaddress())['scriptPubKey'])
        tx.vout.append(CTxOut(int((coin['amount'] - 20) * 100000000), change))
        for _ in range(count):
            tx.vout.append(CTxOut(0, CScript([OP_RETURN, b"PQ" + tag + os.urandom(64)])))
        signed = node.signrawtransaction(ToHex(tx))
        assert signed['complete']
        return node.sendrawtransaction(signed['hex'])

    def unsigned_spend(self, node, coin, x):
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(int(coin['txid'], 16), coin['vout']), CScript([b"\x30" * 71, x])))
        tx.vout.append(CTxOut(int(999 * 100000000), hex_str_to_bytes(node.validateaddress(node.getnewaddress())['scriptPubKey'])))
        return ToHex(tx)

    def timed_refusal(self, node, rawhex):
        t0 = time.time()
        try:
            node.sendrawtransaction(rawhex)
            raise AssertionError("accepted")
        except JSONRPCException as e:
            assert "bad-txns-pqrescue-noclaim" in e.error['message'], e.error['message']
        return time.time() - t0

    def run_test(self):
        node = self.nodes[0]
        node.generate(160)

        # two of the attacker's own addresses, never spent from, so their keys are known only to it
        quiet, loud = node.getnewaddress(), node.getnewaddress()
        x_quiet = hex_str_to_bytes(node.validateaddress(quiet)['pubkey'])
        x_loud = hex_str_to_bytes(node.validateaddress(loud)['pubkey'])
        coins = {}
        for name, address in (('quiet', quiet), ('loud', loud)):
            txid = node.sendtoaddress(address, 1000)
            vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
            node.lockunspent(False, [{'txid': txid, 'vout': vout}])
            coins[name] = {'txid': txid, 'vout': vout}
        node.generate(1)

        tag = sha256(b"pq-rescue/tag" + x_loud)[:14]
        total = 0
        rounds = int(os.environ.get("CLAIM_ROUNDS", "8"))
        t0 = time.time()
        for _ in range(rounds):
            self.junk_claims(node, tag, PER_TX)
            node.generate(1)
            total += PER_TX
        chain_bytes = sum(node.getblock(node.getblockhash(h))['size'] for h in range(node.getblockcount() - rounds + 1, node.getblockcount() + 1))
        print("junk claims under one tag: %d in %d blocks, %d bytes, made in %.1f s" % (total, rounds, chain_bytes, time.time() - t0))

        node.generate(RESCUE_HEIGHT - node.getblockcount())
        raw_quiet = self.unsigned_spend(node, coins['quiet'], x_quiet)
        raw_loud = self.unsigned_spend(node, coins['loud'], x_loud)

        print("refusal, key with no claims under its tag: %.4f s" % self.timed_refusal(node, raw_quiet))
        first = self.timed_refusal(node, raw_loud)
        print("refusal, key with %d claims under its tag, first at this tip: %.4f s" % (total, first))
        print("same again at the same tip (cached): %.4f s" % self.timed_refusal(node, raw_loud))
        node.generate(1)
        later = self.timed_refusal(node, raw_loud)
        print("after one new block: %.4f s" % later)
        assert later * 10 < first
        # nothing about the transaction needs to be valid past the last push: change the output and send again
        tx = FromHex(CTransaction(), raw_loud)
        tx.vout[0].nValue -= 1
        node.generate(1)
        again = self.timed_refusal(node, ToHex(tx))
        print("a different txid at the next tip: %.4f s" % again)
        assert again * 10 < first


if __name__ == '__main__':
    PQRescueClaimWalkTest().main()
