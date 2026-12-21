#!/usr/bin/env python3
# A first spend from an address publishes its key when it is broadcast. A miner that sees it
# confirms a claim for the key, and in the next block confirms the spend itself with an opcode
# added after the key in its scriptSig: the same signature and key, a different transaction, and
# the owner's own spend now conflicts with it. A spend confirmed in that form gives the key as
# the signed form does, so the claim one block below it is not honoured and the owner's other
# output at the address is spent as it was before any claim.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, FromHex, ToHex
from test_framework.blocktools import create_block, create_coinbase
from test_framework.script import CScript
import hashlib, time

RESCUE_HEIGHT = 130
CLAIM_DEPTH = 6
ARGS = ["-pqrescueheight=%d" % RESCUE_HEIGHT, "-pqrescuedepth=%d" % CLAIM_DEPTH]


def sha256(b):
    return hashlib.sha256(b).digest()


def claim(x, script_dest):
    d = sha256(script_dest)
    return b"PQ" + sha256(b"pq-rescue/tag" + x)[:14] + d + sha256(b"pq-rescue/mac" + x + d)


class PQRescueRewrittenSpendTest(BitcoinTestFramework):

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
        vout = [o['n'] for o in node.getrawtransaction(txid, 1)['vout'] if o['scriptPubKey'].get('addresses') == [address]][0]
        node.lockunspent(False, [{'txid': txid, 'vout': vout}])
        return {'txid': txid, 'vout': vout}

    def spend(self, coin, address):
        raw = self.nodes[0].createrawtransaction([coin], {address: 999})
        signed = self.nodes[0].signrawtransaction(raw)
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

    def race(self, address, tail):
        """The owner spends the first output at address. The miner claims its key in one block and
        confirms the spend in the next, with tail added to the scriptSig when tail is not empty."""
        owner, miner = self.nodes
        first, second = self.fund(address), self.fund(address)
        owner.generate(1)
        self.sync_all()
        owner.setnetworkactive(False)
        time.sleep(1)
        raw = self.spend(first, self.home)
        owner.sendrawtransaction(raw)
        x = hex_str_to_bytes(miner.decoderawtransaction(raw)['vin'][0]['scriptSig']['asm'].split()[-1])
        claim_txid = self.send_claim(miner, x, self.ransom)
        miner.generate(1)
        tx = FromHex(CTransaction(), raw)
        tx.vin[0].scriptSig = CScript(bytes(tx.vin[0].scriptSig) + tail)
        tx.rehash()
        tip = miner.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(miner.getblockcount() + 1), miner.getblock(tip)['time'] + 1)
        block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.rehash()
        block.solve()
        assert_equal(miner.submitblock(ToHex(block)), None)
        assert_equal(miner.getbestblockhash(), block.hash)
        owner.setnetworkactive(True)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        height = lambda txid: miner.getblock(miner.getrawtransaction(txid, 1)['blockhash'])['height']
        print("scriptSig tail %-6s claim confirmed at %d, key on chain at %d, owner's mempool holds %d"
              % (bytes_to_hex_str(tail) or "none", height(claim_txid), miner.getblockcount(), len(owner.getrawmempool())))
        return second

    def run_test(self):
        owner, miner = self.nodes
        miner.generate(10)
        self.sync_all()
        owner.generate(70)
        self.sync_all()
        self.ransom = miner.getnewaddress()
        self.home = owner.getnewaddress()

        signed = self.race(owner.getnewaddress(), b"")
        nop = self.race(owner.getnewaddress(), b"\x61")              # OP_NOP
        dropped = self.race(owner.getnewaddress(), b"\x51\x75")      # OP_1 OP_DROP

        owner.generate(RESCUE_HEIGHT + CLAIM_DEPTH - owner.getblockcount())
        self.sync_all()
        print("height %d, rule from %d, depth %d" % (owner.getblockcount(), RESCUE_HEIGHT, CLAIM_DEPTH))

        results = {}
        for name, coin in (("as signed", signed), ("OP_NOP added", nop), ("OP_1 OP_DROP added", dropped)):
            try:
                owner.sendrawtransaction(self.spend(coin, self.home))
                results[name] = "accepted"
            except JSONRPCException as e:
                results[name] = e.error['message']
            print("spend confirmed %-20s the owner's other output, spent to its own address: %s" % (name + ":", results[name]))
        for name in results:
            assert_equal(results[name], "accepted")
        sync_mempools(self.nodes)
        owner.generate(1)
        self.sync_all()
        assert_equal(miner.getreceivedbyaddress(self.ransom), 0)


if __name__ == '__main__':
    PQRescueRewrittenSpendTest().main()
