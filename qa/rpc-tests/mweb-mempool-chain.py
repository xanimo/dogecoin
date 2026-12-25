#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A spend of an extension block output that is not yet in a block.
#
# The mempool takes a spend of an output that another transaction in it makes, as its
# child, and a block holds both. A child stays when a block takes its parent, comes with
# its parent when a block that held the parent leaves the chain, and goes when the
# transaction that made its input is gone.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import NodeConn, SingleNodeConnCB, NetworkThread, NODE_NETWORK, NODE_WITNESS
import time


class RawTx(object):
    command = b"tx"

    def __init__(self, raw):
        self.raw = hex_str_to_bytes(raw)

    def serialize(self):
        return self.raw


class MwebMempoolChainTest(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.args = ["-blockversion=6", "-fallbackfee=0.001"]
        self.nodes = start_nodes(2, self.options.tmpdir, [self.args] * 2)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def apart(self):
        for n in self.nodes:
            for peer in n.getpeerinfo():
                try:
                    n.disconnectnode(peer["addr"])
                except JSONRPCException:
                    pass
        for _ in range(100):
            if sum(len(n.getpeerinfo()) for n in self.nodes) == 0:
                return
            time.sleep(0.1)
        raise AssertionError("the nodes are still connected")

    def depends(self, node, txid):
        return node.getmempoolentry(txid)['depends']

    def run_test(self):
        wallet, node = self.nodes
        wallet.generate(960)
        self.sync_all()

        # a peg-in, a spend of its output and a spend of that spend's output, none in a block
        peg = wallet.pegin(25)
        a = wallet.mwebspend()
        assert_equal(a['spent_output'], peg['mweb_output_id'])
        b = wallet.mwebspend()
        assert_equal(b['spent_output'], a['new_output'])
        assert_equal(self.depends(wallet, a['txid']), [peg['txid']])
        assert_equal(self.depends(wallet, b['txid']), [a['txid']])
        assert_equal(wallet.getmempoolentry(b['txid'])['ancestorcount'], 3)
        assert_equal(wallet.getmempoolentry(peg['txid'])['descendantcount'], 3)
        sync_mempools(self.nodes)
        assert_equal(self.depends(node, b['txid']), [a['txid']])

        # one block holds the three, and the other node connects it
        block = wallet.generate(1)[0]
        self.sync_all()
        assert peg['txid'] in wallet.getblock(block)['tx']
        assert_equal(wallet.getrawmempool(), [])
        assert_equal(node.getrawmempool(), [])
        # what is unspent is the last output, and the other node, which has the same keys,
        # finds the same one
        c = node.mwebspend()
        assert_equal(c['spent_output'], b['new_output'])
        sync_mempools(self.nodes)

        # a block takes a parent and its child stays, with no parent in the mempool
        self.apart()
        d = wallet.mwebspend()
        assert_equal(d['spent_output'], c['new_output'])
        assert_equal(self.depends(wallet, d['txid']), [c['txid']])
        node.generate(1)
        assert_equal(node.getrawmempool(), [])
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(wallet.getrawmempool(), [d['txid']])
        assert_equal(self.depends(wallet, d['txid']), [])
        assert_equal(wallet.getmempoolentry(d['txid'])['ancestorcount'], 1)
        wallet.generate(1)
        self.sync_all()

        # a block that held a peg-in leaves the chain. the block has the peg-in without its
        # extension data and the mempool remembers the transaction it took by its kernel, so the
        # peg-in comes back whole and the spend of its output stays as its child. the spend
        # of an output that is still in the state stays as well
        peg2 = wallet.pegin(10)
        sync_mempools(self.nodes)
        held = wallet.generate(1)[0]
        self.sync_all()
        e = wallet.mwebspend()
        assert_equal(e['spent_output'], d['new_output'])
        f = wallet.mwebspend()
        assert_equal(f['spent_output'], peg2['mweb_output_id'])
        assert_equal(self.depends(wallet, f['txid']), [])
        sync_mempools(self.nodes)
        for n in self.nodes:
            n.invalidateblock(held)
            assert_equal(sorted(n.getrawmempool()), sorted([peg2['txid'], e['txid'], f['txid']]))
            assert_equal(self.depends(n, f['txid']), [peg2['txid']])
            assert_equal(n.getmempoolentry(f['txid'])['ancestorcount'], 2)
            assert_equal(n.getmempoolentry(peg2['txid'])['descendantcount'], 2)
            n.reconsiderblock(held)
            assert_equal(n.getbestblockhash(), held)
            assert_equal(sorted(n.getrawmempool()), sorted([e['txid'], f['txid']]))
            assert_equal(self.depends(n, f['txid']), [])
        wallet.generate(1)
        self.sync_all()
        assert_equal(node.getrawmempool(), [])
        # two outputs are unspent now, and one is pegged out so that the next spend has one to take
        wallet.pegout(wallet.getnewaddress())
        wallet.generate(1)
        self.sync_all()

        # two blocks leave the chain, the first with a spend that has no canonical half and
        # the second with a spend of its output. neither is in a block's transactions. both
        # come back, the second before the first, and are a chain of three with what was here
        g = wallet.mwebspend()
        sync_mempools(self.nodes)
        first = wallet.generate(1)[0]
        h = wallet.mwebspend()
        assert_equal(h['spent_output'], g['new_output'])
        sync_mempools(self.nodes)
        second = wallet.generate(1)[0]
        self.sync_all()
        x = wallet.mwebspend()
        assert_equal(x['spent_output'], h['new_output'])
        sync_mempools(self.nodes)
        for n in self.nodes:
            n.invalidateblock(first)
            assert_equal(sorted(n.getrawmempool()), sorted([g['txid'], h['txid'], x['txid']]))
            assert_equal(self.depends(n, h['txid']), [g['txid']])
            assert_equal(self.depends(n, x['txid']), [h['txid']])
            assert_equal(n.getmempoolentry(x['txid'])['ancestorcount'], 3)
            assert_equal(n.getmempoolentry(g['txid'])['descendantcount'], 3)
            n.reconsiderblock(first)
            assert_equal(n.getbestblockhash(), second)
            assert_equal(n.getrawmempool(), [x['txid']])
            assert_equal(n.getmempoolentry(x['txid'])['ancestorcount'], 1)
        # a node that mines on the shorter chain takes all three into one block
        wallet.invalidateblock(first)
        made = wallet.generate(1)[0]
        assert_equal(wallet.getrawmempool(), [])
        # and that block gives them back in the order they depend, whatever order its kernels are in
        wallet.invalidateblock(made)
        assert_equal(sorted(wallet.getrawmempool()), sorted([g['txid'], h['txid'], x['txid']]))
        assert_equal(wallet.getmempoolentry(x['txid'])['ancestorcount'], 3)
        wallet.reconsiderblock(first)
        assert_equal(wallet.getbestblockhash(), second)
        assert_equal(wallet.getrawmempool(), [x['txid']])
        wallet.generate(1)
        self.sync_all()
        assert_equal(node.getrawmempool(), [])

        # a spend that names an output of the mempool and is not its owner's is refused: the
        # other node does not have the spend that follows, and makes its own of the same output
        self.apart()
        i = wallet.mwebspend()
        j = wallet.mwebspend()
        assert_equal(j['spent_output'], i['new_output'])
        raw_i = wallet.getrawtransaction(i['txid'])
        raw_j = wallet.getrawtransaction(j['txid'])
        # the child before its parent
        assert_raises_jsonrpc(-26, "bad-mweb-missing-input", node.sendrawtransaction, raw_j)
        # and from a peer: the child is dropped, as on Litecoin a transaction is whose txid
        # is not over its extension data, and it is not remembered as refused, so it is taken
        # when it is sent again after its parent
        peer = SingleNodeConnCB()
        conn = NodeConn('127.0.0.1', p2p_port(1), node, peer, services=NODE_NETWORK | NODE_WITNESS)
        peer.add_connection(conn)
        NetworkThread().start()
        peer.wait_for_verack()
        peer.send_message(RawTx(raw_j))
        peer.sync_with_ping()
        assert_equal(node.getrawmempool(), [])
        peer.send_message(RawTx(raw_i))
        peer.sync_with_ping()
        assert_equal(node.getrawmempool(), [i['txid']])
        peer.send_message(RawTx(raw_j))
        peer.sync_with_ping()
        assert_equal(sorted(node.getrawmempool()), sorted([i['txid'], j['txid']]))
        assert_equal(self.depends(node, j['txid']), [i['txid']])
        conn.disconnect_node()

        l = wallet.mwebspend()
        assert_equal(l['spent_output'], j['new_output'])
        k = node.mwebspend()
        assert_equal(k['spent_output'], j['new_output'])
        # and now the wallet's spend of that output conflicts with the node's
        assert_raises_jsonrpc(-26, "txn-mempool-conflict", node.sendrawtransaction, wallet.getrawtransaction(l['txid']))
        node.generate(1)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        # the block spent the output l spends, under another kernel
        assert_equal(wallet.getrawmempool(), [])

        # both nodes load the state again, one of them from its blocks, and agree on the next
        tip = wallet.getbestblockhash()
        stop_nodes(self.nodes)
        self.nodes = [start_node(0, self.options.tmpdir, self.args),
                      start_node(1, self.options.tmpdir, self.args + ["-reindex"])]
        wallet, node = self.nodes
        connect_nodes_bi(self.nodes, 0, 1)
        for _ in range(240):
            if node.getbestblockhash() == tip:
                break
            time.sleep(0.5)
        assert_equal(node.getbestblockhash(), tip)
        m = wallet.mwebspend()
        assert_equal(m['spent_output'], k['new_output'])
        n = wallet.mwebspend()
        assert_equal(n['spent_output'], m['new_output'])
        sync_mempools(self.nodes)
        node.generate(1)
        self.sync_all()
        assert_equal(wallet.getrawmempool(), [])
        o = wallet.mwebspend()
        assert_equal(o['spent_output'], n['new_output'])


if __name__ == '__main__':
    MwebMempoolChainTest().main()
