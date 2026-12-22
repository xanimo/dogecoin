#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# getmwebutxos is answered by leaf: the unspent outputs from the leaf it names, in the order of
# their leaves, and none from a leaf past the last. A request for more than 4096 is not answered.
# A node answers 32 requests in a burst, from all its peers together, and then one every two
# seconds, and a whitelisted peer is not counted.
#
# The request used to be answered by walking the table of outputs from its first entry and
# counting to the index asked for, so one that began past the end read every output the node
# held, for 72 bytes from any peer and as often as it liked.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
from test_framework.mininode import *
import struct, time

MWEB_START_HEIGHT = 100
LOCK_IN = 100
MAJORITY_ENFORCE = 750
ARGS = ["-blockversion=6", "-fallbackfee=0.001"]


class Raw(object):
    def __init__(self, command, payload):
        self.command = command
        self.payload = payload

    def serialize(self):
        return self.payload

    def __repr__(self):
        return "raw %s, %d bytes" % (self.command.decode(), len(self.payload))


class msg_mwebutxos(object):
    command = b"mwebutxos"

    def __init__(self):
        self.payload = b""

    def deserialize(self, f):
        self.payload = f.read()

    def serialize(self):
        return self.payload

    def __repr__(self):
        return "msg_mwebutxos(%d bytes)" % len(self.payload)


NodeConn.messagemap[b"mwebutxos"] = msg_mwebutxos


class Peer(SingleNodeConnCB):
    def __init__(self):
        SingleNodeConnCB.__init__(self)
        self.replies = []

    def on_mwebutxos(self, conn, message):
        self.replies.append(message.payload)

    def ask(self, start, count, times=1):
        """Send the request and return the answers that came back before a ping did."""
        self.replies = []
        for _ in range(times):
            self.send_message(Raw(b"getmwebutxos", b"\x00" * 32 + struct.pack("<QQ", start, count)))
        self.sync_with_ping(timeout=120)
        return self.replies


def outputs_of(reply):
    """How many outputs an answer holds, and their bytes."""
    n = reply[32]
    assert n < 253
    return n, reply[33:]


class MwebGetUtxos(BitcoinTestFramework):

    def setup_chain(self):
        print("Initializing test directory " + self.options.tmpdir)
        initialize_chain_clean(self.options.tmpdir, 1)

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, [ARGS])
        self.is_network_split = False

    def connect(self):
        peer = Peer()
        peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer))
        return peer

    def run_test(self):
        node = self.nodes[0]
        node.generate(MWEB_START_HEIGHT + MAJORITY_ENFORCE + LOCK_IN + 60)
        for _ in range(6):
            node.pegin(5)
        node.generate(1)
        peer = self.connect()
        NetworkThread().start()
        peer.wait_for_verack()

        # the allowance is the node's: 32 at once, then one every two seconds
        burst = len(peer.ask(0, 1, times=80))
        print("80 requests at once: %d answered" % burst)
        assert 32 <= burst <= 33, burst
        again = len(peer.ask(0, 1, times=80))
        print("80 more: %d answered" % again)
        assert again <= 2, again
        other = self.connect()
        other.wait_for_verack()
        assert len(other.ask(0, 1, times=20)) <= 2
        time.sleep(7)
        refilled = len(other.ask(0, 1, times=20))
        print("7 seconds later, from another peer: %d of 20 answered" % refilled)
        assert 3 <= refilled <= 5, refilled
        # no answer to a request for more than Litecoin's 4096, allowance or not
        time.sleep(4)
        assert_equal(peer.ask(0, 4097), [])
        assert_equal(len(peer.ask(0, 4096)), 1)

        # a whitelisted peer is not counted, and the rest is asked as one
        stop_nodes(self.nodes)
        self.nodes = start_nodes(1, self.options.tmpdir, [ARGS + ["-whitelist=127.0.0.1"]])
        node = self.nodes[0]
        peer = self.connect()
        NetworkThread().start()      # the first one ended with its last connection
        peer.wait_for_verack()
        assert_equal(len(peer.ask(0, 1, times=80)), 80)
        print("whitelisted: 80 of 80 answered")

        count, everything = outputs_of(peer.ask(0, 4096)[0])
        assert_equal(count, 6)
        size = len(everything) // count
        assert_equal(len(everything), size * count)
        print("6 outputs of %d bytes" % size)

        # from a leaf, in the order of the leaves, and nothing past the last
        for start in range(count + 1):
            n, got = outputs_of(peer.ask(start, 4096)[0])
            assert_equal(n, count - start)
            assert_equal(got, everything[size * start:])
        n, got = outputs_of(peer.ask(1, 2)[0])
        assert_equal((n, got), (2, everything[size:size * 3]))
        for start in (count, count + 1, 1 << 40, (1 << 64) - 1):
            assert_equal(outputs_of(peer.ask(start, 1)[0])[0], 0)

        # a spent leaf is passed over. the wallet spends its oldest output
        node.mwebspend()
        node.generate(1)
        n, after = outputs_of(peer.ask(0, 4096)[0])
        assert everything[:size] not in after
        assert_equal(after[:size * (count - 1)], everything[size:])
        assert n >= count
        print("after a spend of the first: %d outputs, the other 5 first and what the spend made after them" % n)


if __name__ == '__main__':
    MwebGetUtxos().main()
