#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# The BIP174 test vectors in data/rpc_psbt.json, each given to the role it is for.
#
# rpc_psbt.py reads the same file at its end and does not get there: it is the test as
# Bitcoin Core 0.17 has it, it is not in the list, and it stops at its first call of
# getaddressinfo, which this tree does not have. Until this file the vectors were in the
# branch and nothing ran them.
#
# The creator vector is left out. It pays two bech32 addresses, which this tree cannot
# encode, and gives its outputs as an array where createpsbt here takes an object.

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *
import json, os


class PSBTVectorsTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir)
        self.is_network_split = False

    def run_test(self):
        with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), 'data/rpc_psbt.json'), encoding='utf-8') as f:
            d = json.load(f)

        for invalid in d['invalid']:
            assert_raises_jsonrpc(-22, "TX decode failed", self.nodes[0].decodepsbt, invalid)
        for valid in d['valid']:
            self.nodes[0].decodepsbt(valid)
        for i, signer in enumerate(d['signer']):
            for key in signer['privkeys']:
                self.nodes[i].importprivkey(key)
            assert_equal(self.nodes[i].walletprocesspsbt(signer['psbt'])['psbt'], signer['result'])
        for combiner in d['combiner']:
            assert_equal(self.nodes[2].combinepsbt(combiner['combine']), combiner['result'])
        for finalizer in d['finalizer']:
            assert_equal(self.nodes[2].finalizepsbt(finalizer['finalize'], False)['psbt'], finalizer['result'])
        for extractor in d['extractor']:
            assert_equal(self.nodes[2].finalizepsbt(extractor['extract'], True)['hex'], extractor['result'])
        print("BIP174 vectors: %d invalid refused, %d valid decoded, %d signed, %d combined, %d finalised, %d extracted" % (
            len(d['invalid']), len(d['valid']), len(d['signer']), len(d['combiner']), len(d['finalizer']), len(d['extractor'])))


if __name__ == '__main__':
    PSBTVectorsTest().main()
