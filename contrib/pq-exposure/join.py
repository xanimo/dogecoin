#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Join the funded hashes of the UTXO scan against the hashes that have been spent from.

records.bin is 33 byte records: type (1 P2PKH, 2 P2SH), hash160, value int64, height uint32.
spent/XX.bin is 21 byte keys, type then hash160, bucketed by the first hash byte.

  ./join.py --records records.bin --spent spent --work funded
"""

import argparse
import json
import os
import sys

import numpy as np

REC = np.dtype([('k', 'S21'), ('v', '<i8'), ('ht', '<u4')])
assert REC.itemsize == 33


def split(records, work):
    """One pass over the records, into 256 files by first hash byte."""
    os.makedirs(work, exist_ok=True)
    outs = [open(os.path.join(work, '%02x.bin' % i), 'wb') for i in range(256)]
    mm = np.memmap(records, dtype=np.uint8, mode='r')
    n = len(mm) // 33
    step = 4000000
    for start in range(0, n, step):
        chunk = np.array(mm[start * 33:min(n, start + step) * 33]).reshape(-1, 33)
        first = chunk[:, 1]
        order = np.argsort(first, kind='stable')
        chunk = chunk[order]
        bounds = np.searchsorted(first[order], np.arange(257))
        for b in range(256):
            outs[b].write(chunk[bounds[b]:bounds[b + 1]].tobytes())
    for o in outs:
        o.close()
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--records', required=True)
    ap.add_argument('--spent', required=True)
    ap.add_argument('--work', required=True)
    args = ap.parse_args()

    n = split(args.records, args.work)
    names = {1: 'pubkeyhash', 2: 'scripthash'}
    tot = {(t, s): {'hashes': 0, 'outputs': 0, 'koinu': 0} for t in (1, 2) for s in (0, 1)}
    spent_distinct = 0
    largest = []    # the biggest revealed balances, to see how concentrated they are

    for b in range(256):
        raw = np.fromfile(os.path.join(args.work, '%02x.bin' % b), dtype=np.uint8)
        funded = np.frombuffer(raw.tobytes(), dtype=REC)
        spent = np.unique(np.frombuffer(np.fromfile(os.path.join(args.spent, '%02x.bin' % b), dtype=np.uint8).tobytes(), dtype='S21'))
        spent_distinct += len(spent)

        keys, inverse = np.unique(funded['k'], return_inverse=True)
        value = np.zeros(len(keys), dtype=np.float64)
        np.add.at(value, inverse, funded['v'].astype(np.float64))
        revealed = np.isin(keys, spent, assume_unique=True)
        ktype = np.frombuffer(keys.astype('S21').tobytes(), dtype=np.uint8).reshape(-1, 21)[:, 0]
        out_revealed = revealed[inverse]
        out_type = np.frombuffer(funded['k'].tobytes(), dtype=np.uint8).reshape(-1, 21)[:, 0]

        for t in (1, 2):
            for s in (0, 1):
                km = (ktype == t) & (revealed == bool(s))
                om = (out_type == t) & (out_revealed == bool(s))
                tot[(t, s)]['hashes'] += int(km.sum())
                tot[(t, s)]['outputs'] += int(om.sum())
                # a bucket fits int64; the total across buckets does not, so that is a python int
                tot[(t, s)]['koinu'] += int(funded['v'][om].sum(dtype=np.int64))

        rv = value[revealed]
        if len(rv):
            top = np.sort(rv)[-200:]
            largest = sorted(largest + [float(x) for x in top])[-200:]
        if b % 32 == 31:
            print('bucket %02x done' % b, file=sys.stderr, flush=True)

    report = {'records': n, 'spent_hashes_distinct': spent_distinct}
    for (t, s), v in tot.items():
        report['%s_%s' % (names[t], 'revealed' if s else 'not_revealed')] = {
            'hashes': v['hashes'], 'outputs': v['outputs'], 'doge': v['koinu'] / 1e8}
    largest.sort(reverse=True)
    report['revealed_top10_doge'] = sum(largest[:10]) / 1e8
    report['revealed_top100_doge'] = sum(largest[:100]) / 1e8
    report['revealed_top200_doge'] = sum(largest[:200]) / 1e8
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
