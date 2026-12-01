#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Which pubkey hashes and script hashes have been spent from, read from rev*.dat.

An undo record holds the previous output of every input its block spent, so an address whose
key or script has been published is one that appears there. Each worker returns the distinct
hashes of one rev file, and the parent appends them to 256 bucket files by first hash byte.

  ./spent.py --datadir ~/.dogecoin --out spent
"""

import argparse
import json
import multiprocessing
import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from undo_io import Reader, records  # noqa: E402


def undo_hashes(buf, out, counts):
    """Add (type byte + hash160) of every P2PKH and P2SH prevout in one undo record to out."""
    r = Reader(buf)
    for _ in range(r.compact_size()):
        for _ in range(r.compact_size()):
            code = r.var_int()
            if code // 2 > 0:
                r.var_int()                   # nVersion, present only when nHeight > 0
            r.var_int()                       # compressed amount
            n = r.var_int()                   # compressed script
            if n == 0:
                out.add(b'\x01' + r.take(20))
                counts[0] += 1
            elif n == 1:
                out.add(b'\x02' + r.take(20))
                counts[1] += 1
            elif n <= 5:
                r.take(32)
                counts[2] += 1
            else:
                r.take(n - 6)
                counts[3] += 1


def process_file(task):
    path, magic = task
    out = set()
    counts = [0, 0, 0, 0]
    errors = 0
    for payload, _ in records(path, magic, trailer=32):
        try:
            undo_hashes(payload, out, counts)
        except (EOFError, IndexError, ValueError):
            errors += 1
    return os.path.basename(path), b''.join(sorted(out)), counts, errors


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--datadir', required=True)
    ap.add_argument('--out', required=True, help='directory for the bucket files')
    ap.add_argument('--jobs', type=int, default=3)
    ap.add_argument('--max-files', type=int)
    args = ap.parse_args()

    blocks_dir = os.path.join(args.datadir, 'blocks')
    revs = sorted(f for f in os.listdir(blocks_dir) if f.startswith('rev') and f.endswith('.dat'))
    if args.max_files:
        revs = revs[:args.max_files]
    with open(os.path.join(blocks_dir, 'blk00000.dat'), 'rb') as f:
        magic = f.read(4)

    os.makedirs(args.out, exist_ok=True)
    buckets = [open(os.path.join(args.out, '%02x.bin' % i), 'wb') for i in range(256)]
    total = [0, 0, 0, 0]
    errors = 0
    written = 0
    done = 0
    with multiprocessing.Pool(args.jobs) as pool:
        tasks = [(os.path.join(blocks_dir, n), magic) for n in revs]
        for name, blob, counts, errs in pool.imap_unordered(process_file, tasks):
            for i in range(0, len(blob), 21):
                buckets[blob[i + 1]].write(blob[i:i + 21])
            written += len(blob) // 21
            total = [a + b for a, b in zip(total, counts)]
            errors += errs
            done += 1
            if done % 50 == 0 or done == len(tasks):
                print('[%d/%d] %s inputs=%d written=%d errors=%d' %
                      (done, len(tasks), name, sum(total), written, errors), file=sys.stderr, flush=True)
    for b in buckets:
        b.close()
    report = {'rev_files': len(revs), 'inputs_p2pkh': total[0], 'inputs_p2sh': total[1],
              'inputs_p2pk': total[2], 'inputs_other': total[3], 'undo_parse_errors': errors,
              'hashes_written': written}
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
