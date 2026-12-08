#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
'''
Make src/test/data/shrincs.json, shrincs_spend.json and shrincs_sign.json with
the reference implementation of the SHRINCS draft.

    python3 -I contrib/testgen/gen_shrincs_vectors.py <shrincs-bip checkout> src/test/data

The checkout is github.com/SHRINCS/shrincs-bip at the commit the verifier follows.
The output depends on nothing else, so a run at the same commit gives the same files.
The counts the tests check are printed at the end.
'''
import hashlib
import json
import os
import subprocess
import sys

BIP = os.path.abspath(sys.argv[1])
OUT = sys.argv[2]
sys.path.insert(0, BIP)
from impl import shrincs as S  # noqa: E402

COMMIT = subprocess.check_output(['git', '-C', BIP, 'rev-parse', 'HEAD']).decode().strip()
SOURCE = 'impl/shrincs.py of github.com/SHRINCS/shrincs-bip at %s' % COMMIT
CTX = b'dogecoin-checksigpq-v1'


def stream(tag, n):
    '''n bytes that depend on tag only.'''
    out = b''
    for i in range((n + 31) // 32):
        out += hashlib.sha256(('%s/%d' % (tag, i)).encode()).digest()
    return out[:n]


def pick(tag, n):
    return int.from_bytes(stream(tag, 8), 'big') % n


def keygen(tag, shape, depth):
    key = S.shrincs_keygen(stream('seed/' + tag, 48), bytes([shape, depth]))
    assert not isinstance(key, S.Err)
    return key


def verdict(pk, msg, ctx, sig):
    if len(ctx) > 255:
        return False
    try:
        return S.shrincs_verify(msg, sig, ctx, pk) is True
    except Exception:
        return False


def write(name, rows):
    with open(os.path.join(OUT, name), 'w') as f:
        f.write('[\n' + ',\n'.join(json.dumps(r) for r in rows) + '\n]\n')


def verification():
    rows = []

    def emit(label, pk, msg, ctx, sig, want=None):
        ok = verdict(pk, msg, ctx, sig)
        assert want is None or ok == want, label
        rows.append([label, ok, pk.hex(), msg.hex(), ctx.hex(), sig.hex()])

    def changes(label, pk, msg, ctx, sig, brief=False):
        '''One change at a time to a valid case, and only a few of them for a long signature.'''
        n = len(sig)
        for pos in (1, 16, n // 2, n - 1) if brief else (0, 1, 16, 17, 18, 19, 20, 24, 40, n // 2, n - 17, n - 1):
            s = bytearray(sig)
            s[pos] ^= 1 << pick('%s/flip%d' % (label, pos), 8)
            emit('%s/flip%d' % (label, pos), pk, msg, ctx, bytes(s))
        for pos in (20,) if brief else (0, 15, 20, 35, 45):
            p = bytearray(pk)
            p[pos] ^= 1 << pick('%s/pk%d' % (label, pos), 8)
            emit('%s/pk%d' % (label, pos), bytes(p), msg, ctx, sig)
        emit(label + '/msg+', pk, msg + b'\0', ctx, sig)
        emit(label + '/msgflip', pk, bytes([msg[0] ^ 1]) + msg[1:] if msg else b'\1', ctx, sig)
        emit(label + '/ctx+', pk, msg, ctx + b'x' if len(ctx) < 255 else ctx[:-1], sig)
        emit(label + '/short', pk, msg, ctx, sig[:-1])
        if brief:
            return
        emit(label + '/long', pk, msg, ctx, sig + b'\0')
        emit(label + '/short16', pk, msg, ctx, sig[:-16])
        emit(label + '/long16', pk, msg, ctx, sig + bytes(16))
        for ind in (0, 254, 255):
            if ind != sig[0]:
                emit('%s/ind%d' % (label, ind), pk, msg, ctx, bytes([ind]) + sig[1:])
        emit(label + '/pk47', pk[:47], msg, ctx, sig)
        emit(label + '/pk49', pk + b'\0', msg, ctx, sig)
        emit(label + '/empty', pk, msg, ctx, b'')
        emit(label + '/one', pk, msg, ctx, sig[:1])

    lengths = [0, 1, 32, 55, 56, 64, 119, 200]
    contexts = [b'', CTX, stream('ctx7', 7), stream('ctx255', 255)]
    # stateful: shape (0 unbalanced, 1 balanced), depth and state counter
    stateful = [(0, 1, 0), (0, 1, 1), (0, 2, 1), (0, 5, 2), (0, 5, 4), (0, 63, 31), (0, 63, 62), (0, 64, 32), (0, 64, 63),
                (0, 65, 64), (0, 70, 35), (0, 70, 69), (0, 255, 127), (0, 255, 254), (0, 255, 255), (1, 1, 1), (1, 8, 0), (1, 8, 255)]
    changed = 0
    for shape, depth, ctr in stateful:
        label = 'sf-%d-%d-%d' % (shape, depth, ctr)
        sk, pk = keygen('%d-%d' % (shape, depth), shape, depth)
        msg = stream('msg/' + label, lengths[pick('len/' + label, len(lengths))])
        ctx = contexts[pick('ctx/' + label, len(contexts))]
        sig = S.shrincs_sign(msg, ctx, sk, ctr, None)
        assert not isinstance(sig, S.Err) and sig[0] != 255, label
        emit(label, pk, msg, ctx, sig, True)
        if changed < 2:
            changed += 1
            changes(label, pk, msg, ctx, sig)
            depth_of_leaf = 255 - sig[0]
            index_bytes = (min(depth_of_leaf, 64) + 7) // 8
            if depth_of_leaf % 8:
                # an index past the leaves of its level
                s = bytearray(sig)
                s[17] |= 0x80
                emit(label + '/index-high', pk, msg, ctx, bytes(s), False)
            for counter in (0, 2731, 32772, 65531):
                s = bytearray(sig)
                s[17 + index_bytes:19 + index_bytes] = counter.to_bytes(2, 'big')
                if bytes(s) != sig:
                    emit('%s/counter%d' % (label, counter), pk, msg, ctx, bytes(s))

    # stateless: one message as it comes, and one whose digest has the bit above the leaf index set
    sk, pk = keygen('sl', 0, 5)
    sl_root, sf_root, pk_seed = sk[48:64], sk[66:82], sk[32:48]
    done = {False: 0, True: 0}
    i = 0
    while not (done[False] and done[True]):
        msg = stream('sl-msg/%d' % i, 32 + i)
        ctx = contexts[i % len(contexts)]
        i += 1
        opt = stream('sl-opt/%d' % i, 16) if i % 2 else None
        bound = bytes([0, len(ctx)]) + ctx + sf_root + msg
        R = S.PRF_msg_sl(sk[16:32], opt if opt else pk_seed, bound)
        high = bool(S.H_msg_sl(R, pk_seed, sl_root, bound)[22] & 2)
        if done[high]:
            continue
        done[high] = 1
        label = 'sl-high' if high else 'sl'
        sig = S.shrincs_sign(msg, ctx, sk, None, opt)
        assert sig[0] == 255 and sig[1:17] == R
        emit(label, pk, msg, ctx, sig, True)
        if not high:
            changes(label, pk, msg, ctx, sig, brief=True)

    # signed with the key but outside the rules, which shrincs_sign cannot be asked for
    sk, pk = keygen('extra', 0, 2)
    sk_seed, sk_prf, pk_seed, sl_root, sf_root = sk[0:16], sk[16:32], sk[32:48], sk[48:64], sk[66:82]
    leaf_index, leaf_height = S.shrincs_sf_leaf_select(sk[64:66], 0)
    depth = 255 - leaf_height

    def chains(msg, ctx, lenbyte, counter):
        bound = bytes([0, lenbyte]) + ctx + sl_root + msg
        R = S.PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, bound)
        digest = S.H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, bound)
        steps = S.base_2b(S.H_grind(pk_seed, S.WotsCGrind(leaf_height, leaf_index), digest, counter), 4, 32)
        sig = bytes([leaf_height]) + R + leaf_index.to_bytes((min(depth, 64) + 7) // 8, 'big') + counter.to_bytes(2, 'big')
        for c in range(32):
            secret = S.PRF(pk_seed, sk_seed, S.WotsCPrf(leaf_height, leaf_index, False, 2, c))
            sig += S.wots_c_chain_iter(secret, 0, steps[c], pk_seed, leaf_height, leaf_index, c)
        for level in range(depth):
            sig += S.fxmss_node(sk_seed, (leaf_index >> level) ^ 1, leaf_height + level, pk_seed, False, 2)
        return sig, sum(steps)

    msg = b'wots+c sum'
    wanted = [True, False, True, False, True, False]
    for counter in range(65536):
        if not wanted:
            break
        sig, total = chains(msg, b'ctx', 3, counter)
        if (total == 240) == wanted[0]:
            emit('extra/sum%d-counter%d' % (total, counter), pk, msg, b'ctx', sig, wanted.pop(0))
    assert not wanted
    # a context of 256 bytes, with the length byte the only way it could be written
    long_ctx = bytes(range(256))
    for counter in range(65536):
        sig, total = chains(b'long context', long_ctx, 0, counter)
        if total == 240:
            rows.append(['extra/ctx256', False, pk.hex(), b'long context'.hex(), long_ctx.hex(), sig.hex()])
            break

    header = ['SHRINCS verification: label, valid, public key, message, context, signature. Signed and judged by ' + SOURCE + '. '
              'Labels: sf (stateful) with tree shape (0 unbalanced, 1 balanced), tree depth and state counter, or sl (stateless), '
              'then the change made to a valid case. The extra cases are signed with the key but outside the rules: chains opened '
              'where a counter\'s digits do not sum to 240, and a context of 256 bytes, which the reference code cannot be given.']
    write('shrincs.json', [header] + rows)
    valid = [r for r in rows if r[1]]
    print('shrincs.json: %d valid, %d invalid, %d stateless valid, %d valid more than 64 levels down' % (
        len(valid), len(rows) - len(valid), sum(r[5].startswith('ff') for r in valid),
        sum(int(r[5][:2], 16) < 255 - 64 for r in valid)))


def sha(b):
    return hashlib.sha256(b).digest()


def sighash(code, spk, amount, hashtype):
    '''The post-quantum digest of the transaction PQSpend builds in checksigpq_tests.'''
    outpoint = b'\x01' + bytes(31) + bytes(4)
    sequence = b'\xff' * 4
    output = (100000000).to_bytes(8, 'little') + b'\x01\x51'
    spent = amount.to_bytes(8, 'little') + bytes([len(spk)]) + spk
    anyone, base = hashtype & 0x80, hashtype & 3
    tag = sha(b'DogecoinPQSighash')
    m = tag + tag + b'\x00' + bytes([hashtype]) + (1).to_bytes(4, 'little') + bytes(4)
    if not anyone:
        m += sha(outpoint) + sha(spent[:8]) + sha(spent[8:]) + sha(sequence)
    if base == 1:
        m += sha(output)
    m += b'\x00' + (outpoint + spent + sequence if anyone else bytes(4))
    if base == 3:
        m += sha(output)
    return sha(m + sha(bytes([len(code)]) + code))


def spends():
    rows = [['SHRINCS spends of the transaction in checksigpq_tests: label, hash type, public key, signature. Signed by ' + SOURCE
             + ' over the post-quantum digest of a pay-to-script-hash output, context ' + CTX.decode() + ', amount 5 coins.']]
    for label, shape, depth, ctr, hashtype in [('stateful-shallow', 0, 1, 0, 1), ('stateful-deep', 0, 70, 70, 1),
                                               ('stateful-single-anyonecanpay', 1, 5, 9, 0x83), ('stateless', 0, 5, None, 1)]:
        sk, pk = keygen('spend/' + label, shape, depth)
        # commitment, OP_CHECKSIGPQVERIFY, seven OP_2DROP, OP_1
        redeem = bytes([33, 4]) + hashlib.sha256(pk).digest() + b'\xb8' + b'\x6d' * 7 + b'\x51'
        spk = b'\xa9\x14' + hashlib.new('ripemd160', sha(redeem)).digest() + b'\x87'
        msg = sighash(redeem, spk, 500000000, hashtype)
        sig = S.shrincs_sign(msg, CTX, sk, ctr, None)
        assert verdict(pk, msg, CTX, sig)
        rows.append([label, hashtype, pk.hex(), sig.hex()])
    write('shrincs_spend.json', rows)
    print('shrincs_spend.json: %d spends, signature sizes %s' % (len(rows) - 1, sorted(len(r[3]) // 2 for r in rows[1:])))


def signing():
    rows = [['SHRINCS key generation and stateless signing: seed, secret key, public key, message, context, optional randomness, '
             'SHA256 of the signature. By ' + SOURCE + '. Keys whose secret key has a tree shape other than 00 00 come from the '
             'reference key generation only.']]
    for i in range(8):
        seed = stream('sign-seed/%d' % i, 48)
        key = S.shrincs_keygen(seed, bytes([0, 0]) if i % 3 else bytes([i % 2, 3 + i]))
        sk, pk = key
        msg = stream('sign-msg/%d' % i, [0, 32, 7][i % 3] * (1 + i % 4))
        ctx = [b'', CTX, bytes(range(255))][i % 3]
        opt = None if i % 2 else stream('sign-opt/%d' % i, 16)
        sig = S.shrincs_sign(msg, ctx, sk, None, opt)
        assert sig[0] == 255 and verdict(pk, msg, ctx, sig)
        rows.append([seed.hex(), sk.hex(), pk.hex(), msg.hex(), ctx.hex(), opt.hex() if opt else '', hashlib.sha256(sig).hexdigest()])
    write('shrincs_sign.json', rows)
    print('shrincs_sign.json: %d signatures, %d keys of shape 00 00' % (len(rows) - 1, sum(r[1][128:132] == '0000' for r in rows[1:])))


verification()
spends()
signing()
