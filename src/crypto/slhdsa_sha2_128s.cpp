// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/slhdsa_sha2_128s.h"

#include "crypto/hmac_sha256.h"
#include "crypto/sha256.h"

#include <stdint.h>
#include <string.h>
#include <vector>

namespace
{
const unsigned int N = 16, HP = 9, LAYERS = 7, A = 12, FORS_K = 14;
const unsigned int LEN1 = 32, LEN2 = 3, LEN = LEN1 + LEN2, W = 16;
const size_t FORS_BYTES = FORS_K * (A + 1) * N;
const size_t XMSS_BYTES = (HP + LEN) * N;

enum { WOTS_HASH = 0, WOTS_PK = 1, TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4, WOTS_PRF = 5, FORS_PRF = 6 };

/** Zero memory in a way the compiler keeps. */
void* (*const volatile wipe)(void*, int, size_t) = memset;

/** Compressed address (FIPS 205, Figure 18). */
struct Adrs {
    unsigned char b[22];
    Adrs() { memset(b, 0, sizeof(b)); }
    static void Put32(unsigned char* p, uint32_t v)
    {
        p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
    }
    void SetLayer(uint32_t l) { b[0] = (unsigned char)l; }
    void SetTree(uint64_t t)
    {
        for (int i = 0; i < 8; i++)
            b[1 + i] = (unsigned char)(t >> (8 * (7 - i)));
    }
    void SetTypeAndClear(unsigned char y)
    {
        b[9] = y;
        memset(b + 10, 0, 12);
    }
    void SetKeyPair(uint32_t i) { Put32(b + 10, i); }
    void SetChain(uint32_t i) { Put32(b + 14, i); }
    void SetTreeHeight(uint32_t i) { Put32(b + 14, i); }
    void SetHash(uint32_t i) { Put32(b + 18, i); }
    void SetTreeIndex(uint32_t i) { Put32(b + 18, i); }
};

/** F, H and T_l: Trunc_n(SHA-256(PK.seed || toByte(0, 48) || ADRSc || M)). */
class Hasher
{
    CSHA256 seeded;

public:
    explicit Hasher(const unsigned char* seed)
    {
        unsigned char block[64];
        memset(block, 0, sizeof(block));
        memcpy(block, seed, N);
        seeded.Write(block, sizeof(block));
    }
    void operator()(unsigned char* out, const Adrs& adrs, const unsigned char* m, size_t len) const
    {
        unsigned char full[CSHA256::OUTPUT_SIZE];
        CSHA256 h(seeded);
        h.Write(adrs.b, sizeof(adrs.b));
        h.Write(m, len);
        h.Finalize(full);
        memcpy(out, full, N);
    }
};

/** One step up a Merkle path; adrs holds the child's index. */
void Climb(unsigned char* node, const unsigned char* sibling, uint32_t& index, uint32_t height, const Hasher& hash, Adrs& adrs)
{
    unsigned char pair[2 * N];
    memcpy(pair + ((index & 1) ? N : 0), node, N);
    memcpy(pair + ((index & 1) ? 0 : N), sibling, N);
    index >>= 1;
    adrs.SetTreeHeight(height);
    adrs.SetTreeIndex(index);
    hash(node, adrs, pair, sizeof(pair));
}

/** Digit i of base_2b(md, 12, 14): big-endian 12-bit digits. */
uint32_t ForsDigit(const unsigned char* md, unsigned int i)
{
    return (i & 1) ? (((uint32_t)md[3 * (i / 2) + 1] & 15) << 8) | md[3 * (i / 2) + 2]
                   : ((uint32_t)md[3 * (i / 2)] << 4) | (md[3 * (i / 2) + 1] >> 4);
}

/** Algorithm 17. */
void ForsPkFromSig(unsigned char* out, const unsigned char* sig, const unsigned char* md, const Hasher& hash, Adrs adrs)
{
    unsigned char roots[FORS_K * N];
    for (unsigned int i = 0; i < FORS_K; i++) {
        uint32_t index = (i << A) + ForsDigit(md, i);
        unsigned char* node = roots + i * N;
        adrs.SetTreeHeight(0);
        adrs.SetTreeIndex(index);
        hash(node, adrs, sig, N);
        sig += N;
        for (unsigned int j = 0; j < A; j++, sig += N)
            Climb(node, sig, index, j + 1, hash, adrs);
    }
    Adrs pkAdrs = adrs;
    pkAdrs.SetTypeAndClear(FORS_ROOTS);
    memcpy(pkAdrs.b + 10, adrs.b + 10, 4);
    hash(out, pkAdrs, roots, sizeof(roots));
}

/** The base-16 digits of a message and of its checksum. */
void WotsDigits(unsigned int digits[LEN], const unsigned char* msg)
{
    unsigned int csum = 0;
    for (unsigned int i = 0; i < LEN1; i++) {
        digits[i] = (i & 1) ? msg[i / 2] & 15 : msg[i / 2] >> 4;
        csum += W - 1 - digits[i];
    }
    // csum << 4 as two bytes, read as three base-16 digits.
    digits[LEN1] = (csum >> 8) & 15;
    digits[LEN1 + 1] = (csum >> 4) & 15;
    digits[LEN1 + 2] = csum & 15;
}

/** Algorithms 8 and 11. node is the message on entry and the root on exit. */
void XmssPkFromSig(unsigned char* node, uint32_t idx, const unsigned char* sig, const Hasher& hash, Adrs adrs)
{
    unsigned int digits[LEN];
    WotsDigits(digits, node);

    adrs.SetTypeAndClear(WOTS_HASH);
    adrs.SetKeyPair(idx);
    unsigned char tmp[LEN * N];
    for (unsigned int i = 0; i < LEN; i++) {
        adrs.SetChain(i);
        memcpy(tmp + i * N, sig + i * N, N);
        for (unsigned int j = digits[i]; j < W - 1; j++) {
            adrs.SetHash(j);
            hash(tmp + i * N, adrs, tmp + i * N, N);
        }
    }
    Adrs pkAdrs = adrs;
    pkAdrs.SetTypeAndClear(WOTS_PK);
    pkAdrs.SetKeyPair(idx);
    hash(node, pkAdrs, tmp, sizeof(tmp));

    adrs.SetTypeAndClear(TREE);
    const unsigned char* auth = sig + LEN * N;
    for (unsigned int k = 0; k < HP; k++)
        Climb(node, auth + k * N, idx, k + 1, hash, adrs);
}
/** Algorithm 6: the public key of WOTS+ key pair idx in the tree adrs names. */
void WotsPkGen(unsigned char* out, uint32_t idx, const unsigned char* skSeed, const Hasher& hash, Adrs adrs)
{
    Adrs skAdrs = adrs;
    skAdrs.SetTypeAndClear(WOTS_PRF);
    skAdrs.SetKeyPair(idx);
    adrs.SetTypeAndClear(WOTS_HASH);
    adrs.SetKeyPair(idx);
    unsigned char tmp[LEN * N];
    for (unsigned int i = 0; i < LEN; i++) {
        skAdrs.SetChain(i);
        hash(tmp + i * N, skAdrs, skSeed, N);
        adrs.SetChain(i);
        for (unsigned int j = 0; j < W - 1; j++) {
            adrs.SetHash(j);
            hash(tmp + i * N, adrs, tmp + i * N, N);
        }
    }
    Adrs pkAdrs = adrs;
    pkAdrs.SetTypeAndClear(WOTS_PK);
    pkAdrs.SetKeyPair(idx);
    hash(out, pkAdrs, tmp, sizeof(tmp));
    wipe(tmp, 0, sizeof(tmp));
}

/** Algorithm 9: node i at height z of the XMSS tree adrs names. */
void XmssNode(unsigned char* out, uint32_t i, unsigned int z, const unsigned char* skSeed, const Hasher& hash, Adrs adrs)
{
    if (z == 0) {
        WotsPkGen(out, i, skSeed, hash, adrs);
        return;
    }
    unsigned char pair[2 * N];
    XmssNode(pair, 2 * i, z - 1, skSeed, hash, adrs);
    XmssNode(pair + N, 2 * i + 1, z - 1, skSeed, hash, adrs);
    adrs.SetTypeAndClear(TREE);
    adrs.SetTreeHeight(z);
    adrs.SetTreeIndex(i);
    hash(out, adrs, pair, sizeof(pair));
}

/** Algorithms 7 and 10: sign the N-byte msg with leaf idx. sig is XMSS_BYTES. */
void XmssSign(unsigned char* sig, const unsigned char* msg, uint32_t idx, const unsigned char* skSeed, const Hasher& hash, Adrs adrs)
{
    for (unsigned int j = 0; j < HP; j++)
        XmssNode(sig + (LEN + j) * N, (idx >> j) ^ 1, j, skSeed, hash, adrs);

    unsigned int digits[LEN];
    WotsDigits(digits, msg);
    Adrs skAdrs = adrs;
    skAdrs.SetTypeAndClear(WOTS_PRF);
    skAdrs.SetKeyPair(idx);
    adrs.SetTypeAndClear(WOTS_HASH);
    adrs.SetKeyPair(idx);
    for (unsigned int i = 0; i < LEN; i++) {
        skAdrs.SetChain(i);
        hash(sig + i * N, skAdrs, skSeed, N);
        adrs.SetChain(i);
        for (unsigned int j = 0; j < digits[i]; j++) {
            adrs.SetHash(j);
            hash(sig + i * N, adrs, sig + i * N, N);
        }
    }
}

/** Algorithm 14: the secret value of FORS leaf idx. adrs is the FORS_TREE address. */
void ForsSkGen(unsigned char* out, uint32_t idx, const unsigned char* skSeed, const Hasher& hash, const Adrs& adrs)
{
    Adrs skAdrs = adrs;
    skAdrs.SetTypeAndClear(FORS_PRF);
    memcpy(skAdrs.b + 10, adrs.b + 10, 4);
    skAdrs.SetTreeIndex(idx);
    hash(out, skAdrs, skSeed, N);
}

/** Algorithm 15: node i at height z of the FORS trees. */
void ForsNode(unsigned char* out, uint32_t i, unsigned int z, const unsigned char* skSeed, const Hasher& hash, Adrs adrs)
{
    if (z == 0) {
        unsigned char sk[N];
        ForsSkGen(sk, i, skSeed, hash, adrs);
        adrs.SetTreeHeight(0);
        adrs.SetTreeIndex(i);
        hash(out, adrs, sk, N);
        wipe(sk, 0, sizeof(sk));
        return;
    }
    unsigned char pair[2 * N];
    ForsNode(pair, 2 * i, z - 1, skSeed, hash, adrs);
    ForsNode(pair + N, 2 * i + 1, z - 1, skSeed, hash, adrs);
    adrs.SetTreeHeight(z);
    adrs.SetTreeIndex(i);
    hash(out, adrs, pair, sizeof(pair));
}

/** Algorithm 16. sig is FORS_BYTES. */
void ForsSign(unsigned char* sig, const unsigned char* md, const unsigned char* skSeed, const Hasher& hash, const Adrs& adrs)
{
    for (unsigned int i = 0; i < FORS_K; i++) {
        const uint32_t digit = ForsDigit(md, i);
        ForsSkGen(sig, (i << A) + digit, skSeed, hash, adrs);
        sig += N;
        for (unsigned int j = 0; j < A; j++, sig += N)
            ForsNode(sig, (i << (A - j)) + ((digit >> j) ^ 1), j, skSeed, hash, adrs);
    }
}

/** H_msg split into md (the first 21 bytes of digest), the tree index and the leaf index. */
void MessageDigest(unsigned char digest[CSHA256::OUTPUT_SIZE], uint64_t& idxTree, uint32_t& idxLeaf,
                   const unsigned char* r, const unsigned char* pk, const unsigned char* msg, size_t msglen)
{
    // H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), 30)
    unsigned char inner[CSHA256::OUTPUT_SIZE];
    const unsigned char counter[4] = {0, 0, 0, 0};
    CSHA256 hm;
    hm.Write(r, N).Write(pk, 2 * N);
    if (msglen) hm.Write(msg, msglen);
    hm.Finalize(inner);
    CSHA256().Write(r, N).Write(pk, N).Write(inner, sizeof(inner)).Write(counter, 4).Finalize(digest);

    // md is 21 bytes, then 7 bytes of tree index (54 bits) and 2 of leaf index (9 bits).
    idxTree = 0;
    for (unsigned int i = 0; i < 7; i++)
        idxTree = (idxTree << 8) | digest[21 + i];
    idxTree &= (((uint64_t)1) << 54) - 1;
    idxLeaf = ((((uint32_t)digest[28]) << 8) | digest[29]) & ((1u << HP) - 1);
}
} // namespace

void SLHDSASHA2128sKeyGen(const unsigned char seed[SLHDSA_SHA2_128S_SEED_BYTES],
                          unsigned char pk[SLHDSA_SHA2_128S_PUBLICKEY_BYTES],
                          unsigned char sk[SLHDSA_SHA2_128S_SECRETKEY_BYTES])
{
    const unsigned char* pkSeed = seed + 2 * N;
    const Hasher hash(pkSeed);
    Adrs adrs;
    adrs.SetLayer(LAYERS - 1);
    memcpy(pk, pkSeed, N);
    XmssNode(pk + N, 0, HP, seed, hash, adrs);
    memcpy(sk, seed, 3 * N);
    memcpy(sk + 3 * N, pk + N, N);
}

void SLHDSASHA2128sSignInternal(const unsigned char sk[SLHDSA_SHA2_128S_SECRETKEY_BYTES],
                                const unsigned char* msg, size_t msglen,
                                const unsigned char* addrnd,
                                unsigned char sig[SLHDSA_SHA2_128S_SIG_BYTES])
{
    const unsigned char* skSeed = sk;
    const unsigned char* skPrf = sk + N;
    const unsigned char* pk = sk + 2 * N;

    // R = PRF_msg(SK.prf, opt_rand, M) = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M))
    unsigned char mac[CHMAC_SHA256::OUTPUT_SIZE];
    CHMAC_SHA256 prf(skPrf, N);
    prf.Write(addrnd ? addrnd : pk, N);
    if (msglen) prf.Write(msg, msglen);
    prf.Finalize(mac);
    memcpy(sig, mac, N);
    wipe(mac, 0, sizeof(mac));

    unsigned char digest[CSHA256::OUTPUT_SIZE];
    uint64_t idxTree;
    uint32_t idxLeaf;
    MessageDigest(digest, idxTree, idxLeaf, sig, pk, msg, msglen);

    const Hasher hash(pk);
    Adrs adrs;
    adrs.SetTree(idxTree);
    adrs.SetTypeAndClear(FORS_TREE);
    adrs.SetKeyPair(idxLeaf);
    unsigned char node[N];
    ForsSign(sig + N, digest, skSeed, hash, adrs);
    ForsPkFromSig(node, sig + N, digest, hash, adrs);

    // Algorithm 12.
    unsigned char* ht = sig + N + FORS_BYTES;
    for (unsigned int j = 0; j < LAYERS; j++) {
        Adrs layer;
        layer.SetLayer(j);
        layer.SetTree(idxTree);
        XmssSign(ht + j * XMSS_BYTES, node, idxLeaf, skSeed, hash, layer);
        if (j + 1 < LAYERS) XmssPkFromSig(node, idxLeaf, ht + j * XMSS_BYTES, hash, layer);
        idxLeaf = (uint32_t)(idxTree & ((1u << HP) - 1));
        idxTree >>= HP;
    }
}

bool SLHDSASHA2128sSign(const unsigned char sk[SLHDSA_SHA2_128S_SECRETKEY_BYTES],
                        const unsigned char* msg, size_t msglen,
                        const unsigned char* ctx, size_t ctxlen,
                        const unsigned char* addrnd,
                        unsigned char sig[SLHDSA_SHA2_128S_SIG_BYTES])
{
    if (ctxlen > 255) return false;
    const unsigned char pre[2] = {0, (unsigned char)ctxlen};
    std::vector<unsigned char> m;
    m.reserve(2 + ctxlen + msglen);
    m.insert(m.end(), pre, pre + 2);
    if (ctxlen) m.insert(m.end(), ctx, ctx + ctxlen);
    if (msglen) m.insert(m.end(), msg, msg + msglen);
    SLHDSASHA2128sSignInternal(sk, m.data(), m.size(), addrnd, sig);
    return true;
}

bool SLHDSASHA2128sVerifyInternal(const unsigned char* pk, size_t pklen,
                                  const unsigned char* msg, size_t msglen,
                                  const unsigned char* sig, size_t siglen)
{
    if (pklen != SLHDSA_SHA2_128S_PUBLICKEY_BYTES || siglen != SLHDSA_SHA2_128S_SIG_BYTES)
        return false;

    unsigned char digest[CSHA256::OUTPUT_SIZE];
    uint64_t idxTree;
    uint32_t idxLeaf;
    MessageDigest(digest, idxTree, idxLeaf, sig, pk, msg, msglen);

    const Hasher hash(pk);
    Adrs adrs;
    adrs.SetTree(idxTree);
    adrs.SetTypeAndClear(FORS_TREE);
    adrs.SetKeyPair(idxLeaf);
    unsigned char node[N];
    ForsPkFromSig(node, sig + N, digest, hash, adrs);

    // Algorithm 13.
    const unsigned char* ht = sig + N + FORS_BYTES;
    for (unsigned int j = 0; j < LAYERS; j++) {
        Adrs layer;
        layer.SetLayer(j);
        layer.SetTree(idxTree);
        XmssPkFromSig(node, idxLeaf, ht + j * XMSS_BYTES, hash, layer);
        idxLeaf = (uint32_t)(idxTree & ((1u << HP) - 1));
        idxTree >>= HP;
    }

    unsigned char diff = 0;
    for (unsigned int i = 0; i < N; i++)
        diff |= node[i] ^ pk[N + i];
    return diff == 0;
}

bool SLHDSASHA2128sVerify(const unsigned char* pk, size_t pklen,
                          const unsigned char* msg, size_t msglen,
                          const unsigned char* ctx, size_t ctxlen,
                          const unsigned char* sig, size_t siglen)
{
    if (pklen != SLHDSA_SHA2_128S_PUBLICKEY_BYTES || siglen != SLHDSA_SHA2_128S_SIG_BYTES || ctxlen > 255)
        return false;
    // M' = 0 || |ctx| || ctx || M
    const unsigned char pre[2] = {0, (unsigned char)ctxlen};
    std::vector<unsigned char> m;
    m.reserve(2 + ctxlen + msglen);
    m.insert(m.end(), pre, pre + 2);
    if (ctxlen) m.insert(m.end(), ctx, ctx + ctxlen);
    if (msglen) m.insert(m.end(), msg, msg + msglen);
    return SLHDSASHA2128sVerifyInternal(pk, pklen, m.data(), m.size(), sig, siglen);
}
