// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/shrincs.h"

#include "crypto/sha256.h"

#include <stdint.h>
#include <string.h>

namespace
{
const size_t N = 16;

// Stateless part: SLH-DSA.
const unsigned int LAYERS = 5;       // d
const unsigned int XMSS_HEIGHT = 9;  // h'
const unsigned int FORS_HEIGHT = 13; // a
const unsigned int FORS_TREES = 10;  // k
const unsigned int TW_CHAINS = 35;   // 32 of the message and 3 of its checksum
const unsigned int FORS_DIGEST = 17;
const size_t FORS_SIG = N * FORS_TREES * (FORS_HEIGHT + 1);
const size_t XMSS_SIG = N * (TW_CHAINS + XMSS_HEIGHT);

// Stateful part.
const unsigned int TREE_HEIGHT = 255;
const unsigned int C_CHAINS = 32;
const unsigned int C_SUM = 240;
const size_t C_SIG = 2 + N * C_CHAINS;

/** A chain is 15 steps long: 4 bits a chain. */
const unsigned int CHAIN_END = 15;

enum AddressType {
    SL_WOTS_HASH = 0,
    SL_WOTS_PK = 1,
    SL_XMSS_TREE = 2,
    SL_FORS_TREE = 3,
    SL_FORS_ROOTS = 4,
    SF_WOTS_HASH = 16,
    SF_WOTS_PK = 17,
    SF_TREE = 18,
    SF_WOTS_GRIND = 22,
};

/** A 22-byte address: height, index, type and three words, big-endian. */
struct Address {
    unsigned char b[22];
    Address(unsigned int height, uint64_t index, AddressType type, uint32_t w1 = 0, uint32_t w2 = 0, uint32_t w3 = 0)
    {
        b[0] = (unsigned char)height;
        for (int i = 0; i < 8; i++) b[1 + i] = (unsigned char)(index >> (56 - 8 * i));
        b[9] = (unsigned char)type;
        Word(10, w1);
        Word(14, w2);
        Word(18, w3);
    }
    void Word(size_t at, uint32_t w)
    {
        for (int i = 0; i < 4; i++) b[at + i] = (unsigned char)(w >> (24 - 8 * i));
    }
};

/** The tweakable hashes: SHA256(pk_seed || 48 zeros || address || data) cut to 16 bytes. The first block is hashed once. */
class Hasher
{
    CSHA256 seeded;

public:
    explicit Hasher(const unsigned char* pkSeed)
    {
        static const unsigned char ZEROS[48] = {0};
        seeded.Write(pkSeed, N).Write(ZEROS, sizeof(ZEROS));
    }
    void operator()(unsigned char out[N], const unsigned char* address, size_t addresslen, const unsigned char* data, size_t datalen) const
    {
        unsigned char full[CSHA256::OUTPUT_SIZE];
        CSHA256 h(seeded);
        h.Write(address, addresslen).Write(data, datalen).Finalize(full);
        memcpy(out, full, N);
    }
    void operator()(unsigned char out[N], const Address& address, const unsigned char* data, size_t datalen) const
    {
        (*this)(out, address.b, sizeof(address.b), data, datalen);
    }
};

/** node = H(parent, left || right), with node on the right if fRight. */
void Climb(const Hasher& hash, unsigned char node[N], const Address& parent, const unsigned char* sibling, bool fRight)
{
    unsigned char pair[2 * N];
    memcpy(pair + (fRight ? N : 0), node, N);
    memcpy(pair + (fRight ? 0 : N), sibling, N);
    hash(node, parent, pair, sizeof(pair));
}

/** Count values of 4 bits from the front of in. */
void Nibbles(unsigned int* out, const unsigned char* in, unsigned int count)
{
    for (unsigned int i = 0; i < count; i++) out[i] = (in[i / 2] >> (i % 2 ? 0 : 4)) & 15;
}

/** The WOTS-TW public key a signature of a 16-byte message leads to. */
void WotsTwPublicKey(const Hasher& hash, unsigned char out[N], const unsigned char* sig, const unsigned char message[N], unsigned int layer, uint64_t tree, uint32_t keypair)
{
    unsigned int steps[TW_CHAINS];
    Nibbles(steps, message, 32);
    unsigned int checksum = 32 * CHAIN_END;
    for (unsigned int i = 0; i < 32; i++) checksum -= steps[i];
    steps[32] = (checksum >> 8) & 15;
    steps[33] = (checksum >> 4) & 15;
    steps[34] = checksum & 15;

    unsigned char ends[N * TW_CHAINS];
    for (unsigned int i = 0; i < TW_CHAINS; i++) {
        unsigned char* node = ends + N * i;
        memcpy(node, sig + N * i, N);
        for (unsigned int j = steps[i]; j < CHAIN_END; j++) hash(node, Address(layer, tree, SL_WOTS_HASH, keypair, i, j), node, N);
    }
    hash(out, Address(layer, tree, SL_WOTS_PK, keypair), ends, sizeof(ends));
}

/** The FORS public key a signature of the 17-byte digest leads to. */
void ForsPublicKey(const Hasher& hash, unsigned char out[N], const unsigned char* sig, const unsigned char* digest, uint64_t tree, uint32_t keypair)
{
    unsigned char roots[N * FORS_TREES];
    for (unsigned int i = 0; i < FORS_TREES; i++) {
        // 13 bits of the digest pick the leaf of tree i.
        uint32_t leaf = 0;
        for (unsigned int bit = i * FORS_HEIGHT; bit < (i + 1) * FORS_HEIGHT; bit++) {
            leaf = (leaf << 1) | ((digest[bit / 8] >> (7 - bit % 8)) & 1);
        }
        const uint32_t index = (i << FORS_HEIGHT) + leaf;
        const unsigned char* part = sig + i * N * (FORS_HEIGHT + 1);
        unsigned char* node = roots + N * i;
        hash(node, Address(0, tree, SL_FORS_TREE, keypair, 0, index), part, N);
        for (unsigned int j = 0; j < FORS_HEIGHT; j++) {
            Climb(hash, node, Address(0, tree, SL_FORS_TREE, keypair, j + 1, index >> (j + 1)), part + N * (j + 1), (index >> j) & 1);
        }
    }
    hash(out, Address(0, tree, SL_FORS_ROOTS, keypair), roots, sizeof(roots));
}

/** Both message digests: SHA256(R || pk_seed || SHA256(R || pk_seed || root || mid || msg) || tail). */
void MessageDigest(unsigned char out[32], const unsigned char* R, const unsigned char* pkSeed, const unsigned char* root,
                   const unsigned char* mid, size_t midlen, const unsigned char* msg, size_t msglen, const unsigned char* tail, size_t taillen)
{
    unsigned char inner[CSHA256::OUTPUT_SIZE];
    CSHA256 h;
    h.Write(R, N).Write(pkSeed, N).Write(root, N).Write(mid, midlen);
    // An empty message may come as a null pointer, which CSHA256 does arithmetic on.
    if (msglen) h.Write(msg, msglen);
    h.Finalize(inner);
    CSHA256().Write(R, N).Write(pkSeed, N).Write(inner, sizeof(inner)).Write(tail, taillen).Finalize(out);
}

bool VerifyStateless(const unsigned char* pkSeed, const unsigned char* slRoot, const unsigned char* sfRoot,
                     const unsigned char* msg, size_t msglen, const unsigned char* ctx, size_t ctxlen, const unsigned char* sig)
{
    // What is signed is 0 || len(ctx) || ctx || sf_root || msg: the other root is bound in.
    unsigned char bound[2 + SHRINCS_CONTEXT_BYTES_MAX + N];
    bound[0] = 0;
    bound[1] = (unsigned char)ctxlen;
    if (ctxlen) memcpy(bound + 2, ctx, ctxlen);
    memcpy(bound + 2 + ctxlen, sfRoot, N);
    static const unsigned char PAD[4] = {0};
    unsigned char digest[32];
    MessageDigest(digest, sig, pkSeed, slRoot, bound, 2 + ctxlen + N, msg, msglen, PAD, sizeof(PAD));

    // 17 bytes for FORS, then 36 bits of tree index and 9 of leaf index.
    uint64_t tree = 0;
    for (unsigned int i = 0; i < 5; i++) tree = (tree << 8) | digest[FORS_DIGEST + i];
    tree &= ((uint64_t)1 << (XMSS_HEIGHT * (LAYERS - 1))) - 1;
    uint32_t leaf = (((uint32_t)digest[FORS_DIGEST + 5] << 8) | digest[FORS_DIGEST + 6]) & ((1u << XMSS_HEIGHT) - 1);

    const Hasher hash(pkSeed);
    unsigned char node[N];
    ForsPublicKey(hash, node, sig + N, digest, tree, leaf);

    const unsigned char* layerSig = sig + N + FORS_SIG;
    for (unsigned int layer = 0; layer < LAYERS; layer++, layerSig += XMSS_SIG) {
        WotsTwPublicKey(hash, node, layerSig, node, layer, tree, leaf);
        const unsigned char* path = layerSig + N * TW_CHAINS;
        for (unsigned int k = 0; k < XMSS_HEIGHT; k++) {
            Climb(hash, node, Address(layer, tree, SL_XMSS_TREE, 0, k + 1, leaf >> (k + 1)), path + N * k, (leaf >> k) & 1);
        }
        leaf = (uint32_t)tree & ((1u << XMSS_HEIGHT) - 1);
        tree >>= XMSS_HEIGHT;
    }
    return memcmp(node, slRoot, N) == 0;
}

bool VerifyStateful(const unsigned char* pkSeed, const unsigned char* slRoot, const unsigned char* sfRoot,
                    const unsigned char* msg, size_t msglen, const unsigned char* ctx, size_t ctxlen, const unsigned char* sig)
{
    // indicator || R || leaf index || counter || 32 chain values || one sibling a level
    const unsigned int height = sig[0];
    const unsigned int depth = TREE_HEIGHT - height;
    const unsigned int indexBytes = ((depth < 64 ? depth : 64) + 7) / 8;
    const unsigned char* R = sig + 1;
    uint64_t index = 0;
    for (unsigned int i = 0; i < indexBytes; i++) index = (index << 8) | sig[17 + i];
    if (depth < 64 && (index >> depth) != 0) return false;
    const unsigned char* wots = sig + 17 + indexBytes;
    const unsigned char* path = wots + C_SIG;

    // The leaf position, as the first nine bytes of its address.
    const Address counterAddress(height, index, SF_WOTS_GRIND);

    // What is signed is 0 || len(ctx) || ctx || sl_root || msg, after the leaf position.
    unsigned char bound[9 + 2 + SHRINCS_CONTEXT_BYTES_MAX + N];
    memcpy(bound, counterAddress.b, 9);
    bound[9] = 0;
    bound[10] = (unsigned char)ctxlen;
    if (ctxlen) memcpy(bound + 11, ctx, ctxlen);
    memcpy(bound + 11 + ctxlen, slRoot, N);
    unsigned char digest[32];
    MessageDigest(digest, R, pkSeed, sfRoot, bound, 11 + ctxlen + N, msg, msglen, counterAddress.b, 9);

    // The chain positions come from the digest and the signer's counter, and must sum to 240.
    const Hasher hash(pkSeed);
    unsigned char grind[32 + 8 + 2] = {0}, mapped[N];
    memcpy(grind, digest, 32);
    grind[40] = wots[0];
    grind[41] = wots[1];
    hash(mapped, counterAddress.b, 10, grind, sizeof(grind));
    unsigned int steps[C_CHAINS], sum = 0;
    Nibbles(steps, mapped, C_CHAINS);
    for (unsigned int i = 0; i < C_CHAINS; i++) sum += steps[i];
    if (sum != C_SUM) return false;

    unsigned char ends[N * C_CHAINS], node[N];
    for (unsigned int i = 0; i < C_CHAINS; i++) {
        unsigned char* end = ends + N * i;
        memcpy(end, wots + 2 + N * i, N);
        for (unsigned int j = steps[i]; j < CHAIN_END; j++) hash(end, Address(height, index, SF_WOTS_HASH, 0, i, j), end, N);
    }
    hash(node, Address(height, index, SF_WOTS_PK), ends, sizeof(ends));

    for (unsigned int level = 0; level < depth; level++) {
        const uint64_t ancestor = level < 64 ? index >> level : 0;
        Climb(hash, node, Address(height + level + 1, ancestor >> 1, SF_TREE), path + N * level, ancestor & 1);
    }
    return memcmp(node, sfRoot, N) == 0;
}
} // namespace

size_t ShrincsSignatureSize(unsigned char indicator)
{
    if (indicator == TREE_HEIGHT) return SHRINCS_STATELESS_SIG_BYTES;
    const unsigned int depth = TREE_HEIGHT - indicator;
    return 1 + N + ((depth < 64 ? depth : 64) + 7) / 8 + C_SIG + N * depth;
}

bool ShrincsVerify(const unsigned char* pk, size_t pklen,
                   const unsigned char* msg, size_t msglen,
                   const unsigned char* ctx, size_t ctxlen,
                   const unsigned char* sig, size_t siglen)
{
    if (pklen != SHRINCS_PUBLICKEY_BYTES || ctxlen > SHRINCS_CONTEXT_BYTES_MAX || siglen == 0) return false;
    if (siglen != ShrincsSignatureSize(sig[0])) return false;
    const unsigned char *pkSeed = pk, *slRoot = pk + N, *sfRoot = pk + 2 * N;
    if (sig[0] == TREE_HEIGHT) return VerifyStateless(pkSeed, slRoot, sfRoot, msg, msglen, ctx, ctxlen, sig + 1);
    return VerifyStateful(pkSeed, slRoot, sfRoot, msg, msglen, ctx, ctxlen, sig);
}
