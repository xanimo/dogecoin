// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ML-DSA (FIPS 204) for one parameter set. Included once by each of
// mldsa44.cpp and mldsa87.cpp, which define MLDSA_MODE and include its header.

#include "crypto/shake.h"

#include <stdint.h>
#include <string.h>

namespace
{
const uint32_t Q = 8380417;
#if MLDSA_MODE == 44
const unsigned int K = 4, L = 4, TAU = 39, BETA = 78, OMEGA = 80;
const uint32_t GAMMA1 = 1 << 17;
const uint32_t GAMMA2 = (Q - 1) / 88;
const size_t CTILDE = 32;
const unsigned int Z_BITS = 18, W1_BITS = 6;
#elif MLDSA_MODE == 87
const unsigned int K = 8, L = 7, TAU = 60, BETA = 120, OMEGA = 75;
const uint32_t GAMMA1 = 1 << 19;
const uint32_t GAMMA2 = (Q - 1) / 32;
const size_t CTILDE = 64;
const unsigned int Z_BITS = 20, W1_BITS = 4;
#else
#error "MLDSA_MODE is 44 or 87"
#endif
const unsigned int ETA = 2, D = 13;
const size_t S_BYTES = 96, T0_BYTES = 416, T1_BYTES = 320, Z_BYTES = 32 * Z_BITS, W1_BYTES = 32 * W1_BITS;
const size_t SEED_BYTES = 32, RND_BYTES = 32;
const size_t PUBLICKEY_BYTES = 32 + K * T1_BYTES;
const size_t SECRETKEY_BYTES = 128 + (K + L) * S_BYTES + K * T0_BYTES;
const size_t SIG_BYTES = CTILDE + L * Z_BYTES + OMEGA + K;

#define MLDSA_CAT2(mode, name) MLDSA##mode##name
#define MLDSA_CAT(mode, name) MLDSA_CAT2(mode, name)
#define MLDSA_FN(name) MLDSA_CAT(MLDSA_MODE, name)

static_assert(PUBLICKEY_BYTES == MLDSA_FN(_PUBLICKEY_BYTES), "public key size");
static_assert(SECRETKEY_BYTES == MLDSA_FN(_SECRETKEY_BYTES), "secret key size");
static_assert(SIG_BYTES == MLDSA_FN(_SIG_BYTES), "signature size");
static_assert(SEED_BYTES == MLDSA_FN(_SEED_BYTES) && RND_BYTES == MLDSA_FN(_RND_BYTES), "seed size");

typedef uint32_t Poly[256];

/** Zero memory in a way the compiler keeps. */
void* (*const volatile wipe)(void*, int, size_t) = memset;

/** [0, 2q) to [0, q) without a branch. */
inline uint32_t Reduce(uint32_t t)
{
    t -= Q;
    return t + (Q & (0 - (t >> 31)));
}

inline uint32_t AddQ(uint32_t a, uint32_t b) { return Reduce(a + b); }
inline uint32_t SubQ(uint32_t a, uint32_t b) { return Reduce(a + Q - b); }
uint32_t MulQ(uint32_t a, uint32_t b) { return (uint32_t)(((uint64_t)a * b) % Q); }

/** a b 2^-32 mod q in [0, 2q), for a b < 2^32 q. */
inline uint32_t MontMulLazy(uint32_t a, uint32_t b)
{
    const uint32_t NEG_QINV = 4236238847u; // -q^-1 mod 2^32
    uint64_t t = (uint64_t)a * b;
    return (uint32_t)((t + (uint64_t)((uint32_t)t * NEG_QINV) * Q) >> 32);
}

/** The same in [0, q). */
inline uint32_t MontMul(uint32_t a, uint32_t b) { return Reduce(MontMulLazy(a, b)); }

/** z[m] = 1753^BitRev8(m) 2^32 mod q; scale = 2^64 / 256 mod q. */
struct Zetas {
    uint32_t z[256];
    uint32_t scale;
    Zetas()
    {
        for (unsigned int m = 0; m < 256; m++) {
            unsigned int rev = 0;
            for (int b = 0; b < 8; b++)
                rev |= ((m >> b) & 1) << (7 - b);
            uint32_t r = 1, base = 1753;
            for (; rev; rev >>= 1) {
                if (rev & 1) r = MulQ(r, base);
                base = MulQ(base, base);
            }
            z[m] = (uint32_t)(((uint64_t)r << 32) % Q);
        }
        const uint32_t r2 = MulQ((uint32_t)(((uint64_t)1 << 32) % Q), (uint32_t)(((uint64_t)1 << 32) % Q));
        scale = MulQ(r2, 8347681); // 8347681 = 256^-1 mod q
    }
};

const Zetas& GetZetas()
{
    static const Zetas zetas;
    return zetas;
}

/** Algorithm 41. Input below q, output below 17q: each level adds at most 2q. */
void NTT(Poly w)
{
    const uint32_t* zetas = GetZetas().z;
    unsigned int m = 0;
    for (unsigned int len = 128; len >= 1; len >>= 1) {
        for (unsigned int start = 0; start < 256; start += 2 * len) {
            uint32_t z = zetas[++m];
            for (unsigned int j = start; j < start + len; j++) {
                uint32_t t = MontMulLazy(z, w[j + len]);
                w[j + len] = w[j] + 2 * Q - t;
                w[j] = w[j] + t;
            }
        }
    }
}

/**
 * Algorithm 42, with the result also multiplied by 2^32. Input below 2q,
 * output below q. Entering a level the coefficients are below bound, which
 * doubles per level and ends at 512q < 2^32.
 */
void InvNTT(Poly w)
{
    const uint32_t* zetas = GetZetas().z;
    unsigned int m = 256;
    uint32_t bound = 2 * Q;
    for (unsigned int len = 1; len < 256; len <<= 1, bound <<= 1) {
        for (unsigned int start = 0; start < 256; start += 2 * len) {
            uint32_t z = Q - zetas[--m];
            for (unsigned int j = start; j < start + len; j++) {
                uint32_t t = w[j];
                w[j] = t + w[j + len];
                w[j + len] = MontMulLazy(z, t + bound - w[j + len]);
            }
        }
    }
    for (unsigned int j = 0; j < 256; j++)
        w[j] = MontMul(GetZetas().scale, w[j]);
}

/** acc += a b 2^-32, coefficient by coefficient in the NTT domain. Needs a b < 2^32 q, which 17q each satisfies. */
void MulAdd(Poly acc, const Poly a, const Poly b)
{
    for (unsigned int j = 0; j < 256; j++)
        acc[j] = AddQ(acc[j], MontMul(a[j], b[j]));
}

/** Coefficient i of a packing with c bits per coefficient, c <= 24. */
uint32_t Bits(const unsigned char* v, unsigned int i, unsigned int c)
{
    unsigned int bit = i * c;
    uint32_t x = 0;
    for (unsigned int b = 0; b < 4 && b * 8 < (bit % 8) + c; b++)
        x |= (uint32_t)v[bit / 8 + b] << (8 * b);
    return (x >> (bit % 8)) & ((1u << c) - 1);
}

/** Write 256 values below 2^c at c bits each, c <= 24. */
void Pack(unsigned char* out, const Poly v, unsigned int c)
{
    uint64_t acc = 0;
    unsigned int bits = 0;
    for (unsigned int i = 0; i < 256; i++) {
        acc |= (uint64_t)v[i] << bits;
        for (bits += c; bits >= 8; bits -= 8, acc >>= 8)
            *out++ = (unsigned char)acc;
    }
}

/** BitPack(w, a, b) stores b - w; BitUnpack inverts it. Both are r -> b - r mod q. */
void PackSigned(unsigned char* out, const Poly w, uint32_t b, unsigned int c)
{
    Poly v;
    for (unsigned int i = 0; i < 256; i++)
        v[i] = SubQ(b, w[i]);
    Pack(out, v, c);
    wipe(v, 0, sizeof(v));
}

void UnpackSigned(Poly w, const unsigned char* in, uint32_t b, unsigned int c)
{
    for (unsigned int i = 0; i < 256; i++)
        w[i] = SubQ(b, Bits(in, i, c));
}

/** Algorithm 30. */
void RejNTTPoly(Poly a, const unsigned char rho[32], unsigned char s, unsigned char r)
{
    CShake g(CShake::SHAKE128_RATE);
    unsigned char idx[2] = {s, r};
    g.Absorb(rho, 32);
    g.Absorb(idx, 2);
    // One 168-byte block is 56 candidates.
    unsigned char block[168];
    for (unsigned int j = 0; j < 256;) {
        g.Squeeze(block, sizeof(block));
        for (unsigned int i = 0; i < sizeof(block) && j < 256; i += 3) {
            uint32_t z = ((uint32_t)(block[i + 2] & 127) << 16) | ((uint32_t)block[i + 1] << 8) | block[i];
            if (z < Q) a[j++] = z;
        }
    }
}

/** Algorithm 32. */
void ExpandA(Poly A[K][L], const unsigned char rho[32])
{
    for (unsigned int r = 0; r < K; r++)
        for (unsigned int s = 0; s < L; s++)
            RejNTTPoly(A[r][s], rho, (unsigned char)s, (unsigned char)r);
}

/** Algorithm 31: coefficients in [-2, 2]. Which nibbles are rejected is not secret. */
void RejBoundedPoly(Poly a, const unsigned char seed[64], unsigned int index)
{
    CShake h(CShake::SHAKE256_RATE);
    unsigned char idx[2] = {(unsigned char)index, (unsigned char)(index >> 8)};
    h.Absorb(seed, 64);
    h.Absorb(idx, 2);
    unsigned char block[136];
    for (unsigned int j = 0; j < 256;) {
        h.Squeeze(block, sizeof(block));
        for (unsigned int i = 0; i < 2 * sizeof(block) && j < 256; i++) {
            uint32_t b = (block[i / 2] >> (4 * (i & 1))) & 15;
            if (b < 15) a[j++] = SubQ(ETA, b - ((205 * b) >> 10) * 5); // 2 - (b mod 5)
        }
    }
    wipe(block, 0, sizeof(block));
}

/** Algorithm 29. */
void SampleInBall(Poly c, const unsigned char* seed)
{
    CShake h(CShake::SHAKE256_RATE);
    unsigned char signs[8];
    h.Absorb(seed, CTILDE);
    h.Squeeze(signs, 8);
    memset(c, 0, sizeof(Poly));
    for (unsigned int i = 256 - TAU; i < 256; i++) {
        unsigned char j;
        do {
            h.Squeeze(&j, 1);
        } while (j > i);
        unsigned int bit = i + TAU - 256;
        c[i] = c[j];
        c[j] = ((signs[bit / 8] >> (bit % 8)) & 1) ? Q - 1 : 1;
    }
}

/** Algorithm 21. */
bool HintBitUnpack(unsigned char h[K][256], const unsigned char* y)
{
    memset(h, 0, K * 256);
    unsigned int index = 0;
    for (unsigned int i = 0; i < K; i++) {
        if (y[OMEGA + i] < index || y[OMEGA + i] > OMEGA) return false;
        unsigned int first = index;
        while (index < y[OMEGA + i]) {
            if (index > first && y[index - 1] >= y[index]) return false;
            h[i][y[index]] = 1;
            index++;
        }
    }
    for (unsigned int i = index; i < OMEGA; i++)
        if (y[i] != 0) return false;
    return true;
}

/** Algorithm 36 without branches: r = r1 2 gamma2 + r0 with r0 in (-gamma2, gamma2]. */
inline uint32_t Decompose(uint32_t r, int32_t& r0)
{
    int32_t r1 = (int32_t)((r + 127) >> 7);
#if MLDSA_MODE == 44
    r1 = (r1 * 11275 + (1 << 23)) >> 24;
    r1 ^= (int32_t)(0 - ((uint32_t)(43 - r1) >> 31)) & r1; // 44 wraps to 0
#else
    r1 = (r1 * 1025 + (1 << 21)) >> 22;
    r1 &= 15; // 16 wraps to 0
#endif
    r0 = (int32_t)r - r1 * (int32_t)(2 * GAMMA2);
    r0 -= (int32_t)((0 - ((uint32_t)((int32_t)((Q - 1) / 2) - r0) >> 31)) & Q);
    return (uint32_t)r1;
}

/** Algorithm 40. */
uint32_t UseHint(unsigned char h, uint32_t r)
{
    const uint32_t m = (Q - 1) / (2 * GAMMA2);
    int32_t r0;
    uint32_t r1 = Decompose(r, r0);
    if (!h) return r1;
    return r0 > 0 ? (r1 + 1) % m : (r1 + m - 1) % m;
}

/** w1Encode for one polynomial. */
void PackW1(unsigned char out[W1_BYTES], const Poly w1) { Pack(out, w1, W1_BITS); }

/** True if some coefficient has absolute value >= bound. Only the verdict leaves. */
bool Exceeds(const Poly w, uint32_t bound)
{
    uint32_t over = 0;
    for (unsigned int j = 0; j < 256; j++) {
        const uint32_t neg = 0 - (((Q - 1) / 2 - w[j]) >> 31);
        const uint32_t mag = (w[j] & ~neg) | ((Q - w[j]) & neg);
        over |= (bound - 1 - mag) >> 31;
    }
    return over != 0;
}

/** mu = H(tr || 0 || |ctx| || ctx || M, 64) */
void MessageRepresentative(unsigned char mu[64], const unsigned char tr[64],
                           const unsigned char* msg, size_t msglen, const unsigned char* ctx, size_t ctxlen)
{
    CShake s(CShake::SHAKE256_RATE);
    unsigned char pre[2] = {0, (unsigned char)ctxlen};
    s.Absorb(tr, 64);
    s.Absorb(pre, 2);
    if (ctxlen) s.Absorb(ctx, ctxlen);
    if (msglen) s.Absorb(msg, msglen);
    s.Squeeze(mu, 64);
}

/** Everything in a signing call that depends on the secret key. */
struct SignState {
    Poly s1[L], s2[K], t0[K];
    Poly y[L], yhat[L], w[K], z[L], r[K], ct0[K], c;
    unsigned char rhopp[64], mask[Z_BYTES];
    ~SignState() { wipe(this, 0, sizeof(*this)); }
};
} // namespace

void MLDSA_FN(KeyGen)(const unsigned char seed[SEED_BYTES],
                   unsigned char pk[PUBLICKEY_BYTES],
                   unsigned char sk[SECRETKEY_BYTES])
{
    // (rho, rho', K) = H(seed || k || l, 128)
    unsigned char expanded[128];
    {
        CShake h(CShake::SHAKE256_RATE);
        const unsigned char dims[2] = {(unsigned char)K, (unsigned char)L};
        h.Absorb(seed, SEED_BYTES);
        h.Absorb(dims, 2);
        h.Squeeze(expanded, sizeof(expanded));
    }
    const unsigned char* rho = expanded;
    const unsigned char* rhop = expanded + 32;
    const unsigned char* key = expanded + 96;

    Poly s1[L], s1hat[L], s2[K];
    for (unsigned int r = 0; r < L; r++) {
        RejBoundedPoly(s1[r], rhop, r);
        memcpy(s1hat[r], s1[r], sizeof(Poly));
        NTT(s1hat[r]);
    }
    for (unsigned int r = 0; r < K; r++)
        RejBoundedPoly(s2[r], rhop, r + L);

    memcpy(pk, rho, 32);
    memcpy(sk, rho, 32);
    memcpy(sk + 32, key, 32);
    unsigned char* skS1 = sk + 128;
    unsigned char* skS2 = skS1 + L * S_BYTES;
    unsigned char* skT0 = skS2 + K * S_BYTES;
    for (unsigned int r = 0; r < L; r++)
        PackSigned(skS1 + r * S_BYTES, s1[r], ETA, 3);

    // t = A s1 + s2, split as t1 2^d + t0.
    for (unsigned int r = 0; r < K; r++) {
        Poly t, a, t1;
        memset(t, 0, sizeof(t));
        for (unsigned int s = 0; s < L; s++) {
            RejNTTPoly(a, rho, (unsigned char)s, (unsigned char)r);
            MulAdd(t, a, s1hat[s]);
        }
        InvNTT(t);
        for (unsigned int j = 0; j < 256; j++) {
            const uint32_t v = AddQ(t[j], s2[r][j]);
            t1[j] = (v + (1 << (D - 1)) - 1) >> D;
            // 2^(d-1) - t0, which is what BitPack stores.
            t[j] = (1 << (D - 1)) - (v - (t1[j] << D));
        }
        Pack(pk + 32 + r * T1_BYTES, t1, 10);
        Pack(skT0 + r * T0_BYTES, t, D);
        PackSigned(skS2 + r * S_BYTES, s2[r], ETA, 3);
        wipe(t, 0, sizeof(t));
    }

    CShake h(CShake::SHAKE256_RATE);
    h.Absorb(pk, PUBLICKEY_BYTES);
    h.Squeeze(sk + 64, 64);

    wipe(expanded, 0, sizeof(expanded));
    wipe(s1, 0, sizeof(s1));
    wipe(s1hat, 0, sizeof(s1hat));
    wipe(s2, 0, sizeof(s2));
}

bool MLDSA_FN(Sign)(const unsigned char sk[SECRETKEY_BYTES],
                 const unsigned char* msg, size_t msglen,
                 const unsigned char* ctx, size_t ctxlen,
                 const unsigned char rnd[RND_BYTES],
                 unsigned char sig[SIG_BYTES])
{
    if (ctxlen > 255) return false;
    const unsigned char* rho = sk;
    const unsigned char* key = sk + 32;
    const unsigned char* tr = sk + 64;
    const unsigned char* skS1 = sk + 128;
    const unsigned char* skS2 = skS1 + L * S_BYTES;
    const unsigned char* skT0 = skS2 + K * S_BYTES;

    SignState st;
    for (unsigned int r = 0; r < L; r++) {
        UnpackSigned(st.s1[r], skS1 + r * S_BYTES, ETA, 3);
        NTT(st.s1[r]);
    }
    for (unsigned int r = 0; r < K; r++) {
        UnpackSigned(st.s2[r], skS2 + r * S_BYTES, ETA, 3);
        NTT(st.s2[r]);
        UnpackSigned(st.t0[r], skT0 + r * T0_BYTES, 1 << (D - 1), D);
        NTT(st.t0[r]);
    }

    Poly A[K][L];
    ExpandA(A, rho);

    unsigned char mu[64];
    MessageRepresentative(mu, tr, msg, msglen, ctx, ctxlen);
    {
        CShake h(CShake::SHAKE256_RATE);
        h.Absorb(key, 32);
        h.Absorb(rnd, RND_BYTES);
        h.Absorb(mu, 64);
        h.Squeeze(st.rhopp, 64);
    }

    unsigned char hint[K][256];
    for (unsigned int kappa = 0;; kappa += L) {
        // y = ExpandMask(rho'', kappa)
        for (unsigned int r = 0; r < L; r++) {
            CShake h(CShake::SHAKE256_RATE);
            const unsigned char idx[2] = {(unsigned char)(kappa + r), (unsigned char)((kappa + r) >> 8)};
            h.Absorb(st.rhopp, 64);
            h.Absorb(idx, 2);
            h.Squeeze(st.mask, Z_BYTES);
            UnpackSigned(st.y[r], st.mask, GAMMA1, Z_BITS);
            memcpy(st.yhat[r], st.y[r], sizeof(Poly));
            NTT(st.yhat[r]);
        }

        // w = A y, and c~ = H(mu || w1Encode(HighBits(w)))
        CShake hc(CShake::SHAKE256_RATE);
        hc.Absorb(mu, 64);
        for (unsigned int r = 0; r < K; r++) {
            memset(st.w[r], 0, sizeof(Poly));
            for (unsigned int s = 0; s < L; s++)
                MulAdd(st.w[r], A[r][s], st.yhat[s]);
            InvNTT(st.w[r]);
            Poly w1;
            unsigned char enc[W1_BYTES];
            for (unsigned int j = 0; j < 256; j++) {
                int32_t r0;
                w1[j] = Decompose(st.w[r][j], r0);
            }
            PackW1(enc, w1);
            hc.Absorb(enc, sizeof(enc));
            wipe(w1, 0, sizeof(w1));
            wipe(enc, 0, sizeof(enc));
        }
        hc.Squeeze(sig, CTILDE);
        SampleInBall(st.c, sig);
        NTT(st.c);

        // z = y + c s1
        bool reject = false;
        for (unsigned int r = 0; r < L; r++) {
            memset(st.z[r], 0, sizeof(Poly));
            MulAdd(st.z[r], st.c, st.s1[r]);
            InvNTT(st.z[r]);
            for (unsigned int j = 0; j < 256; j++)
                st.z[r][j] = AddQ(st.z[r][j], st.y[r][j]);
            reject |= Exceeds(st.z[r], GAMMA1 - BETA);
        }
        if (reject) continue;

        // r = w - c s2, and its low bits must stay clear of the rounding boundary.
        for (unsigned int r = 0; r < K; r++) {
            Poly cs2, low;
            memset(cs2, 0, sizeof(cs2));
            MulAdd(cs2, st.c, st.s2[r]);
            InvNTT(cs2);
            for (unsigned int j = 0; j < 256; j++) {
                int32_t r0;
                st.r[r][j] = SubQ(st.w[r][j], cs2[j]);
                Decompose(st.r[r][j], r0);
                low[j] = (uint32_t)(r0 + (int32_t)(Q & (0 - ((uint32_t)r0 >> 31))));
            }
            reject |= Exceeds(low, GAMMA2 - BETA);
            wipe(cs2, 0, sizeof(cs2));
            wipe(low, 0, sizeof(low));
        }
        if (reject) continue;

        // h = MakeHint(-c t0, w - c s2 + c t0)
        unsigned int ones = 0;
        for (unsigned int r = 0; r < K; r++) {
            memset(st.ct0[r], 0, sizeof(Poly));
            MulAdd(st.ct0[r], st.c, st.t0[r]);
            InvNTT(st.ct0[r]);
            reject |= Exceeds(st.ct0[r], GAMMA2);
            for (unsigned int j = 0; j < 256; j++) {
                int32_t r0;
                const uint32_t with = Decompose(AddQ(st.r[r][j], st.ct0[r][j]), r0);
                const uint32_t without = Decompose(st.r[r][j], r0);
                hint[r][j] = with != without;
                ones += hint[r][j];
            }
        }
        if (reject || ones > OMEGA) continue;
        break;
    }

    // sigEncode(c~, z, h)
    for (unsigned int r = 0; r < L; r++)
        PackSigned(sig + CTILDE + r * Z_BYTES, st.z[r], GAMMA1, Z_BITS);
    unsigned char* y = sig + CTILDE + L * Z_BYTES;
    memset(y, 0, OMEGA + K);
    unsigned int index = 0;
    for (unsigned int r = 0; r < K; r++) {
        for (unsigned int j = 0; j < 256; j++)
            if (hint[r][j]) y[index++] = (unsigned char)j;
        y[OMEGA + r] = (unsigned char)index;
    }
    return true;
}

bool MLDSA_FN(Verify)(const unsigned char* pk, size_t pklen,
                   const unsigned char* msg, size_t msglen,
                   const unsigned char* ctx, size_t ctxlen,
                   const unsigned char* sig, size_t siglen)
{
    if (pklen != PUBLICKEY_BYTES || siglen != SIG_BYTES || ctxlen > 255)
        return false;

    // sigDecode: c~, z, h.
    Poly z[L];
    for (unsigned int i = 0; i < L; i++) {
        const unsigned char* x = sig + CTILDE + i * Z_BYTES;
        for (unsigned int j = 0; j < 256; j++) {
            uint32_t v = Bits(x, j, Z_BITS);
            // z = gamma1 - v. Reject unless |z| < gamma1 - beta.
            uint32_t mag = v > GAMMA1 ? v - GAMMA1 : GAMMA1 - v;
            if (mag >= GAMMA1 - BETA) return false;
            z[i][j] = v > GAMMA1 ? Q - mag : mag;
        }
    }
    unsigned char h[K][256];
    if (!HintBitUnpack(h, sig + CTILDE + L * Z_BYTES)) return false;

    unsigned char tr[64], mu[64];
    {
        CShake s(CShake::SHAKE256_RATE);
        s.Absorb(pk, pklen);
        s.Squeeze(tr, 64);
    }
    MessageRepresentative(mu, tr, msg, msglen, ctx, ctxlen);

    Poly c;
    SampleInBall(c, sig);
    NTT(c);
    for (unsigned int i = 0; i < L; i++)
        NTT(z[i]);

    // w1 = UseHint(h, A z - c t1 2^d), absorbed row by row. Products carry 2^-32 until InvNTT.
    CShake hc(CShake::SHAKE256_RATE);
    hc.Absorb(mu, 64);
    for (unsigned int r = 0; r < K; r++) {
        Poly w, t;
        memset(w, 0, sizeof(w));
        for (unsigned int s = 0; s < L; s++) {
            RejNTTPoly(t, pk, (unsigned char)s, (unsigned char)r);
            MulAdd(w, t, z[s]);
        }
        for (unsigned int j = 0; j < 256; j++)
            t[j] = Bits(pk + 32 + r * T1_BYTES, j, 10) << D;
        NTT(t);
        for (unsigned int j = 0; j < 256; j++)
            w[j] = SubQ(w[j], MontMul(c[j], t[j]));
        InvNTT(w);

        unsigned char enc[W1_BYTES];
        for (unsigned int j = 0; j < 256; j++)
            w[j] = UseHint(h[r][j], w[j]);
        PackW1(enc, w);
        hc.Absorb(enc, sizeof(enc));
    }

    unsigned char c2[CTILDE];
    hc.Squeeze(c2, CTILDE);
    unsigned char diff = 0;
    for (size_t i = 0; i < CTILDE; i++)
        diff |= c2[i] ^ sig[i];
    return diff == 0;
}
