// Copyright (c) 2017-2019 Falcon Project
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon512.h"

#include "crypto/falcon512_fft.h"
#include "crypto/falcon512_ntru.h"
#include "crypto/shake.h"

#include <stdint.h>
#include <string.h>

namespace
{
const uint32_t Q = 12289;
const unsigned int N = 512, LOGN = 9;
const size_t NONCE = 40;
const uint32_t BOUND = 34034726; // floor(beta^2)

/** [0, 2q) to [0, q) without a branch. */
inline uint32_t Reduce(uint32_t t)
{
    t -= Q;
    return t + (Q & (0 - (t >> 31)));
}

inline uint32_t AddQ(uint32_t a, uint32_t b) { return Reduce(a + b); }
inline uint32_t SubQ(uint32_t a, uint32_t b) { return Reduce(a + Q - b); }

/** Barrett reduction of a product below q^2 with floor(2^40 / q). */
inline uint32_t MulQ(uint32_t a, uint32_t b)
{
    const uint32_t x = a * b;
    return Reduce(x - (uint32_t)(((uint64_t)x * 89471204) >> 40) * Q);
}

uint32_t PowQ(uint32_t base, uint32_t e)
{
    uint32_t r = 1;
    for (; e; e >>= 1) {
        if (e & 1) r = MulQ(r, base);
        base = MulQ(base, base);
    }
    return r;
}

/** z[m] = psi^BitRev9(m) for a primitive 1024th root of unity psi; ninv = 512^-1. */
struct Roots {
    uint32_t z[N];
    uint32_t ninv;
    Roots()
    {
        uint32_t psi = 0;
        for (uint32_t g = 2; PowQ(psi, N) != Q - 1; g++)
            psi = PowQ(g, (Q - 1) / (2 * N));
        for (unsigned int m = 0; m < N; m++) {
            unsigned int rev = 0;
            for (unsigned int b = 0; b < LOGN; b++)
                rev |= ((m >> b) & 1) << (LOGN - 1 - b);
            z[m] = PowQ(psi, rev);
        }
        ninv = PowQ(N, Q - 2);
    }
};

const Roots& GetRoots()
{
    static const Roots roots;
    return roots;
}

/** Negacyclic NTT over Z_q[x]/(x^512 + 1). */
void NTT(uint32_t w[N])
{
    const uint32_t* z = GetRoots().z;
    unsigned int m = 0;
    for (unsigned int len = N / 2; len >= 1; len >>= 1) {
        for (unsigned int start = 0; start < N; start += 2 * len) {
            const uint32_t zeta = z[++m];
            for (unsigned int j = start; j < start + len; j++) {
                uint32_t t = MulQ(zeta, w[j + len]);
                w[j + len] = SubQ(w[j], t);
                w[j] = AddQ(w[j], t);
            }
        }
    }
}

void InvNTT(uint32_t w[N])
{
    const Roots& roots = GetRoots();
    unsigned int m = N;
    for (unsigned int len = 1; len < N; len <<= 1) {
        for (unsigned int start = 0; start < N; start += 2 * len) {
            const uint32_t zeta = Q - roots.z[--m];
            for (unsigned int j = start; j < start + len; j++) {
                uint32_t t = w[j];
                w[j] = AddQ(t, w[j + len]);
                w[j + len] = MulQ(zeta, SubQ(t, w[j + len]));
            }
        }
    }
    for (unsigned int j = 0; j < N; j++)
        w[j] = MulQ(roots.ninv, w[j]);
}

/** Big-endian bit reader that fails past the end. */
class BitReader
{
    const unsigned char* buf;
    size_t bits, pos;

public:
    BitReader(const unsigned char* bufIn, size_t len) : buf(bufIn), bits(len * 8), pos(0) {}
    bool Read(unsigned int n, uint32_t& out)
    {
        if (bits - pos < n) return false;
        out = 0;
        for (unsigned int i = 0; i < n; i++, pos++)
            out = (out << 1) | ((buf[pos / 8] >> (7 - pos % 8)) & 1);
        return true;
    }
    /** Bytes touched so far, or 0 if the last one has a set bit left unread. */
    size_t Finish() const
    {
        if (pos % 8 && (buf[pos / 8] & (0xff >> (pos % 8)))) return 0;
        return (pos + 7) / 8;
    }
};

/** Decompress s2 (specification algorithm 18). Returns the bytes used, or 0. */
size_t Decompress(uint32_t s2[N], uint32_t& norm, const unsigned char* in, size_t len)
{
    BitReader r(in, len);
    norm = 0;
    for (unsigned int i = 0; i < N; i++) {
        uint32_t head, bit;
        if (!r.Read(8, head)) return 0;
        uint32_t mag = head & 127;
        for (;;) {
            if (!r.Read(1, bit)) return 0;
            if (bit) break;
            mag += 128;
            if (mag > 2047) return 0;
        }
        const bool neg = (head & 128) != 0;
        if (neg && mag == 0) return 0; // -0 has one encoding
        s2[i] = neg ? Q - mag : mag;
        norm += mag * mag;
    }
    return r.Finish();
}

/** c = HashToPoint(nonce || msg) (algorithm 3). Not constant time: both are public. */
void HashToPoint(uint32_t c[N], const unsigned char* nonce, const unsigned char* msg, size_t msglen)
{
    CShake shake(CShake::SHAKE256_RATE);
    shake.Absorb(nonce, NONCE);
    if (msglen) shake.Absorb(msg, msglen);
    for (unsigned int i = 0; i < N;) {
        unsigned char b[2];
        shake.Squeeze(b, 2);
        const uint32_t t = ((uint32_t)b[0] << 8) | b[1];
        if (t < 5 * Q) c[i++] = t % Q;
    }
}
} // namespace

bool Falcon512Verify(const unsigned char* pk, size_t pklen,
                     const unsigned char* msg, size_t msglen,
                     const unsigned char* sig, size_t siglen)
{
    if (pklen != FALCON512_VERIFY_PUBLICKEY_BYTES || pk[0] != LOGN) return false;
    if (siglen <= 1 + NONCE || sig[0] != 0x30 + LOGN) return false;

    // h: 512 coefficients of 14 bits, each below q.
    uint32_t h[N];
    BitReader keyBits(pk + 1, pklen - 1);
    for (unsigned int i = 0; i < N; i++) {
        if (!keyBits.Read(14, h[i]) || h[i] >= Q) return false;
    }

    uint32_t s2[N], norm;
    const unsigned char* body = sig + 1 + NONCE;
    const size_t bodyLen = siglen - 1 - NONCE;
    size_t used = Decompress(s2, norm, body, bodyLen);
    if (used == 0) return false;
    if (used != bodyLen) {
        if (siglen != FALCON512_VERIFY_PADDED_SIG_BYTES) return false;
        for (; used < bodyLen; used++)
            if (body[used] != 0) return false;
    }

    uint32_t c[N];
    HashToPoint(c, sig + 1, msg, msglen);

    // s1 = c - s2 h, centred. Accept if |s1|^2 + |s2|^2 <= floor(beta^2).
    NTT(s2);
    NTT(h);
    for (unsigned int i = 0; i < N; i++)
        s2[i] = MulQ(s2[i], h[i]);
    InvNTT(s2);
    uint64_t total = norm;
    for (unsigned int i = 0; i < N; i++) {
        uint32_t s1 = SubQ(c[i], s2[i]);
        if (s1 > Q / 2) s1 = Q - s1;
        total += (uint64_t)s1 * s1;
    }
    return total <= BOUND;
}

namespace
{
/** Zero memory in a way the compiler keeps. */
void* (*const volatile wipe)(void*, int, size_t) = memset;

const Fpr INV_Q = 0x3f1554e39097a782ULL;          // 1 / 12289
const Fpr INV_SIGMA = 0x3f78b6c2de64c7caULL;      // 1 / 165.7366171829776
const Fpr SIGMA_MIN = 0x3ff47201bf1f7a75ULL;      // 1.2778336969128337
const Fpr INV_2SQRSIGMA0 = 0x3fc34f8bc183bbc2ULL; // 1 / (2 1.8205^2)
const Fpr LOG2 = 0x3fe62e42fefa39efULL;
const Fpr INV_LOG2 = 0x3ff71547652b82feULL;
const Fpr PTWO63 = 0x43e0000000000000ULL;

/**
 * ChaCha20 keyed with 56 bytes of SHAKE256 output: twelve key words and a
 * 64-bit counter that is XORed into the last two. Eight blocks are made at a
 * time and stored interleaved, word v of block u at byte 32 v + 4 u.
 */
class Prng
{
    unsigned char buf[512];
    size_t pos;
    uint32_t key[12];
    uint64_t counter;

    static inline void Quarter(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d)
    {
        a += b; d ^= a; d = (d << 16) | (d >> 16);
        c += d; b ^= c; b = (b << 12) | (b >> 20);
        a += b; d ^= a; d = (d << 8) | (d >> 24);
        c += d; b ^= c; b = (b << 7) | (b >> 25);
    }

    void Refill()
    {
        static const uint32_t SIGMA[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
        for (unsigned int u = 0; u < 8; u++, counter++) {
            uint32_t init[16], x[16];
            memcpy(init, SIGMA, sizeof(SIGMA));
            memcpy(init + 4, key, sizeof(key));
            init[14] ^= (uint32_t)counter;
            init[15] ^= (uint32_t)(counter >> 32);
            memcpy(x, init, sizeof(x));
            for (int round = 0; round < 10; round++) {
                Quarter(x[0], x[4], x[8], x[12]);
                Quarter(x[1], x[5], x[9], x[13]);
                Quarter(x[2], x[6], x[10], x[14]);
                Quarter(x[3], x[7], x[11], x[15]);
                Quarter(x[0], x[5], x[10], x[15]);
                Quarter(x[1], x[6], x[11], x[12]);
                Quarter(x[2], x[7], x[8], x[13]);
                Quarter(x[3], x[4], x[9], x[14]);
            }
            for (unsigned int v = 0; v < 16; v++) {
                const uint32_t w = x[v] + init[v];
                unsigned char* out = buf + 32 * v + 4 * u;
                out[0] = (unsigned char)w;
                out[1] = (unsigned char)(w >> 8);
                out[2] = (unsigned char)(w >> 16);
                out[3] = (unsigned char)(w >> 24);
            }
            wipe(init, 0, sizeof(init));
            wipe(x, 0, sizeof(x));
        }
        pos = 0;
    }

public:
    explicit Prng(CShake& src)
    {
        unsigned char seed[56];
        src.Squeeze(seed, sizeof(seed));
        uint32_t w[14];
        for (unsigned int i = 0; i < 14; i++) {
            w[i] = (uint32_t)seed[4 * i] | ((uint32_t)seed[4 * i + 1] << 8) |
                   ((uint32_t)seed[4 * i + 2] << 16) | ((uint32_t)seed[4 * i + 3] << 24);
        }
        memcpy(key, w, sizeof(key));
        counter = w[12] | ((uint64_t)w[13] << 32);
        wipe(seed, 0, sizeof(seed));
        wipe(w, 0, sizeof(w));
        Refill();
    }
    ~Prng() { wipe(this, 0, sizeof(*this)); }

    unsigned int U8()
    {
        const unsigned int v = buf[pos++];
        if (pos == sizeof(buf)) Refill();
        return v;
    }

    /** Little-endian. The last few bytes of a buffer are skipped if fewer than ten are left. */
    uint64_t U64()
    {
        if (pos >= sizeof(buf) - 9) Refill();
        uint64_t v = 0;
        for (int i = 7; i >= 0; i--) v = (v << 8) | buf[pos + i];
        pos += 8;
        return v;
    }
};

/**
 * Half-Gaussian of deviation 1.8205 (algorithm 12): how many entries of the
 * reverse cumulative table a 72-bit sample is below. Entries are three 24-bit
 * limbs, highest first.
 */
int BaseSampler(Prng& p)
{
    static const uint32_t RCDT[18][3] = {
        {10745844, 3068844, 3741698},
        {5559083, 1580863, 8248194},
        {2260429, 13669192, 2736639},
        {708981, 4421575, 10046180},
        {169348, 7122675, 4136815},
        {30538, 13063405, 7650655},
        {4132, 14505003, 7826148},
        {417, 16768101, 11363290},
        {31, 8444042, 8086568},
        {1, 12844466, 265321},
        {0, 1232676, 13644283},
        {0, 38047, 9111839},
        {0, 870, 6138264},
        {0, 14, 12545723},
        {0, 0, 3104126},
        {0, 0, 28824},
        {0, 0, 198},
        {0, 0, 1},
    };
    const uint64_t lo = p.U64();
    const uint32_t hi = p.U8();
    const uint32_t v0 = (uint32_t)lo & 0xffffff;
    const uint32_t v1 = (uint32_t)(lo >> 24) & 0xffffff;
    const uint32_t v2 = (uint32_t)(lo >> 48) | (hi << 16);
    int z = 0;
    for (unsigned int i = 0; i < 18; i++) {
        // The borrow out of v - RCDT[i].
        uint32_t borrow = (v0 - RCDT[i][2]) >> 31;
        borrow = (v1 - RCDT[i][1] - borrow) >> 31;
        borrow = (v2 - RCDT[i][0] - borrow) >> 31;
        z += (int)borrow;
    }
    return z;
}

/** floor(a b / 2^64) */
inline uint64_t MulHi(uint64_t a, uint64_t b)
{
#if defined(__SIZEOF_INT128__) && (defined(__x86_64__) || defined(__aarch64__))
    return (uint64_t)(((unsigned __int128)a * b) >> 64);
#else
    const uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;
    const uint64_t lo = a0 * b1 + ((a0 * b0) >> 32), mid = a1 * b0;
    return a1 * b1 + (lo >> 32) + (mid >> 32) + (((uint64_t)(uint32_t)lo + (uint32_t)mid) >> 32);
#endif
}

/** 2^63 ccs exp(-x) for x in [0, log 2), by a degree 12 polynomial in fixed point (algorithm 13). */
uint64_t ApproxExp(Fpr x, Fpr ccs)
{
    static const uint64_t C[13] = {
        0x00000004741183a3ULL, 0x00000036548cfc06ULL, 0x0000024fdcbf140aULL, 0x0000171d939de045ULL,
        0x0000d00cf58f6f84ULL, 0x000680681cf796e3ULL, 0x002d82d8305b0feaULL, 0x011111110e066fd0ULL,
        0x0555555555070f00ULL, 0x155555555581ff00ULL, 0x400000000002b400ULL, 0x7fffffffffff4800ULL,
        0x8000000000000000ULL,
    };
    const uint64_t z = (uint64_t)FprTrunc(FprMul(x, PTWO63)) << 1;
    uint64_t y = C[0];
    for (unsigned int i = 1; i < 13; i++) y = C[i] - MulHi(z, y);
    return MulHi((uint64_t)FprTrunc(FprMul(ccs, PTWO63)) << 1, y);
}

/** True with probability ccs exp(-x) for x >= 0 (algorithm 14). */
bool BerExp(Prng& p, Fpr x, Fpr ccs)
{
    // x = s log 2 + r, so exp(-x) = 2^-s exp(-r). s is capped at 63.
    const int s = (int)FprTrunc(FprMul(x, INV_LOG2));
    const Fpr r = FprSub(x, FprMul(FprOf(s), LOG2));
    uint32_t shift = (uint32_t)s;
    shift ^= (shift ^ 63) & (0 - ((63 - shift) >> 31));
    const uint64_t z = ((ApproxExp(r, ccs) << 1) - 1) >> shift;

    // Compare a 64-bit random number with z a byte at a time, highest first,
    // and stop at the first byte that differs.
    uint32_t w;
    int i = 64;
    do {
        i -= 8;
        w = p.U8() - ((uint32_t)(z >> i) & 0xff);
    } while (!w && i > 0);
    return (w >> 31) != 0;
}

/** An integer from the Gaussian of centre mu and deviation 1 / isigma (algorithm 15). */
int SamplerZ(Prng& p, Fpr mu, Fpr isigma)
{
    const int s = (int)FprFloor(mu);
    const Fpr r = FprSub(mu, FprOf(s));
    const Fpr dss = FprHalf(FprSqr(isigma));
    const Fpr ccs = FprMul(isigma, SIGMA_MIN);
    for (;;) {
        // A two-sided sample around r, kept with the ratio of the two densities.
        const int z0 = BaseSampler(p);
        const int b = (int)p.U8() & 1;
        const int z = b + ((b << 1) - 1) * z0;
        Fpr x = FprMul(FprSqr(FprSub(FprOf(z), r)), dss);
        x = FprSub(x, FprMul(FprOf(z0 * z0), INV_2SQRSIGMA0));
        if (BerExp(p, x, ccs)) return s + z;
    }
}

/**
 * Fast Fourier sampling (algorithm 11) for the Gram matrix
 * [[g00, g01], [adj(g01), g11]], taking the LDL tree apart as it goes. The
 * target (t0, t1) is replaced by the sample and the matrix is destroyed. All
 * of it is in FFT form. tmp is 6 n values.
 */
void Sample(Prng& p, Fpr* t0, Fpr* t1, Fpr* g00, Fpr* g01, Fpr* g11, unsigned int logn, Fpr* tmp)
{
    if (logn == 0) {
        const Fpr leaf = FprMul(FprSqrt(g00[0]), INV_SIGMA);
        t0[0] = FprOf(SamplerZ(p, t0[0], leaf));
        t1[0] = FprOf(SamplerZ(p, t1[0], leaf));
        return;
    }
    const size_t n = (size_t)1 << logn, hn = n >> 1, bytes = n * sizeof(Fpr);
    Fpr *l10 = tmp, *z = tmp + n, *merged = tmp + 2 * n, *rest = tmp + 3 * n;

    // G = L D adj(L) with D = diag(g00, d11). Split both diagonal entries:
    // each half-size Gram matrix is [[d_0, d_1], [adj(d_1), d_0]].
    FalconPolyLDL(g11, g01, g00, g01, g11, logn);
    memcpy(l10, g01, bytes);
    FalconPolySplit(merged, merged + hn, g00, logn);
    memcpy(g00, merged, bytes);
    FalconPolySplit(merged, merged + hn, g11, logn);
    memcpy(g11, merged, bytes);
    memcpy(g01, g00, bytes / 2);
    memcpy(g01 + hn, g11, bytes / 2);

    // z1 from t1 under d11.
    FalconPolySplit(z, z + hn, t1, logn);
    Sample(p, z, z + hn, g11, g11 + hn, g01 + hn, logn - 1, rest);
    FalconPolyMerge(merged, z, z + hn, logn);

    // t0 += (t1 - z1) l10, then z0 from that under d00.
    memcpy(z, t1, bytes);
    FalconPolySub(z, merged, logn);
    memcpy(t1, merged, bytes);
    FalconPolyMul(l10, z, logn);
    FalconPolyAdd(t0, l10, logn);
    FalconPolySplit(z, z + hn, t0, logn);
    Sample(p, z, z + hn, g00, g00 + hn, g01, logn - 1, rest);
    FalconPolyMerge(t0, z, z + hn, logn);
}

/** N signed values of the given width. bad is set if one is the unused most negative value. */
void DecodeSmall(int8_t out[N], BitReader& in, unsigned int width, uint32_t& bad)
{
    const uint32_t top = (uint32_t)1 << (width - 1);
    for (unsigned int i = 0; i < N; i++) {
        uint32_t w = 0;
        in.Read(width, w);
        bad |= ((w ^ top) - 1) >> 31;
        out[i] = (int8_t)((int32_t)(w ^ top) - (int32_t)top);
    }
}

/** A value in [-128, 127] modulo q. */
inline uint32_t FromSmall(int8_t x)
{
    const uint32_t w = (uint32_t)(int32_t)x;
    return w + (Q & (0 - (w >> 31)));
}

/** G = g F / f modulo q, which is G itself for a valid key. False if f has no inverse or G is out of range. */
bool SolveG(int8_t G[N], const int8_t f[N], const int8_t g[N], const int8_t F[N])
{
    uint32_t a[N], b[N], d[N], bad = 0;
    for (unsigned int i = 0; i < N; i++) {
        a[i] = FromSmall(g[i]);
        b[i] = FromSmall(F[i]);
        d[i] = FromSmall(f[i]);
    }
    NTT(a);
    NTT(b);
    NTT(d);
    for (unsigned int i = 0; i < N; i++) {
        bad |= (d[i] - 1) >> 31;
        a[i] = MulQ(MulQ(a[i], b[i]), PowQ(d[i], Q - 2));
    }
    InvNTT(a);
    for (unsigned int i = 0; i < N; i++) {
        // Centre on zero, then require [-127, 127].
        const int32_t c = (int32_t)a[i] - (int32_t)(Q & (0 - ((Q / 2 - a[i]) >> 31)));
        bad |= ((uint32_t)(c + 127) | (uint32_t)(127 - c)) >> 31;
        G[i] = (int8_t)c;
    }
    wipe(a, 0, sizeof(a));
    wipe(b, 0, sizeof(b));
    wipe(d, 0, sizeof(d));
    return bad == 0;
}

/** Compress s2 (algorithm 17). Returns the bytes written, or 0 if it does not fit. */
size_t Compress(unsigned char* out, size_t max, const int16_t s2[N])
{
    uint32_t acc = 0;
    unsigned int bits = 0;
    size_t len = 0;
    for (unsigned int i = 0; i < N; i++) {
        const int v = s2[i];
        const unsigned int mag = (unsigned int)(v < 0 ? -v : v);
        if (mag > 2047) return 0;
        // Sign, low seven bits, then the rest in unary.
        acc = (acc << 8) | (v < 0 ? 128 : 0) | (mag & 127);
        acc = (acc << ((mag >> 7) + 1)) | 1;
        bits += 9 + (mag >> 7);
        while (bits >= 8) {
            if (len == max) return 0;
            bits -= 8;
            out[len++] = (unsigned char)(acc >> bits);
        }
    }
    if (bits > 0) {
        if (len == max) return 0;
        out[len++] = (unsigned char)(acc << (8 - bits));
    }
    return len;
}

struct SignState {
    int8_t f[N], g[N], F[N], G[N];
    // The basis [[g, -f], [G, -F]], its Gram matrix, the target and scratch.
    Fpr b00[N], b01[N], b10[N], b11[N];
    Fpr g00[N], g01[N], g11[N];
    Fpr t0[N], t1[N];
    Fpr tmp[6 * N];
    uint32_t c[N];
    int16_t s2[N];
    ~SignState() { wipe(this, 0, sizeof(*this)); }
};

/**
 * HashToPoint for a message that may be secret: N + 205 samples are drawn
 * whatever their values, and the ones below 5q are moved to the front by
 * conditional swaps over distances 1, 2, 4, ... Fewer than N of them being
 * valid has probability below 2^-256.
 */
void HashToPointCT(uint32_t c[N], const unsigned char* nonce, const unsigned char* msg, size_t msglen)
{
    const unsigned int OVER = 205, M = N + OVER;
    unsigned char raw[2 * (N + 205)];
    uint16_t t[N + 205];
    CShake shake(CShake::SHAKE256_RATE);
    shake.Absorb(nonce, NONCE);
    if (msglen) shake.Absorb(msg, msglen);
    shake.Squeeze(raw, sizeof(raw));
    for (unsigned int u = 0; u < M; u++) {
        const uint32_t w = ((uint32_t)raw[2 * u] << 8) | raw[2 * u + 1];
        uint32_t r = w - ((2 * Q) & (((w - 2 * Q) >> 31) - 1));
        r -= (2 * Q) & (((r - 2 * Q) >> 31) - 1);
        r -= Q & (((r - Q) >> 31) - 1);
        // Bit 15 marks a sample to drop.
        t[u] = (uint16_t)(r | (((w - 5 * Q) >> 31) - 1));
    }
    for (unsigned int p = 1; p <= OVER; p <<= 1) {
        // A valid sample that has j dropped ones before it moves down p if j has that bit.
        unsigned int valid = 0;
        for (unsigned int u = 0; u < M; u++) {
            const uint32_t sv = t[u];
            const unsigned int j = u - valid;
            uint32_t mk = (sv >> 15) - 1;
            valid -= mk;
            if (u < p) continue;
            const uint32_t dv = t[u - p];
            mk &= 0 - (((j & p) + 0x1ff) >> 9);
            t[u] = (uint16_t)(sv ^ (mk & (sv ^ dv)));
            t[u - p] = (uint16_t)(dv ^ (mk & (sv ^ dv)));
        }
    }
    for (unsigned int i = 0; i < N; i++) c[i] = t[i];
    wipe(raw, 0, sizeof(raw));
    wipe(t, 0, sizeof(t));
}
} // namespace

bool Falcon512Sign(const unsigned char* sk,
                   const unsigned char* msg, size_t msglen,
                   const unsigned char* nonce, const unsigned char* seed,
                   unsigned char* sig, size_t* siglen)
{
    if (sk[0] != 0x50 + LOGN) return false;
    SignState s;
    uint32_t bad = 0;
    BitReader key(sk + 1, FALCON512_SIGN_SECRETKEY_BYTES - 1);
    DecodeSmall(s.f, key, 6, bad);
    DecodeSmall(s.g, key, 6, bad);
    DecodeSmall(s.F, key, 8, bad);
    if (bad) return false;
    if (!SolveG(s.G, s.f, s.g, s.F)) return false;

    HashToPointCT(s.c, nonce, msg, msglen);

    for (unsigned int i = 0; i < N; i++) {
        s.b00[i] = FprOf(s.g[i]);
        s.b01[i] = FprOf(s.f[i]);
        s.b10[i] = FprOf(s.G[i]);
        s.b11[i] = FprOf(s.F[i]);
    }
    FalconFFT(s.b00, LOGN);
    FalconFFT(s.b01, LOGN);
    FalconFFT(s.b10, LOGN);
    FalconFFT(s.b11, LOGN);
    FalconPolyNeg(s.b01, LOGN);
    FalconPolyNeg(s.b11, LOGN);

    CShake rng(CShake::SHAKE256_RATE);
    rng.Absorb(seed, FALCON512_SIGN_SEED_BYTES);
    const size_t bytes = N * sizeof(Fpr);
    for (;;) {
        Prng prng(rng);

        // Gram matrix B adj(B).
        memcpy(s.g00, s.b00, bytes);
        FalconPolyMulSelfAdj(s.g00, LOGN);
        memcpy(s.t0, s.b01, bytes);
        FalconPolyMulSelfAdj(s.t0, LOGN);
        FalconPolyAdd(s.g00, s.t0, LOGN);
        memcpy(s.g01, s.b01, bytes);
        FalconPolyMulAdj(s.g01, s.b11, LOGN);
        memcpy(s.t0, s.b00, bytes);
        FalconPolyMulAdj(s.t0, s.b10, LOGN);
        FalconPolyAdd(s.g01, s.t0, LOGN);
        memcpy(s.g11, s.b10, bytes);
        FalconPolyMulSelfAdj(s.g11, LOGN);
        memcpy(s.t0, s.b11, bytes);
        FalconPolyMulSelfAdj(s.t0, LOGN);
        FalconPolyAdd(s.g11, s.t0, LOGN);

        // Target (c, 0) B^-1 = (-c F, c f) / q.
        for (unsigned int i = 0; i < N; i++) s.t0[i] = FprOf(s.c[i]);
        FalconFFT(s.t0, LOGN);
        memcpy(s.t1, s.t0, bytes);
        FalconPolyMul(s.t1, s.b01, LOGN);
        FalconPolyMulConst(s.t1, FprNeg(INV_Q), LOGN);
        FalconPolyMul(s.t0, s.b11, LOGN);
        FalconPolyMulConst(s.t0, INV_Q, LOGN);

        Sample(prng, s.t0, s.t1, s.g00, s.g01, s.g11, LOGN, s.tmp);

        // (z0, z1) B, the lattice point near (c, 0): g00 and g01 are free now.
        Fpr *v0 = s.g00, *v1 = s.g01;
        memcpy(v0, s.t0, bytes);
        memcpy(v1, s.t1, bytes);
        FalconPolyMul(v0, s.b00, LOGN);
        FalconPolyMul(v1, s.b10, LOGN);
        FalconPolyAdd(v0, v1, LOGN);
        memcpy(v1, s.t0, bytes);
        FalconPolyMul(v1, s.b01, LOGN);
        FalconPolyMul(s.t1, s.b11, LOGN);
        FalconPolyAdd(s.t1, v1, LOGN);
        FalconInvFFT(v0, LOGN);
        FalconInvFFT(s.t1, LOGN);

        // s1 = c - v0 and s2 = -v1. A sum that reaches 2^31 on the way is over the bound.
        uint32_t norm = 0, high = 0;
        for (unsigned int i = 0; i < N; i++) {
            const int32_t z = (int32_t)s.c[i] - (int32_t)FprRint(v0[i]);
            norm += (uint32_t)z * (uint32_t)z;
            high |= norm;
        }
        for (unsigned int i = 0; i < N; i++) {
            s.s2[i] = (int16_t)-FprRint(s.t1[i]);
            const int32_t z = s.s2[i];
            norm += (uint32_t)z * (uint32_t)z;
            high |= norm;
        }
        const bool fShort = ((high >> 31) == 0) & (norm <= BOUND);
        if (fShort) break;
    }

    sig[0] = 0x30 + LOGN;
    memcpy(sig + 1, nonce, NONCE);
    const size_t len = Compress(sig + 1 + NONCE, FALCON512_SIGN_MAX_SIG_BYTES - 1 - NONCE, s.s2);
    if (len == 0) return false;
    *siglen = 1 + NONCE + len;
    return true;
}

namespace
{
const Fpr FPR_Q = 0x40c8008000000000ULL;     // 12289
const Fpr BNORM_MAX = 0x40d06d9a5fd8adacULL; // 16822.4121 = (1.17 sqrt(q))^2

uint64_t Next63(CShake& rng, uint32_t* top)
{
    unsigned char b[8];
    rng.Squeeze(b, 8);
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | b[i];
    if (top) *top = (uint32_t)(v >> 63);
    return v & ~((uint64_t)1 << 63);
}

/**
 * A coefficient of f or g: the sum of two samples of deviation
 * 1.17 sqrt(q / 2048), each read off a cumulative table with 126 bits. The
 * first 63 bits decide whether the sample is zero and the second 63 which
 * nonzero magnitude it has.
 */
int SmallGauss(CShake& rng)
{
    static const uint64_t TABLE[27] = {
        1283868770400643928ULL, 6416574995475331444ULL, 4078260278032692663ULL,
        2353523259288686585ULL, 1227179971273316331ULL, 575931623374121527ULL,
        242543240509105209ULL, 91437049221049666ULL, 30799446349977173ULL,
        9255276791179340ULL, 2478152334826140ULL, 590642893610164ULL,
        125206034929641ULL, 23590435911403ULL, 3948334035941ULL,
        586753615614ULL, 77391054539ULL, 9056793210ULL,
        940121950ULL, 86539696ULL, 7062824ULL,
        510971ULL, 32764ULL, 1862ULL,
        94ULL, 4ULL, 0ULL,
    };
    int sum = 0;
    for (int draw = 0; draw < 2; draw++) {
        uint32_t neg;
        uint64_t r = Next63(rng, &neg);
        uint32_t found = (uint32_t)((r - TABLE[0]) >> 63);
        r = Next63(rng, NULL);
        uint32_t v = 0;
        for (uint32_t k = 1; k < 27; k++) {
            const uint32_t reached = (uint32_t)((r - TABLE[k]) >> 63) ^ 1;
            v |= k & (0 - (reached & (found ^ 1)));
            found |= reached;
        }
        sum += (int32_t)((v ^ (0 - neg)) + neg);
    }
    return sum;
}

/** N coefficients whose sum is odd: the last is drawn again until it is. */
void SmallPoly(CShake& rng, int8_t p[N])
{
    unsigned int parity = 0;
    for (unsigned int i = 0; i < N; i++) {
        int v;
        do {
            v = SmallGauss(rng);
        } while (v < -127 || v > 127 || (i == N - 1 && ((parity ^ (unsigned int)v) & 1) == 0));
        parity ^= (unsigned int)v & 1;
        p[i] = (int8_t)v;
    }
}

/**
 * Draw f and g until they fit in six bits, are short, have a short
 * Gram-Schmidt dual (q adj(g), -q adj(f)) / (f adj(f) + g adj(g)), and f is
 * invertible modulo q. h = g / f.
 */
void DrawFG(CShake& rng, int8_t f[N], int8_t g[N], uint32_t h[N])
{
    struct Scratch {
        Fpr a[N], b[N], inv[N];
        uint32_t d[N];
        ~Scratch() { wipe(this, 0, sizeof(*this)); }
    } t;
    for (;;) {
        SmallPoly(rng, f);
        SmallPoly(rng, g);

        uint32_t wide = 0, norm = 0;
        for (unsigned int i = 0; i < N; i++) {
            wide |= ((uint32_t)(f[i] + 31) | (uint32_t)(31 - f[i]) | (uint32_t)(g[i] + 31) | (uint32_t)(31 - g[i])) >> 31;
            norm += (uint32_t)(f[i] * f[i]) + (uint32_t)(g[i] * g[i]);
        }
        if (wide | (norm >= 16823)) continue;

        for (unsigned int i = 0; i < N; i++) {
            t.a[i] = FprOf(f[i]);
            t.b[i] = FprOf(g[i]);
        }
        FalconFFT(t.a, LOGN);
        FalconFFT(t.b, LOGN);
        FalconPolyInvNorm2(t.inv, t.a, t.b, LOGN);
        FalconPolyAdj(t.a, LOGN);
        FalconPolyAdj(t.b, LOGN);
        FalconPolyMulConst(t.a, FPR_Q, LOGN);
        FalconPolyMulConst(t.b, FPR_Q, LOGN);
        FalconPolyMulReal(t.a, t.inv, LOGN);
        FalconPolyMulReal(t.b, t.inv, LOGN);
        FalconInvFFT(t.a, LOGN);
        FalconInvFFT(t.b, LOGN);
        Fpr bnorm = 0;
        for (unsigned int i = 0; i < N; i++) {
            bnorm = FprAdd(bnorm, FprSqr(t.a[i]));
            bnorm = FprAdd(bnorm, FprSqr(t.b[i]));
        }
        if (!FprLt(bnorm, BNORM_MAX)) continue;

        uint32_t zero = 0;
        for (unsigned int i = 0; i < N; i++) {
            t.d[i] = FromSmall(f[i]);
            h[i] = FromSmall(g[i]);
        }
        NTT(t.d);
        NTT(h);
        for (unsigned int i = 0; i < N; i++) {
            zero |= (t.d[i] - 1) >> 31;
            h[i] = MulQ(h[i], PowQ(t.d[i], Q - 2));
        }
        if (zero) continue;
        InvNTT(h);
        return;
    }
}
} // namespace

void Falcon512KeyGen(const unsigned char* seed, unsigned char* pk, unsigned char* sk)
{
    struct Scratch {
        int8_t f[N], g[N], F[N], G[N];
        uint32_t h[N];
        ~Scratch() { wipe(this, 0, sizeof(*this)); }
    } t;
    CShake rng(CShake::SHAKE256_RATE);
    rng.Absorb(seed, FALCON512_SIGN_SEED_BYTES);
    do {
        DrawFG(rng, t.f, t.g, t.h);
    } while (!Falcon512SolveNTRU(t.F, t.G, t.f, t.g));

    // sk: f and g in six bits each, F in eight. pk: h in fourteen.
    unsigned char* out = sk;
    *out++ = 0x59;
    uint32_t acc = 0;
    int bits = 0;
    for (unsigned int i = 0; i < 2 * N; i++) {
        acc = (acc << 6) | ((uint32_t)(i < N ? t.f[i] : t.g[i - N]) & 63);
        for (bits += 6; bits >= 8; bits -= 8) *out++ = (unsigned char)(acc >> (bits - 8));
    }
    for (unsigned int i = 0; i < N; i++) *out++ = (unsigned char)t.F[i];
    out = pk;
    *out++ = 0x09;
    acc = 0;
    bits = 0;
    for (unsigned int i = 0; i < N; i++) {
        acc = (acc << 14) | t.h[i];
        for (bits += 14; bits >= 8; bits -= 8) *out++ = (unsigned char)(acc >> (bits - 8));
    }
    wipe(&acc, 0, sizeof(acc));
}

void Falcon512SamplerZDraws(const unsigned char* seed, size_t seedlen, uint64_t mu, uint64_t isigma, int* out, size_t count)
{
    CShake rng(CShake::SHAKE256_RATE);
    rng.Absorb(seed, seedlen);
    Prng p(rng);
    for (size_t i = 0; i < count; i++) out[i] = SamplerZ(p, mu, isigma);
}

void Falcon512SmallGaussDraws(const unsigned char* seed, size_t seedlen, int* out, size_t count)
{
    CShake rng(CShake::SHAKE256_RATE);
    rng.Absorb(seed, seedlen);
    for (size_t i = 0; i < count; i++) out[i] = SmallGauss(rng);
}
