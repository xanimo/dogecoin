// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/raccoong_sign.h"

#include "crypto/shake.h"
#include "support/cleanse.h"

#include <stdint.h>
#include <string.h>

#include <vector>

extern "C" {
#include "crypto/ctgauss/ctgauss.c"
}

namespace
{
typedef uint64_t u64;
typedef int64_t i64;

const int N = 256, K = 5, L = 4;
const u64 Q = 531628033;
const int QBITS = 29;
const u64 PSI = 518790652, IPSI = 326088315, NINV = 529551361;
const int NU_T = 16, NU_W = 19, TAU = 39;
const int SEEDLEN = 32;
const u64 QT = 8112, QW = 1014;
const int QTBITS = 13;
const u64 B2SQ = 8165702557732729ULL;
const int ZK = 20, HK = 1;
const u64 ZMAX = 15, HMAX = 31;
// log2 of the variance of a key's secret and of a mask
const unsigned int LGS2T = 12, LGS2W = 41;

// ---- arithmetic mod Q without branches or division

// all ones if x < 0
inline u64 Neg(i64 x) { return (u64)(x >> 63); }
// x - m if x >= m, for x < 2^63
inline u64 CSub(u64 x, u64 m)
{
    const u64 t = x - m;
    return t + (m & Neg((i64)t));
}
// u mod Q for u < 2^62. The quotient estimate is at most 11 short.
const u64 BM = (1ULL << 61) / Q;
inline u64 Barrett(u64 u)
{
    u64 r = u - (((u >> 32) * BM) >> 29) * Q;
    r = CSub(r, 8 * Q);
    r = CSub(r, 4 * Q);
    r = CSub(r, 2 * Q);
    return CSub(r, Q);
}
inline u64 MulMod(u64 a, u64 b) { return Barrett(a * b); }
// x mod Q for |x| < 2^61
inline u64 Red(i64 x) { return Barrett((u64)(x + (i64)(Q << 32))); }
inline u64 AddMod(u64 a, u64 b) { return CSub(a + b, Q); }
inline u64 SubMod(u64 a, u64 b)
{
    const u64 t = a - b;
    return t + (Q & Neg((i64)t));
}
// x in [0, m) to (-m/2, m/2], m odd
inline i64 Centre(u64 x, u64 m) { return (i64)x - (i64)(m & Neg((i64)((m - 1) / 2 - x))); }
// ((x + 2^(nu-1)) >> nu) mod qn, for x < Q
inline u64 Rsh(u64 x, int nu, u64 qn) { return CSub((x + (1ULL << (nu - 1))) >> nu, qn); }
// 1 if a < b
inline u64 Lt(u64 a, u64 b) { return ((~a & b) | ((~a | b) & (a - b))) >> 63; }

u64 PowM(u64 b, u64 e)
{
    u64 r = 1;
    for (b %= Q; e; e >>= 1, b = b * b % Q)
        if (e & 1) r = r * b % Q;
    return r;
}

// public constants
struct Tables {
    u64 tw[N], itw[N], zf[N], zi[N];
    int br[N];

    Tables()
    {
        const u64 w = PSI * PSI % Q, iw = IPSI * IPSI % Q;
        for (int i = 0; i < N; i++) {
            tw[i] = PowM(PSI, i);
            itw[i] = PowM(IPSI, i) * NINV % Q;
            int r = 0;
            for (int b = 0; (1 << b) < N; b++) r |= ((i >> b) & 1) << (7 - b);
            br[i] = r;
        }
        int o = 0;
        for (int len = 2; len <= N; len <<= 1) {
            const u64 wl = PowM(w, N / len), iwl = PowM(iw, N / len);
            u64 x = 1, y = 1;
            for (int k = 0; k < len / 2; k++, o++) {
                zf[o] = x;
                zi[o] = y;
                x = x * wl % Q;
                y = y * iwl % Q;
            }
        }
    }
};

const Tables& GetTables()
{
    static const Tables tables;
    return tables;
}

void FFT(const Tables& t, u64* a, const u64* z)
{
    for (int i = 0; i < N; i++)
        if (i < t.br[i]) { const u64 x = a[i]; a[i] = a[t.br[i]]; a[t.br[i]] = x; }
    int o = 0;
    for (int len = 2; len <= N; o += len / 2, len <<= 1)
        for (int i = 0; i < N; i += len)
            for (int k = 0; k < len / 2; k++) {
                const u64 u = a[i + k], v = MulMod(a[i + k + len / 2], z[o + k]);
                a[i + k] = AddMod(u, v);
                a[i + k + len / 2] = SubMod(u, v);
            }
}

void NTT(const Tables& t, u64* a)
{
    for (int i = 0; i < N; i++) a[i] = MulMod(a[i], t.tw[i]);
    FFT(t, a, t.zf);
}

void InvNTT(const Tables& t, u64* a)
{
    FFT(t, a, t.zi);
    for (int i = 0; i < N; i++) a[i] = MulMod(a[i], t.itw[i]);
}

// Rounded gaussians of variance 2^lg, 32 bytes of the stream an attempt. Whether an attempt is
// accepted is not secret.
void Gauss(CShake& g, i64* out, unsigned int lg)
{
    for (int i = 0; i < N; i += 2) {
        for (;;) {
            unsigned char b[32];
            uint64_t a[4] = {0, 0, 0, 0};
            int64_t v[2];
            g.Squeeze(b, 32);
            for (int j = 0; j < 32; j++) a[j >> 3] |= (uint64_t)b[j] << (8 * (j & 7));
            const int ok = ctgauss_pair(a, a + 2, lg, v);
            memory_cleanse(b, sizeof(b));
            memory_cleanse(a, sizeof(a));
            if (!ok) continue;
            out[i] = v[0];
            out[i + 1] = v[1];
            memory_cleanse(v, sizeof(v));
            break;
        }
    }
}

struct Key {
    unsigned char seed[SEEDLEN], tr[32];
    u64 A[K][L][N]; // in the transform domain
    u64 t[K][N];
    i64 s[L][N];
};

// the secrets of one call, wiped when it returns
struct Work {
    Key k;
    i64 r[L][N], e2[K][N], z[L][N], h[K][N], c[N];
    u64 vh[L][N], W[K][N], S[L][N], C[N], T[N], X[K][N];
    ~Work() { memory_cleanse(this, sizeof(*this)); }
};

void ExpandA(const unsigned char* seed, int i, int j, u64* out)
{
    CShake h(CShake::SHAKE256_RATE);
    const unsigned char ij[2] = {(unsigned char)i, (unsigned char)j};
    h.Absorb(seed, SEEDLEN);
    h.Absorb(ij, 2);
    const u64 mask = (1ULL << QBITS) - 1;
    for (int n = 0; n < N;) {
        unsigned char b[4];
        h.Squeeze(b, 4);
        const u64 v = ((u64)b[0] | (u64)b[1] << 8 | (u64)b[2] << 16 | (u64)b[3] << 24) & mask;
        if (v < Q) out[n++] = v;
    }
}

// out = A v
void MulA(const Tables& t, Work& w, const i64 v[L][N], u64 out[K][N])
{
    for (int j = 0; j < L; j++) {
        for (int n = 0; n < N; n++) w.vh[j][n] = Red(v[j][n]);
        NTT(t, w.vh[j]);
    }
    for (int i = 0; i < K; i++) {
        for (int n = 0; n < N; n++) {
            u64 acc = 0;
            for (int j = 0; j < L; j++) acc += MulMod(w.k.A[i][j][n], w.vh[j][n]);
            out[i][n] = Barrett(acc);
        }
        InvNTT(t, out[i]);
    }
}

// t = A s + e for s and e from the stream of the key's seed
void KeyGen(const Tables& t, Work& w, const unsigned char* seed)
{
    Key& k = w.k;
    memcpy(k.seed, seed, SEEDLEN);
    for (int i = 0; i < K; i++)
        for (int j = 0; j < L; j++) ExpandA(k.seed, i, j, k.A[i][j]);
    CShake g(CShake::SHAKE256_RATE);
    const unsigned char d = 0;
    g.Absorb(seed + SEEDLEN, 32);
    g.Absorb(&d, 1);
    for (int j = 0; j < L; j++) Gauss(g, k.s[j], LGS2T);
    for (int i = 0; i < K; i++) Gauss(g, w.e2[i], LGS2T);
    memory_cleanse(&g, sizeof(g));
    MulA(t, w, k.s, k.t);
    for (int i = 0; i < K; i++)
        for (int n = 0; n < N; n++) k.t[i][n] = AddMod(k.t[i][n], Red(w.e2[i][n]));

    // the identifier is over the seed of A and the full t
    CShake h(CShake::SHAKE256_RATE);
    h.Absorb(k.seed, SEEDLEN);
    for (int i = 0; i < K; i++)
        for (int n = 0; n < N; n++) {
            const unsigned char b[4] = {(unsigned char)k.t[i][n], (unsigned char)(k.t[i][n] >> 8),
                                        (unsigned char)(k.t[i][n] >> 16), (unsigned char)(k.t[i][n] >> 24)};
            h.Absorb(b, 4);
        }
    h.Squeeze(k.tr, 32);
}

struct BitW {
    unsigned char* p;
    size_t pos;
    void Bit(unsigned b) { p[pos / 8] |= (unsigned char)(b << (pos % 8)); pos++; }
    void Bits(u64 v, int k) { for (int i = 0; i < k; i++) Bit((v >> i) & 1); }
};

void Challenge(const unsigned char* ch, i64* c)
{
    CShake h(CShake::SHAKE256_RATE);
    h.Absorb(ch, 32);
    unsigned char buf[8];
    h.Squeeze(buf, sizeof(buf));
    u64 signs = 0;
    for (size_t b = 0; b < sizeof(buf); b++) signs |= (u64)buf[b] << (8 * b);
    memset(c, 0, N * sizeof(i64));
    for (int i = N - TAU; i < N; i++) {
        unsigned char j;
        do {
            h.Squeeze(&j, 1);
        } while (j > i);
        c[i] = c[j];
        c[j] = (signs & 1) ? -1 : 1;
        signs >>= 1;
    }
}

// One coefficient's encoded bits, and whether its unary part is over the cap.
inline void Measure(i64 x, int k, u64 top, u64& bits, u64& over)
{
    const u64 m = Neg(x), a = ((u64)x ^ m) - m, hi = a >> k;
    bits += 2 + k + hi;
    over |= Neg((i64)(top - hi));
}

// z = c s + r and h = w - round(A z - c 2^nu_t t^). Nonzero if the attempt is rejected.
u64 Respond(const Tables& t, Work& w)
{
    const Key& k = w.k;
    for (int j = 0; j < L; j++) {
        for (int n = 0; n < N; n++) w.T[n] = MulMod(w.C[n], w.S[j][n]);
        InvNTT(t, w.T);
        for (int n = 0; n < N; n++) w.z[j][n] = Centre(w.T[n], Q) + w.r[j][n];
    }
    MulA(t, w, w.z, w.X);
    for (int i = 0; i < K; i++) {
        for (int n = 0; n < N; n++) w.T[n] = Rsh(k.t[i][n], NU_T, QT) << NU_T;
        NTT(t, w.T);
        for (int n = 0; n < N; n++) w.T[n] = MulMod(w.C[n], w.T[n]);
        InvNTT(t, w.T);
        for (int n = 0; n < N; n++) {
            const u64 y = Rsh(SubMod(w.X[i][n], w.T[n]), NU_W, QW);
            u64 dlt = w.W[i][n] - y;
            dlt += QW & Neg((i64)dlt);
            w.h[i][n] = Centre(dlt, QW);
        }
    }
    // the squared norm in two words
    u64 bits = 0, over = 0, lo = 0, hi = 0;
    for (int j = 0; j < L; j++)
        for (int n = 0; n < N; n++) {
            const u64 x = (u64)(w.z[j][n] * w.z[j][n]);
            lo += x;
            hi += Lt(lo, x);
            Measure(w.z[j][n], ZK, ZMAX, bits, over);
        }
    for (int i = 0; i < K; i++)
        for (int n = 0; n < N; n++) {
            const u64 x = (u64)(w.h[i][n] * w.h[i][n]) << (2 * NU_W);
            lo += x;
            hi += Lt(lo, x);
            Measure(w.h[i][n], HK, HMAX, bits, over);
        }
    // accept if the norm is within the bound, no unary part is over its cap and it fits
    return Lt(B2SQ, lo) | Lt(0, hi) | (over & 1) | (Neg((i64)(8 * (RACCOONG_SIG_BYTES - 32) - bits)) & 1);
}

void EncodeKey(const Key& k, unsigned char* out)
{
    memset(out, 0, RACCOONG_PUBLICKEY_BYTES);
    memcpy(out, k.seed, SEEDLEN);
    memcpy(out + SEEDLEN, k.tr, 32);
    BitW w = {out + SEEDLEN + 32, 0};
    for (int i = 0; i < K; i++)
        for (int n = 0; n < N; n++) w.Bits(Rsh(k.t[i][n], NU_T, QT), QTBITS);
}
} // namespace

void RaccoonGKeyGen(const unsigned char seed[RACCOONG_SEED_BYTES], unsigned char pk[RACCOONG_PUBLICKEY_BYTES])
{
    std::vector<Work> work(1);
    KeyGen(GetTables(), work[0], seed);
    EncodeKey(work[0].k, pk);
}

void RaccoonGSign(const unsigned char seed[RACCOONG_SEED_BYTES], const unsigned char mu[RACCOONG_MU_BYTES],
                  const unsigned char rnd[32], unsigned char sig[RACCOONG_SIG_BYTES])
{
    const Tables& t = GetTables();
    std::vector<Work> work(1);
    Work& w = work[0];
    KeyGen(t, w, seed);
    const Key& k = w.k;
    for (int j = 0; j < L; j++) {
        for (int n = 0; n < N; n++) w.S[j][n] = Red(k.s[j][n]);
        NTT(t, w.S[j]);
    }
    unsigned char ch[32];
    for (uint32_t ctr = 0;; ctr++) {
        CShake g(CShake::SHAKE256_RATE);
        const unsigned char d[5] = {2, (unsigned char)ctr, (unsigned char)(ctr >> 8), (unsigned char)(ctr >> 16), (unsigned char)(ctr >> 24)};
        g.Absorb(rnd, 32);
        g.Absorb(d, 5);

        // w = round(A r + e')
        for (int j = 0; j < L; j++) Gauss(g, w.r[j], LGS2W);
        for (int i = 0; i < K; i++) Gauss(g, w.e2[i], LGS2W);
        memory_cleanse(&g, sizeof(g));
        MulA(t, w, w.r, w.W);
        for (int i = 0; i < K; i++)
            for (int n = 0; n < N; n++) w.W[i][n] = Rsh(AddMod(w.W[i][n], Red(w.e2[i][n])), NU_W, QW);

        CShake hh(CShake::SHAKE256_RATE);
        hh.Absorb(k.tr, 32);
        hh.Absorb(mu, RACCOONG_MU_BYTES);
        for (int i = 0; i < K; i++)
            for (int n = 0; n < N; n++) {
                const unsigned char b[2] = {(unsigned char)w.W[i][n], (unsigned char)(w.W[i][n] >> 8)};
                hh.Absorb(b, 2);
            }
        hh.Squeeze(ch, 32);
        Challenge(ch, w.c);
        for (int n = 0; n < N; n++) w.C[n] = Red(w.c[n]);
        NTT(t, w.C);

        // whether an attempt is rejected is not secret
        if (Respond(t, w)) continue;

        memset(sig, 0, RACCOONG_SIG_BYTES);
        memcpy(sig, ch, 32);
        BitW bw = {sig + 32, 0};
        for (int v = 0; v < L + K; v++) {
            const i64* p = v < L ? w.z[v] : w.h[v - L];
            const int kk = v < L ? ZK : HK;
            for (int n = 0; n < N; n++) {
                const u64 a = p[n] < 0 ? (u64)(-p[n]) : (u64)p[n];
                bw.Bit(p[n] < 0);
                bw.Bits(a, kk);
                for (u64 u = a >> kk; u; u--) bw.Bit(1);
                bw.Bit(0);
            }
        }
        return;
    }
}
