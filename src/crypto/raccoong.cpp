// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/raccoong.h"

#include "crypto/shake.h"

#include <stdint.h>
#include <string.h>

#include <algorithm>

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
// squared bound on (z, 2^NU_W h). The largest sum the decoder can reach is under 2^61.
const u64 B2SQ = 8165702557732729ULL;
const int ZK = 20, HK = 1;
const unsigned ZMAX = 15, HMAX = 31;

u64 PowM(u64 b, u64 e)
{
    u64 r = 1;
    for (b %= Q; e; e >>= 1, b = b * b % Q)
        if (e & 1) r = r * b % Q;
    return r;
}

struct Tables {
    u64 tw[N], itw[N];
    // twiddles of each stage in order, with floor(w 2^32 / Q) beside each
    u64 zf[N], zfs[N], zi[N], zis[N];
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
                zf[o] = x; zfs[o] = (x << 32) / Q;
                zi[o] = y; zis[o] = (y << 32) / Q;
                x = x * wl % Q; y = y * iwl % Q;
            }
        }
    }
};

const Tables& GetTables()
{
    static const Tables tables;
    return tables;
}

// a * w mod Q for a < 2^32, with ws = floor(w 2^32 / Q)
inline u64 MulW(u64 a, u64 w, u64 ws)
{
    const u64 r = a * w - ((a * ws) >> 32) * Q;
    return r >= Q ? r - Q : r;
}

void FFT(const Tables& t, u64* a, const u64* z, const u64* zs)
{
    for (int i = 0; i < N; i++)
        if (i < t.br[i]) std::swap(a[i], a[t.br[i]]);
    int o = 0;
    for (int len = 2; len <= N; o += len / 2, len <<= 1) {
        for (int i = 0; i < N; i += len) {
            for (int k = 0; k < len / 2; k++) {
                const u64 u = a[i + k], v = MulW(a[i + k + len / 2], z[o + k], zs[o + k]);
                a[i + k] = u + v >= Q ? u + v - Q : u + v;
                a[i + k + len / 2] = u >= v ? u - v : u + Q - v;
            }
        }
    }
}

void NTT(const Tables& t, u64* a)
{
    for (int i = 0; i < N; i++) a[i] = a[i] * t.tw[i] % Q;
    FFT(t, a, t.zf, t.zfs);
}

void InvNTT(const Tables& t, u64* a)
{
    FFT(t, a, t.zi, t.zis);
    for (int i = 0; i < N; i++) a[i] = a[i] * t.itw[i] % Q;
}

struct Bits {
    const unsigned char* p;
    size_t n, pos;
    bool ok;
    Bits(const unsigned char* pIn, size_t bytes) : p(pIn), n(8 * bytes), pos(0), ok(true) {}
    unsigned Bit()
    {
        if (pos >= n) { ok = false; return 0; }
        const unsigned b = (p[pos / 8] >> (pos % 8)) & 1;
        pos++;
        return b;
    }
    u64 Read(int k)
    {
        u64 v = 0;
        for (int i = 0; i < k; i++) v |= (u64)Bit() << i;
        return v;
    }
};

// A sign bit, k low bits and the rest in unary. A zero has no negative form.
bool Coeff(Bits& b, int k, unsigned top, i64& out)
{
    const unsigned neg = b.Bit();
    u64 a = b.Read(k);
    unsigned hi = 0;
    while (b.Bit()) {
        if (++hi > top) return false;
    }
    a |= (u64)hi << k;
    if (!b.ok || (neg && a == 0)) return false;
    out = neg ? -(i64)a : (i64)a;
    return true;
}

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

void Challenge(const unsigned char* ch, i64* c)
{
    CShake h(CShake::SHAKE256_RATE);
    h.Absorb(ch, 32);
    // the placement of ML-DSA-44's SampleInBall: eight bytes of signs, then the positions
    unsigned char buf[8];
    h.Squeeze(buf, sizeof(buf));
    u64 signs = 0;
    for (size_t b = 0; b < sizeof(buf); b++) signs |= (u64)buf[b] << (8 * b);
    memset(c, 0, N * sizeof(i64));
    for (int i = N - TAU; i < N; i++) {
        // The next byte of the stream that is at most i, however many it takes.
        unsigned char j;
        do {
            h.Squeeze(&j, 1);
        } while (j > i);
        c[i] = c[j];
        c[j] = (signs & 1) ? -1 : 1;
        signs >>= 1;
    }
}
} // namespace

bool RaccoonGVerify(const unsigned char* pk, size_t pklen, const unsigned char mu[RACCOONG_MU_BYTES],
                    const unsigned char* sig, size_t siglen)
{
    if (pklen != RACCOONG_PUBLICKEY_BYTES || siglen != RACCOONG_SIG_BYTES) return false;
    const Tables& t = GetTables();
    u64 T[K][N], Z[L][N], A[N], C[N], X[K][N];
    i64 z[L][N], h[K][N], c[N];

    // the rounded key, scaled back
    Bits kb(pk + SEEDLEN + 32, pklen - SEEDLEN - 32);
    for (int i = 0; i < K; i++)
        for (int n = 0; n < N; n++) {
            const u64 v = kb.Read(QTBITS);
            if (v >= QT) return false;
            T[i][n] = (v << NU_T) % Q;
        }
    if (!kb.ok || kb.pos != kb.n) return false;

    // z, h and zero padding
    Bits sb(sig + 32, siglen - 32);
    u64 norm = 0;
    for (int i = 0; i < L; i++)
        for (int n = 0; n < N; n++) {
            if (!Coeff(sb, ZK, ZMAX, z[i][n])) return false;
            norm += (u64)(z[i][n] * z[i][n]);
        }
    for (int i = 0; i < K; i++)
        for (int n = 0; n < N; n++) {
            if (!Coeff(sb, HK, HMAX, h[i][n])) return false;
            norm += (u64)(h[i][n] * h[i][n]) << (2 * NU_W);
        }
    while (sb.pos < sb.n)
        if (sb.Bit()) return false;
    if (norm > B2SQ) return false;

    // X = A z - c 2^nu_t t^
    Challenge(sig, c);
    for (int n = 0; n < N; n++) C[n] = c[n] < 0 ? Q - 1 : (u64)c[n];
    NTT(t, C);
    for (int j = 0; j < L; j++) {
        for (int n = 0; n < N; n++) Z[j][n] = z[j][n] < 0 ? Q - (u64)(-z[j][n]) : (u64)z[j][n];
        NTT(t, Z[j]);
    }
    for (int i = 0; i < K; i++) {
        NTT(t, T[i]);
        for (int n = 0; n < N; n++) X[i][n] = Q - C[n] * T[i][n] % Q;
        for (int j = 0; j < L; j++) {
            ExpandA(pk, i, j, A);
            for (int n = 0; n < N; n++) X[i][n] = (X[i][n] + A[n] * Z[j][n]) % Q;
        }
        InvNTT(t, X[i]);
    }

    // the commitment, and its hash under the key's identifier
    CShake hh(CShake::SHAKE256_RATE);
    hh.Absorb(pk + SEEDLEN, 32);
    hh.Absorb(mu, RACCOONG_MU_BYTES);
    for (int i = 0; i < K; i++)
        for (int n = 0; n < N; n++) {
            i64 w = (i64)(((X[i][n] + (1ULL << (NU_W - 1))) >> NU_W) % QW) + h[i][n];
            w %= (i64)QW;
            if (w < 0) w += QW;
            const unsigned char b[2] = {(unsigned char)w, (unsigned char)(w >> 8)};
            hh.Absorb(b, 2);
        }
    unsigned char out[32];
    hh.Squeeze(out, 32);
    return memcmp(out, sig, 32) == 0;
}
