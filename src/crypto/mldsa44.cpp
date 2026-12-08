// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/mldsa44_verify.h"

#include "crypto/shake.h"

#include <stdint.h>
#include <string.h>

namespace
{
const uint32_t Q = 8380417;
const unsigned int K = 4, L = 4, TAU = 39, BETA = 78, OMEGA = 80, D = 13;
const uint32_t GAMMA1 = 1 << 17;
const uint32_t GAMMA2 = (Q - 1) / 88;
const size_t CTILDE = 32;

uint32_t MulQ(uint32_t a, uint32_t b) { return (uint32_t)(((uint64_t)a * b) % Q); }

/** a b 2^-32 mod q in [0, q), for a b < 2^32 q. */
uint32_t MontMul(uint32_t a, uint32_t b)
{
    const uint32_t NEG_QINV = 4236238847u; // -q^-1 mod 2^32
    uint64_t t = (uint64_t)a * b;
    uint32_t r = (uint32_t)((t + (uint64_t)((uint32_t)t * NEG_QINV) * Q) >> 32);
    return r >= Q ? r - Q : r;
}
uint32_t AddQ(uint32_t a, uint32_t b) { uint32_t r = a + b; return r >= Q ? r - Q : r; }
uint32_t SubQ(uint32_t a, uint32_t b) { return a >= b ? a - b : a + Q - b; }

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

/** Algorithm 41. */
void NTT(uint32_t w[256])
{
    const uint32_t* zetas = GetZetas().z;
    unsigned int m = 0;
    for (unsigned int len = 128; len >= 1; len >>= 1) {
        for (unsigned int start = 0; start < 256; start += 2 * len) {
            uint32_t z = zetas[++m];
            for (unsigned int j = start; j < start + len; j++) {
                uint32_t t = MontMul(z, w[j + len]);
                w[j + len] = SubQ(w[j], t);
                w[j] = AddQ(w[j], t);
            }
        }
    }
}

/** Algorithm 42, with the result also multiplied by 2^32. */
void InvNTT(uint32_t w[256])
{
    const uint32_t* zetas = GetZetas().z;
    unsigned int m = 256;
    for (unsigned int len = 1; len < 256; len <<= 1) {
        for (unsigned int start = 0; start < 256; start += 2 * len) {
            uint32_t z = Q - zetas[--m];
            for (unsigned int j = start; j < start + len; j++) {
                uint32_t t = w[j];
                w[j] = AddQ(t, w[j + len]);
                w[j + len] = MontMul(z, SubQ(t, w[j + len]));
            }
        }
    }
    for (unsigned int j = 0; j < 256; j++)
        w[j] = MontMul(GetZetas().scale, w[j]);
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

/** Algorithm 30. */
void RejNTTPoly(uint32_t a[256], const unsigned char rho[32], unsigned char s, unsigned char r)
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

/** Algorithm 29. */
void SampleInBall(uint32_t c[256], const unsigned char* seed)
{
    CShake h(CShake::SHAKE256_RATE);
    unsigned char signs[8];
    h.Absorb(seed, CTILDE);
    h.Squeeze(signs, 8);
    memset(c, 0, 256 * sizeof(uint32_t));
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

/** Algorithms 36 and 40. */
uint32_t UseHint(unsigned char h, uint32_t r)
{
    const uint32_t m = (Q - 1) / (2 * GAMMA2);
    int32_t r0 = (int32_t)(r % (2 * GAMMA2));
    if (r0 > (int32_t)GAMMA2) r0 -= 2 * GAMMA2;
    uint32_t r1;
    if (r - r0 == Q - 1) {
        r1 = 0;
        r0 -= 1;
    } else {
        r1 = (r - r0) / (2 * GAMMA2);
    }
    if (!h) return r1;
    return r0 > 0 ? (r1 + 1) % m : (r1 + m - 1) % m;
}
} // namespace

bool MLDSA44Verify(const unsigned char* pk, size_t pklen,
                   const unsigned char* msg, size_t msglen,
                   const unsigned char* ctx, size_t ctxlen,
                   const unsigned char* sig, size_t siglen)
{
    if (pklen != MLDSA44_VERIFY_PUBLICKEY_BYTES || siglen != MLDSA44_VERIFY_SIG_BYTES || ctxlen > 255)
        return false;

    // sigDecode: c~ (32 bytes), z (18 bits per coefficient), h.
    uint32_t z[L][256];
    for (unsigned int i = 0; i < L; i++) {
        const unsigned char* x = sig + CTILDE + i * 576;
        for (unsigned int j = 0; j < 256; j++) {
            uint32_t v = Bits(x, j, 18);
            // z = gamma1 - v. Reject unless |z| < gamma1 - beta.
            uint32_t mag = v > GAMMA1 ? v - GAMMA1 : GAMMA1 - v;
            if (mag >= GAMMA1 - BETA) return false;
            z[i][j] = v > GAMMA1 ? Q - mag : mag;
        }
    }
    unsigned char h[K][256];
    if (!HintBitUnpack(h, sig + CTILDE + L * 576)) return false;

    // mu = H(H(pk, 64) || 0 || |ctx| || ctx || M, 64)
    unsigned char tr[64], mu[64];
    {
        CShake s(CShake::SHAKE256_RATE);
        s.Absorb(pk, pklen);
        s.Squeeze(tr, 64);
    }
    {
        CShake s(CShake::SHAKE256_RATE);
        unsigned char pre[2] = {0, (unsigned char)ctxlen};
        s.Absorb(tr, 64);
        s.Absorb(pre, 2);
        if (ctxlen) s.Absorb(ctx, ctxlen);
        if (msglen) s.Absorb(msg, msglen);
        s.Squeeze(mu, 64);
    }

    uint32_t c[256];
    SampleInBall(c, sig);
    NTT(c);
    for (unsigned int i = 0; i < L; i++)
        NTT(z[i]);

    // w1 = UseHint(h, A z - c t1 2^d), absorbed row by row. Products carry 2^-32 until InvNTT.
    CShake hc(CShake::SHAKE256_RATE);
    hc.Absorb(mu, 64);
    for (unsigned int r = 0; r < K; r++) {
        uint32_t w[256], t[256];
        memset(w, 0, sizeof(w));
        for (unsigned int s = 0; s < L; s++) {
            RejNTTPoly(t, pk, (unsigned char)s, (unsigned char)r);
            for (unsigned int j = 0; j < 256; j++)
                w[j] = AddQ(w[j], MontMul(t[j], z[s][j]));
        }
        for (unsigned int j = 0; j < 256; j++)
            t[j] = Bits(pk + 32 + r * 320, j, 10) << D;
        NTT(t);
        for (unsigned int j = 0; j < 256; j++)
            w[j] = SubQ(w[j], MontMul(c[j], t[j]));
        InvNTT(w);

        // w1Encode: 6 bits per coefficient.
        unsigned char enc[192];
        memset(enc, 0, sizeof(enc));
        for (unsigned int j = 0; j < 256; j++) {
            uint32_t w1 = UseHint(h[r][j], w[j]);
            unsigned int bit = j * 6;
            enc[bit / 8] |= (unsigned char)(w1 << (bit % 8));
            if (bit % 8 > 2) enc[bit / 8 + 1] |= (unsigned char)(w1 >> (8 - bit % 8));
        }
        hc.Absorb(enc, sizeof(enc));
    }

    unsigned char c2[CTILDE];
    hc.Squeeze(c2, CTILDE);
    unsigned char diff = 0;
    for (size_t i = 0; i < CTILDE; i++)
        diff |= c2[i] ^ sig[i];
    return diff == 0;
}
