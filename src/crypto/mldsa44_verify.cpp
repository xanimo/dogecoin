// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/mldsa44_verify.h"

#include <stdint.h>
#include <string.h>

namespace
{
const uint32_t Q = 8380417;
const unsigned int K = 4, L = 4, TAU = 39, BETA = 78, OMEGA = 80, D = 13;
const uint32_t GAMMA1 = 1 << 17;
const uint32_t GAMMA2 = (Q - 1) / 88;
const size_t CTILDE = 32;

const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
inline uint64_t Rol(uint64_t v, int n) { return (v << n) | (v >> (64 - n)); }

/** Keccak-f[1600] (FIPS 202), one round unrolled. */
void KeccakF(uint64_t s[25])
{
    uint64_t a0 = s[0], a1 = s[1], a2 = s[2], a3 = s[3], a4 = s[4], a5 = s[5], a6 = s[6], a7 = s[7], a8 = s[8], a9 = s[9], a10 = s[10], a11 = s[11], a12 = s[12], a13 = s[13], a14 = s[14], a15 = s[15], a16 = s[16], a17 = s[17], a18 = s[18], a19 = s[19], a20 = s[20], a21 = s[21], a22 = s[22], a23 = s[23], a24 = s[24];
    for (int round = 0; round < 24; round++) {
        // theta
        const uint64_t c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        const uint64_t c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        const uint64_t c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        const uint64_t c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        const uint64_t c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
        const uint64_t d0 = c4 ^ Rol(c1, 1);
        const uint64_t d1 = c0 ^ Rol(c2, 1);
        const uint64_t d2 = c1 ^ Rol(c3, 1);
        const uint64_t d3 = c2 ^ Rol(c4, 1);
        const uint64_t d4 = c3 ^ Rol(c0, 1);
        // rho and pi
        const uint64_t b0 = a0 ^ d0;
        const uint64_t b10 = Rol(a1 ^ d1, 1);
        const uint64_t b20 = Rol(a2 ^ d2, 62);
        const uint64_t b5 = Rol(a3 ^ d3, 28);
        const uint64_t b15 = Rol(a4 ^ d4, 27);
        const uint64_t b16 = Rol(a5 ^ d0, 36);
        const uint64_t b1 = Rol(a6 ^ d1, 44);
        const uint64_t b11 = Rol(a7 ^ d2, 6);
        const uint64_t b21 = Rol(a8 ^ d3, 55);
        const uint64_t b6 = Rol(a9 ^ d4, 20);
        const uint64_t b7 = Rol(a10 ^ d0, 3);
        const uint64_t b17 = Rol(a11 ^ d1, 10);
        const uint64_t b2 = Rol(a12 ^ d2, 43);
        const uint64_t b12 = Rol(a13 ^ d3, 25);
        const uint64_t b22 = Rol(a14 ^ d4, 39);
        const uint64_t b23 = Rol(a15 ^ d0, 41);
        const uint64_t b8 = Rol(a16 ^ d1, 45);
        const uint64_t b18 = Rol(a17 ^ d2, 15);
        const uint64_t b3 = Rol(a18 ^ d3, 21);
        const uint64_t b13 = Rol(a19 ^ d4, 8);
        const uint64_t b14 = Rol(a20 ^ d0, 18);
        const uint64_t b24 = Rol(a21 ^ d1, 2);
        const uint64_t b9 = Rol(a22 ^ d2, 61);
        const uint64_t b19 = Rol(a23 ^ d3, 56);
        const uint64_t b4 = Rol(a24 ^ d4, 14);
        // chi and iota
        a0 = b0 ^ (~b1 & b2) ^ RC[round];
        a1 = b1 ^ (~b2 & b3);
        a2 = b2 ^ (~b3 & b4);
        a3 = b3 ^ (~b4 & b0);
        a4 = b4 ^ (~b0 & b1);
        a5 = b5 ^ (~b6 & b7);
        a6 = b6 ^ (~b7 & b8);
        a7 = b7 ^ (~b8 & b9);
        a8 = b8 ^ (~b9 & b5);
        a9 = b9 ^ (~b5 & b6);
        a10 = b10 ^ (~b11 & b12);
        a11 = b11 ^ (~b12 & b13);
        a12 = b12 ^ (~b13 & b14);
        a13 = b13 ^ (~b14 & b10);
        a14 = b14 ^ (~b10 & b11);
        a15 = b15 ^ (~b16 & b17);
        a16 = b16 ^ (~b17 & b18);
        a17 = b17 ^ (~b18 & b19);
        a18 = b18 ^ (~b19 & b15);
        a19 = b19 ^ (~b15 & b16);
        a20 = b20 ^ (~b21 & b22);
        a21 = b21 ^ (~b22 & b23);
        a22 = b22 ^ (~b23 & b24);
        a23 = b23 ^ (~b24 & b20);
        a24 = b24 ^ (~b20 & b21);
    }
    s[0] = a0;
    s[1] = a1;
    s[2] = a2;
    s[3] = a3;
    s[4] = a4;
    s[5] = a5;
    s[6] = a6;
    s[7] = a7;
    s[8] = a8;
    s[9] = a9;
    s[10] = a10;
    s[11] = a11;
    s[12] = a12;
    s[13] = a13;
    s[14] = a14;
    s[15] = a15;
    s[16] = a16;
    s[17] = a17;
    s[18] = a18;
    s[19] = a19;
    s[20] = a20;
    s[21] = a21;
    s[22] = a22;
    s[23] = a23;
    s[24] = a24;
}

/** SHAKE128 (rate 168) and SHAKE256 (rate 136), FIPS 202. */
class Shake
{
    uint64_t s[25];
    size_t rate, pos;
    bool squeezing;

public:
    explicit Shake(size_t rateIn) : rate(rateIn), pos(0), squeezing(false) { memset(s, 0, sizeof(s)); }

    void Absorb(const unsigned char* in, size_t len)
    {
        for (size_t i = 0; i < len; i++) {
            s[pos / 8] ^= (uint64_t)in[i] << (8 * (pos % 8));
            if (++pos == rate) {
                KeccakF(s);
                pos = 0;
            }
        }
    }

    void Squeeze(unsigned char* out, size_t len)
    {
        if (!squeezing) {
            s[pos / 8] ^= (uint64_t)0x1f << (8 * (pos % 8));
            s[(rate - 1) / 8] ^= (uint64_t)0x80 << (8 * ((rate - 1) % 8));
            pos = rate;
            squeezing = true;
        }
        for (size_t i = 0; i < len;) {
            if (pos == rate) {
                KeccakF(s);
                pos = 0;
            }
            if (pos % 8 == 0 && len - i >= 8) {
                // Whole lane, little-endian.
                const uint64_t lane = s[pos / 8];
                for (int b = 0; b < 8; b++)
                    out[i + b] = (unsigned char)(lane >> (8 * b));
                i += 8;
                pos += 8;
            } else {
                out[i++] = (unsigned char)(s[pos / 8] >> (8 * (pos % 8)));
                pos++;
            }
        }
    }
};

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
    Shake g(168);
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
    Shake h(136);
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
        Shake s(136);
        s.Absorb(pk, pklen);
        s.Squeeze(tr, 64);
    }
    {
        Shake s(136);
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
    Shake hc(136);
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
