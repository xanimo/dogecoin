// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/shake.h"

#include <string.h>

namespace
{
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
} // namespace

const size_t CShake::SHAKE128_RATE;
const size_t CShake::SHAKE256_RATE;

CShake::CShake(size_t rateIn) : rate(rateIn), pos(0), squeezing(false)
{
    memset(s, 0, sizeof(s));
}

void CShake::Absorb(const unsigned char* in, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        s[pos / 8] ^= (uint64_t)in[i] << (8 * (pos % 8));
        if (++pos == rate) {
            KeccakF(s);
            pos = 0;
        }
    }
}

void CShake::Squeeze(unsigned char* out, size_t len)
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
