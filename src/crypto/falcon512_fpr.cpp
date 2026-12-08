// Copyright (c) 2017-2019 Falcon Project
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon512_fpr.h"

namespace
{
const uint64_t SIGN = (uint64_t)1 << 63;
const uint64_t FRAC = ((uint64_t)1 << 52) - 1;
const uint64_t HIDDEN = (uint64_t)1 << 52;

/** Hides v from the optimiser, which would otherwise turn masks back into branches. */
inline uint64_t Barrier(uint64_t v)
{
#if defined(__GNUC__)
    __asm__("" : "+r"(v) :);
#endif
    return v;
}

/** All ones for bit 1, zero for bit 0. */
inline uint64_t Mask(uint64_t bit) { return 0 - Barrier(bit); }

/** All ones if v is nonzero, else zero. */
inline uint64_t NonZero(uint64_t v) { return Mask((v | (0 - v)) >> 63); }

/** v >> n and v << n for n in [0, 63]. */
#if defined(__x86_64__) || defined(__aarch64__)
inline uint64_t Shr(uint64_t v, unsigned int n) { return v >> n; }
inline uint64_t Shl(uint64_t v, unsigned int n) { return v << n; }
#else
// A 64-bit shift by a variable count may be a library call that branches on it.
inline uint64_t Shr(uint64_t v, unsigned int n)
{
    v ^= (v ^ (v >> 32)) & Mask(n >> 5);
    return v >> (n & 31);
}

inline uint64_t Shl(uint64_t v, unsigned int n)
{
    v ^= (v ^ (v << 32)) & Mask(n >> 5);
    return v << (n & 31);
}
#endif

/** Shift v left until bit 63 is set and add the distance to shift. Zero stays zero. */
inline uint64_t Normalise(uint64_t v, int& shift)
{
    for (unsigned int k = 32; k > 0; k >>= 1) {
        // k if the top k bits are zero, else 0.
        const unsigned int n = (unsigned int)Barrier(((v >> (64 - k)) - 1) >> 63) * k;
        v = Shl(v, n);
        shift += (int)n;
    }
    return v;
}

/** v >> n for n in [0, 63], with the bits shifted out ORed into bit 0. */
inline uint64_t ShrSticky(uint64_t v, unsigned int n)
{
    // Any set bit below n carries into bit n. v must be below 2^63.
    const uint64_t low = Shl(1, n) - 1;
    return Shr(v | ((v & low) + low), n);
}

/** From 64 bits to 55, keeping a sticky bit. */
inline uint64_t Narrow(uint64_t v) { return (v | ((v & 0x1ff) + 0x1ff)) >> 9; }

/** Biased exponent field. */
inline int Exponent(Fpr x) { return (int)((x >> 52) & 0x7ff); }

/** The 53-bit significand, or zero for a zero. */
inline uint64_t Significand(Fpr x)
{
    return ((x & FRAC) | HIDDEN) & NonZero((x >> 52) & 0x7ff);
}

/**
 * The number (-1)^s m 2^e rounded to nearest even, for m in [2^54, 2^55) or
 * m = 0. Bit 0 of m stands for every lower bit, so it is ORed, never added.
 */
inline Fpr Round(uint64_t s, int e, uint64_t m)
{
    // m >> 2 has bit 52 set, so adding it to the exponent field e + 1076
    // gives e + 1077, and a carry out of rounding lands in the exponent.
    const uint64_t field = (uint64_t)(uint32_t)(e + 1076);
    // Round up when the two dropped bits are above a half, or a half with an odd result.
    const uint64_t up = (0xc8 >> (m & 7)) & 1;
    uint64_t r = (field << 52) + (m >> 2) + up;
    // Zero if m is zero or the exponent field would not be positive.
    const uint64_t live = Mask((m >> 54) & ~(field >> 31));
    return (r & live & ~SIGN) | (s << 63);
}

/** |x| as an integer M and a shift d in [0, 63] with |x| = M 2^-d, M below 2^63. */
inline uint64_t ToFixed(Fpr x, unsigned int& d)
{
    // |x| = m 2^(e - 1075) = (m << 10) 2^(e - 1085)
    uint64_t m = Significand(x) << 10;
    int shift = 1085 - Exponent(x);
    // Beyond 63 the value is below a quarter: drop it and clamp the shift.
    const uint64_t far = Mask((uint32_t)(63 - shift) >> 31);
    m &= ~far;
    d = (unsigned int)((shift & (int)~far) | (63 & (int)far));
    return m;
}

/** Apply the sign of x to a magnitude. */
inline int64_t WithSign(Fpr x, uint64_t mag)
{
    const uint64_t neg = Mask(x >> 63);
    return (int64_t)((mag ^ neg) - neg);
}
} // namespace

Fpr FprScaled(int64_t i, int sc)
{
    const uint64_t s = (uint64_t)i >> 63;
    uint64_t m = ((uint64_t)i ^ Mask(s)) + s;
    int shift = 0;
    m = Normalise(m, shift);
    // m 2^(sc - shift), brought down from 64 to 55 bits.
    return Round(s, sc - shift + 9, Narrow(m));
}

Fpr FprAdd(Fpr x, Fpr y)
{
    // Make x the larger in magnitude. On a tie x is the positive one, so that x + (-x) is +0.
    const uint64_t ax = x & ~SIGN, ay = y & ~SIGN;
    const uint64_t d = ax - ay;
    const uint64_t swap = Mask((d >> 63) | ((((d | (0 - d)) >> 63) ^ 1) & (x >> 63)));
    const uint64_t t = (x ^ y) & swap;
    x ^= t;
    y ^= t;

    // Three extra low bits hold what rounding needs.
    // If x is zero so is y, and Round turns the hidden bit taken here into a zero.
    const int ex = Exponent(x);
    const uint64_t mx = ((x & FRAC) | HIDDEN) << 3;
    const int ey = Exponent(y);
    uint64_t my = ((y & FRAC) | HIDDEN) << 3;

    // Align y. Past 59 places it cannot change the rounded result.
    // y is dropped if it is zero too.
    const unsigned int gap = (unsigned int)(ex - ey);
    my &= Mask(((gap - 60) & (unsigned int)(0 - ey)) >> 31);
    my = ShrSticky(my, gap & 63);

    // Add or subtract magnitudes: x >= y, so the difference is not negative.
    const uint64_t diff = Mask((x ^ y) >> 63);
    uint64_t m = mx + ((my ^ diff) - diff);

    // m 2^(ex - 1078), with m below 2^57.
    int shift = 0;
    m = Normalise(m, shift);
    return Round(x >> 63, ex - 1078 - shift + 9, Narrow(m));
}

Fpr FprMul(Fpr x, Fpr y)
{
    // 53 x 53 bits: the product is hi 2^64 + lo.
    const uint64_t mx = Significand(x), my = Significand(y);
#if defined(__SIZEOF_INT128__) && (defined(__x86_64__) || defined(__aarch64__))
    const unsigned __int128 p = (unsigned __int128)mx * my;
    const uint64_t lo = (uint64_t)p, hi = (uint64_t)(p >> 64);
#else
    const uint64_t x0 = (uint32_t)mx, x1 = mx >> 32, y0 = (uint32_t)my, y1 = my >> 32;
    const uint64_t p00 = x0 * y0, p01 = x0 * y1, p10 = x1 * y0, p11 = x1 * y1;
    const uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    const uint64_t lo = (mid << 32) | (uint32_t)p00;
    const uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
#endif

    // The product is in [2^104, 2^106). Keep its top 55 or 56 bits.
    uint64_t m = (hi << 14) | (lo >> 50) | (NonZero(lo << 14) & 1);
    const uint64_t big = m >> 55;
    m = (m >> big) | (m & big);

    // A zero operand has a zero significand, so m is zero.
    return Round((x ^ y) >> 63, Exponent(x) + Exponent(y) - 2100 + (int)big, m);
}

Fpr FprDiv(Fpr x, Fpr y)
{
    // floor(mx 2^55 / my) by restoring division. mx / my is in (1/2, 2).
    uint64_t rem = Significand(x);
    const uint64_t my = (y & FRAC) | HIDDEN;
    uint64_t q = 0;
    for (int i = 0; i < 56; i++) {
        const uint64_t fits = Barrier(((rem - my) >> 63) - 1);
        rem = (rem - (my & fits)) << 1;
        q = (q << 1) | (fits & 1);
    }
    q |= NonZero(rem) & 1;
    const uint64_t big = q >> 55;
    q = (q >> big) | (q & big);

    return Round((x ^ y) >> 63, Exponent(x) - Exponent(y) - 55 + (int)big, q);
}

Fpr FprSqrt(Fpr x)
{
    // x = m 2^e with e even, so sqrt(x) = sqrt(m) 2^(e / 2).
    uint64_t m = Significand(x);
    const int e = Exponent(x) - 1075;
    const int odd = e & 1;
    m <<= odd;
    const int half = (e - odd + 2048) / 2 - 1024;

    // q = floor(sqrt(m 2^56)), one bit r per step from 2^54 down. rem is
    // (m 2^56 - q^2) / r and twice is 2q, so r fits when rem >= 2q + r.
    // Bit 0 of q is only a sticky bit, which the remainder supplies.
    uint64_t twice = 0, rem = m << 2, r = (uint64_t)1 << 54;
    for (int i = 0; i < 54; i++) {
        const uint64_t t = twice + r;
        const uint64_t fits = Barrier(((rem - t) >> 63) - 1);
        rem = (rem - (t & fits)) << 1;
        twice += (r << 1) & fits;
        r >>= 1;
    }
    uint64_t q = twice >> 1;
    q |= NonZero(rem) & 1;
    return Round(0, half - 28, q);
}

Fpr FprHalf(Fpr x)
{
    // An exponent field of 1 would become a subnormal, which is zero here.
    const uint64_t live = Mask((uint32_t)(1 - Exponent(x)) >> 31);
    return ((x - ((uint64_t)1 << 52)) & live & ~SIGN) | (x & SIGN);
}

Fpr FprDouble(Fpr x)
{
    return x + (((uint64_t)1 << 52) & NonZero((uint64_t)Exponent(x)));
}

int64_t FprRint(Fpr x)
{
    unsigned int d;
    const uint64_t m = ToFixed(x, d);
    const uint64_t q = Shr(m, d);
    // The bits shifted out, left-aligned: bit 63 is a half.
    const uint64_t lost = Shl(m, 63 - d) << 1;
    const uint64_t up = (lost >> 63) & ((NonZero(lost << 1) | q) & 1);
    return WithSign(x, q + up);
}

int64_t FprFloor(Fpr x)
{
    unsigned int d;
    const uint64_t m = ToFixed(x, d);
    const uint64_t lost = Shl(m, 63 - d) << 1;
    // A negative number with a fraction rounds away from zero. ToFixed dropped
    // anything below a quarter, which is still a fraction.
    const uint64_t frac = (NonZero(lost) | (NonZero((uint64_t)Exponent(x)) & ~NonZero(m))) & 1;
    return WithSign(x, Shr(m, d) + (frac & (x >> 63)));
}

int64_t FprTrunc(Fpr x)
{
    unsigned int d;
    const uint64_t m = ToFixed(x, d);
    return WithSign(x, Shr(m, d));
}

int FprLt(Fpr x, Fpr y)
{
    // Map sign and magnitude to two's complement, where both zeros are 0.
    const uint64_t nx = Mask(x >> 63), ny = Mask(y >> 63);
    const uint64_t a = ((x & ~SIGN) ^ nx) - nx, b = ((y & ~SIGN) ^ ny) - ny;
    // Signed a < b: the sign of a - b, corrected when the subtraction overflows.
    const uint64_t d = a - b;
    return (int)((d ^ ((a ^ b) & (d ^ a))) >> 63);
}
