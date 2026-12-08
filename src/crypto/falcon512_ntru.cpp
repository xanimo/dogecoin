// Copyright (c) 2017-2019 Falcon Project
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon512_ntru.h"

#include "crypto/falcon512_fft.h"

#include <stddef.h>
#include <string.h>
#include <vector>

/**
 * The recursion works on f_d and g_d, the field norms of f and g down to
 * degree 512 / 2^d. At depth 9 they are integers and a Bezout relation gives
 * F_9 and G_9. Each step up lifts (F, G) to twice the degree, where it solves
 * the equation but is large, and reduces it against (f_d, g_d) with Babai's
 * rounding in floating point.
 *
 * Integers are little-endian arrays of 31-bit limbs in two's complement.
 * The reference keeps them modulo a product of 31-bit primes; here they are
 * computed exactly and a value outside the range of that product fails the
 * solve, where the reference would have wrapped it.
 */

namespace
{
typedef uint32_t Limb;
const Limb M31 = 0x7fffffff;
const unsigned int LOGN = 9;
const size_t N = 512;
const int32_t Q = 12289;

/** Limbs of f_d and g_d, and of the reduced F_d and G_d. */
const size_t SMALL[10] = {1, 1, 2, 2, 4, 7, 14, 27, 53, 106};
/** Limbs of F_d and G_d before reduction. */
const size_t LARGE[9] = {2, 2, 5, 7, 12, 21, 40, 78, 157};
/** Mean and deviation of the bit length of the coefficients of f_d and g_d. */
const int BITS_AVG[9] = {4, 11, 24, 50, 102, 202, 401, 794, 1577};
const int BITS_STD[9] = {0, 1, 1, 1, 1, 2, 4, 5, 8};

const Fpr ONE = 0x3ff0000000000000ULL;
const Fpr TWO = 0x4000000000000000ULL;
const Fpr HALF = 0x3fe0000000000000ULL;
const Fpr PTWO31M1 = 0x41dfffffffc00000ULL;
const Fpr PTWO63 = 0x43e0000000000000ULL;
const Fpr NEG = 0x8000000000000000ULL;

void* (*const volatile wipe)(void*, int, size_t) = memset;

/** A vector that is zeroed when it goes. */
template <typename T>
struct Secret : std::vector<T> {
    Secret() {}
    explicit Secret(size_t n) : std::vector<T>(n) {}
    Secret(const T* first, const T* last) : std::vector<T>(first, last) {}
    ~Secret()
    {
        if (!this->empty()) wipe(this->data(), 0, this->size() * sizeof(T));
    }
};
typedef Secret<Limb> Limbs;

inline uint32_t SignOf(const Limb* x, size_t len) { return x[len - 1] >> 30; }

/** x = -x if ctl is 1. */
void Negate(Limb* x, size_t len, uint32_t ctl)
{
    uint32_t cc = ctl;
    const Limb m = (0 - ctl) >> 1;
    for (size_t i = 0; i < len; i++) {
        const Limb w = (x[i] ^ m) + cc;
        x[i] = w & M31;
        cc = w >> 31;
    }
}

/** x *= s, returning the limb carried out. */
Limb MulSmall(Limb* x, size_t len, uint32_t s)
{
    uint32_t cc = 0;
    for (size_t i = 0; i < len; i++) {
        const uint64_t z = (uint64_t)x[i] * s + cc;
        x[i] = (Limb)z & M31;
        cc = (uint32_t)(z >> 31);
    }
    return cc;
}

/** v >> 31 rounding down. */
inline int64_t Shift31(int64_t v)
{
    const uint64_t u = (uint64_t)v;
    return (int64_t)((u >> 31) | ((0 - (u >> 63)) << 33));
}

/** count integers of len limbs as digits: the top one signed, the others not. */
void Digits(int64_t* d, const Limb* x, size_t count, size_t len)
{
    for (size_t i = 0; i < count; i++, d += len, x += len) {
        for (size_t j = 0; j < len; j++) d[j] = x[j];
        d[len - 1] -= (int64_t)(x[len - 1] >> 30) << 31;
    }
}

#if defined(__GNUC__)
#define FALCON_INLINE inline __attribute__((always_inline))
#else
#define FALCON_INLINE inline
#endif

/** col += a b with a holding one digit and no carries between columns: each product leaves 31 bits and passes on the rest. */
FALCON_INLINE void AddRow(int64_t* col, int64_t a, const int64_t* b, size_t blen)
{
    int64_t hi = 0;
    for (size_t j = 0; j < blen; j++) {
        const int64_t p = a * b[j];
        col[j] += (int64_t)((uint64_t)p & M31) + hi;
        hi = Shift31(p);
    }
    col[blen] += hi;
}

/** col += factor a b. */
FALCON_INLINE void AddProduct(int64_t* col, const int64_t* a, size_t alen, const int64_t* b, size_t blen, int64_t factor)
{
    for (size_t i = 0; i < alen; i++) AddRow(col + i, a[i] * factor, b, blen);
}

/** Carry count columns of wide digits into two's-complement limbs. */
void Carry(Limb* out, const int64_t* col, size_t count, size_t wide)
{
    for (size_t i = 0; i < count; i++, out += wide, col += wide) {
        int64_t cc = 0;
        for (size_t j = 0; j < wide; j++) {
            const int64_t v = col[j] + cc;
            out[j] = (Limb)((uint64_t)v & M31);
            cc = Shift31(v);
        }
    }
}

/**
 * The moduli the reference works under: products of the largest primes below
 * 2^31 that are 1 modulo 2048. For a count k of them this holds P - 1 and
 * (P - 1) / 2 in k limbs.
 */
struct Moduli {
    std::vector<std::vector<Limb> > top, half;

    static uint32_t PowMod(uint32_t b, uint32_t e, uint32_t m)
    {
        uint64_t r = 1, x = b;
        for (; e; e >>= 1) {
            if (e & 1) r = r * x % m;
            x = x * x % m;
        }
        return (uint32_t)r;
    }

    /** Miller-Rabin with bases 2, 3, 5 and 7, which decides every n below 2^31. */
    static bool IsPrime(uint32_t n)
    {
        uint32_t d = n - 1;
        int r = 0;
        for (; (d & 1) == 0; d >>= 1) r++;
        static const uint32_t BASES[4] = {2, 3, 5, 7};
        for (int b = 0; b < 4; b++) {
            uint32_t x = PowMod(BASES[b], d, n);
            if (x == 1 || x == n - 1) continue;
            int i = 1;
            for (; i < r; i++) {
                x = (uint32_t)((uint64_t)x * x % n);
                if (x == n - 1) break;
            }
            if (i == r) return false;
        }
        return true;
    }

    Moduli() : top(158), half(158)
    {
        std::vector<Limb> p(158, 0);
        p[0] = 1;
        uint32_t cand = 0x80000000u - 2047;
        for (size_t k = 1; k <= 157; k++) {
            while (!IsPrime(cand)) cand -= 2048;
            MulSmall(p.data(), k, cand);
            cand -= 2048;
            // P is odd: P - 1 clears bit 0 and halving shifts it out.
            top[k].assign(p.begin(), p.begin() + k);
            top[k][0] &= ~(Limb)1;
            half[k] = top[k];
            for (size_t i = 0; i < k; i++) {
                half[k][i] = (half[k][i] >> 1) | (i + 1 < k ? (half[k][i + 1] & 1) << 30 : 0);
            }
        }
    }
};

const Moduli& GetModuli()
{
    static const Moduli moduli;
    return moduli;
}

/**
 * 1 unless v, of len limbs, is in [-(P - 1) / 2, (P - 1) / 2] for the product
 * P of k primes, or in [0, P - 1] if fUnsigned. len is above k.
 */
uint32_t OutOfRange(const Limb* v, size_t len, size_t k, bool fUnsigned)
{
    const Moduli& m = GetModuli();
    // t = v + (P - 1) / 2 must be in [0, P - 1].
    uint32_t carry = 0, borrow = 0, negative = 0;
    for (size_t i = 0; i < len; i++) {
        const Limb w = v[i] + (i < k && !fUnsigned ? m.half[k][i] : 0) + carry;
        carry = w >> 31;
        const Limb t = w & M31;
        borrow = ((i < k ? m.top[k][i] : 0) - t - borrow) >> 31;
        negative = t >> 30;
    }
    return negative | borrow;
}

/**
 * The field norm of p, which has n coefficients of len limbs: with
 * p = e(x^2) + x o(x^2) it is e(y)^2 - y o(y)^2 modulo y^(n/2) + 1.
 * out takes n / 2 coefficients of wide limbs, exactly.
 */
void FieldNorm(Limb* out, size_t wide, const Limb* p, size_t n, size_t len)
{
    const size_t hn = n >> 1;
    Secret<int64_t> d(n * len), col(hn * wide);
    Digits(d.data(), p, n, len);
    for (size_t i = 0; i < hn; i++) {
        for (size_t j = i; j < hn; j++) {
            // e_i e_j at y^(i + j), o_i o_j at y^(i + j + 1) and subtracted. A wrap negates.
            const int64_t twice = i == j ? 1 : 2;
            size_t k = i + j;
            AddProduct(&col[(k % hn) * wide], &d[2 * i * len], len, &d[2 * j * len], len, k >= hn ? -twice : twice);
            k++;
            AddProduct(&col[(k % hn) * wide], &d[(2 * i + 1) * len], len, &d[(2 * j + 1) * len], len, k >= hn ? twice : -twice);
        }
    }
    Carry(out, col.data(), hn, wide);
}

/**
 * out = a(x^2) b(-x) modulo x^n + 1, exactly, for a of n / 2 coefficients of
 * alen limbs and b of n coefficients of blen limbs.
 */
void Lift(Limb* out, size_t wide, const Limb* a, size_t alen, const Limb* b, size_t blen, size_t n)
{
    const size_t hn = n >> 1;
    Secret<int64_t> da(hn * alen), db(n * blen), col(n * wide);
    Digits(da.data(), a, hn, alen);
    Digits(db.data(), b, n, blen);
    for (size_t i = 0; i < hn; i++) {
        for (size_t j = 0; j < n; j++) {
            const size_t k = 2 * i + j;
            AddProduct(&col[(k % n) * wide], &da[i * alen], alen, &db[j * blen], blen, ((j & 1) ^ (size_t)(k >= n)) ? -1 : 1);
        }
    }
    Carry(out, col.data(), n, wide);
}

/** Keep the low k limbs of each of count values of wide limbs. 1 if any is out of range for k primes. */
uint32_t Narrow(Limb* out, size_t k, const Limb* in, size_t wide, size_t count, bool fUnsigned)
{
    uint32_t bad = 0;
    for (size_t i = 0; i < count; i++) {
        bad |= OutOfRange(in + i * wide, wide, k, fUnsigned);
        memcpy(out + i * k, in + i * wide, k * sizeof(Limb));
    }
    return bad;
}

/** -1 / x modulo 2^31 for odd x. */
uint32_t NegInv31(uint32_t x)
{
    uint32_t y = 2 - x;
    y *= 2 - x * y;
    y *= 2 - x * y;
    y *= 2 - x * y;
    y *= 2 - x * y;
    return M31 & (0 - y);
}

/**
 * (a, b) = (a xa + b xb, a ya + b yb) / 2^31, made non-negative. Bit 0 of the
 * result says a was negated and bit 1 says b was.
 */
uint32_t CoReduce(Limb* a, Limb* b, size_t len, int64_t xa, int64_t xb, int64_t ya, int64_t yb)
{
    int64_t cca = 0, ccb = 0;
    for (size_t i = 0; i < len; i++) {
        const uint64_t za = a[i] * (uint64_t)xa + b[i] * (uint64_t)xb + (uint64_t)cca;
        const uint64_t zb = a[i] * (uint64_t)ya + b[i] * (uint64_t)yb + (uint64_t)ccb;
        if (i > 0) {
            a[i - 1] = (Limb)za & M31;
            b[i - 1] = (Limb)zb & M31;
        }
        // Arithmetic shift of the 64-bit sums.
        cca = (int64_t)((za >> 31) | ((0 - (za >> 63)) << 33));
        ccb = (int64_t)((zb >> 31) | ((0 - (zb >> 63)) << 33));
    }
    a[len - 1] = (Limb)cca;
    b[len - 1] = (Limb)ccb;
    const uint32_t nega = (uint32_t)((uint64_t)cca >> 63), negb = (uint32_t)((uint64_t)ccb >> 63);
    Negate(a, len, nega);
    Negate(b, len, negb);
    return nega | (negb << 1);
}

/** Bring a, in (-2m, 2m) with its sign given, into [0, m). */
void FinishMod(Limb* a, size_t len, const Limb* m, uint32_t neg)
{
    uint32_t cc = 0;
    for (size_t i = 0; i < len; i++) cc = (a[i] - m[i] - cc) >> 31;
    // Add m if negative, subtract it if not below m, else leave.
    const Limb xm = (0 - neg) >> 1;
    const Limb ym = 0 - (neg | (1 - cc));
    cc = neg;
    for (size_t i = 0; i < len; i++) {
        const Limb w = a[i] - ((m[i] ^ xm) & ym) - cc;
        a[i] = w & M31;
        cc = w >> 31;
    }
}

/** As CoReduce, but modulo m: a multiple of m is added to make the division by 2^31 exact. */
void CoReduceMod(Limb* a, Limb* b, const Limb* m, size_t len, uint32_t m0i, int64_t xa, int64_t xb, int64_t ya, int64_t yb)
{
    int64_t cca = 0, ccb = 0;
    const uint32_t fa = ((a[0] * (uint32_t)xa + b[0] * (uint32_t)xb) * m0i) & M31;
    const uint32_t fb = ((a[0] * (uint32_t)ya + b[0] * (uint32_t)yb) * m0i) & M31;
    for (size_t i = 0; i < len; i++) {
        const uint64_t za = a[i] * (uint64_t)xa + b[i] * (uint64_t)xb + m[i] * (uint64_t)fa + (uint64_t)cca;
        const uint64_t zb = a[i] * (uint64_t)ya + b[i] * (uint64_t)yb + m[i] * (uint64_t)fb + (uint64_t)ccb;
        if (i > 0) {
            a[i - 1] = (Limb)za & M31;
            b[i - 1] = (Limb)zb & M31;
        }
        cca = (int64_t)((za >> 31) | ((0 - (za >> 63)) << 33));
        ccb = (int64_t)((zb >> 31) | ((0 - (zb >> 63)) << 33));
    }
    a[len - 1] = (Limb)cca;
    b[len - 1] = (Limb)ccb;
    FinishMod(a, len, m, (uint32_t)((uint64_t)cca >> 63));
    FinishMod(b, len, m, (uint32_t)((uint64_t)ccb >> 63));
}

/**
 * u in [0, y) and v in [0, x) with x u - y v = 1, for odd x and y. False if
 * either is even or they share a factor. A binary GCD run 31 steps at a time
 * on the top and bottom limbs, each batch then applied to the whole numbers.
 */
bool Bezout(Limb* u, Limb* v, const Limb* x, const Limb* y, size_t len)
{
    // a = x u0 - y v0 and b = x u1 - y v1 throughout.
    Limbs u1(y, y + len), v1(x, x + len), a(x, x + len), b(y, y + len);
    Limb *u0 = u, *v0 = v;
    memset(u0, 0, len * sizeof(Limb));
    memset(v0, 0, len * sizeof(Limb));
    u0[0] = 1;
    v1[0]--;
    const uint32_t x0i = NegInv31(x[0]), y0i = NegInv31(y[0]);

    for (uint32_t num = 62 * (uint32_t)len + 30; num >= 30; num -= 30) {
        // The two top limbs of a and b, counted from the highest where either is nonzero.
        uint32_t c0 = 0xffffffff, c1 = 0xffffffff, a0 = 0, a1 = 0, b0 = 0, b1 = 0;
        for (size_t j = len; j-- > 0;) {
            const Limb aw = a[j], bw = b[j];
            a0 ^= (a0 ^ aw) & c0;
            a1 ^= (a1 ^ aw) & c1;
            b0 ^= (b0 ^ bw) & c0;
            b1 ^= (b1 ^ bw) & c1;
            c1 = c0;
            c0 &= (((aw | bw) + M31) >> 31) - 1;
        }
        // If both fit in one limb it is the low one.
        a1 |= a0 & c1;
        a0 &= ~c1;
        b1 |= b0 & c1;
        b0 &= ~c1;
        uint64_t aHi = ((uint64_t)a0 << 31) + a1, bHi = ((uint64_t)b0 << 31) + b1;
        uint32_t aLo = a[0], bLo = b[0];

        int64_t pa = 1, pb = 0, qa = 0, qb = 1;
        for (int i = 0; i < 31; i++) {
            // rt: aHi > bHi. If a is odd, the larger has the smaller subtracted; then an even one is halved.
            const uint64_t rz = bHi - aHi;
            const uint32_t rt = (uint32_t)((rz ^ ((aHi ^ bHi) & (aHi ^ rz))) >> 63);
            const uint32_t oa = (aLo >> i) & 1, ob = (bLo >> i) & 1;
            const uint32_t cAB = oa & ob & rt, cBA = oa & ob & ~rt, cA = cAB | (oa ^ 1);
            aLo -= bLo & (0 - cAB);
            aHi -= bHi & (0 - (uint64_t)cAB);
            pa -= qa & -(int64_t)cAB;
            pb -= qb & -(int64_t)cAB;
            bLo -= aLo & (0 - cBA);
            bHi -= aHi & (0 - (uint64_t)cBA);
            qa -= pa & -(int64_t)cBA;
            qb -= pb & -(int64_t)cBA;
            // The one not halved has its multipliers doubled instead.
            aLo += aLo & (cA - 1);
            pa += pa & ((int64_t)cA - 1);
            pb += pb & ((int64_t)cA - 1);
            aHi ^= (aHi ^ (aHi >> 1)) & (0 - (uint64_t)cA);
            bLo += bLo & (0 - cA);
            qa += qa & -(int64_t)cA;
            qb += qb & -(int64_t)cA;
            bHi ^= (bHi ^ (bHi >> 1)) & ((uint64_t)cA - 1);
        }

        const uint32_t r = CoReduce(a.data(), b.data(), len, pa, pb, qa, qb);
        pa -= (pa + pa) & -(int64_t)(r & 1);
        pb -= (pb + pb) & -(int64_t)(r & 1);
        qa -= (qa + qa) & -(int64_t)(r >> 1);
        qb -= (qb + qb) & -(int64_t)(r >> 1);
        CoReduceMod(u0, u1.data(), y, len, y0i, pa, pb, qa, qb);
        CoReduceMod(v0, v1.data(), x, len, x0i, pa, pb, qa, qb);
    }

    // a is the GCD.
    uint32_t rc = a[0] ^ 1;
    for (size_t j = 1; j < len; j++) rc |= a[j];
    return ((1 - ((rc | (0 - rc)) >> 31)) & x[0] & y[0]) != 0;
}

/** A signed integer of len limbs as a double, summed from the low limb up. */
Fpr BigToFpr(const Limb* x, size_t len)
{
    const uint32_t neg = 0 - SignOf(x, len);
    const Limb xm = neg >> 1;
    uint32_t cc = neg & 1;
    Fpr r = 0;
    for (size_t i = 0; i < len; i++) {
        // Limbs of the magnitude, each with the sign put back.
        uint32_t w = (x[i] ^ xm) + cc;
        cc = w >> 31;
        w &= M31;
        w -= (w << 1) & neg;
        r = FprAdd(r, FprScaled((int32_t)w, 31 * (int)i));
    }
    return r;
}

/** F -= k f 2^(31 sch + scl) modulo x^n + 1. F has Flen limbs in use of a stride. */
void SubScaled(Limb* F, size_t Flen, size_t Fstride, const Limb* f, size_t flen, const int32_t* k, uint32_t sch, uint32_t scl, size_t n)
{
    // k f first, in flen + 2 limbs.
    const size_t plen = flen + 2;
    Secret<int64_t> df(n * flen), col(n * plen);
    Limbs prod(n * plen);
    Digits(df.data(), f, n, flen);
    for (size_t i = 0; i < n; i++) {
        const int64_t ki = k[i];
        const int64_t* d = df.data();
        int64_t* c = &col[i * plen];
        for (size_t j = 0; j < n - i; j++, d += flen, c += plen) AddRow(c, ki, d, flen);
        c = col.data();
        for (size_t j = n - i; j < n; j++, d += flen, c += plen) AddRow(c, -ki, d, flen);
    }
    Carry(prod.data(), col.data(), n, plen);

    for (size_t i = 0; i < n; i++) {
        Limb* x = F + i * Fstride;
        const Limb* y = &prod[i * plen];
        const Limb ysign = (0 - SignOf(y, plen)) >> 1;
        Limb tw = 0;
        uint32_t cc = 0;
        for (size_t u = sch; u < Flen; u++) {
            const Limb wy = u - sch < plen ? y[u - sch] : ysign;
            const Limb w = x[u] - (((wy << scl) & M31) | tw) - cc;
            tw = wy >> (31 - scl);
            x[u] = w & M31;
            cc = w >> 31;
        }
    }
}

/**
 * One level between the deepest and the top two: lift (Fd, Gd) from depth
 * d + 1 and reduce it against (ft, gt) = (f_d, g_d), leaving SMALL[d] limbs.
 */
bool Intermediate(Limbs& Fout, Limbs& Gout, const Limbs& Fd, const Limbs& Gd, const Limbs& ft, const Limbs& gt, unsigned int depth, Falcon512NtruTrace trace, void* ctx)
{
    const unsigned int logn = LOGN - depth;
    const size_t n = (size_t)1 << logn;
    const size_t slen = SMALL[depth], dlen = SMALL[depth + 1], llen = LARGE[depth];

    // F = Fd(x^2) g(-x) and G = Gd(x^2) f(-x).
    Limbs Ft(n * llen), Gt(n * llen);
    {
        const size_t wide = dlen + slen + 1;
        Limbs w(n * wide);
        Lift(w.data(), wide, Fd.data(), dlen, gt.data(), slen, n);
        uint32_t bad = Narrow(Ft.data(), llen, w.data(), wide, n, false);
        Lift(w.data(), wide, Gd.data(), dlen, ft.data(), slen, n);
        bad |= Narrow(Gt.data(), llen, w.data(), wide, n, false);
        if (bad) return false;
    }

    // adj(f) and adj(g) from their top ten limbs, and 1 / (f adj(f) + g adj(g)).
    Secret<Fpr> rt1(n), rt2(n), rt3(n), rt4(n), rt5(n);
    Secret<int32_t> k(n);
    size_t rlen = slen > 10 ? 10 : slen;
    for (size_t i = 0; i < n; i++) {
        rt3[i] = BigToFpr(ft.data() + i * slen + slen - rlen, rlen);
        rt4[i] = BigToFpr(gt.data() + i * slen + slen - rlen, rlen);
    }
    const int scaleFg = 31 * (int)(slen - rlen);
    const int minblFg = BITS_AVG[depth] - 6 * BITS_STD[depth], maxblFg = BITS_AVG[depth] + 6 * BITS_STD[depth];
    FalconFFT(rt3.data(), logn);
    FalconFFT(rt4.data(), logn);
    FalconPolyInvNorm2(rt5.data(), rt3.data(), rt4.data(), logn);
    FalconPolyAdj(rt3.data(), logn);
    FalconPolyAdj(rt4.data(), logn);

    // Each pass takes about 25 bits off F and G: k = round((F adj(f) + G adj(g)) /
    // (f adj(f) + g adj(g))) at the current scale, then (F, G) -= k (f, g).
    size_t FGlen = llen;
    int maxblFG = 31 * (int)llen;
    int scaleK = maxblFG - minblFg;
    for (;;) {
        rlen = FGlen > 10 ? 10 : FGlen;
        const int scaleFG = 31 * (int)(FGlen - rlen);
        for (size_t i = 0; i < n; i++) {
            rt1[i] = BigToFpr(Ft.data() + i * llen + FGlen - rlen, rlen);
            rt2[i] = BigToFpr(Gt.data() + i * llen + FGlen - rlen, rlen);
        }
        FalconFFT(rt1.data(), logn);
        FalconFFT(rt2.data(), logn);
        FalconPolyMul(rt1.data(), rt3.data(), logn);
        FalconPolyMul(rt2.data(), rt4.data(), logn);
        FalconPolyAdd(rt2.data(), rt1.data(), logn);
        FalconPolyMulReal(rt2.data(), rt5.data(), logn);
        FalconInvFFT(rt2.data(), logn);

        // 2^-dc by square and multiply.
        int dc = scaleK - scaleFG + scaleFg;
        Fpr pt = HALF;
        if (dc < 0) {
            dc = -dc;
            pt = TWO;
        }
        Fpr pdc = ONE;
        for (; dc != 0; dc >>= 1) {
            if (dc & 1) pdc = FprMul(pdc, pt);
            pt = FprSqr(pt);
        }
        uint32_t bad = 0;
        for (size_t i = 0; i < n; i++) {
            const Fpr xv = FprMul(rt2[i], pdc);
            bad |= (uint32_t)(1 - (FprLt(PTWO31M1 | NEG, xv) & FprLt(xv, PTWO31M1)));
            k[i] = (int32_t)FprRint(xv);
        }
        if (bad) return false;
        if (trace) trace(ctx, depth, scaleK, FGlen, k.data(), n);

        const uint32_t sch = (uint32_t)(scaleK / 31), scl = (uint32_t)(scaleK % 31);
        SubScaled(Ft.data(), FGlen, llen, ft.data(), slen, k.data(), sch, scl, n);
        SubScaled(Gt.data(), FGlen, llen, gt.data(), slen, k.data(), sch, scl, n);

        // The bound on what is left lets the top limb go once it is spare.
        const int newMaxblFG = scaleK + maxblFg + 10;
        if (newMaxblFG < maxblFG) {
            maxblFG = newMaxblFG;
            if ((int)FGlen * 31 >= maxblFG + 31) FGlen--;
        }
        if (scaleK <= 0) break;
        scaleK -= 25;
        if (scaleK < 0) scaleK = 0;
    }

    // To slen limbs: sign-extend if fewer are in use.
    Fout.assign(n * slen, 0);
    Gout.assign(n * slen, 0);
    for (size_t i = 0; i < n; i++) {
        Limb *F = Ft.data() + i * llen, *G = Gt.data() + i * llen;
        for (size_t j = FGlen; j < slen; j++) {
            F[j] = (0 - (F[FGlen - 1] >> 30)) >> 1;
            G[j] = (0 - (G[FGlen - 1] >> 30)) >> 1;
        }
        memcpy(Fout.data() + i * slen, F, slen * sizeof(Limb));
        memcpy(Gout.data() + i * slen, G, slen * sizeof(Limb));
    }
    return true;
}

/** Depth 1, where everything fits in a double: one rounding step. The results are 32-bit words. */
bool DepthOne(Secret<uint32_t>& Fout, Secret<uint32_t>& Gout, const Limbs& Fd, const Limbs& Gd, const Limbs& ft, const Limbs& gt)
{
    const unsigned int logn = LOGN - 1;
    const size_t n = (size_t)1 << logn;
    const size_t slen = SMALL[1], dlen = SMALL[2], llen = LARGE[1];

    Limbs Ft(n * llen), Gt(n * llen);
    {
        const size_t wide = dlen + slen + 1;
        Limbs w(n * wide);
        Lift(w.data(), wide, Fd.data(), dlen, gt.data(), slen, n);
        uint32_t bad = Narrow(Ft.data(), llen, w.data(), wide, n, false);
        Lift(w.data(), wide, Gd.data(), dlen, ft.data(), slen, n);
        bad |= Narrow(Gt.data(), llen, w.data(), wide, n, false);
        if (bad) return false;
    }

    Secret<Fpr> rt1(n), rt2(n), rt3(n), rt4(n), rt5(n), rt6(n);
    for (size_t i = 0; i < n; i++) {
        rt1[i] = BigToFpr(Ft.data() + i * llen, llen);
        rt2[i] = BigToFpr(Gt.data() + i * llen, llen);
        rt3[i] = BigToFpr(ft.data() + i * slen, slen);
        rt4[i] = BigToFpr(gt.data() + i * slen, slen);
    }
    FalconFFT(rt1.data(), logn);
    FalconFFT(rt2.data(), logn);
    FalconFFT(rt3.data(), logn);
    FalconFFT(rt4.data(), logn);

    // k = round((F adj(f) + G adj(g)) / (f adj(f) + g adj(g)))
    FalconPolyAddMulAdj(rt5.data(), rt1.data(), rt2.data(), rt3.data(), rt4.data(), logn);
    FalconPolyInvNorm2(rt6.data(), rt3.data(), rt4.data(), logn);
    FalconPolyMulReal(rt5.data(), rt6.data(), logn);
    FalconInvFFT(rt5.data(), logn);
    uint32_t bad = 0;
    for (size_t i = 0; i < n; i++) {
        const Fpr z = rt5[i];
        bad |= (uint32_t)(1 - (FprLt(z, PTWO63) & FprLt(PTWO63 | NEG, z)));
        rt5[i] = FprOf(FprRint(z));
    }
    if (bad) return false;
    FalconFFT(rt5.data(), logn);

    // (F, G) -= k (f, g)
    FalconPolyMul(rt3.data(), rt5.data(), logn);
    FalconPolyMul(rt4.data(), rt5.data(), logn);
    FalconPolySub(rt1.data(), rt3.data(), logn);
    FalconPolySub(rt2.data(), rt4.data(), logn);
    FalconInvFFT(rt1.data(), logn);
    FalconInvFFT(rt2.data(), logn);
    Fout.assign(n, 0);
    Gout.assign(n, 0);
    for (size_t i = 0; i < n; i++) {
        Fout[i] = (uint32_t)FprRint(rt1[i]);
        Gout[i] = (uint32_t)FprRint(rt2[i]);
    }
    return true;
}

/** The first prime of the reference, which depth 0 works under. 2^31 is 10239 modulo it. */
const uint32_t P0 = 2147473409u;

/** x modulo P0 for x below 2^62, with no division. */
inline uint32_t ReduceP(uint64_t x)
{
    x = (x >> 31) * 10239 + (x & M31);
    x = (x >> 31) * 10239 + (x & M31);
    return (uint32_t)(x - (P0 & (((x - P0) >> 63) - 1)));
}
inline uint32_t MulP(uint32_t a, uint32_t b) { return ReduceP((uint64_t)a * b); }
inline uint32_t AddP(uint32_t a, uint32_t b)
{
    const uint32_t d = a + b - P0;
    return d + (P0 & (0 - (d >> 31)));
}
inline uint32_t SubP(uint32_t a, uint32_t b)
{
    const uint32_t d = a - b;
    return d + (P0 & (0 - (d >> 31)));
}
/** v modulo P0 for |v| up to 2^32. */
inline uint32_t ToP(int64_t v) { return ReduceP((uint64_t)(v + 4 * (int64_t)P0)); }
/** The residue nearest zero. */
inline int32_t Centre(uint32_t v) { return (int32_t)(v - (P0 & (0 - (((P0 - 1) / 2 - v) >> 31)))); }

/** Powers of a 1024th root of unity modulo P0, in bit-reversed order, and their inverses. */
struct RootsP {
    uint32_t w[N], wi[N], ninv;

    static uint32_t Pow(uint32_t b, uint32_t e)
    {
        uint32_t r = 1;
        for (; e; e >>= 1, b = MulP(b, b)) {
            if (e & 1) r = MulP(r, b);
        }
        return r;
    }

    RootsP()
    {
        uint32_t psi = 0;
        for (uint32_t c = 2; Pow(psi, N) != P0 - 1; c++) psi = Pow(c, (P0 - 1) / (2 * N));
        const uint32_t ipsi = Pow(psi, P0 - 2);
        for (uint32_t i = 0; i < N; i++) {
            uint32_t r = 0;
            for (unsigned int b = 0; b < LOGN; b++) r |= ((i >> b) & 1) << (LOGN - 1 - b);
            w[i] = Pow(psi, r);
            wi[i] = Pow(ipsi, r);
        }
        ninv = Pow((uint32_t)N, P0 - 2);
    }
};

const RootsP& GetRootsP()
{
    static const RootsP roots;
    return roots;
}

/** In place, to the values at the odd powers of the root. */
void NTTP(uint32_t* a)
{
    const RootsP& r = GetRootsP();
    for (size_t len = N / 2, k = 1; len >= 1; len >>= 1) {
        for (size_t start = 0; start < N; start += 2 * len, k++) {
            for (size_t j = start; j < start + len; j++) {
                const uint32_t t = MulP(r.w[k], a[j + len]);
                a[j + len] = SubP(a[j], t);
                a[j] = AddP(a[j], t);
            }
        }
    }
}

void InvNTTP(uint32_t* a)
{
    const RootsP& r = GetRootsP();
    for (size_t len = 1; len < N; len <<= 1) {
        size_t k = N / (2 * len);
        for (size_t start = 0; start < N; start += 2 * len, k++) {
            for (size_t j = start; j < start + len; j++) {
                const uint32_t t = a[j];
                a[j] = AddP(t, a[j + len]);
                a[j + len] = MulP(r.wi[k], SubP(t, a[j + len]));
            }
        }
    }
    for (size_t i = 0; i < N; i++) a[i] = MulP(a[i], r.ninv);
}

/** Depth 0, modulo the first prime only: lift, one rounding step, and the range and equation checks. */
bool DepthZero(int8_t F[N], int8_t G[N], const Secret<uint32_t>& Fd, const Secret<uint32_t>& Gd, const int8_t f[N], const int8_t g[N])
{
    Secret<uint32_t> nf(N), ng(N), nfa(N), nga(N), Ft(N), Gt(N), a(N), b(N);

    // f, g and their adjoints p(1 / x), then f(-x) and g(-x).
    for (size_t i = 0; i < N; i++) {
        nf[i] = ToP(f[i]);
        ng[i] = ToP(g[i]);
        nfa[(N - i) % N] = ToP(i == 0 ? f[0] : -(int)f[i]);
        nga[(N - i) % N] = ToP(i == 0 ? g[0] : -(int)g[i]);
        a[i] = ToP((i & 1) ? -(int)f[i] : (int)f[i]);
        b[i] = ToP((i & 1) ? -(int)g[i] : (int)g[i]);
    }
    NTTP(nf.data());
    NTTP(ng.data());
    NTTP(nfa.data());
    NTTP(nga.data());
    NTTP(a.data());
    NTTP(b.data());

    // F = Fd(x^2) g(-x) and G = Gd(x^2) f(-x). The words from depth 1 count as 31-bit signed.
    for (size_t i = 0; i < N; i++) Ft[i] = Gt[i] = 0;
    for (size_t i = 0; i < N / 2; i++) {
        Ft[2 * i] = ToP((int32_t)(Fd[i] | ((Fd[i] & 0x40000000) << 1)));
        Gt[2 * i] = ToP((int32_t)(Gd[i] | ((Gd[i] & 0x40000000) << 1)));
    }
    NTTP(Ft.data());
    NTTP(Gt.data());
    for (size_t i = 0; i < N; i++) {
        Ft[i] = MulP(Ft[i], b[i]);
        Gt[i] = MulP(Gt[i], a[i]);
    }

    // k = round((F adj(f) + G adj(g)) / (f adj(f) + g adj(g)))
    for (size_t i = 0; i < N; i++) {
        a[i] = AddP(MulP(Ft[i], nfa[i]), MulP(Gt[i], nga[i]));
        b[i] = AddP(MulP(nf[i], nfa[i]), MulP(ng[i], nga[i]));
    }
    InvNTTP(a.data());
    InvNTTP(b.data());
    Secret<Fpr> rn(N), rd(N);
    for (size_t i = 0; i < N; i++) {
        rn[i] = FprOf(Centre(a[i]));
        rd[i] = FprOf(Centre(b[i]));
    }
    FalconFFT(rd.data(), LOGN);
    FalconFFT(rn.data(), LOGN);
    FalconPolyDivReal(rn.data(), rd.data(), LOGN);
    FalconInvFFT(rn.data(), LOGN);
    for (size_t i = 0; i < N; i++) a[i] = ToP((int32_t)FprRint(rn[i]));
    NTTP(a.data());

    // (F, G) -= k (f, g), and f G - g F = q at every point.
    uint32_t bad = 0;
    for (size_t i = 0; i < N; i++) {
        Ft[i] = SubP(Ft[i], MulP(a[i], nf[i]));
        Gt[i] = SubP(Gt[i], MulP(a[i], ng[i]));
        bad |= SubP(MulP(nf[i], Gt[i]), MulP(ng[i], Ft[i])) ^ (uint32_t)Q;
    }
    InvNTTP(Ft.data());
    InvNTTP(Gt.data());
    for (size_t i = 0; i < N; i++) {
        const int32_t Fi = Centre(Ft[i]), Gi = Centre(Gt[i]);
        bad |= ((uint32_t)(Fi + 127) | (uint32_t)(127 - Fi) | (uint32_t)(Gi + 127) | (uint32_t)(127 - Gi)) >> 31;
        F[i] = (int8_t)Fi;
        G[i] = (int8_t)Gi;
    }
    return bad == 0;
}
} // namespace

bool Falcon512SolveNTRU(int8_t F[N], int8_t G[N], const int8_t f[N], const int8_t g[N])
{
    return Falcon512SolveNTRUTraced(F, G, f, g, NULL, NULL);
}

bool Falcon512SolveNTRUTraced(int8_t F[N], int8_t G[N], const int8_t f[N], const int8_t g[N], Falcon512NtruTrace trace, void* ctx)
{
    // The norms f_d and g_d for d from 0 to 9.
    Limbs fd[LOGN + 1], gd[LOGN + 1];
    fd[0].assign(N, 0);
    gd[0].assign(N, 0);
    for (size_t i = 0; i < N; i++) {
        fd[0][i] = (Limb)(int32_t)f[i] & M31;
        gd[0][i] = (Limb)(int32_t)g[i] & M31;
    }
    for (unsigned int d = 0; d < LOGN; d++) {
        const size_t n = N >> d, len = SMALL[d], next = SMALL[d + 1];
        const size_t wide = 2 * len + 1 > next + 1 ? 2 * len + 1 : next + 1;
        Limbs w((n / 2) * wide);
        fd[d + 1].assign((n / 2) * next, 0);
        gd[d + 1].assign((n / 2) * next, 0);
        FieldNorm(w.data(), wide, fd[d].data(), n, len);
        uint32_t bad = Narrow(fd[d + 1].data(), next, w.data(), wide, n / 2, d + 1 == LOGN);
        FieldNorm(w.data(), wide, gd[d].data(), n, len);
        bad |= Narrow(gd[d + 1].data(), next, w.data(), wide, n / 2, d + 1 == LOGN);
        if (bad) return false;
    }

    // Depth 9: f_9 G - g_9 F = 1, scaled by q.
    const size_t deep = SMALL[LOGN];
    Limbs Fd(deep), Gd(deep);
    if (!Bezout(Gd.data(), Fd.data(), fd[LOGN].data(), gd[LOGN].data(), deep)) return false;
    if (MulSmall(Fd.data(), deep, Q) | MulSmall(Gd.data(), deep, Q)) return false;

    for (unsigned int depth = LOGN - 1; depth >= 2; depth--) {
        Limbs Fn, Gn;
        if (!Intermediate(Fn, Gn, Fd, Gd, fd[depth], gd[depth], depth, trace, ctx)) return false;
        Fd.swap(Fn);
        Gd.swap(Gn);
    }
    Secret<uint32_t> F1, G1;
    if (!DepthOne(F1, G1, Fd, Gd, fd[1], gd[1])) return false;
    return DepthZero(F, G, F1, G1, f, g);
}
