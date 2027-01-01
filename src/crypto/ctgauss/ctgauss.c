/* Copyright (c) 2026 xanimo
 * Distributed under the MIT software license, see the accompanying
 * file LICENSE or http://www.opensource.org/licenses/mit-license.php. */

#include "ctgauss.h"

#include <string.h>

/* Multi-limb integers are little-endian arrays of limbs. Nothing below
 * branches on, indexes by or divides by a value derived from a0 or a1. */

/* 64-bit limbs where a 64x64->128 multiply is one constant-time instruction. */
#if defined(__SIZEOF_INT128__) && (defined(__x86_64__) || defined(__aarch64__))
typedef uint64_t limb;
__extension__ typedef unsigned __int128 dlimb;
#define LIMB_BITS 64
#define LIMB256(a, b, c, d, e, f, g, h)                                                        \
    {                                                                                          \
        (limb)(a) | (limb)(b) << 32, (limb)(c) | (limb)(d) << 32, (limb)(e) | (limb)(f) << 32, \
            (limb)(g) | (limb)(h) << 32                                                        \
    }
#else
typedef uint32_t limb;
typedef uint64_t dlimb;
#define LIMB_BITS 32
#define LIMB256(a, b, c, d, e, f, g, h) {a, b, c, d, e, f, g, h}
#endif

#define LIMBS(bits) (((bits) + LIMB_BITS - 1) / LIMB_BITS)
#define N64 LIMBS(64)
#define N128 LIMBS(128)
#define N256 LIMBS(256)
/* limbs of -ln(s) in Q8.256 */
#define NLOG (N256 + 1)
/* limbs of |v| in Q64.128 */
#define NROOT LIMBS(192)
/* limbs of a^2 * K * L */
#define NNUM (N256 + N128 + NLOG)

/* Terms of the atanh series: z^2 < 1/25, so the tail is below 2^-256. */
#define ATANH_TERMS 55

/* floor(ln(2) * 2^256) */
static const limb LN2[N256] = LIMB256(0x8baafa2b, 0x8a0d175b, 0x7298b62d, 0x40f34326,
                                      0x03f2f6af, 0xc9e3b398, 0xd1cf79ab, 0xb17217f7);

/* floor(2^256 / (2j + 1)) for j >= 1; RECIP[0] is 0 and never read */
static const limb RECIP[ATANH_TERMS + 1][N256] = {
#include "recip_table.h"
};

/* A memset the compiler cannot prove dead. The asm form stays inlinable. */
#if defined(__GNUC__)
#define WIPE(array)                                      \
    do {                                                 \
        memset((array), 0, sizeof(array));               \
        __asm__("" : : "r"((void*)(array)) : "memory");  \
    } while (0)
#else
static void* (*const volatile wipe_fn)(void*, int, size_t) = memset;
#define WIPE(array) wipe_fn((array), 0, sizeof(array))
#endif

/* All ones if bit is set. The barrier stops the compiler turning mask selects into branches. */
static inline limb mask_of(limb bit)
{
#if defined(__GNUC__)
    __asm__("" : "+r"(bit) :);
#endif
    return (limb)0 - bit;
}

/* 1 if x is not 0. The barrier keeps an OR over limbs from becoming a vector compare. */
static inline limb nonzero(limb x)
{
#if defined(__GNUC__)
    __asm__("" : "+r"(x) :);
#endif
    return (x | ((limb)0 - x)) >> (LIMB_BITS - 1);
}

static limb add(limb* r, const limb* a, const limb* b, int n)
{
    dlimb c = 0;
    for (int i = 0; i < n; i++) {
        c += (dlimb)a[i] + b[i];
        r[i] = (limb)c;
        c >>= LIMB_BITS;
    }
    return (limb)c;
}

static limb sub(limb* r, const limb* a, const limb* b, int n)
{
    dlimb c = 0;
    for (int i = 0; i < n; i++) {
        c = (dlimb)a[i] - b[i] - c;
        r[i] = (limb)c;
        c = (c >> LIMB_BITS) & 1;
    }
    return (limb)c;
}

/* r = mask ? a : b */
static void select_limbs(limb* r, limb mask, const limb* a, const limb* b, int n)
{
    for (int i = 0; i < n; i++)
        r[i] = b[i] ^ (mask & (a[i] ^ b[i]));
}

/* a = mask ? -a : a */
static void negate(limb* a, limb mask, int n)
{
    dlimb c = mask & 1;
    for (int i = 0; i < n; i++) {
        c += (dlimb)(a[i] ^ mask);
        a[i] = (limb)c;
        c >>= LIMB_BITS;
    }
}

/* r = a << s for a public s. r and a must not overlap. */
static void shl(limb* r, const limb* a, int n, unsigned int s)
{
    const int words = (int)(s / LIMB_BITS);
    const unsigned int bits = s % LIMB_BITS;
    for (int i = 0; i < n; i++) {
        dlimb v = 0;
        if (i >= words) v = (dlimb)a[i - words] << bits;
        if (i > words) v |= ((dlimb)a[i - words - 1] << bits) >> LIMB_BITS;
        r[i] = (limb)v;
    }
}

/* a = a << bits | in for bits of 1 or 2 */
static void shl_in(limb* a, int n, unsigned int bits, limb in)
{
    for (int i = 0; i < n; i++) {
        const limb next = a[i] >> (LIMB_BITS - bits);
        a[i] = (a[i] << bits) | in;
        in = next;
    }
}

/* r = a * b. r has na + nb limbs and must not overlap a or b. */
static void mul(limb* r, const limb* a, int na, const limb* b, int nb)
{
    memset(r, 0, sizeof(limb) * (size_t)(na + nb));
    for (int i = 0; i < na; i++) {
        dlimb c = 0;
        for (int j = 0; j < nb; j++) {
            c += (dlimb)a[i] * b[j] + r[i + j];
            r[i + j] = (limb)c;
            c >>= LIMB_BITS;
        }
        r[i + nb] = (limb)c;
    }
}

/* r = floor(a * b / 2^256) */
static void mul_hi(limb* r, const limb* a, const limb* b)
{
    limb t[2 * N256];
    mul(t, a, N256, b, N256);
    memcpy(r, t + N256, sizeof(limb) * N256);
    WIPE(t);
}

/* Bits [pos, pos + 2) of a, which must lie in one limb. */
static inline limb bits_at(const limb* a, int pos) { return a[pos / LIMB_BITS] >> (pos % LIMB_BITS); }

/* q = floor(num / den) by restoring division. den is nd limbs with its top bit clear. */
static void divide(limb* q, const limb* num, int nn, const limb* den, int nd)
{
    limb rem[N256 + 1], t[N256 + 1];
    memset(rem, 0, sizeof(rem));
    memset(q, 0, sizeof(limb) * (size_t)nn);
    for (int i = LIMB_BITS * nn - 1; i >= 0; i--) {
        shl_in(rem, nd, 1, bits_at(num, i) & 1);
        const limb ge = 1 ^ sub(t, rem, den, nd);
        select_limbs(rem, mask_of(ge), t, rem, nd);
        q[i / LIMB_BITS] |= ge << (i % LIMB_BITS);
    }
    WIPE(rem);
    WIPE(t);
}

/* root = floor(sqrt(rad)), digit by digit. rad is 2 * NROOT limbs. */
static void isqrt(limb* root, const limb* rad)
{
    limb rem[NROOT + 1], r[NROOT + 1], trial[NROOT + 1], t[NROOT + 1];
    memset(rem, 0, sizeof(rem));
    memset(r, 0, sizeof(r));
    for (int i = LIMB_BITS * NROOT - 1; i >= 0; i--) {
        shl_in(rem, NROOT + 1, 2, bits_at(rad, 2 * i) & 3);
        memcpy(trial, r, sizeof(trial));
        shl_in(trial, NROOT + 1, 2, 1);
        const limb ge = 1 ^ sub(t, rem, trial, NROOT + 1);
        select_limbs(rem, mask_of(ge), t, rem, NROOT + 1);
        shl_in(r, NROOT + 1, 1, ge);
    }
    memcpy(root, r, sizeof(limb) * NROOT);
    WIPE(rem);
    WIPE(r);
    WIPE(trial);
    WIPE(t);
}

/* -ln(S / 2^254) in Q8.256 for 0 < S < 2^254 */
static void neg_log(limb* L, const limb* S)
{
    /* len is the bit length of S */
    limb len = 0;
    for (int i = 0; i < 256; i++) {
        const limb bit = bits_at(S, i) & 1;
        len ^= mask_of(bit) & (len ^ (limb)(i + 1));
    }

    /* N = S << (256 - len), so bit 255 is set */
    limb N[N256 + 1], t[N256];
    memcpy(N, S, sizeof(limb) * N256);
    N[N256] = 0;
    const limb sh = 256 - len;
    for (int b = 0; b < 8; b++) {
        shl(t, N, N256, 1u << b);
        select_limbs(N, mask_of((sh >> b) & 1), t, N, N256);
    }

    /* S / 2^254 = m * 2^-e with m in [3/4, 3/2), which keeps ln(m) free of cancellation */
    const limb hi = bits_at(N, 254) & 1;
    limb e = 255 - len - hi;

    /* m = N / one with one = 2^256 if hi, else 2^255. |m - 1| and m + 1 scaled by one. */
    limb one[N256 + 1], d[N256 + 1], num[2 * N256], den[N256 + 1];
    memset(one, 0, sizeof(one));
    one[N256] = hi;
    one[N256 - 1] = (hi ^ 1) << (LIMB_BITS - 1);
    sub(d, N, one, N256 + 1);
    negate(d, mask_of(hi), N256 + 1);
    memset(num, 0, sizeof(num));
    memcpy(num + N256, d, sizeof(limb) * N256);
    add(den, N, one, N256 + 1);

    /* z = |m - 1| / (m + 1) in Q0.256, at most 1/5 */
    limb q[2 * N256], z[N256], w[N256], acc[N256];
    divide(q, num, 2 * N256, den, N256 + 1);
    memcpy(z, q, sizeof(z));

    /* atanh(z) = z + z * sum_{j>=1} z^2j / (2j + 1) */
    mul_hi(w, z, z);
    memcpy(acc, RECIP[ATANH_TERMS], sizeof(acc));
    for (int j = ATANH_TERMS - 1; j >= 1; j--) {
        mul_hi(t, acc, w);
        add(acc, t, RECIP[j], N256);
    }
    mul_hi(t, acc, w);
    mul_hi(acc, z, t);
    add(acc, acc, z, N256);

    /* L = e * ln(2) - ln(m), and ln(m) = +-2 * atanh(z) is negative when hi */
    limb lnm[NLOG];
    memcpy(lnm, acc, sizeof(acc));
    lnm[N256] = 0;
    shl_in(lnm, NLOG, 1, 0);
    negate(lnm, mask_of(hi ^ 1), NLOG);
    mul(L, LN2, N256, &e, 1);
    add(L, L, lnm, NLOG);

    WIPE(N);
    WIPE(t);
    WIPE(one);
    WIPE(d);
    WIPE(num);
    WIPE(den);
    WIPE(q);
    WIPE(z);
    WIPE(w);
    WIPE(acc);
    WIPE(lnm);
    len = e = 0;
}

int ctgauss_pair(const uint64_t a0[2], const uint64_t a1[2], unsigned int lg_sigma2, int64_t out[2])
{
    out[0] = out[1] = 0;
    if (lg_sigma2 > CTGAUSS_MAX_LG_SIGMA2) return 0;

    const uint64_t* const in[2] = {a0, a1};
    limb neg[2], sq[2][N256], S[N256];
    for (int i = 0; i < 2; i++) {
        limb m[N128];
        for (int j = 0; j < N128; j++)
            m[j] = (limb)(in[i][j * LIMB_BITS / 64] >> (j * LIMB_BITS % 64));
        neg[i] = m[N128 - 1] >> (LIMB_BITS - 1);
        negate(m, mask_of(neg[i]), N128);
        mul(sq[i], m, N128, m, N128);
        WIPE(m);
    }
    add(S, sq[0], sq[1], N256);

    /* accept if 0 < S < 2^254; otherwise carry on with S = 1 and a = 0 */
    limb any = 0;
    for (int j = 0; j < N256; j++)
        any |= S[j];
    const limb accept = nonzero(any) & (1 ^ nonzero(bits_at(S, 254) & 3));
    const limb keep = mask_of(accept);
    for (int j = 0; j < N256; j++) {
        S[j] &= keep;
        sq[0][j] &= keep;
        sq[1][j] &= keep;
    }
    S[0] |= accept ^ 1;

    limb L[NLOG];
    neg_log(L, S);

    /* v^2 = a^2 * (12 * 2^lg - 1) * L / (6 * S) */
    limb k[N128], den[N256 + 1];
    const limb three[N128] = {3}, one[N128] = {1};
    shl(k, three, N128, lg_sigma2 + 2);
    sub(k, k, one, N128);
    const limb six = 6;
    mul(den, S, N256, &six, 1);

    for (int i = 0; i < 2; i++) {
        limb ak[N256 + N128], num[NNUM], q[NNUM], root[NROOT], half[NROOT], tie[NROOT];
        mul(ak, sq[i], N256, k, N128);
        mul(num, ak, N256 + N128, L, NLOG);
        divide(q, num, NNUM, den, N256 + 1);

        /* q is v^2 in Q.256 and below 2^361, so root is |v| in Q.128 */
        isqrt(root, q);

        /* floor(v + 1/2), which for v < 0 is -ceil(|v| - 1/2) */
        memset(half, 0, sizeof(half));
        memset(tie, 0, sizeof(tie));
        half[127 / LIMB_BITS] = (limb)1 << (127 % LIMB_BITS);
        tie[0] = neg[i];
        add(root, root, half, NROOT);
        sub(root, root, tie, NROOT);
        uint64_t n = 0;
        for (int j = 0; j < N64; j++)
            n |= (uint64_t)root[N128 + j] << (j * LIMB_BITS);
        const uint64_t sign = 0 - (uint64_t)neg[i];
        out[i] = (int64_t)((n ^ sign) - sign);

        WIPE(ak);
        WIPE(num);
        WIPE(q);
        WIPE(root);
        WIPE(tie);
    }

    const int ok = accept != 0;
    WIPE(neg);
    WIPE(sq);
    WIPE(S);
    WIPE(L);
    WIPE(den);
    return ok;
}

int ctgauss_from_stream(const uint8_t* stream, size_t len, unsigned int lg_sigma2,
                        int64_t* out, size_t n, size_t* consumed)
{
    if (!stream || !out || lg_sigma2 > CTGAUSS_MAX_LG_SIGMA2 || (n & 1)) return 0;

    size_t pos = 0;
    for (size_t i = 0; i < n;) {
        if (len - pos < 32) {
            /* public failure: drop the samples already written */
            for (size_t j = 0; j < i; j++)
                out[j] = 0;
            if (consumed) *consumed = pos;
            return 0;
        }
        uint64_t a[4] = {0, 0, 0, 0};
        for (int j = 0; j < 32; j++)
            a[j >> 3] |= (uint64_t)stream[pos + j] << (8 * (j & 7));
        pos += 32;

        int64_t v[2];
        const int ok = ctgauss_pair(a, a + 2, lg_sigma2, v);
        WIPE(a);
        if (!ok) continue;
        out[i++] = v[0];
        out[i++] = v[1];
        WIPE(v);
    }
    if (consumed) *consumed = pos;
    return 1;
}
