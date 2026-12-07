// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/rounded_gaussian.h"

#include <assert.h>
#include <string.h>

// Multi-limb integers are little-endian arrays of limbs. Nothing below
// branches on, indexes by or divides by a value derived from a0 or a1.

namespace {

// 64-bit limbs where a 64x64->128 multiply is one constant-time instruction.
#if defined(__SIZEOF_INT128__) && (defined(__x86_64__) || defined(__aarch64__))
typedef uint64_t limb;
__extension__ typedef unsigned __int128 dlimb;
#define LIMB_BITS 64
#define LIMB256(a, b, c, d, e, f, g, h)                                                   \
    {                                                                                     \
        (limb)(a) | (limb)(b) << 32, (limb)(c) | (limb)(d) << 32, (limb)(e) | (limb)(f) << 32, \
            (limb)(g) | (limb)(h) << 32                                                   \
    }
#else
typedef uint32_t limb;
typedef uint64_t dlimb;
#define LIMB_BITS 32
#define LIMB256(a, b, c, d, e, f, g, h) {a, b, c, d, e, f, g, h}
#endif

#define LIMBS(bits) (((bits) + LIMB_BITS - 1) / LIMB_BITS)

const int N64 = LIMBS(64);
const int N128 = LIMBS(128);
const int N256 = LIMBS(256);
/** Limbs of -ln(s) in Q8.256 */
const int NLOG = N256 + 1;
/** Limbs of |v| in Q64.128 */
const int NROOT = LIMBS(192);
/** Limbs of a^2 * K * L */
const int NNUM = 2 * N128 + NLOG;

/** Terms of the atanh series: z^2 < 1/25, so the tail is below 2^-256. */
const int ATANH_TERMS = 55;

/** floor(ln(2) * 2^256) */
const limb LN2[N256] = LIMB256(0x8baafa2b, 0x8a0d175b, 0x7298b62d, 0x40f34326,
                               0x03f2f6af, 0xc9e3b398, 0xd1cf79ab, 0xb17217f7);

/** 1 in Q2.254 */
const limb ONE[N256] = LIMB256(0, 0, 0, 0, 0, 0, 0, 0x40000000);

/** All ones if bit is set. The barrier stops the compiler turning mask selects into branches. */
inline limb Mask(limb bit)
{
#if defined(__GNUC__)
    __asm__("" : "+r"(bit) :);
#endif
    return (limb)0 - bit;
}
inline limb NonZero(limb x) { return (x | ((limb)0 - x)) >> (LIMB_BITS - 1); }

limb Add(limb* r, const limb* a, const limb* b, int n)
{
    dlimb c = 0;
    for (int i = 0; i < n; i++) {
        c += (dlimb)a[i] + b[i];
        r[i] = (limb)c;
        c >>= LIMB_BITS;
    }
    return (limb)c;
}

limb Sub(limb* r, const limb* a, const limb* b, int n)
{
    dlimb c = 0;
    for (int i = 0; i < n; i++) {
        c = (dlimb)a[i] - b[i] - c;
        r[i] = (limb)c;
        c = (c >> LIMB_BITS) & 1;
    }
    return (limb)c;
}

/** r = mask ? a : b */
void Select(limb* r, limb mask, const limb* a, const limb* b, int n)
{
    for (int i = 0; i < n; i++)
        r[i] = b[i] ^ (mask & (a[i] ^ b[i]));
}

/** a = mask ? -a : a */
void Negate(limb* a, limb mask, int n)
{
    dlimb c = mask & 1;
    for (int i = 0; i < n; i++) {
        c += (dlimb)(a[i] ^ mask);
        a[i] = (limb)c;
        c >>= LIMB_BITS;
    }
}

/** r = a << s for a public s. r and a must not overlap. */
void Shl(limb* r, const limb* a, int n, unsigned int s)
{
    const int words = s / LIMB_BITS;
    const unsigned int bits = s % LIMB_BITS;
    for (int i = 0; i < n; i++) {
        dlimb v = 0;
        if (i >= words) v = (dlimb)a[i - words] << bits;
        if (i > words) v |= ((dlimb)a[i - words - 1] << bits) >> LIMB_BITS;
        r[i] = (limb)v;
    }
}

/** a = a << bits | in for bits of 1 or 2 */
void ShlIn(limb* a, int n, unsigned int bits, limb in)
{
    for (int i = 0; i < n; i++) {
        const limb next = a[i] >> (LIMB_BITS - bits);
        a[i] = (a[i] << bits) | in;
        in = next;
    }
}

/** r = a * b. r has na + nb limbs and must not overlap a or b. */
void Mul(limb* r, const limb* a, int na, const limb* b, int nb)
{
    memset(r, 0, sizeof(limb) * (na + nb));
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

/** r = floor(a * b / 2^256) */
void MulHi(limb* r, const limb* a, const limb* b)
{
    limb t[2 * N256];
    Mul(t, a, N256, b, N256);
    memcpy(r, t + N256, sizeof(limb) * N256);
}

/** Bits [pos, pos + 2) of a, which must lie in one limb. */
inline limb Bits(const limb* a, int pos) { return a[pos / LIMB_BITS] >> (pos % LIMB_BITS); }

/** q = floor(num / den) by restoring division. den is nd limbs with its top bit clear. */
void Div(limb* q, const limb* num, int nn, const limb* den, int nd)
{
    limb rem[N256 + 1], t[N256 + 1];
    memset(rem, 0, sizeof(rem));
    memset(q, 0, sizeof(limb) * nn);
    for (int i = LIMB_BITS * nn - 1; i >= 0; i--) {
        ShlIn(rem, nd, 1, Bits(num, i) & 1);
        const limb ge = 1 ^ Sub(t, rem, den, nd);
        Select(rem, Mask(ge), t, rem, nd);
        q[i / LIMB_BITS] |= ge << (i % LIMB_BITS);
    }
}

/** root = floor(sqrt(rad)), digit by digit. rad is 2 * NROOT limbs. */
void Sqrt(limb* root, const limb* rad)
{
    limb rem[NROOT + 1], r[NROOT + 1], trial[NROOT + 1], t[NROOT + 1];
    memset(rem, 0, sizeof(rem));
    memset(r, 0, sizeof(r));
    for (int i = LIMB_BITS * NROOT - 1; i >= 0; i--) {
        ShlIn(rem, NROOT + 1, 2, Bits(rad, 2 * i) & 3);
        memcpy(trial, r, sizeof(trial));
        ShlIn(trial, NROOT + 1, 2, 1);
        const limb ge = 1 ^ Sub(t, rem, trial, NROOT + 1);
        Select(rem, Mask(ge), t, rem, NROOT + 1);
        ShlIn(r, NROOT + 1, 1, ge);
    }
    memcpy(root, r, sizeof(limb) * NROOT);
}

/** floor(2^256 / (2j + 1)). Built from public values only. */
struct RecipTable {
    limb v[ATANH_TERMS + 1][N256];
    RecipTable()
    {
        memset(v, 0, sizeof(v));
        for (int j = 1; j <= ATANH_TERMS; j++) {
            dlimb rem = 1;
            for (int i = N256 - 1; i >= 0; i--) {
                rem <<= LIMB_BITS;
                v[j][i] = (limb)(rem / (2 * j + 1));
                rem %= 2 * j + 1;
            }
        }
    }
};

const RecipTable& Recip()
{
    static const RecipTable table;
    return table;
}

/** -ln(S / 2^126) in Q8.256 for 0 < S < 2^126 */
void NegLog(limb* L, const limb* S)
{
    // len is the bit length of S
    limb len = 0;
    for (int i = 0; i < 128; i++) {
        const limb bit = Bits(S, i) & 1;
        len ^= Mask(bit) & (len ^ (limb)(i + 1));
    }

    // N = S << (128 - len), so bit 127 is set
    limb N[N256], t[N256];
    memset(N, 0, sizeof(N));
    memcpy(N, S, sizeof(limb) * N128);
    const limb sh = 128 - len;
    for (int b = 0; b < 7; b++) {
        Shl(t, N, N128, 1u << b);
        Select(N, Mask((sh >> b) & 1), t, N, N128);
    }

    // S / 2^126 = m * 2^-e with m in [3/4, 3/2), which keeps ln(m) free of cancellation
    const limb hi = Bits(N, 126) & 1;
    limb e = 127 - len - hi;

    // m, |m - 1| and m + 1 in Q2.254
    limb m[N256], num[2 * N256], den[N256 + 1];
    Shl(t, N, N256, 126);
    Shl(m, N, N256, 127);
    Select(m, Mask(hi), t, m, N256);
    memset(num, 0, sizeof(num));
    Sub(num + N256, m, ONE, N256);
    Negate(num + N256, Mask(hi), N256);
    den[N256] = Add(den, m, ONE, N256);

    // z = |m - 1| / (m + 1) in Q0.256, at most 1/5
    limb q[2 * N256], z[N256], w[N256], acc[N256];
    Div(q, num, 2 * N256, den, N256 + 1);
    memcpy(z, q, sizeof(z));

    // atanh(z) = z + z * sum_{j>=1} z^2j / (2j + 1)
    const RecipTable& recip = Recip();
    MulHi(w, z, z);
    memcpy(acc, recip.v[ATANH_TERMS], sizeof(acc));
    for (int j = ATANH_TERMS - 1; j >= 1; j--) {
        MulHi(t, acc, w);
        Add(acc, t, recip.v[j], N256);
    }
    MulHi(t, acc, w);
    MulHi(acc, z, t);
    Add(acc, acc, z, N256);

    // L = e * ln(2) - ln(m), and ln(m) = +-2 * atanh(z) is negative when hi
    limb lnm[NLOG];
    memcpy(lnm, acc, sizeof(acc));
    lnm[N256] = 0;
    ShlIn(lnm, NLOG, 1, 0);
    Negate(lnm, Mask(hi ^ 1), NLOG);
    Mul(L, LN2, N256, &e, 1);
    Add(L, L, lnm, NLOG);
}

void Split64(limb* r, uint64_t v)
{
    for (int j = 0; j < N64; j++)
        r[j] = (limb)(v >> (j * LIMB_BITS));
}

} // namespace

bool RoundedGaussianPair(int64_t a0, int64_t a1, unsigned int lg_sigma2, int64_t out[2])
{
    assert(lg_sigma2 <= ROUNDED_GAUSSIAN_MAX_LG_SIGMA2);

    const uint64_t in[2] = {(uint64_t)a0, (uint64_t)a1};
    limb neg[2], sq[2][N128], S[N128];
    for (int i = 0; i < 2; i++) {
        const uint64_t sign = 0 - (in[i] >> 63);
        limb m[N64];
        Split64(m, (in[i] ^ sign) - sign);
        neg[i] = (limb)(in[i] >> 63);
        Mul(sq[i], m, N64, m, N64);
    }
    Add(S, sq[0], sq[1], N128);

    // accept if 0 < S < 2^126; otherwise carry on with S = 1 and a = 0
    limb any = 0;
    for (int j = 0; j < N128; j++)
        any |= S[j];
    const limb accept = NonZero(any) & (1 ^ NonZero(Bits(S, 126) & 3));
    const limb keep = Mask(accept);
    for (int j = 0; j < N128; j++) {
        S[j] &= keep;
        sq[0][j] &= keep;
        sq[1][j] &= keep;
    }
    S[0] |= accept ^ 1;

    limb L[NLOG];
    NegLog(L, S);

    // v^2 = a^2 * (12 * 2^lg - 1) * L / (6 * S)
    limb k[N128], den[N128 + 1];
    limb three[N128] = {3}, one[N128] = {1};
    Shl(k, three, N128, lg_sigma2 + 2);
    Sub(k, k, one, N128);
    const limb six = 6;
    Mul(den, S, N128, &six, 1);

    for (int i = 0; i < 2; i++) {
        limb ak[2 * N128], num[NNUM], q[NNUM], root[NROOT], half[NROOT], tie[NROOT];
        Mul(ak, sq[i], N128, k, N128);
        Mul(num, ak, 2 * N128, L, NLOG);
        Div(q, num, NNUM, den, N128 + 1);

        // q is v^2 in Q.256 and below 2^360, so root is |v| in Q.128
        Sqrt(root, q);

        // floor(v + 1/2), which for v < 0 is -ceil(|v| - 1/2)
        memset(half, 0, sizeof(half));
        memset(tie, 0, sizeof(tie));
        half[127 / LIMB_BITS] = (limb)1 << (127 % LIMB_BITS);
        tie[0] = neg[i];
        Add(root, root, half, NROOT);
        Sub(root, root, tie, NROOT);
        uint64_t n = 0;
        for (int j = 0; j < N64; j++)
            n |= (uint64_t)root[N128 + j] << (j * LIMB_BITS);
        const uint64_t sign = 0 - (uint64_t)neg[i];
        out[i] = (int64_t)((n ^ sign) - sign);
    }
    return accept != 0;
}

bool RoundedGaussianFromStream(const unsigned char* stream, size_t len, unsigned int lg_sigma2,
                               int64_t* out, size_t n, size_t* consumed)
{
    if (lg_sigma2 > ROUNDED_GAUSSIAN_MAX_LG_SIGMA2 || (n & 1)) return false;

    size_t pos = 0;
    for (size_t i = 0; i < n;) {
        if (len - pos < 16) return false;
        uint64_t a[2] = {0, 0};
        for (int j = 0; j < 16; j++)
            a[j >> 3] |= (uint64_t)stream[pos + j] << (8 * (j & 7));
        pos += 16;

        int64_t v[2];
        if (!RoundedGaussianPair((int64_t)a[0], (int64_t)a[1], lg_sigma2, v)) continue;
        out[i++] = v[0];
        out[i++] = v[1];
    }
    if (consumed) *consumed = pos;
    return true;
}
