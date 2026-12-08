// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon512_fpr.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

extern "C" {
uint64_t PQCLEAN_FALCON512_CLEAN_fpr_add(uint64_t, uint64_t);
uint64_t PQCLEAN_FALCON512_CLEAN_fpr_mul(uint64_t, uint64_t);
uint64_t PQCLEAN_FALCON512_CLEAN_fpr_div(uint64_t, uint64_t);
uint64_t PQCLEAN_FALCON512_CLEAN_fpr_sqrt(uint64_t);
uint64_t PQCLEAN_FALCON512_CLEAN_fpr_scaled(int64_t, int);
}

namespace
{
uint64_t state = 0x9e3779b97f4a7c15ULL;

uint64_t Next()
{
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

/** A normal number with exponent field in [lo, hi] and a significand that is often sparse or dense. */
Fpr Random(int lo, int hi)
{
    uint64_t m = Next();
    switch (Next() % 4) {
    case 0: m &= ~(((uint64_t)1 << (Next() % 53)) - 1); break;
    case 1: m |= ((uint64_t)1 << (Next() % 53)) - 1; break;
    case 2: m = Next() % 4; break;
    default: break;
    }
    return ((Next() & 1) << 63) | ((uint64_t)(lo + Next() % (hi - lo + 1)) << 52) | (m & (((uint64_t)1 << 52) - 1));
}

/** floor(n / 4) for any sign. */
int64_t FloorQuarter(int64_t n) { return (n - (((n % 4) + 4) % 4)) / 4; }
} // namespace

BOOST_FIXTURE_TEST_SUITE(falcon512_fpr_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(fpr_known_values)
{
    const Fpr one = FprOf(1), two = FprOf(2), three = FprOf(3);
    BOOST_CHECK_EQUAL(one, 0x3ff0000000000000ULL);
    BOOST_CHECK_EQUAL(FprOf(-12289), 0xc0c8008000000000ULL);
    BOOST_CHECK_EQUAL(FprOf(0), 0ULL);
    BOOST_CHECK_EQUAL(FprSqrt(two), 0x3ff6a09e667f3bcdULL);
    BOOST_CHECK_EQUAL(FprDiv(one, three), 0x3fd5555555555555ULL);
    BOOST_CHECK_EQUAL(FprInv(three), 0x3fd5555555555555ULL);
    // 0.1 + 0.2
    BOOST_CHECK_EQUAL(FprAdd(0x3fb999999999999aULL, 0x3fc999999999999aULL), 0x3fd3333333333334ULL);
    BOOST_CHECK_EQUAL(FprSub(three, three), 0ULL);
    BOOST_CHECK_EQUAL(FprMul(three, FprNeg(three)), FprOf(-9));
    // The largest and smallest 64-bit integers round to powers of two.
    BOOST_CHECK_EQUAL(FprOf(INT64_MAX), 0x43e0000000000000ULL);
    BOOST_CHECK_EQUAL(FprOf(INT64_MIN), 0xc3e0000000000000ULL);
    // A result below the smallest normal number is zero.
    BOOST_CHECK_EQUAL(FprMul(FprScaled(1, -600), FprScaled(1, -600)), 0ULL);
    BOOST_CHECK_EQUAL(FprHalf(FprScaled(1, -1022)), 0ULL);
    BOOST_CHECK_EQUAL(FprScaled(1, -1022), 0x0010000000000000ULL);
}

BOOST_AUTO_TEST_CASE(fpr_matches_vendored)
{
    for (int i = 0; i < 300000; i++) {
        // Every third round works near the bottom of the exponent range.
        const bool small = i % 3 == 0;
        Fpr x = small ? Random(1, 80) : Random(900, 1140);
        Fpr y = small ? Random(1, 80) : Random(900, 1140);
        if (i % 4 == 1) y = (x & ~(uint64_t)0xfff) | (Next() & 0xfff) | ((Next() & 1) << 63); // cancellation
        if (i % 16 == 2) x &= (uint64_t)1 << 63; // a zero
        if (i % 16 == 3) y &= (uint64_t)1 << 63;
        BOOST_REQUIRE_EQUAL(FprAdd(x, y), PQCLEAN_FALCON512_CLEAN_fpr_add(x, y));
        BOOST_REQUIRE_EQUAL(FprSub(x, y), PQCLEAN_FALCON512_CLEAN_fpr_add(x, y ^ ((uint64_t)1 << 63)));
        BOOST_REQUIRE_EQUAL(FprMul(x, y), PQCLEAN_FALCON512_CLEAN_fpr_mul(x, y));
        const Fpr mx = Random(470, 560), my = Random(470, 560);
        BOOST_REQUIRE_EQUAL(FprMul(mx, my), PQCLEAN_FALCON512_CLEAN_fpr_mul(mx, my));
        const Fpr d = Random(900, 1140);
        if ((x << 1) != 0) {
            // The vendored quotient of a zero ignores the divisor's sign.
            BOOST_REQUIRE_EQUAL(FprDiv(x, d), PQCLEAN_FALCON512_CLEAN_fpr_div(x, d));
        }
        const Fpr p = x & ~((uint64_t)1 << 63);
        BOOST_REQUIRE_EQUAL(FprSqrt(p), PQCLEAN_FALCON512_CLEAN_fpr_sqrt(p));
        const int64_t n = (int64_t)Next() >> (Next() % 64);
        // Down past the smallest normal number, and up short of overflow.
        const int sc = (int)(Next() % 2100) - 1150;
        BOOST_REQUIRE_EQUAL(FprScaled(n, sc), PQCLEAN_FALCON512_CLEAN_fpr_scaled(n, sc));
    }
}

BOOST_AUTO_TEST_CASE(fpr_integer_conversions)
{
    for (int i = 0; i < 300000; i++) {
        // n / 4 is exact for n below 2^53, and covers every tie and near-tie.
        const int64_t n = ((int64_t)Next() >> 11) >> (Next() % 53);
        const Fpr x = FprScaled(n, -2);
        const int64_t floor = FloorQuarter(n), rem = n - 4 * floor;
        const int64_t rint = floor + (rem > 2 || (rem == 2 && (floor & 1)) ? 1 : 0);
        BOOST_REQUIRE_EQUAL(FprFloor(x), floor);
        BOOST_REQUIRE_EQUAL(FprTrunc(x), n / 4);
        BOOST_REQUIRE_EQUAL(FprRint(x), rint);

        // Integers up to 2^63 survive the round trip once rounded to 53 bits.
        const int64_t big = (int64_t)Next() >> (Next() % 64);
        const Fpr b = FprOf(big);
        BOOST_REQUIRE_EQUAL(FprOf(FprRint(b) == INT64_MIN ? INT64_MIN : FprRint(b)), b);
        if (big > -((int64_t)1 << 53) && big < ((int64_t)1 << 53)) {
            BOOST_REQUIRE_EQUAL(FprRint(b), big);
            BOOST_REQUIRE_EQUAL(FprFloor(b), big);
            BOOST_REQUIRE_EQUAL(FprTrunc(b), big);
        }
        // Far below one in magnitude.
        const Fpr tiny = Random(1, 1000);
        BOOST_REQUIRE_EQUAL(FprRint(tiny), 0);
        BOOST_REQUIRE_EQUAL(FprTrunc(tiny), 0);
        BOOST_REQUIRE_EQUAL(FprFloor(tiny), (tiny >> 63) ? -1 : 0);

        const int64_t m = ((int64_t)Next() >> 11) >> (Next() % 53);
        const int sc = (int)(Next() % 200) - 100;
        BOOST_REQUIRE_EQUAL(FprLt(FprScaled(n, sc), FprScaled(m, sc)), n < m ? 1 : 0);
        BOOST_REQUIRE_EQUAL(FprLt(x, x), 0);
        BOOST_REQUIRE_EQUAL(FprNeg(x), n == 0 ? (uint64_t)1 << 63 : FprScaled(-n, -2));
        BOOST_REQUIRE_EQUAL(FprHalf(x), FprScaled(n, -3));
        BOOST_REQUIRE_EQUAL(FprDouble(x), FprScaled(n, -1));
        BOOST_REQUIRE_EQUAL(FprSqr(x), FprMul(x, x));
    }
    BOOST_CHECK_EQUAL(FprLt(0, (uint64_t)1 << 63), 0);
    BOOST_CHECK_EQUAL(FprLt((uint64_t)1 << 63, 0), 0);
    BOOST_CHECK_EQUAL(FprFloor((uint64_t)1 << 63), 0);
}

BOOST_AUTO_TEST_SUITE_END()
