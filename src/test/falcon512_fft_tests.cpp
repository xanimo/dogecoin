// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon512_fft.h"

#include "crypto/common.h"
#include "crypto/sha256.h"
#include "utilstrencodings.h"
#include "test/test_bitcoin.h"

#include <string>

#include <vector>

#include <boost/test/unit_test.hpp>

namespace
{
typedef std::vector<Fpr> Poly;

uint64_t state = 0x243f6a8885a308d3ULL;

uint64_t Next()
{
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

/** A running SHA256 of what a test computes, to compare with the digest recorded for it. */
struct Pin {
    CSHA256 h;
    void Put(uint64_t v) { unsigned char b[8]; WriteLE64(b, v); h.Write(b, 8); }
    void Put(const std::vector<Fpr>& v) { for (size_t i = 0; i < v.size(); i++) Put((uint64_t)v[i]); }
    std::string Hex() { unsigned char d[32]; h.Finalize(d); return HexStr(d, d + 32); }
};

/** Integer coefficients in [-bound, bound]. */
std::vector<int64_t> RandomInts(unsigned int logn, int64_t bound)
{
    std::vector<int64_t> v((size_t)1 << logn);
    for (size_t i = 0; i < v.size(); i++) v[i] = (int64_t)(Next() % (uint64_t)(2 * bound + 1)) - bound;
    return v;
}

Poly ToFFT(const std::vector<int64_t>& v, unsigned int logn)
{
    Poly p(v.size());
    for (size_t i = 0; i < v.size(); i++) p[i] = FprOf(v[i]);
    FalconFFT(p.data(), logn);
    return p;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(falcon512_fft_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(fft_negacyclic_product)
{
    for (unsigned int logn = 1; logn <= 10; logn++) {
        const size_t n = (size_t)1 << logn;
        const std::vector<int64_t> a = RandomInts(logn, 12289), b = RandomInts(logn, 127);
        std::vector<int64_t> want(n, 0);
        for (size_t i = 0; i < n; i++) {
            for (size_t j = 0; j < n; j++) {
                if (i + j < n) want[i + j] += a[i] * b[j];
                else want[i + j - n] -= a[i] * b[j];
            }
        }
        Poly fa = ToFFT(a, logn);
        const Poly fb = ToFFT(b, logn);
        FalconPolyMul(fa.data(), fb.data(), logn);
        FalconInvFFT(fa.data(), logn);
        for (size_t i = 0; i < n; i++) BOOST_REQUIRE_EQUAL(FprRint(fa[i]), want[i]);

        // Split and merge are inverses up to rounding.
        Poly f = ToFFT(a, logn), f0(n), f1(n), back(n);
        FalconPolySplit(f0.data(), f1.data(), f.data(), logn);
        FalconPolyMerge(back.data(), f0.data(), f1.data(), logn);
        FalconInvFFT(back.data(), logn);
        for (size_t i = 0; i < n; i++) BOOST_REQUIRE_EQUAL(FprRint(back[i]), a[i]);
    }
}

// The digest was recorded while every result equalled that of PQClean's fft.c.
BOOST_AUTO_TEST_CASE(fft_recorded_results)
{
    state = 0x243f6a8885a308d3ULL;
    Pin pin;
    for (int round = 0; round < 6; round++) {
        for (unsigned int logn = 1; logn <= 10; logn++) {
            const size_t n = (size_t)1 << logn;
            const int64_t bound = round % 2 ? 127 : 12289;
            Poly x(n), x2(n);
            const std::vector<int64_t> ia = RandomInts(logn, bound);
            for (size_t i = 0; i < n; i++) x[i] = FprOf(ia[i]);
            FalconFFT(x.data(), logn);
            pin.Put(x);
            const Poly a = x, b = ToFFT(RandomInts(logn, bound), logn), c = ToFFT(RandomInts(logn, bound), logn), d = ToFFT(RandomInts(logn, bound), logn);

            FalconInvFFT(x.data(), logn);
            pin.Put(x);

#define PINNED(mine) \
    x = a; \
    mine; \
    pin.Put(x)
            PINNED(FalconPolyAdd(x.data(), b.data(), logn));
            PINNED(FalconPolySub(x.data(), b.data(), logn));
            PINNED(FalconPolyNeg(x.data(), logn));
            PINNED(FalconPolyAdj(x.data(), logn));
            PINNED(FalconPolyMul(x.data(), b.data(), logn));
            PINNED(FalconPolyMulAdj(x.data(), b.data(), logn));
            PINNED(FalconPolyMulConst(x.data(), b[0], logn));
            PINNED(FalconPolyDiv(x.data(), b.data(), logn));
            PINNED(FalconPolyInvNorm2(x.data(), b.data(), c.data(), logn));
            PINNED(FalconPolyAddMulAdj(x.data(), a.data(), b.data(), c.data(), d.data(), logn));
            PINNED(FalconPolyMulSelfAdj(x.data(), logn));
            const Poly real = x;
            PINNED(FalconPolyMulReal(x.data(), real.data(), logn));
            PINNED(FalconPolyDivReal(x.data(), real.data(), logn));
            PINNED(FalconPolySplit(x.data(), x.data() + n / 2, a.data(), logn));
            const Poly halves = x;
            PINNED(FalconPolyMerge(x.data(), halves.data(), halves.data() + n / 2, logn));
#undef PINNED

            // G = [[a adj(a) + b adj(b), a adj(c)], [., c adj(c) + d adj(d)]]
            Poly g00 = a, g01 = a, g11 = c, t = b;
            FalconPolyMulSelfAdj(g00.data(), logn);
            FalconPolyMulSelfAdj(t.data(), logn);
            FalconPolyAdd(g00.data(), t.data(), logn);
            FalconPolyMulAdj(g01.data(), c.data(), logn);
            t = d;
            FalconPolyMulSelfAdj(g11.data(), logn);
            FalconPolyMulSelfAdj(t.data(), logn);
            FalconPolyAdd(g11.data(), t.data(), logn);

            FalconPolyLDL(x.data(), x2.data(), g00.data(), g01.data(), g11.data(), logn);
            pin.Put(x);
            pin.Put(x2);
            // In place.
            x = g11;
            x2 = g01;
            FalconPolyLDL(x.data(), x2.data(), g00.data(), x2.data(), x.data(), logn);
            pin.Put(x);
            pin.Put(x2);
        }
    }
    BOOST_CHECK_EQUAL(pin.Hex(), "39bb31440b97a628e922a56a713ce34292696789671b8c6df908864c71c430fe");
}

BOOST_AUTO_TEST_SUITE_END()
