// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon512_fft.h"

#include "test/test_bitcoin.h"

#include <vector>

#include <boost/test/unit_test.hpp>

extern "C" {
#define V(name) PQCLEAN_FALCON512_CLEAN_##name
void V(FFT)(uint64_t*, unsigned);
void V(iFFT)(uint64_t*, unsigned);
void V(poly_add)(uint64_t*, const uint64_t*, unsigned);
void V(poly_sub)(uint64_t*, const uint64_t*, unsigned);
void V(poly_neg)(uint64_t*, unsigned);
void V(poly_adj_fft)(uint64_t*, unsigned);
void V(poly_mul_fft)(uint64_t*, const uint64_t*, unsigned);
void V(poly_muladj_fft)(uint64_t*, const uint64_t*, unsigned);
void V(poly_mulselfadj_fft)(uint64_t*, unsigned);
void V(poly_mulconst)(uint64_t*, uint64_t, unsigned);
void V(poly_div_fft)(uint64_t*, const uint64_t*, unsigned);
void V(poly_invnorm2_fft)(uint64_t*, const uint64_t*, const uint64_t*, unsigned);
void V(poly_add_muladj_fft)(uint64_t*, const uint64_t*, const uint64_t*, const uint64_t*, const uint64_t*, unsigned);
void V(poly_mul_autoadj_fft)(uint64_t*, const uint64_t*, unsigned);
void V(poly_div_autoadj_fft)(uint64_t*, const uint64_t*, unsigned);
void V(poly_LDL_fft)(const uint64_t*, uint64_t*, uint64_t*, unsigned);
void V(poly_LDLmv_fft)(uint64_t*, uint64_t*, const uint64_t*, const uint64_t*, const uint64_t*, unsigned);
void V(poly_split_fft)(uint64_t*, uint64_t*, const uint64_t*, unsigned);
void V(poly_merge_fft)(uint64_t*, const uint64_t*, const uint64_t*, unsigned);
}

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

BOOST_AUTO_TEST_CASE(fft_matches_vendored)
{
    for (int round = 0; round < 6; round++) {
        for (unsigned int logn = 1; logn <= 10; logn++) {
            const size_t n = (size_t)1 << logn;
            const int64_t bound = round % 2 ? 127 : 12289;
            Poly x(n), y(n), x2(n), y2(n);
            const std::vector<int64_t> ia = RandomInts(logn, bound);
            for (size_t i = 0; i < n; i++) x[i] = y[i] = FprOf(ia[i]);
            FalconFFT(x.data(), logn);
            V(FFT)(y.data(), logn);
            BOOST_REQUIRE(x == y);
            const Poly a = x, b = ToFFT(RandomInts(logn, bound), logn), c = ToFFT(RandomInts(logn, bound), logn), d = ToFFT(RandomInts(logn, bound), logn);

            FalconInvFFT(x.data(), logn);
            V(iFFT)(y.data(), logn);
            BOOST_REQUIRE(x == y);

#define BOTH(mine, theirs) \
    x = a; \
    y = a; \
    mine; \
    theirs; \
    BOOST_REQUIRE(x == y)
            BOTH(FalconPolyAdd(x.data(), b.data(), logn), V(poly_add)(y.data(), b.data(), logn));
            BOTH(FalconPolySub(x.data(), b.data(), logn), V(poly_sub)(y.data(), b.data(), logn));
            BOTH(FalconPolyNeg(x.data(), logn), V(poly_neg)(y.data(), logn));
            BOTH(FalconPolyAdj(x.data(), logn), V(poly_adj_fft)(y.data(), logn));
            BOTH(FalconPolyMul(x.data(), b.data(), logn), V(poly_mul_fft)(y.data(), b.data(), logn));
            BOTH(FalconPolyMulAdj(x.data(), b.data(), logn), V(poly_muladj_fft)(y.data(), b.data(), logn));
            BOTH(FalconPolyMulConst(x.data(), b[0], logn), V(poly_mulconst)(y.data(), b[0], logn));
            BOTH(FalconPolyDiv(x.data(), b.data(), logn), V(poly_div_fft)(y.data(), b.data(), logn));
            BOTH(FalconPolyInvNorm2(x.data(), b.data(), c.data(), logn), V(poly_invnorm2_fft)(y.data(), b.data(), c.data(), logn));
            BOTH(FalconPolyAddMulAdj(x.data(), a.data(), b.data(), c.data(), d.data(), logn),
                 V(poly_add_muladj_fft)(y.data(), a.data(), b.data(), c.data(), d.data(), logn));
            BOTH(FalconPolyMulSelfAdj(x.data(), logn), V(poly_mulselfadj_fft)(y.data(), logn));
            const Poly real = x;
            BOTH(FalconPolyMulReal(x.data(), real.data(), logn), V(poly_mul_autoadj_fft)(y.data(), real.data(), logn));
            BOTH(FalconPolyDivReal(x.data(), real.data(), logn), V(poly_div_autoadj_fft)(y.data(), real.data(), logn));
            BOTH(FalconPolySplit(x.data(), x.data() + n / 2, a.data(), logn), V(poly_split_fft)(y.data(), y.data() + n / 2, a.data(), logn));
            const Poly halves = x;
            BOTH(FalconPolyMerge(x.data(), halves.data(), halves.data() + n / 2, logn),
                 V(poly_merge_fft)(y.data(), halves.data(), halves.data() + n / 2, logn));
#undef BOTH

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
            V(poly_LDLmv_fft)(y.data(), y2.data(), g00.data(), g01.data(), g11.data(), logn);
            BOOST_REQUIRE(x == y);
            BOOST_REQUIRE(x2 == y2);
            // In place.
            x = g11;
            x2 = g01;
            y = g11;
            y2 = g01;
            FalconPolyLDL(x.data(), x2.data(), g00.data(), x2.data(), x.data(), logn);
            V(poly_LDL_fft)(g00.data(), y2.data(), y.data(), logn);
            BOOST_REQUIRE(x == y);
            BOOST_REQUIRE(x2 == y2);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
