// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A second NTRU solver to hold Falcon512SolveNTRU against. It shares nothing with
// crypto/falcon512_ntru.cpp: sign-magnitude integers of any length, Euclid's algorithm with
// division, schoolbook products, and Babai's rounding on native doubles with a plain DFT.
// Variable time and slow, so it stays in the tests.

#include "crypto/falcon512.h"
#include "crypto/falcon512_ntru.h"
#include "test/test_bitcoin.h"

#include <algorithm>
#include <cmath>
#include <complex>
#include <stdint.h>
#include <string.h>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace ntru_check
{
struct Big {
    bool neg;
    std::vector<uint32_t> m; // little-endian magnitude, no leading zeros

    Big() : neg(false) {}
    Big(int64_t v) : neg(v < 0)
    {
        uint64_t u = neg ? 0 - (uint64_t)v : (uint64_t)v;
        for (; u; u >>= 32) m.push_back((uint32_t)u);
    }
    bool IsZero() const { return m.empty(); }
    void Trim()
    {
        while (!m.empty() && m.back() == 0) m.pop_back();
        if (m.empty()) neg = false;
    }
    int Bits() const
    {
        if (m.empty()) return 0;
        int b = 32 * (int)(m.size() - 1);
        for (uint32_t t = m.back(); t; t >>= 1) b++;
        return b;
    }
    static int CmpMag(const Big& a, const Big& b)
    {
        if (a.m.size() != b.m.size()) return a.m.size() < b.m.size() ? -1 : 1;
        for (size_t i = a.m.size(); i-- > 0;) {
            if (a.m[i] != b.m[i]) return a.m[i] < b.m[i] ? -1 : 1;
        }
        return 0;
    }
    static Big AddMag(const Big& a, const Big& b)
    {
        Big r;
        uint64_t c = 0;
        for (size_t i = 0; i < std::max(a.m.size(), b.m.size()) || c; i++) {
            c += (uint64_t)(i < a.m.size() ? a.m[i] : 0) + (i < b.m.size() ? b.m[i] : 0);
            r.m.push_back((uint32_t)c);
            c >>= 32;
        }
        return r;
    }
    // |a| - |b| for |a| >= |b|
    static Big SubMag(const Big& a, const Big& b)
    {
        Big r;
        int64_t c = 0;
        for (size_t i = 0; i < a.m.size(); i++) {
            c += (int64_t)a.m[i] - (i < b.m.size() ? b.m[i] : 0);
            r.m.push_back((uint32_t)c);
            c = c < 0 ? -1 : 0;
        }
        r.Trim();
        return r;
    }
    Big operator-() const
    {
        Big r = *this;
        if (!r.IsZero()) r.neg = !r.neg;
        return r;
    }
    Big operator+(const Big& b) const
    {
        Big r;
        if (neg == b.neg) {
            r = AddMag(*this, b);
            r.neg = neg;
        } else if (CmpMag(*this, b) >= 0) {
            r = SubMag(*this, b);
            r.neg = neg;
        } else {
            r = SubMag(b, *this);
            r.neg = b.neg;
        }
        r.Trim();
        return r;
    }
    Big operator-(const Big& b) const { return *this + (-b); }
    Big operator*(const Big& b) const
    {
        Big r;
        if (IsZero() || b.IsZero()) return r;
        r.m.assign(m.size() + b.m.size(), 0);
        for (size_t i = 0; i < m.size(); i++) {
            uint64_t c = 0;
            for (size_t j = 0; j < b.m.size(); j++) {
                c += (uint64_t)m[i] * b.m[j] + r.m[i + j];
                r.m[i + j] = (uint32_t)c;
                c >>= 32;
            }
            r.m[i + b.m.size()] = (uint32_t)c;
        }
        r.neg = neg != b.neg;
        r.Trim();
        return r;
    }
    Big Shl(int n) const
    {
        Big r;
        if (IsZero()) return r;
        r.neg = neg;
        r.m.assign(n / 32, 0);
        uint64_t c = 0;
        for (size_t i = 0; i < m.size(); i++) {
            c |= (uint64_t)m[i] << (n % 32);
            r.m.push_back((uint32_t)c);
            c >>= 32;
        }
        if (c) r.m.push_back((uint32_t)c);
        return r;
    }
    // the magnitude shifted down, the sign kept
    Big Shr(int n) const
    {
        Big r;
        r.neg = neg;
        for (size_t i = n / 32; i < m.size(); i++) {
            uint64_t v = m[i] >> (n % 32);
            if (n % 32 && i + 1 < m.size()) v |= (uint64_t)m[i + 1] << (32 - n % 32);
            r.m.push_back((uint32_t)v);
        }
        r.Trim();
        return r;
    }
    // for at most 63 bits
    int64_t ToInt64() const
    {
        uint64_t u = 0;
        for (size_t i = m.size(); i-- > 0;) u = (u << 32) | m[i];
        return neg ? -(int64_t)u : (int64_t)u;
    }
};

// q and r with a = q b + r and 0 <= r < b, for a >= 0 and b > 0
void DivMod(Big& q, Big& r, const Big& a, const Big& b)
{
    q = Big();
    r = a;
    for (int i = a.Bits() - b.Bits(); i >= 0; i--) {
        const Big t = b.Shl(i);
        if (Big::CmpMag(r, t) >= 0) {
            r = r - t;
            q = q + Big(1).Shl(i);
        }
    }
}

// s and t with a s + b t = gcd(a, b), which is returned
Big ExtGcd(Big& s, Big& t, const Big& a, const Big& b)
{
    Big r0 = a, r1 = b, s0(1), s1(0), t0(0), t1(1);
    while (!r1.IsZero()) {
        Big q, r;
        DivMod(q, r, r0, r1);
        r0 = r1;
        r1 = r;
        Big n = s0 - q * s1;
        s0 = s1;
        s1 = n;
        n = t0 - q * t1;
        t0 = t1;
        t1 = n;
    }
    s = s0;
    t = t0;
    return r0;
}

typedef std::vector<Big> Poly;

// modulo x^n + 1
Poly Mul(const Poly& a, const Poly& b)
{
    const size_t n = a.size();
    Poly r(n);
    for (size_t i = 0; i < n; i++) {
        if (a[i].IsZero()) continue;
        for (size_t j = 0; j < n; j++) {
            const Big t = a[i] * b[j];
            if (i + j < n) r[i + j] = r[i + j] + t; else r[i + j - n] = r[i + j - n] - t;
        }
    }
    return r;
}

// p(x) p(-x) as a polynomial in x^2
Poly Norm(const Poly& p)
{
    const size_t hn = p.size() / 2;
    Poly e(hn), o(hn);
    for (size_t i = 0; i < hn; i++) {
        e[i] = p[2 * i];
        o[i] = p[2 * i + 1];
    }
    Poly r = Mul(e, e);
    const Poly oo = Mul(o, o);
    for (size_t i = 0; i < hn; i++) {
        if (i + 1 < hn) r[i + 1] = r[i + 1] - oo[i]; else r[0] = r[0] + oo[i];
    }
    return r;
}

// a(x^2) b(-x)
Poly LiftMul(const Poly& a, const Poly& b)
{
    const size_t n = b.size();
    Poly up(n), flip(n);
    for (size_t i = 0; i < n; i++) {
        if (i % 2 == 0) up[i] = a[i / 2];
        flip[i] = i % 2 ? -b[i] : b[i];
    }
    return Mul(up, flip);
}

int MaxBits(const Poly& a, const Poly& b)
{
    int r = 0;
    for (size_t i = 0; i < a.size(); i++) r = std::max(r, std::max(a[i].Bits(), b[i].Bits()));
    return r;
}

typedef std::vector<std::complex<double> > Values;

// the values of p / 2^shift at the n roots of x^n + 1
Values Eval(const Poly& p, int shift)
{
    const size_t n = p.size();
    const double pi = 3.14159265358979323846;
    Values v(n);
    for (size_t j = 0; j < n; j++) {
        for (size_t i = 0; i < n; i++) {
            v[j] += (double)p[i].Shr(shift).ToInt64() * std::polar(1.0, pi * (double)((2 * j + 1) * i % (2 * n)) / (double)n);
        }
    }
    return v;
}

// (F, G) -= k (f, g) with k = round((F adj(f) + G adj(g)) / (f adj(f) + g adj(g))), until k is zero
bool Reduce(Poly& F, Poly& G, const Poly& f, const Poly& g)
{
    const size_t n = f.size();
    const double pi = 3.14159265358979323846;
    for (int pass = 0; pass < 10000; pass++) {
        // Far from reduced: 28 bits of f and g against 53 of F and G give 25 bits of k a pass.
        const int bf = MaxBits(f, g), bF = MaxBits(F, G);
        int sF = std::max(0, bF - 53), sf = std::max(0, bf - 28);
        if (sF <= sf) sf = sF;
        const Values vf = Eval(f, sf), vg = Eval(g, sf), vF = Eval(F, sF), vG = Eval(G, sF);
        Poly k(n);
        bool fAny = false;
        for (size_t i = 0; i < n; i++) {
            std::complex<double> c = 0;
            for (size_t j = 0; j < n; j++) {
                const std::complex<double> kj = (vF[j] * std::conj(vf[j]) + vG[j] * std::conj(vg[j])) / (std::norm(vf[j]) + std::norm(vg[j]));
                c += kj * std::polar(1.0, -pi * (double)((2 * j + 1) * i % (2 * n)) / (double)n);
            }
            const double d = std::floor(c.real() / (double)n + 0.5);
            if (!(std::fabs(d) < 4e18)) return false;
            k[i] = Big((int64_t)d).Shl(sF - sf);
            fAny = fAny || d != 0;
        }
        if (!fAny) return sF == sf;
        const Poly kf = Mul(k, f), kg = Mul(k, g);
        for (size_t i = 0; i < n; i++) {
            F[i] = F[i] - kf[i];
            G[i] = G[i] - kg[i];
        }
    }
    return false;
}

// F and G within [-127, 127] with f G - g F = 12289 modulo x^512 + 1
bool Solve(int8_t* Fout, int8_t* Gout, const int8_t* fin, const int8_t* gin)
{
    std::vector<Poly> f(10), g(10);
    f[0].resize(512);
    g[0].resize(512);
    for (int i = 0; i < 512; i++) {
        f[0][i] = Big(fin[i]);
        g[0][i] = Big(gin[i]);
    }
    for (int d = 0; d < 9; d++) {
        f[d + 1] = Norm(f[d]);
        g[d + 1] = Norm(g[d]);
    }
    if (f[9][0].neg || g[9][0].neg || f[9][0].IsZero() || g[9][0].IsZero()) return false;
    Big s, t;
    const Big one = ExtGcd(s, t, f[9][0], g[9][0]);
    if (one.Bits() != 1) return false;
    Poly F(1, -t * Big(12289)), G(1, s * Big(12289));
    if (!Reduce(F, G, f[9], g[9])) return false;
    for (int d = 8; d >= 0; d--) {
        const Poly Fu = LiftMul(F, g[d]), Gu = LiftMul(G, f[d]);
        F = Fu;
        G = Gu;
        if (!Reduce(F, G, f[d], g[d])) return false;
    }
    for (int i = 0; i < 512; i++) {
        if (F[i].Bits() > 7 || G[i].Bits() > 7) return false;
        const int64_t Fi = F[i].ToInt64(), Gi = G[i].ToInt64();
        if (Fi < -127 || Fi > 127 || Gi < -127 || Gi > 127) return false;
        Fout[i] = (int8_t)Fi;
        Gout[i] = (int8_t)Gi;
    }
    return true;
}
} // namespace ntru_check

BOOST_FIXTURE_TEST_SUITE(falcon512_ntru_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(falcon512_ntru_second_solver)
{
    unsigned int nSame = 0;
    for (unsigned char k = 0; k < 4; k++) {
        unsigned char seed[48], pk[897], sk[1281];
        memset(seed, 0xa0 + k, sizeof(seed));
        Falcon512KeyGen(seed, pk, sk);

        // f and g of the key, six bits each after the header byte
        int8_t f[512], g[512], F[512], G[512], F2[512], G2[512];
        for (int i = 0; i < 1024; i++) {
            unsigned int v = 0;
            for (int b = 0; b < 6; b++) {
                const size_t at = 8 + 6 * i + b;
                v = (v << 1) | ((sk[at / 8] >> (7 - at % 8)) & 1);
            }
            (i < 512 ? f[i] : g[i - 512]) = (int8_t)((int)(v ^ 32) - 32);
        }
        BOOST_REQUIRE(Falcon512SolveNTRU(F, G, f, g));
        BOOST_REQUIRE(ntru_check::Solve(F2, G2, f, g));

        // f G - g F = q for both, exactly
        for (int which = 0; which < 2; which++) {
            const int8_t *Fw = which ? F2 : F, *Gw = which ? G2 : G;
            std::vector<int64_t> r(512, 0);
            for (int i = 0; i < 512; i++) {
                for (int j = 0; j < 512; j++) {
                    const int64_t t = (int64_t)f[i] * Gw[j] - (int64_t)g[i] * Fw[j];
                    if (i + j < 512) r[i + j] += t; else r[i + j - 512] -= t;
                }
            }
            BOOST_CHECK_EQUAL(r[0], 12289);
            r[0] = 0;
            BOOST_CHECK(std::count(r.begin(), r.end(), 0) == 512);
        }

        // The last rounding step makes the two agree unless a quotient lands on a half.
        nSame += memcmp(F, F2, 512) == 0 && memcmp(G, G2, 512) == 0;
    }
    BOOST_WARN_EQUAL(nSame, 4U);
}

BOOST_AUTO_TEST_SUITE_END()
