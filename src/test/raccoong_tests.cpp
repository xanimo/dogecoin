// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/raccoong.h"
#include "data/raccoong.json.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <univalue.h>

#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

extern UniValue read_json(const std::string& jsondata);

namespace
{
typedef std::vector<unsigned char> Bytes;

bool Verify(const Bytes& pk, const Bytes& mu, const Bytes& sig)
{
    return mu.size() == RACCOONG_MU_BYTES && RaccoonGVerify(pk.data(), pk.size(), mu.data(), sig.data(), sig.size());
}

// Coefficient i of the rounded key: 13 bits from bit 512 + 13 i, low bit first
unsigned int Coefficient(const Bytes& pk, unsigned int i)
{
    unsigned int v = 0;
    for (unsigned int b = 0; b < 13; b++) {
        const unsigned int at = 512 + 13 * i + b;
        v |= ((pk[at / 8] >> (at % 8)) & 1U) << b;
    }
    return v;
}

void SetCoefficient(Bytes& pk, unsigned int i, unsigned int v)
{
    for (unsigned int b = 0; b < 13; b++) {
        const unsigned int at = 512 + 13 * i + b;
        pk[at / 8] = (unsigned char)((pk[at / 8] & ~(1U << (at % 8))) | (((v >> b) & 1U) << (at % 8)));
    }
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(raccoong_tests, BasicTestingSetup)

// Signatures made by the signer the parameter set comes with, and changed ones it rejects
BOOST_AUTO_TEST_CASE(raccoong_vectors)
{
    UniValue tests = read_json(std::string(json_tests::raccoong, json_tests::raccoong + sizeof(json_tests::raccoong)));
    unsigned int n = 0, valid = 0;
    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() != 4) continue; // comment
        const Bytes pk = ParseHex(test[0].get_str()), mu = ParseHex(test[1].get_str()), sig = ParseHex(test[2].get_str());
        BOOST_CHECK_MESSAGE(Verify(pk, mu, sig) == test[3].get_bool(), "vector " << n);
        n++;
        valid += test[3].get_bool();
    }
    BOOST_CHECK_EQUAL(n, 54U);
    BOOST_CHECK_EQUAL(valid, 6U);
}

// The changes made here to a valid signature, its key and its message are rejected, as is any
// other length. Not every change to a key is: raccoong_neighbour_key has ten that are not.
BOOST_AUTO_TEST_CASE(raccoong_changed)
{
    UniValue tests = read_json(std::string(json_tests::raccoong, json_tests::raccoong + sizeof(json_tests::raccoong)));
    unsigned int seen = 0;
    for (unsigned int idx = 0; idx < tests.size() && seen < 2; idx++) {
        const UniValue& test = tests[idx];
        if (test.size() != 4 || !test[3].get_bool()) continue;
        seen++;
        const Bytes pk = ParseHex(test[0].get_str()), mu = ParseHex(test[1].get_str()), sig = ParseHex(test[2].get_str());
        BOOST_REQUIRE_EQUAL(pk.size(), RACCOONG_PUBLICKEY_BYTES);
        BOOST_REQUIRE_EQUAL(sig.size(), RACCOONG_SIG_BYTES);
        BOOST_REQUIRE(Verify(pk, mu, sig));

        for (size_t at = 0; at < sig.size(); at += 13) {
            Bytes bad = sig;
            bad[at] ^= 1 << (at % 8);
            BOOST_CHECK_MESSAGE(!Verify(pk, mu, bad), "signature byte " << at);
        }
        for (size_t at = 0; at < pk.size(); at += 7) {
            // the low bit of a rounded coefficient is a step of one, which a key may survive
            const size_t bit = 8 * at + at % 8;
            if (bit >= 512 && (bit - 512) % 13 == 0) continue;
            Bytes bad = pk;
            bad[at] ^= 1 << (at % 8);
            BOOST_CHECK_MESSAGE(!Verify(bad, mu, sig), "key byte " << at);
        }
        for (size_t at = 0; at < mu.size(); at++) {
            Bytes bad = mu;
            bad[at] ^= 0x80;
            BOOST_CHECK(!Verify(pk, bad, sig));
        }

        Bytes other = sig;
        other.push_back(0);
        BOOST_CHECK(!Verify(pk, mu, other));
        other = sig;
        other.pop_back();
        BOOST_CHECK(!Verify(pk, mu, other));
        other = pk;
        other.push_back(0);
        BOOST_CHECK(!Verify(other, mu, sig));
        other = pk;
        other.pop_back();
        BOOST_CHECK(!Verify(other, mu, sig));
        BOOST_CHECK(!Verify(pk, mu, Bytes()));
        BOOST_CHECK(!Verify(Bytes(), mu, sig));

        // a coefficient of the rounded key at or over its range
        other = pk;
        other[64] = 0xff;
        other[65] |= 0x1f;
        BOOST_CHECK(!Verify(other, mu, sig));
        // padding that is not zero
        other = sig;
        if (!(other.back() & 0x80)) {
            other.back() |= 0x80;
            BOOST_CHECK(!Verify(pk, mu, other));
        }
    }
    BOOST_CHECK_EQUAL(seen, 2U);
}

// A signature also verifies under a key that differs from the signer's by one in one rounded
// coefficient when that moves no coefficient of the commitment across a rounding step: the
// change shifts 39 of them by an eighth of a step, so about (7/8)^39 of such keys accept. The
// identifier in the key is not recomputed by the verifier, which has only the rounded key. The
// opcode commits to the bytes of the key, so a spend cannot put another key in its place.
BOOST_AUTO_TEST_CASE(raccoong_neighbour_key)
{
    // the coefficients of the first vector's key that may move, and by what
    static const int NEIGHBOUR[10][2] = {{8, -1}, {104, -1}, {192, 1}, {194, 1}, {796, -1},
                                         {1000, 1}, {1012, -1}, {1045, -1}, {1104, -1}, {1238, 1}};
    UniValue tests = read_json(std::string(json_tests::raccoong, json_tests::raccoong + sizeof(json_tests::raccoong)));
    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() != 4 || !test[3].get_bool()) continue;
        const Bytes pk = ParseHex(test[0].get_str()), mu = ParseHex(test[1].get_str()), sig = ParseHex(test[2].get_str());
        BOOST_REQUIRE(Verify(pk, mu, sig));

        unsigned int tried = 0, accepted = 0;
        for (unsigned int i = 0; i < 1280; i++) {
            for (int d = -1; d <= 1; d += 2) {
                const int v = (int)Coefficient(pk, i) + d;
                if (v < 0 || v >= 8112) continue;
                Bytes other = pk;
                SetCoefficient(other, i, (unsigned int)v);
                BOOST_CHECK(other != pk);
                tried++;
                if (Verify(other, mu, sig)) {
                    BOOST_REQUIRE_MESSAGE(accepted < 10, "coefficient " << i << " by " << d);
                    BOOST_CHECK_MESSAGE((int)i == NEIGHBOUR[accepted][0] && d == NEIGHBOUR[accepted][1], "coefficient " << i << " by " << d);
                    accepted++;
                }
            }
        }
        BOOST_CHECK_EQUAL(tried, 2560U);
        BOOST_CHECK_EQUAL(accepted, 10U);

        // Two steps away in one coefficient is refused. Coefficients 8 and 796 are in different
        // polynomials of t and move different coefficients of the commitment, so the key with
        // both single steps verifies as well.
        Bytes other = pk;
        SetCoefficient(other, 8, Coefficient(pk, 8) - 2);
        BOOST_CHECK(!Verify(other, mu, sig));
        other = pk;
        SetCoefficient(other, 8, Coefficient(pk, 8) - 1);
        SetCoefficient(other, 796, Coefficient(pk, 796) - 1);
        BOOST_CHECK(Verify(other, mu, sig));
        break;
    }
}

BOOST_AUTO_TEST_SUITE_END()
