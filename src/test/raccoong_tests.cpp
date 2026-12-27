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

// Any change to a valid signature, its key or its message is rejected, as is any other length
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
        other[48] = 0xff;
        other[49] |= 0x0f;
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

BOOST_AUTO_TEST_SUITE_END()
