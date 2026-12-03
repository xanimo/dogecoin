// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/mldsa.h"
#include "data/mldsa44.json.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <univalue.h>

#include <boost/algorithm/string.hpp>
#include <boost/test/unit_test.hpp>

extern UniValue read_json(const std::string& jsondata);

BOOST_FIXTURE_TEST_SUITE(mldsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mldsa_acvp_vectors)
{
    UniValue tests = read_json(std::string(json_tests::mldsa44, json_tests::mldsa44 + sizeof(json_tests::mldsa44)));
    const unsigned char zero[MLDSA44_RND_BYTES] = {0};
    unsigned int nKeyGen = 0, nValid = 0, nInvalid = 0, nSigGen = 0;

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() < 2) continue; // comment
        const std::string kind = test[0].get_str();

        if (kind == "keygen") {
            std::vector<unsigned char> seed = ParseHex(test[1].get_str());
            BOOST_REQUIRE_EQUAL(seed.size(), MLDSA44_SEED_BYTES);
            CMLDSA44KeyPair kp;
            BOOST_REQUIRE(kp.GenerateFromSeed(seed.data()));
            BOOST_CHECK_MESSAGE(HexStr(kp.GetPubKey()) == boost::algorithm::to_lower_copy(test[2].get_str()), "keygen pk, vector " << idx);
            BOOST_CHECK_MESSAGE(HexStr(kp.GetSecKey()) == boost::algorithm::to_lower_copy(test[3].get_str()), "keygen sk, vector " << idx);
            nKeyGen++;
        } else if (kind == "sigver") {
            std::vector<unsigned char> pk = ParseHex(test[1].get_str());
            std::vector<unsigned char> msg = ParseHex(test[2].get_str());
            std::vector<unsigned char> ctx = ParseHex(test[3].get_str());
            std::vector<unsigned char> sig = ParseHex(test[4].get_str());
            const bool fValid = test[5].get_bool();
            BOOST_REQUIRE_EQUAL(pk.size(), MLDSA44_PUBLICKEY_BYTES);
            bool fResult = CMLDSA44Verify(pk.data(), msg.data(), msg.size(), sig.data(), sig.size(), ctx.data(), ctx.size());
            BOOST_CHECK_MESSAGE(fResult == fValid, "sigver vector " << idx << ": " << test[6].get_str());
            (fValid ? nValid : nInvalid)++;
        } else if (kind == "siggen") {
            std::vector<unsigned char> sk = ParseHex(test[1].get_str());
            std::vector<unsigned char> msg = ParseHex(test[2].get_str());
            std::vector<unsigned char> ctx = ParseHex(test[3].get_str());
            BOOST_REQUIRE_EQUAL(sk.size(), MLDSA44_SECRETKEY_BYTES);
            std::vector<unsigned char> pk(MLDSA44_PUBLICKEY_BYTES); // signing reads only sk
            CMLDSA44KeyPair kp;
            kp.SetKeys(pk.data(), sk.data());
            std::vector<unsigned char> sig;
            BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig, ctx.data(), ctx.size(), zero));
            BOOST_CHECK_MESSAGE(HexStr(sig) == boost::algorithm::to_lower_copy(test[4].get_str()), "siggen vector " << idx);
            nSigGen++;
        }
    }
    BOOST_CHECK_EQUAL(nKeyGen, 25U);
    BOOST_CHECK_EQUAL(nValid, 3U);
    BOOST_CHECK_EQUAL(nInvalid, 12U);
    BOOST_CHECK_EQUAL(nSigGen, 15U);
}

BOOST_AUTO_TEST_CASE(mldsa_sign_verify)
{
    CMLDSA44KeyPair kp;
    BOOST_REQUIRE(kp.Generate());
    std::vector<unsigned char> pk = kp.GetPubKey();
    const unsigned char msg[32] = {1, 2, 3};
    std::vector<unsigned char> sig, sig2;
    BOOST_REQUIRE(kp.Sign(msg, sizeof(msg), sig));
    BOOST_REQUIRE(kp.Sign(msg, sizeof(msg), sig2));
    BOOST_CHECK_EQUAL(sig.size(), MLDSA44_SIG_BYTES);
    BOOST_CHECK(sig != sig2); // hedged
    BOOST_CHECK(CMLDSA44Verify(pk.data(), msg, sizeof(msg), sig.data(), sig.size()));
    BOOST_CHECK(CMLDSA44Verify(pk.data(), msg, sizeof(msg), sig2.data(), sig2.size()));

    unsigned char other[32] = {1, 2, 4};
    BOOST_CHECK(!CMLDSA44Verify(pk.data(), other, sizeof(other), sig.data(), sig.size()));
    const unsigned char ctx[1] = {0};
    BOOST_CHECK(!CMLDSA44Verify(pk.data(), msg, sizeof(msg), sig.data(), sig.size(), ctx, 1));
    std::vector<unsigned char> bad = sig;
    bad[100] ^= 1;
    BOOST_CHECK(!CMLDSA44Verify(pk.data(), msg, sizeof(msg), bad.data(), bad.size()));
    bad = sig;
    bad.push_back(0);
    BOOST_CHECK(!CMLDSA44Verify(pk.data(), msg, sizeof(msg), bad.data(), bad.size()));
    BOOST_CHECK(!CMLDSA44Verify(pk.data(), msg, sizeof(msg), sig.data(), sig.size() - 1));
    pk[0] ^= 1;
    BOOST_CHECK(!CMLDSA44Verify(pk.data(), msg, sizeof(msg), sig.data(), sig.size()));
}

BOOST_AUTO_TEST_SUITE_END()
