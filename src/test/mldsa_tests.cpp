// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/mldsa.h"
#include "data/mldsa44.json.h"
#include "data/mldsa87.json.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <univalue.h>

#include <boost/algorithm/string.hpp>
#include <boost/test/unit_test.hpp>

extern UniValue read_json(const std::string& jsondata);

namespace
{
struct P44 {
    typedef CMLDSA44KeyPair KeyPair;
    static size_t PublicKeyBytes() { return MLDSA44_PUBLICKEY_BYTES; }
    static size_t SecretKeyBytes() { return MLDSA44_SECRETKEY_BYTES; }
    static size_t SigBytes() { return MLDSA44_SIG_BYTES; }
    static std::string Vectors() { return std::string(json_tests::mldsa44, json_tests::mldsa44 + sizeof(json_tests::mldsa44)); }
    static bool Verify(const unsigned char* pk, const unsigned char* msg, size_t msglen, const unsigned char* sig, size_t siglen, const unsigned char* ctx = NULL, size_t ctxlen = 0)
    {
        return CMLDSA44Verify(pk, msg, msglen, sig, siglen, ctx, ctxlen);
    }
};

struct P87 {
    typedef CMLDSA87KeyPair KeyPair;
    static size_t PublicKeyBytes() { return MLDSA87_PUBLICKEY_BYTES; }
    static size_t SecretKeyBytes() { return MLDSA87_SECRETKEY_BYTES; }
    static size_t SigBytes() { return MLDSA87_SIG_BYTES; }
    static std::string Vectors() { return std::string(json_tests::mldsa87, json_tests::mldsa87 + sizeof(json_tests::mldsa87)); }
    static bool Verify(const unsigned char* pk, const unsigned char* msg, size_t msglen, const unsigned char* sig, size_t siglen, const unsigned char* ctx = NULL, size_t ctxlen = 0)
    {
        return CMLDSA87Verify(pk, msg, msglen, sig, siglen, ctx, ctxlen);
    }
};

template <class P>
void AcvpVectors()
{
    UniValue tests = read_json(P::Vectors());
    const unsigned char zero[32] = {0};
    unsigned int nKeyGen = 0, nValid = 0, nInvalid = 0, nSigGen = 0;

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() < 2) continue; // comment
        const std::string kind = test[0].get_str();

        if (kind == "keygen") {
            std::vector<unsigned char> seed = ParseHex(test[1].get_str());
            BOOST_REQUIRE_EQUAL(seed.size(), 32U);
            typename P::KeyPair kp;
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
            BOOST_REQUIRE_EQUAL(pk.size(), P::PublicKeyBytes());
            bool fResult = P::Verify(pk.data(), msg.data(), msg.size(), sig.data(), sig.size(), ctx.data(), ctx.size());
            BOOST_CHECK_MESSAGE(fResult == fValid, "sigver vector " << idx << ": " << test[6].get_str());
            (fValid ? nValid : nInvalid)++;
        } else if (kind == "siggen") {
            std::vector<unsigned char> sk = ParseHex(test[1].get_str());
            std::vector<unsigned char> msg = ParseHex(test[2].get_str());
            std::vector<unsigned char> ctx = ParseHex(test[3].get_str());
            BOOST_REQUIRE_EQUAL(sk.size(), P::SecretKeyBytes());
            std::vector<unsigned char> pk(P::PublicKeyBytes()); // signing reads only sk
            typename P::KeyPair kp;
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

template <class P>
void SignVerify()
{
    typename P::KeyPair kp;
    BOOST_REQUIRE(kp.Generate());
    std::vector<unsigned char> pk = kp.GetPubKey();
    const unsigned char msg[32] = {1, 2, 3};
    std::vector<unsigned char> sig, sig2;
    BOOST_REQUIRE(kp.Sign(msg, sizeof(msg), sig));
    BOOST_REQUIRE(kp.Sign(msg, sizeof(msg), sig2));
    BOOST_CHECK_EQUAL(sig.size(), P::SigBytes());
    BOOST_CHECK(sig != sig2); // hedged
    BOOST_CHECK(P::Verify(pk.data(), msg, sizeof(msg), sig.data(), sig.size()));
    BOOST_CHECK(P::Verify(pk.data(), msg, sizeof(msg), sig2.data(), sig2.size()));

    unsigned char other[32] = {1, 2, 4};
    BOOST_CHECK(!P::Verify(pk.data(), other, sizeof(other), sig.data(), sig.size()));
    const unsigned char ctx[1] = {0};
    BOOST_CHECK(!P::Verify(pk.data(), msg, sizeof(msg), sig.data(), sig.size(), ctx, 1));
    std::vector<unsigned char> bad = sig;
    bad[100] ^= 1;
    BOOST_CHECK(!P::Verify(pk.data(), msg, sizeof(msg), bad.data(), bad.size()));
    bad = sig;
    bad.push_back(0);
    BOOST_CHECK(!P::Verify(pk.data(), msg, sizeof(msg), bad.data(), bad.size()));
    BOOST_CHECK(!P::Verify(pk.data(), msg, sizeof(msg), sig.data(), sig.size() - 1));
    pk[0] ^= 1;
    BOOST_CHECK(!P::Verify(pk.data(), msg, sizeof(msg), sig.data(), sig.size()));
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(mldsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mldsa_acvp_vectors) { AcvpVectors<P44>(); }
BOOST_AUTO_TEST_CASE(mldsa87_acvp_vectors) { AcvpVectors<P87>(); }
BOOST_AUTO_TEST_CASE(mldsa_sign_verify) { SignVerify<P44>(); }
BOOST_AUTO_TEST_CASE(mldsa87_sign_verify) { SignVerify<P87>(); }

BOOST_AUTO_TEST_SUITE_END()
