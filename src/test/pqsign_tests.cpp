// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon.h"
#include "crypto/mldsa44.h"
#include "crypto/slhdsa_sha2_128s.h"
#include "data/slhdsa_sha2_128s_siggen.json.h"
#include "test/test_bitcoin.h"
#include "random.h"
#include "utilstrencodings.h"

#include <algorithm>
#include <stdint.h>
#include <vector>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

extern UniValue read_json(const std::string& jsondata);

extern "C" {
int PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(const uint8_t* sig, size_t siglen, const uint8_t* m, size_t mlen, const uint8_t* pk);
int PQCLEAN_FALCON512_CLEAN_crypto_sign_open(uint8_t* m, size_t* mlen, const uint8_t* sm, size_t smlen, const uint8_t* pk);
#include "crypto/mldsa/api.h"
#include "crypto/sphincs/api.h"
}

typedef std::vector<unsigned char> Bytes;

namespace
{
/** Deterministic test randomness (xorshift64). */
uint64_t nState = 0x2545f4914f6cdd1dULL;
uint64_t Next()
{
    nState ^= nState << 13;
    nState ^= nState >> 7;
    nState ^= nState << 17;
    return nState;
}

Bytes Random(size_t len)
{
    Bytes out(len);
    for (size_t i = 0; i < len; i++) out[i] = (unsigned char)Next();
    return out;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqsign_tests, BasicTestingSetup)

// Keys and signatures are byte-identical to the PQClean ones for the same seed and rnd.
BOOST_AUTO_TEST_CASE(mldsa44_keygen_sign_differential)
{
    for (unsigned int key = 0; key < 10; key++) {
        const Bytes seed = Random(MLDSA44_SEED_BYTES);
        Bytes pk(MLDSA44_PUBLICKEY_BYTES), sk(MLDSA44_SECRETKEY_BYTES), pkOld(MLDSA44_PUBLICKEY_BYTES), skOld(MLDSA44_SECRETKEY_BYTES);
        MLDSA44KeyGen(seed.data(), pk.data(), sk.data());
        BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA44_CLEAN_crypto_sign_seed_keypair(pkOld.data(), skOld.data(), seed.data()), 0);
        BOOST_CHECK(pk == pkOld);
        BOOST_CHECK(sk == skOld);

        for (unsigned int n = 0; n < 20; n++) {
            const Bytes msg = Random(1 + Next() % 200), ctx = Random(Next() % 256);
            const Bytes rnd = n % 4 ? Random(MLDSA44_RND_BYTES) : Bytes(MLDSA44_RND_BYTES, 0);
            Bytes sig(MLDSA44_SIG_BYTES), sigOld(MLDSA44_SIG_BYTES);
            size_t len = 0;
            BOOST_REQUIRE(MLDSA44Sign(sk.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), rnd.data(), sig.data()));
            BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx_rnd(sigOld.data(), &len, msg.data(), msg.size(), ctx.data(), ctx.size(), rnd.data(), sk.data()), 0);
            BOOST_CHECK_MESSAGE(sig == sigOld, "key " << key << " signature " << n);
            BOOST_CHECK(MLDSA44Verify(pk.data(), pk.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size()));
        }
    }
    const Bytes sk(MLDSA44_SECRETKEY_BYTES), rnd(MLDSA44_RND_BYTES), ctx(256);
    Bytes sig(MLDSA44_SIG_BYTES);
    BOOST_CHECK(!MLDSA44Sign(sk.data(), NULL, 0, ctx.data(), ctx.size(), rnd.data(), sig.data()));
}

// NIST ACVP signature generation vectors: deterministic and hedged, internal and external.
BOOST_AUTO_TEST_CASE(slhdsa_sha2_128s_siggen_acvp)
{
    UniValue tests = read_json(std::string(json_tests::slhdsa_sha2_128s_siggen, json_tests::slhdsa_sha2_128s_siggen + sizeof(json_tests::slhdsa_sha2_128s_siggen)));
    unsigned int nDeterministic = 0, nHedged = 0;
    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() < 2) continue; // comment
        const Bytes sk = ParseHex(test[2].get_str()), msg = ParseHex(test[3].get_str()), ctx = ParseHex(test[4].get_str());
        const Bytes addrnd = ParseHex(test[5].get_str()), expected = ParseHex(test[6].get_str());
        BOOST_REQUIRE_EQUAL(sk.size(), SLHDSA_SHA2_128S_SECRETKEY_BYTES);
        BOOST_REQUIRE(addrnd.empty() || addrnd.size() == SLHDSA_SHA2_128S_RND_BYTES);
        const unsigned char* rnd = addrnd.empty() ? NULL : addrnd.data();
        Bytes sig(SLHDSA_SHA2_128S_SIG_BYTES);
        const unsigned char* pk = sk.data() + 32;
        if (test[1].get_str() == "external") {
            BOOST_REQUIRE(SLHDSASHA2128sSign(sk.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), rnd, sig.data()));
            BOOST_CHECK(SLHDSASHA2128sVerify(pk, 32, msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size()));
        } else {
            SLHDSASHA2128sSignInternal(sk.data(), msg.data(), msg.size(), rnd, sig.data());
            BOOST_CHECK(SLHDSASHA2128sVerifyInternal(pk, 32, msg.data(), msg.size(), sig.data(), sig.size()));
        }
        BOOST_CHECK_MESSAGE(sig == expected, "siggen vector " << idx);
        (addrnd.empty() ? nDeterministic : nHedged)++;
    }
    BOOST_CHECK_EQUAL(nDeterministic, 2U);
    BOOST_CHECK_EQUAL(nHedged, 2U);
}

// Keys match the PQClean ones for the same seed, and PQClean accepts a hedged signature.
BOOST_AUTO_TEST_CASE(slhdsa_sha2_128s_keygen_sign_differential)
{
    for (unsigned int key = 0; key < 2; key++) {
        const Bytes seed = Random(SLHDSA_SHA2_128S_SEED_BYTES);
        Bytes pk(SLHDSA_SHA2_128S_PUBLICKEY_BYTES), sk(SLHDSA_SHA2_128S_SECRETKEY_BYTES), pkOld(SLHDSA_SHA2_128S_PUBLICKEY_BYTES), skOld(SLHDSA_SHA2_128S_SECRETKEY_BYTES);
        SLHDSASHA2128sKeyGen(seed.data(), pk.data(), sk.data());
        BOOST_REQUIRE_EQUAL(PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_seed_keypair(pkOld.data(), skOld.data(), seed.data()), 0);
        BOOST_CHECK(pk == pkOld);
        BOOST_CHECK(sk == skOld);

        const Bytes msg = Random(1 + Next() % 100), addrnd = Random(SLHDSA_SHA2_128S_RND_BYTES);
        Bytes sig(SLHDSA_SHA2_128S_SIG_BYTES);
        SLHDSASHA2128sSignInternal(sk.data(), msg.data(), msg.size(), addrnd.data(), sig.data());
        BOOST_CHECK_EQUAL(PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data()), 0);
    }
    const Bytes sk(SLHDSA_SHA2_128S_SECRETKEY_BYTES), ctx(256);
    Bytes sig(SLHDSA_SHA2_128S_SIG_BYTES);
    BOOST_CHECK(!SLHDSASHA2128sSign(sk.data(), NULL, 0, ctx.data(), ctx.size(), NULL, sig.data()));
}

BOOST_AUTO_TEST_CASE(falcon512_sign_inputs)
{
    CFalcon512KeyPair kp;
    BOOST_REQUIRE(kp.Generate());
    const std::vector<unsigned char> pk = kp.GetPubKey(), sk = kp.GetSecKey();
    const unsigned char msg[] = "falcon512_sign_inputs";
    unsigned char nonce[FALCON512_SIGN_NONCE_BYTES], seed[FALCON512_SIGN_SEED_BYTES];
    for (size_t i = 0; i < sizeof(nonce); i++) nonce[i] = (unsigned char)i;
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)(0x80 + i);

    // Deterministic in (key, message, nonce, seed), and the vendored verifier accepts it.
    std::vector<unsigned char> sig(FALCON512_SIGN_MAX_SIG_BYTES), again(FALCON512_SIGN_MAX_SIG_BYTES);
    size_t siglen = 0, againlen = 0;
    BOOST_REQUIRE(Falcon512Sign(sk.data(), msg, sizeof(msg), nonce, seed, sig.data(), &siglen));
    BOOST_REQUIRE(Falcon512Sign(sk.data(), msg, sizeof(msg), nonce, seed, again.data(), &againlen));
    sig.resize(siglen);
    again.resize(againlen);
    BOOST_CHECK(sig == again);
    BOOST_CHECK(Falcon512Verify(pk.data(), pk.size(), msg, sizeof(msg), sig.data(), sig.size()));
    BOOST_CHECK_EQUAL(PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg, sizeof(msg), pk.data()), 0);

    // Another seed gives another signature under the same nonce.
    seed[0] ^= 1;
    again.resize(FALCON512_SIGN_MAX_SIG_BYTES);
    BOOST_REQUIRE(Falcon512Sign(sk.data(), msg, sizeof(msg), nonce, seed, again.data(), &againlen));
    again.resize(againlen);
    BOOST_CHECK(sig != again);
    BOOST_CHECK(Falcon512Verify(pk.data(), pk.size(), msg, sizeof(msg), again.data(), again.size()));

    // The empty message.
    BOOST_REQUIRE(Falcon512Sign(sk.data(), NULL, 0, nonce, seed, again.data(), &againlen));
    BOOST_CHECK(Falcon512Verify(pk.data(), pk.size(), NULL, 0, again.data(), againlen));

    // Malformed keys: the header, a coefficient of -32 in f, f = 0, and F changed so G leaves its range.
    std::vector<unsigned char> bad = sk;
    bad[0] = 0x5a;
    BOOST_CHECK(!Falcon512Sign(bad.data(), msg, sizeof(msg), nonce, seed, again.data(), &againlen));
    bad = sk;
    bad[1] = (bad[1] & 0x03) | 0x80;
    BOOST_CHECK(!Falcon512Sign(bad.data(), msg, sizeof(msg), nonce, seed, again.data(), &againlen));
    bad = sk;
    std::fill(bad.begin() + 1, bad.begin() + 1 + 384, 0);
    BOOST_CHECK(!Falcon512Sign(bad.data(), msg, sizeof(msg), nonce, seed, again.data(), &againlen));
    bad = sk;
    bad[1 + 768] ^= 0x40;
    BOOST_CHECK(!Falcon512Sign(bad.data(), msg, sizeof(msg), nonce, seed, again.data(), &againlen));
}

BOOST_AUTO_TEST_CASE(falcon512_sign_roundtrip)
{
    for (int k = 0; k < 3; k++) {
        CFalcon512KeyPair kp;
        BOOST_REQUIRE(kp.Generate());
        for (int i = 0; i < 10; i++) {
            std::vector<unsigned char> msg(i * 37), sig, sm, opened;
            GetRandBytes(msg.data(), msg.size());
            BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig));
            BOOST_CHECK(CFalcon512Verify(kp.GetPubKey(), msg.data(), msg.size(), sig));
            BOOST_CHECK_EQUAL(PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), kp.GetPubKeyData()), 0);

            // The signed-message form, opened by both.
            BOOST_REQUIRE(kp.SignMessage(msg.data(), msg.size(), sm));
            BOOST_CHECK(CFalcon512Open(kp.GetPubKeyData(), sm.data(), sm.size(), opened));
            BOOST_CHECK(opened == msg);
            std::vector<unsigned char> out(sm.size());
            size_t outlen = 0;
            BOOST_CHECK_EQUAL(PQCLEAN_FALCON512_CLEAN_crypto_sign_open(out.data(), &outlen, sm.data(), sm.size(), kp.GetPubKeyData()), 0);
            BOOST_CHECK_EQUAL(outlen, msg.size());
            sm[sm.size() / 2] ^= 1;
            BOOST_CHECK(!CFalcon512Open(kp.GetPubKeyData(), sm.data(), sm.size(), opened));
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
