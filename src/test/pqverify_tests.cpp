// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon.h"
#include "crypto/falcon512.h"
#include "crypto/mldsa.h"
#include "crypto/mldsa44.h"
#include "crypto/slhdsa_sha2_128s.h"
#include "crypto/sphincs.h"
#include "data/mldsa44.json.h"
#include "data/slhdsa_sha2_128s.json.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <univalue.h>

extern "C" {
int PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(const uint8_t* sig, size_t siglen, const uint8_t* m, size_t mlen, const uint8_t* pk);
#include "crypto/mldsa/api.h"
#include "crypto/sphincs/api.h"
}

#include <boost/test/unit_test.hpp>

extern UniValue read_json(const std::string& jsondata);

typedef std::vector<unsigned char> Bytes;

namespace
{
/** Deterministic test randomness (xorshift64). */
uint64_t nState = 0x9e3779b97f4a7c15ULL;
uint64_t Next()
{
    nState ^= nState << 13;
    nState ^= nState >> 7;
    nState ^= nState << 17;
    return nState;
}

bool NewMLDSA(const Bytes& pk, const Bytes& msg, const Bytes& ctx, const Bytes& sig)
{
    return MLDSA44Verify(pk.data(), pk.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size());
}

bool OldMLDSA(const Bytes& pk, const Bytes& msg, const Bytes& ctx, const Bytes& sig)
{
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_ctx(sig.data(), sig.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), pk.data()) == 0;
}

bool NewFalcon(const Bytes& pk, const Bytes& msg, const Bytes& sig)
{
    return Falcon512Verify(pk.data(), pk.size(), msg.data(), msg.size(), sig.data(), sig.size());
}

bool OldFalcon(const Bytes& pk, const Bytes& msg, const Bytes& sig)
{
    return PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data()) == 0;
}

/** The vendored verifier over M' = 0 || 0 || M. */
bool OldSLHDSA(const Bytes& pk, const Bytes& msg, const Bytes& sig)
{
    Bytes m(2, 0);
    m.insert(m.end(), msg.begin(), msg.end());
    return PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_verify(sig.data(), sig.size(), m.data(), m.size(), pk.data()) == 0;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqverify_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mldsa44_verify_acvp)
{
    UniValue tests = read_json(std::string(json_tests::mldsa44, json_tests::mldsa44 + sizeof(json_tests::mldsa44)));
    unsigned int nValid = 0, nInvalid = 0;
    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() < 2 || test[0].get_str() != "sigver") continue;
        const Bytes pk = ParseHex(test[1].get_str()), msg = ParseHex(test[2].get_str());
        const Bytes ctx = ParseHex(test[3].get_str()), sig = ParseHex(test[4].get_str());
        const bool fValid = test[5].get_bool();
        BOOST_CHECK_MESSAGE(NewMLDSA(pk, msg, ctx, sig) == fValid, "sigver vector " << idx << ": " << test[6].get_str());
        (fValid ? nValid : nInvalid)++;
    }
    BOOST_CHECK_EQUAL(nValid, 3U);
    BOOST_CHECK_EQUAL(nInvalid, 12U);
}

// Mutated signatures, keys, messages and contexts get the same verdict from both implementations.
BOOST_AUTO_TEST_CASE(mldsa44_verify_differential)
{
    const unsigned char zero[MLDSA44_RND_BYTES] = {0};
    unsigned int nAccepted = 0;
    for (unsigned char key = 0; key < 4; key++) {
        const Bytes seed(MLDSA44_SEED_BYTES, key);
        CMLDSA44KeyPair kp;
        BOOST_REQUIRE(kp.GenerateFromSeed(seed.data()));
        const Bytes pk = kp.GetPubKey();
        Bytes msg(1 + Next() % 100), ctx(Next() % 256), sig;
        for (size_t i = 0; i < msg.size(); i++) msg[i] = (unsigned char)Next();
        for (size_t i = 0; i < ctx.size(); i++) ctx[i] = (unsigned char)Next();
        BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig, ctx.data(), ctx.size(), zero));
        BOOST_REQUIRE_EQUAL(sig.size(), MLDSA44_SIG_BYTES);
        BOOST_CHECK(NewMLDSA(pk, msg, ctx, sig));

        for (unsigned int i = 0; i < 500; i++) {
            Bytes pk2 = pk, msg2 = msg, ctx2 = ctx, sig2 = sig;
            switch (Next() % 6) {
            case 0: sig2[Next() % sig2.size()] ^= 1 << (Next() % 8); break;
            case 1: sig2[2336 + Next() % 84] = (unsigned char)(Next() % 82); break;
            case 2: sig2[32 + Next() % 2304] = (Next() & 1) ? 0 : 0xff; break;
            case 3: pk2[Next() % pk2.size()] ^= 1 << (Next() % 8); break;
            case 4: msg2[Next() % msg2.size()] ^= 1; break;
            case 5: if (!ctx2.empty()) ctx2[Next() % ctx2.size()] ^= 1; break;
            }
            const bool fOld = OldMLDSA(pk2, msg2, ctx2, sig2);
            BOOST_CHECK_MESSAGE(NewMLDSA(pk2, msg2, ctx2, sig2) == fOld, "key " << (int)key << " case " << i);
            nAccepted += fOld;
        }
    }
    BOOST_CHECK(nAccepted > 0);
}

// Hint encodings that decode to the signed hint but are not canonical, and wrong sizes.
BOOST_AUTO_TEST_CASE(mldsa44_verify_malformed)
{
    const unsigned char zero[MLDSA44_RND_BYTES] = {0};
    const Bytes seed(MLDSA44_SEED_BYTES, 0x42), ctx;
    CMLDSA44KeyPair kp;
    BOOST_REQUIRE(kp.GenerateFromSeed(seed.data()));
    const Bytes pk = kp.GetPubKey();
    unsigned int nDuplicate = 0, nPadding = 0;

    for (unsigned char n = 0; n < 20; n++) {
        const Bytes msg(32, n);
        Bytes sig;
        BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig, NULL, 0, zero));
        BOOST_REQUIRE(NewMLDSA(pk, msg, ctx, sig));
        const size_t hint = 2336;
        const unsigned int total = sig[hint + 83];
        if (total >= 80) continue;

        Bytes padded = sig;
        padded[hint + total] = 1;
        BOOST_CHECK(!NewMLDSA(pk, msg, ctx, padded));
        BOOST_CHECK(!OldMLDSA(pk, msg, ctx, padded));
        nPadding++;

        for (unsigned int poly = 0; poly < 4; poly++) {
            const unsigned int lo = poly ? sig[hint + 80 + poly - 1] : 0, hi = sig[hint + 80 + poly];
            if (lo == hi) continue;
            Bytes dup = sig;
            for (unsigned int k = total; k > lo + 1; k--) dup[hint + k] = dup[hint + k - 1];
            dup[hint + lo + 1] = dup[hint + lo];
            for (unsigned int q = poly; q < 4; q++) dup[hint + 80 + q]++;
            BOOST_CHECK(!NewMLDSA(pk, msg, ctx, dup));
            BOOST_CHECK(!OldMLDSA(pk, msg, ctx, dup));
            nDuplicate++;
        }

        Bytes shortSig(sig.begin(), sig.end() - 1), longSig = sig, shortKey(pk.begin(), pk.end() - 1);
        longSig.push_back(0);
        BOOST_CHECK(!NewMLDSA(pk, msg, ctx, shortSig));
        BOOST_CHECK(!NewMLDSA(pk, msg, ctx, longSig));
        BOOST_CHECK(!NewMLDSA(shortKey, msg, ctx, sig));
        BOOST_CHECK(!NewMLDSA(pk, msg, Bytes(256), sig));
    }
    BOOST_CHECK(nDuplicate > 0);
    BOOST_CHECK(nPadding > 0);
}

BOOST_AUTO_TEST_CASE(slhdsa_sha2_128s_verify_acvp)
{
    UniValue tests = read_json(std::string(json_tests::slhdsa_sha2_128s, json_tests::slhdsa_sha2_128s + sizeof(json_tests::slhdsa_sha2_128s)));
    unsigned int nValid = 0, nInvalid = 0;
    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() < 2 || test[0].get_str() != "sigver") continue;
        const Bytes pk = ParseHex(test[2].get_str()), msg = ParseHex(test[3].get_str());
        const Bytes ctx = ParseHex(test[4].get_str()), sig = ParseHex(test[5].get_str());
        const bool fValid = test[6].get_bool();
        bool fResult;
        if (test[1].get_str() == "external")
            fResult = SLHDSASHA2128sVerify(pk.data(), pk.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size());
        else
            fResult = SLHDSASHA2128sVerifyInternal(pk.data(), pk.size(), msg.data(), msg.size(), sig.data(), sig.size());
        BOOST_CHECK_MESSAGE(fResult == fValid, "sigver vector " << idx << ": " << test[7].get_str());
        (fValid ? nValid : nInvalid)++;
    }
    BOOST_CHECK_EQUAL(nValid, 18U);
    BOOST_CHECK_EQUAL(nInvalid, 24U);
}

BOOST_AUTO_TEST_CASE(slhdsa_sha2_128s_verify_differential)
{
    const Bytes seed(SPHINCS_SEED_BYTES, 0x17), msg(40, 0x2a);
    CSphincsKeyPair kp;
    BOOST_REQUIRE(kp.GenerateFromSeed(seed.data()));
    const Bytes pk = kp.GetPubKey();
    Bytes sig;
    BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig));
    BOOST_REQUIRE_EQUAL(sig.size(), SLHDSA_SHA2_128S_SIG_BYTES);
    BOOST_CHECK(SLHDSASHA2128sVerify(pk.data(), pk.size(), msg.data(), msg.size(), NULL, 0, sig.data(), sig.size()));
    BOOST_CHECK(OldSLHDSA(pk, msg, sig));

    for (unsigned int i = 0; i < 300; i++) {
        Bytes pk2 = pk, msg2 = msg, sig2 = sig;
        switch (Next() % 3) {
        case 0: sig2[Next() % sig2.size()] ^= 1 << (Next() % 8); break;
        case 1: pk2[Next() % pk2.size()] ^= 1 << (Next() % 8); break;
        case 2: msg2[Next() % msg2.size()] ^= 1; break;
        }
        const bool fOld = OldSLHDSA(pk2, msg2, sig2);
        const bool fNew = SLHDSASHA2128sVerify(pk2.data(), pk2.size(), msg2.data(), msg2.size(), NULL, 0, sig2.data(), sig2.size());
        BOOST_CHECK_MESSAGE(fNew == fOld, "case " << i);
        BOOST_CHECK(!fNew);
    }
    BOOST_CHECK(!SLHDSASHA2128sVerify(pk.data(), pk.size(), msg.data(), msg.size(), NULL, 0, sig.data(), sig.size() - 1));
    BOOST_CHECK(!SLHDSASHA2128sVerify(pk.data(), pk.size() - 1, msg.data(), msg.size(), NULL, 0, sig.data(), sig.size()));
}

BOOST_AUTO_TEST_CASE(falcon512_verify_differential)
{
    unsigned int nAccepted = 0, nPadded = 0, nKey = 0;
    for (unsigned int key = 0; key < 3; key++) {
        CFalcon512KeyPair kp;
        BOOST_REQUIRE(kp.Generate());
        const Bytes pk = kp.GetPubKey();
        Bytes msg(1 + Next() % 100), sig;
        for (size_t i = 0; i < msg.size(); i++) msg[i] = (unsigned char)Next();
        BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig));
        BOOST_REQUIRE(sig.size() < FALCON512_VERIFY_PADDED_SIG_BYTES);
        BOOST_CHECK(NewFalcon(pk, msg, sig));
        BOOST_CHECK(OldFalcon(pk, msg, sig));
        const size_t len = sig.size();

        for (unsigned int i = 0; i < 1000; i++) {
            Bytes pk2 = pk, msg2 = msg, sig2 = sig;
            switch (Next() % 9) {
            case 0: sig2[Next() % len] ^= 1 << (Next() % 8); break;
            case 1: pk2[Next() % pk2.size()] ^= 1 << (Next() % 8); break;
            case 2: msg2[Next() % msg2.size()] ^= 1; break;
            case 3: sig2.resize(len + 1 + Next() % 3, 0); break;
            case 4: sig2.resize(Next() % len); break;
            case 5: sig2[len - 1] |= 1 << (Next() % 8); break;
            case 6: sig2[0] = (unsigned char)Next(); break;
            case 7: pk2[0] = (unsigned char)(Next() % 16); break;
            case 8: pk2[1 + Next() % 895] = 0xff; break;
            }
            const bool fOld = OldFalcon(pk2, msg2, sig2);
            BOOST_CHECK_MESSAGE(NewFalcon(pk2, msg2, sig2) == fOld, "key " << key << " case " << i);
            nAccepted += fOld;
        }

        // Zero padding is accepted at 666 bytes only.
        for (size_t size = FALCON512_VERIFY_PADDED_SIG_BYTES - 1; size <= FALCON512_VERIFY_PADDED_SIG_BYTES + 1; size++) {
            Bytes padded = sig;
            padded.resize(size, 0);
            const bool fExpect = size == FALCON512_VERIFY_PADDED_SIG_BYTES;
            BOOST_CHECK_EQUAL(NewFalcon(pk, msg, padded), fExpect);
            BOOST_CHECK_EQUAL(OldFalcon(pk, msg, padded), fExpect);
            if (!fExpect) continue;
            padded[len + Next() % (size - len)] = 1;
            BOOST_CHECK(!NewFalcon(pk, msg, padded));
            BOOST_CHECK(!OldFalcon(pk, msg, padded));
            nPadded++;
        }

        // A key coefficient written as h + q is the same key mod q and is rejected.
        for (unsigned int coeff = 0; coeff < 512; coeff++) {
            const unsigned int bit = 8 + coeff * 14;
            unsigned int v = 0;
            for (unsigned int b = 0; b < 14; b++)
                v = (v << 1) | ((pk[(bit + b) / 8] >> (7 - (bit + b) % 8)) & 1);
            if (v + 12289 >= 16384) continue;
            v += 12289;
            Bytes pk2 = pk;
            for (unsigned int b = 0; b < 14; b++) {
                const unsigned int at = bit + b, shift = 7 - at % 8;
                pk2[at / 8] = (unsigned char)((pk2[at / 8] & ~(1 << shift)) | (((v >> (13 - b)) & 1) << shift));
            }
            BOOST_CHECK(!NewFalcon(pk2, msg, sig));
            BOOST_CHECK(!OldFalcon(pk2, msg, sig));
            nKey++;
        }
        BOOST_CHECK(!NewFalcon(Bytes(pk.begin(), pk.end() - 1), msg, sig));
    }
    BOOST_CHECK(nAccepted > 0);
    BOOST_CHECK_EQUAL(nPadded, 3U);
    BOOST_CHECK(nKey > 0);
}

BOOST_AUTO_TEST_SUITE_END()
