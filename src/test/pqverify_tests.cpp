// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon.h"
#include "crypto/falcon512.h"
#include "crypto/mldsa.h"
#include "crypto/mldsa44.h"
#include "crypto/mldsa87.h"
#include "crypto/slhdsa_sha2_128s.h"
#include "crypto/sphincs.h"
#include "data/mldsa44.json.h"
#include "data/mldsa_bound.json.h"
#include "data/slhdsa_sha2_128s.json.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <univalue.h>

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

std::string Digest(const std::string& s)
{
    unsigned char d[32];
    CSHA256().Write((const unsigned char*)s.data(), s.size()).Finalize(d);
    return HexStr(d, d + 32);
}

bool NewMLDSA(const Bytes& pk, const Bytes& msg, const Bytes& ctx, const Bytes& sig)
{
    return MLDSA44Verify(pk.data(), pk.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size());
}

struct M44 {
    typedef CMLDSA44KeyPair KeyPair;
    enum { K = 4, L = 4, OMEGA = 80, SIG_BYTES = 2420, CTILDE = 32, Z_BITS = 18, BETA = 78 };
    static bool Verify(const Bytes& pk, const Bytes& msg, const Bytes& ctx, const Bytes& sig) { return NewMLDSA(pk, msg, ctx, sig); }
};

struct M87 {
    typedef CMLDSA87KeyPair KeyPair;
    enum { K = 8, L = 7, OMEGA = 75, SIG_BYTES = 4627, CTILDE = 64, Z_BITS = 20, BETA = 120 };
    static bool Verify(const Bytes& pk, const Bytes& msg, const Bytes& ctx, const Bytes& sig)
    {
        return MLDSA87Verify(pk.data(), pk.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size());
    }
};

bool NewFalcon(const Bytes& pk, const Bytes& msg, const Bytes& sig)
{
    return Falcon512Verify(pk.data(), pk.size(), msg.data(), msg.size(), sig.data(), sig.size());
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
// Verdicts on altered signatures, keys, messages and contexts. The digest was recorded while
// each verdict equalled PQClean's.
BOOST_AUTO_TEST_CASE(mldsa44_verify_recorded)
{
    nState = 0x9e3779b97f4a7c15ULL;
    std::string verdicts;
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
            const bool fNew = NewMLDSA(pk2, msg2, ctx2, sig2);
            nAccepted += fNew;
            verdicts += fNew ? '1' : '0';
        }
    }
    BOOST_CHECK_EQUAL(nAccepted, 4U);
    BOOST_CHECK_EQUAL(Digest(verdicts), "ae89d3eec21f4589a1f68970e18676c0b6e315e3069988a42dc2e97ab6d9fc91");
}

// Hint encodings that decode to the signed hint but are not canonical, and wrong sizes.
template <class M>
void MLDSAMalformed()
{
    const unsigned char zero[32] = {0};
    const Bytes seed(32, 0x42), ctx;
    typename M::KeyPair kp;
    BOOST_REQUIRE(kp.GenerateFromSeed(seed.data()));
    const Bytes pk = kp.GetPubKey();
    unsigned int nDuplicate = 0, nPadding = 0;

    for (unsigned char n = 0; n < 20; n++) {
        const Bytes msg(32, n);
        Bytes sig;
        BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig, NULL, 0, zero));
        BOOST_REQUIRE(M::Verify(pk, msg, ctx, sig));
        const size_t hint = M::SIG_BYTES - M::OMEGA - M::K;
        const unsigned int total = sig[hint + M::OMEGA + M::K - 1];
        if (total >= M::OMEGA) continue;

        Bytes padded = sig;
        padded[hint + total] = 1;
        BOOST_CHECK(!M::Verify(pk, msg, ctx, padded));
        nPadding++;

        for (unsigned int poly = 0; poly < M::K; poly++) {
            const unsigned int lo = poly ? sig[hint + M::OMEGA + poly - 1] : 0, hi = sig[hint + M::OMEGA + poly];
            if (lo == hi) continue;
            Bytes dup = sig;
            for (unsigned int k = total; k > lo + 1; k--) dup[hint + k] = dup[hint + k - 1];
            dup[hint + lo + 1] = dup[hint + lo];
            for (unsigned int q = poly; q < M::K; q++) dup[hint + M::OMEGA + q]++;
            BOOST_CHECK(!M::Verify(pk, msg, ctx, dup));
            nDuplicate++;
        }

        Bytes shortSig(sig.begin(), sig.end() - 1), longSig = sig, shortKey(pk.begin(), pk.end() - 1);
        longSig.push_back(0);
        BOOST_CHECK(!M::Verify(pk, msg, ctx, shortSig));
        BOOST_CHECK(!M::Verify(pk, msg, ctx, longSig));
        BOOST_CHECK(!M::Verify(shortKey, msg, ctx, sig));
        BOOST_CHECK(!M::Verify(pk, msg, Bytes(256), sig));
    }
    BOOST_CHECK(nDuplicate > 0);
    BOOST_CHECK(nPadding > 0);
}

BOOST_AUTO_TEST_CASE(mldsa44_verify_malformed) { MLDSAMalformed<M44>(); }
BOOST_AUTO_TEST_CASE(mldsa87_verify_malformed) { MLDSAMalformed<M87>(); }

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

BOOST_AUTO_TEST_CASE(slhdsa_sha2_128s_verify_altered)
{
    nState = 0x2545f4914f6cdd1dULL;
    const Bytes seed(SPHINCS_SEED_BYTES, 0x17), msg(40, 0x2a);
    CSphincsKeyPair kp;
    BOOST_REQUIRE(kp.GenerateFromSeed(seed.data()));
    const Bytes pk = kp.GetPubKey();
    Bytes sig;
    BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig));
    BOOST_REQUIRE_EQUAL(sig.size(), SLHDSA_SHA2_128S_SIG_BYTES);
    BOOST_CHECK(SLHDSASHA2128sVerify(pk.data(), pk.size(), msg.data(), msg.size(), NULL, 0, sig.data(), sig.size()));

    for (unsigned int i = 0; i < 300; i++) {
        Bytes pk2 = pk, msg2 = msg, sig2 = sig;
        switch (Next() % 3) {
        case 0: sig2[Next() % sig2.size()] ^= 1 << (Next() % 8); break;
        case 1: pk2[Next() % pk2.size()] ^= 1 << (Next() % 8); break;
        case 2: msg2[Next() % msg2.size()] ^= 1; break;
        }
        const bool fNew = SLHDSASHA2128sVerify(pk2.data(), pk2.size(), msg2.data(), msg2.size(), NULL, 0, sig2.data(), sig2.size());
        BOOST_CHECK_MESSAGE(!fNew, "case " << i);
    }
    BOOST_CHECK(!SLHDSASHA2128sVerify(pk.data(), pk.size(), msg.data(), msg.size(), NULL, 0, sig.data(), sig.size() - 1));
    BOOST_CHECK(!SLHDSASHA2128sVerify(pk.data(), pk.size() - 1, msg.data(), msg.size(), NULL, 0, sig.data(), sig.size()));
}

// The digest was recorded while each verdict equalled PQClean's.
BOOST_AUTO_TEST_CASE(falcon512_verify_recorded)
{
    nState = 0x243f6a8885a308d3ULL;
    std::string verdicts;
    unsigned int nAccepted = 0, nPadded = 0, nKey = 0;
    for (unsigned int key = 0; key < 3; key++) {
        const Bytes seed(FALCON512_SIGN_SEED_BYTES, (unsigned char)(0x40 + key)), nonce(FALCON512_SIGN_NONCE_BYTES, (unsigned char)key);
        Bytes pk(FALCON512_PUBLICKEY_BYTES), sk(FALCON512_SECRETKEY_BYTES);
        Falcon512KeyGen(seed.data(), pk.data(), sk.data());
        Bytes msg(1 + Next() % 100), sig(FALCON512_SIGN_MAX_SIG_BYTES);
        for (size_t i = 0; i < msg.size(); i++) msg[i] = (unsigned char)Next();
        size_t siglen = 0;
        BOOST_REQUIRE(Falcon512Sign(sk.data(), msg.data(), msg.size(), nonce.data(), seed.data(), sig.data(), &siglen));
        sig.resize(siglen);
        BOOST_REQUIRE(sig.size() < FALCON512_VERIFY_PADDED_SIG_BYTES);
        BOOST_CHECK(NewFalcon(pk, msg, sig));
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
            const bool fNew = NewFalcon(pk2, msg2, sig2);
            nAccepted += fNew;
            verdicts += fNew ? '1' : '0';
        }

        // Zero padding is accepted at 666 bytes only.
        for (size_t size = FALCON512_VERIFY_PADDED_SIG_BYTES - 1; size <= FALCON512_VERIFY_PADDED_SIG_BYTES + 1; size++) {
            Bytes padded = sig;
            padded.resize(size, 0);
            const bool fExpect = size == FALCON512_VERIFY_PADDED_SIG_BYTES;
            BOOST_CHECK_EQUAL(NewFalcon(pk, msg, padded), fExpect);
            if (!fExpect) continue;
            padded[len + Next() % (size - len)] = 1;
            BOOST_CHECK(!NewFalcon(pk, msg, padded));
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
            nKey++;
        }
        BOOST_CHECK(!NewFalcon(Bytes(pk.begin(), pk.end() - 1), msg, sig));
    }
    BOOST_CHECK_EQUAL(nAccepted, 104U);
    BOOST_CHECK_EQUAL(Digest(verdicts), "6ddd7a622f129f1911bbb4c406ce87edd2a6cb62102f3aca5bb54911e2085d96");
    BOOST_CHECK_EQUAL(nPadded, 3U);
    BOOST_CHECK(nKey > 0);
}

// No accepted signature has an accepted neighbour one bit away. A second encoding of a
// signature would let anyone change a transaction's id without the key.
template <class M>
void MLDSAEveryBit(unsigned char nKeys)
{
    const unsigned char zero[32] = {0};
    const Bytes ctx;
    unsigned int nFlipped = 0, nAccepted = 0, nSwapped = 0;
    for (unsigned char key = 0; key < nKeys; key++) {
        const Bytes seed(32, (unsigned char)(0x60 + key)), msg(32, key);
        typename M::KeyPair kp;
        BOOST_REQUIRE(kp.GenerateFromSeed(seed.data()));
        const Bytes pk = kp.GetPubKey();
        Bytes sig;
        BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig, NULL, 0, zero));
        BOOST_REQUIRE(M::Verify(pk, msg, ctx, sig));

        for (size_t bit = 0; bit < sig.size() * 8; bit++) {
            sig[bit / 8] ^= 1 << (bit % 8);
            nAccepted += M::Verify(pk, msg, ctx, sig);
            sig[bit / 8] ^= 1 << (bit % 8);
            nFlipped++;
        }

        // The same hint with two positions of one polynomial out of order.
        const size_t hint = M::SIG_BYTES - M::OMEGA - M::K;
        for (unsigned int poly = 0; poly < M::K; poly++) {
            const unsigned int lo = poly ? sig[hint + M::OMEGA + poly - 1] : 0, hi = sig[hint + M::OMEGA + poly];
            if (hi < lo + 2) continue;
            Bytes swapped = sig;
            std::swap(swapped[hint + lo], swapped[hint + lo + 1]);
            BOOST_CHECK(!M::Verify(pk, msg, ctx, swapped));
            nSwapped++;
        }
    }
    BOOST_CHECK_EQUAL(nFlipped, (unsigned int)nKeys * M::SIG_BYTES * 8);
    BOOST_CHECK_EQUAL(nAccepted, 0U);
    BOOST_CHECK(nSwapped > 0);
}

// A signature that verifies but for a coefficient of z on the bound is refused, and one
// with its largest coefficient just inside is accepted.
template <class M>
void MLDSABound(const std::string& name)
{
    UniValue tests = read_json(std::string(json_tests::mldsa_bound, json_tests::mldsa_bound + sizeof(json_tests::mldsa_bound)));
    const Bytes seed(32, 0x51), ctx;
    typename M::KeyPair kp;
    BOOST_REQUIRE(kp.GenerateFromSeed(seed.data()));
    const Bytes pk = kp.GetPubKey();
    const int gamma1 = 1 << (M::Z_BITS - 1);
    unsigned int nInside = 0, nOver = 0;
    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() < 4 || test[0].get_str() != name) continue;
        const Bytes msg = ParseHex(test[1].get_str()), sig = ParseHex(test[2].get_str());
        const int n = test[3].get_int();
        BOOST_REQUIRE_EQUAL(sig.size(), (size_t)M::SIG_BYTES);

        // the largest coefficient is what the vector says it is
        int nMax = 0;
        for (unsigned int i = 0; i < M::L * 256U; i++) {
            const size_t bit = (size_t)M::CTILDE * 8 + (size_t)i * M::Z_BITS;
            uint32_t v = 0;
            for (unsigned int b = 0; b < M::Z_BITS; b++)
                v |= (uint32_t)((sig[(bit + b) / 8] >> ((bit + b) % 8)) & 1) << b;
            nMax = std::max(nMax, std::abs(gamma1 - (int)v));
        }
        BOOST_CHECK_EQUAL(nMax, gamma1 - M::BETA + n);
        BOOST_CHECK_EQUAL(M::Verify(pk, msg, ctx, sig), n < 0);
        (n < 0 ? nInside : nOver)++;
    }
    BOOST_CHECK_EQUAL(nInside, 1U);
    BOOST_CHECK_EQUAL(nOver, 1U);
}

BOOST_AUTO_TEST_CASE(mldsa44_response_bound) { MLDSABound<M44>("44"); }
BOOST_AUTO_TEST_CASE(mldsa87_response_bound) { MLDSABound<M87>("87"); }

BOOST_AUTO_TEST_CASE(mldsa44_every_signature_bit_is_bound) { MLDSAEveryBit<M44>(3); }
BOOST_AUTO_TEST_CASE(mldsa87_every_signature_bit_is_bound) { MLDSAEveryBit<M87>(1); }

BOOST_AUTO_TEST_CASE(slhdsa_sha2_128s_every_signature_bit_is_bound)
{
    const Bytes seed(SPHINCS_SEED_BYTES, 0x33), msg(32, 0x5c);
    CSphincsKeyPair kp;
    BOOST_REQUIRE(kp.GenerateFromSeed(seed.data()));
    const Bytes pk = kp.GetPubKey();
    Bytes sig;
    BOOST_REQUIRE(kp.Sign(msg.data(), msg.size(), sig));
    BOOST_REQUIRE_EQUAL(sig.size(), SLHDSA_SHA2_128S_SIG_BYTES);
    BOOST_REQUIRE(SLHDSASHA2128sVerify(pk.data(), pk.size(), msg.data(), msg.size(), NULL, 0, sig.data(), sig.size()));

    // One bit of every byte. All 62848 take over a minute.
    unsigned int nFlipped = 0, nAccepted = 0;
    for (size_t i = 0; i < sig.size(); i++) {
        sig[i] ^= 1 << (i % 8);
        nAccepted += SLHDSASHA2128sVerify(pk.data(), pk.size(), msg.data(), msg.size(), NULL, 0, sig.data(), sig.size());
        sig[i] ^= 1 << (i % 8);
        nFlipped++;
    }
    BOOST_CHECK_EQUAL(nFlipped, SLHDSA_SHA2_128S_SIG_BYTES);
    BOOST_CHECK_EQUAL(nAccepted, 0U);
}

// At the 666 bytes the opcode takes. The bare verifier also accepts the unpadded form, which
// the opcode refuses by size.
BOOST_AUTO_TEST_CASE(falcon512_every_signature_bit_is_bound)
{
    unsigned int nFlipped = 0, nAccepted = 0, nMinusZero = 0;
    for (unsigned int key = 0; key < 8; key++) {
        const Bytes seed(FALCON512_SIGN_SEED_BYTES, (unsigned char)(0x70 + key)), nonce(FALCON512_SIGN_NONCE_BYTES, (unsigned char)key);
        const Bytes msg(32, (unsigned char)key);
        Bytes pk(FALCON512_PUBLICKEY_BYTES), sk(FALCON512_SECRETKEY_BYTES), sig(FALCON512_SIGN_MAX_SIG_BYTES);
        Falcon512KeyGen(seed.data(), pk.data(), sk.data());
        size_t siglen = 0;
        BOOST_REQUIRE(Falcon512Sign(sk.data(), msg.data(), msg.size(), nonce.data(), seed.data(), sig.data(), &siglen));
        BOOST_REQUIRE(siglen < FALCON512_VERIFY_PADDED_SIG_BYTES);
        sig.resize(FALCON512_VERIFY_PADDED_SIG_BYTES, 0);
        std::fill(sig.begin() + siglen, sig.end(), 0);
        BOOST_REQUIRE(NewFalcon(pk, msg, sig));

        for (size_t bit = 0; bit < sig.size() * 8; bit++) {
            sig[bit / 8] ^= 1 << (bit % 8);
            nAccepted += NewFalcon(pk, msg, sig);
            sig[bit / 8] ^= 1 << (bit % 8);
            nFlipped++;
        }

        // A zero coefficient written with its sign bit set. Each coefficient is a sign bit,
        // seven low bits, then zeros up to a one.
        size_t pos = (1 + FALCON512_SIGN_NONCE_BYTES) * 8;
        for (unsigned int coeff = 0; coeff < 512; coeff++) {
            unsigned int head = 0;
            for (unsigned int b = 0; b < 8; b++, pos++)
                head = (head << 1) | ((sig[pos / 8] >> (7 - pos % 8)) & 1);
            unsigned int high = 0;
            while (!((sig[pos / 8] >> (7 - pos % 8)) & 1)) pos++, high++;
            pos++;
            if (head != 0 || high != 0) continue;
            Bytes minusZero = sig;
            const size_t sign = pos - 9;
            minusZero[sign / 8] |= 1 << (7 - sign % 8);
            BOOST_CHECK(!NewFalcon(pk, msg, minusZero));
            nMinusZero++;
        }
        BOOST_CHECK(pos <= siglen * 8);
    }
    BOOST_CHECK_EQUAL(nFlipped, 8U * FALCON512_VERIFY_PADDED_SIG_BYTES * 8);
    BOOST_CHECK_EQUAL(nAccepted, 0U);
    BOOST_CHECK(nMinusZero > 0);
}

BOOST_AUTO_TEST_SUITE_END()
