// Copyright (c) 2024 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/**
 * @file falcon_tests.cpp
 * @brief Tests for the Falcon-512 post-quantum digital signature scheme.
 *
 * This test suite verifies:
 *   1. Key generation produces valid key pairs
 *   2. Signing and verification round-trip correctly
 *   3. Signature verification rejects tampered messages
 *   4. Signature verification rejects tampered signatures
 *   5. Signature verification rejects wrong public keys
 *   6. Empty message signing works
 *   7. Various message lengths work
 *   8. Signed message (combined) format works
 *   9. Multiple signatures with same key are independent
 *  10. Key pair size constraints match NIST specification
 *  11. Keys and signatures of the round 3 submission are reproduced from its seeds
 */

#include "crypto/aes.h"
#include "crypto/falcon.h"
#include "crypto/falcon512.h"
#include "crypto/falcon512_ntru.h"
#include "crypto/sha256.h"
#include "data/falcon512_kat.json.h"
#include "random.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <univalue.h>

extern UniValue read_json(const std::string& jsondata);

#include <algorithm>
#include <cmath>
#include <map>
#include <cstring>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

// The AES-256 CTR_DRBG of rng.c in the NIST submission packages, which the known answers were made with
struct KatDrbg {
    unsigned char key[32];
    unsigned char v[16];

    void Block(unsigned char* out)
    {
        for (int i = 15; i >= 0 && ++v[i] == 0; i--) {}
        AES256Encrypt(key).Encrypt(out, v);
    }
    void Update(const unsigned char* data)
    {
        unsigned char temp[48];
        for (int i = 0; i < 3; i++)
            Block(temp + 16 * i);
        for (int i = 0; data != NULL && i < 48; i++)
            temp[i] ^= data[i];
        memcpy(key, temp, 32);
        memcpy(v, temp + 32, 16);
    }
    void Init(const unsigned char* seed)
    {
        memset(key, 0, sizeof(key));
        memset(v, 0, sizeof(v));
        Update(seed);
    }
    void Generate(unsigned char* out, size_t n)
    {
        unsigned char block[16];
        for (; n > 0; n -= std::min<size_t>(n, 16), out += 16) {
            Block(block);
            memcpy(out, block, std::min<size_t>(n, 16));
        }
        Update(NULL);
    }
};

KatDrbg katDrbg;
bool fKatDrbg = false;

void HashTrace(void* ctx, unsigned int depth, int scale, size_t len, const int32_t* k, size_t n)
{
    std::vector<unsigned char> buf;
    const uint32_t head[3] = {depth, (uint32_t)scale, (uint32_t)len};
    for (size_t i = 0; i < 3 + n; i++) {
        const uint32_t w = i < 3 ? head[i] : (uint32_t)k[i - 3];
        for (int b = 0; b < 4; b++) buf.push_back((unsigned char)(w >> (8 * b)));
    }
    ((CSHA256*)ctx)->Write(buf.data(), buf.size());
}

// Pearson's statistic of draws against weights, which need not sum to one. Values of small
// expectation, and draws with no weight at all, share one cell. True if it is within four
// deviations of its mean.
bool FitsDistribution(const std::vector<int>& draws, const std::map<int, double>& weights)
{
    double total = 0;
    for (std::map<int, double>::const_iterator it = weights.begin(); it != weights.end(); ++it) total += it->second;
    std::map<int, size_t> seen;
    for (size_t i = 0; i < draws.size(); i++) seen[draws[i]]++;
    double stat = 0, restExpected = 0;
    size_t cells = 0, counted = 0;
    for (std::map<int, double>::const_iterator it = weights.begin(); it != weights.end(); ++it) {
        const double expected = it->second / total * (double)draws.size();
        if (expected < 10) {
            restExpected += expected;
            continue;
        }
        const double d = (double)seen[it->first] - expected;
        stat += d * d / expected;
        counted += seen[it->first];
        cells++;
    }
    if (restExpected >= 10) {
        const double d = (double)(draws.size() - counted) - restExpected;
        stat += d * d / restExpected;
        cells++;
    } else if (draws.size() - counted > 30) {
        return false;
    }
    const double df = (double)cells - 1;
    return cells > 8 && stat < df + 4 * std::sqrt(2 * df);
}

// f G - g F modulo x^512 + 1 is the constant 12289
bool IsNtruSolution(const int8_t* f, const int8_t* g, const int8_t* F, const int8_t* G)
{
    std::vector<int64_t> r(512, 0);
    for (int i = 0; i < 512; i++) {
        for (int j = 0; j < 512; j++) {
            const int64_t t = (int64_t)f[i] * G[j] - (int64_t)g[i] * F[j];
            if (i + j < 512) r[i + j] += t; else r[i + j - 512] -= t;
        }
    }
    if (r[0] != 12289) return false;
    for (int i = 1; i < 512; i++) if (r[i] != 0) return false;
    return true;
}

} // namespace

// Defined here, the linker takes this for the test binary and leaves crypto/falcon/randombytes.c
// in its archive. Falcon and SLH-DSA draw from the node's generator, or from the DRBG while a
// known answer is being reproduced.
extern "C" int PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(uint8_t* pk, uint8_t* sk);

extern "C" int PQCLEAN_randombytes(uint8_t* output, size_t n)
{
    if (fKatDrbg) {
        katDrbg.Generate(output, n);
    } else {
        GetRandBytes(output, n);
    }
    return 0;
}

BOOST_FIXTURE_TEST_SUITE(falcon_tests, BasicTestingSetup)

/**
 * Test that key generation produces a valid key pair of the correct sizes.
 */
BOOST_AUTO_TEST_CASE(falcon512_keygen)
{
    CFalcon512KeyPair kp;
    BOOST_CHECK(!kp.IsValid());

    bool ret = kp.Generate();
    BOOST_CHECK(ret);
    BOOST_CHECK(kp.IsValid());

    // Verify key sizes
    std::vector<unsigned char> pk = kp.GetPubKey();
    std::vector<unsigned char> sk = kp.GetSecKey();
    BOOST_CHECK_EQUAL(pk.size(), FALCON512_PUBLICKEY_BYTES);
    BOOST_CHECK_EQUAL(sk.size(), FALCON512_SECRETKEY_BYTES);

    // Public key header byte should be 0x00 + logn(9)
    BOOST_CHECK_EQUAL(pk[0], 0x09);
    // Secret key header byte should be 0x50 + logn(9)
    BOOST_CHECK_EQUAL(sk[0], 0x59);
}

/**
 * Test basic sign and verify round-trip.
 */
BOOST_AUTO_TEST_CASE(falcon512_sign_verify)
{
    CFalcon512KeyPair kp;
    BOOST_CHECK(kp.Generate());

    // Sign a test message
    const unsigned char msg[] = "Dogecoin: the people's crypto.";
    size_t msglen = sizeof(msg) - 1;

    std::vector<unsigned char> sig;
    bool signOk = kp.Sign(msg, msglen, sig);
    BOOST_CHECK(signOk);
    BOOST_CHECK(sig.size() > 0);
    BOOST_CHECK(sig.size() <= FALCON512_SIG_BYTES);

    // Verify the signature
    std::vector<unsigned char> pk = kp.GetPubKey();
    bool verifyOk = CFalcon512Verify(pk, msg, msglen, sig);
    BOOST_CHECK(verifyOk);
}

/**
 * Test that verification rejects a tampered message.
 */
BOOST_AUTO_TEST_CASE(falcon512_tampered_message)
{
    CFalcon512KeyPair kp;
    BOOST_CHECK(kp.Generate());

    const unsigned char msg[] = "Much post-quantum. Very secure.";
    size_t msglen = sizeof(msg) - 1;

    std::vector<unsigned char> sig;
    BOOST_CHECK(kp.Sign(msg, msglen, sig));

    // Tamper with the message
    unsigned char tampered[sizeof(msg)];
    memcpy(tampered, msg, msglen);
    tampered[0] ^= 0x01;

    std::vector<unsigned char> pk = kp.GetPubKey();
    bool verifyOk = CFalcon512Verify(pk, tampered, msglen, sig);
    BOOST_CHECK(!verifyOk);
}

/**
 * Test that verification rejects a tampered signature.
 */
BOOST_AUTO_TEST_CASE(falcon512_tampered_signature)
{
    CFalcon512KeyPair kp;
    BOOST_CHECK(kp.Generate());

    const unsigned char msg[] = "Such lattice. Wow.";
    size_t msglen = sizeof(msg) - 1;

    std::vector<unsigned char> sig;
    BOOST_CHECK(kp.Sign(msg, msglen, sig));

    // Tamper with the signature (flip a bit in the compressed part)
    if (sig.size() > 42) { // header(1) + nonce(40) + at least 1 byte
        sig[42] ^= 0x01;
    }

    std::vector<unsigned char> pk = kp.GetPubKey();
    bool verifyOk = CFalcon512Verify(pk, msg, msglen, sig);
    BOOST_CHECK(!verifyOk);
}

/**
 * Test that verification rejects a different public key.
 */
BOOST_AUTO_TEST_CASE(falcon512_wrong_pubkey)
{
    CFalcon512KeyPair kp1, kp2;
    BOOST_CHECK(kp1.Generate());
    BOOST_CHECK(kp2.Generate());

    const unsigned char msg[] = "To the moon!";
    size_t msglen = sizeof(msg) - 1;

    std::vector<unsigned char> sig;
    BOOST_CHECK(kp1.Sign(msg, msglen, sig));

    // Verify with wrong public key should fail
    std::vector<unsigned char> pk2 = kp2.GetPubKey();
    bool verifyOk = CFalcon512Verify(pk2, msg, msglen, sig);
    BOOST_CHECK(!verifyOk);

    // But verify with correct key should succeed
    std::vector<unsigned char> pk1 = kp1.GetPubKey();
    BOOST_CHECK(CFalcon512Verify(pk1, msg, msglen, sig));
}

/**
 * Test signing and verifying an empty message.
 */
BOOST_AUTO_TEST_CASE(falcon512_empty_message)
{
    CFalcon512KeyPair kp;
    BOOST_CHECK(kp.Generate());

    std::vector<unsigned char> sig;
    BOOST_CHECK(kp.Sign(NULL, 0, sig));
    BOOST_CHECK(sig.size() > 0);

    std::vector<unsigned char> pk = kp.GetPubKey();
    BOOST_CHECK(CFalcon512Verify(pk.data(), NULL, 0, sig.data(), sig.size()));
}

/**
 * Test signing various message lengths.
 */
BOOST_AUTO_TEST_CASE(falcon512_various_lengths)
{
    CFalcon512KeyPair kp;
    BOOST_CHECK(kp.Generate());

    std::vector<unsigned char> pk = kp.GetPubKey();

    // Test message lengths: 1, 16, 64, 256, 1024
    size_t lengths[] = {1, 16, 64, 256, 1024};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        std::vector<unsigned char> msg(lengths[i], (unsigned char)(i + 0x41));

        std::vector<unsigned char> sig;
        BOOST_CHECK_MESSAGE(kp.Sign(msg.data(), msg.size(), sig),
            "Sign failed for message length " + std::to_string(lengths[i]));
        BOOST_CHECK_MESSAGE(CFalcon512Verify(pk, msg.data(), msg.size(), sig),
            "Verify failed for message length " + std::to_string(lengths[i]));
    }
}

/**
 * Test the signed message (combined sig+msg) format.
 */
BOOST_AUTO_TEST_CASE(falcon512_signed_message)
{
    CFalcon512KeyPair kp;
    BOOST_CHECK(kp.Generate());

    const unsigned char msg[] = "Falcon-512 signed message test";
    size_t msglen = sizeof(msg) - 1;

    // Create signed message
    std::vector<unsigned char> sm;
    BOOST_CHECK(kp.SignMessage(msg, msglen, sm));
    BOOST_CHECK(sm.size() > msglen);

    // Open and verify signed message
    std::vector<unsigned char> recovered;
    BOOST_CHECK(CFalcon512Open(kp.GetPubKeyData(), sm.data(), sm.size(), recovered));
    BOOST_CHECK_EQUAL(recovered.size(), msglen);
    BOOST_CHECK(memcmp(recovered.data(), msg, msglen) == 0);

    // Tampered signed message should fail
    sm[sm.size() / 2] ^= 0x01;
    std::vector<unsigned char> recovered2;
    BOOST_CHECK(!CFalcon512Open(kp.GetPubKeyData(), sm.data(), sm.size(), recovered2));
}

/**
 * Test that multiple signatures from the same key are independent
 * (different nonces produce different signatures).
 */
BOOST_AUTO_TEST_CASE(falcon512_signature_independence)
{
    CFalcon512KeyPair kp;
    BOOST_CHECK(kp.Generate());

    const unsigned char msg[] = "Same message, different nonces";
    size_t msglen = sizeof(msg) - 1;

    std::vector<unsigned char> sig1, sig2;
    BOOST_CHECK(kp.Sign(msg, msglen, sig1));
    BOOST_CHECK(kp.Sign(msg, msglen, sig2));

    // Signatures should be different (different random nonces)
    BOOST_CHECK(sig1 != sig2);

    // But both should verify
    std::vector<unsigned char> pk = kp.GetPubKey();
    BOOST_CHECK(CFalcon512Verify(pk, msg, msglen, sig1));
    BOOST_CHECK(CFalcon512Verify(pk, msg, msglen, sig2));
}

/**
 * Test key import/export via SetKeys.
 */
BOOST_AUTO_TEST_CASE(falcon512_key_import_export)
{
    CFalcon512KeyPair kp1;
    BOOST_CHECK(kp1.Generate());

    // Export keys
    std::vector<unsigned char> pk = kp1.GetPubKey();
    std::vector<unsigned char> sk = kp1.GetSecKey();

    // Import into a new key pair
    CFalcon512KeyPair kp2;
    kp2.SetKeys(pk.data(), sk.data());
    BOOST_CHECK(kp2.IsValid());

    // Sign with imported key, verify with original public key
    const unsigned char msg[] = "Key import test";
    size_t msglen = sizeof(msg) - 1;

    std::vector<unsigned char> sig;
    BOOST_CHECK(kp2.Sign(msg, msglen, sig));
    BOOST_CHECK(CFalcon512Verify(pk, msg, msglen, sig));
}

/**
 * Test NIST parameter compliance.
 * Verifies that the implementation matches the NIST PQC specification
 * for Falcon-512 key and signature sizes.
 */
BOOST_AUTO_TEST_CASE(falcon512_nist_parameters)
{
    // NIST Falcon-512 parameter verification
    BOOST_CHECK_EQUAL(FALCON512_PUBLICKEY_BYTES, 897u);
    BOOST_CHECK_EQUAL(FALCON512_SECRETKEY_BYTES, 1281u);
    BOOST_CHECK_EQUAL(FALCON512_SIG_BYTES, 752u);
    BOOST_CHECK_EQUAL(FALCON512_NONCE_BYTES, 40u);

    // Generate a key and verify actual sizes match
    CFalcon512KeyPair kp;
    BOOST_CHECK(kp.Generate());

    BOOST_CHECK_EQUAL(kp.GetPubKey().size(), 897u);
    BOOST_CHECK_EQUAL(kp.GetSecKey().size(), 1281u);

    // Signature should be at most 752 bytes
    const unsigned char msg[] = "NIST parameter check";
    std::vector<unsigned char> sig;
    BOOST_CHECK(kp.Sign(msg, sizeof(msg) - 1, sig));
    BOOST_CHECK(sig.size() <= 752u);
    BOOST_CHECK(sig.size() > 41u); // At minimum: header(1) + nonce(40) + 1
}

/**
 * Stress test: generate multiple key pairs and cross-verify.
 * Tests that different key pairs cannot cross-verify each other's signatures.
 */
BOOST_AUTO_TEST_CASE(falcon512_cross_verify)
{
    const int NUM_KEYS = 3;
    CFalcon512KeyPair keys[NUM_KEYS];
    std::vector<unsigned char> sigs[NUM_KEYS];

    const unsigned char msg[] = "Cross-verification test";
    size_t msglen = sizeof(msg) - 1;

    // Generate keys and signatures
    for (int i = 0; i < NUM_KEYS; i++) {
        BOOST_CHECK(keys[i].Generate());
        BOOST_CHECK(keys[i].Sign(msg, msglen, sigs[i]));
    }

    // Each signature should only verify against its own key
    for (int i = 0; i < NUM_KEYS; i++) {
        std::vector<unsigned char> pk = keys[i].GetPubKey();
        for (int j = 0; j < NUM_KEYS; j++) {
            bool ok = CFalcon512Verify(pk, msg, msglen, sigs[j]);
            if (i == j) {
                BOOST_CHECK_MESSAGE(ok, "Self-verification failed for key " + std::to_string(i));
            } else {
                BOOST_CHECK_MESSAGE(!ok, "Cross-verification should fail for keys " +
                    std::to_string(i) + " and " + std::to_string(j));
            }
        }
    }
}

// Known answers of the Falcon round 3 submission package
BOOST_AUTO_TEST_CASE(falcon512_submission_kat)
{
    UniValue tests = read_json(std::string(json_tests::falcon512_kat, json_tests::falcon512_kat + sizeof(json_tests::falcon512_kat)));
    unsigned int n = 0;

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() != 6) continue; // comment
        std::vector<unsigned char> seed = ParseHex(test[1].get_str());
        std::vector<unsigned char> pk = ParseHex(test[2].get_str());
        std::vector<unsigned char> sk = ParseHex(test[3].get_str());
        std::vector<unsigned char> msg = ParseHex(test[4].get_str());
        std::vector<unsigned char> sm = ParseHex(test[5].get_str());
        BOOST_REQUIRE_EQUAL(seed.size(), 48U);
        BOOST_REQUIRE_EQUAL(pk.size(), FALCON512_PUBLICKEY_BYTES);
        BOOST_REQUIRE_EQUAL(sk.size(), FALCON512_SECRETKEY_BYTES);

        // the signed message as published
        std::vector<unsigned char> opened;
        BOOST_CHECK_MESSAGE(CFalcon512Open(pk.data(), sm.data(), sm.size(), opened), "open, entry " << idx);
        BOOST_CHECK(opened == msg);

        // sm is the signature length, the nonce, the message, a header byte and the signature
        const size_t nSigLen = ((size_t)sm[0] << 8) | sm[1];
        BOOST_REQUIRE_EQUAL(sm.size(), 2 + FALCON512_NONCE_BYTES + msg.size() + nSigLen);
        BOOST_REQUIRE_EQUAL(sm[2 + FALCON512_NONCE_BYTES + msg.size()], 0x29);

        // the same signature detached, and padded as OP_CHECKSIGPQVERIFY takes it
        std::vector<unsigned char> sig(1, 0x39);
        sig.insert(sig.end(), sm.begin() + 2, sm.begin() + 2 + FALCON512_NONCE_BYTES);
        sig.insert(sig.end(), sm.end() - (nSigLen - 1), sm.end());
        BOOST_CHECK_MESSAGE(CFalcon512Verify(pk, msg.data(), msg.size(), sig), "verify, entry " << idx);

        // key generation and signing from the seed give the same key pair and the same signature
        katDrbg.Init(seed.data());
        fKatDrbg = true;
        CFalcon512KeyPair kp;
        std::vector<unsigned char> made;
        const bool fMade = kp.Generate() && kp.Sign(msg.data(), msg.size(), made);
        fKatDrbg = false;
        BOOST_REQUIRE(fMade);
        BOOST_CHECK_MESSAGE(kp.GetPubKey() == pk, "public key, entry " << idx);
        BOOST_CHECK_MESSAGE(kp.GetSecKey() == sk, "secret key, entry " << idx);
        BOOST_CHECK_MESSAGE(made == sig, "signature, entry " << idx);

        BOOST_REQUIRE(sig.size() <= 666);
        sig.resize(666, 0);
        BOOST_CHECK_MESSAGE(CFalcon512Verify(pk, msg.data(), msg.size(), sig), "verify padded, entry " << idx);

        sig[50] ^= 1;
        BOOST_CHECK(!CFalcon512Verify(pk, msg.data(), msg.size(), sig));
        sig[50] ^= 1;
        msg.push_back(0);
        BOOST_CHECK(!CFalcon512Verify(pk, msg.data(), msg.size(), sig));
        n++;
    }
    BOOST_CHECK_EQUAL(n, 20U);
}

// Key pairs are those of the reference code, seed for seed
BOOST_AUTO_TEST_CASE(falcon512_keygen_reference)
{
    for (unsigned char k = 0; k < 40; k++) {
        unsigned char drbgSeed[48], seed[48];
        memset(drbgSeed, k, sizeof(drbgSeed));
        std::vector<unsigned char> pkRef(FALCON512_PUBLICKEY_BYTES), skRef(FALCON512_SECRETKEY_BYTES), pk(pkRef.size()), sk(skRef.size());
        katDrbg.Init(drbgSeed);
        fKatDrbg = true;
        const int ret = PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pkRef.data(), skRef.data());
        katDrbg.Init(drbgSeed);
        katDrbg.Generate(seed, sizeof(seed));
        fKatDrbg = false;
        BOOST_REQUIRE_EQUAL(ret, 0);
        Falcon512KeyGen(seed, pk.data(), sk.data());
        BOOST_CHECK_MESSAGE(pk == pkRef, "public key, seed " << (int)k);
        BOOST_CHECK_MESSAGE(sk == skRef, "secret key, seed " << (int)k);

        // The solver alone on f and g of the key: the same F, and a G that fits.
        int8_t f[512], g[512], F[512], G[512];
        for (int i = 0; i < 512; i++) {
            unsigned int vf = 0, vg = 0;
            for (int b = 0; b < 6; b++) {
                const size_t at = 8 + 6 * i + b;
                vf = (vf << 1) | ((sk[at / 8] >> (7 - at % 8)) & 1);
                vg = (vg << 1) | ((sk[(at + 3072) / 8] >> (7 - (at + 3072) % 8)) & 1);
            }
            f[i] = (int8_t)((int)(vf ^ 32) - 32);
            g[i] = (int8_t)((int)(vg ^ 32) - 32);
        }
        BOOST_REQUIRE(Falcon512SolveNTRU(F, G, f, g));
        BOOST_CHECK(memcmp(F, sk.data() + 769, 512) == 0);
        BOOST_CHECK(IsNtruSolution(f, g, F, G));
    }
}

BOOST_AUTO_TEST_CASE(falcon512_solve_ntru)
{
    int8_t f[512] = {0}, g[512] = {0}, F[512], G[512];

    // f = g = 1: G - F = q has no answer within [-127, 127]
    f[0] = g[0] = 1;
    BOOST_CHECK(!Falcon512SolveNTRU(F, G, f, g));

    // f = 1 + x has resultant 2 with x^512 + 1, and the solver wants both odd
    f[1] = 1;
    BOOST_CHECK(!Falcon512SolveNTRU(F, G, f, g));
    BOOST_CHECK(!Falcon512SolveNTRU(F, G, g, f));

    // resultants 3^512 on both sides share a factor
    f[1] = 0;
    f[0] = g[0] = 3;
    BOOST_CHECK(!Falcon512SolveNTRU(F, G, f, g));

    // sparse f and g with odd coprime resultants
    f[0] = 97;
    g[0] = 1;
    g[1] = 2;
    if (Falcon512SolveNTRU(F, G, f, g)) BOOST_CHECK(IsNtruSolution(f, g, F, G));

    // coefficients far past what key generation passes on must fail or solve, not overrun
    for (int round = 0; round < 4; round++) {
        for (int i = 0; i < 512; i++) {
            f[i] = (int8_t)(round & 1 ? -127 + (i % 3) : 127 - (i % 2));
            g[i] = (int8_t)(round & 2 ? 126 - (i % 5) : -128 + (i % 7));
        }
        if (Falcon512SolveNTRU(F, G, f, g)) BOOST_CHECK(IsNtruSolution(f, g, F, G));
    }
}

// Every pass of the reduction, as the reference code makes it: the scale, the limbs in use and
// each k. The digest is of 7 solves that a patched copy of the reference agreed with.
BOOST_AUTO_TEST_CASE(falcon512_ntru_reduction_trace)
{
    CSHA256 hasher;
    for (unsigned char k = 0; k < 4; k++) {
        unsigned char seed[48], pk[897], sk[1281];
        memset(seed, 0x30 + k, sizeof(seed));
        Falcon512KeyGen(seed, pk, sk);
        int8_t f[512], g[512], F[512], G[512];
        for (int i = 0; i < 1024; i++) {
            unsigned int v = 0;
            for (int b = 0; b < 6; b++) {
                const size_t at = 8 + 6 * i + b;
                v = (v << 1) | ((sk[at / 8] >> (7 - at % 8)) & 1);
            }
            (i < 512 ? f[i] : g[i - 512]) = (int8_t)((int)(v ^ 32) - 32);
        }
        BOOST_REQUIRE(Falcon512SolveNTRUTraced(F, G, f, g, HashTrace, &hasher));
        BOOST_CHECK(memcmp(F, sk + 769, 512) == 0);
    }

    // Ternary f and g have shorter norms than the tables allow for, so the top words read at
    // each pass are partly sign bits. These three fail, part of the way up.
    static const uint64_t TERNARY[3] = {2, 15, 29};
    for (int k = 0; k < 3; k++) {
        uint64_t st = 0x9e3779b97f4a7c15ULL * TERNARY[k];
        int8_t f[512], g[512], F[512], G[512];
        for (int i = 0; i < 512; i++) {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            f[i] = (int8_t)((int)((st >> 20) % 3) - 1);
            g[i] = (int8_t)((int)((st >> 40) % 3) - 1);
        }
        BOOST_CHECK(!Falcon512SolveNTRUTraced(F, G, f, g, HashTrace, &hasher));
    }
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    BOOST_CHECK_EQUAL(HexStr(digest, digest + sizeof(digest)), "dc19a57955e52e018cd92e6ac5de875d98b1d7b49e483b751b47051f5e4582aa");
}

// The signing sampler against the discrete Gaussian it stands for, over the range of deviations
// signing uses and centres on both sides of zero
BOOST_AUTO_TEST_CASE(falcon512_sampler_z_distribution)
{
    static const double CASES[6][2] = {{0, 1.28}, {0.5, 1.5}, {-3.3, 1.8205}, {91.25, 1.7}, {-0.999, 1.3}, {-7, 1.45}};
    for (int c = 0; c < 6; c++) {
        const double mu = CASES[c][0], sigma = CASES[c][1], isigma = 1 / sigma;
        uint64_t muBits, isigmaBits;
        memcpy(&muBits, &mu, 8);
        memcpy(&isigmaBits, &isigma, 8);
        const unsigned char seed[2] = {0x5a, (unsigned char)c};
        std::vector<int> draws(100000);
        Falcon512SamplerZDraws(seed, sizeof(seed), muBits, isigmaBits, draws.data(), draws.size());

        std::map<int, double> weights;
        for (int z = (int)std::floor(mu) - 30; z <= (int)std::floor(mu) + 30; z++) {
            weights[z] = std::exp(-(z - mu) * (z - mu) / (2 * sigma * sigma));
        }
        BOOST_CHECK_MESSAGE(FitsDistribution(draws, weights), "centre " << mu << ", deviation " << sigma);

        // and not a neighbouring one
        std::map<int, double> wider, shifted;
        for (std::map<int, double>::const_iterator it = weights.begin(); it != weights.end(); ++it) {
            const int z = it->first;
            wider[z] = std::exp(-(z - mu) * (z - mu) / (2 * 1.03 * sigma * 1.03 * sigma));
            shifted[z] = std::exp(-(z - mu - 0.06) * (z - mu - 0.06) / (2 * sigma * sigma));
        }
        BOOST_CHECK(!FitsDistribution(draws, wider));
        BOOST_CHECK(!FitsDistribution(draws, shifted));
    }
}

// The sampler for f and g: the sum of two draws of deviation 1.17 sqrt(q / 2048)
BOOST_AUTO_TEST_CASE(falcon512_small_gauss_distribution)
{
    const unsigned char seed[1] = {0x77};
    std::vector<int> draws(1500000);
    Falcon512SmallGaussDraws(seed, sizeof(seed), draws.data(), draws.size());

    for (int pass = 0; pass < 2; pass++) {
        const double sigma = 1.17 * std::sqrt(12289.0 / 2048) * (pass ? 1.02 : 1);
        std::map<int, double> weights;
        for (int a = -40; a <= 40; a++) {
            for (int b = -40; b <= 40; b++) weights[a + b] += std::exp(-(a * a + b * b) / (2 * sigma * sigma));
        }
        BOOST_CHECK_EQUAL(FitsDistribution(draws, weights), pass == 0);
    }
}

// A secret key holding -32 in six bits is refused, as the reference decoder refuses it, though
// the key is consistent: F is solved for the f that has it
BOOST_AUTO_TEST_CASE(falcon512_sign_rejects_minus_32)
{
    unsigned char seed[48], pk[897], sk[1281];
    memset(seed, 0x61, sizeof(seed));
    Falcon512KeyGen(seed, pk, sk);
    int8_t f[512], g[512], F[512], G[512];
    for (int i = 0; i < 1024; i++) {
        unsigned int v = 0;
        for (int b = 0; b < 6; b++) {
            const size_t at = 8 + 6 * i + b;
            v = (v << 1) | ((sk[at / 8] >> (7 - at % 8)) & 1);
        }
        (i < 512 ? f[i] : g[i - 512]) = (int8_t)((int)(v ^ 32) - 32);
    }

    unsigned int nTried = 0;
    for (int at = 0; at < 512 && nTried < 3; at++) {
        // an even coefficient, so that f(1) stays odd
        if (f[at] & 1) continue;
        for (int value = -32; value <= -30; value += 2) {
            const int8_t was = f[at];
            f[at] = (int8_t)value;
            const bool fSolved = Falcon512SolveNTRU(F, G, f, g);
            if (fSolved) {
                std::vector<unsigned char> key(1, 0x59);
                uint32_t acc = 0;
                int bits = 0;
                for (int i = 0; i < 1024; i++) {
                    acc = (acc << 6) | ((uint32_t)(i < 512 ? f[i] : g[i - 512]) & 63);
                    for (bits += 6; bits >= 8; bits -= 8) key.push_back((unsigned char)(acc >> (bits - 8)));
                }
                for (int i = 0; i < 512; i++) key.push_back((unsigned char)F[i]);
                BOOST_REQUIRE_EQUAL(key.size(), 1281U);
                const unsigned char msg[3] = {1, 2, 3}, nonce[40] = {0}, signSeed[48] = {7};
                unsigned char sig[752];
                size_t siglen = 0;
                // -30 in the same place signs, -32 does not
                BOOST_CHECK_EQUAL(Falcon512Sign(key.data(), msg, sizeof(msg), nonce, signSeed, sig, &siglen), value != -32);
                if (value == -32) nTried++;
            }
            f[at] = was;
            if (!fSolved) break;
        }
    }
    BOOST_CHECK_EQUAL(nTried, 3U);
}

// Three inputs whose first attempt is over the norm bound, found among 2.8 million: the signer
// draws again and gives the signature the reference code gives, here by its digest
BOOST_AUTO_TEST_CASE(falcon512_sign_retries_over_bound)
{
    static const struct {
        uint32_t counter;
        const char* digest;
    } CASES[3] = {
        {447396, "98edd6a8d04bd7d1ea937a6af3d4fa4e78712d7d67b924f1c310192cd5cc82b5"},
        {927544, "454974cccc8df3ae3bbc6bcda285f67c2eb150d57cd376abc1a6950cdf5bd8b6"},
        {2059016, "4c945acbabb6a1a63d6f7d103b18eb6997eae06418ccf28b24328d88a36e8cb2"},
    };
    unsigned char keySeed[48], pk[897], sk[1281];
    memset(keySeed, 0x42, sizeof(keySeed));
    Falcon512KeyGen(keySeed, pk, sk);
    for (int c = 0; c < 3; c++) {
        unsigned char msg[4], nonce[40], seed[48], sig[752], digest[CSHA256::OUTPUT_SIZE];
        size_t siglen = 0;
        for (int i = 0; i < 4; i++) msg[i] = (unsigned char)(CASES[c].counter >> (8 * i));
        for (int i = 0; i < 40; i++) nonce[i] = msg[i % 4] ^ (unsigned char)i;
        for (int i = 0; i < 48; i++) seed[i] = msg[i % 4] ^ (unsigned char)(0x80 + i);
        BOOST_REQUIRE(Falcon512Sign(sk, msg, sizeof(msg), nonce, seed, sig, &siglen));
        BOOST_CHECK(Falcon512Verify(pk, sizeof(pk), msg, sizeof(msg), sig, siglen));
        CSHA256().Write(sig, siglen).Finalize(digest);
        BOOST_CHECK_EQUAL(HexStr(digest, digest + sizeof(digest)), CASES[c].digest);
    }
}

BOOST_AUTO_TEST_SUITE_END()
