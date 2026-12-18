// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "bech32.h"
#include "pqkeys.h"
#include "script/script.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

#include <string.h>

typedef std::vector<unsigned char> Bytes;

BOOST_FIXTURE_TEST_SUITE(pqkeys_tests, BasicTestingSetup)

// The valid and invalid Bech32m strings of BIP350
BOOST_AUTO_TEST_CASE(bech32m_bip350)
{
    static const char* const valid[] = {
        "A1LQFN3A",
        "a1lqfn3a",
        "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
        "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
        "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
        "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
        "?1v759aa",
    };
    static const char* const invalid[] = {
        " 1xj0phk",
        "\x7f" "1g6xzxy",
        "\x80" "1vctc34",
        "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
        "qyrz8wqd2c9m",
        "1qyrz8wqd2c9m",
        "y1b0jsk6g",
        "lt1igcx5c0",
        "in1muywd",
        "mm1crxm3i",
        "au1s5cgom",
        "M1VUXWEZ",
        "16plkw9",
        "1p2gdwpf",
        // a Bech32 checksum, which is not a Bech32m one
        "A12UEL5L",
        "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
    };
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        std::string hrp;
        std::vector<uint8_t> values;
        BOOST_CHECK_MESSAGE(bech32m::Decode(valid[i], hrp, values), valid[i]);
        std::string lower = valid[i];
        for (size_t j = 0; j < lower.size(); j++)
            if (lower[j] >= 'A' && lower[j] <= 'Z') lower[j] += 'a' - 'A';
        BOOST_CHECK_EQUAL(bech32m::Encode(hrp, values), lower);
    }
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        std::string hrp;
        std::vector<uint8_t> values;
        BOOST_CHECK_MESSAGE(!bech32m::Decode(invalid[i], hrp, values), invalid[i]);
    }
}

// An address is the commitment and nothing else, under the prefix of its chain
BOOST_AUTO_TEST_CASE(pq_address)
{
    Bytes commit(33);
    for (int i = 0; i < 33; i++) commit[i] = (unsigned char)(i * 7 + 3);
    commit[0] = PQ_ALG_MLDSA44;
    const std::string address = EncodePQAddress("dpq", commit);
    BOOST_CHECK_EQUAL(address.size(), 63U);
    BOOST_CHECK_EQUAL(address.substr(0, 4), "dpq1");
    Bytes back;
    BOOST_CHECK(DecodePQAddress("dpq", address, back));
    BOOST_CHECK(back == commit);
    // upper case is the same address, and mixed case is none
    std::string upper = address;
    for (size_t i = 0; i < upper.size(); i++)
        if (upper[i] >= 'a' && upper[i] <= 'z') upper[i] -= 'a' - 'A';
    BOOST_CHECK(DecodePQAddress("dpq", upper, back) && back == commit);
    upper[10] = address[10] == upper[10] ? address[11] : address[10];
    BOOST_CHECK(!DecodePQAddress("dpq", upper.substr(0, 10) + address.substr(10), back));

    // another chain's prefix, and every single changed character
    BOOST_CHECK(!DecodePQAddress("tdpq", address, back));
    BOOST_CHECK(!DecodePQAddress("dpq", EncodePQAddress("tdpq", commit), back));
    for (size_t i = 0; i < address.size(); i++) {
        std::string bad = address;
        bad[i] = bad[i] == 'q' ? 'p' : 'q';
        BOOST_CHECK_MESSAGE(!DecodePQAddress("dpq", bad, back), bad);
    }
    // a commitment of another length has no address, and no other length of data is one
    BOOST_CHECK(EncodePQAddress("dpq", Bytes(32, 1)).empty());
    BOOST_CHECK(EncodePQAddress("dpq", Bytes(34, 1)).empty());
    for (size_t n = 0; n <= 40; n++) {
        if (n == 33) continue;
        std::vector<uint8_t> values;
        BOOST_REQUIRE(bech32m::ConvertBits(values, Bytes(n, 2), 8, 5, true));
        BOOST_CHECK(!DecodePQAddress("dpq", bech32m::Encode("dpq", values), back));
    }
    // nonzero padding in the last character of the data
    std::vector<uint8_t> values;
    BOOST_REQUIRE(bech32m::ConvertBits(values, commit, 8, 5, true));
    values.back() |= 1;
    BOOST_CHECK(!DecodePQAddress("dpq", bech32m::Encode("dpq", values), back));

    // the script is made only for an algorithm the chain accepts
    CScript script;
    BOOST_CHECK(PQOutputScript(commit, false, false, script) && script == GetScriptForPQ(commit));
    commit[0] = PQ_ALG_FALCON512;
    BOOST_CHECK(!PQOutputScript(commit, false, true, script));
    BOOST_CHECK(PQOutputScript(commit, true, false, script));
    commit[0] = PQ_ALG_SHRINCS;
    BOOST_CHECK(!PQOutputScript(commit, true, false, script));
    BOOST_CHECK(PQOutputScript(commit, false, true, script));
    commit[0] = 0x06;
    BOOST_CHECK(!PQOutputScript(commit, true, true, script));
}

// Derivation is by the parent secret only, and each algorithm at a node has its own key
BOOST_AUTO_TEST_CASE(pq_hardened_derivation)
{
    const Bytes seed = ParseHex("000102030405060708090a0b0c0d0e0f");
    CPQExtKey master, a, b, c;
    BOOST_CHECK(!PQHDMaster(seed.data(), 15, master));
    BOOST_CHECK(!PQHDMaster(Bytes(65, 0).data(), 65, master));
    BOOST_REQUIRE(PQHDMaster(seed.data(), seed.size(), master));
    BOOST_CHECK_EQUAL(HexStr(master.key, master.key + 32), "30832e86b20223468f14e5802b0aa3cc5149246d6c92ffe74f274692f4254a16");
    BOOST_CHECK_EQUAL(HexStr(master.chaincode, master.chaincode + 32), "aee1af0621751dc8fbb24f20e67907a5ace92b42adcb0930ce2361715885b9a2");

    // a path is its steps one after another
    BOOST_REQUIRE(PQHDPath(master, "m/0'/3'", a));
    BOOST_REQUIRE(PQHDChild(master, 0, b));
    BOOST_REQUIRE(PQHDChild(b, 3, c));
    BOOST_CHECK(memcmp(a.key, c.key, 32) == 0 && memcmp(a.chaincode, c.chaincode, 32) == 0);
    BOOST_CHECK_EQUAL(HexStr(a.key, a.key + 32), "776c0ac31b9fa1e9476475ad8ae73bae683c9a7f988a4270f392990bb77c9ddb");
    BOOST_REQUIRE(PQHDPath(master, "m/0h/3h", c));
    BOOST_CHECK(memcmp(a.key, c.key, 32) == 0);
    BOOST_REQUIRE(PQHDPath(master, "m", c));
    BOOST_CHECK(memcmp(master.key, c.key, 32) == 0);
    BOOST_REQUIRE(PQHDPath(master, "m/2147483647'", c));
    BOOST_CHECK(!PQHDChild(master, 0x80000000U, c));

    // no step that is not hardened, and nothing else that is not a path
    static const char* const bad[] = {"", "m/", "m/0", "m/0'/1", "0'", "M/0'", "m//0'", "m/0''", "m/00'", "m/01'", "m/-1'",
                                      "m/2147483648'", "m/99999999999'", "m/0'/", "m/0' ", "m/a'", "m/0'1'"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        BOOST_CHECK_MESSAGE(!PQHDPath(master, bad[i], c), bad[i]);

    // the seed of a key depends on the node and on the algorithm
    unsigned char s1[PQ_KEYGEN_SEED_SIZE], s2[PQ_KEYGEN_SEED_SIZE], s3[PQ_KEYGEN_SEED_SIZE];
    PQHDKeySeed(a, PQ_ALG_MLDSA44, s1);
    PQHDKeySeed(a, PQ_ALG_MLDSA87, s2);
    PQHDKeySeed(b, PQ_ALG_MLDSA44, s3);
    BOOST_CHECK(memcmp(s1, s2, sizeof(s1)) != 0 && memcmp(s1, s3, sizeof(s1)) != 0);
    BOOST_CHECK(memcmp(s1, s2, 32) != 0);
    BOOST_CHECK_EQUAL(HexStr(s1, s1 + sizeof(s1)), "391549e0a79581e34b08fd800975fb0cfffe757897c37295a7e4bf0aed5bb1ea3968a1bb25bbcc95fa5c712e0613ed9f");

    // and the same seed gives the same key, of the algorithm's sizes
    static const struct { unsigned char alg; size_t pk, sk; } algs[] = {
        {PQ_ALG_FALCON512, 897, 1281}, {PQ_ALG_SPHINCS128S, 32, 64}, {PQ_ALG_MLDSA44, 1312, 2560},
        {PQ_ALG_SHRINCS, 48, 82}, {PQ_ALG_MLDSA87, 2592, 4896}};
    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        Bytes pk1, sk1, pk2, sk2;
        PQHDKeySeed(a, algs[i].alg, s1);
        BOOST_REQUIRE(PQKeyFromSeed(algs[i].alg, s1, pk1, sk1));
        BOOST_REQUIRE(PQKeyFromSeed(algs[i].alg, s1, pk2, sk2));
        BOOST_CHECK(pk1 == pk2 && sk1 == sk2);
        BOOST_CHECK_EQUAL(pk1.size(), algs[i].pk);
        BOOST_CHECK_EQUAL(sk1.size(), algs[i].sk);
        const Bytes commit = PQCommitment(algs[i].alg, pk1);
        BOOST_CHECK_EQUAL(commit.size(), 33U);
        BOOST_CHECK_EQUAL(commit[0], algs[i].alg);
        PQHDKeySeed(b, algs[i].alg, s2);
        BOOST_REQUIRE(PQKeyFromSeed(algs[i].alg, s2, pk2, sk2));
        BOOST_CHECK(pk1 != pk2);
    }
    Bytes pk, sk;
    BOOST_CHECK(!PQKeyFromSeed(0x06, s1, pk, sk));
}

BOOST_AUTO_TEST_SUITE_END()
