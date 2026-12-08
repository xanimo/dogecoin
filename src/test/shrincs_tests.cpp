// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/shrincs.h"
#include "data/shrincs.json.h"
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

struct Case {
    std::string label;
    bool fValid;
    Bytes pk, msg, ctx, sig;
};

std::vector<Case> ReadCases()
{
    UniValue tests = read_json(std::string(json_tests::shrincs, json_tests::shrincs + sizeof(json_tests::shrincs)));
    std::vector<Case> cases;
    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        if (test.size() != 6) continue; // comment
        Case c;
        c.label = test[0].get_str();
        c.fValid = test[1].get_bool();
        c.pk = ParseHex(test[2].get_str());
        c.msg = ParseHex(test[3].get_str());
        c.ctx = ParseHex(test[4].get_str());
        c.sig = ParseHex(test[5].get_str());
        cases.push_back(c);
    }
    return cases;
}

bool Verify(const Bytes& pk, const Bytes& msg, const Bytes& ctx, const Bytes& sig)
{
    return ShrincsVerify(pk.data(), pk.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size());
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincs_tests, BasicTestingSetup)

// Signatures made by the reference implementation of the draft, and changed ones it rejects
BOOST_AUTO_TEST_CASE(shrincs_reference_vectors)
{
    const std::vector<Case> cases = ReadCases();
    unsigned int nValid = 0, nStateless = 0, nDeep = 0;
    for (size_t i = 0; i < cases.size(); i++) {
        const Case& c = cases[i];
        BOOST_CHECK_MESSAGE(Verify(c.pk, c.msg, c.ctx, c.sig) == c.fValid, c.label);
        if (!c.fValid) continue;
        nValid++;
        nStateless += c.sig[0] == 255;
        // a leaf more than 64 levels down, where the index no longer covers the path
        nDeep += c.sig[0] < 255 - 64;
    }
    BOOST_CHECK_EQUAL(nValid, 21U);
    BOOST_CHECK_EQUAL(cases.size() - nValid, 74U);
    BOOST_CHECK_EQUAL(nStateless, 2U);
    BOOST_CHECK(nDeep >= 3);
}

// No bit of a signature, key, message or context is free, and no other length passes
BOOST_AUTO_TEST_CASE(shrincs_every_part_is_bound)
{
    const std::vector<Case> cases = ReadCases();
    for (size_t i = 0; i < cases.size(); i++) {
        const Case& c = cases[i];
        if (!c.fValid) continue;

        // every byte of the short ones, one in eleven of the long
        const size_t step = c.sig.size() > 700 ? 11 : 1;
        unsigned int nPassed = 0;
        for (size_t at = 0; at < c.sig.size(); at += step) {
            Bytes sig = c.sig;
            sig[at] ^= (unsigned char)(1 << (at % 8));
            nPassed += Verify(c.pk, c.msg, c.ctx, sig);
        }
        BOOST_CHECK_MESSAGE(nPassed == 0, c.label << ": " << nPassed << " changed signatures pass");

        for (size_t at = 0; at < c.pk.size(); at++) {
            Bytes pk = c.pk;
            pk[at] ^= 0x10;
            BOOST_CHECK_MESSAGE(!Verify(pk, c.msg, c.ctx, c.sig), c.label << ": key byte " << at);
        }

        // the first byte fixes the length, so no other first byte fits this one
        for (int indicator = 0; indicator < 256; indicator++) {
            if (indicator == c.sig[0]) continue;
            Bytes sig = c.sig;
            sig[0] = (unsigned char)indicator;
            BOOST_CHECK(!Verify(c.pk, c.msg, c.ctx, sig));
        }
        for (int delta = -17; delta <= 17; delta++) {
            if (delta == 0) continue;
            Bytes sig = c.sig;
            sig.resize(sig.size() + delta, 0);
            BOOST_CHECK(!Verify(c.pk, c.msg, c.ctx, sig));
        }

        Bytes msg = c.msg, ctx = c.ctx;
        msg.push_back(0);
        BOOST_CHECK(!Verify(c.pk, msg, c.ctx, c.sig));
        if (ctx.size() < 255) ctx.push_back(0); else ctx[0] ^= 1;
        BOOST_CHECK(!Verify(c.pk, c.msg, ctx, c.sig));
        // a context moved into the message is a different statement
        if (!c.ctx.empty()) {
            Bytes joined = c.ctx;
            joined.insert(joined.end(), c.msg.begin(), c.msg.end());
            BOOST_CHECK(!Verify(c.pk, joined, Bytes(), c.sig));
        }
        BOOST_CHECK(!Verify(c.pk, c.msg, Bytes(256, 0), c.sig));
    }
}

BOOST_AUTO_TEST_CASE(shrincs_signature_sizes)
{
    BOOST_CHECK_EQUAL(ShrincsSignatureSize(255), SHRINCS_STATELESS_SIG_BYTES);
    BOOST_CHECK_EQUAL(ShrincsSignatureSize(254), SHRINCS_STATEFUL_SIG_BYTES_MIN);
    BOOST_CHECK_EQUAL(ShrincsSignatureSize(0), SHRINCS_STATEFUL_SIG_BYTES_MAX);
    // a level deeper is 16 bytes more, and one more index byte at every eighth level down to the 64th
    for (int indicator = 254; indicator > 0; indicator--) {
        const int depth = 255 - indicator;
        const size_t grow = ShrincsSignatureSize((unsigned char)(indicator - 1)) - ShrincsSignatureSize((unsigned char)indicator);
        BOOST_CHECK_EQUAL(grow, (size_t)(depth % 8 == 0 && depth < 64 ? 17 : 16));
    }
    BOOST_CHECK(SHRINCS_STATEFUL_SIG_BYTES_MAX < SHRINCS_STATELESS_SIG_BYTES);

    const unsigned char pk[48] = {0}, one = 0;
    BOOST_CHECK(!ShrincsVerify(pk, 48, NULL, 0, NULL, 0, NULL, 0));
    BOOST_CHECK(!ShrincsVerify(pk, 48, NULL, 0, NULL, 0, &one, 1));
}

BOOST_AUTO_TEST_SUITE_END()
