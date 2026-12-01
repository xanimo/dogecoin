// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon.h"
#include "crypto/sha256.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"

#include <vector>

#include <boost/test/unit_test.hpp>

typedef std::vector<unsigned char> valtype;

namespace {

const unsigned int PQ_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKSIGPQ;
const CAmount AMOUNT = 0;

struct PQSpend {
    CFalcon512KeyPair key;
    CScript redeemScript;
    CScript scriptPubKey;
    CMutableTransaction tx;
    valtype sig; // padded signature and hash type

    PQSpend()
    {
        BOOST_REQUIRE(key.Generate());
        redeemScript = Redeem(PQ_ALG_FALCON512, key.GetPubKey());
        scriptPubKey = GetScriptForDestination(CScriptID(redeemScript));

        tx.nVersion = 1;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(uint256S("01"), 0);
        tx.vout.resize(1);
        tx.vout[0].nValue = 1 * COIN;
        tx.vout[0].scriptPubKey = CScript() << OP_1;

        sig = Sign();
    }

    static CScript Redeem(unsigned char alg, const valtype& pubkey)
    {
        valtype commit(33);
        commit[0] = alg;
        CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
        return CScript() << commit << OP_CHECKSIGPQVERIFY
                         << OP_2DROP << OP_2DROP << OP_DROP << OP_1;
    }

    valtype Sign() const
    {
        uint256 hash = SignatureHash(redeemScript, tx, 0, SIGHASH_ALL, AMOUNT, SIGVERSION_BASE);
        valtype s;
        do {
            BOOST_REQUIRE(key.Sign(hash.begin(), 32, s));
        } while (s.size() > PQ_FALCON512_SIG_SIZE);
        s.resize(PQ_FALCON512_SIG_SIZE, 0);
        s.push_back(SIGHASH_ALL);
        return s;
    }

    static CScript ScriptSig(const valtype& s, const valtype& pubkey, const CScript& redeem, size_t split = MAX_SCRIPT_ELEMENT_SIZE)
    {
        return CScript() << valtype(s.begin(), s.begin() + split)
                         << valtype(s.begin() + split, s.end())
                         << valtype(pubkey.begin(), pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                         << valtype(pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE, pubkey.end())
                         << valtype(redeem.begin(), redeem.end());
    }

    ScriptError Run(const CScript& scriptSig, unsigned int flags = PQ_FLAGS) const
    {
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        bool ok = VerifyScript(scriptSig, scriptPubKey, NULL, flags,
                               MutableTransactionSignatureChecker(&tx, 0, AMOUNT), &err);
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(checksigpq_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(valid_spend)
{
    PQSpend s;
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(bad_signature)
{
    PQSpend s;
    valtype sig = s.sig;
    sig[100] ^= 1;
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(sig, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_SIG);

    // signature by a different key over the same transaction
    CFalcon512KeyPair other;
    BOOST_REQUIRE(other.Generate());
    uint256 hash = SignatureHash(s.redeemScript, s.tx, 0, SIGHASH_ALL, AMOUNT, SIGVERSION_BASE);
    valtype forged;
    do {
        BOOST_REQUIRE(other.Sign(hash.begin(), 32, forged));
    } while (forged.size() > PQ_FALCON512_SIG_SIZE);
    forged.resize(PQ_FALCON512_SIG_SIZE, 0);
    forged.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(forged, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(wrong_key)
{
    PQSpend s;
    CFalcon512KeyPair other;
    BOOST_REQUIRE(other.Generate());
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, other.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_PUBKEY);
}

BOOST_AUTO_TEST_CASE(altered_transaction)
{
    PQSpend s;
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(one_encoding)
{
    PQSpend s;
    valtype pubkey = s.key.GetPubKey();

    // the same bytes pushed with a different split
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, s.redeemScript, MAX_SCRIPT_ELEMENT_SIZE - 1)), SCRIPT_ERR_PQ_ENCODING);

    // the unpadded encoding of a signature the bare verifier accepts
    uint256 hash = SignatureHash(s.redeemScript, s.tx, 0, SIGHASH_ALL, AMOUNT, SIGVERSION_BASE);
    valtype raw;
    do {
        BOOST_REQUIRE(s.key.Sign(hash.begin(), 32, raw));
    } while (raw.size() >= PQ_FALCON512_SIG_SIZE);
    BOOST_CHECK(CFalcon512Verify(pubkey, hash.begin(), 32, raw));
    valtype padded(raw);
    padded.resize(PQ_FALCON512_SIG_SIZE, 0);
    BOOST_CHECK(CFalcon512Verify(pubkey, hash.begin(), 32, padded));

    raw.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(raw, pubkey, s.redeemScript)), SCRIPT_ERR_PQ_ENCODING);

    // padding that is not zero
    padded.back() = 1;
    padded.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(padded, pubkey, s.redeemScript)), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(commitment)
{
    PQSpend s;
    valtype pubkey = s.key.GetPubKey();

    // unknown algorithm byte
    CScript redeem = PQSpend::Redeem(0x02, pubkey);
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem)), SCRIPT_ERR_PQ_COMMITMENT);

    // too few items under the commitment
    redeem = s.redeemScript;
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
    CScript shortSig = CScript() << valtype(1, 0) << valtype(1, 0) << valtype(1, 0)
                                 << valtype(redeem.begin(), redeem.end());
    BOOST_CHECK_EQUAL(s.Run(shortSig), SCRIPT_ERR_INVALID_STACK_OPERATION);
}

BOOST_AUTO_TEST_CASE(flag_off)
{
    PQSpend s;
    valtype sig = s.sig;
    sig[100] ^= 1;
    CScript scriptSig = PQSpend::ScriptSig(sig, s.key.GetPubKey(), s.redeemScript);

    // a NOP9 without the flag, whatever the signature
    BOOST_CHECK_EQUAL(s.Run(scriptSig, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(scriptSig, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS);
    // and the flag takes precedence over the discouragement
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript),
                            PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS),
                      SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(sigops)
{
    PQSpend s;
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);

    // counted once, and only where the opcode is enabled
    BOOST_CHECK_EQUAL(s.redeemScript.GetSigOpCount(true), 0U);
    BOOST_CHECK_EQUAL(s.redeemScript.GetSigOpCount(true, true), 1U);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig), 0U);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), 1U);

    CScript bare = CScript() << OP_CHECKSIGPQVERIFY << OP_CHECKSIG << OP_NOP10;
    BOOST_CHECK_EQUAL(bare.GetSigOpCount(false), 1U);
    BOOST_CHECK_EQUAL(bare.GetSigOpCount(false, true), 2U);
}

BOOST_AUTO_TEST_SUITE_END()
