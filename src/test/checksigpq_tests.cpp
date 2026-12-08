// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon.h"
#include "chainparams.h"
#include "consensus/validation.h"
#include "crypto/mldsa.h"
#include "crypto/sha256.h"
#include "crypto/shrincs.h"
#include "crypto/sphincs.h"
#include "data/shrincs_spend.json.h"
#include "consensus/consensus.h"
#include "key.h"
#include "policy/policy.h"
#include "pqrescue.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"
#include "txmempool.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation.h"

#include <univalue.h>

#include <limits>
#include <vector>

#include <boost/test/unit_test.hpp>

typedef std::vector<unsigned char> valtype;

extern UniValue read_json(const std::string& jsondata);

namespace {

const unsigned int PQ_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKSIGPQ | SCRIPT_VERIFY_CHECKSIGPQ_FALCON;
const CAmount AMOUNT = 0;

struct PQSpend {
    CFalcon512KeyPair key;
    CScript redeemScript;
    CScript scriptPubKey;
    CMutableTransaction tx;
    CAmount amount = AMOUNT; // of the output tx spends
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

    valtype Sign(int nHashType = SIGHASH_ALL) const
    {
        uint256 hash = SignatureHash(redeemScript, tx, 0, nHashType, amount, SIGVERSION_WITNESS_V0);
        const valtype msg = PQFalconMessage(hash);
        valtype s;
        do {
            BOOST_REQUIRE(key.Sign(msg.data(), msg.size(), s));
        } while (s.size() > PQ_FALCON512_SIG_SIZE);
        s.resize(PQ_FALCON512_SIG_SIZE, 0);
        s.push_back((unsigned char)nHashType);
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
                               MutableTransactionSignatureChecker(&tx, 0, amount), &err);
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

BOOST_AUTO_TEST_CASE(signature_commits_to_the_amount)
{
    PQSpend s;
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);

    // the same signature on the same transaction, spending an output of another amount
    s.amount += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(falcon_only_where_accepted)
{
    PQSpend s;
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);

    // where it is not accepted the commitment is an unknown one: it passes, signed or not, and policy refuses it
    const unsigned int NO_FALCON = PQ_FLAGS & ~SCRIPT_VERIFY_CHECKSIGPQ_FALCON;
    BOOST_CHECK_EQUAL(s.Run(scriptSig, NO_FALCON), SCRIPT_ERR_OK);
    valtype bad = s.sig;
    bad[100] ^= 1;
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(bad, s.key.GetPubKey(), s.redeemScript), NO_FALCON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(scriptSig, NO_FALCON | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ);
    BOOST_CHECK_EQUAL(s.Run(scriptSig, PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_OK);
    BOOST_CHECK(STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ);
    BOOST_CHECK(!(MANDATORY_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ));

    // regtest accepts it, and no other chain does
    BOOST_CHECK(Params(CBaseChainParams::REGTEST).GetConsensus(0).fCheckSigPQFalcon);
    BOOST_CHECK(!Params(CBaseChainParams::MAIN).GetConsensus(0).fCheckSigPQFalcon);
    BOOST_CHECK(!Params(CBaseChainParams::TESTNET).GetConsensus(0).fCheckSigPQFalcon);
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
    uint256 hash = SignatureHash(s.redeemScript, s.tx, 0, SIGHASH_ALL, AMOUNT, SIGVERSION_WITNESS_V0);
    const valtype msg = PQFalconMessage(hash);
    valtype forged;
    do {
        BOOST_REQUIRE(other.Sign(msg.data(), msg.size(), forged));
    } while (forged.size() > PQ_FALCON512_SIG_SIZE);
    forged.resize(PQ_FALCON512_SIG_SIZE, 0);
    forged.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(forged, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_SIG);

    // signature by the right key over the digest alone, without the context string
    valtype bare;
    do {
        BOOST_REQUIRE(s.key.Sign(hash.begin(), 32, bare));
    } while (bare.size() > PQ_FALCON512_SIG_SIZE);
    bare.resize(PQ_FALCON512_SIG_SIZE, 0);
    bare.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(bare, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(hash_type)
{
    // each signature is made over the digest for its own hash-type byte
    PQSpend s;
    for (int nHashType = 0; nHashType < 256; nHashType++) {
        const int nBase = nHashType & ~SIGHASH_ANYONECANPAY;
        const bool fDefined = nBase >= SIGHASH_ALL && nBase <= SIGHASH_SINGLE;
        if (!fDefined && nHashType != 0x00 && nHashType != 0x04 && nHashType != 0x41 && nHashType != 0x80 && nHashType != 0xff)
            continue;
        const CScript scriptSig = PQSpend::ScriptSig(s.Sign(nHashType), s.key.GetPubKey(), s.redeemScript);
        BOOST_CHECK_EQUAL(s.Run(scriptSig), fDefined ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_SIG);
    }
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
    uint256 hash = SignatureHash(s.redeemScript, s.tx, 0, SIGHASH_ALL, AMOUNT, SIGVERSION_WITNESS_V0);
    const valtype msg = PQFalconMessage(hash);
    valtype raw;
    do {
        BOOST_REQUIRE(s.key.Sign(msg.data(), msg.size(), raw));
    } while (raw.size() >= PQ_FALCON512_SIG_SIZE);
    BOOST_CHECK(CFalcon512Verify(pubkey, msg.data(), msg.size(), raw));
    valtype padded(raw);
    padded.resize(PQ_FALCON512_SIG_SIZE, 0);
    BOOST_CHECK(CFalcon512Verify(pubkey, msg.data(), msg.size(), padded));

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

    // unknown algorithm bytes pass and are refused by policy
    for (unsigned char alg : {0x00, 0x05, 0xff}) {
        CScript redeem = PQSpend::Redeem(alg, pubkey);
        s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem)), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem), PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ),
                          SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ);
        BOOST_CHECK(GetScriptForPQ(valtype(redeem.begin() + 1, redeem.begin() + 34)).empty());
    }
    CScript redeem;

    // a commitment of another size is unknown too, and an empty one fails
    redeem = CScript() << valtype(32, 1) << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_DROP << OP_1;
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem)), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem), PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ);
    redeem = CScript() << OP_0 << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_DROP << OP_1;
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

    // once for Falcon-512, and only where the opcode is enabled
    BOOST_CHECK_EQUAL(s.redeemScript.GetSigOpCount(true), 0U);
    BOOST_CHECK_EQUAL(s.redeemScript.GetSigOpCount(true, true), 1U);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig), 0U);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), 1U);

    // as SLH-DSA unless a Falcon-512 commitment is pushed just before it
    CScript bare = CScript() << OP_CHECKSIGPQVERIFY << OP_CHECKSIG << OP_NOP10;
    BOOST_CHECK_EQUAL(bare.GetSigOpCount(false), 1U);
    BOOST_CHECK_EQUAL(bare.GetSigOpCount(false, true), 1 + PQ_SPHINCS128S_SIGOPS);
    const valtype commit(s.redeemScript.begin() + 1, s.redeemScript.begin() + 34);
    BOOST_CHECK_EQUAL((CScript() << commit << OP_CHECKSIGPQVERIFY << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), 1 + PQ_SPHINCS128S_SIGOPS);
    BOOST_CHECK_EQUAL((CScript() << commit << OP_NOP << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_SPHINCS128S_SIGOPS);

    // as ML-DSA-44 after an ML-DSA-44 commitment, and as SLH-DSA after an unknown one
    valtype mldsa(commit);
    mldsa[0] = PQ_ALG_MLDSA44;
    BOOST_CHECK_EQUAL((CScript() << mldsa << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_MLDSA44_SIGOPS);
    BOOST_CHECK_EQUAL((CScript() << mldsa << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, false), 0U);
    valtype unknown(commit);
    unknown[0] = 0x05;
    BOOST_CHECK_EQUAL((CScript() << unknown << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_SPHINCS128S_SIGOPS);
}

BOOST_AUTO_TEST_CASE(sphincs)
{
    PQSpend s; // for the transaction only
    CSphincsKeyPair key;
    BOOST_REQUIRE(key.Generate());
    valtype pubkey = key.GetPubKey();
    CScript redeem = PQSpend::Redeem(PQ_ALG_SPHINCS128S, pubkey);
    // sixteen signature pushes, the key and the commitment to clear
    redeem = CScript(redeem.begin(), redeem.begin() + 35);
    for (int i = 0; i < 9; i++) redeem << OP_2DROP;
    redeem << OP_1;
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));

    uint256 hash = SignatureHash(redeem, s.tx, 0, SIGHASH_ALL, AMOUNT, SIGVERSION_WITNESS_V0);
    valtype sig;
    BOOST_REQUIRE(key.Sign(hash.begin(), 32, sig, (const unsigned char*)PQ_SIG_CONTEXT.data(), PQ_SIG_CONTEXT.size()));
    BOOST_REQUIRE_EQUAL(sig.size(), PQ_SPHINCS128S_SIG_SIZE);
    sig.push_back(SIGHASH_ALL);

    struct Build {
        static CScript ScriptSig(const valtype& sig, const valtype& pubkey, const CScript& redeem, size_t first = MAX_SCRIPT_ELEMENT_SIZE)
        {
            CScript scriptSig;
            size_t pos = 0;
            for (size_t n = first; pos < sig.size(); n = MAX_SCRIPT_ELEMENT_SIZE) {
                n = std::min(n, sig.size() - pos);
                scriptSig << valtype(sig.begin() + pos, sig.begin() + pos + n);
                pos += n;
            }
            return scriptSig << pubkey << valtype(redeem.begin(), redeem.end());
        }
    };

    CScript scriptSig = Build::ScriptSig(sig, pubkey, redeem);
    BOOST_CHECK(scriptSig.size() <= MAX_SCRIPT_SIZE);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
    // and where Falcon-512 is not accepted
    BOOST_CHECK_EQUAL(s.Run(scriptSig, PQ_FLAGS & ~SCRIPT_VERIFY_CHECKSIGPQ_FALCON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), PQ_SPHINCS128S_SIGOPS);

    valtype bad = sig;
    bad[4000] ^= 1;
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);

    // signed with the empty context string
    BOOST_REQUIRE(key.Sign(hash.begin(), 32, bad));
    bad.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);

    // the same bytes with the first push one short
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(sig, pubkey, redeem, MAX_SCRIPT_ELEMENT_SIZE - 1)), SCRIPT_ERR_PQ_ENCODING);

    CSphincsKeyPair other;
    BOOST_REQUIRE(other.Generate());
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(sig, other.GetPubKey(), redeem)), SCRIPT_ERR_PQ_PUBKEY);

    CScript scriptSigGood = Build::ScriptSig(sig, pubkey, redeem);
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSigGood), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(mldsa)
{
    PQSpend s; // for the transaction only
    CMLDSA44KeyPair key;
    BOOST_REQUIRE(key.Generate());
    valtype pubkey = key.GetPubKey();
    valtype commit(33);
    commit[0] = PQ_ALG_MLDSA44;
    CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
    // five signature pushes, three key pushes and the commitment to clear
    CScript redeem = GetScriptForPQ(commit);
    BOOST_CHECK(redeem == (CScript() << commit << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_DROP << OP_1));
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));

    uint256 hash = SignatureHash(redeem, s.tx, 0, SIGHASH_ALL, AMOUNT, SIGVERSION_WITNESS_V0);
    valtype sig;
    BOOST_REQUIRE(key.Sign(hash.begin(), 32, sig, (const unsigned char*)PQ_SIG_CONTEXT.data(), PQ_SIG_CONTEXT.size()));
    BOOST_REQUIRE_EQUAL(sig.size(), PQ_MLDSA44_SIG_SIZE);
    sig.push_back(SIGHASH_ALL);

    struct Build {
        static void Push(CScript& script, const valtype& data, size_t first)
        {
            for (size_t pos = 0, n = first; pos < data.size(); pos += n, n = MAX_SCRIPT_ELEMENT_SIZE) {
                n = std::min(n, data.size() - pos);
                script << valtype(data.begin() + pos, data.begin() + pos + n);
            }
        }
        static CScript ScriptSig(const valtype& sig, const valtype& pubkey, const CScript& redeem, size_t first = MAX_SCRIPT_ELEMENT_SIZE)
        {
            CScript scriptSig;
            Push(scriptSig, sig, first);
            Push(scriptSig, pubkey, MAX_SCRIPT_ELEMENT_SIZE);
            return scriptSig << valtype(redeem.begin(), redeem.end());
        }
    };

    CScript scriptSig = Build::ScriptSig(sig, pubkey, redeem);
    BOOST_CHECK(IsPQSpend(scriptSig));
    BOOST_CHECK(IsPQSpend(scriptSig, false));
    BOOST_CHECK(scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
    // and where Falcon-512 is not accepted
    BOOST_CHECK_EQUAL(s.Run(scriptSig, PQ_FLAGS & ~SCRIPT_VERIFY_CHECKSIGPQ_FALCON), SCRIPT_ERR_OK);
    // a NOP9 where the opcode is not enabled
    BOOST_CHECK_EQUAL(s.Run(scriptSig, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), PQ_MLDSA44_SIGOPS);

    valtype bad = sig;
    bad[1000] ^= 1;
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);
    bad = sig;
    bad.back() = SIGHASH_NONE;
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);

    // signed with the empty context string
    BOOST_REQUIRE(key.Sign(hash.begin(), 32, bad));
    bad.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);

    // the same bytes with the first push one short
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(sig, pubkey, redeem, MAX_SCRIPT_ELEMENT_SIZE - 1)), SCRIPT_ERR_PQ_ENCODING);

    CMLDSA44KeyPair other;
    BOOST_REQUIRE(other.Generate());
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(sig, other.GetPubKey(), redeem)), SCRIPT_ERR_PQ_PUBKEY);

    // the signature commits to the outputs and to the amount
    CMutableTransaction tx(s.tx);
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
    s.tx = tx;
    s.amount += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(two_checks)
{
    // one redeem script that needs an SLH-DSA signature and a second scheme's
    PQSpend s; // for the transaction and its Falcon-512 key
    CSphincsKeyPair slh;
    CMLDSA44KeyPair mldsa;
    BOOST_REQUIRE(slh.Generate() && mldsa.Generate());

    struct Build {
        static valtype Commit(unsigned char alg, const valtype& pubkey)
        {
            valtype commit(33);
            commit[0] = alg;
            CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
            return commit;
        }
        static size_t Items(size_t n) { return (n + MAX_SCRIPT_ELEMENT_SIZE - 1) / MAX_SCRIPT_ELEMENT_SIZE; }
        static void Push(CScript& script, const valtype& data)
        {
            for (size_t pos = 0; pos < data.size(); pos += MAX_SCRIPT_ELEMENT_SIZE)
                script << valtype(data.begin() + pos, data.begin() + std::min(data.size(), pos + MAX_SCRIPT_ELEMENT_SIZE));
        }
        static void Check(CScript& script, unsigned char alg, const valtype& pubkey, size_t nSigSize)
        {
            script << Commit(alg, pubkey) << OP_CHECKSIGPQVERIFY;
            size_t nItems = 1 + Items(pubkey.size()) + Items(nSigSize + 1);
            for (; nItems >= 2; nItems -= 2)
                script << OP_2DROP;
            if (nItems)
                script << OP_DROP;
        }
    };

    const unsigned char* ctx = (const unsigned char*)PQ_SIG_CONTEXT.data();
    for (unsigned char alg : {PQ_ALG_FALCON512, PQ_ALG_MLDSA44}) {
        const bool fFalcon = alg == PQ_ALG_FALCON512;
        const valtype second = fFalcon ? s.key.GetPubKey() : mldsa.GetPubKey();
        CScript redeem;
        Build::Check(redeem, alg, second, fFalcon ? PQ_FALCON512_SIG_SIZE : PQ_MLDSA44_SIG_SIZE);
        Build::Check(redeem, PQ_ALG_SPHINCS128S, slh.GetPubKey(), PQ_SPHINCS128S_SIG_SIZE);
        redeem << OP_1;
        s.redeemScript = redeem;
        s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));

        const uint256 hash = SignatureHash(redeem, s.tx, 0, SIGHASH_ALL, AMOUNT, SIGVERSION_WITNESS_V0);
        valtype sigSlh, sigSecond;
        BOOST_REQUIRE(slh.Sign(hash.begin(), 32, sigSlh, ctx, PQ_SIG_CONTEXT.size()));
        sigSlh.push_back(SIGHASH_ALL);
        if (fFalcon) {
            sigSecond = s.Sign();
        } else {
            BOOST_REQUIRE(mldsa.Sign(hash.begin(), 32, sigSecond, ctx, PQ_SIG_CONTEXT.size()));
            sigSecond.push_back(SIGHASH_ALL);
        }

        auto ScriptSig = [&](const valtype& sig1, const valtype& sig2) {
            CScript scriptSig;
            Build::Push(scriptSig, sig1);
            Build::Push(scriptSig, slh.GetPubKey());
            Build::Push(scriptSig, sig2);
            Build::Push(scriptSig, second);
            return scriptSig << valtype(redeem.begin(), redeem.end());
        };
        const CScript scriptSig = ScriptSig(sigSlh, sigSecond);

        if (fFalcon) {
            // both signatures fit in one scriptSig, and each is needed
            BOOST_CHECK_EQUAL(scriptSig.size(), 9596U);
            BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
            valtype bad = sigSlh;
            bad[100] ^= 1;
            BOOST_CHECK_EQUAL(s.Run(ScriptSig(bad, sigSecond)), SCRIPT_ERR_PQ_SIG);
            bad = sigSecond;
            bad[100] ^= 1;
            BOOST_CHECK_EQUAL(s.Run(ScriptSig(sigSlh, bad)), SCRIPT_ERR_PQ_SIG);
        } else {
            // SLH-DSA with ML-DSA is over the script size limit
            BOOST_CHECK_EQUAL(scriptSig.size(), 11780U);
            BOOST_CHECK(scriptSig.size() > MAX_SCRIPT_SIZE);
            BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_SCRIPT_SIZE);
        }
    }
}

BOOST_AUTO_TEST_CASE(standardness)
{
    PQSpend s;
    s.tx.vout[0].scriptPubKey = GetScriptForDestination(CKeyID(uint160()));
    s.tx.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK(IsPQSpend(s.tx.vin[0].scriptSig));
    // and is not one for the rescue rule where Falcon-512 is not accepted
    BOOST_CHECK(!IsPQSpend(s.tx.vin[0].scriptSig, false));

    // a Falcon spend is under the existing scriptSig limit either way
    std::string reason;
    BOOST_CHECK(s.tx.vin[0].scriptSig.size() <= 1650);
    BOOST_CHECK(IsStandardTx(s.tx, reason, false, false));
    BOOST_CHECK(IsStandardTx(s.tx, reason, false, true));

    // the allowance is for this redeem script only
    CMutableTransaction other(s.tx);
    other.vin[0].scriptSig = CScript() << valtype(520, 0) << valtype(520, 0) << valtype(520, 0) << valtype(520, 0);
    BOOST_CHECK(!IsPQSpend(other.vin[0].scriptSig));
    BOOST_CHECK(!IsStandardTx(other, reason, false, true));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");

    // the redeem script matches the template whole, not by its opening bytes
    BOOST_CHECK(s.redeemScript == GetScriptForPQ(valtype(s.redeemScript.begin() + 1, s.redeemScript.begin() + 34)));
    CScript extended = CScript(s.redeemScript) << OP_NOP;
    other.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), extended);
    BOOST_CHECK(!IsPQSpend(other.vin[0].scriptSig));
    CScript shorter(s.redeemScript.begin(), s.redeemScript.end() - 1);
    other.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), shorter);
    BOOST_CHECK(!IsPQSpend(other.vin[0].scriptSig));

    // an SLH-DSA spend fits where the opcode is enabled, and one more push does not
    valtype commit(33, 0);
    commit[0] = PQ_ALG_SPHINCS128S;
    CScript redeem = CScript() << commit << OP_CHECKSIGPQVERIFY;
    for (int i = 0; i < 9; i++) redeem << OP_2DROP;
    redeem << OP_1;
    CScript scriptSig;
    for (int i = 0; i < 15; i++) scriptSig << valtype(520, 0);
    scriptSig << valtype(57, 0) << valtype(32, 0);
    CScript longer = CScript() << valtype(520, 0);
    longer += scriptSig;
    scriptSig << valtype(redeem.begin(), redeem.end());
    longer << valtype(redeem.begin(), redeem.end());
    other.vin[0].scriptSig = scriptSig;
    BOOST_CHECK(scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
    BOOST_CHECK(!IsStandardTx(other, reason, false, false));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    BOOST_CHECK(IsStandardTx(other, reason, false, true));
    other.vin[0].scriptSig = longer;
    BOOST_CHECK(!IsStandardTx(other, reason, false, true));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
}

namespace {

const unsigned int SHRINCS_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKSIGPQ | SCRIPT_VERIFY_CHECKSIGPQ_SHRINCS;
const size_t SHRINCS_SIG_ITEMS = 12;

/** A spend of the PQSpend transaction signed by the reference code of the draft, which the tree has no signer for. */
struct ShrincsSpend : PQSpend {
    std::string label;
    valtype pubkey;
    valtype shrincsSig; // with the hash type

    explicit ShrincsSpend(const UniValue& row)
    {
        label = row[0].get_str();
        pubkey = ParseHex(row[2].get_str());
        shrincsSig = ParseHex(row[3].get_str());
        shrincsSig.push_back((unsigned char)row[1].get_int());
        valtype commit(33);
        commit[0] = PQ_ALG_SHRINCS;
        CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
        redeemScript = GetScriptForPQ(commit);
        scriptPubKey = GetScriptForDestination(CScriptID(redeemScript));
        amount = 5 * COIN;
    }

    /** The signature in full pushes and a remainder, then empty pushes up to twelve. */
    static std::vector<valtype> Items(const valtype& s)
    {
        std::vector<valtype> items;
        for (size_t pos = 0; pos < s.size(); pos += MAX_SCRIPT_ELEMENT_SIZE)
            items.push_back(valtype(s.begin() + pos, s.begin() + std::min(s.size(), pos + MAX_SCRIPT_ELEMENT_SIZE)));
        items.resize(std::max(items.size(), SHRINCS_SIG_ITEMS));
        return items;
    }

    CScript ScriptSig(const std::vector<valtype>& items, const valtype& key) const
    {
        CScript scriptSig;
        for (size_t i = 0; i < items.size(); i++)
            scriptSig << items[i];
        return scriptSig << key << valtype(redeemScript.begin(), redeemScript.end());
    }

    CScript ScriptSig(const valtype& s) const { return ScriptSig(Items(s), pubkey); }
};

std::vector<UniValue> ShrincsRows()
{
    UniValue rows = read_json(std::string(json_tests::shrincs_spend, json_tests::shrincs_spend + sizeof(json_tests::shrincs_spend)));
    std::vector<UniValue> out;
    for (unsigned int i = 0; i < rows.size(); i++)
        if (rows[i].size() == 4) out.push_back(rows[i]);
    return out;
}

} // namespace

BOOST_AUTO_TEST_CASE(shrincs)
{
    const std::vector<UniValue> rows = ShrincsRows();
    BOOST_REQUIRE_EQUAL(rows.size(), 4U);
    std::set<size_t> sizes;
    for (size_t r = 0; r < rows.size(); r++) {
        const ShrincsSpend s(rows[r]);
        sizes.insert(s.shrincsSig.size());
        const valtype commit(s.redeemScript.begin() + 1, s.redeemScript.begin() + 34);
        // twelve signature pushes, the key and the commitment to clear
        BOOST_CHECK(s.redeemScript == (CScript() << commit << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP
                                                 << OP_2DROP << OP_2DROP << OP_2DROP << OP_1));

        const CScript scriptSig = s.ScriptSig(s.shrincsSig);
        BOOST_CHECK_MESSAGE(s.Run(scriptSig, SHRINCS_FLAGS) == SCRIPT_ERR_OK, s.label);
        BOOST_CHECK_EQUAL(s.Run(scriptSig, SHRINCS_FLAGS | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_CLEANSTACK | SCRIPT_VERIFY_SIGPUSHONLY | SCRIPT_VERIFY_MINIMALDATA | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_OK);
        BOOST_CHECK(IsPQSpend(scriptSig));
        BOOST_CHECK(IsPQSpend(scriptSig, false));
        BOOST_CHECK(!IsPQSpend(scriptSig, true, false));
        BOOST_CHECK(scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
        BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), PQ_SHRINCS_SIGOPS);
        BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, false), 0U);
        BOOST_CHECK(PQ_SHRINCS_SIGOPS != PQ_SPHINCS128S_SIGOPS);
        // the signature is over the digest under the context, and the hash type is not part of it
        const uint256 hash = SignatureHash(s.redeemScript, s.tx, 0, s.shrincsSig.back(), s.amount, SIGVERSION_WITNESS_V0);
        BOOST_CHECK(ShrincsVerify(s.pubkey.data(), s.pubkey.size(), hash.begin(), 32, (const unsigned char*)PQ_SIG_CONTEXT.data(), PQ_SIG_CONTEXT.size(),
                                  s.shrincsSig.data(), s.shrincsSig.size() - 1));
        BOOST_CHECK(!ShrincsVerify(s.pubkey.data(), s.pubkey.size(), hash.begin(), 32, NULL, 0, s.shrincsSig.data(), s.shrincsSig.size() - 1));

        // what was signed: the amount, the hash type and the transaction
        ShrincsSpend other(rows[r]);
        other.amount += 1;
        BOOST_CHECK_EQUAL(other.Run(scriptSig, SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);
        other.amount -= 1;
        other.tx.nLockTime = 1;
        BOOST_CHECK_EQUAL(other.Run(scriptSig, SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);
        valtype bad = s.shrincsSig;
        bad.back() ^= SIGHASH_ALL ^ SIGHASH_NONE;
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);
        bad.back() = 0;
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);

        // a changed bit anywhere past the first byte is a bad signature
        for (size_t at = 1; at + 1 < s.shrincsSig.size(); at += s.shrincsSig.size() / 37) {
            bad = s.shrincsSig;
            bad[at] ^= 0x20;
            BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);
        }
        // and in the first byte a different length, which the pushes do not have
        for (int indicator = 0; indicator < 256; indicator++) {
            if (indicator == s.shrincsSig[0]) continue;
            bad = s.shrincsSig;
            bad[0] = (unsigned char)indicator;
            BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);
        }

        // the pushes are fixed: no byte moves between them, and the spare ones stay empty
        const std::vector<valtype> items = ShrincsSpend::Items(s.shrincsSig);
        BOOST_REQUIRE_EQUAL(items.size(), SHRINCS_SIG_ITEMS);
        std::vector<valtype> moved = items;
        const size_t used = (s.shrincsSig.size() + MAX_SCRIPT_ELEMENT_SIZE - 1) / MAX_SCRIPT_ELEMENT_SIZE;
        moved[used - 1].push_back(moved[0].back());
        moved[0].pop_back();
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(moved, s.pubkey), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);
        for (size_t i = used; i < SHRINCS_SIG_ITEMS; i++) {
            std::vector<valtype> padded = items;
            padded[i] = valtype(1, 0);
            BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(padded, s.pubkey), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);
        }
        if (used < SHRINCS_SIG_ITEMS) {
            // an empty push in front in place of one behind
            std::vector<valtype> shifted(items.begin(), items.end() - 1);
            shifted.insert(shifted.begin(), valtype());
            BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(shifted, s.pubkey), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);
        }
        std::vector<valtype> fewer(items.begin() + 1, items.end());
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(fewer, s.pubkey), SHRINCS_FLAGS), SCRIPT_ERR_INVALID_STACK_OPERATION);
        std::vector<valtype> trimmed(items.begin(), items.end() - 1);
        BOOST_CHECK(s.Run(s.ScriptSig(trimmed, s.pubkey), SHRINCS_FLAGS) != SCRIPT_ERR_OK);

        // another key than the committed one
        valtype key = s.pubkey;
        key[20] ^= 1;
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(items, key), SHRINCS_FLAGS), SCRIPT_ERR_PQ_PUBKEY);
        key = s.pubkey;
        key.push_back(0);
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(items, key), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);

        // where it is not accepted the commitment is an unknown one: it passes unsigned and policy refuses it
        const unsigned int NO_SHRINCS = SHRINCS_FLAGS & ~SCRIPT_VERIFY_CHECKSIGPQ_SHRINCS;
        bad = s.shrincsSig;
        bad[40] ^= 1;
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), NO_SHRINCS), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), NO_SHRINCS | SCRIPT_VERIFY_CHECKSIGPQ_FALCON), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(scriptSig, NO_SHRINCS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ);
        // a NOP9 where the opcode is not enabled
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
    }
    // both ends of the stateful range's pushes, and the stateless one
    BOOST_CHECK(sizes.count(549) && sizes.count(5778) && sizes.size() == 4);
    BOOST_CHECK_EQUAL((PQ_SHRINCS_SIG_SIZE_MAX + 1 + MAX_SCRIPT_ELEMENT_SIZE - 1) / MAX_SCRIPT_ELEMENT_SIZE, SHRINCS_SIG_ITEMS);
    BOOST_CHECK_EQUAL(PQ_SHRINCS_SIG_SIZE_MAX, SHRINCS_STATELESS_SIG_BYTES);
    BOOST_CHECK_EQUAL(PQ_SHRINCS_PUBKEY_SIZE, SHRINCS_PUBLICKEY_BYTES);

    // regtest accepts it, and no other chain does
    BOOST_CHECK(Params(CBaseChainParams::REGTEST).GetConsensus(0).fCheckSigPQShrincs);
    BOOST_CHECK(!Params(CBaseChainParams::MAIN).GetConsensus(0).fCheckSigPQShrincs);
    BOOST_CHECK(!Params(CBaseChainParams::TESTNET).GetConsensus(0).fCheckSigPQShrincs);
}


BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(checksigpq_chain_tests)

static bool ToMemPool(const CMutableTransaction& tx)
{
    LOCK(cs_main);
    CValidationState state;
    return AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, NULL, NULL, true, 0);
}

BOOST_FIXTURE_TEST_CASE(mined_spend, TestChain240Setup)
{
    BOOST_REQUIRE(Params().GetConsensus(chainActive.Height()).fCheckSigPQ);
    const bool fRequireStandardWas = fRequireStandard;
    fRequireStandard = false; // the scriptSig is over the standard size

    CScript scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    PQSpend s;

    // lock a mature coinbase to the Falcon key
    CMutableTransaction fund;
    fund.nVersion = 1;
    fund.vin.resize(1);
    fund.vin[0].prevout = COutPoint(coinbaseTxns[0].GetHash(), 0);
    fund.vout.resize(1);
    fund.vout[0].nValue = coinbaseTxns[0].vout[0].nValue - COIN;
    fund.vout[0].scriptPubKey = s.scriptPubKey;
    {
        valtype vchSig;
        uint256 hash = SignatureHash(scriptCoinbase, fund, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        fund.vin[0].scriptSig << vchSig;
    }
    CBlock block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, fund), scriptCoinbase);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());

    s.tx.vin[0].prevout = COutPoint(fund.GetHash(), 0);
    s.tx.vout[0].nValue = fund.vout[0].nValue - COIN;
    s.tx.vout[0].scriptPubKey = scriptCoinbase;
    s.amount = fund.vout[0].nValue;
    s.sig = s.Sign();

    // a spend whose signature does not verify
    CMutableTransaction bad(s.tx);
    valtype sig = s.sig;
    sig[100] ^= 1;
    bad.vin[0].scriptSig = PQSpend::ScriptSig(sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK(!ToMemPool(bad));
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, bad), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() != block.GetHash());

    // a spend with no signature at all, which a NOP9 would let through
    CMutableTransaction unsignedSpend(s.tx);
    unsignedSpend.vin[0].scriptSig = CScript() << valtype(1, 0) << valtype(1, 0) << valtype(1, 0) << valtype(1, 0)
                                               << valtype(s.redeemScript.begin(), s.redeemScript.end());
    BOOST_CHECK(!ToMemPool(unsignedSpend));
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, unsignedSpend), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() != block.GetHash());

    // the signed spend
    CMutableTransaction good(s.tx);
    good.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK(ToMemPool(good));
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, good), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK_EQUAL(mempool.size(), 0U);

    fRequireStandard = fRequireStandardWas;
}

BOOST_FIXTURE_TEST_CASE(block_sigop_limit, TestChain240Setup)
{
    CScript scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    const unsigned int nLimit = MAX_BLOCK_SIGOPS_COST / WITNESS_SCALE_FACTOR;

    // one output of n sigops, the opcode at the SLH-DSA weight and OP_CHECKSIG for the rest, in a
    // block whose coinbase has one sigop: nLimit is one over, and nLimit - 1 is at the limit
    const unsigned int nPQ = (nLimit - 1) / PQ_SPHINCS128S_SIGOPS;
    for (int i = 0; i < 2; i++) {
        const unsigned int n = nLimit - i;
        CMutableTransaction tx;
        tx.nVersion = 1;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(coinbaseTxns[i].GetHash(), 0);
        tx.vout.resize(1);
        tx.vout[0].nValue = coinbaseTxns[i].vout[0].nValue - COIN;
        valtype ops(nPQ, (unsigned char)OP_CHECKSIGPQVERIFY);
        ops.insert(ops.end(), n - nPQ * PQ_SPHINCS128S_SIGOPS, (unsigned char)OP_CHECKSIG);
        tx.vout[0].scriptPubKey = CScript(ops.begin(), ops.end());
        BOOST_CHECK_EQUAL(tx.vout[0].scriptPubKey.GetSigOpCount(false), n - nPQ * PQ_SPHINCS128S_SIGOPS);
        BOOST_CHECK_EQUAL(tx.vout[0].scriptPubKey.GetSigOpCount(false, true), n);

        valtype vchSig;
        uint256 hash = SignatureHash(scriptCoinbase, tx, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        tx.vin[0].scriptSig << vchSig;

        CBlock block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, tx), scriptCoinbase);
        BOOST_CHECK_EQUAL(chainActive.Tip()->GetBlockHash() == block.GetHash(), i == 1);
    }
}

BOOST_AUTO_TEST_CASE(bare_output_counted_when_spent)
{
    // a bare output of SLH-DSA checks, which a block before activation counted as nothing
    CScript scriptPubKey;
    for (int i = 0; i < 3; i++)
        scriptPubKey << valtype(33, PQ_ALG_SPHINCS128S) << OP_CHECKSIGPQVERIFY;
    scriptPubKey << OP_TRUE;
    CMutableTransaction create;
    create.nVersion = 1;
    create.vin.resize(1);
    create.vout.assign(1, CTxOut(1, scriptPubKey));
    CMutableTransaction spend;
    spend.nVersion = 1;
    spend.vin.assign(1, CTxIn(COutPoint(create.GetHash(), 0)));
    spend.vout.assign(1, CTxOut(1, CScript() << OP_TRUE));

    CCoinsView dummy;
    CCoinsViewCache coins(&dummy);
    coins.ModifyCoins(create.GetHash())->FromTx(create, 0);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, SCRIPT_VERIFY_P2SH), 0);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, PQ_FLAGS),
                      3 * PQ_SPHINCS128S_SIGOPS * WITNESS_SCALE_FACTOR);

    // a pay-to-script-hash output is counted from its redeem script, not twice
    PQSpend s;
    coins.ModifyCoins(create.GetHash())->vout[0].scriptPubKey = s.scriptPubKey;
    spend.vin[0].scriptSig = CScript() << valtype(s.redeemScript.begin(), s.redeemScript.end());
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, PQ_FLAGS), WITNESS_SCALE_FACTOR);
}

BOOST_FIXTURE_TEST_CASE(activation_height, TestChain240Setup)
{
    // the chain is at 240; the opcode is a NOP9 until 243
    UpdateRegtestCheckSigPQHeight(243);

    CScript scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    PQSpend s;

    // two outputs locked to the Falcon key, in block 241
    CMutableTransaction fund;
    fund.nVersion = 1;
    fund.vin.resize(1);
    fund.vin[0].prevout = COutPoint(coinbaseTxns[0].GetHash(), 0);
    fund.vout.resize(2);
    fund.vout[0].nValue = fund.vout[1].nValue = (coinbaseTxns[0].vout[0].nValue - COIN) / 2;
    fund.vout[0].scriptPubKey = fund.vout[1].scriptPubKey = s.scriptPubKey;
    {
        valtype vchSig;
        uint256 hash = SignatureHash(scriptCoinbase, fund, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        fund.vin[0].scriptSig << vchSig;
    }
    CBlock block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, fund), scriptCoinbase);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_REQUIRE_EQUAL(chainActive.Height(), 241);

    // a spend carrying no signature
    CScript scriptNoSig = CScript() << valtype(1, 0) << valtype(1, 0) << valtype(1, 0) << valtype(1, 0)
                                    << valtype(s.redeemScript.begin(), s.redeemScript.end());
    CMutableTransaction spend;
    spend.nVersion = 1;
    spend.vin.resize(1);
    spend.vout.resize(1);
    spend.vout[0].nValue = fund.vout[0].nValue - COIN;
    spend.vout[0].scriptPubKey = scriptCoinbase;

    // connects in block 242, where the opcode does nothing
    spend.vin[0].prevout = COutPoint(fund.GetHash(), 0);
    spend.vin[0].scriptSig = scriptNoSig;
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, spend), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK_EQUAL(chainActive.Height(), 242);

    // and is refused in block 243
    spend.vin[0].prevout = COutPoint(fund.GetHash(), 1);
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, spend), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() != block.GetHash());
    BOOST_CHECK_EQUAL(chainActive.Height(), 242);

    // where the signed spend connects
    s.tx = spend;
    s.tx.vin[0].scriptSig = CScript();
    s.amount = fund.vout[1].nValue;
    s.sig = s.Sign();
    s.tx.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, s.tx), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK_EQUAL(chainActive.Height(), 243);

    UpdateRegtestCheckSigPQHeight(0);
}

BOOST_FIXTURE_TEST_CASE(miner_signals, TestChain240Setup)
{
    // off by height, so only signalling can enable it
    UpdateRegtestCheckSigPQHeight(std::numeric_limits<int>::max());
    const Consensus::Params& params = Params().GetConsensus(chainActive.Height());
    const int nRequired = params.nMajorityEnforceBlockUpgrade;
    const int nStart = Params().GetConsensus(0).nCheckSigPQStartHeight;
    CScript scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    const std::vector<CMutableTransaction> noTxns;

    // from the start height and not before
    BOOST_CHECK_EQUAL(CheckSigPQSignalFlag(chainActive[nStart - 2], Params()), 0);
    BOOST_CHECK_EQUAL(CheckSigPQSignalFlag(chainActive[nStart - 1], Params()), 0x40);

    // a created block carries the flag unless the node is told not to signal
    CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 0x44);
    ForceSetArg("-signalchecksigpq", "0");
    CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 4);
    ForceSetArg("-signalchecksigpq", "1");

    // the miner's own blocks reach the threshold, and it stops signalling once the opcode is enforced
    for (int i = 1; i < nRequired - 1; i++)
        CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK(!IsCheckSigPQEnabled(chainActive.Tip(), Params()));
    CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 0x44);
    BOOST_CHECK(IsCheckSigPQEnabled(chainActive.Tip(), Params()));
    BOOST_CHECK_EQUAL(CheckSigPQSignalFlag(chainActive.Tip(), Params()), 0);
    CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 4);

    // and does not signal where it is enforced by height
    UpdateRegtestCheckSigPQHeight(0);
    BOOST_CHECK_EQUAL(CheckSigPQSignalFlag(chainActive[nStart], Params()), 0);
}

BOOST_FIXTURE_TEST_CASE(version_signalling, TestChain240Setup)
{
    // off by height, so only signalling can enable it
    UpdateRegtestCheckSigPQHeight(std::numeric_limits<int>::max());
    const Consensus::Params& params = Params().GetConsensus(chainActive.Height());
    const int nRequired = params.nMajorityEnforceBlockUpgrade;
    BOOST_REQUIRE_EQUAL(Params().GetConsensus(0).nCheckSigPQSignalFlag, 0x40);
    BOOST_REQUIRE(nRequired < params.nMajorityWindow);

    CScript scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    const std::vector<CMutableTransaction> noTxns;
    BOOST_CHECK(!IsCheckSigPQEnabled(chainActive.Tip(), Params()));

    // a higher version number is not the flag, nor are the other flags
    const char* notSignals[] = {"7", "63", "132"}; // 0x07, 0x3f, 0x84
    for (const char* version : notSignals) {
        ForceSetArg("-blockversion", version);
        CreateAndProcessBlock(noTxns, scriptCoinbase);
    }
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 0x84);
    const int nBefore = chainActive.Height();

    // one short of the threshold in version 4 blocks with the flag
    ForceSetArg("-blockversion", "68"); // 0x44
    for (int i = 0; i < nRequired - 1; i++)
        CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 0x44);
    BOOST_CHECK_EQUAL(chainActive.Height(), nBefore + nRequired - 1);
    BOOST_CHECK(!IsCheckSigPQEnabled(chainActive.Tip(), Params()));

    // the block that meets it enables the rule for the next one, with other flags set too
    ForceSetArg("-blockversion", "116"); // 0x74
    CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 0x74);
    BOOST_CHECK(IsCheckSigPQEnabled(chainActive.Tip(), Params()));
    BOOST_CHECK(!IsCheckSigPQEnabled(chainActive.Tip()->pprev, Params()));

    // and it stays on when the window no longer meets the threshold
    ForceSetArg("-blockversion", "4");
    for (int i = 0; i < params.nMajorityWindow - nRequired + 10; i++)
        CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 4);
    BOOST_CHECK_EQUAL(chainActive.Height(), 243 + params.nMajorityWindow + 10);
    BOOST_CHECK(IsCheckSigPQEnabled(chainActive.Tip(), Params()));

    UpdateRegtestCheckSigPQHeight(0);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

// A chain with outputs paying to the hash of a fresh key, and helpers to claim and spend them.
struct RescueSetup : public TestChain240Setup {
    CScript scriptCoinbase;
    CKey key;
    CScript scriptKey;       // pay to the hash of key
    CScript scriptDest;      // where the owner wants the coins
    CScript scriptThief;
    unsigned int nCoinbase;  // next mature coinbase to spend

    RescueSetup() : nCoinbase(0)
    {
        scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
        key.MakeNewKey(true);
        scriptKey = GetScriptForDestination(key.GetPubKey().GetID());
        scriptDest = GetScriptForDestination(CScriptID(CScript() << OP_1));
        scriptThief = GetScriptForDestination(CScriptID(CScript() << OP_2));
    }

    ~RescueSetup()
    {
        UpdateRegtestPQRescue(std::numeric_limits<int>::max(), 1440);
    }

    bool Mine(const CMutableTransaction& tx)
    {
        CBlock block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, tx), scriptCoinbase);
        return chainActive.Tip()->GetBlockHash() == block.GetHash();
    }

    void MineEmpty(int n)
    {
        for (int i = 0; i < n; i++)
            CreateAndProcessBlock(std::vector<CMutableTransaction>(), scriptCoinbase);
    }

    // a transaction spending the next coinbase to the given outputs, which the coinbase key signs
    CMutableTransaction FromCoinbase(const std::vector<CTxOut>& vout)
    {
        CMutableTransaction tx;
        tx.nVersion = 1;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(coinbaseTxns[nCoinbase++].GetHash(), 0);
        tx.vout = vout;
        valtype vchSig;
        uint256 hash = SignatureHash(scriptCoinbase, tx, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        tx.vin[0].scriptSig << vchSig;
        return tx;
    }

    // an output of the given value locked to the hash of key, mined
    COutPoint Fund(CAmount nValue)
    {
        CMutableTransaction tx = FromCoinbase(std::vector<CTxOut>(1, CTxOut(nValue, scriptKey)));
        BOOST_REQUIRE(Mine(tx));
        return COutPoint(tx.GetHash(), 0);
    }

    // an output of the given value to any script, mined
    COutPoint FundTo(const CScript& script, CAmount nValue)
    {
        CMutableTransaction tx = FromCoinbase(std::vector<CTxOut>(1, CTxOut(nValue, script)));
        BOOST_REQUIRE(Mine(tx));
        return COutPoint(tx.GetHash(), 0);
    }

    // spend outputs locked to the hashes of the given keys, each signed by its key
    static CMutableTransaction SpendMany(const std::vector<std::pair<COutPoint, const CKey*> >& ins, const std::vector<CTxOut>& vout)
    {
        CMutableTransaction tx;
        tx.nVersion = 1;
        for (const auto& in : ins)
            tx.vin.push_back(CTxIn(in.first));
        tx.vout = vout;
        for (size_t i = 0; i < ins.size(); i++) {
            const CPubKey pubkey = ins[i].second->GetPubKey();
            valtype vchSig;
            uint256 hash = SignatureHash(GetScriptForDestination(pubkey.GetID()), tx, i, SIGHASH_ALL, 0, SIGVERSION_BASE);
            BOOST_REQUIRE(ins[i].second->Sign(hash, vchSig));
            vchSig.push_back((unsigned char)SIGHASH_ALL);
            tx.vin[i].scriptSig = CScript() << vchSig << ToByteVector(pubkey);
        }
        return tx;
    }

    // an output script mined on its own, as a claim is
    void MineOutput(const CScript& script)
    {
        BOOST_REQUIRE(Mine(FromCoinbase(std::vector<CTxOut>(1, CTxOut(0, script)))));
    }

    // spend an output locked to key, paying nValue to scriptTo
    CMutableTransaction Spend(const COutPoint& prevout, const CScript& scriptTo, CAmount nValue)
    {
        return Spend(prevout, std::vector<CTxOut>(1, CTxOut(nValue, scriptTo)));
    }

    CMutableTransaction Spend(const COutPoint& prevout, const std::vector<CTxOut>& vout)
    {
        CMutableTransaction tx;
        tx.nVersion = 1;
        tx.vin.resize(1);
        tx.vin[0].prevout = prevout;
        tx.vout = vout;
        valtype vchSig;
        uint256 hash = SignatureHash(scriptKey, tx, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(key.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        tx.vin[0].scriptSig << vchSig << ToByteVector(key.GetPubKey());
        return tx;
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(pqrescue_tests)

BOOST_FIXTURE_TEST_CASE(claim_encoding, BasicTestingSetup)
{
    valtype x(33, 2);
    CScript scriptDest = CScript() << OP_1;
    CScript script = PQClaimScript(x, scriptDest);
    BOOST_CHECK_EQUAL(script.size(), 3 + PQ_CLAIM_SIZE);
    BOOST_CHECK(script.size() <= MAX_OP_RETURN_RELAY);

    CPQClaim claim;
    BOOST_REQUIRE(PQParseClaim(script, claim));
    BOOST_CHECK(claim.tag == PQClaimTag(x));
    BOOST_CHECK(claim.dest == PQClaimDest(scriptDest));
    BOOST_CHECK(claim.mac == PQClaimMac(x, claim.dest));

    // the MAC is bound to x and to the destination
    valtype y(x);
    y[1] ^= 1;
    BOOST_CHECK(PQClaimMac(y, claim.dest) != claim.mac);
    BOOST_CHECK(PQClaimMac(x, PQClaimDest(CScript() << OP_2)) != claim.mac);
    BOOST_CHECK(PQClaimTag(y) != claim.tag);

    // other data carriers are not claims
    BOOST_CHECK(!PQParseClaim(CScript() << OP_RETURN << valtype(80, 0), claim));
    BOOST_CHECK(!PQParseClaim(CScript() << OP_RETURN << valtype(79, 'P'), claim));
    BOOST_CHECK(!PQParseClaim(CScript(script) << OP_1, claim));
    BOOST_CHECK(!PQParseClaim(scriptDest, claim));

    BOOST_CHECK_EQUAL(PQRescueMaxFee(0, COIN), 0);
    BOOST_CHECK_EQUAL(PQRescueMaxFee(1, COIN), 1);
    BOOST_CHECK_EQUAL(PQRescueMaxFee(COIN, COIN), COIN);
    BOOST_CHECK_EQUAL(PQRescueMaxFee(1000 * COIN, COIN), COIN);
}

BOOST_FIXTURE_TEST_CASE(withheld_value_goes_to_fees, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    COutPoint coin2 = Fund(nValue);
    UpdateRegtestPQRescue(chainActive.Height() + 1, 3);
    MineOutput(PQClaimScript(ToByteVector(key.GetPubKey()), scriptDest));
    MineEmpty(2);

    // what is withheld from the destination may not be paid to anyone else
    std::vector<CTxOut> vout;
    vout.push_back(CTxOut(nValue - COIN, scriptDest));
    vout.push_back(CTxOut(COIN / 2, scriptThief));
    BOOST_CHECK(!Mine(Spend(coin, vout)));

    // and the cap does not grow with the size of the transaction
    vout[0].nValue = nValue - 2 * COIN;
    vout[1] = CTxOut(0, CScript() << OP_RETURN << valtype(1500, 0));
    BOOST_REQUIRE(::GetSerializeSize(Spend(coin2, vout), SER_NETWORK, PROTOCOL_VERSION) > 1000);
    BOOST_CHECK(!Mine(Spend(coin2, vout)));

    vout[0].nValue = nValue - COIN;
    BOOST_CHECK(Mine(Spend(coin2, vout)));
}

BOOST_FIXTURE_TEST_CASE(spend_needs_a_claim, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    COutPoint coin2 = Fund(nValue);

    // before the rule, the output is spent as it always was
    BOOST_CHECK(Mine(Spend(coin2, scriptThief, nValue - COIN)));

    UpdateRegtestPQRescue(chainActive.Height() + 1, 5);

    // no claim
    BOOST_CHECK(!Mine(Spend(coin, scriptDest, nValue - COIN)));

    // a claim, not yet deep enough
    MineOutput(PQClaimScript(ToByteVector(key.GetPubKey()), scriptDest));
    const int nClaimHeight = chainActive.Height();
    MineEmpty(3);
    BOOST_CHECK_EQUAL(chainActive.Height() + 1 - nClaimHeight, 4);
    BOOST_CHECK(!Mine(Spend(coin, scriptDest, nValue - COIN)));

    // deep enough: the next block is 5 above the claim
    MineEmpty(1);
    // to another script
    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue - COIN)));
    // to the destination, with more than the fee cap withheld
    BOOST_CHECK(!Mine(Spend(coin, scriptDest, nValue - COIN - 1)));
    // to the destination, at the cap
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue - COIN)));

    // the claim covers an output that arrives after it
    COutPoint later = Fund(nValue);
    BOOST_CHECK(!Mine(Spend(later, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(later, scriptDest, nValue)));

    // an output that pays to a key, not to a hash, is outside the rule
    BOOST_CHECK(Mine(FromCoinbase(std::vector<CTxOut>(1, CTxOut(COIN, scriptThief)))));
}

BOOST_FIXTURE_TEST_CASE(first_valid_claim_wins, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    const valtype x = ToByteVector(key.GetPubKey());
    COutPoint coin = Fund(nValue);
    UpdateRegtestPQRescue(chainActive.Height() + 1, 5);

    // someone who has seen the tag gets a claim under it mined first, with a MAC they cannot compute
    CScript junk = PQClaimScript(x, scriptThief);
    junk[junk.size() - 1] ^= 1;
    CPQClaim parsed;
    BOOST_REQUIRE(PQParseClaim(junk, parsed));
    BOOST_CHECK(parsed.tag == PQClaimTag(x));
    MineOutput(junk);

    // then the owner's, then one made with x by someone who learnt it from the spend
    MineOutput(PQClaimScript(x, scriptDest));
    MineOutput(PQClaimScript(x, scriptThief));
    MineEmpty(6);

    // the junk claim is passed over and the later one never counts
    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
}

BOOST_FIXTURE_TEST_CASE(claim_on_another_branch, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    const valtype x = ToByteVector(key.GetPubKey());
    COutPoint coin = Fund(nValue);
    UpdateRegtestPQRescue(chainActive.Height() + 1, 2);

    // a claim in a block that is then invalidated is not on the chain being checked
    MineOutput(PQClaimScript(x, scriptThief));
    CBlockIndex* pindexThief = chainActive.Tip();
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), pindexThief));
    }
    CValidationState state;
    BOOST_REQUIRE(ActivateBestChain(state, Params()));
    BOOST_REQUIRE(chainActive.Tip() == pindexThief->pprev);
    nCoinbase--; // that coinbase is unspent again
    mempool.clear(); // the disconnected claim is back in it, and its fee would be in the next template

    // one block higher, so the entry of the invalidated block is not overwritten and sorts first
    MineEmpty(1);
    BOOST_REQUIRE_EQUAL(chainActive.Height(), pindexThief->nHeight);
    MineOutput(PQClaimScript(x, scriptDest));
    MineEmpty(2);
    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
}

// the start of a claim key: 'q' and the tag
struct CClaimPrefix {
    valtype tag;
    template <typename Stream> void Serialize(Stream& s) const {
        ser_writedata8(s, 'q');
        s.write((const char*)tag.data(), tag.size());
    }
    template <typename Stream> void Unserialize(Stream& s) {
        tag.resize(PQ_CLAIM_TAG_SIZE);
        if (ser_readdata8(s) != 'q')
            throw std::ios_base::failure("not a claim key");
        s.read((char*)tag.data(), tag.size());
    }
};

// the claims indexed under a tag, counted from the database
static int CountClaims(const valtype& tag)
{
    CClaimPrefix key{tag};
    int n = 0;
    std::unique_ptr<CDBIterator> it(pblocktree->NewIterator());
    for (it->Seek(key); it->Valid() && it->GetKey(key) && key.tag == tag; it->Next())
        n++;
    return n;
}

BOOST_FIXTURE_TEST_CASE(claim_at_the_same_position_is_kept, RescueSetup)
{
    const valtype x = ToByteVector(key.GetPubKey());
    Fund(1000 * COIN);
    UpdateRegtestPQRescue(chainActive.Height() + 1, 2);

    // the owner's claim, then the same position in a competing block carries another
    MineOutput(PQClaimScript(x, scriptDest));
    CBlockIndex* pindexOwner = chainActive.Tip();
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), pindexOwner));
    }
    CValidationState state;
    BOOST_REQUIRE(ActivateBestChain(state, Params()));
    nCoinbase--;
    mempool.clear();
    MineOutput(PQClaimScript(x, scriptThief));
    BOOST_REQUIRE_EQUAL(chainActive.Height(), pindexOwner->nHeight);

    // both are indexed, so the owner's is there for a node that ends up on its branch
    // without reconnecting it, as after a crash
    BOOST_CHECK_EQUAL(CountClaims(PQClaimTag(x)), 2);
}

// A rescue spend in the mempool follows the claim through reorgs: out when the claim is no
// longer deep enough, and out when the new branch has another claim first.
// Someone who has recovered the victim's key and holds a claim of their own spends both in one
// transaction. What the victim's destination is short may not be paid to theirs.
BOOST_FIXTURE_TEST_CASE(shortfall_cannot_reach_another_destination, RescueSetup)
{
    CKey thiefKey;
    thiefKey.MakeNewKey(true);
    const COutPoint victim = Fund(COIN);
    const COutPoint victim2 = Fund(COIN);
    const COutPoint victim3 = Fund(10 * COIN);
    const COutPoint victim4 = Fund(10 * COIN);
    const COutPoint own = FundTo(GetScriptForDestination(thiefKey.GetPubKey().GetID()), 10 * COIN);
    const COutPoint own2 = FundTo(GetScriptForDestination(thiefKey.GetPubKey().GetID()), 10 * COIN);
    UpdateRegtestPQRescue(chainActive.Height() + 1, 3);
    MineOutput(PQClaimScript(ToByteVector(key.GetPubKey()), scriptDest));
    MineOutput(PQClaimScript(ToByteVector(thiefKey.GetPubKey()), scriptThief));
    MineEmpty(2);

    // the victim's whole value, within the pooled cap of two inputs, to the thief's destination
    std::vector<CTxOut> vout(1, CTxOut(11 * COIN, scriptThief));
    BOOST_CHECK(!Mine(SpendMany({{victim, &key}, {own, &thiefKey}}, vout)));

    // the victim's shortfall paid to the thief's destination rather than as fee
    vout.assign(1, CTxOut(9 * COIN, scriptDest));
    vout.push_back(CTxOut(11 * COIN, scriptThief));
    BOOST_CHECK(!Mine(SpendMany({{victim3, &key}, {own2, &thiefKey}}, vout)));

    // the same with the shortfall left as fee
    vout[1].nValue = 10 * COIN;
    BOOST_CHECK(Mine(SpendMany({{victim3, &key}, {own2, &thiefKey}}, vout)));

    // two inputs under one x: one lookup, and a cap for each
    vout.assign(1, CTxOut(9 * COIN, scriptDest));
    BOOST_CHECK(Mine(SpendMany({{victim, &key}, {victim2, &key}, {victim4, &key}}, vout)));
}

BOOST_FIXTURE_TEST_CASE(dust_does_not_raise_the_cap, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    std::vector<std::pair<COutPoint, const CKey*> > ins(1, std::make_pair(Fund(nValue), &key));
    for (int i = 0; i < 3; i++)
        ins.push_back(std::make_pair(Fund(1), &key));
    UpdateRegtestPQRescue(chainActive.Height() + 1, 3);
    MineOutput(PQClaimScript(ToByteVector(key.GetPubKey()), scriptDest));
    MineEmpty(2);

    // four inputs: F for the one that holds it and their own value for the other three
    std::vector<CTxOut> vout(1, CTxOut(nValue - 4 * COIN, scriptDest));
    BOOST_CHECK(!Mine(SpendMany(ins, vout)));
    vout[0].nValue = nValue - COIN - 1;
    BOOST_CHECK(!Mine(SpendMany(ins, vout)));
    vout[0].nValue = nValue - COIN;
    BOOST_CHECK(Mine(SpendMany(ins, vout)));
}

BOOST_FIXTURE_TEST_CASE(mempool_follows_the_claim_across_reorgs, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    const valtype x = ToByteVector(key.GetPubKey());
    COutPoint coin = Fund(nValue);
    UpdateRegtestPQRescue(chainActive.Height() + 1, 3);

    auto Accept = [](const CMutableTransaction& tx) {
        LOCK(cs_main);
        CValidationState state;
        return AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, NULL, NULL, true, 0);
    };
    auto Invalidate = [](CBlockIndex* pindex) {
        {
            LOCK(cs_main);
            CValidationState state;
            BOOST_REQUIRE(InvalidateBlock(state, Params(), pindex));
        }
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    };
    auto Reconsider = [](CBlockIndex* pindex) {
        {
            LOCK(cs_main);
            BOOST_REQUIRE(ResetBlockFailureFlags(pindex));
        }
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    };
    CBlockIndex* pindexFork = chainActive.Tip();

    // branch B, built first and set aside: someone else's claim first, then four blocks
    MineOutput(PQClaimScript(x, scriptThief));
    CBlockIndex* pindexB = chainActive.Tip();
    MineEmpty(3);
    Invalidate(pindexB);
    BOOST_REQUIRE(chainActive.Tip() == pindexFork);
    mempool.clear(); // B's claim is back in it, and its fee would be in the next coinbase

    // branch A: the owner's claim and two blocks, so a spend to it is mature for the next one
    MineOutput(PQClaimScript(x, scriptDest));
    MineEmpty(2);
    const CMutableTransaction spend = Spend(coin, scriptDest, nValue - COIN);
    BOOST_REQUIRE(Accept(spend));

    // one block of A taken off: the claim is a block short of the depth
    CBlockIndex* pindexTip = chainActive.Tip();
    Invalidate(pindexTip);
    BOOST_CHECK(!mempool.exists(spend.GetHash()));
    Reconsider(pindexTip);
    BOOST_REQUIRE(chainActive.Tip() == pindexTip);
    BOOST_REQUIRE(Accept(spend));

    // B has more work, and a reorg to it in one step puts the other claim first
    Reconsider(pindexB);
    BOOST_REQUIRE(chainActive.Contains(pindexB));
    BOOST_CHECK(!mempool.exists(spend.GetHash()));
}

BOOST_FIXTURE_TEST_CASE(post_quantum_spend_is_exempt, RescueSetup)
{
    PQSpend s;
    CMutableTransaction fund = FromCoinbase(std::vector<CTxOut>(1, CTxOut(1000 * COIN, s.scriptPubKey)));
    BOOST_REQUIRE(Mine(fund));
    UpdateRegtestPQRescue(chainActive.Height() + 1, 5);

    s.tx.vin[0].prevout = COutPoint(fund.GetHash(), 0);
    s.tx.vout[0].nValue = 999 * COIN;
    s.tx.vout[0].scriptPubKey = scriptThief;
    s.amount = 1000 * COIN;

    // while the opcode is a NOP9 the output is an ordinary hashed one, and no signature spends it
    UpdateRegtestCheckSigPQHeight(std::numeric_limits<int>::max());
    s.tx.vin[0].scriptSig = PQSpend::ScriptSig(valtype(s.Sign().size(), 0), s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK(!Mine(s.tx));
    UpdateRegtestCheckSigPQHeight(0);
    BOOST_CHECK(!Mine(s.tx));

    // a pay-to-script-hash output whose redeem script is the post-quantum check needs no claim
    s.sig = s.Sign();
    s.tx.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK(Mine(s.tx));
}

BOOST_FIXTURE_TEST_CASE(mempool_applies_the_rule, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    UpdateRegtestPQRescue(chainActive.Height() + 1, 3);

    // why the mempool refuses a transaction, or nothing where it takes it
    auto Refusal = [](const CMutableTransaction& tx) {
        LOCK(cs_main);
        CValidationState state;
        AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, NULL, NULL, true, 0);
        return state.GetRejectReason();
    };

    // a refusal that depends on this node's chain costs the peer nothing
    auto DoS = [](const CMutableTransaction& tx) {
        LOCK(cs_main);
        CValidationState state;
        int nDoS = -1;
        AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, NULL, NULL, true, 0);
        BOOST_CHECK(state.IsInvalid(nDoS));
        return nDoS;
    };

    BOOST_CHECK_EQUAL(Refusal(Spend(coin, scriptDest, nValue - COIN)), "bad-txns-pqrescue-noclaim");
    BOOST_CHECK_EQUAL(DoS(Spend(coin, scriptDest, nValue - COIN)), 0);
    MineOutput(PQClaimScript(ToByteVector(key.GetPubKey()), scriptDest));
    BOOST_CHECK_EQUAL(Refusal(Spend(coin, scriptDest, nValue - COIN)), "bad-txns-pqrescue-immature");
    MineEmpty(2);
    BOOST_CHECK_EQUAL(Refusal(Spend(coin, scriptThief, nValue - COIN)), "bad-txns-pqrescue-destination");
    BOOST_CHECK_EQUAL(DoS(Spend(coin, scriptThief, nValue - COIN)), 0);
    BOOST_CHECK_EQUAL(Refusal(Spend(coin, scriptDest, nValue - COIN - 1)), "bad-txns-pqrescue-destination");
    std::vector<CTxOut> vout;
    vout.push_back(CTxOut(nValue - COIN, scriptDest));
    vout.push_back(CTxOut(COIN / 2, scriptThief));
    BOOST_CHECK_EQUAL(Refusal(Spend(coin, vout)), "bad-txns-pqrescue-destination");
    BOOST_CHECK_EQUAL(Refusal(Spend(coin, scriptDest, nValue - COIN)), "");
    BOOST_CHECK_EQUAL(mempool.size(), 1U);
}
BOOST_AUTO_TEST_SUITE_END()
