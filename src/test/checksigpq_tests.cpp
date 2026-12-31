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
#include "data/checksigpq_spends.json.h"
#include "data/shrincs_spend.json.h"
#include "consensus/consensus.h"
#include "key.h"
#include "miner.h"
#include "policy/policy.h"
#include "pow.h"
#include "pqrescue.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/sigcache.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"
#include "txmempool.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation.h"

#include <univalue.h>

#include <deque>
#include <limits>
#include <set>
#include <vector>

#include <boost/test/unit_test.hpp>

typedef std::vector<unsigned char> valtype;

extern UniValue read_json(const std::string& jsondata);

namespace {

const unsigned int PQ_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKSIGPQ | SCRIPT_VERIFY_CHECKSIGPQ_FALCON;
const CAmount AMOUNT = 0;
const unsigned int SPEND_VECTORS = 50, SPEND_VECTORS_ACCEPTED = 23;

struct PQSpend {
    CFalcon512KeyPair key;
    CScript redeemScript;
    CScript scriptPubKey;
    CMutableTransaction tx;
    CAmount amount = AMOUNT; // of the output tx spends
    std::vector<CTxOut> others; // what inputs after the first spend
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

    // the outputs tx spends: the one locked to the key, then the others
    std::vector<CTxOut> SpentOutputs() const
    {
        std::vector<CTxOut> spent(1, CTxOut(amount, scriptPubKey));
        spent.insert(spent.end(), others.begin(), others.end());
        return spent;
    }

    // the post-quantum digest of input 0 for a script code
    uint256 Hash(const CScript& scriptCode, int nHashType = SIGHASH_ALL) const
    {
        const CTransaction ctx(tx);
        PrecomputedTransactionData txdata(ctx);
        txdata.InitPQ(ctx, SpentOutputs());
        uint256 hash;
        BOOST_REQUIRE(PQSignatureHash(hash, scriptCode, ctx, 0, nHashType, txdata));
        return hash;
    }

    valtype Sign(int nHashType = SIGHASH_ALL) const
    {
        uint256 hash = Hash(redeemScript, nHashType);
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
        const CTransaction ctx(tx);
        PrecomputedTransactionData txdata(ctx);
        txdata.InitPQ(ctx, SpentOutputs());
        bool ok = VerifyScript(scriptSig, scriptPubKey, NULL, flags,
                               TransactionSignatureChecker(&ctx, 0, amount, txdata), &err);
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

// The digest commits to every output the transaction spends, not only the one being signed for,
// so a signer cannot be told the wrong amount for another input. BIP143's does not.
BOOST_AUTO_TEST_CASE(signature_commits_to_every_spent_output)
{
    PQSpend s;
    s.tx.vin.push_back(CTxIn(COutPoint(uint256S("02"), 0)));
    s.others.push_back(CTxOut(5 * COIN, CScript() << OP_TRUE));
    s.sig = s.Sign();
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
    const uint256 bip143 = SignatureHash(s.redeemScript, s.tx, 0, SIGHASH_ALL, s.amount, SIGVERSION_WITNESS_V0);

    // the other input's amount, then its scriptPubKey
    s.others[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
    s.others[0].nValue -= 1;
    s.others[0].scriptPubKey = CScript() << OP_2;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
    BOOST_CHECK(SignatureHash(s.redeemScript, s.tx, 0, SIGHASH_ALL, s.amount, SIGVERSION_WITNESS_V0) == bip143);

    // and a checker given no spent outputs cannot check at all
    ScriptError err;
    BOOST_CHECK(!VerifyScript(scriptSig, s.scriptPubKey, NULL, PQ_FLAGS,
                              MutableTransactionSignatureChecker(&s.tx, 0, s.amount), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(hash_types)
{
    PQSpend s;
    s.tx.vin.push_back(CTxIn(COutPoint(uint256S("02"), 0)));
    s.others.push_back(CTxOut(5 * COIN, CScript() << OP_TRUE));
    s.tx.vout.push_back(CTxOut(2 * COIN, CScript() << OP_2));
    const PQSpend base(s);
    auto Signed = [&](int nHashType) { return PQSpend::ScriptSig(s.Sign(nHashType), s.key.GetPubKey(), s.redeemScript); };

    // ANYONECANPAY: other inputs may change or be added, the outputs may not
    CScript acp = Signed(SIGHASH_ALL | SIGHASH_ANYONECANPAY);
    s.others[0].nValue += 1;
    s.tx.vin.push_back(CTxIn(COutPoint(uint256S("03"), 0)));
    s.others.push_back(CTxOut(COIN, CScript() << OP_TRUE));
    BOOST_CHECK_EQUAL(s.Run(acp), SCRIPT_ERR_OK);
    s.tx.vout[1].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(acp), SCRIPT_ERR_PQ_SIG);
    s = base;

    // NONE: the outputs may change, the inputs may not
    CScript none = Signed(SIGHASH_NONE);
    s.tx.vout[1].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(none), SCRIPT_ERR_OK);
    s.others[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(none), SCRIPT_ERR_PQ_SIG);
    s = base;

    // SINGLE: only the output at the input's index is bound
    CScript single = Signed(SIGHASH_SINGLE);
    s.tx.vout[1].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(single), SCRIPT_ERR_OK);
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(single), SCRIPT_ERR_PQ_SIG);
    s = base;

    // SINGLE with no output at the index has no digest, where BIP143 hashes a zero hashOutputs
    {
        CMutableTransaction mtx(s.tx);
        mtx.vout.clear();
        const CTransaction ctx(mtx);
        PrecomputedTransactionData txdata(ctx);
        txdata.InitPQ(ctx, s.SpentOutputs());
        uint256 hash;
        BOOST_CHECK(!PQSignatureHash(hash, s.redeemScript, ctx, 0, SIGHASH_SINGLE, txdata));
        BOOST_CHECK(PQSignatureHash(hash, s.redeemScript, ctx, 0, SIGHASH_NONE, txdata));
    }

    // a hash type outside the six is refused, however the signature was made
    for (int nHashType : {0x00, 0x04, 0x41, 0x84, 0xff}) {
        valtype sig = s.Sign();
        sig.back() = (unsigned char)nHashType;
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(sig, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_SIG);
    }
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
    uint256 hash = s.Hash(s.redeemScript);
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

BOOST_AUTO_TEST_CASE(signature_cache)
{
    PQSpend s;
    const CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    auto run = [&](const CScript& sigIn, bool store) {
        const CTransaction tx(s.tx);
        PrecomputedTransactionData txdata(tx);
        txdata.InitPQ(tx, s.SpentOutputs());
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        VerifyScript(sigIn, s.scriptPubKey, NULL, PQ_FLAGS,
                     CachingTransactionSignatureChecker(&tx, 0, s.amount, store, txdata), &err);
        return err;
    };

    // a failed check is not stored
    valtype bad = s.sig;
    bad[40] ^= 1;
    const CScript scriptSigBad = PQSpend::ScriptSig(bad, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK_EQUAL(run(scriptSigBad, true), SCRIPT_ERR_PQ_SIG);
    BOOST_CHECK_EQUAL(run(scriptSigBad, true), SCRIPT_ERR_PQ_SIG);

    BOOST_CHECK_EQUAL(run(scriptSig, true), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(run(scriptSig, true), SCRIPT_ERR_OK);

    // the stored entry is for one digest: another amount or another transaction misses it
    s.amount += 1;
    BOOST_CHECK_EQUAL(run(scriptSig, true), SCRIPT_ERR_PQ_SIG);
    s.amount -= 1;
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(run(scriptSig, true), SCRIPT_ERR_PQ_SIG);
    s.tx.vout[0].nValue -= 1;

    // a check that does not store takes the entry out and then verifies in full
    BOOST_CHECK_EQUAL(run(scriptSig, false), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(run(scriptSig, false), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(one_encoding)
{
    PQSpend s;
    valtype pubkey = s.key.GetPubKey();

    // the same bytes pushed with a different split
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, s.redeemScript, MAX_SCRIPT_ELEMENT_SIZE - 1)), SCRIPT_ERR_PQ_ENCODING);

    // the unpadded encoding of a signature the bare verifier accepts
    uint256 hash = s.Hash(s.redeemScript);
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

// The message a Falcon-512 key signs, written out and not taken from PQFalconMessage.
BOOST_AUTO_TEST_CASE(falcon_message_framing)
{
    PQSpend s;
    const uint256 hash = s.Hash(s.redeemScript);
    valtype msg = ParseHex("00" "16" "646f6765636f696e2d636865636b73696770712d7631");
    msg.insert(msg.end(), hash.begin(), hash.end());
    BOOST_CHECK_EQUAL(msg.size(), 56U);
    BOOST_CHECK(msg == PQFalconMessage(hash));

    valtype sig;
    do {
        BOOST_REQUIRE(s.key.Sign(msg.data(), msg.size(), sig));
    } while (sig.size() > PQ_FALCON512_SIG_SIZE);
    sig.resize(PQ_FALCON512_SIG_SIZE, 0);
    sig.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(sig, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_OK);
}

// The items a script with the opcode takes fix every byte of the scriptSig, so a block cannot
// carry the spend under another transaction id.
BOOST_AUTO_TEST_CASE(scriptsig_is_fixed)
{
    PQSpend s;
    const valtype pubkey = s.key.GetPubKey();
    for (int bare = 0; bare < 2; bare++) {
        if (bare) {
            s.scriptPubKey = s.redeemScript;
            s.sig = s.Sign();
        }
        CScript normal = CScript() << valtype(s.sig.begin(), s.sig.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                   << valtype(s.sig.begin() + MAX_SCRIPT_ELEMENT_SIZE, s.sig.end())
                                   << valtype(pubkey.begin(), pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                   << valtype(pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE, pubkey.end());
        if (!bare)
            normal << valtype(s.redeemScript.begin(), s.redeemScript.end());
        BOOST_CHECK_EQUAL(s.Run(normal), SCRIPT_ERR_OK);

        // the first item under a longer push opcode
        BOOST_REQUIRE(normal[0] == OP_PUSHDATA2);
        CScript wide;
        wide.push_back(OP_PUSHDATA4);
        wide.push_back(normal[1]);
        wide.push_back(normal[2]);
        wide.push_back(0);
        wide.push_back(0);
        wide.insert(wide.end(), normal.begin() + 3, normal.end());
        BOOST_CHECK_EQUAL(s.Run(wide), SCRIPT_ERR_MINIMALDATA);

        // an item the script does not take
        CScript extra = CScript() << OP_1;
        extra.insert(extra.end(), normal.begin(), normal.end());
        BOOST_CHECK_EQUAL(s.Run(extra), SCRIPT_ERR_CLEANSTACK);

        // an opcode that is not a push
        CScript nop = CScript() << OP_NOP;
        nop.insert(nop.end(), normal.begin(), normal.end());
        BOOST_CHECK_EQUAL(s.Run(nop), SCRIPT_ERR_SIG_PUSHONLY);

        // where the opcode is not enforced these are as they were
        BOOST_CHECK_EQUAL(s.Run(wide, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(extra, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(nop, SCRIPT_VERIFY_P2SH), bare ? SCRIPT_ERR_OK : SCRIPT_ERR_SIG_PUSHONLY);

        // and relay asks for the rule there already, so that a spend it takes before the
        // opcode is enforced is not refused by the first block that enforces it
        const unsigned int RELAY = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKSIGPQ_SCRIPTSIG;
        BOOST_CHECK_EQUAL(s.Run(normal, RELAY), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(wide, RELAY), SCRIPT_ERR_MINIMALDATA);
        BOOST_CHECK_EQUAL(s.Run(extra, RELAY), SCRIPT_ERR_CLEANSTACK);
        BOOST_CHECK_EQUAL(s.Run(nop, RELAY), SCRIPT_ERR_SIG_PUSHONLY);
    }
    BOOST_CHECK(STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_CHECKSIGPQ_SCRIPTSIG);
    BOOST_CHECK(!(MANDATORY_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_CHECKSIGPQ_SCRIPTSIG));

    // a script without the opcode is spent as before
    PQSpend plain;
    const CScript one = CScript() << OP_1;
    plain.scriptPubKey = GetScriptForDestination(CScriptID(one));
    BOOST_CHECK_EQUAL(plain.Run(CScript() << OP_1 << valtype(one.begin(), one.end())), SCRIPT_ERR_OK);
    plain.scriptPubKey = one;
    BOOST_CHECK_EQUAL(plain.Run(CScript() << OP_NOP << OP_1), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(plain.Run(CScript() << OP_NOP << OP_1, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKSIGPQ_SCRIPTSIG), SCRIPT_ERR_OK);
}

// The check fails once an OP_CODESEPARATOR has run, so a signature covers the whole script.
BOOST_AUTO_TEST_CASE(codeseparator)
{
    PQSpend s;
    const valtype pubkey = s.key.GetPubKey();
    const CScript tail = s.redeemScript;
    auto spend = [&](const CScript& script, const CScript& scriptCode) {
        s.redeemScript = script;
        s.scriptPubKey = GetScriptForDestination(CScriptID(script));
        const valtype msg = PQFalconMessage(s.Hash(scriptCode));
        valtype sig;
        do {
            BOOST_REQUIRE(s.key.Sign(msg.data(), msg.size(), sig));
        } while (sig.size() > PQ_FALCON512_SIG_SIZE);
        sig.resize(PQ_FALCON512_SIG_SIZE, 0);
        sig.push_back(SIGHASH_ALL);
        return s.Run(PQSpend::ScriptSig(sig, pubkey, script));
    };

    CScript ran = CScript() << OP_CODESEPARATOR;
    ran.insert(ran.end(), tail.begin(), tail.end());
    BOOST_CHECK_EQUAL(spend(ran, tail), SCRIPT_ERR_PQ_CODESEPARATOR);
    BOOST_CHECK_EQUAL(spend(ran, ran), SCRIPT_ERR_PQ_CODESEPARATOR);

    // one in a branch that is not taken has not run
    CScript skipped = CScript() << OP_0 << OP_IF << OP_CODESEPARATOR << OP_ENDIF;
    skipped.insert(skipped.end(), tail.begin(), tail.end());
    BOOST_CHECK_EQUAL(spend(skipped, skipped), SCRIPT_ERR_OK);

    // a commitment that is not accepted still passes
    valtype unknown(33, 0x22);
    unknown[0] = 0x80;
    const CScript later = CScript() << OP_CODESEPARATOR << unknown << OP_CHECKSIGPQVERIFY << OP_DROP << OP_1;
    s.scriptPubKey = GetScriptForDestination(CScriptID(later));
    BOOST_CHECK_EQUAL(s.Run(CScript() << valtype(later.begin(), later.end())), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(commitment)
{
    PQSpend s;
    valtype pubkey = s.key.GetPubKey();

    // a first byte left for a soft fork passes and is refused by policy
    for (unsigned char alg : {0x80, 0x81, 0xff}) {
        CScript redeem = PQSpend::Redeem(alg, pubkey);
        s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem)), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem), PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ),
                          SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ);
        BOOST_CHECK(GetScriptForPQ(valtype(redeem.begin() + 1, redeem.begin() + 34)).empty());
    }
    CScript redeem;

    // any other first byte that names no algorithm fails, with or without the policy flag
    for (unsigned char alg : {0x00, 0x06, 0x20, 0x7f}) {
        CScript redeem = PQSpend::Redeem(alg, pubkey);
        s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem)), SCRIPT_ERR_PQ_COMMITMENT);
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem), PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ),
                          SCRIPT_ERR_PQ_COMMITMENT);
    }

    // a commitment of any other size fails, whatever its first byte: the hash alone, one byte
    // more than a commitment, one byte, and none
    for (const valtype& other : {valtype(32, 1), valtype(32, 0x80), valtype(34, 0x80), valtype(34, PQ_ALG_MLDSA44), valtype(1, 0x80), valtype()}) {
        redeem = CScript() << other << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_DROP << OP_1;
        s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem)), SCRIPT_ERR_PQ_COMMITMENT);
    }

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

    // as ML-DSA after an ML-DSA commitment, and not at all after a push that names no algorithm
    valtype mldsa(commit);
    mldsa[0] = PQ_ALG_MLDSA44;
    BOOST_CHECK_EQUAL((CScript() << mldsa << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_MLDSA44_SIGOPS);
    BOOST_CHECK_EQUAL((CScript() << mldsa << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, false), 0U);
    mldsa[0] = PQ_ALG_MLDSA87;
    BOOST_CHECK_EQUAL((CScript() << mldsa << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_MLDSA87_SIGOPS);
    valtype unknown(commit);
    unknown[0] = 0x06;
    BOOST_CHECK_EQUAL((CScript() << unknown << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), 0U);
    BOOST_CHECK_EQUAL((CScript() << valtype(32, 0x02) << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), 0U);
    BOOST_CHECK_EQUAL((CScript() << valtype() << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), 0U);
    // as SLH-DSA after anything that is not a push, whatever that leaves on the stack
    BOOST_CHECK_EQUAL((CScript() << unknown << OP_DUP << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_SPHINCS128S_SIGOPS);
    BOOST_CHECK_EQUAL((CScript() << OP_1 << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_SPHINCS128S_SIGOPS);
    // and as SHRINCS after a SHRINCS commitment on every chain, as Falcon-512 is
    unknown[0] = PQ_ALG_SHRINCS;
    BOOST_CHECK_EQUAL((CScript() << unknown << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_SHRINCS_SIGOPS);

    // in a P2WSH witness script, counted only where the opcode is enabled
    mldsa[0] = PQ_ALG_MLDSA44;
    const CScript witnessScript = CScript() << mldsa << OP_CHECKSIGPQVERIFY << OP_1;
    uint256 program;
    CSHA256().Write(&witnessScript[0], witnessScript.size()).Finalize(program.begin());
    const CScript p2wsh = CScript() << OP_0 << ToByteVector(program);
    CScriptWitness witness;
    witness.stack.push_back(ToByteVector(witnessScript));
    const unsigned int base = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), p2wsh, &witness, base), 0U);
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), p2wsh, &witness, base | SCRIPT_VERIFY_CHECKSIGPQ), PQ_MLDSA44_SIGOPS);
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

    uint256 hash = s.Hash(redeem);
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

template <class KeyPair>
static void MLDSASpend(unsigned char alg, size_t nSigSize, unsigned int nSigOps, unsigned int nDrops)
{
    PQSpend s; // for the transaction only
    KeyPair key;
    BOOST_REQUIRE(key.Generate());
    valtype pubkey = key.GetPubKey();
    valtype commit(33);
    commit[0] = alg;
    CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
    // the signature pushes, the key pushes and the commitment to clear
    CScript redeem = GetScriptForPQ(commit);
    CScript expected = CScript() << commit << OP_CHECKSIGPQVERIFY;
    for (unsigned int i = 0; i < nDrops / 2; i++)
        expected << OP_2DROP;
    if (nDrops % 2)
        expected << OP_DROP;
    BOOST_CHECK(redeem == (expected << OP_1));
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));

    uint256 hash = s.Hash(redeem);
    valtype sig;
    BOOST_REQUIRE(key.Sign(hash.begin(), 32, sig, (const unsigned char*)PQ_SIG_CONTEXT.data(), PQ_SIG_CONTEXT.size()));
    BOOST_REQUIRE_EQUAL(sig.size(), nSigSize);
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
    BOOST_CHECK(scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
    // and where Falcon-512 is not accepted
    BOOST_CHECK_EQUAL(s.Run(scriptSig, PQ_FLAGS & ~SCRIPT_VERIFY_CHECKSIGPQ_FALCON), SCRIPT_ERR_OK);
    // a NOP9 where the opcode is not enabled
    BOOST_CHECK_EQUAL(s.Run(scriptSig, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), nSigOps);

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

    KeyPair other;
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

// five signature pushes, three key pushes and the commitment
BOOST_AUTO_TEST_CASE(mldsa) { MLDSASpend<CMLDSA44KeyPair>(PQ_ALG_MLDSA44, PQ_MLDSA44_SIG_SIZE, PQ_MLDSA44_SIGOPS, 9); }
// nine signature pushes, five key pushes and the commitment
BOOST_AUTO_TEST_CASE(mldsa87) { MLDSASpend<CMLDSA87KeyPair>(PQ_ALG_MLDSA87, PQ_MLDSA87_SIG_SIZE, PQ_MLDSA87_SIGOPS, 15); }

BOOST_AUTO_TEST_CASE(digest_vectors)
{
    // a fixed two-input transaction, signed at input 0
    valtype commit(33, 0x11);
    commit[0] = PQ_ALG_SPHINCS128S;
    const CScript scriptCode = GetScriptForPQ(commit);

    CMutableTransaction mtx;
    mtx.nVersion = 1;
    mtx.nLockTime = 0;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0), CScript(), 0xffffffff));
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("02"), 1), CScript(), 0xfffffffe));
    mtx.vout.push_back(CTxOut(1 * COIN, CScript() << OP_1));
    mtx.vout.push_back(CTxOut(2 * COIN, CScript() << OP_2));
    std::vector<CTxOut> spent;
    spent.push_back(CTxOut(5 * COIN, GetScriptForDestination(CScriptID(scriptCode))));
    spent.push_back(CTxOut(7 * COIN, CScript() << OP_TRUE));

    const CTransaction tx(mtx);
    PrecomputedTransactionData txdata(tx);
    txdata.InitPQ(tx, std::move(spent));

    const std::pair<int, const char*> vectors[] = {
        {0x01, "1623b05dcf045234515d43227a127436a1764d48b4c2fa02a2ca3f0bd640af1a"}, {0x02, "d71aa94637d964197124fa64bdba58582f67c61187a881a3d8518a08da02d8cd"}, {0x03, "ecd7a6cbc0fba6e31b7f366838bef5004b9145a906b1053b9ae12c8d9cb2fd44"}, {0x81, "8cfee54291d5d8499b8f7c33ae3febfb131f010ccb3ca781e307eace06e63259"}, {0x82, "53231aef6141e021fd28163fdac7c1cddc5d9dbd9328d3ee65b60b2521acc73f"}, {0x83, "7502bdf5aaecb8cec3faec0bdc7b6a6f7d20ef81471c3a047712f79744ebabc7"},
    };
    for (const std::pair<int, const char*>& v : vectors) {
        uint256 hash;
        BOOST_REQUIRE(PQSignatureHash(hash, scriptCode, tx, 0, v.first, txdata));
        BOOST_CHECK_EQUAL(HexStr(hash.begin(), hash.end()), v.second);
    }

    // and at input 1, where SIGHASH_SINGLE signs the second output. These are from a second
    // implementation of the digest, which gives the six above for input 0.
    const std::pair<int, const char*> second[] = {
        {0x01, "482562cfce9acf694b6592e04dc071573527afa3db34adb63a4c7f7ec552a0d9"},
        {0x02, "65aa2f8b0a627b7b21f1c8ff12217a7693f7584a3c4de0a456583b39f9bd1e4a"},
        {0x03, "ef9dae583f31fec63c75c0617fec81bcff549244e3f76bc1905632cbd22e4225"},
        {0x81, "a22e836f5e79eec8ebcb55aef88cf569ac97f98769042c3811da25aa9d4ba074"},
        {0x82, "38d634220881551be27caa27e90f75e96bacf853409ede02234670ae634b329c"},
        {0x83, "109c71b75f6a607b85f3ae075834b380fd0534f1fec0fe6aac637ee51f6e730f"},
    };
    for (const std::pair<int, const char*>& v : second) {
        uint256 hash;
        BOOST_REQUIRE(PQSignatureHash(hash, scriptCode, tx, 1, v.first, txdata));
        BOOST_CHECK_EQUAL(HexStr(hash.begin(), hash.end()), v.second);
    }
}

// A script can run the opcode again on what the stack holds, as often as its opcode limit
// allows, and the checker takes each digest of an input once. Every run is still given the
// digest of its own hash type and its own script code, in whatever order they are asked for.
BOOST_AUTO_TEST_CASE(a_digest_is_taken_once_for_an_input)
{
    // records the digest each verification is given, and verifies nothing
    struct Recording : public TransactionSignatureChecker {
        mutable std::vector<uint256> seen;
        Recording(const CTransaction* tx, unsigned int n, const PrecomputedTransactionData& d) : TransactionSignatureChecker(tx, n, AMOUNT, d) {}
        bool VerifyPQSignature(unsigned char, const valtype&, const valtype&, const uint256& sighash) const
        {
            seen.push_back(sighash);
            return true;
        }
    };

    PQSpend s;
    s.tx.vin.push_back(CTxIn(COutPoint(uint256S("02"), 0)));
    s.others.push_back(CTxOut(5 * COIN, CScript() << OP_TRUE));
    s.tx.vout.push_back(CTxOut(2 * COIN, CScript() << OP_2));
    const CTransaction ctx(s.tx);
    PrecomputedTransactionData txdata(ctx);
    txdata.InitPQ(ctx, s.SpentOutputs());

    const CScript other = CScript() << OP_1 << OP_CHECKSIGPQVERIFY;
    const valtype pubkey = s.key.GetPubKey();
    valtype sig(PQ_FALCON512_SIG_SIZE + 1, 0);
    const int types[] = {0x01, 0x02, 0x03, 0x81, 0x82, 0x83};

    for (unsigned int nIn = 0; nIn < 2; nIn++) {
        // each hash type under one script, the six again in the other order, another script,
        // then the two scripts in turn
        std::vector<std::pair<const CScript*, int> > asks;
        for (int t : types) asks.push_back(std::make_pair(&s.redeemScript, t));
        for (int i = 5; i >= 0; i--) asks.push_back(std::make_pair(&s.redeemScript, types[i]));
        for (int t : types) asks.push_back(std::make_pair(&other, t));
        for (int t : types) {
            asks.push_back(std::make_pair(&s.redeemScript, t));
            asks.push_back(std::make_pair(&other, t));
            asks.push_back(std::make_pair(&other, t));
        }

        Recording checker(&ctx, nIn, txdata);
        std::vector<uint256> expected;
        for (const std::pair<const CScript*, int>& ask : asks) {
            sig.back() = (unsigned char)ask.second;
            BOOST_REQUIRE(checker.CheckPQSig(PQ_ALG_FALCON512, sig, pubkey, *ask.first));
            uint256 hash;
            BOOST_REQUIRE(PQSignatureHash(hash, *ask.first, ctx, nIn, ask.second, txdata));
            expected.push_back(hash);
        }
        BOOST_CHECK_EQUAL(expected.size(), 36U);
        BOOST_CHECK(checker.seen == expected);
        BOOST_CHECK_EQUAL(std::set<uint256>(expected.begin(), expected.end()).size(), 12U);

        // a hash type outside the six has no digest, with the six held
        for (int bad : {0x00, 0x04, 0x41, 0x84, 0xff}) {
            sig.back() = (unsigned char)bad;
            BOOST_CHECK(!checker.CheckPQSig(PQ_ALG_FALCON512, sig, pubkey, s.redeemScript));
        }
        BOOST_CHECK_EQUAL(checker.seen.size(), 36U);
    }

    // SINGLE at an input with no output has no digest each time it is asked for, and the
    // digest of another hash type is not given in its place
    CMutableTransaction mtx(s.tx);
    mtx.vout.resize(1);
    const CTransaction one(mtx);
    PrecomputedTransactionData onedata(one);
    onedata.InitPQ(one, s.SpentOutputs());
    Recording checker(&one, 1, onedata);
    for (int t : {0x03, 0x01, 0x03, 0x83, 0x81, 0x83}) {
        sig.back() = (unsigned char)t;
        BOOST_CHECK_EQUAL(checker.CheckPQSig(PQ_ALG_FALCON512, sig, pubkey, s.redeemScript), (t & 3) != 3);
    }
    BOOST_CHECK_EQUAL(checker.seen.size(), 2U);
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

        const uint256 hash = s.Hash(redeem);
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

    // a Falcon spend is under the existing scriptSig limit either way
    std::string reason;
    BOOST_CHECK(s.tx.vin[0].scriptSig.size() <= 1650);
    BOOST_CHECK(IsStandardTx(s.tx, reason, false, false));
    BOOST_CHECK(IsStandardTx(s.tx, reason, false, true));

    // the allowance is for a post-quantum spend only, which the check of the inputs decides
    CMutableTransaction other(s.tx);
    other.vin[0].scriptSig = CScript() << valtype(520, 0) << valtype(520, 0) << valtype(520, 0) << valtype(520, 0);
    BOOST_CHECK(!IsPQSpend(other.vin[0].scriptSig));
    BOOST_CHECK(!IsStandardTx(other, reason, false, false));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    BOOST_CHECK(IsStandardTx(other, reason, false, true));
    {
        CMutableTransaction create;
        create.nVersion = 1;
        create.vin.resize(1);
        create.vout.assign(1, CTxOut(1, GetScriptForDestination(CScriptID(CScript() << OP_2DROP << OP_2DROP << OP_1))));
        other.vin[0].prevout = COutPoint(create.GetHash(), 0);
        CCoinsView dummy;
        CCoinsViewCache coins(&dummy);
        coins.ModifyCoins(create.GetHash())->FromTx(create, 0);
        BOOST_CHECK(!AreInputsStandard(CTransaction(other), coins));
        other.vin[0].scriptSig = CScript() << valtype(520, 0) << valtype(520, 0) << valtype(520, 0);
        BOOST_CHECK(other.vin[0].scriptSig.size() <= 1650);
        BOOST_CHECK(AreInputsStandard(CTransaction(other), coins));
        other.vin[0].prevout = s.tx.vin[0].prevout;
    }

    // nor for an algorithm that the chain doesn't accept, in a redeem script or in the output
    const unsigned char algs[] = {PQ_ALG_FALCON512, PQ_ALG_SHRINCS};
    for (unsigned int a = 0; a < 2; a++) {
        valtype commit(33, 0);
        commit[0] = algs[a];
        const CScript redeem = GetScriptForPQ(commit);
        CMutableTransaction create;
        create.nVersion = 1;
        create.vin.resize(1);
        create.vout.assign(1, CTxOut(1, GetScriptForDestination(CScriptID(redeem))));
        create.vout.push_back(CTxOut(1, redeem));
        CCoinsView dummy;
        CCoinsViewCache coins(&dummy);
        coins.ModifyCoins(create.GetHash())->FromTx(create, 0);
        for (unsigned int n = 0; n < 2; n++) {
            CMutableTransaction spend(s.tx);
            spend.vin[0].prevout = COutPoint(create.GetHash(), n);
            spend.vin[0].scriptSig = CScript() << valtype(520, 0) << valtype(520, 0) << valtype(520, 0) << valtype(520, 0);
            if (n == 0)
                spend.vin[0].scriptSig << valtype(redeem.begin(), redeem.end());
            BOOST_CHECK(spend.vin[0].scriptSig.size() > 1650);
            BOOST_CHECK(AreInputsStandard(CTransaction(spend), coins));
            BOOST_CHECK(!AreInputsStandard(CTransaction(spend), coins, a != 0, a != 1));
            BOOST_CHECK(AreInputsStandard(CTransaction(spend), coins, a == 0, a == 1));
        }
    }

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

// The script that pays to a key, in the output itself: no 160-bit hash stands between the output and the key
BOOST_AUTO_TEST_CASE(bare_output)
{
    PQSpend s;
    const valtype pubkey = s.key.GetPubKey();
    const valtype commit(s.redeemScript.begin() + 1, s.redeemScript.begin() + 34);

    // the template is the whole script GetScriptForPQ makes, for each algorithm
    for (unsigned char alg : {PQ_ALG_FALCON512, PQ_ALG_SPHINCS128S, PQ_ALG_MLDSA44, PQ_ALG_MLDSA87}) {
        valtype c(commit);
        c[0] = alg;
        const CScript script = GetScriptForPQ(c);
        txnouttype type;
        std::vector<valtype> solutions;
        BOOST_CHECK(Solver(script, type, solutions));
        BOOST_CHECK_EQUAL(type, TX_PQ);
        BOOST_REQUIRE_EQUAL(solutions.size(), 1U);
        BOOST_CHECK(solutions[0] == c);
        BOOST_CHECK_EQUAL(std::string(GetTxnOutputType(type)), "pq");
        CTxDestination dest;
        BOOST_CHECK(!ExtractDestination(script, dest));

        // standard once the opcode is enforced, and Falcon-512 only where it is accepted
        BOOST_CHECK(!IsStandard(script, type));
        BOOST_CHECK(!IsStandard(script, type, false, false, true));
        BOOST_CHECK_EQUAL(IsStandard(script, type, false, true, false), alg != PQ_ALG_FALCON512);
        BOOST_CHECK(IsStandard(script, type, false, true, true));

        BOOST_CHECK(!Solver(CScript(script) << OP_NOP, type, solutions) || type == TX_NONSTANDARD);
        BOOST_CHECK(!Solver(CScript(script.begin(), script.end() - 1), type, solutions) || type == TX_NONSTANDARD);
        BOOST_CHECK(Solver(GetScriptForDestination(CScriptID(script)), type, solutions));
        BOOST_CHECK_EQUAL(type, TX_SCRIPTHASH);
    }
    valtype unknown(commit);
    unknown[0] = 0x04;
    txnouttype type;
    std::vector<valtype> solutions;
    BOOST_CHECK(!Solver(CScript() << unknown << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_DROP << OP_1, type, solutions) || type == TX_NONSTANDARD);

    // spent with the signature and the key, and no script after them
    s.scriptPubKey = s.redeemScript;
    s.sig = s.Sign();
    const CScript withScript = PQSpend::ScriptSig(s.sig, pubkey, s.redeemScript);
    CScript scriptSig = CScript() << valtype(s.sig.begin(), s.sig.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                  << valtype(s.sig.begin() + MAX_SCRIPT_ELEMENT_SIZE, s.sig.end())
                                  << valtype(pubkey.begin(), pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                  << valtype(pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE, pubkey.end());
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(scriptSig, PQ_FLAGS | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_CLEANSTACK | SCRIPT_VERIFY_SIGPUSHONLY | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(withScript, PQ_FLAGS | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_CLEANSTACK), SCRIPT_ERR_PQ_ENCODING);

    // the digest commits to the script of the output, so a signature for the P2SH form does not spend this one
    PQSpend wrapped(s);
    wrapped.scriptPubKey = GetScriptForDestination(CScriptID(s.redeemScript));
    BOOST_CHECK(wrapped.Sign() != s.sig);
    BOOST_CHECK_EQUAL(wrapped.Run(withScript), SCRIPT_ERR_PQ_SIG);

    valtype bad = s.sig;
    bad[100] ^= 1;
    CScript scriptSigBad = CScript() << valtype(bad.begin(), bad.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                     << valtype(bad.begin() + MAX_SCRIPT_ELEMENT_SIZE, bad.end())
                                     << valtype(pubkey.begin(), pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                     << valtype(pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE, pubkey.end());
    BOOST_CHECK_EQUAL(s.Run(scriptSigBad), SCRIPT_ERR_PQ_SIG);
    // before the opcode is enforced anyone can spend it, which is why it is not standard then
    BOOST_CHECK_EQUAL(s.Run(scriptSigBad, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);

    // sigops: nothing for the transaction that creates it, the check's weight for the one that spends it
    CMutableTransaction create;
    create.nVersion = 1;
    create.vin.resize(1);
    valtype slh(commit);
    slh[0] = PQ_ALG_SPHINCS128S;
    const CScript slhScript = GetScriptForPQ(slh);
    create.vout.assign(1, CTxOut(1, slhScript));
    create.vout.push_back(CTxOut(1, GetScriptForDestination(CKeyID(uint160()))));
    BOOST_CHECK_EQUAL(GetLegacySigOpCount(CTransaction(create), true), 1U);
    CMutableTransaction spend;
    spend.nVersion = 1;
    spend.vin.assign(1, CTxIn(COutPoint(create.GetHash(), 0)));
    spend.vout.assign(1, CTxOut(COIN, GetScriptForDestination(CKeyID(uint160()))));
    CCoinsView dummy;
    CCoinsViewCache coins(&dummy);
    coins.ModifyCoins(create.GetHash())->FromTx(create, 0);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, SCRIPT_VERIFY_P2SH), 1 * WITNESS_SCALE_FACTOR);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, PQ_FLAGS), (1 + PQ_SPHINCS128S_SIGOPS) * WITNESS_SCALE_FACTOR);

    // a scriptSig over the usual limit is standard for this output, and for no other kind
    for (int i = 0; i < 15; i++) spend.vin[0].scriptSig << valtype(520, 0);
    spend.vin[0].scriptSig << valtype(57, 0) << valtype(32, 0);
    std::string reason;
    BOOST_CHECK(spend.vin[0].scriptSig.size() > 1650 && spend.vin[0].scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
    BOOST_CHECK(!IsStandardTx(spend, reason, false, false));
    BOOST_CHECK(IsStandardTx(spend, reason, false, true));
    BOOST_CHECK(AreInputsStandard(CTransaction(spend), coins));
    spend.vin[0].prevout.n = 1;
    BOOST_CHECK(!AreInputsStandard(CTransaction(spend), coins));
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
        // the bare output is standard only where SHRINCS is accepted
        txnouttype type;
        BOOST_CHECK(!IsStandard(s.redeemScript, type, false, true, true, false));
        BOOST_CHECK_EQUAL(type, TX_PQ);
        BOOST_CHECK(IsStandard(s.redeemScript, type, false, true, false, true));
        BOOST_CHECK(!IsStandard(s.redeemScript, type, false, false, true, true));
        BOOST_CHECK(scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
        BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), PQ_SHRINCS_SIGOPS);
        BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, false), 0U);
        BOOST_CHECK(PQ_SHRINCS_SIGOPS != PQ_SPHINCS128S_SIGOPS);
        BOOST_CHECK_EQUAL(PQ_SHRINCS_SIGOPS, 16U);
        // the signature is over the digest under the context, and the hash type is not part of it
        const uint256 hash = s.Hash(s.redeemScript, s.shrincsSig.back());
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


namespace {

struct ErrName { ScriptError err; const char* name; };
const ErrName SPEND_ERRORS[] = {
    {SCRIPT_ERR_OK, "OK"}, {SCRIPT_ERR_PQ_COMMITMENT, "PQ_COMMITMENT"}, {SCRIPT_ERR_PQ_ENCODING, "PQ_ENCODING"},
    {SCRIPT_ERR_PQ_PUBKEY, "PQ_PUBKEY"}, {SCRIPT_ERR_PQ_SIG, "PQ_SIG"}, {SCRIPT_ERR_PQ_CODESEPARATOR, "PQ_CODESEPARATOR"},
    {SCRIPT_ERR_MINIMALDATA, "MINIMALDATA"}, {SCRIPT_ERR_CLEANSTACK, "CLEANSTACK"}, {SCRIPT_ERR_SIG_PUSHONLY, "SIG_PUSHONLY"},
    {SCRIPT_ERR_INVALID_STACK_OPERATION, "INVALID_STACK_OPERATION"},
};

std::string SpendErrorName(ScriptError err)
{
    for (const ErrName& e : SPEND_ERRORS)
        if (e.err == err) return e.name;
    return "OTHER";
}

/** Input 0 of a serialised transaction against the outputs it spends. */
ScriptError RunSpend(const std::string& txhex, const std::vector<CTxOut>& spent, bool fFalcon)
{
    CDataStream ss(ParseHex(txhex), SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction mtx;
    ss >> mtx;
    BOOST_REQUIRE(ss.empty());
    BOOST_REQUIRE_EQUAL(mtx.vin.size(), spent.size());
    const CTransaction tx(mtx);
    PrecomputedTransactionData txdata(tx);
    txdata.InitPQ(tx, std::vector<CTxOut>(spent));
    unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKSIGPQ;
    if (fFalcon) flags |= SCRIPT_VERIFY_CHECKSIGPQ_FALCON;
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    bool ok = VerifyScript(tx.vin[0].scriptSig, spent[0].scriptPubKey, NULL, flags,
                           TransactionSignatureChecker(&tx, 0, spent[0].nValue, txdata), &err);
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

} // namespace

// Whole spends, as bytes: label, "FALCON" where Falcon-512 is accepted, the spent outputs, the
// transaction, and what input 0 gives.
BOOST_AUTO_TEST_CASE(spend_vectors)
{
    UniValue rows = read_json(std::string(json_tests::checksigpq_spends, json_tests::checksigpq_spends + sizeof(json_tests::checksigpq_spends)));
    unsigned int n = 0, accepted = 0;
    for (unsigned int i = 0; i < rows.size(); i++) {
        const UniValue& row = rows[i];
        if (row.size() != 5) continue;
        std::vector<CTxOut> spent;
        for (unsigned int j = 0; j < row[2].size(); j++) {
            const std::vector<unsigned char> script = ParseHex(row[2][j][1].get_str());
            spent.push_back(CTxOut(row[2][j][0].get_int64(), CScript(script.begin(), script.end())));
        }
        const ScriptError err = RunSpend(row[3].get_str(), spent, row[1].get_str() == "FALCON");
        BOOST_CHECK_MESSAGE(SpendErrorName(err) == row[4].get_str(), row[0].get_str() << ": " << SpendErrorName(err));
        n++;
        accepted += err == SCRIPT_ERR_OK;
    }
    BOOST_CHECK_EQUAL(n, SPEND_VECTORS);
    BOOST_CHECK_EQUAL(accepted, SPEND_VECTORS_ACCEPTED);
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

// CheckInputs gathers the spent outputs for every place the opcode can run from, and not otherwise
BOOST_FIXTURE_TEST_CASE(checkinputs_gathers_where_the_opcode_runs, TestChain240Setup)
{
    LOCK(cs_main);
    const unsigned int flags = PQ_FLAGS | SCRIPT_VERIFY_WITNESS;
    enum { REDEEM, OUTPUT, SCRIPTSIG, WITNESS, WITNESS_P2SH, ECDSA, ECDSA_THEN_REDEEM, PLACES };

    CCoinsViewCache view(pcoinsTip);
    for (int where = 0; where < PLACES; where++) {
        PQSpend s;
        const valtype pk = s.key.GetPubKey();
        const CScript script = s.redeemScript;
        const valtype commit(script.begin() + 1, script.begin() + 34);
        const CScript keyScript = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
        uint256 program;
        CSHA256().Write(&script[0], script.size()).Finalize(program.begin());
        const CScript v0 = CScript() << OP_0 << ToByteVector(program);

        CScript spk, code = script;
        switch (where) {
        case REDEEM: case ECDSA_THEN_REDEEM: spk = GetScriptForDestination(CScriptID(script)); break;
        case OUTPUT: spk = script; break;
        case SCRIPTSIG:
            spk = CScript() << OP_2DROP << OP_2DROP << OP_DROP << OP_1;
            code = CScript() << commit << OP_CHECKSIGPQVERIFY;
            break;
        case WITNESS: spk = v0; break;
        case WITNESS_P2SH: spk = GetScriptForDestination(CScriptID(v0)); break;
        case ECDSA: spk = keyScript; break;
        }

        // the outputs spent: the one under test last, after an ECDSA one in the two-input case
        CMutableTransaction prev;
        prev.nVersion = 1;
        prev.nLockTime = where;
        prev.vout.push_back(CTxOut(10 * COIN, keyScript));
        prev.vout.push_back(CTxOut(10 * COIN, spk));
        view.ModifyCoins(prev.GetHash())->FromTx(prev, 1);

        const unsigned int pqIn = where == ECDSA_THEN_REDEEM ? 1 : 0;
        s.tx.vin.resize(pqIn + 1);
        s.tx.vin[0].prevout = COutPoint(prev.GetHash(), where == ECDSA_THEN_REDEEM ? 0 : 1);
        s.tx.vin[pqIn].prevout = COutPoint(prev.GetHash(), 1);

        valtype sig;
        if (where != ECDSA) {
            const CTransaction ctx(s.tx);
            PrecomputedTransactionData txdata(ctx);
            std::vector<CTxOut> spent;
            for (const CTxIn& in : s.tx.vin)
                spent.push_back(prev.vout[in.prevout.n]);
            txdata.InitPQ(ctx, std::move(spent));
            uint256 hash;
            BOOST_REQUIRE(PQSignatureHash(hash, code, ctx, pqIn, SIGHASH_ALL, txdata));
            const valtype msg = PQFalconMessage(hash);
            do {
                BOOST_REQUIRE(s.key.Sign(msg.data(), msg.size(), sig));
            } while (sig.size() > PQ_FALCON512_SIG_SIZE);
            sig.resize(PQ_FALCON512_SIG_SIZE, 0);
            sig.push_back((unsigned char)SIGHASH_ALL);
        }

        for (int altered = 0; altered < 2; altered++) {
            CMutableTransaction tx(s.tx);
            if (where == ECDSA || where == ECDSA_THEN_REDEEM) {
                valtype vchSig;
                BOOST_REQUIRE(coinbaseKey.Sign(SignatureHash(keyScript, tx, 0, SIGHASH_ALL, 0, SIGVERSION_BASE), vchSig));
                vchSig.push_back((unsigned char)SIGHASH_ALL);
                tx.vin[0].scriptSig = CScript() << vchSig;
            }
            if (where != ECDSA) {
                valtype sg(sig);
                sg[100] ^= altered;
                const size_t cut = MAX_SCRIPT_ELEMENT_SIZE;
                const valtype s1(sg.begin(), sg.begin() + cut), s2(sg.begin() + cut, sg.end());
                const valtype k1(pk.begin(), pk.begin() + cut), k2(pk.begin() + cut, pk.end());
                const CScript pushes = CScript() << s1 << s2 << k1 << k2;
                CTxIn& in = tx.vin[pqIn];
                switch (where) {
                case REDEEM: case ECDSA_THEN_REDEEM: in.scriptSig = pushes + (CScript() << ToByteVector(script)); break;
                case OUTPUT: in.scriptSig = pushes; break;
                case SCRIPTSIG: in.scriptSig = pushes + code; break;
                case WITNESS_P2SH: in.scriptSig = CScript() << ToByteVector(v0); // fall through
                case WITNESS:
                    in.scriptWitness.stack = {s1, s2, k1, k2, ToByteVector(script)};
                    break;
                }
            }

            const CTransaction ctx(tx);
            PrecomputedTransactionData txdata(ctx);
            CValidationState state;
            const bool ok = CheckInputs(ctx, state, view, true, flags, false, txdata, NULL);
            // a signature in the scriptSig is inside the script it would sign, so none passes there
            BOOST_CHECK_MESSAGE(ok == (where == ECDSA || (altered == 0 && where != SCRIPTSIG)), "place " << where << " altered " << altered << ": " << state.GetRejectReason());
            BOOST_CHECK_MESSAGE(txdata.m_pq_ready == (where != ECDSA), "place " << where << " gathered " << txdata.m_pq_ready);
        }
    }
}

BOOST_FIXTURE_TEST_CASE(block_sigop_limit, TestChain240Setup)
{
    CScript scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    const unsigned int nLimit = MAX_BLOCK_SIGOPS_COST / WITNESS_SCALE_FACTOR;

    // The opcode is counted where it runs. Outputs holding nPQ of them at the SLH-DSA weight are
    // created in one block, which counts them as nothing, and spent in the next by a transaction
    // whose output holds OP_CHECKSIG for the rest of n. With the coinbase's one sigop, nLimit is
    // one over and nLimit - 1 is at the limit.
    const unsigned int nPQ = (nLimit - 1) / PQ_SPHINCS128S_SIGOPS;
    const unsigned int nPerOutput = 200; // with the OP_NOP, the 201 opcodes a script may run
    for (int i = 0; i < 2; i++) {
        const unsigned int n = nLimit - i;
        CMutableTransaction create;
        create.nVersion = 1;
        create.vin.resize(1);
        create.vin[0].prevout = COutPoint(coinbaseTxns[i].GetHash(), 0);
        for (unsigned int left = nPQ; left > 0;) {
            const unsigned int here = std::min(left, nPerOutput);
            left -= here;
            // a commitment left for a soft fork, which every check passes. The OP_NOP is
            // there so that the first check is counted as the others are.
            CScript script = CScript() << valtype(33, PQ_ALG_UPGRADE_MIN) << OP_NOP;
            for (unsigned int k = 0; k < here; k++) script << OP_CHECKSIGPQVERIFY;
            create.vout.push_back(CTxOut(COIN, script));
        }
        BOOST_CHECK_EQUAL(GetLegacySigOpCount(CTransaction(create), true), 0U);

        valtype vchSig;
        uint256 hash = SignatureHash(scriptCoinbase, create, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        create.vin[0].scriptSig << vchSig;
        CBlock created = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, create), scriptCoinbase);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == created.GetHash());

        CMutableTransaction tx;
        tx.nVersion = 1;
        for (unsigned int k = 0; k < create.vout.size(); k++) tx.vin.push_back(CTxIn(COutPoint(create.GetHash(), k)));
        tx.vout.resize(1);
        tx.vout[0].nValue = COIN;
        valtype ops(n - nPQ * PQ_SPHINCS128S_SIGOPS, (unsigned char)OP_CHECKSIG);
        tx.vout[0].scriptPubKey = CScript(ops.begin(), ops.end());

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
    // and not where it is created, which checks nothing
    BOOST_CHECK_EQUAL(GetLegacySigOpCount(CTransaction(create), true), 0U);
    BOOST_CHECK_EQUAL(GetLegacySigOpCount(CTransaction(create), false), 0U);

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
    const int nRequired = params.nDeploymentThreshold;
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

    // the miner's own blocks reach the threshold, and it keeps the flag
    for (int i = 1; i < nRequired - 1; i++)
        CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK(!IsCheckSigPQEnabled(chainActive.Tip(), Params()));
    CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 0x44);
    BOOST_CHECK_EQUAL(CheckSigPQSignalFlag(chainActive.Tip(), Params()), 0x40);
    CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 0x44);

    // the opcode is enforced when the lock-in period ends
    const int nLockIn = Params().GetConsensus(0).nCheckSigPQLockIn;
    BOOST_REQUIRE(nLockIn > 2);
    for (int i = 0; i < nLockIn - 2; i++)
        CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK(!IsCheckSigPQEnabled(chainActive.Tip(), Params()));
    CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK(IsCheckSigPQEnabled(chainActive.Tip(), Params()));

    // and does not signal where it is enforced by height
    UpdateRegtestCheckSigPQHeight(0);
    BOOST_CHECK_EQUAL(CheckSigPQSignalFlag(chainActive[nStart], Params()), 0);
}

BOOST_FIXTURE_TEST_CASE(version_signalling, TestChain240Setup)
{
    // off by height, so only signalling can enable it
    UpdateRegtestCheckSigPQHeight(std::numeric_limits<int>::max());
    const Consensus::Params& params = Params().GetConsensus(chainActive.Height());
    const int nRequired = params.nDeploymentThreshold;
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

    // the block that meets it locks the rule in, with other flags set too
    ForceSetArg("-blockversion", "116"); // 0x74
    CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 0x74);

    // and the rule applies a lock-in period later, without further signalling
    ForceSetArg("-blockversion", "4");
    for (int i = 0; i < Params().GetConsensus(0).nCheckSigPQLockIn; i++)
        CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK(IsCheckSigPQEnabled(chainActive.Tip(), Params()));
    BOOST_CHECK(!IsCheckSigPQEnabled(chainActive.Tip()->pprev, Params()));

    // and it stays on when the window no longer meets the threshold
    for (int i = 0; i < params.nMajorityWindow - nRequired + 10; i++)
        CreateAndProcessBlock(noTxns, scriptCoinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBaseVersion(), 4);
    BOOST_CHECK_EQUAL(chainActive.Height(), 243 + params.nMajorityWindow + 10 + Params().GetConsensus(0).nCheckSigPQLockIn);
    BOOST_CHECK(IsCheckSigPQEnabled(chainActive.Tip(), Params()));

    UpdateRegtestCheckSigPQHeight(0);
}

BOOST_AUTO_TEST_CASE(lock_in_floor)
{
    Consensus::Params params = Params(CBaseChainParams::MAIN).GetConsensus(0);
    BOOST_CHECK_EQUAL(params.nDeploymentThreshold, 1900);
    // the flag is not configured on mainnet
    BOOST_CHECK(params.HasCheckSigPQLockInFloor());

    params.nCheckSigPQSignalFlag = 0x40;
    BOOST_CHECK(!params.HasCheckSigPQLockInFloor());
    params.nCheckSigPQLockIn = params.nMajorityWindow - 1;
    BOOST_CHECK(!params.HasCheckSigPQLockInFloor());
    params.nCheckSigPQLockIn = params.nMajorityWindow;
    BOOST_CHECK(params.HasCheckSigPQLockInFloor());
}

namespace {
struct RegtestSetup : public BasicTestingSetup {
    RegtestSetup() : BasicTestingSetup(CBaseChainParams::REGTEST) {}
};

// A block as the count sees it, and the state counted afresh from its own window
struct SignalBlock {
    int nParent;
    int nHeight;
    bool fSignals;
    bool fMetBy; // the threshold has been met at the height above this block or at one before it
};
}

// The state is kept as a running count and cached on the block index. Here it is counted afresh
// for every block of a tree of branches, a window at a time, and the cached answers are asked
// for from an empty cache four times: for blocks at random, for every block from the tips down
// as after a restart, for every block from the first up as blocks arrive, and at random again.
BOOST_FIXTURE_TEST_CASE(activation_state_on_random_branches, RegtestSetup)
{
    UpdateRegtestCheckSigPQHeight(std::numeric_limits<int>::max());
    const Consensus::Params& base = Params().GetConsensus(0);
    const int nStart = base.nCheckSigPQStartHeight;
    const int nExpiry = base.nCheckSigPQExpiryHeight;
    const int nLockIn = base.nCheckSigPQLockIn;
    const int nFlag = base.nCheckSigPQSignalFlag;
    const int nWindow = Params().GetConsensus(nStart).nMajorityWindow;
    const int nThreshold = Params().GetConsensus(nStart).nDeploymentThreshold;
    BOOST_REQUIRE(nFlag == 0x40 && nStart > 0 && nExpiry > nStart + nWindow && nThreshold < nWindow);
    const int nTrunk = nExpiry + nLockIn + 400;

    uint64_t nState = 0x9e3779b97f4a7c15ULL;
    auto rnd = [&nState](uint64_t n) {
        nState ^= nState << 13; nState ^= nState >> 7; nState ^= nState << 17;
        return (nState >> 11) % n;
    };
    static const int anDensity[] = {0, 500, 700, 740, 750, 760, 800, 1000}; // signalling blocks in a thousand

    int nAsked = 0, nWrong = 0, nLatchedBranches = 0, nUnlatchedBranches = 0;
    for (int nTrial = 0; nTrial < 12; nTrial++) {
        std::deque<CBlockIndex> vIndex;
        std::vector<SignalBlock> vBlock;
        auto add = [&](int nParent, bool fSignals) {
            vIndex.emplace_back();
            CBlockIndex& index = vIndex.back();
            index.pprev = nParent < 0 ? NULL : &vIndex[nParent];
            index.nHeight = nParent < 0 ? 0 : vIndex[nParent].nHeight + 1;
            // the flag is tested alone: every other bit of the base version, the AuxPoW flag and the chain ID are at random
            index.nVersion = (int32_t)(rnd(256) & ~nFlag) | (fSignals ? nFlag : 0) | (rnd(2) ? CPureBlockHeader::VERSION_AUXPOW : 0)
                             | (rnd(2) ? 0x62 * CPureBlockHeader::VERSION_CHAIN_START : 0);
            index.BuildSkip();
            SignalBlock block;
            block.nParent = nParent;
            block.nHeight = index.nHeight;
            block.fSignals = fSignals;
            // the window that ends at this block, which is the count for the block above it
            int nCount = 0;
            if (block.nHeight >= nStart) {
                if (fSignals)
                    nCount++;
                int nWalk = nParent;
                for (int i = 1; i < nWindow && nWalk >= 0 && vBlock[nWalk].nHeight >= nStart; i++) {
                    if (vBlock[nWalk].fSignals)
                        nCount++;
                    nWalk = vBlock[nWalk].nParent;
                }
            }
            block.fMetBy = (nCount >= nThreshold && block.nHeight + 1 < nExpiry) || (nParent >= 0 && vBlock[nParent].fMetBy);
            vBlock.push_back(block);
            return (int)vBlock.size() - 1;
        };

        // the trunk: four that sit on a boundary, then segments of random density
        int nTip = -1;
        int nSegment = 0, nDensity = 0;
        for (int nHeight = 0; nHeight < nTrunk; nHeight++) {
            bool fSignals;
            if (nTrial == 0)        // the threshold exactly, as early as it can be met
                fSignals = nHeight >= nStart && nHeight < nStart + nThreshold;
            else if (nTrial == 1)   // one short of it
                fSignals = nHeight >= nStart && nHeight < nStart + nThreshold - 1;
            else if (nTrial == 2)   // met at the last height below the expiry height
                fSignals = nHeight >= nExpiry - 1 - nThreshold && nHeight < nExpiry - 1;
            else if (nTrial == 3)   // and one block too late
                fSignals = nHeight >= nExpiry - nThreshold && nHeight < nExpiry;
            else {
                if (nSegment == 0) {
                    nSegment = 20 + rnd(400);
                    nDensity = anDensity[rnd(8)];
                }
                nSegment--;
                fSignals = (int)rnd(1000) < nDensity;
            }
            nTip = add(nTip, fSignals);
        }
        // branches off any block, and off each other
        for (int nBranch = 0; nBranch < 14; nBranch++) {
            int nAt = rnd(vBlock.size());
            const int nLength = 1 + rnd(1200);
            nDensity = anDensity[rnd(8)];
            for (int i = 0; i < nLength; i++)
                nAt = add(nAt, (int)rnd(1000) < nDensity);
        }

        const int nBlocks = (int)vBlock.size();
        auto ask = [&](int i) {
            const SignalBlock& block = vBlock[i];
            // enforced for the block above this one: the threshold met by the height nLockIn below it
            int nBack = i;
            for (int k = 0; k < nLockIn && nBack >= 0; k++)
                nBack = vBlock[nBack].nParent;
            const bool fEnabled = nBack >= 0 && vBlock[nBack].fMetBy;
            const int nHeight = block.nHeight + 1;
            const int nSignal = (nHeight < nStart || (nHeight >= nExpiry && !block.fMetBy)) ? 0 : nFlag;
            nAsked += 2;
            if (IsCheckSigPQEnabled(&vIndex[i], Params()) != fEnabled) {
                if (nWrong++ == 0)
                    BOOST_ERROR("trial " << nTrial << ": enforcement above height " << block.nHeight << " is not " << fEnabled);
            }
            if (CheckSigPQSignalFlag(&vIndex[i], Params()) != nSignal) {
                if (nWrong++ == 0)
                    BOOST_ERROR("trial " << nTrial << ": the flag of a block above height " << block.nHeight << " is not " << nSignal);
            }
        };
        auto forget = [&]() {
            for (CBlockIndex& index : vIndex)
                index.fCheckSigPQLatched = index.fCheckSigPQLatchComputed = false;
        };

        for (int i = 0; i < nBlocks; i++)       // blocks at random
            ask(rnd(nBlocks));
        forget();
        for (int i = nBlocks - 1; i >= 0; i--)  // from the tips down, so that each branch is counted in one run
            ask(i);
        forget();
        for (int i = 0; i < nBlocks; i++)       // from the first block up, one window for each
            ask(i);
        forget();
        for (int i = 0; i < nBlocks; i++)       // at random again
            ask(rnd(nBlocks));

        std::vector<bool> vfParent(nBlocks, false);
        for (int i = 1; i < nBlocks; i++)
            vfParent[vBlock[i].nParent] = true;
        for (int i = 0; i < nBlocks; i++) {
            if (!vfParent[i])
                (vBlock[i].fMetBy ? nLatchedBranches : nUnlatchedBranches)++;
        }
    }
    BOOST_CHECK_EQUAL(nWrong, 0);
    // both outcomes are among the branches
    BOOST_CHECK(nLatchedBranches > 10 && nUnlatchedBranches > 10);
    BOOST_TEST_MESSAGE("asked " << nAsked << " times, " << nLatchedBranches << " branches met the threshold and " << nUnlatchedBranches << " did not");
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

    // A block of txns, true if it is the tip after. It is built from a template over the mempool,
    // which checks what the mempool holds against the next block as a miner's does, and holds
    // none of it. CreateAndProcessBlock leaves those transactions out and keeps their fees in
    // the coinbase, so a block it builds while the mempool holds one is invalid.
    bool Mine(const std::vector<CMutableTransaction>& txns)
    {
        const CChainParams& chainparams = Params();
        std::unique_ptr<CBlockTemplate> pblocktemplate = BlockAssembler(chainparams).CreateNewBlock(scriptCoinbase, true);
        CBlock& block = pblocktemplate->block;
        block.vtx.resize(1);
        CMutableTransaction coinbase(*block.vtx[0]);
        coinbase.vout[0].nValue += pblocktemplate->vTxFees[0];
        block.vtx[0] = MakeTransactionRef(coinbase);
        for (const CMutableTransaction& tx : txns)
            block.vtx.push_back(MakeTransactionRef(tx));
        unsigned int nExtraNonce = 0;
        IncrementExtraNonce(&block, chainActive.Tip(), nExtraNonce);
        while (!CheckProofOfWork(block.GetPoWHash(), block.nBits, chainparams.GetConsensus(0)))
            ++block.nNonce;
        ProcessNewBlock(chainparams, std::make_shared<const CBlock>(block), true, NULL);
        return chainActive.Tip()->GetBlockHash() == block.GetHash();
    }

    bool Mine(const CMutableTransaction& tx)
    {
        return Mine(std::vector<CMutableTransaction>(1, tx));
    }

    void MineEmpty(int n)
    {
        for (int i = 0; i < n; i++)
            BOOST_REQUIRE(Mine(std::vector<CMutableTransaction>()));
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

    // An opening of the claim of x for scriptTo that MineOutput put at nClaimHeight, which is the
    // first output of the block's second transaction, signed by signer as signmessage signs
    static CScript OpeningOf(const valtype& x, const CScript& scriptTo, int nClaimHeight, const CKey& signer)
    {
        CPQClaim claim;
        BOOST_REQUIRE(PQParseClaim(PQClaimScript(x, scriptTo), claim));
        valtype vchSig;
        BOOST_REQUIRE(signer.SignCompact(PQOpeningHash(claim), vchSig));
        return PQOpeningScript(nClaimHeight, 1, 0, vchSig);
    }

    // spend an output locked to the hash of the redeem script that pays to the hash of key
    CMutableTransaction SpendWrapped(const COutPoint& prevout, const CScript& scriptTo, CAmount nValue)
    {
        CMutableTransaction tx;
        tx.nVersion = 1;
        tx.vin.resize(1);
        tx.vin[0].prevout = prevout;
        tx.vout.push_back(CTxOut(nValue, scriptTo));
        valtype vchSig;
        uint256 hash = SignatureHash(scriptKey, tx, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(key.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        tx.vin[0].scriptSig << vchSig << ToByteVector(key.GetPubKey()) << ToByteVector(scriptKey);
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

    // before the rule, an output is spent as it always was. another key's, since that puts the key on chain
    CKey other;
    other.MakeNewKey(true);
    COutPoint coin2 = FundTo(GetScriptForDestination(other.GetPubKey().GetID()), nValue);
    BOOST_CHECK(Mine(SpendMany({{coin2, &other}}, {CTxOut(nValue - COIN, scriptThief)})));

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

BOOST_FIXTURE_TEST_CASE(key_forms, BasicTestingSetup)
{
    CKey key;
    key.MakeNewKey(true);
    const valtype compressed = ToByteVector(key.GetPubKey());
    CPubKey pubkey = key.GetPubKey();
    BOOST_REQUIRE(pubkey.Decompress());
    const valtype full = ToByteVector(pubkey);
    valtype hybrid = full;
    hybrid[0] = 6 | (full[64] & 1);

    // any form of a key gives all three
    const std::vector<valtype> forms = PQKeyForms(compressed);
    BOOST_REQUIRE_EQUAL(forms.size(), 3U);
    BOOST_CHECK(forms[0] == full && forms[1] == compressed && forms[2] == hybrid);
    BOOST_CHECK(PQKeyForms(full) == forms);
    BOOST_CHECK(PQKeyForms(hybrid) == forms);

    // what is not a key is itself: a script, a point off the curve, a key cut short
    const valtype script = ToByteVector(CScript() << OP_1);
    BOOST_CHECK(PQKeyForms(script) == std::vector<valtype>(1, script));
    valtype off(33, 0);
    off[0] = 2;
    BOOST_CHECK(PQKeyForms(off) == std::vector<valtype>(1, off));
    const valtype cut(compressed.begin(), compressed.end() - 1);
    BOOST_CHECK(PQKeyForms(cut) == std::vector<valtype>(1, cut));
}

BOOST_FIXTURE_TEST_CASE(claim_after_the_key_is_passed_over, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    const valtype x = ToByteVector(key.GetPubKey());
    COutPoint coin = Fund(nValue);
    COutPoint coin2 = Fund(nValue);

    // the same key in its uncompressed form, and the key the coinbases pay
    CKey keyFull;
    keyFull.Set(key.begin(), key.end(), false);
    COutPoint coinFull = FundTo(GetScriptForDestination(keyFull.GetPubKey().GetID()), nValue);
    COutPoint coinMined = FundTo(GetScriptForDestination(coinbaseKey.GetPubKey().GetID()), nValue);

    // one spend below the height puts the key on chain
    BOOST_CHECK(Mine(Spend(coin2, scriptDest, nValue)));
    UpdateRegtestPQRescue(chainActive.Height() + 4, 2);

    // anyone can claim under it now, in either form, and the owner's claim is as late
    MineOutput(PQClaimScript(x, scriptThief));
    MineOutput(PQClaimScript(ToByteVector(keyFull.GetPubKey()), scriptThief));
    MineOutput(PQClaimScript(ToByteVector(coinbaseKey.GetPubKey()), scriptThief));
    MineOutput(PQClaimScript(x, scriptDest));
    MineEmpty(2);

    // none of them holds the outputs to a destination
    const CScript scriptElsewhere = GetScriptForDestination(CScriptID(CScript() << OP_3));
    BOOST_CHECK(Mine(Spend(coin, scriptElsewhere, nValue)));
    BOOST_CHECK(Mine(SpendMany({{coinFull, &keyFull}}, {CTxOut(nValue, scriptElsewhere)})));
    BOOST_CHECK(Mine(SpendMany({{coinMined, &coinbaseKey}}, {CTxOut(nValue, scriptElsewhere)})));
}

BOOST_FIXTURE_TEST_CASE(claim_before_the_key_holds, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    COutPoint coin2 = Fund(nValue);

    // claimed, and then spent from below the height once the claim is the depth below the key
    MineOutput(PQClaimScript(ToByteVector(key.GetPubKey()), scriptDest));
    MineEmpty(1);
    BOOST_CHECK(Mine(Spend(coin2, scriptThief, nValue)));
    MineOutput(PQClaimScript(ToByteVector(key.GetPubKey()), scriptThief));
    UpdateRegtestPQRescue(chainActive.Height() + 1, 2);

    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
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

BOOST_FIXTURE_TEST_CASE(opening_encoding, BasicTestingSetup)
{
    CKey key;
    key.MakeNewKey(true);
    const valtype x = ToByteVector(key.GetPubKey());
    CPQClaim claim;
    BOOST_REQUIRE(PQParseClaim(PQClaimScript(x, CScript() << OP_1), claim));

    // what is signed is the text signmessage takes, hashed as it hashes it
    const std::string text = PQOpeningText(claim);
    BOOST_CHECK_EQUAL(text.size(), 102U);
    BOOST_CHECK_EQUAL(text, "pq-rescue " + HexStr(claim.tag) + HexStr(claim.dest.begin(), claim.dest.end()));
    CHashWriter ss(SER_GETHASH, 0);
    ss << strPQOpeningMagic << text;
    BOOST_CHECK(PQOpeningHash(claim) == ss.GetHash());

    valtype vchSig;
    BOOST_REQUIRE(key.SignCompact(PQOpeningHash(claim), vchSig));
    const CScript script = PQOpeningScript(1234, 5, 6, vchSig);
    BOOST_CHECK_EQUAL(script.size(), 3 + PQ_OPENING_SIZE);
    BOOST_CHECK(script.size() <= MAX_OP_RETURN_RELAY);
    CPQOpening opening;
    BOOST_REQUIRE(PQParseOpening(script, opening));
    BOOST_CHECK_EQUAL(opening.nHeight, 1234U);
    BOOST_CHECK_EQUAL(opening.nTx, 5U);
    BOOST_CHECK_EQUAL(opening.nOut, 6U);
    BOOST_CHECK(opening.vchSig == vchSig);
    // little-endian, after the marker
    BOOST_CHECK(valtype(script.begin() + 3, script.begin() + 9) == ParseHex("5052d2040000"));

    // it recovers the claim's key
    valtype recovered;
    BOOST_CHECK(PQOpeningKey(claim, opening, recovered));
    BOOST_CHECK(recovered == x);

    // another key opens nothing, and nor does the key signing for another destination
    CKey other;
    other.MakeNewKey(true);
    BOOST_REQUIRE(other.SignCompact(PQOpeningHash(claim), vchSig));
    BOOST_REQUIRE(PQParseOpening(PQOpeningScript(1234, 5, 6, vchSig), opening));
    BOOST_CHECK(!PQOpeningKey(claim, opening, recovered));
    CPQClaim elsewhere;
    BOOST_REQUIRE(PQParseClaim(PQClaimScript(x, CScript() << OP_2), elsewhere));
    BOOST_REQUIRE(key.SignCompact(PQOpeningHash(elsewhere), vchSig));
    BOOST_REQUIRE(PQParseOpening(PQOpeningScript(1234, 5, 6, vchSig), opening));
    BOOST_CHECK(!PQOpeningKey(claim, opening, recovered));
    BOOST_CHECK(PQOpeningKey(elsewhere, opening, recovered));

    // an uncompressed key is recovered in that serialization
    CKey full;
    full.MakeNewKey(false);
    const valtype xFull = ToByteVector(full.GetPubKey());
    BOOST_REQUIRE_EQUAL(xFull.size(), 65U);
    CPQClaim claimFull;
    BOOST_REQUIRE(PQParseClaim(PQClaimScript(xFull, CScript() << OP_1), claimFull));
    BOOST_REQUIRE(full.SignCompact(PQOpeningHash(claimFull), vchSig));
    BOOST_REQUIRE(PQParseOpening(PQOpeningScript(1, 1, 0, vchSig), opening));
    BOOST_CHECK(PQOpeningKey(claimFull, opening, recovered));
    BOOST_CHECK(recovered == xFull);

    // the header byte is one of the eight signmessage makes
    valtype data(script.begin() + 3, script.end());
    for (unsigned char header : {26, 35, 0, 255}) {
        data[14] = header;
        BOOST_CHECK(!PQParseOpening(CScript() << OP_RETURN << data, opening));
    }
    for (unsigned char header = 27; header <= 34; header++) {
        data[14] = header;
        BOOST_CHECK(PQParseOpening(CScript() << OP_RETURN << data, opening));
    }

    // other data carriers are not openings, and a claim is not one
    BOOST_CHECK(!PQParseOpening(CScript() << OP_RETURN << valtype(PQ_OPENING_SIZE, 0), opening));
    BOOST_CHECK(!PQParseOpening(CScript() << OP_RETURN << valtype(data.begin(), data.end() - 1), opening));
    BOOST_CHECK(!PQParseOpening(CScript(script) << OP_1, opening));
    BOOST_CHECK(!PQParseOpening(PQClaimScript(x, CScript() << OP_1), opening));
}

BOOST_FIXTURE_TEST_CASE(a_claim_its_maker_cannot_open_is_displaced, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    COutPoint coin2 = Fund(nValue);
    const int N = 3, W = 5;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    // someone who has the public key, read from an extended public key, claims it first
    MineOutput(PQClaimScript(x, scriptThief));
    // the owner claims after
    MineOutput(PQClaimScript(x, scriptDest));
    const int nClaimHeight = chainActive.Height();
    MineEmpty(N);

    // the owner opens theirs below the height, which the first claim's maker cannot do for their own
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight, key));
    const int nOpenHeight = chainActive.Height();
    BOOST_CHECK(nOpenHeight - nClaimHeight >= N);
    UpdateRegtestPQRescue(nOpenHeight + 1, N, W);

    // the first claim holds in every block less than W above the opening
    MineEmpty(W - 2);
    BOOST_CHECK_EQUAL(chainActive.Height() + 1 - nOpenHeight, W - 1);
    BOOST_CHECK(!Mine(Spend(coin, scriptDest, nValue)));

    // and from W above it the owner's claim counts, though the window ends above the height
    MineEmpty(1);
    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
    BOOST_CHECK(!Mine(Spend(coin2, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin2, scriptDest, nValue)));
}

// The owner's claim is second and its opening goes in the block nAbove above the rescue height,
// which is at it for 0. True if the owner's claim is the claim once the window has passed.
static bool OpenedAt(RescueSetup& s, int nAbove)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = s.Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(s.key.GetPubKey());

    s.MineOutput(PQClaimScript(x, s.scriptThief));
    s.MineOutput(PQClaimScript(x, s.scriptDest));
    const int nClaimHeight = chainActive.Height();
    s.MineEmpty(N + 2);
    const int nRescueHeight = chainActive.Height() + 2;
    UpdateRegtestPQRescue(nRescueHeight, N, W);
    s.MineEmpty(1 + nAbove);
    s.MineOutput(RescueSetup::OpeningOf(x, s.scriptDest, nClaimHeight, s.key));
    BOOST_CHECK_EQUAL(chainActive.Height(), nRescueHeight + nAbove);
    s.MineEmpty(W + 2);

    const bool fOwner = s.Mine(s.Spend(coin, s.scriptDest, nValue));
    // one claim or the other is the claim
    BOOST_CHECK(fOwner || s.Mine(s.Spend(coin, s.scriptThief, nValue)));
    return fOwner;
}

BOOST_FIXTURE_TEST_CASE(an_opening_below_the_height_counts, RescueSetup)
{
    BOOST_CHECK(OpenedAt(*this, -1));
}

BOOST_FIXTURE_TEST_CASE(an_opening_at_the_height_is_nothing, RescueSetup)
{
    BOOST_CHECK(!OpenedAt(*this, 0));
}

BOOST_FIXTURE_TEST_CASE(an_opening_above_the_height_is_nothing, RescueSetup)
{
    BOOST_CHECK(!OpenedAt(*this, 1));
}

// The owner's claim is second and opened nGap above it, below the height. True if it is the
// claim once the window has passed.
static bool OpenedAbove(RescueSetup& s, int nGap)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = s.Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(s.key.GetPubKey());

    s.MineOutput(PQClaimScript(x, s.scriptThief));
    s.MineOutput(PQClaimScript(x, s.scriptDest));
    const int nClaimHeight = chainActive.Height();
    s.MineEmpty(nGap - 1);
    s.MineOutput(RescueSetup::OpeningOf(x, s.scriptDest, nClaimHeight, s.key));
    BOOST_CHECK_EQUAL(chainActive.Height() - nClaimHeight, nGap);
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);
    s.MineEmpty(W + 1);

    const bool fOwner = s.Mine(s.Spend(coin, s.scriptDest, nValue));
    BOOST_CHECK(fOwner || s.Mine(s.Spend(coin, s.scriptThief, nValue)));
    return fOwner;
}

BOOST_FIXTURE_TEST_CASE(an_opening_less_than_the_depth_above_opens_nothing, RescueSetup)
{
    BOOST_CHECK(!OpenedAbove(*this, 2));
}

BOOST_FIXTURE_TEST_CASE(an_opening_the_depth_above_opens, RescueSetup)
{
    BOOST_CHECK(OpenedAbove(*this, 3));
}

BOOST_FIXTURE_TEST_CASE(the_window_runs_from_the_earliest_opening, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    const int N = 3, W = 6;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());
    const CScript scriptDest2 = GetScriptForDestination(CScriptID(CScript() << OP_4));

    // the first claim is never opened, and of two later ones the third is opened first
    MineOutput(PQClaimScript(x, scriptThief));
    MineOutput(PQClaimScript(x, scriptDest));
    const int nSecondHeight = chainActive.Height();
    MineOutput(PQClaimScript(x, scriptDest2));
    const int nThirdHeight = chainActive.Height();
    MineEmpty(N);
    MineOutput(OpeningOf(x, scriptDest2, nThirdHeight, key));
    const int nOpenHeight = chainActive.Height();
    MineEmpty(1);
    MineOutput(OpeningOf(x, scriptDest, nSecondHeight, key));
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);

    // W above the third's opening the first is displaced, and the second, opened, is the claim
    MineEmpty(nOpenHeight + W - 1 - chainActive.Height());
    BOOST_CHECK_EQUAL(chainActive.Height() + 1 - nOpenHeight, W);
    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue)));
    BOOST_CHECK(!Mine(Spend(coin, scriptDest2, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
}

BOOST_FIXTURE_TEST_CASE(a_second_opening_does_not_move_the_window, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    const int N = 3, W = 6;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    MineOutput(PQClaimScript(x, scriptThief));
    MineOutput(PQClaimScript(x, scriptDest));
    const int nClaimHeight = chainActive.Height();
    MineEmpty(N);
    // the owner opens, and the same opening is mined again two blocks later
    const CScript opening = OpeningOf(x, scriptDest, nClaimHeight, key);
    MineOutput(opening);
    const int nOpenHeight = chainActive.Height();
    MineEmpty(1);
    MineOutput(opening);
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);

    // the window runs from the first
    MineEmpty(nOpenHeight + W - 1 - chainActive.Height());
    BOOST_CHECK_EQUAL(chainActive.Height() + 1 - nOpenHeight, W);
    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
}

BOOST_FIXTURE_TEST_CASE(an_opening_needs_the_depth_and_the_key, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());
    CKey other;
    other.MakeNewKey(true);

    MineOutput(PQClaimScript(x, scriptThief));
    const int nFirstHeight = chainActive.Height();
    MineOutput(PQClaimScript(x, scriptDest));
    const int nClaimHeight = chainActive.Height();

    // an opening less than N above its claim opens nothing
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight, key));
    MineEmpty(N);
    // nor does one signed by another key, for either claim, at any depth
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight, other));
    MineOutput(OpeningOf(x, scriptThief, nFirstHeight, other));
    // nor one that names another claim's position, or a position where no claim is
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight - 1, key));
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight + 1, key));

    // so from the height, W blocks on, the first claim is still the claim
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);
    MineEmpty(W);
    BOOST_CHECK(!Mine(Spend(coin, scriptDest, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptThief, nValue)));
}

BOOST_FIXTURE_TEST_CASE(an_opened_first_claim_is_not_displaced, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    MineOutput(PQClaimScript(x, scriptDest));
    const int nClaimHeight = chainActive.Height();
    // an attacker who learnt x and can sign under the key, here with the key itself, claims after
    MineOutput(PQClaimScript(x, scriptThief));
    const int nLateHeight = chainActive.Height();
    MineEmpty(N);
    // both open below the height, the attacker first
    MineOutput(OpeningOf(x, scriptThief, nLateHeight, key));
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight, key));
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);
    MineEmpty(2 * W);

    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
}

// The owner claims first and does not open, and someone who can sign claims later and opens below
// the height. The owner opens fOwnerBelow the height or at it. True if the owner's claim is the
// claim once the later claim's window has passed.
static bool OwnerAnswers(RescueSetup& s, bool fOwnerBelow)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = s.Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(s.key.GetPubKey());

    s.MineOutput(PQClaimScript(x, s.scriptDest));
    const int nClaimHeight = chainActive.Height();
    s.MineOutput(PQClaimScript(x, s.scriptThief));
    const int nLateHeight = chainActive.Height();
    s.MineEmpty(N);
    s.MineOutput(RescueSetup::OpeningOf(x, s.scriptThief, nLateHeight, s.key));
    s.MineEmpty(W);

    // the later claim has been open for W blocks, and the owner's opening is the next block
    UpdateRegtestPQRescue(chainActive.Height() + (fOwnerBelow ? 2 : 1), N, W);
    s.MineOutput(RescueSetup::OpeningOf(x, s.scriptDest, nClaimHeight, s.key));
    const bool fOwner = s.Mine(s.Spend(coin, s.scriptDest, nValue));
    BOOST_CHECK(fOwner || s.Mine(s.Spend(coin, s.scriptThief, nValue)));
    return fOwner;
}

BOOST_FIXTURE_TEST_CASE(an_unopened_first_claim_is_displaced_until_opened, RescueSetup)
{
    // an owner who opens the earlier claim below the height has it back from the next block
    BOOST_CHECK(OwnerAnswers(*this, true));
}

BOOST_FIXTURE_TEST_CASE(an_unopened_first_claim_is_not_opened_from_the_height, RescueSetup)
{
    BOOST_CHECK(!OwnerAnswers(*this, false));
}

BOOST_FIXTURE_TEST_CASE(a_displaced_claim_is_not_opened_from_the_height, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    // the first claim is by someone who cannot sign, and the owner claims and opens below the height
    MineOutput(PQClaimScript(x, scriptThief));
    const int nFirstHeight = chainActive.Height();
    MineOutput(PQClaimScript(x, scriptDest));
    const int nClaimHeight = chainActive.Height();
    MineEmpty(N);
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight, key));
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);
    MineEmpty(W - 1);

    // the key is public from that opening. whoever derives the private key and opens the first
    // claim, at the height or above it, opens nothing
    MineOutput(OpeningOf(x, scriptThief, nFirstHeight, key));
    MineEmpty(W);
    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
}

BOOST_FIXTURE_TEST_CASE(an_opening_puts_its_key_on_chain, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    COutPoint coin2 = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    // the owner claims and opens a block later, too close above the claim to open it, and the
    // opening still puts the key on chain, since anyone can recover it from there
    MineOutput(PQClaimScript(x, scriptDest));
    const int nClaimHeight = chainActive.Height();
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight, key));

    // so a claim made after it, opened by someone who derived the key, does not count
    MineOutput(PQClaimScript(x, scriptThief));
    const int nLateHeight = chainActive.Height();
    MineEmpty(N);
    MineOutput(OpeningOf(x, scriptThief, nLateHeight, key));
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);
    MineEmpty(2 * W);

    // and displaces nothing: the owner's claim, never opened, still counts
    BOOST_CHECK(!Mine(Spend(coin, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
    BOOST_CHECK(!Mine(Spend(coin2, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin2, scriptDest, nValue)));
}

BOOST_FIXTURE_TEST_CASE(an_opening_on_another_branch_opens_nothing, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    MineOutput(PQClaimScript(x, scriptThief));
    MineOutput(PQClaimScript(x, scriptDest));
    const int nClaimHeight = chainActive.Height();
    MineEmpty(N);
    CBlockIndex* pindexFork = chainActive.Tip();

    // on one branch the owner opens below the height, and from W above the opening the owner's
    // claim counts
    const CMutableTransaction opening = FromCoinbase(std::vector<CTxOut>(1, CTxOut(0, OpeningOf(x, scriptDest, nClaimHeight, key))));
    BOOST_REQUIRE(Mine(opening));
    CBlockIndex* pindexOpening = chainActive.Tip();
    UpdateRegtestPQRescue(pindexOpening->nHeight + 1, N, W);
    MineEmpty(W - 1);
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));

    // a longer branch where the block below the height is another and the same opening is in
    // the block at the height: it is nothing there, and the first claim holds
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), pindexOpening));
    }
    CValidationState state;
    BOOST_REQUIRE(ActivateBestChain(state, Params()));
    BOOST_REQUIRE(chainActive.Tip() == pindexFork);
    mempool.clear(); // the opening and the spend are back in it
    MineEmpty(1);
    BOOST_REQUIRE(Mine(opening));
    BOOST_CHECK_EQUAL(chainActive.Height(), pindexOpening->nHeight + 1);
    MineEmpty(W + 2);
    BOOST_CHECK(!Mine(Spend(coin, scriptDest, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptThief, nValue)));
}

BOOST_FIXTURE_TEST_CASE(an_opening_beside_its_claim_gives_the_key_with_it, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    // the claim and an opening of it in one transaction below the height: the key is on chain
    // at the claim's height, so the claim is not below it and does not count
    std::vector<CTxOut> vout;
    vout.push_back(CTxOut(0, PQClaimScript(x, scriptDest)));
    vout.push_back(CTxOut(0, OpeningOf(x, scriptDest, chainActive.Height() + 1, key)));
    BOOST_REQUIRE(Mine(FromCoinbase(vout)));
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);
    MineEmpty(N + W);

    // and the output is spent as it always was
    const CScript scriptOther = GetScriptForDestination(CScriptID(CScript() << OP_3));
    BOOST_CHECK(Mine(Spend(coin, scriptOther, nValue)));
}

BOOST_FIXTURE_TEST_CASE(an_opening_beside_its_claim_at_the_height_gives_nothing, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    // the same transaction in the block at the height: the opening is nothing, the key is not
    // on chain by it and the claim counts
    std::vector<CTxOut> vout;
    vout.push_back(CTxOut(0, PQClaimScript(x, scriptDest)));
    vout.push_back(CTxOut(0, OpeningOf(x, scriptDest, chainActive.Height() + 1, key)));
    BOOST_REQUIRE(Mine(FromCoinbase(vout)));
    MineEmpty(N + W);

    const CScript scriptOther = GetScriptForDestination(CScriptID(CScript() << OP_3));
    BOOST_CHECK(!Mine(Spend(coin, scriptOther, nValue)));
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));
}

BOOST_FIXTURE_TEST_CASE(a_claim_made_once_the_key_was_spent_displaces_nothing, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    COutPoint coin2 = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    // the owner claims, never opens, and moves one output, which gives the key
    MineOutput(PQClaimScript(x, scriptDest));
    MineEmpty(N);
    BOOST_CHECK(Mine(Spend(coin, scriptDest, nValue)));

    // someone who derives the private key from that spend claims and opens below the height
    MineOutput(PQClaimScript(x, scriptThief));
    const int nLateHeight = chainActive.Height();
    MineEmpty(N);
    MineOutput(OpeningOf(x, scriptThief, nLateHeight, key));
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);
    MineEmpty(2 * W);

    BOOST_CHECK(!Mine(Spend(coin2, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(coin2, scriptDest, nValue)));
}

BOOST_FIXTURE_TEST_CASE(a_wrapped_key_hash_is_claimed_by_its_key, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    const CScript scriptWrapped = GetScriptForDestination(CScriptID(scriptKey));
    COutPoint wrapped = FundTo(scriptWrapped, nValue);
    COutPoint wrapped2 = FundTo(scriptWrapped, nValue);
    COutPoint plain = Fund(nValue);
    UpdateRegtestPQRescue(chainActive.Height() + 1, 3);

    // anyone who has seen the plain address rebuilds the redeem script and claims it first
    MineOutput(PQClaimScript(ToByteVector(scriptKey), scriptThief));
    // the owner claims the key
    MineOutput(PQClaimScript(ToByteVector(key.GetPubKey()), scriptDest));
    MineEmpty(3);

    BOOST_CHECK(!Mine(SpendWrapped(wrapped, scriptThief, nValue)));
    BOOST_CHECK(Mine(SpendWrapped(wrapped, scriptDest, nValue)));

    // a spend whose push before the redeem script is not the key is refused before its script runs
    CMutableTransaction tx = SpendWrapped(wrapped2, scriptDest, nValue);
    CKey other;
    other.MakeNewKey(true);
    tx.vin[0].scriptSig = CScript() << valtype(71, 1) << ToByteVector(other.GetPubKey()) << ToByteVector(scriptKey);
    CValidationState state;
    {
        LOCK(cs_main);
        CCoinsViewCache view(pcoinsTip);
        BOOST_CHECK(!CheckPQRescue(tx, view, chainActive.Tip(), Params(), state, false));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-pqrescue-scriptsig");
    }

    // and the one claim covers the key's plain address
    BOOST_CHECK(!Mine(Spend(plain, scriptThief, nValue)));
    BOOST_CHECK(Mine(Spend(plain, scriptDest, nValue)));
}

BOOST_FIXTURE_TEST_CASE(an_opening_is_no_signature_operation, RescueSetup)
{
    // the coinbase's one signature, 999 OP_CHECKMULTISIG at 20 each, and nOpenings openings
    auto Heavy = [&](int nOpenings) {
        CScript scriptHeavy;
        for (int i = 0; i < 999; i++)
            scriptHeavy << OP_CHECKMULTISIG;
        std::vector<CTxOut> vout(1, CTxOut(0, scriptHeavy));
        for (int i = 0; i < nOpenings; i++)
            vout.push_back(CTxOut(0, PQOpeningScript(0, 0, i, valtype(65, 27))));
        return FromCoinbase(vout);
    };
    BOOST_REQUIRE_EQUAL(MAX_BLOCK_SIGOPS_COST, 1 + 999 * 20 + 19);

    // an opening is a data carrier to the limit, below the height and from it, where a node
    // does not recover its key
    BOOST_CHECK(Mine(Heavy(20)));
    UpdateRegtestPQRescue(chainActive.Height() + 1, 3);
    BOOST_CHECK(Mine(Heavy(20)));
}

BOOST_FIXTURE_TEST_CASE(the_mempool_follows_openings, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    COutPoint coin2 = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    auto Accept = [](const CMutableTransaction& tx) {
        LOCK(cs_main);
        CValidationState state;
        return AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, NULL, NULL, true, 0);
    };
    auto InPool = [](const CMutableTransaction& tx) {
        LOCK(mempool.cs);
        return mempool.exists(tx.GetHash());
    };

    // the owner's claim is second and opened below the height, and from the height a spend to
    // the first claim's destination is admitted
    MineOutput(PQClaimScript(x, scriptThief));
    const int nFirstHeight = chainActive.Height();
    MineOutput(PQClaimScript(x, scriptDest));
    const int nClaimHeight = chainActive.Height();
    MineEmpty(N);
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight, key));
    UpdateRegtestPQRescue(chainActive.Height() + 1, N, W);
    const CMutableTransaction toFirst = Spend(coin, scriptThief, nValue - COIN);
    BOOST_CHECK(Accept(toFirst));

    // until the block before the window ends, above the height, which leaves it out of the
    // next block's template
    MineEmpty(W - 2);
    BOOST_CHECK(InPool(toFirst));
    MineEmpty(1);
    BOOST_CHECK(!InPool(toFirst));
    const CMutableTransaction toOwner = Spend(coin2, scriptDest, nValue - COIN);
    BOOST_CHECK(Accept(toOwner));

    // an opening of the first claim from the height, by someone who can sign, moves nothing
    MineOutput(OpeningOf(x, scriptThief, nFirstHeight, key));
    MineEmpty(W);
    BOOST_CHECK(InPool(toOwner));
}

BOOST_FIXTURE_TEST_CASE(the_mempool_follows_a_late_opening, RescueSetup)
{
    const CAmount nValue = 1000 * COIN;
    COutPoint coin = Fund(nValue);
    const int N = 3, W = 4;
    UpdateRegtestPQRescue(std::numeric_limits<int>::max(), N, W);
    const valtype x = ToByteVector(key.GetPubKey());

    auto Accept = [](const CMutableTransaction& tx) {
        LOCK(cs_main);
        CValidationState state;
        return AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, NULL, NULL, true, 0);
    };

    // the owner claims first and does not open, and an attacker who can sign claims and opens
    MineOutput(PQClaimScript(x, scriptDest));
    const int nClaimHeight = chainActive.Height();
    MineOutput(PQClaimScript(x, scriptThief));
    const int nLateHeight = chainActive.Height();
    MineEmpty(N);
    MineOutput(OpeningOf(x, scriptThief, nLateHeight, key));
    MineEmpty(W - 1);
    const CMutableTransaction toThief = Spend(coin, scriptThief, nValue - COIN);
    BOOST_CHECK(Accept(toThief));

    // the owner's opening in the last block below the height leaves the spend invalid for the
    // block at the height
    UpdateRegtestPQRescue(chainActive.Height() + 2, N, W);
    MineOutput(OpeningOf(x, scriptDest, nClaimHeight, key));
    {
        LOCK(mempool.cs);
        BOOST_CHECK(!mempool.exists(toThief.GetHash()));
    }
    BOOST_CHECK(Accept(Spend(coin, scriptDest, nValue - COIN)));
}

BOOST_AUTO_TEST_SUITE_END()
