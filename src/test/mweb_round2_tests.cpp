// Cases that pin what the second review round's fixes establish, in the state database and in
// the kernel signature. Each was written to show a defect and now asserts that it is gone.

#include "test/test_bitcoin.h"

#include <mw/crypto/Pedersen.h>
#include <mw/crypto/Schnorr.h>
#include <mw/crypto/Bulletproof.h>
#include <mw/crypto/Keys.h>
#include <mw/consensus/KernelKey.h>
#include <mw/consensus/Weight.h>
#include <mw/models/tx/Transaction.h>
#include <mw/models/block/Block.h>
#include <mw/models/block/Header.h>
#include <mw/node/MWEBState.h>
#include <mw/node/BlockBuilder.h>
#include <mw/wallet/TxBuilder.h>
#include <mw/wallet/Stealth.h>

#include "mweb/mweb_miner.h"
#include "mweb/mweb_node.h"
#include "mweb/mweb_policy.h"
#include "txmempool.h"
#include "mweb/mweb_wallet.h"
#include "mweb/mweb_db.h"
#include "net.h"
#include "policy/policy.h"
#include "script/standard.h"
#include "validation.h"
#include "consensus/validation.h"
#include "crypto/sha256.h"
#include "hash.h"
#include "random.h"
#include "streams.h"
#include "utilstrencodings.h"
#include "core_io.h"

#include <boost/test/unit_test.hpp>

#include <cstdio>
#include <cstdlib>

namespace {

mw::SecretKey K(uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); }

mw::BlindingFactor RandomOffset()
{
    std::vector<uint8_t> v(32);
    GetStrongRandBytes(v.data(), 32);
    return mw::BlindingFactor(v);
}

mw::SecretKey RandomKey()
{
    std::vector<uint8_t> v(32);
    GetStrongRandBytes(v.data(), 32);
    return mw::SecretKey(v);
}

mw::Transaction Reassemble(const mw::BlindingFactor& kernelOffset, const mw::BlindingFactor& stealthOffset,
                           std::vector<mw::Input> ins, std::vector<mw::Output> outs, std::vector<mw::Kernel> kers)
{
    std::sort(ins.begin(), ins.end(), [](const mw::Input& a, const mw::Input& b) { return a.GetHash() < b.GetHash(); });
    std::sort(outs.begin(), outs.end(), [](const mw::Output& a, const mw::Output& b) { return a.GetHash() < b.GetHash(); });
    std::sort(kers.begin(), kers.end(), [](const mw::Kernel& a, const mw::Kernel& b) { return a.GetHash() < b.GetHash(); });
    return mw::Transaction(kernelOffset, stealthOffset, mw::TxBody(std::move(ins), std::move(outs), std::move(kers)));
}

const char* Name(CMWEBStateDB::ConnectResult r)
{
    switch (r) {
    case CMWEBStateDB::ConnectResult::OK: return "OK";
    case CMWEBStateDB::ConnectResult::INVALID: return "INVALID";
    case CMWEBStateDB::ConnectResult::DB_ERROR: return "DB_ERROR";
    }
    return "?";
}

const CAmount FEE = 100000;

// a peg-in of `pegin` paying one stealth output to `addr`. `sr` is what its sender keeps.
mw::Transaction PegInTo(const mw::wallet::StealthAddress& addr, CAmount pegin, mw::wallet::StealthResult& sr)
{
    const mw::SecretKey e = RandomKey();
    sr = mw::wallet::Stealth::Send(addr, pegin - FEE, e);
    const mw::Transaction plain = mw::wallet::TxBuilder::Build(
        {}, {MWEB::Wallet::StealthOutputCoin(pegin - FEE, sr.blind, e)}, FEE, pegin, RandomOffset());
    return Reassemble(plain.GetKernelOffset(), plain.GetStealthOffset(), {}, {sr.output}, plain.GetKernels());
}

// the same peg-in with the kernel the wallet built before the stealth blind fix: no stealth excess,
// signed with the bare excess. `e` is the output's sender key and `off` the kernel offset.
mw::Transaction BarePegInTo(const mw::wallet::StealthAddress& addr, CAmount pegin, const mw::SecretKey& e,
                            const mw::BlindingFactor& off, mw::wallet::StealthResult& sr)
{
    const CAmount value = pegin - FEE;
    sr = mw::wallet::Stealth::Send(addr, value, e);
    const mw::Transaction built = mw::wallet::TxBuilder::Build(
        {}, {MWEB::Wallet::StealthOutputCoin(value, sr.blind, e)}, FEE, pegin, {}, off);
    const mw::Kernel& bk = built.GetKernels()[0];

    // excess = output blind - offset; one output, no inputs
    const mw::SecretKey x = mw::Keys::AddSecretKeys(mw::SecretKey(sr.blind.vec()),
                                                    mw::Keys::NegateSecretKey(mw::SecretKey(off.vec())));
    BOOST_REQUIRE(mw::Pedersen::Commit(0, mw::BlindingFactor(x.vec())) == bk.GetExcess());

    const uint8_t features = bk.GetFeatures() & ~mw::Kernel::STEALTH_EXCESS_FEATURE_BIT;
    const mw::Hash msg = mw::Kernel(features, bk.GetFee(), bk.GetPegIn(), bk.GetPegOuts(), bk.GetLockHeight(),
                                    mw::PublicKey(), bk.GetExcess(), mw::Signature()).GetSignatureMessage();
    const mw::Kernel bare(features, bk.GetFee(), bk.GetPegIn(), bk.GetPegOuts(), bk.GetLockHeight(),
                          mw::PublicKey(), bk.GetExcess(), mw::Schnorr::Sign(x, msg.data()));
    // with no blind term the stealth offset of a body with no inputs is the sender key
    return Reassemble(off, mw::BlindingFactor(e.vec()), {}, {sr.output}, {bare});
}

// the extension block a miner with accumulator `state` builds from one transaction, at `height`,
// on a parent whose header is `prev` (null when the parent carried no extension block).
mw::Block::Ptr BlockOf(int height, const mw::Header::CPtr& prev, const mw::MWEBState& state, const mw::Transaction& tx)
{
    auto b = mw::BlockBuilder::Create(height, prev, state);
    BOOST_REQUIRE(b->AddTransaction(std::make_shared<mw::Transaction>(tx), tx.GetPegIns()));
    mw::Block::Ptr block = b->Build();
    BOOST_REQUIRE(block != nullptr);
    return block;
}

// the canonical transaction a peg-in rides in: one input, and the output that names its kernel.
CTransaction Carrying(const mw::Transaction& tx, CAmount pegin)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(uint256S("01"), 0));
    mtx.vout.emplace_back(pegin, GetScriptForMWEBPegin(tx.GetKernels()[0].GetKernelID()));
    mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(tx));
    return CTransaction(mtx);
}

// a transaction with no canonical half, as a spend inside the extension block is
CTransaction Alone(const mw::Transaction& tx)
{
    CMutableTransaction mtx;
    mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(tx));
    return CTransaction(mtx);
}

struct Keys2 {
    mw::SecretKey scan, spend;
    mw::wallet::StealthAddress addr;
    Keys2() : scan(K(0x11)), spend(K(0x22)), addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spend)} {}
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_round2_tests, TestingSetup)

// round one, items 1 and 2, against what the wallet builds now.
BOOST_AUTO_TEST_CASE(wallet_shapes_after_the_stealth_blind_fix)
{
    const Keys2 k;

    const MWEB::Wallet::PegInResult peg = MWEB::Wallet::BuildPegIn(10 * COIN, FEE, k.addr);
    BOOST_REQUIRE_NO_THROW(peg.tx.Validate());
    const mw::Output& out = peg.tx.GetOutputs()[0];
    const bool offsetIsSenderKey =
        (mw::Keys::PublicKeyFrom(mw::SecretKey(peg.tx.GetStealthOffset().vec())) == out.GetSenderPubKey());

    mw::wallet::StealthResult sr;
    const mw::Transaction funding = PegInTo(k.addr, 5 * COIN + FEE, sr);
    const mw::wallet::Coin coin{static_cast<uint64_t>(5 * COIN), mw::wallet::Stealth::RecoverBlind(sr.output, k.scan),
                                sr.output.GetOutputID(), mw::wallet::Stealth::RecoverSpendKey(sr.output, k.scan, k.spend)};
    std::vector<mw::PegOutCoin> pegouts = {mw::PegOutCoin(5 * COIN - FEE, CScript() << OP_1)};
    // the call the pegout rpc makes
    const mw::Transaction pegout = mw::wallet::TxBuilder::Build({coin}, {}, FEE, 0, pegouts, RandomOffset());
    BOOST_REQUIRE_NO_THROW(pegout.Validate());
    const mw::SecretKey neg = mw::Keys::NegateSecretKey(mw::SecretKey(pegout.GetStealthOffset().vec()));
    const bool offsetIsOneTimeKey = (mw::Keys::PublicKeyFrom(neg) == pegout.GetInputs()[0].GetOutputPubKey());

    printf("[wallet] peg-in:  kernel has a stealth excess %d, IsStandard %d, offset*G == sender key %d\n",
           (int)peg.tx.GetKernels()[0].HasStealthExcess(), (int)peg.tx.IsStandard(), offsetIsSenderKey);
    printf("[wallet] peg-out: kernel has a stealth excess %d, IsStandard %d, -offset is the one-time key %d\n",
           (int)pegout.GetKernels()[0].HasStealthExcess(), (int)pegout.IsStandard(), offsetIsOneTimeKey);
    BOOST_CHECK(!offsetIsSenderKey);
    BOOST_CHECK(!offsetIsOneTimeKey);
    // what the wallet builds is what policy asks for
    std::string reason;
    const bool relayed = IsStandardTx(Carrying(peg.tx, 10 * COIN), reason, /*witnessEnabled=*/true);
    printf("[wallet] peg-in in its canonical transaction: IsStandardTx %d %s\n", relayed, reason.c_str());
    BOOST_CHECK(peg.tx.IsStandard());
    BOOST_CHECK(funding.IsStandard());
    BOOST_CHECK(pegout.IsStandard());
    BOOST_CHECK(relayed);
}

// a peg-in with a bare kernel. consensus does not ask for a stealth excess, so the body is valid;
// policy does, so it is not relayed. round one's item 4, moving its excess, is closed by the signed
// message.
BOOST_AUTO_TEST_CASE(a_bare_kernel_is_accepted_but_its_excess_cannot_be_moved)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN;
    const mw::BlindingFactor off = RandomOffset();
    mw::wallet::StealthResult sr;
    const mw::Transaction tx = BarePegInTo(k.addr, pegin, RandomKey(), off, sr);
    const mw::Kernel bare = tx.GetKernels()[0];
    const uint8_t features = bare.GetFeatures();
    const mw::Hash msg = bare.GetSignatureMessage();

    bool validates = true;
    try { tx.Validate(); } catch (const std::exception& ex) { validates = false; printf("  rejected: %s\n", ex.what()); }

    const CTransaction carrier = Carrying(tx, pegin);
    CValidationState st;
    const bool nodeAccepts = MWEB::Node::CheckTransaction(carrier, st);

    const bool offsetIsSenderKey =
        (mw::Keys::PublicKeyFrom(mw::SecretKey(tx.GetStealthOffset().vec())) == sr.output.GetSenderPubKey());

    // round one's item 4 on this kernel: (R, s + e*d) under X + d*G, the kernel offset absorbing d
    const std::vector<uint8_t> sig = bare.GetSignature().vec();
    uint8_t ch[32];
    CSHA256().Write(sig.data(), 32).Write(msg.data(), 32).Finalize(ch);
    const mw::SecretKey d = K(0x77);
    const mw::Commitment x2 = mw::Pedersen::AddCommitments(
        {bare.GetExcess(), mw::Pedersen::Commit(0, mw::BlindingFactor(d.vec()))}, {});
    const mw::SecretKey s2 = mw::Keys::AddSecretKeys(
        mw::SecretKey(std::vector<uint8_t>(sig.begin() + 32, sig.end())),
        mw::Keys::MulSecretKeys(mw::SecretKey(std::vector<uint8_t>(ch, ch + 32)), d));
    std::vector<uint8_t> sig2(sig.begin(), sig.begin() + 32);
    sig2.insert(sig2.end(), s2.data(), s2.data() + 32);
    const mw::Kernel moved(features, bare.GetFee(), bare.GetPegIn(), bare.GetPegOuts(), bare.GetLockHeight(),
                           mw::PublicKey(), x2, mw::Signature(sig2));
    const mw::SecretKey off2 = mw::Keys::AddSecretKeys(mw::SecretKey(off.vec()), mw::Keys::NegateSecretKey(d));
    const mw::Transaction tx2 = Reassemble(mw::BlindingFactor(off2.vec()), tx.GetStealthOffset(), {}, {sr.output}, {moved});
    bool movedValidates = true;
    try { tx2.Validate(); } catch (const std::exception&) { movedValidates = false; }

    std::string reason;
    const bool relayed = IsStandardTx(carrier, reason, /*witnessEnabled=*/true);

    printf("[bare kernel] Transaction::Validate %d, IsStandard %d, MWEB::Node::CheckTransaction %d, IsStandardTx %d %s\n",
           validates, (int)tx.IsStandard(), nodeAccepts, relayed, reason.c_str());
    printf("[bare kernel] offset*G == sender key %d; excess moved by a third party validates %d, kernel id changed %d\n",
           offsetIsSenderKey, movedValidates, (int)!(moved.GetKernelID() == bare.GetKernelID()));

    // A body without a stealth excess still balances and verifies taken alone,
    // as upstream has it, and the node refuses it, which upstream does not.
    // Nor is it malleable: the excess is in the signed message, so
    // (R, s + H(R||msg)*d) over X + d*G no longer verifies.
    BOOST_CHECK(validates);
    BOOST_CHECK(!tx.IsStandard());
    BOOST_CHECK(!relayed);
    BOOST_CHECK_EQUAL(reason, "mweb-nonstandard");
    BOOST_CHECK(!nodeAccepts);
    BOOST_CHECK_EQUAL(st.GetRejectReason(), "bad-mweb-no-stealthexcess");
    BOOST_CHECK(!movedValidates);
    BOOST_CHECK(!(moved.GetKernelID() == bare.GetKernelID()));
}

// round one's item 1 on the same body, which the signed message does not reach: with no kernel
// stealth excess the stealth offset is the sender key in the clear, and the sender key is what
// signs the output. the re-addressed body balances and its spend connects in the state, and the
// node refuses it, as it refuses the body it was made from, since neither kernel carries a
// stealth excess.
BOOST_AUTO_TEST_CASE(a_body_with_no_kernel_stealth_excess_is_refused_where_it_could_be_readdressed)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN, value = pegin - FEE;
    mw::wallet::StealthResult sr;
    const mw::Transaction tx = BarePegInTo(k.addr, pegin, RandomKey(), RandomOffset(), sr);
    BOOST_REQUIRE_NO_THROW(tx.Validate());
    BOOST_REQUIRE(mw::wallet::Stealth::IsMine(tx.GetOutputs()[0], k.scan, k.addr.spend));

    // from here on only the transaction's bytes are used, and further down the address it pays
    const mw::Output& out = tx.GetOutputs()[0];
    const mw::Kernel& kernel = tx.GetKernels()[0];
    const mw::SecretKey leaked(tx.GetStealthOffset().vec());
    const bool offsetIsSenderKey = (mw::Keys::PublicKeyFrom(leaked) == out.GetSenderPubKey());

    const mw::SecretKey other = K(0x66);
    const mw::Output unsignedOut(out.GetCommitment(), out.GetSenderPubKey(), mw::Keys::PublicKeyFrom(other),
                                 out.GetOutputMessage(), out.GetRangeProof(), mw::Signature());
    const mw::Output moved(out.GetCommitment(), out.GetSenderPubKey(), mw::Keys::PublicKeyFrom(other),
                           out.GetOutputMessage(), out.GetRangeProof(),
                           mw::Schnorr::Sign(leaked, unsignedOut.GetSignatureMessage().data()));
    const mw::Transaction tx2 = Reassemble(tx.GetKernelOffset(), tx.GetStealthOffset(), {}, {moved}, tx.GetKernels());
    bool validates = true;
    try { tx2.Validate(); } catch (const std::exception& ex) { validates = false; printf("  rejected: %s\n", ex.what()); }
    const bool sameKernel = (tx2.GetKernels()[0].GetKernelID() == kernel.GetKernelID());

    // the canonical peg-in output the sender signed names the kernel, which has not changed
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(uint256S("01"), 0));
    mtx.vout.emplace_back(pegin, GetScriptForMWEBPegin(kernel.GetKernelID()));
    mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(tx2));
    CValidationState st;
    const bool nodeAccepts = MWEB::Node::CheckTransaction(CTransaction(mtx), st);
    const bool ownerSeesIt = mw::wallet::Stealth::IsMine(moved, k.scan, k.addr.spend);

    // with the address as well, the shared secret and so the blind
    const mw::BlindingFactor blind = mw::Pedersen::BlindSwitch(mw::wallet::Stealth::ToBlind(mw::Keys::ECDH(leaked, k.addr.scan)), value);
    const bool opened = (mw::Pedersen::Commit(value, blind) == out.GetCommitment());

    mw::MWEBState seed;
    const mw::Block::Ptr block1 = BlockOf(1, nullptr, seed, tx2);
    CMWEBStateDB db(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(db.ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    BOOST_REQUIRE(seed.ApplyBlock(*block1));

    mw::wallet::Coin in;
    in.value = static_cast<uint64_t>(value);
    in.blind = blind;
    in.outputID = moved.GetOutputID();
    in.spendKey = other;
    const CScript anyone = CScript() << OP_TRUE;
    const mw::Transaction spend = mw::wallet::TxBuilder::Build(
        {in}, {}, FEE, 0, {mw::PegOutCoin(value - FEE, anyone)}, RandomOffset());
    bool spendValidates = true;
    try { spend.Validate(); } catch (const std::exception& ex) { spendValidates = false; printf("  rejected: %s\n", ex.what()); }
    CMWEBStateDB::ConnectResult spendConnects = CMWEBStateDB::ConnectResult::INVALID;
    if (spendValidates) {
        const mw::Block::Ptr block2 = BlockOf(2, block1->GetHeader(), seed, spend);
        spendConnects = db.ConnectBlock(*block2, block1->GetHeader(), spent, added);
    }

    printf("[bare body] offset*G == sender key %d; output re-addressed and signed with the offset: Transaction::Validate %d, IsStandard %d, same kernel id %d, MWEB::Node::CheckTransaction %d\n",
           offsetIsSenderKey, validates, (int)tx2.IsStandard(), sameKernel, nodeAccepts);
    printf("[bare body] the address it paid sees the output %d; with the address the commitment opens %d and a spend by the new key connects: %s\n",
           ownerSeesIt, opened, Name(spendConnects));

    BOOST_CHECK(offsetIsSenderKey);
    BOOST_CHECK(!tx.IsStandard());
    BOOST_CHECK(!tx2.IsStandard());
    BOOST_CHECK(validates);
    BOOST_CHECK(sameKernel);
    BOOST_CHECK(!nodeAccepts);
    BOOST_CHECK_EQUAL(st.GetRejectReason(), "bad-mweb-no-stealthexcess");
    BOOST_CHECK(!ownerSeesIt);
    BOOST_CHECK(opened);
    BOOST_CHECK(spendConnects == CMWEBStateDB::ConnectResult::OK);
}

// a body that spends and creates nothing, with no kernel stealth excess. without an input key
// its stealth offset is the negated one-time key of the output it spends, and whoever paid that
// output can take it. every spend carries an input key, derived from the spend key and the
// output being spent, and the offset is that key less the one-time key, so the body publishes
// neither and the payer's spend is refused. policy refuses the body either way.
BOOST_AUTO_TEST_CASE(a_bare_spend_keeps_the_key_it_spends)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN, value = pegin - FEE;
    mw::wallet::StealthResult sr; // what the payer keeps from paying
    const mw::Transaction paid = PegInTo(k.addr, pegin, sr);
    BOOST_REQUIRE_NO_THROW(paid.Validate());
    BOOST_REQUIRE(paid.IsStandard());

    mw::MWEBState seed;
    const mw::Block::Ptr block1 = BlockOf(1, nullptr, seed, paid);
    CMWEBStateDB db(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(db.ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    BOOST_REQUIRE(seed.ApplyBlock(*block1));

    // the owner pegs the whole output out
    const mw::Output& out = paid.GetOutputs()[0];
    mw::wallet::Coin mine;
    mine.value = mw::wallet::Stealth::RecoverValue(out, k.scan);
    mine.blind = mw::wallet::Stealth::RecoverBlind(out, k.scan);
    mine.outputID = out.GetOutputID();
    mine.spendKey = mw::wallet::Stealth::RecoverSpendKey(out, k.scan, k.spend);
    BOOST_REQUIRE(mine.value == static_cast<uint64_t>(value));
    const CScript owner = CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x0a) << OP_EQUALVERIFY << OP_CHECKSIG;
    const mw::BlindingFactor off = RandomOffset();
    const mw::SecretKey sb = K(0x77);
    const mw::Transaction built = mw::wallet::TxBuilder::Build(
        {mine}, {}, FEE, 0, {mw::PegOutCoin(value - FEE, owner)}, off, sb);
    BOOST_REQUIRE_NO_THROW(built.Validate());
    BOOST_REQUIRE(built.IsStandard());
    // as the wallet builds it the offset says nothing about the key
    const bool blindedOffsetIsKey =
        (mw::Keys::PublicKeyFrom(mw::Keys::NegateSecretKey(mw::SecretKey(built.GetStealthOffset().vec()))) == out.GetReceiverPubKey());

    // the same body with the kernel a wallet built before the stealth blind fix.
    // excess = -(input blind) - offset; one input, no outputs
    const mw::Kernel& bk = built.GetKernels()[0];
    const mw::SecretKey x = mw::Keys::AddSecretKeys(mw::Keys::NegateSecretKey(mw::SecretKey(mine.blind.vec())),
                                                    mw::Keys::NegateSecretKey(mw::SecretKey(off.vec())));
    BOOST_REQUIRE(mw::Pedersen::Commit(0, mw::BlindingFactor(x.vec())) == bk.GetExcess());
    const uint8_t features = bk.GetFeatures() & ~mw::Kernel::STEALTH_EXCESS_FEATURE_BIT;
    const mw::Hash msg = mw::Kernel(features, bk.GetFee(), bk.GetPegIn(), bk.GetPegOuts(), bk.GetLockHeight(),
                                    mw::PublicKey(), bk.GetExcess(), mw::Signature()).GetSignatureMessage();
    const mw::Kernel bareKernel(features, bk.GetFee(), bk.GetPegIn(), bk.GetPegOuts(), bk.GetLockHeight(),
                                mw::PublicKey(), bk.GetExcess(), mw::Schnorr::Sign(x, msg.data()));
    // the offset the wallet built with the blind put back: the input key less the one-time key
    const mw::Transaction bare = Reassemble(off, mw::BlindingFactor(mw::Keys::AddSecretKeys(mw::SecretKey(built.GetStealthOffset().vec()), sb).vec()),
                                            built.GetInputs(), {}, {bareKernel});
    bool bareValidates = true;
    try { bare.Validate(); } catch (const std::exception& ex) { bareValidates = false; printf("  rejected: %s\n", ex.what()); }

    // from here on only the bytes of `bare` are used, and what the payer kept: sr.blind and the
    // value. the payer does what works on the reference branch and takes the negated offset for the key.
    const mw::SecretKey leaked = mw::Keys::NegateSecretKey(mw::SecretKey(bare.GetStealthOffset().vec()));
    const bool offsetIsInputKey = (mw::Keys::PublicKeyFrom(leaked) == bare.GetInputs()[0].GetOutputPubKey());

    mw::wallet::Coin theirs;
    theirs.value = static_cast<uint64_t>(value);
    theirs.blind = sr.blind;
    theirs.outputID = bare.GetInputs()[0].GetOutputID();
    theirs.spendKey = leaked;
    const CScript payer = CScript() << OP_TRUE;

    // the blind is not enough without the key. the same spend under another key balances and
    // verifies taken alone, since an input is verified against the key it declares, and is
    // refused where the state is consulted, at mempool acceptance and at connect.
    mw::wallet::Coin guess = theirs;
    guess.spendKey = K(0x66);
    const mw::Transaction guessed = mw::wallet::TxBuilder::Build(
        {guess}, {}, FEE, 0, {mw::PegOutCoin(value - FEE, payer)}, RandomOffset());
    bool guessValidates = true;
    try { guessed.Validate(); } catch (const std::exception&) { guessValidates = false; }
    const bool guessMatches = db.CheckInput(guessed.GetInputs()[0]);

    bool takenValidates = true, takenStandard = false, takenMatches = false;
    CMWEBStateDB::ConnectResult takenConnects = CMWEBStateDB::ConnectResult::INVALID;
    bool pegoutIsPayers = false;
    try {
        const mw::Transaction taken = mw::wallet::TxBuilder::Build(
            {theirs}, {}, FEE, 0, {mw::PegOutCoin(value - FEE, payer)}, RandomOffset());
        taken.Validate();
        takenStandard = taken.IsStandard();
        takenMatches = db.CheckInput(taken.GetInputs()[0]);
        pegoutIsPayers = (taken.GetKernels()[0].GetPegOuts().size() == 1 &&
                          taken.GetKernels()[0].GetPegOuts()[0].GetScriptPubKey() == payer);
        const mw::Block::Ptr block2 = BlockOf(2, block1->GetHeader(), seed, taken);
        takenConnects = db.ConnectBlock(*block2, block1->GetHeader(), spent, added);
    } catch (const std::exception& ex) { takenValidates = false; printf("  rejected: %s\n", ex.what()); }

    printf("[bare spend] Transaction::Validate %d, IsStandard %d; -(offset)*G == the one-time key of the output it spends %d (with the stealth blind: %d)\n",
           bareValidates, (int)bare.IsStandard(), offsetIsInputKey, blindedOffsetIsKey);
    printf("[bare spend] a spend by the payer, from the negated offset and the blind it kept: Validate %d, IsStandard %d, matches the output in the state %d, pays the payer %d, connects: %s\n",
           takenValidates, (int)takenStandard, takenMatches, pegoutIsPayers, Name(takenConnects));
    printf("[bare spend] the same spend with the blind and another key: Validate %d, matches the output in the state %d\n",
           guessValidates, guessMatches);

    BOOST_CHECK(bareValidates);
    BOOST_CHECK(!bare.IsStandard());
    BOOST_CHECK(!offsetIsInputKey);
    BOOST_CHECK(!blindedOffsetIsKey);
    BOOST_CHECK(takenValidates);
    BOOST_CHECK(!takenMatches);
    BOOST_CHECK(takenConnects != CMWEBStateDB::ConnectResult::OK);
    BOOST_CHECK(!guessMatches);
}

// 74ac9d64f made mempool acceptance apply the per-input rule that connect applies: the output
// must exist unspent, and the input must carry that output's own commitment and one-time key.
// Without it a transaction spending an output it did not match was accepted at the fee it
// declared, mined into a block its own miner then refused, and mined again for as long as it sat
// in the mempool. The two checks need the extension block state, so they only run where
// g_mweb_state is installed, which is why nothing in the suite reached them before this case.
BOOST_AUTO_TEST_CASE(the_mempool_applies_the_connect_rule_to_an_input)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN, value = pegin - FEE;
    mw::wallet::StealthResult sr;
    const mw::Transaction paid = PegInTo(k.addr, pegin, sr);

    mw::MWEBState seed;
    const mw::Block::Ptr block1 = BlockOf(1, nullptr, seed, paid);
    auto db = std::unique_ptr<CMWEBStateDB>(new CMWEBStateDB(1 << 20, /*fMemory=*/true, /*fWipe=*/true));
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(db->ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    BOOST_REQUIRE(seed.ApplyBlock(*block1));

    // The mempool path consults the global, so install it for the duration and put back
    // whatever was there, since the suite shares one process.
    std::unique_ptr<CMWEBStateDB> previous = std::move(g_mweb_state);
    g_mweb_state = std::move(db);
    struct Restore {
        std::unique_ptr<CMWEBStateDB>& slot;
        std::unique_ptr<CMWEBStateDB> saved;
        ~Restore() { slot = std::move(saved); }
    } restore{g_mweb_state, std::move(previous)};

    const mw::Output& out = paid.GetOutputs()[0];
    const CScript owner = CScript() << OP_TRUE;
    mw::wallet::Coin mine;
    mine.value = static_cast<uint64_t>(value);
    mine.blind = mw::wallet::Stealth::RecoverBlind(out, k.scan);
    mine.outputID = out.GetOutputID();
    mine.spendKey = mw::wallet::Stealth::RecoverSpendKey(out, k.scan, k.spend);

    // the owner's own spend, which matches the output in every respect
    const mw::Transaction good = mw::wallet::TxBuilder::Build(
        {mine}, {}, FEE, 0, {mw::PegOutCoin(value - FEE, owner)}, RandomOffset());
    CValidationState stGood;
    const bool goodAccepted = MWEB::Node::CheckInputsUnspent(Alone(good), stGood) && MWEB::Node::CheckTransaction(Alone(good), stGood);

    // an input naming an output nobody created
    mw::wallet::Coin absent = mine;
    absent.outputID = mw::Hash(std::vector<uint8_t>(32, 0x5a));
    const mw::Transaction missing = mw::wallet::TxBuilder::Build(
        {absent}, {}, FEE, 0, {mw::PegOutCoin(value - FEE, owner)}, RandomOffset());
    CValidationState stMissing;
    const bool missingAccepted = MWEB::Node::CheckInputsUnspent(Alone(missing), stMissing);

    // an input naming the real output but carrying another key, which is what connect refuses
    mw::wallet::Coin wrongKey = mine;
    wrongKey.spendKey = K(0x66);
    const mw::Transaction mismatched = mw::wallet::TxBuilder::Build(
        {wrongKey}, {}, FEE, 0, {mw::PegOutCoin(value - FEE, owner)}, RandomOffset());
    CValidationState stMismatch;
    const bool mismatchAccepted = MWEB::Node::CheckInputsUnspent(Alone(mismatched), stMismatch);

    printf("[mempool input] the owner's own spend: accepted %d\n", goodAccepted);
    printf("[mempool input] an output nobody created: accepted %d, reason '%s'\n",
           missingAccepted, stMissing.GetRejectReason().c_str());
    printf("[mempool input] the real output under another key: accepted %d, reason '%s'\n",
           mismatchAccepted, stMismatch.GetRejectReason().c_str());

    // Each taken alone is a valid transaction: an input is verified against the key it
    // declares, so only the state says otherwise.
    BOOST_CHECK_NO_THROW(mismatched.Validate());

    BOOST_CHECK(goodAccepted);
    BOOST_CHECK(!missingAccepted);
    BOOST_CHECK_EQUAL(stMissing.GetRejectReason(), "bad-mweb-missing-input");
    BOOST_CHECK(!mismatchAccepted);
    BOOST_CHECK_EQUAL(stMismatch.GetRejectReason(), "bad-mweb-input-mismatch");

    // An input that is not unspent is also what a transaction a block has just confirmed looks
    // like to a node that connected the block before a peer's announcement of it arrived, so
    // it carries no score. An input that names an unspent output and misstates it does.
    int nMissingDoS = -1, nMismatchDoS = -1;
    stMissing.IsInvalid(nMissingDoS);
    stMismatch.IsInvalid(nMismatchDoS);
    printf("[mempool input] scores: an output that is not unspent %d, a misstated one %d\n", nMissingDoS, nMismatchDoS);
    BOOST_CHECK_EQUAL(nMissingDoS, 0);
    BOOST_CHECK_EQUAL(nMismatchDoS, 10);

    // the check a wallet runs on what it stored does not ask the state
    CValidationState stLoad;
    BOOST_CHECK(MWEB::Node::CheckTransaction(Alone(missing), stLoad));
}

// 75b001555 refuses a block that re-creates an output id. the refusal used to run UndoBlock with
// the block's output ids, which dropped the original from the accumulator's index.
BOOST_AUTO_TEST_CASE(refusing_a_duplicate_output_keeps_the_original)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN, value = pegin - FEE;

    const mw::SecretKey e = RandomKey();
    const mw::wallet::StealthResult sr = mw::wallet::Stealth::Send(k.addr, value, e);
    auto fund = [&]() {
        const mw::Transaction plain = mw::wallet::TxBuilder::Build(
            {}, {MWEB::Wallet::StealthOutputCoin(value, sr.blind, e)}, FEE, pegin, RandomOffset());
        return Reassemble(plain.GetKernelOffset(), plain.GetStealthOffset(), {}, {sr.output}, plain.GetKernels());
    };
    const mw::Transaction tx1 = fund();
    const mw::Hash id = sr.output.GetOutputID();

    mw::MWEBState seed;
    const mw::Block::Ptr block1 = BlockOf(1, nullptr, seed, tx1);
    BOOST_REQUIRE(seed.ApplyBlock(*block1));

    CMWEBStateDB db(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(db.ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    const bool before = db.State().IsUnspentByOutputID(id);

    // the same output bytes under a second kernel, in a block from a miner that does not use the builder
    const mw::Transaction tx2 = fund();
    mw::MWEBState st = seed;
    st.AddOutput(id);
    st.AddKernel(tx2.GetKernels()[0].GetKernelID());
    auto header2 = std::make_shared<mw::Header>(2, st.OutputRoot(), st.KernelRoot(), st.LeafsetRoot(),
                                                tx2.GetKernelOffset(), tx2.GetStealthOffset(),
                                                st.NumOutputs(), st.NumKernels());
    const mw::Block dup(header2, mw::TxBody(std::vector<mw::Input>(), std::vector<mw::Output>{sr.output},
                                            std::vector<mw::Kernel>(tx2.GetKernels())));
    bool dupValidates = true;
    try { dup.Validate(tx2.GetPegIns(), {}); } catch (const std::exception&) { dupValidates = false; }
    const CMWEBStateDB::ConnectResult rdup = db.ConnectBlock(dup, block1->GetHeader(), spent, added);
    const bool rowAfter = db.HasOutput(id);
    const bool after = db.State().IsUnspentByOutputID(id);

    // the owner spends the original, in a block from a miner that never saw the duplicate
    const mw::wallet::Coin coin{static_cast<uint64_t>(value), mw::wallet::Stealth::RecoverBlind(sr.output, k.scan), id,
                                mw::wallet::Stealth::RecoverSpendKey(sr.output, k.scan, k.spend)};
    const mw::Transaction spendTx = MWEB::Wallet::BuildStealthSpend(coin, FEE, k.addr);
    const mw::Block::Ptr block3 = BlockOf(2, block1->GetHeader(), seed, spendTx);
    bool spendValidates = true;
    try { block3->Validate({}, {}); } catch (const std::exception&) { spendValidates = false; }
    const CMWEBStateDB::ConnectResult rhere = db.ConnectBlock(*block3, block1->GetHeader(), spent, added);

    CMWEBStateDB clean(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    BOOST_REQUIRE(clean.ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    const CMWEBStateDB::ConnectResult rclean = clean.ConnectBlock(*block3, block1->GetHeader(), spent, added);

    printf("[dup] original output known unspent to the accumulator before the duplicate block: %d\n", before);
    printf("[dup] duplicate block: Block::Validate %d, ConnectBlock %s\n", dupValidates, Name(rdup));
    printf("[dup] after the refusal: utxo row still in the db %d, known unspent to the accumulator %d\n", rowAfter, after);
    printf("[dup] block spending the original: Block::Validate %d; ConnectBlock on the node that saw the duplicate %s, on one that did not %s\n",
           spendValidates, Name(rhere), Name(rclean));

    // A refused block must leave the state as it found it: the original stays
    // spendable here and on a node that never saw the duplicate.
    BOOST_CHECK(before);
    BOOST_CHECK(dupValidates);
    BOOST_CHECK(rdup == CMWEBStateDB::ConnectResult::INVALID);
    BOOST_CHECK(rowAfter);
    BOOST_CHECK(after);
    BOOST_CHECK(spendValidates);
    BOOST_CHECK(rhere == CMWEBStateDB::ConnectResult::OK);
    BOOST_CHECK(rclean == CMWEBStateDB::ConnectResult::OK);
}

// 05a3a54ed skips a block whose hash is the one recorded as applied. disconnecting did not
// change the record, so the block that was just disconnected was skipped when it came back.
BOOST_AUTO_TEST_CASE(reconnect_after_disconnect_is_applied)
{
    const Keys2 k;
    mw::wallet::StealthResult sr1, sr2;
    const mw::Transaction tx1 = PegInTo(k.addr, 10 * COIN, sr1);
    const mw::Hash id = sr1.output.GetOutputID();

    mw::MWEBState seed;
    const mw::Block::Ptr block1 = BlockOf(1, nullptr, seed, tx1);

    CMWEBStateDB db(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(db.ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    const uint64_t n0 = db.State().NumOutputs();
    BOOST_REQUIRE(db.DisconnectBlock(mw::BlockUndo(nullptr, std::vector<UTXO>(spent), std::vector<mw::Hash>(added))));
    const uint64_t n1 = db.State().NumOutputs();
    const CMWEBStateDB::ConnectResult again = db.ConnectBlock(*block1, nullptr, spent, added);
    const uint64_t n2 = db.State().NumOutputs();

    // the next block, from a miner whose state does hold block1
    BOOST_REQUIRE(seed.ApplyBlock(*block1));
    const mw::Transaction tx2 = PegInTo(k.addr, 7 * COIN, sr2);
    const mw::Block::Ptr block2 = BlockOf(2, block1->GetHeader(), seed, tx2);
    const CMWEBStateDB::ConnectResult next = db.ConnectBlock(*block2, block1->GetHeader(), spent, added);

    printf("[reconnect] outputs in the accumulator: connected %llu, disconnected %llu, connected again (%s) %llu\n",
           (unsigned long long)n0, (unsigned long long)n1, Name(again), (unsigned long long)n2);
    printf("[reconnect] block1's output: utxo row %d, known unspent %d; the next block from the network connects: %s\n",
           (int)db.HasOutput(id), (int)db.State().IsUnspentByOutputID(id), Name(next));

    // Connecting a block again after disconnecting it must re-apply it, not be
    // skipped by hash, or the node is a block short and refuses the next one.
    BOOST_CHECK_EQUAL(n0, 1u);
    BOOST_CHECK_EQUAL(n1, 0u);
    BOOST_CHECK(again == CMWEBStateDB::ConnectResult::OK);
    BOOST_CHECK_EQUAL(n2, 1u);
    BOOST_CHECK(db.HasOutput(id));
    BOOST_CHECK(db.State().IsUnspentByOutputID(id));
    BOOST_CHECK(next == CMWEBStateDB::ConnectResult::OK);
}

// f1528b690 lets a block carry no extension block. validation.cpp hands ConnectBlock the parent's
// mweb_header as prevHeader, and a parent with no extension block has none. the reject path
// rewound the accumulator to prevHeader's counts, so one block that failed after a gap rewound
// it to nothing.
BOOST_AUTO_TEST_CASE(a_refused_block_after_a_gap_leaves_the_accumulator)
{
    const Keys2 k;
    mw::wallet::StealthResult sr1, sr2, sr3;
    const mw::Transaction tx1 = PegInTo(k.addr, 10 * COIN, sr1);
    const mw::Hash id1 = sr1.output.GetOutputID();

    mw::MWEBState seed;
    const mw::Block::Ptr block1 = BlockOf(1, nullptr, seed, tx1);   // height 1: extension block
    BOOST_REQUIRE(seed.ApplyBlock(*block1));
    //                                                                  height 2: no extension block

    CMWEBStateDB db(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(db.ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    const uint64_t o0 = db.State().NumOutputs();

    // height 3 from a miner whose header does not describe this chain: here, one whose
    // accumulator never held height 1. any header that does not match will do.
    const mw::Block::Ptr wrong = BlockOf(3, nullptr, mw::MWEBState(), PegInTo(k.addr, 7 * COIN, sr2));
    bool wrongValidates = true;
    try { wrong->Validate(wrong->GetPegIns(), {}); } catch (const std::exception&) { wrongValidates = false; }
    const CMWEBStateDB::ConnectResult rw = db.ConnectBlock(*wrong, /*prevHeader=*/nullptr, spent, added);
    const uint64_t o1 = db.State().NumOutputs();

    // height 3 as the rest of the network mines it
    const mw::Block::Ptr right = BlockOf(3, nullptr, seed, PegInTo(k.addr, 3 * COIN, sr3));
    const CMWEBStateDB::ConnectResult rr = db.ConnectBlock(*right, nullptr, spent, added);

    CMWEBStateDB clean(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    BOOST_REQUIRE(clean.ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    const CMWEBStateDB::ConnectResult rc = clean.ConnectBlock(*right, nullptr, spent, added);

    printf("[gap] accumulator before: %llu outputs. block with a header that does not match, on a parent with no extension block: Block::Validate %d, ConnectBlock %s\n",
           (unsigned long long)o0, wrongValidates, Name(rw));
    printf("[gap] accumulator after the refusal: %llu outputs; height 1's output: utxo row %d, known unspent %d\n",
           (unsigned long long)o1, (int)db.HasOutput(id1), (int)db.State().IsUnspentByOutputID(id1));
    printf("[gap] the block the network mines at that height: ConnectBlock here %s, on a node that never saw the refused one %s\n",
           Name(rr), Name(rc));

    // Refusing a block whose header does not match must not rewind the
    // accumulator to a null previous header's zero counts.
    BOOST_CHECK_EQUAL(o0, 1u);
    BOOST_CHECK(wrongValidates);
    BOOST_CHECK(rw == CMWEBStateDB::ConnectResult::INVALID);
    BOOST_CHECK_EQUAL(o1, 1u);
    BOOST_CHECK(db.HasOutput(id1));
    BOOST_CHECK(db.State().IsUnspentByOutputID(id1));
    BOOST_CHECK(rr == CMWEBStateDB::ConnectResult::OK);
    BOOST_CHECK(rc == CMWEBStateDB::ConnectResult::OK);
}

// the replay 05a3a54ed is for, with the coins database two extension blocks behind and not one.
BOOST_AUTO_TEST_CASE(replay_of_two_blocks_after_unclean_shutdown)
{
    const Keys2 k;
    mw::wallet::StealthResult sr1, sr2;
    const mw::Transaction tx1 = PegInTo(k.addr, 10 * COIN, sr1);
    const mw::Transaction tx2 = PegInTo(k.addr, 7 * COIN, sr2);

    mw::MWEBState seed;
    const mw::Block::Ptr block1 = BlockOf(1, nullptr, seed, tx1);
    BOOST_REQUIRE(seed.ApplyBlock(*block1));
    const mw::Block::Ptr block2 = BlockOf(2, block1->GetHeader(), seed, tx2);

    CMWEBStateDB db(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(db.ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    BOOST_REQUIRE(db.ConnectBlock(*block2, block1->GetHeader(), spent, added) == CMWEBStateDB::ConnectResult::OK);
    const uint64_t o0 = db.State().NumOutputs();

    const CMWEBStateDB::ConnectResult r1 = db.ConnectBlock(*block1, nullptr, spent, added);
    const uint64_t o1 = db.State().NumOutputs();
    const CMWEBStateDB::ConnectResult r2 = db.ConnectBlock(*block2, block1->GetHeader(), spent, added);
    const uint64_t o2 = db.State().NumOutputs();

    printf("[replay] state holds blocks 1 and 2: %llu outputs\n", (unsigned long long)o0);
    printf("[replay] block 1 again: %s, accumulator now %llu outputs; block 2 again: %s, accumulator %llu outputs\n",
           Name(r1), (unsigned long long)o1, Name(r2), (unsigned long long)o2);

    // Re-applying a block the state already holds is refused, and refusing it
    // leaves the state untouched, however many blocks the replay covers.
    BOOST_CHECK_EQUAL(o0, 2u);
    BOOST_CHECK(r1 == CMWEBStateDB::ConnectResult::INVALID);
    BOOST_CHECK_EQUAL(o1, 2u);
    BOOST_CHECK(r2 == CMWEBStateDB::ConnectResult::INVALID);
    BOOST_CHECK_EQUAL(o2, 2u);
}

// a transaction that shares only some of its kernels with a block was not mined by it. it leaves the
// mempool as a conflict, which is the reason the wallet is told about, and what the block did mine
// leaves as mined.
BOOST_AUTO_TEST_CASE(partly_mined_is_a_conflict)
{
    Keys2 k;
    mw::wallet::StealthResult sa, sb, sc;
    const mw::Transaction a = PegInTo(k.addr, 10 * COIN, sa);
    const mw::Transaction b = PegInTo(k.addr, 10 * COIN, sb);
    const mw::Transaction c = PegInTo(k.addr, 10 * COIN, sc);
    auto mwebOnly = [](const mw::Transaction& tx) {
        CMutableTransaction mtx;
        mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(tx));
        return CTransaction(mtx);
    };
    std::vector<mw::Kernel> kernels = a.GetKernels();
    kernels.push_back(b.GetKernels()[0]);
    const CTransaction ab = mwebOnly(Reassemble(RandomOffset(), RandomOffset(), {}, {sa.output, sb.output}, kernels));
    const CTransaction justC = mwebOnly(c);
    BOOST_REQUIRE(ab.IsMWEBOnly() && justC.IsMWEBOnly());

    CTxMemPool pool(CFeeRate(0));
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(ab.GetHash(), entry.FromTx(ab));
    pool.addUnchecked(justC.GetHash(), entry.FromTx(justC));

    std::map<uint256, MemPoolRemovalReason> removed;
    boost::signals2::scoped_connection watch = pool.NotifyEntryRemoved.connect(
        [&removed](CTransactionRef tx, MemPoolRemovalReason reason) { removed[tx->GetHash()] = reason; });

    // the block has a's kernel and c's, and not b's
    const std::set<mw::Hash> blockKernels{a.GetKernels()[0].GetKernelID(), c.GetKernels()[0].GetKernelID()};
    pool.removeForMWEBBlock(blockKernels, {}, {});

    BOOST_CHECK_EQUAL(pool.size(), 0U);
    BOOST_REQUIRE_EQUAL(removed.count(ab.GetHash()), 1U);
    BOOST_REQUIRE_EQUAL(removed.count(justC.GetHash()), 1U);
    BOOST_CHECK(removed[ab.GetHash()] == MemPoolRemovalReason::CONFLICT);
    BOOST_CHECK(removed[justC.GetHash()] == MemPoolRemovalReason::BLOCK);
}

// A transaction that creates an output the state already holds cannot be mined: ApplyBlock
// refuses an output id it has seen, spent or not, and the builder leaves the transaction out.
// The mempool took it, so it kept a place there at a fee it could never be charged.
BOOST_AUTO_TEST_CASE(the_mempool_refuses_an_output_the_state_holds)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN;
    mw::wallet::StealthResult sr;
    const mw::Transaction paid = PegInTo(k.addr, pegin, sr);

    std::unique_ptr<CMWEBStateDB> previous = std::move(g_mweb_state);
    g_mweb_state.reset(new CMWEBStateDB(1 << 20, /*fMemory=*/true, /*fWipe=*/true));
    struct Restore {
        std::unique_ptr<CMWEBStateDB>& slot;
        std::unique_ptr<CMWEBStateDB> saved;
        ~Restore() { slot = std::move(saved); }
    } restore{g_mweb_state, std::move(previous)};

    CValidationState stBefore;
    const bool before = MWEB::Node::CheckInputsUnspent(Carrying(paid, pegin), stBefore);

    mw::MWEBState seed;
    const mw::Block::Ptr block1 = BlockOf(1, nullptr, seed, paid);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(g_mweb_state->ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);

    CValidationState stAfter;
    const bool after = MWEB::Node::CheckInputsUnspent(Carrying(paid, pegin), stAfter);
    int nDoS = -1;
    stAfter.IsInvalid(nDoS);
    const bool staged = mw::BlockBuilder::Create(2, block1->GetHeader(), g_mweb_state->State())
                            ->AddTransaction(std::make_shared<mw::Transaction>(paid), paid.GetPegIns());

    printf("[mempool output] before its output is in the state: accepted %d\n", before);
    printf("[mempool output] once it is: staged by the builder %d, accepted %d, reason '%s', score %d\n",
           staged, after, stAfter.GetRejectReason().c_str(), nDoS);

    BOOST_CHECK(before);
    BOOST_CHECK(!staged);
    BOOST_CHECK(!after);
    BOOST_CHECK_EQUAL(stAfter.GetRejectReason(), "bad-mweb-output-exists");
    BOOST_CHECK_EQUAL(nDoS, 0);
}

// A kernel can carry a lock height, which its signature covers. Nothing read it: a kernel locked
// to a height was final for any block, staged by the builder at any height and valid in a block
// below the height. Litecoin holds a loose transaction to the lock in IsFinalTx and, since
// v0.21.5.5, a block above its height 3110000 in Block::Validate.
BOOST_AUTO_TEST_CASE(a_kernel_is_not_mined_below_its_lock_height)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN, value = pegin - FEE;
    const int32_t lock = 1000;
    const mw::SecretKey e = RandomKey(), stealthBlind = RandomKey();
    const mw::BlindingFactor off = RandomOffset();
    const mw::wallet::StealthResult sr = mw::wallet::Stealth::Send(k.addr, value, e);
    const mw::Transaction built = mw::wallet::TxBuilder::Build(
        {}, {MWEB::Wallet::StealthOutputCoin(value, sr.blind, e)}, FEE, pegin, {}, off, stealthBlind);
    const mw::Kernel& bk = built.GetKernels()[0];

    // the same kernel with a lock height, signed as the builder signs: the excess is the output
    // blind less the offset, weighted against the stealth excess
    const mw::SecretKey x = mw::Keys::AddSecretKeys(mw::SecretKey(sr.blind.vec()),
                                                    mw::Keys::NegateSecretKey(mw::SecretKey(off.vec())));
    BOOST_REQUIRE(mw::Pedersen::Commit(0, mw::BlindingFactor(x.vec())) == bk.GetExcess());
    const uint8_t features = bk.GetFeatures() | mw::Kernel::HEIGHT_LOCK_FEATURE_BIT;
    const mw::SecretKey sigKey = mw::Keys::AddSecretKeys(
        mw::Keys::MulSecretKeys(x, mw::StealthExcessCoefficient(mw::Pedersen::ToPublicKey(bk.GetExcess()), bk.GetStealthExcess())),
        stealthBlind);
    const mw::Hash msg = mw::Kernel(features, bk.GetFee(), bk.GetPegIn(), bk.GetPegOuts(), lock,
                                    bk.GetStealthExcess(), bk.GetExcess(), mw::Signature()).GetSignatureMessage();
    const mw::Kernel locked(features, bk.GetFee(), bk.GetPegIn(), bk.GetPegOuts(), lock,
                            bk.GetStealthExcess(), bk.GetExcess(), mw::Schnorr::Sign(sigKey, msg.data()));
    const mw::Transaction tx = Reassemble(off, built.GetStealthOffset(), {}, {sr.output}, {locked});
    BOOST_CHECK_NO_THROW(tx.Validate());
    BOOST_CHECK_EQUAL(tx.GetKernels()[0].GetLockHeight(), lock);

    // loose, for the block it would go into
    const CTransaction carrier = Carrying(tx, pegin);
    const bool finalBelow = IsFinalTx(carrier, lock - 1, 0), finalAt = IsFinalTx(carrier, lock, 0);

    // staged by the builder
    const mw::MWEBState empty;
    const bool stagedBelow = mw::BlockBuilder::Create(lock - 1, nullptr, empty)
                                 ->AddTransaction(std::make_shared<mw::Transaction>(tx), tx.GetPegIns());
    const mw::BlockBuilder::Ptr at = mw::BlockBuilder::Create(lock, nullptr, empty);
    BOOST_REQUIRE(at->AddTransaction(std::make_shared<mw::Transaction>(tx), tx.GetPegIns()));
    const mw::Block::Ptr blockAt = at->Build();
    BOOST_REQUIRE(blockAt != nullptr);
    BOOST_CHECK_NO_THROW(blockAt->Validate());

    // and in a block made without the builder: the same body under a header one height lower
    const mw::Header& h = *blockAt->GetHeader();
    const mw::Block early(std::make_shared<mw::Header>(lock - 1, h.GetOutputRoot(), h.GetKernelRoot(), h.GetLeafsetRoot(),
                                                       h.GetKernelOffset(), h.GetStealthOffset(), h.GetNumTXOs(), h.GetNumKernels()),
                          blockAt->GetBody());
    bool earlyValid = true;
    try {
        early.Validate();
    } catch (const std::exception&) {
        earlyValid = false;
    }

    printf("[locked kernel] lock height %d. final for a block at %d: %d, at %d: %d\n", lock, lock - 1, finalBelow, lock, finalAt);
    printf("[locked kernel] staged by the builder at %d: %d. a block at %d that holds it validates: %d\n",
           lock - 1, stagedBelow, lock - 1, earlyValid);

    BOOST_CHECK(!finalBelow);
    BOOST_CHECK(finalAt);
    BOOST_CHECK(!stagedBelow);
    BOOST_CHECK(!earlyValid);
}

// A kernel's fee is 64 bits off the wire and nothing in a block's path held it to a range. The
// balance adds fees as unsigned and the HogEx accounting adds them as signed, so a kernel with a
// negative fee beside one that makes up for it balanced, validated and connected. Litecoin
// refuses an amount out of range wherever it reads one (mw/consensus/Amount.h).
BOOST_AUTO_TEST_CASE(a_kernel_fee_is_in_range)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN, value = pegin - FEE;
    const CAmount stolen = 5 * COIN;
    const mw::SecretKey e = RandomKey(), sb1 = RandomKey(), sb2 = RandomKey(), x1 = RandomKey();
    const mw::BlindingFactor off = RandomOffset();
    const mw::wallet::StealthResult sr = mw::wallet::Stealth::Send(k.addr, value, e);
    const mw::Transaction built = mw::wallet::TxBuilder::Build(
        {}, {MWEB::Wallet::StealthOutputCoin(value, sr.blind, e)}, FEE, pegin, {}, off, sb1);
    const mw::Kernel& bk = built.GetKernels()[0];

    // the excess the one kernel had, split over two: x = x1 + x2
    const mw::SecretKey x = mw::Keys::AddSecretKeys(mw::SecretKey(sr.blind.vec()),
                                                    mw::Keys::NegateSecretKey(mw::SecretKey(off.vec())));
    BOOST_REQUIRE(mw::Pedersen::Commit(0, mw::BlindingFactor(x.vec())) == bk.GetExcess());
    const mw::SecretKey x2 = mw::Keys::AddSecretKeys(x, mw::Keys::NegateSecretKey(x1));

    auto sign = [](uint8_t features, CAmount fee, CAmount peg, const mw::SecretKey& excess, const mw::SecretKey& stealth) {
        const mw::Commitment commit = mw::Pedersen::Commit(0, mw::BlindingFactor(excess.vec()));
        const mw::PublicKey stealthExcess = mw::Keys::PublicKeyFrom(stealth);
        const mw::SecretKey sigKey = mw::Keys::AddSecretKeys(
            mw::Keys::MulSecretKeys(excess, mw::StealthExcessCoefficient(mw::Pedersen::ToPublicKey(commit), stealthExcess)), stealth);
        const mw::Hash msg = mw::Kernel(features, fee, peg, {}, 0, stealthExcess, commit, mw::Signature()).GetSignatureMessage();
        return mw::Kernel(features, fee, peg, {}, 0, stealthExcess, commit, mw::Schnorr::Sign(sigKey, msg.data()));
    };
    const uint8_t feeOnly = mw::Kernel::FEE_FEATURE_BIT | mw::Kernel::STEALTH_EXCESS_FEATURE_BIT;
    const mw::Kernel negative = sign(feeOnly, -stolen, 0, x1, sb1);
    const mw::Kernel making_up = sign(feeOnly | mw::Kernel::PEGIN_FEATURE_BIT, FEE + stolen, pegin, x2, sb2);
    // the stealth offset is the sender key less both stealth blinds
    const mw::SecretKey stealthOffset = mw::Keys::AddSecretKeys(
        e, mw::Keys::NegateSecretKey(mw::Keys::AddSecretKeys(sb1, sb2)));
    const mw::Transaction tx = Reassemble(off, mw::BlindingFactor(stealthOffset.vec()), {}, {sr.output}, {negative, making_up});

    bool txValid = true, blockValid = false;
    try {
        tx.Validate();
    } catch (const std::exception&) {
        txValid = false;
    }
    const mw::MWEBState empty;
    const mw::BlockBuilder::Ptr builder = mw::BlockBuilder::Create(1, nullptr, empty);
    const bool staged = builder->AddTransaction(std::make_shared<mw::Transaction>(tx), tx.GetPegIns());
    if (staged) {
        const mw::Block::Ptr block = builder->Build();
        blockValid = block != nullptr;
        try {
            if (blockValid) block->Validate(tx.GetPegIns(), {});
        } catch (const std::exception&) {
            blockValid = false;
        }
    }
    printf("[fee range] kernels with fees %lld and %lld: the transaction validates %d, staged %d, the block validates %d\n",
           (long long)negative.GetFee(), (long long)making_up.GetFee(), txValid, staged, blockValid);

    BOOST_CHECK(!txValid);
    BOOST_CHECK(!staged);
    BOOST_CHECK(!blockValid);
}

// The pool is one output and the HogEx one transaction, so what the pool holds and what a block
// pegs in are together at most MAX_MONEY, which here is 10 billion and less than a fifteenth of
// the supply. The miner staged a peg-in whatever the pool held, and a template whose HogEx was
// out of range failed its own validity check for as long as the peg-in was in the mempool.
BOOST_AUTO_TEST_CASE(the_miner_leaves_out_a_peg_in_the_pool_has_no_room_for)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN;
    mw::wallet::StealthResult sr;
    const mw::Transaction paid = PegInTo(k.addr, pegin, sr);
    const CTransaction carrier = Carrying(paid, pegin);

    CTxMemPool pool(CFeeRate(0));
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(carrier.GetHash(), entry.FromTx(carrier));
    const CTxMemPool::txiter it = pool.mapTx.find(carrier.GetHash());
    BOOST_REQUIRE(it != pool.mapTx.end());

    MWEB::Miner room, full;
    room.NewBlock(1, nullptr, MAX_MONEY - pegin);
    full.NewBlock(1, nullptr, MAX_MONEY - pegin + 1);
    const bool fits = room.AddMWEBTransaction(it);
    const bool over = full.AddMWEBTransaction(it);
    printf("[pool room] a peg-in of %lld with the pool at MAX_MONEY less that: staged %d. with one more in the pool: staged %d\n",
           (long long)pegin, fits, over);

    BOOST_CHECK(fits);
    BOOST_CHECK(!over);
}

// A peg-out is an output of the HogEx, and the signature operations of its script count toward
// the block's limit there. Nothing counted them before the block was built: a transaction's
// cost in the mempool left its peg-outs out, a spend inside the extension block cost 0, and
// relay asked nothing of a peg-out's script. One standard transaction with 1001 peg-outs to
// bare multisig put 20020 on the HogEx of every template that staged it.
BOOST_AUTO_TEST_CASE(a_peg_out_script_is_counted_before_the_block_is_built)
{
    const CAmount fee = COIN, each = COIN;
    const CScript multisig = CScript() << OP_1 << ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798") << OP_1 << OP_CHECKMULTISIG;
    std::vector<mw::PegOutCoin> pegouts(1001, mw::PegOutCoin(each, multisig));
    const CAmount pegin = fee + each * (CAmount)pegouts.size();
    const mw::Transaction tx = mw::wallet::TxBuilder::Build({}, {}, fee, pegin, pegouts, RandomOffset());
    BOOST_CHECK_NO_THROW(tx.Validate());
    const CTransaction carrier = Carrying(tx, pegin);

    CValidationState state;
    std::string reason;
    const bool checked = MWEB::Node::CheckTransaction(carrier, state);
    const bool standard = IsStandardTx(carrier, reason, /*witnessEnabled=*/true) && MWEB::Policy::CheckWeight(carrier, reason);
    const unsigned int counted = GetLegacySigOpCount(carrier);

    // what the HogEx of a block that takes it carries
    CMutableTransaction hogex;
    hogex.vout.emplace_back(pegin, CScript() << OP_8 << std::vector<unsigned char>(32, 0));
    for (const mw::PegOutCoin& pegout : tx.GetPegOuts())
        hogex.vout.emplace_back(pegout.GetAmount(), pegout.GetScriptPubKey());
    const unsigned int inBlock = GetLegacySigOpCount(CTransaction(hogex));

    // a peg-out to a script that is no standard output
    const CScript odd = CScript() << OP_CHECKMULTISIG << OP_CHECKMULTISIG << OP_1;
    const CAmount pegin2 = fee + each;
    const CTransaction oddCarrier = Carrying(mw::wallet::TxBuilder::Build({}, {}, fee, pegin2, {mw::PegOutCoin(each, odd)}, RandomOffset()), pegin2);
    std::string oddReason;
    const bool oddStandard = IsStandardTx(oddCarrier, oddReason, /*witnessEnabled=*/true);

    printf("[peg-out sigops] %u peg-outs to bare multisig: checked %d, standard %d, counted for the transaction %u, on the HogEx %u, the block limit %d\n",
           (unsigned)pegouts.size(), checked, standard, counted, inBlock, (int)MAX_BLOCK_SIGOPS_COST);
    printf("[peg-out sigops] a peg-out to OP_CHECKMULTISIG OP_CHECKMULTISIG OP_1: standard %d %s\n", oddStandard, oddReason.c_str());
    if (getenv("PEGOUT_HEX") != NULL)
        printf("PEGOUT_HEX %s\n", EncodeHexTx(carrier).c_str());

    BOOST_CHECK(checked);
    BOOST_CHECK_EQUAL(inBlock, 20020U);
    BOOST_CHECK(inBlock > MAX_BLOCK_SIGOPS_COST);
    BOOST_CHECK_EQUAL(counted, inBlock);
    BOOST_CHECK(counted * WITNESS_SCALE_FACTOR > MAX_STANDARD_TX_SIGOPS_COST);
    BOOST_CHECK(!oddStandard);
}

// A spend inside the extension block has no canonical half and is not in the block's list of
// transactions, and the block assembler passed it by before it added a transaction's signature
// operations to the block's. So a template took any number of them, each within the limit for
// one transaction, and their peg-outs met on the HogEx. Six spends of 199 peg-outs to bare
// multisig are made and counted here. mweb-pegout-budget.py sends them to a node, and
// data/mweb-pegout-budget.hex is what this prints with PEGOUT_BUDGET_HEX set: the peg-in that
// makes the six outputs, then the six spends.
BOOST_AUTO_TEST_CASE(spends_within_the_limit_are_over_a_block_together)
{
    const Keys2 k;
    const size_t nSpends = 6, nPegOuts = 199;
    const CAmount fee = COIN, each = COIN;
    const CAmount value = fee + each * (CAmount)nPegOuts;
    const CAmount pegin = fee + value * (CAmount)nSpends;
    const CScript multisig = CScript() << OP_1 << ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798") << OP_1 << OP_CHECKMULTISIG;

    // one peg-in that pays six outputs to one address
    std::vector<mw::wallet::Coin> coins;
    std::vector<mw::Output> outs;
    for (size_t i = 0; i < nSpends; i++) {
        const mw::SecretKey e = RandomKey();
        const mw::wallet::StealthResult sr = mw::wallet::Stealth::Send(k.addr, value, e);
        coins.push_back(MWEB::Wallet::StealthOutputCoin(value, sr.blind, e));
        outs.push_back(sr.output);
    }
    const mw::Transaction plain = mw::wallet::TxBuilder::Build({}, coins, fee, pegin, RandomOffset());
    const mw::Transaction paid = Reassemble(plain.GetKernelOffset(), plain.GetStealthOffset(), {}, outs, plain.GetKernels());
    BOOST_REQUIRE_NO_THROW(paid.Validate());
    BOOST_REQUIRE(paid.IsStandard());
    const CTransaction carrier = Carrying(paid, pegin);

    // and a spend of each, all of it pegged out
    unsigned int together = 0;
    bool allChecked = true, allStandard = true, allWithin = true;
    std::vector<CTransaction> spends;
    for (const mw::Output& out : paid.GetOutputs()) {
        mw::wallet::Coin mine;
        mine.value = mw::wallet::Stealth::RecoverValue(out, k.scan);
        mine.blind = mw::wallet::Stealth::RecoverBlind(out, k.scan);
        mine.outputID = out.GetOutputID();
        mine.spendKey = mw::wallet::Stealth::RecoverSpendKey(out, k.scan, k.spend);
        BOOST_REQUIRE(mine.value == static_cast<uint64_t>(value));
        const mw::Transaction spend = mw::wallet::TxBuilder::Build(
            {mine}, {}, fee, 0, std::vector<mw::PegOutCoin>(nPegOuts, mw::PegOutCoin(each, multisig)), RandomOffset());
        BOOST_REQUIRE_NO_THROW(spend.Validate());
        const CTransaction alone = Alone(spend);
        BOOST_REQUIRE(alone.IsMWEBOnly());

        CValidationState state;
        std::string reason;
        allChecked = allChecked && MWEB::Node::CheckTransaction(alone, state);
        allStandard = allStandard && spend.IsStandard() && IsStandardTx(alone, reason, /*witnessEnabled=*/true) && MWEB::Policy::CheckWeight(alone, reason);
        const unsigned int counted = GetLegacySigOpCount(alone);
        allWithin = allWithin && counted * WITNESS_SCALE_FACTOR <= MAX_STANDARD_TX_SIGOPS_COST;
        together += counted;
        spends.push_back(alone);
    }

    printf("[peg-out budget] %u spends of %u peg-outs to bare multisig: checked %d, standard %d, each within the %u a transaction may have %d, together %u, the block limit %d\n",
           (unsigned)nSpends, (unsigned)nPegOuts, allChecked, allStandard, (unsigned)MAX_STANDARD_TX_SIGOPS_COST, allWithin, together, (int)MAX_BLOCK_SIGOPS_COST);
    if (getenv("PEGOUT_BUDGET_HEX") != NULL) {
        printf("PEGOUT_BUDGET_HEX %s\n", EncodeHexTx(carrier).c_str());
        for (const CTransaction& alone : spends)
            printf("PEGOUT_BUDGET_HEX %s\n", EncodeHexTx(alone).c_str());
    }

    BOOST_CHECK(allChecked);
    BOOST_CHECK(allStandard);
    BOOST_CHECK(allWithin);
    BOOST_CHECK_EQUAL(together, 23880U);
    BOOST_CHECK(together * WITNESS_SCALE_FACTOR > MAX_BLOCK_SIGOPS_COST);
}

// Two spends inside the extension block that make the same output are each valid alone and the
// mempool holds both, since the output is in neither the state nor a block yet. A block takes
// one. The block assembler counted the others toward the template all the same, their bytes and
// their extension weight, and left them out of the extension block, so a transaction that could
// never be mined, and so never paid the fee it declared, took the room of ones that could.
// Here one honest spend and five such spends are made and given to a block builder in both
// orders. mweb-refused-spend.py sends them to a node, and data/mweb-refused-spend.hex is what
// this prints with REFUSED_SPEND_HEX set: the peg-in that makes the outputs they spend, the
// spend, then the others. REFUSED_SPEND_OUTPUTS gives each of the others that many outputs of
// its own, which is how one is made large, as one number or one for each, separated by commas.
BOOST_AUTO_TEST_CASE(a_block_takes_one_of_the_spends_that_make_one_output)
{
    // not the address of the prototype wallet, which would take these outputs for its own
    const mw::SecretKey scan = K(0x33), spendKey = K(0x44);
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spendKey)};
    const size_t nOthers = 5;
    std::vector<size_t> nOwn(nOthers, 0);
    if (getenv("REFUSED_SPEND_OUTPUTS") != NULL) {
        const std::string given = getenv("REFUSED_SPEND_OUTPUTS");
        for (size_t i = 0, from = 0; i < nOthers; i++) {
            const size_t comma = given.find(',', from);
            nOwn[i] = (size_t)atoi(given.substr(from, comma - from).c_str());
            if (comma != std::string::npos)
                from = comma + 1;
        }
    }
    const CAmount fee = COIN, declared = 100 * COIN, shared = 10 * COIN, each = COIN;
    const CAmount first = shared + fee;
    std::vector<CAmount> values{first};
    CAmount pegin = fee + first;
    for (size_t n : nOwn) {
        values.push_back(shared + each * (CAmount)n + declared);
        pegin += values.back();
    }

    // a peg-in that pays one output for the spend and one for each of the others
    std::vector<mw::wallet::Coin> coins;
    std::vector<mw::Output> outs;
    for (const CAmount value : values) {
        const mw::SecretKey e = RandomKey();
        const mw::wallet::StealthResult sr = mw::wallet::Stealth::Send(addr, value, e);
        coins.push_back(MWEB::Wallet::StealthOutputCoin(value, sr.blind, e));
        outs.push_back(sr.output);
    }
    const mw::Transaction plain = mw::wallet::TxBuilder::Build({}, coins, fee, pegin, RandomOffset());
    const mw::Transaction paid = Reassemble(plain.GetKernelOffset(), plain.GetStealthOffset(), {}, outs, plain.GetKernels());
    BOOST_REQUIRE_NO_THROW(paid.Validate());
    BOOST_REQUIRE(paid.IsStandard());

    mw::MWEBState seed;
    const mw::Block::Ptr block1 = BlockOf(1, nullptr, seed, paid);
    BOOST_REQUIRE(seed.ApplyBlock(*block1));

    // the output all of them make
    const mw::SecretKey eShared = RandomKey();
    const mw::wallet::StealthResult srShared = mw::wallet::Stealth::Send(addr, shared, eShared);

    std::vector<mw::Transaction> spends;
    for (const mw::Output& out : outs) {
        mw::wallet::Coin mine;
        mine.value = mw::wallet::Stealth::RecoverValue(out, scan);
        mine.blind = mw::wallet::Stealth::RecoverBlind(out, scan);
        mine.outputID = out.GetOutputID();
        mine.spendKey = mw::wallet::Stealth::RecoverSpendKey(out, scan, spendKey);
        const bool fFirst = spends.empty();
        BOOST_REQUIRE(mine.value == static_cast<uint64_t>(values[spends.size()]));

        std::vector<mw::wallet::Coin> made{MWEB::Wallet::StealthOutputCoin(shared, srShared.blind, eShared)};
        std::vector<mw::Output> madeOuts{srShared.output};
        for (size_t j = 0; !fFirst && j < nOwn[spends.size() - 1]; j++) {
            const mw::SecretKey e = RandomKey();
            const mw::wallet::StealthResult sr = mw::wallet::Stealth::Send(addr, each, e);
            made.push_back(MWEB::Wallet::StealthOutputCoin(each, sr.blind, e));
            madeOuts.push_back(sr.output);
        }
        const mw::Transaction built = mw::wallet::TxBuilder::Build({mine}, made, fFirst ? fee : declared, RandomOffset());
        const mw::Transaction spend = Reassemble(built.GetKernelOffset(), built.GetStealthOffset(), built.GetInputs(), madeOuts, built.GetKernels());
        BOOST_REQUIRE_NO_THROW(spend.Validate());
        spends.push_back(spend);
    }

    bool allChecked = true, allStandard = true;
    size_t nBytes = 0, nWeight = 0;
    for (size_t i = 0; i < spends.size(); i++) {
        const CTransaction alone = Alone(spends[i]);
        CValidationState state;
        std::string reason;
        allChecked = allChecked && MWEB::Node::CheckTransaction(alone, state);
        allStandard = allStandard && spends[i].IsStandard() && IsStandardTx(alone, reason, /*witnessEnabled=*/true) &&
                      MWEB::Policy::CheckWeight(alone, reason) && MWEB::Policy::CheckFee(alone, CFeeRate(DEFAULT_MIN_RELAY_TX_FEE), reason);
        if (i == 1) {
            nBytes = ::GetSerializeSize(alone, SER_NETWORK, PROTOCOL_VERSION);
            nWeight = Weight::Calculate(spends[i].GetBody());
        }
    }

    // a block takes the spend and none of the others, or one of the others and not the spend
    auto first1 = mw::BlockBuilder::Create(2, block1->GetHeader(), seed);
    const bool spendStaged = first1->AddTransaction(std::make_shared<mw::Transaction>(spends[0]), {});
    size_t othersAfter = 0;
    for (size_t i = 1; i < spends.size(); i++)
        othersAfter += first1->AddTransaction(std::make_shared<mw::Transaction>(spends[i]), {});
    auto first2 = mw::BlockBuilder::Create(2, block1->GetHeader(), seed);
    size_t othersFirst = 0;
    for (size_t i = 1; i < spends.size(); i++)
        othersFirst += first2->AddTransaction(std::make_shared<mw::Transaction>(spends[i]), {});
    const bool spendAfter = first2->AddTransaction(std::make_shared<mw::Transaction>(spends[0]), {});

    printf("[one output] a spend and %u others that make its output, the first of the others %u bytes and weight %u: checked %d, standard %d\n",
           (unsigned)nOthers, (unsigned)nBytes, (unsigned)nWeight, allChecked, allStandard);
    printf("[one output] a block that has the spend takes %u of the others. a block given the others first takes %u of them, and the spend %d\n",
           (unsigned)othersAfter, (unsigned)othersFirst, spendAfter);
    if (getenv("REFUSED_SPEND_HEX") != NULL) {
        printf("REFUSED_SPEND_HEX %s\n", EncodeHexTx(Carrying(paid, pegin)).c_str());
        for (const mw::Transaction& spend : spends)
            printf("REFUSED_SPEND_HEX %s\n", EncodeHexTx(Alone(spend)).c_str());
    }

    BOOST_CHECK(allChecked);
    BOOST_CHECK(allStandard);
    BOOST_CHECK(spendStaged);
    BOOST_CHECK_EQUAL(othersAfter, 0U);
    BOOST_CHECK_EQUAL(othersFirst, 1U);
    BOOST_CHECK(!spendAfter);

    // Once a block has taken the spend the others leave the mempool. The output they make is
    // made, and an output is made once, so none of them can be mined. They share no kernel
    // with the block and spend nothing it spent, and they were left where they were.
    mw::wallet::StealthResult srApart;
    const CTransaction apart = Alone(PegInTo(addr, 10 * COIN, srApart));
    CTxMemPool pool(CFeeRate(0));
    TestMemPoolEntryHelper entry;
    for (const mw::Transaction& spend : spends)
        pool.addUnchecked(Alone(spend).GetHash(), entry.FromTx(Alone(spend)));
    pool.addUnchecked(apart.GetHash(), entry.FromTx(apart));

    std::map<uint256, MemPoolRemovalReason> removed;
    boost::signals2::scoped_connection watch = pool.NotifyEntryRemoved.connect(
        [&removed](CTransactionRef tx, MemPoolRemovalReason reason) { removed[tx->GetHash()] = reason; });
    pool.removeForMWEBBlock({spends[0].GetKernels()[0].GetKernelID()}, {spends[0].GetInputs()[0].GetOutputID()},
                            {srShared.output.GetOutputID()});

    size_t nConflicts = 0;
    for (size_t i = 1; i < spends.size(); i++)
        nConflicts += removed.count(Alone(spends[i]).GetHash()) && removed[Alone(spends[i]).GetHash()] == MemPoolRemovalReason::CONFLICT;
    printf("[one output] the block connected: %u transactions left in a mempool that held %u, %u of the others removed as conflicts\n",
           (unsigned)pool.size(), (unsigned)spends.size() + 1, (unsigned)nConflicts);
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    BOOST_CHECK(pool.exists(apart.GetHash()));
    BOOST_REQUIRE_EQUAL(removed.count(Alone(spends[0]).GetHash()), 1U);
    BOOST_CHECK(removed[Alone(spends[0]).GetHash()] == MemPoolRemovalReason::BLOCK);
    BOOST_CHECK_EQUAL(nConflicts, nOthers);
}

// No transaction of a block carries extension data, and a block is refused for one that does
// before that data is validated. CheckBlock runs ahead of cs_main, and validating first
// meant a peer's block of such transactions was 1.6 s of range proofs on the message thread
// for 820 kB, with nothing held, before the block was refused for carrying them.
BOOST_AUTO_TEST_CASE(a_block_refuses_extension_data_before_validating_it)
{
    const Keys2 k;
    const CAmount pegin = 10 * COIN;
    mw::wallet::StealthResult sr;
    const mw::Transaction paid = PegInTo(k.addr, pegin, sr);
    // the same under another kernel offset: its sums fail wherever it is validated
    const mw::Transaction broken = Reassemble(RandomOffset(), paid.GetStealthOffset(),
                                              paid.GetInputs(), paid.GetOutputs(), paid.GetKernels());

    CValidationState loose;
    BOOST_CHECK(CheckTransaction(Carrying(paid, pegin), loose));
    BOOST_CHECK(!CheckTransaction(Carrying(broken, pegin), loose));
    BOOST_CHECK_EQUAL(loose.GetRejectReason(), "bad-mweb-txn");

    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig = CScript() << 1 << OP_0;
    coinbase.vout.emplace_back(0, CScript() << OP_TRUE);

    CBlock block;
    block.vtx.push_back(MakeTransactionRef(coinbase));
    block.vtx.push_back(MakeTransactionRef(Carrying(broken, pegin)));
    CValidationState state;
    BOOST_CHECK(!CheckBlock(block, state, false, false));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "unexpected-mweb-data");
}

// getmwebutxos is answered from here. The outputs are found by their leaves, so that a
// request costs what it returns wherever it starts, and a reply is held to a size as well as
// to a count, since an output may carry extra data.
BOOST_AUTO_TEST_CASE(outputs_are_served_by_leaf_and_to_a_size)
{
    const Keys2 k;
    mw::MWEBState seed;
    CMWEBStateDB db(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    std::vector<mw::Output> made;
    mw::Header::CPtr prev;
    for (int height = 1; height <= 4; ++height) {
        mw::wallet::StealthResult sr;
        const mw::Transaction tx = PegInTo(k.addr, (5 + height) * COIN, sr);
        const mw::Block::Ptr block = BlockOf(height, prev, seed, tx);
        BOOST_REQUIRE(db.ConnectBlock(*block, prev, spent, added) == CMWEBStateDB::ConnectResult::OK);
        BOOST_REQUIRE(seed.ApplyBlock(*block));
        prev = block->GetHeader();
        made.push_back(sr.output);
    }
    BOOST_REQUIRE_EQUAL(db.State().NumOutputs(), 4u);

    auto ids = [](const std::vector<mw::Output>& outputs) {
        std::vector<mw::Hash> v;
        for (const mw::Output& o : outputs) v.push_back(o.GetOutputID());
        return v;
    };
    const std::vector<mw::Hash> all = ids(made);
    auto from = [&](size_t first, size_t count) {
        return std::vector<mw::Hash>(all.begin() + first, all.begin() + first + count);
    };

    // in the order of their leaves, from the leaf asked for
    BOOST_CHECK(ids(db.GetUTXOs(0, 10)) == all);
    BOOST_CHECK(ids(db.GetUTXOs(1, 10)) == from(1, 3));
    BOOST_CHECK(ids(db.GetUTXOs(3, 10)) == from(3, 1));
    BOOST_CHECK(ids(db.GetUTXOs(1, 2)) == from(1, 2));
    BOOST_CHECK(db.GetUTXOs(0, 0).empty());
    // past the last leaf, and far past the leaf set
    BOOST_CHECK(db.GetUTXOs(4, 10).empty());
    BOOST_CHECK(db.GetUTXOs(uint64_t(1) << 40, 10).empty());
    BOOST_CHECK(db.GetUTXOs(std::numeric_limits<uint64_t>::max(), 10).empty());

    // to a size: what fits, and one whatever its size
    const uint64_t one = ::GetSerializeSize(made[0], SER_NETWORK, PROTOCOL_VERSION);
    for (const mw::Output& o : made)
        BOOST_REQUIRE_EQUAL(::GetSerializeSize(o, SER_NETWORK, PROTOCOL_VERSION), one);
    BOOST_CHECK(ids(db.GetUTXOs(0, 10, 4 * one)) == all);
    BOOST_CHECK(ids(db.GetUTXOs(0, 10, 4 * one - 1)) == from(0, 3));
    BOOST_CHECK(ids(db.GetUTXOs(1, 10, 2 * one)) == from(1, 2));
    BOOST_CHECK(ids(db.GetUTXOs(1, 10, one - 1)) == from(1, 1));
    BOOST_CHECK(ids(db.GetUTXOs(2, 10, 0)) == from(2, 1));
    printf("[serve] an output is %llu bytes: 4096 of them are %llu, and a message holds %u\n",
           (unsigned long long)one, (unsigned long long)(4096 * one), MAX_PROTOCOL_MESSAGE_LENGTH);
    BOOST_CHECK(4096 * one + 1000 <= MAX_PROTOCOL_MESSAGE_LENGTH);
}

BOOST_AUTO_TEST_SUITE_END()
