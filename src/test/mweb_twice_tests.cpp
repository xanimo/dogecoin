// A loose transaction with two inputs that name one output. Inputs are ordered by a hash
// that covers the input key and the signature, so the pair passes the order check.

#include "test/test_bitcoin.h"

#include <mw/crypto/Keys.h>
#include <mw/models/tx/Transaction.h>
#include <mw/models/block/Block.h>
#include <mw/node/MWEBState.h>
#include <mw/node/BlockBuilder.h>
#include <mw/wallet/TxBuilder.h>
#include <mw/wallet/Stealth.h>

#include "consensus/validation.h"
#include "mweb/mweb_db.h"
#include "mweb/mweb_node.h"
#include "mweb/mweb_policy.h"
#include "mweb/mweb_wallet.h"
#include "core_memusage.h"
#include "net_processing.h"
#include "policy/policy.h"
#include "utilmoneystr.h"
#include "random.h"
#include "validation.h"

#include <boost/test/unit_test.hpp>

#include <cstdio>

namespace {

const CAmount FEE = 100000;

mw::SecretKey Fill(uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); }

mw::BlindingFactor Random()
{
    std::vector<uint8_t> v(32);
    GetStrongRandBytes(v.data(), 32);
    return mw::BlindingFactor(v);
}

CTransaction Alone(const mw::Transaction& tx)
{
    CMutableTransaction mtx;
    mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(tx));
    return CTransaction(mtx);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_twice_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(a_transaction_does_not_spend_one_output_twice)
{
    const mw::SecretKey scan = Fill(0x11), spend = Fill(0x22);
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spend)};
    const CAmount pegin = 10 * COIN, value = pegin - FEE;

    const MWEB::Wallet::PegInResult paid = MWEB::Wallet::BuildPegIn(pegin, FEE, addr);
    mw::MWEBState seed;
    auto b1 = mw::BlockBuilder::Create(1, nullptr, seed);
    BOOST_REQUIRE(b1->AddTransaction(std::make_shared<mw::Transaction>(paid.tx), paid.tx.GetPegIns()));
    const mw::Block::Ptr block1 = b1->Build();
    BOOST_REQUIRE(block1 != nullptr);

    std::unique_ptr<CMWEBStateDB> previous = std::move(g_mweb_state);
    g_mweb_state.reset(new CMWEBStateDB(1 << 20, /*fMemory=*/true, /*fWipe=*/true));
    struct Restore {
        std::unique_ptr<CMWEBStateDB>& slot;
        std::unique_ptr<CMWEBStateDB> saved;
        ~Restore() { slot = std::move(saved); }
    } restore{g_mweb_state, std::move(previous)};
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(g_mweb_state->ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    BOOST_REQUIRE(seed.ApplyBlock(*block1));

    const mw::Output& out = paid.tx.GetOutputs()[0];
    mw::wallet::Coin mine;
    mine.value = mw::wallet::Stealth::RecoverValue(out, scan);
    mine.blind = mw::wallet::Stealth::RecoverBlind(out, scan);
    mine.outputID = out.GetOutputID();
    mine.spendKey = mw::wallet::Stealth::RecoverSpendKey(out, scan, spend);
    BOOST_REQUIRE(mine.value == static_cast<uint64_t>(value));

    // the output again, under another input key. the owner has every secret this takes.
    mw::wallet::Coin again = mine;
    again.inputKey = Fill(0x55);
    // one output worth what one input holds, and the other input's whole value declared as fee
    mw::wallet::Coin made;
    made.value = static_cast<uint64_t>(value);
    made.blind = Random();
    const CAmount declared = value;
    const mw::Transaction twice = mw::wallet::TxBuilder::Build({mine, again}, {made}, declared, 0, Random());
    BOOST_REQUIRE_EQUAL(twice.GetInputs().size(), 2u);
    BOOST_REQUIRE(twice.GetInputs()[0].GetOutputID() == twice.GetInputs()[1].GetOutputID());
    BOOST_REQUIRE(twice.GetInputs()[0].GetHash() != twice.GetInputs()[1].GetHash());

    bool validates = true;
    std::string why;
    try { twice.Validate(); } catch (const std::exception& e) { validates = false; why = e.what(); }

    // what mempool acceptance asks of extension data, in its order
    const CTransaction loose = Alone(twice);
    std::string reason;
    const bool weight = MWEB::Policy::CheckWeight(loose, reason);
    const bool fee = MWEB::Policy::CheckFee(loose, ::minRelayTxFeeRate, reason);
    CValidationState stUnspent, stCheck;
    const bool unspent = MWEB::Node::CheckInputsUnspent(loose, stUnspent);
    const bool check = MWEB::Node::CheckTransaction(loose, stCheck);
    const bool standard = MWEB::Policy::IsStandardTx(loose, reason);

    // the miner, and a block
    const bool staged = mw::BlockBuilder::Create(2, block1->GetHeader(), seed)
                            ->AddTransaction(std::make_shared<mw::Transaction>(twice), {});
    mw::MWEBState after = seed;
    after.AddOutput(twice.GetOutputs()[0].GetOutputID());
    after.AddKernel(twice.GetKernels()[0].GetKernelID());
    after.SpendByOutputID(mine.outputID);
    const mw::Block inBlock(std::make_shared<mw::Header>(2, after.OutputRoot(), after.KernelRoot(), after.LeafsetRoot(),
                                                        twice.GetKernelOffset(), twice.GetStealthOffset(),
                                                        after.NumOutputs(), after.NumKernels()), twice.GetBody());
    std::string blockWhy = "valid";
    try { inBlock.Validate({}, {}); } catch (const std::exception& e) { blockWhy = e.what(); }

    printf("[spent twice] one output of %s in two inputs, one output of %s made, fee declared %s\n",
           FormatMoney(value).c_str(), FormatMoney(value).c_str(), FormatMoney(declared).c_str());
    printf("[spent twice] Transaction::Validate %d %s; weight %d, fee %d, inputs unspent %d, CheckTransaction %d '%s', standard %d\n",
           validates, why.c_str(), weight, fee, unspent, check, stCheck.GetRejectReason().c_str(), standard);
    printf("[spent twice] staged by the builder %d; in a block: %s\n", staged, blockWhy.c_str());

    BOOST_CHECK(!staged);
    BOOST_CHECK_EQUAL(blockWhy, "Duplicate input");
    // a transaction no block takes is not one the mempool takes
    BOOST_CHECK(!validates);
    BOOST_CHECK(!check);
    BOOST_CHECK_EQUAL(stCheck.GetRejectReason(), "bad-mweb-txn");
}

// What is kept of a transaction for compact block reconstruction counts its extension data.
// Its inputs and outputs are all that RecursiveDynamicUsage() and its weight see, so a
// refused transaction with megabytes of extension inputs was kept, a hundred at a time.
BOOST_AUTO_TEST_CASE(reconstruction_ring_counts_extension_data)
{
    const auto with_inputs = [](size_t n) {
        std::vector<mw::Input> ins(n);
        std::vector<mw::Output> outs;
        std::vector<mw::Kernel> kernels(1);
        CMutableTransaction mtx;
        mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(
            mw::BlindingFactor(), mw::BlindingFactor(), mw::TxBody(std::move(ins), std::move(outs), std::move(kernels))));
        return CTransaction(mtx);
    };
    const CTransaction small = with_inputs(1);
    const CTransaction large = with_inputs(700);
    BOOST_CHECK(::GetSerializeSize(large, SER_NETWORK, PROTOCOL_VERSION) > 100000);
    BOOST_CHECK(RecursiveDynamicUsage(large) < 100000);
    BOOST_CHECK(GetTransactionWeight(large) < 100000);
    BOOST_CHECK(FitsCompactExtraTransactions(small));
    BOOST_CHECK(!FitsCompactExtraTransactions(large));
    BOOST_CHECK(FitsCompactExtraTransactions(CTransaction(CMutableTransaction())));
}

BOOST_AUTO_TEST_SUITE_END()
