// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A block may spend an output it makes, as on Litecoin, whose view takes a
// block's outputs before it spends its inputs.

#include "test/test_bitcoin.h"

#include <mw/crypto/Keys.h>
#include <mw/models/block/Block.h>
#include <mw/models/block/BlockUndo.h>
#include <mw/models/block/Header.h>
#include <mw/models/tx/Transaction.h>
#include <mw/node/BlockBuilder.h>
#include <mw/node/MWEBState.h>
#include <mw/wallet/Stealth.h>
#include <mw/wallet/TxBuilder.h>

#include "mweb/mweb_db.h"
#include "mweb/mweb_wallet.h"

#include <boost/test/unit_test.hpp>

#include <limits>

namespace {

const CAmount FEE = 100000;
typedef CMWEBStateDB::ConnectResult Res;

mw::SecretKey Fill(uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); }

mw::BlindingFactor Sum(const mw::BlindingFactor& a, const mw::BlindingFactor& b)
{
    return mw::BlindingFactor(mw::Keys::AddSecretKeys(mw::SecretKey(a.vec()), mw::SecretKey(b.vec())).vec());
}

template <typename T>
void ByHash(std::vector<T>& v)
{
    std::sort(v.begin(), v.end(), [](const T& a, const T& b) { return a.GetHash() < b.GetHash(); });
}

// The block of `txs` on `state`, whether or not a node would take it.
mw::Block::Ptr ByHand(int height, mw::MWEBState state, const std::vector<mw::Transaction>& txs)
{
    std::vector<mw::Input> ins;
    std::vector<mw::Output> outs;
    std::vector<mw::Kernel> kers;
    mw::BlindingFactor koff = txs[0].GetKernelOffset(), soff = txs[0].GetStealthOffset();
    for (size_t i = 0; i < txs.size(); i++) {
        ins.insert(ins.end(), txs[i].GetInputs().begin(), txs[i].GetInputs().end());
        outs.insert(outs.end(), txs[i].GetOutputs().begin(), txs[i].GetOutputs().end());
        kers.insert(kers.end(), txs[i].GetKernels().begin(), txs[i].GetKernels().end());
        if (i > 0) {
            koff = Sum(koff, txs[i].GetKernelOffset());
            soff = Sum(soff, txs[i].GetStealthOffset());
        }
    }
    ByHash(ins); ByHash(outs); ByHash(kers);
    for (const mw::Output& o : outs) state.AddOutput(o.GetOutputID());
    for (const mw::Kernel& k : kers) state.AddKernel(k.GetKernelID());
    for (const mw::Input& i : ins) state.SpendByOutputID(i.GetOutputID());
    auto header = std::make_shared<mw::Header>(height, state.OutputRoot(), state.KernelRoot(), state.LeafsetRoot(),
                                               koff, soff, state.NumOutputs(), state.NumKernels());
    return std::make_shared<mw::Block>(header, mw::TxBody(std::move(ins), std::move(outs), std::move(kers)));
}

struct Roots {
    mw::Hash output, kernel, leafset;
    uint64_t outputs, kernels;
    explicit Roots(const mw::MWEBState& s)
        : output(s.OutputRoot()), kernel(s.KernelRoot()), leafset(s.LeafsetRoot()),
          outputs(s.NumOutputs()), kernels(s.NumKernels()) {}
    bool operator==(const Roots& o) const
    {
        return output == o.output && kernel == o.kernel && leafset == o.leafset &&
               outputs == o.outputs && kernels == o.kernels;
    }
};

std::set<mw::Hash> Served(CMWEBStateDB& db)
{
    std::set<mw::Hash> ids;
    for (const mw::Output& o : db.GetUTXOs(0, 1000, std::numeric_limits<uint64_t>::max()))
        ids.insert(o.GetOutputID());
    return ids;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_inblock_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(a_block_spends_an_output_it_makes)
{
    const mw::SecretKey scan = Fill(0x11), spend = Fill(0x22);
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spend)};

    // block 1 holds an earlier peg-in, so that the state is not empty
    const MWEB::Wallet::PegInResult first = MWEB::Wallet::BuildPegIn(7 * COIN, FEE, addr);
    const mw::Hash firstID = first.tx.GetOutputs()[0].GetOutputID();
    mw::MWEBState seed;
    auto b1 = mw::BlockBuilder::Create(1, nullptr, seed);
    BOOST_REQUIRE(b1->AddTransaction(std::make_shared<mw::Transaction>(first.tx), first.tx.GetPegIns()));
    const mw::Block::Ptr block1 = b1->Build();
    BOOST_REQUIRE(block1 != nullptr);
    CMWEBStateDB db(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(db.ConnectBlock(*block1, nullptr, spent, added) == Res::OK);
    BOOST_REQUIRE(seed.ApplyBlock(*block1));
    const Roots at1(db.State());

    // a peg-in, and its owner's spend of the output it makes
    const MWEB::Wallet::PegInResult paid = MWEB::Wallet::BuildPegIn(10 * COIN, FEE, addr);
    const mw::Output& out = paid.tx.GetOutputs()[0];
    const mw::Hash paidID = out.GetOutputID();
    mw::wallet::Coin mine;
    mine.value = mw::wallet::Stealth::RecoverValue(out, scan);
    mine.blind = mw::wallet::Stealth::RecoverBlind(out, scan);
    mine.outputID = paidID;
    mine.spendKey = mw::wallet::Stealth::RecoverSpendKey(out, scan, spend);
    const mw::Transaction child = MWEB::Wallet::BuildStealthSpend(mine, FEE, addr);
    const mw::Hash childID = child.GetOutputs()[0].GetOutputID();

    // An input that names the output and carries another commitment is refused as it is for
    // an output of an earlier block, and so is one output named by two inputs.
    mw::wallet::Coin other = mine;
    other.value -= 1;
    const mw::Transaction unbound = MWEB::Wallet::BuildStealthSpend(other, FEE, addr);
    BOOST_CHECK(db.ConnectBlock(*ByHand(2, seed, {paid.tx, unbound}), block1->GetHeader(), spent, added) == Res::INVALID);
    const mw::Transaction again = MWEB::Wallet::BuildStealthSpend(mine, FEE, addr);
    BOOST_CHECK(db.ConnectBlock(*ByHand(2, seed, {paid.tx, child, again}), block1->GetHeader(), spent, added) == Res::INVALID);
    // A header that commits to other roots is refused after the state has moved, and the
    // state is put back.
    BOOST_CHECK(db.ConnectBlock(*ByHand(2, mw::MWEBState(), {paid.tx, child}), block1->GetHeader(), spent, added) == Res::INVALID);
    BOOST_CHECK(Roots(db.State()) == at1);
    BOOST_CHECK(Served(db) == std::set<mw::Hash>({firstID}));

    // the builder's block of both
    auto b2 = mw::BlockBuilder::Create(2, block1->GetHeader(), seed);
    BOOST_REQUIRE(b2->AddTransaction(std::make_shared<mw::Transaction>(paid.tx), paid.tx.GetPegIns()));
    BOOST_REQUIRE(b2->AddTransaction(std::make_shared<mw::Transaction>(child), {}));
    const mw::Block::Ptr block2 = b2->Build();
    BOOST_REQUIRE(block2 != nullptr);
    BOOST_CHECK_EQUAL(block2->GetInputs().size(), 1U);
    BOOST_CHECK_EQUAL(block2->GetOutputs().size(), 2U);
    BOOST_CHECK_NO_THROW(block2->Validate(paid.tx.GetPegIns(), {}));

    for (int pass = 0; pass < 2; pass++) {
        BOOST_CHECK(db.ConnectBlock(*block2, block1->GetHeader(), spent, added) == Res::OK);
        // The output has its leaf, which is spent, and is not in the set. The undo data has
        // no coin for it.
        BOOST_CHECK_EQUAL(db.State().NumOutputs(), at1.outputs + 2);
        BOOST_CHECK(db.State().HasOutput(paidID));
        BOOST_CHECK(!db.State().IsUnspentByOutputID(paidID));
        BOOST_CHECK(!db.HasOutput(paidID));
        BOOST_CHECK(db.HasOutput(childID));
        BOOST_CHECK(db.State().IsUnspentByOutputID(childID));
        BOOST_CHECK(Served(db) == std::set<mw::Hash>({firstID, childID}));
        BOOST_CHECK(spent.empty());
        BOOST_CHECK_EQUAL(added.size(), 2U);
        mw::MWEBState expect = seed;
        BOOST_CHECK(expect.ApplyBlock(*block2));
        BOOST_CHECK(Roots(db.State()) == Roots(expect));

        // it is not spent a second time by a later block
        BOOST_CHECK(db.ConnectBlock(*ByHand(3, expect, {again}), block2->GetHeader(), spent, added) == Res::INVALID);
        BOOST_CHECK(Roots(db.State()) == Roots(expect));

        if (pass == 0) {
            // disconnected, the state is that of block 1, and the block connects again
            BOOST_CHECK(db.ConnectBlock(*block2, block1->GetHeader(), spent, added) == Res::INVALID);
            std::vector<UTXO> coins;
            std::vector<mw::Hash> ids;
            for (const mw::Output& o : block2->GetOutputs()) ids.push_back(o.GetOutputID());
            BOOST_CHECK(db.DisconnectBlock(mw::BlockUndo(block1->GetHeader(), std::move(coins), std::move(ids))));
            BOOST_CHECK(Roots(db.State()) == at1);
            BOOST_CHECK(!db.State().HasOutput(paidID));
            BOOST_CHECK(!db.HasOutput(childID));
            BOOST_CHECK(Served(db) == std::set<mw::Hash>({firstID}));
        }
    }

    // and a block may spend what a spend in it makes: disconnected again, the block of the
    // peg-in, the spend and a spend of the spend's output leaves the last output only
    std::vector<mw::Hash> ids;
    for (const mw::Output& o : block2->GetOutputs()) ids.push_back(o.GetOutputID());
    BOOST_REQUIRE(db.DisconnectBlock(mw::BlockUndo(block1->GetHeader(), std::vector<UTXO>(), std::move(ids))));
    const mw::Output& mid = child.GetOutputs()[0];
    mw::wallet::Coin next;
    next.value = mw::wallet::Stealth::RecoverValue(mid, scan);
    next.blind = mw::wallet::Stealth::RecoverBlind(mid, scan);
    next.outputID = childID;
    next.spendKey = mw::wallet::Stealth::RecoverSpendKey(mid, scan, spend);
    const mw::Transaction grand = MWEB::Wallet::BuildStealthSpend(next, FEE, addr);
    auto b3 = mw::BlockBuilder::Create(2, block1->GetHeader(), seed);
    BOOST_REQUIRE(b3->AddTransaction(std::make_shared<mw::Transaction>(paid.tx), paid.tx.GetPegIns()));
    BOOST_REQUIRE(b3->AddTransaction(std::make_shared<mw::Transaction>(child), {}));
    BOOST_REQUIRE(b3->AddTransaction(std::make_shared<mw::Transaction>(grand), {}));
    const mw::Block::Ptr three = b3->Build();
    BOOST_REQUIRE(three != nullptr);
    BOOST_CHECK_NO_THROW(three->Validate(paid.tx.GetPegIns(), {}));
    BOOST_CHECK(db.ConnectBlock(*three, block1->GetHeader(), spent, added) == Res::OK);
    BOOST_CHECK(spent.empty());
    BOOST_CHECK_EQUAL(added.size(), 3U);
    BOOST_CHECK(Served(db) == std::set<mw::Hash>({firstID, grand.GetOutputs()[0].GetOutputID()}));
    BOOST_CHECK(!db.HasOutput(paidID));
    BOOST_CHECK(!db.HasOutput(childID));
}

BOOST_AUTO_TEST_SUITE_END()
