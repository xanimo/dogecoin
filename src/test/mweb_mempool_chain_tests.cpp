// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A spend of an extension block output that a transaction in the mempool makes.

#include "test/test_bitcoin.h"

#include <mw/crypto/Keys.h>
#include <mw/models/tx/Transaction.h>
#include <mw/wallet/Stealth.h>
#include <mw/wallet/TxBuilder.h>

#include "consensus/validation.h"
#include "mweb/mweb_db.h"
#include "mweb/mweb_node.h"
#include "mweb/mweb_wallet.h"
#include "script/standard.h"
#include "txmempool.h"

#include <boost/test/unit_test.hpp>

namespace {

const CAmount FEE = 100000;

CTransaction Alone(const mw::Transaction& tx)
{
    CMutableTransaction mtx;
    mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(tx));
    return CTransaction(mtx);
}

CTransaction Carrying(const mw::Transaction& tx, CAmount pegin)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(uint256S("01"), 0));
    mtx.vout.emplace_back(pegin, GetScriptForMWEBPegin(tx.GetKernels()[0].GetKernelID()));
    mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(tx));
    return CTransaction(mtx);
}

std::string Refusal(const CTransaction& tx, const CTxMemPool* pool, int* score = NULL)
{
    CValidationState state;
    if (MWEB::Node::CheckInputsUnspent(tx, state, pool))
        return "";
    int nDoS = 0;
    state.IsInvalid(nDoS);
    if (score) *score = nDoS;
    return state.GetRejectReason();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_mempool_chain_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(a_spend_of_what_the_mempool_makes)
{
    const mw::SecretKey scan(std::vector<uint8_t>(32, 0x51)), spend(std::vector<uint8_t>(32, 0x52));
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spend)};

    // the mempool path asks the global, so an empty state is installed for the case
    std::unique_ptr<CMWEBStateDB> previous = std::move(g_mweb_state);
    g_mweb_state.reset(new CMWEBStateDB(1 << 20, /*fMemory=*/true, /*fWipe=*/true));
    struct Restore {
        std::unique_ptr<CMWEBStateDB>& slot;
        std::unique_ptr<CMWEBStateDB> saved;
        ~Restore() { slot = std::move(saved); }
    } restore{g_mweb_state, std::move(previous)};

    // a peg-in, its owner's spend of the output it makes, and a spend of that spend's output
    const MWEB::Wallet::PegInResult paid = MWEB::Wallet::BuildPegIn(10 * COIN, FEE, addr);
    const CTransaction parent = Carrying(paid.tx, 10 * COIN);
    auto coin = [&](const mw::Output& out) {
        mw::wallet::Coin c;
        c.value = mw::wallet::Stealth::RecoverValue(out, scan);
        c.blind = mw::wallet::Stealth::RecoverBlind(out, scan);
        c.outputID = out.GetOutputID();
        c.spendKey = mw::wallet::Stealth::RecoverSpendKey(out, scan, spend);
        return c;
    };
    const mw::wallet::Coin mine = coin(paid.tx.GetOutputs()[0]);
    const mw::Transaction childTx = MWEB::Wallet::BuildStealthSpend(mine, FEE, addr);
    const CTransaction child = Alone(childTx);
    const CTransaction grand = Alone(MWEB::Wallet::BuildStealthSpend(coin(childTx.GetOutputs()[0]), FEE, addr));

    CTxMemPool pool(CFeeRate(0));
    TestMemPoolEntryHelper entry;

    // nothing makes the output yet, with a pool or without one
    BOOST_CHECK_EQUAL(Refusal(child, &pool), "bad-mweb-missing-input");
    BOOST_CHECK_EQUAL(Refusal(child, NULL), "bad-mweb-missing-input");

    pool.addUnchecked(parent.GetHash(), entry.FromTx(parent));
    BOOST_CHECK_EQUAL(Refusal(child, &pool), "");
    BOOST_CHECK_EQUAL(Refusal(child, NULL), "bad-mweb-missing-input");
    BOOST_CHECK_EQUAL(Refusal(grand, &pool), "bad-mweb-missing-input");

    // an input that names the output with another commitment is refused and scored, as one
    // that misstates an output of the state is
    mw::wallet::Coin other = mine;
    other.value -= 1;
    int score = 0;
    BOOST_CHECK_EQUAL(Refusal(Alone(MWEB::Wallet::BuildStealthSpend(other, FEE, addr)), &pool, &score), "bad-mweb-input-mismatch");
    BOOST_CHECK_EQUAL(score, 10);

    // a second transaction that carries the parent's kernel is refused, and is not when the
    // parent is not there. mweb-refused-spend.py has one that makes its output under another
    score = -1;
    BOOST_CHECK(pool.HasMWEBKernel(paid.tx.GetKernels()[0].GetKernelID()));
    BOOST_CHECK_EQUAL(Refusal(Carrying(paid.tx, 9 * COIN), &pool, &score), "mweb-kernel-conflict");
    BOOST_CHECK_EQUAL(score, 0);
    BOOST_CHECK_EQUAL(Refusal(Carrying(paid.tx, 9 * COIN), NULL), "");
    // the parent itself is left to be told that the pool has it
    BOOST_CHECK_EQUAL(Refusal(parent, &pool), "");

    // the child is the parent's child and the grandchild the child's
    pool.addUnchecked(child.GetHash(), entry.FromTx(child));
    BOOST_CHECK_EQUAL(Refusal(grand, &pool), "");
    pool.addUnchecked(grand.GetHash(), entry.FromTx(grand));
    BOOST_CHECK_EQUAL(pool.mapTx.find(parent.GetHash())->GetCountWithDescendants(), 3U);
    BOOST_CHECK_EQUAL(pool.mapTx.find(child.GetHash())->GetCountWithAncestors(), 2U);
    BOOST_CHECK_EQUAL(pool.mapTx.find(grand.GetHash())->GetCountWithAncestors(), 3U);

    // a block that has the parent and the child takes both and the grandchild stays, with no
    // ancestor in the pool
    const std::set<mw::Hash> both{paid.tx.GetKernels()[0].GetKernelID(), childTx.GetKernels()[0].GetKernelID()};
    const std::vector<mw::Hash> made{mine.outputID, childTx.GetOutputs()[0].GetOutputID()};
    pool.removeForBlock({MakeTransactionRef(parent)}, 1);
    pool.removeForMWEBBlock(both, {mine.outputID}, made);
    BOOST_CHECK(!pool.exists(parent.GetHash()));
    BOOST_CHECK(!pool.exists(child.GetHash()));
    BOOST_REQUIRE(pool.exists(grand.GetHash()));
    BOOST_CHECK_EQUAL(pool.mapTx.find(grand.GetHash())->GetCountWithAncestors(), 1U);
    BOOST_CHECK(pool.mapMWEBOutputs.count(mine.outputID) == 0);
    pool.removeRecursive(grand);
    BOOST_CHECK_EQUAL(pool.size(), 0U);

    std::map<uint256, MemPoolRemovalReason> removed;
    boost::signals2::scoped_connection watch = pool.NotifyEntryRemoved.connect(
        [&removed](CTransactionRef tx, MemPoolRemovalReason reason) { removed[tx->GetHash()] = reason; });

    // a block that has the child and not the parent, and makes the parent's output in another
    // transaction. the parent can never be mined and goes as a conflict, the child goes as
    // mined and the grandchild stays with no ancestor, as on Litecoin
    pool.addUnchecked(parent.GetHash(), entry.FromTx(parent));
    pool.addUnchecked(child.GetHash(), entry.FromTx(child));
    pool.addUnchecked(grand.GetHash(), entry.FromTx(grand));
    pool.removeForMWEBBlock({childTx.GetKernels()[0].GetKernelID()}, {mine.outputID}, made);
    BOOST_CHECK(removed[parent.GetHash()] == MemPoolRemovalReason::CONFLICT);
    BOOST_CHECK(removed[child.GetHash()] == MemPoolRemovalReason::BLOCK);
    BOOST_REQUIRE(pool.exists(grand.GetHash()));
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    BOOST_CHECK_EQUAL(pool.mapTx.find(grand.GetHash())->GetCountWithAncestors(), 1U);
    BOOST_CHECK_EQUAL(pool.mapTx.find(grand.GetHash())->GetSizeWithAncestors(), pool.mapTx.find(grand.GetHash())->GetTxSize());
    pool.removeRecursive(grand);
    removed.clear();

    // a block that has the child's kernel and neither the parent nor its output: a kernel is
    // under no input. the parent stays, the child goes as mined, and the grandchild with it,
    // since it would go on counting the parent as an ancestor
    pool.addUnchecked(parent.GetHash(), entry.FromTx(parent));
    pool.addUnchecked(child.GetHash(), entry.FromTx(child));
    pool.addUnchecked(grand.GetHash(), entry.FromTx(grand));
    pool.removeForMWEBBlock({childTx.GetKernels()[0].GetKernelID()}, {mine.outputID}, {childTx.GetOutputs()[0].GetOutputID()});
    BOOST_CHECK(pool.exists(parent.GetHash()));
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    BOOST_CHECK(removed[child.GetHash()] == MemPoolRemovalReason::BLOCK);
    BOOST_CHECK(removed[grand.GetHash()] == MemPoolRemovalReason::CONFLICT);
    BOOST_CHECK_EQUAL(pool.mapTx.find(parent.GetHash())->GetCountWithDescendants(), 1U);

    // a removed parent takes its child
    pool.addUnchecked(child.GetHash(), entry.FromTx(child));
    BOOST_CHECK_EQUAL(pool.mapTx.find(parent.GetHash())->GetCountWithDescendants(), 2U);
    pool.removeRecursive(parent);
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    BOOST_CHECK(pool.mapMWEBOutputs.empty());
    BOOST_CHECK(pool.mapNextMWEB.empty());
    BOOST_CHECK(pool.mapMWEBKernels.empty());
}

BOOST_AUTO_TEST_SUITE_END()
