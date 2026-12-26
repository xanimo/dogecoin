// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A spend of an extension block output that a transaction in the mempool makes.

#include "test/test_bitcoin.h"

#include <mw/crypto/Keys.h>
#include <mw/models/block/Block.h>
#include <mw/models/tx/Transaction.h>
#include <mw/node/BlockBuilder.h>
#include <mw/node/MWEBState.h>
#include <mw/wallet/Stealth.h>
#include <mw/wallet/TxBuilder.h>

#include "consensus/validation.h"
#include "mweb/mweb_db.h"
#include "mweb/mweb_node.h"
#include "mweb/mweb_wallet.h"
#include "script/standard.h"
#include "txmempool.h"
#include "validation.h"

#include <boost/test/unit_test.hpp>

namespace {

const CAmount FEE = 100000;

CTransaction Alone(const mw::Transaction& tx)
{
    CMutableTransaction mtx;
    mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(tx));
    return CTransaction(mtx);
}

CTransaction Carrying(const mw::Transaction& tx, CAmount pegin, uint32_t coin = 0)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(uint256S("01"), coin));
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
    BOOST_CHECK_EQUAL(Refusal(Carrying(paid.tx, 9 * COIN, 1), &pool, &score), "mweb-kernel-conflict");
    BOOST_CHECK_EQUAL(score, 0);
    BOOST_CHECK_EQUAL(Refusal(Carrying(paid.tx, 9 * COIN, 1), NULL), "");
    // one that spends the parent's coin is its conflict, and the replacement rules decide
    BOOST_CHECK_EQUAL(Refusal(Carrying(paid.tx, 9 * COIN), &pool), "");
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

    // what a block took is remembered by kernel, and what was removed for another reason is not
    BOOST_CHECK(pool.GetRecentMWEBTx(paid.tx.GetKernels()[0].GetKernelID()) != nullptr);
    BOOST_CHECK(pool.GetRecentMWEBTx(paid.tx.GetKernels()[0].GetKernelID())->GetHash() == parent.GetHash());
    BOOST_CHECK(pool.GetRecentMWEBTx(paid.tx.GetKernels()[0].GetKernelID())->HasMWEBTx());
    BOOST_CHECK(pool.GetRecentMWEBTx(childTx.GetKernels()[0].GetKernelID()) != nullptr);
    BOOST_CHECK(pool.GetRecentMWEBTx(grand.mweb_tx.m_transaction->GetKernels()[0].GetKernelID()) == nullptr);
    pool.clear();
    BOOST_CHECK(pool.GetRecentMWEBTx(childTx.GetKernels()[0].GetKernelID()) == nullptr);
}

BOOST_AUTO_TEST_CASE(what_returns_from_a_block_and_its_mempool_parent)
{
    const mw::SecretKey scan(std::vector<uint8_t>(32, 0x55)), spend(std::vector<uint8_t>(32, 0x56));
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spend)};

    std::unique_ptr<CMWEBStateDB> previous = std::move(g_mweb_state);
    g_mweb_state.reset(new CMWEBStateDB(1 << 20, /*fMemory=*/true, /*fWipe=*/true));
    struct Restore {
        std::unique_ptr<CMWEBStateDB>& slot;
        std::unique_ptr<CMWEBStateDB> saved;
        ~Restore() { slot = std::move(saved); mempool.clear(); }
    } restore{g_mweb_state, std::move(previous)};

    const MWEB::Wallet::PegInResult paid = MWEB::Wallet::BuildPegIn(10 * COIN, FEE, addr);
    const mw::Output& out = paid.tx.GetOutputs()[0];
    mw::wallet::Coin mine;
    mine.value = mw::wallet::Stealth::RecoverValue(out, scan);
    mine.blind = mw::wallet::Stealth::RecoverBlind(out, scan);
    mine.outputID = out.GetOutputID();
    mine.spendKey = mw::wallet::Stealth::RecoverSpendKey(out, scan, spend);
    const CTransaction parent = Carrying(paid.tx, 10 * COIN);
    const CTransaction child = Alone(MWEB::Wallet::BuildStealthSpend(mine, FEE, addr));

    LOCK(cs_main);
    TestMemPoolEntryHelper entry;
    mempool.clear();

    // nothing in the mempool makes its input: it may return
    BOOST_CHECK(ResolveMempoolParentsForReorg(child, {}));

    // its input is made by a mempool transaction that did not return with it, and the state
    // does not have the output: it can only be mined after that one, and does not return
    mempool.addUnchecked(parent.GetHash(), entry.FromTx(parent));
    BOOST_CHECK(!ResolveMempoolParentsForReorg(child, {}));
    BOOST_CHECK(mempool.exists(parent.GetHash()));
    // and returns when that one returned with it
    BOOST_CHECK(ResolveMempoolParentsForReorg(child, {parent.GetHash()}));

    // the state has the output unspent: the mempool transaction makes it again and can never
    // be mined, so it goes and the child returns to spend the state's
    mw::MWEBState seed;
    auto builder = mw::BlockBuilder::Create(1, nullptr, seed);
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(paid.tx), paid.tx.GetPegIns()));
    const mw::Block::Ptr block = builder->Build();
    BOOST_REQUIRE(block != nullptr);
    std::vector<UTXO> spent;
    std::vector<mw::Hash> added;
    BOOST_REQUIRE(g_mweb_state->ConnectBlock(*block, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
    BOOST_CHECK(ResolveMempoolParentsForReorg(child, {}));
    BOOST_CHECK(!mempool.exists(parent.GetHash()));
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
}

BOOST_AUTO_TEST_CASE(what_a_block_gives_back_comes_parents_first)
{
    const mw::SecretKey scan(std::vector<uint8_t>(32, 0x57)), spend(std::vector<uint8_t>(32, 0x58));
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spend)};
    struct Clear {
        ~Clear() { mempool.clear(); }
    } clear;
    mempool.clear();

    // a peg-in and five spends, each of the output the one before it makes, in one block
    const MWEB::Wallet::PegInResult paid = MWEB::Wallet::BuildPegIn(10 * COIN, 6 * FEE, addr);
    std::vector<mw::Transaction> chain{paid.tx};
    for (int i = 0; i < 5; i++) {
        const mw::Output& out = chain.back().GetOutputs()[0];
        mw::wallet::Coin c;
        c.value = mw::wallet::Stealth::RecoverValue(out, scan);
        c.blind = mw::wallet::Stealth::RecoverBlind(out, scan);
        c.outputID = out.GetOutputID();
        c.spendKey = mw::wallet::Stealth::RecoverSpendKey(out, scan, spend);
        chain.push_back(MWEB::Wallet::BuildStealthSpend(c, FEE, addr));
    }
    mw::MWEBState seed;
    auto builder = mw::BlockBuilder::Create(1, nullptr, seed);
    for (size_t i = 0; i < chain.size(); i++)
        BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(chain[i]), chain[i].GetPegIns()));
    CBlock block;
    block.mweb_block = MWEB::Block(builder->Build());
    BOOST_REQUIRE(!block.mweb_block.IsNull());

    // the block has the peg-in without its extension data, and the mempool remembers all six
    const CTransaction pegin = Carrying(paid.tx, 10 * COIN);
    CMutableTransaction bare(pegin);
    bare.mweb_tx = MWEB::Tx();
    block.vtx.push_back(MakeTransactionRef(bare));
    BOOST_REQUIRE(block.vtx[0]->GetHash() == pegin.GetHash());
    std::vector<uint256> expect{pegin.GetHash()};
    {
        LOCK(mempool.cs);
        mempool.recentMWEBTxs.Put(paid.tx.GetKernels()[0].GetKernelID(), MakeTransactionRef(pegin));
        for (size_t i = 1; i < chain.size(); i++) {
            const CTransactionRef tx = MakeTransactionRef(Alone(chain[i]));
            mempool.recentMWEBTxs.Put(chain[i].GetKernels()[0].GetKernelID(), tx);
            expect.push_back(tx->GetHash());
        }
    }

    const std::vector<CTransactionRef> back = DisconnectedTransactions(block);
    BOOST_REQUIRE_EQUAL(back.size(), expect.size());
    for (size_t i = 0; i < back.size(); i++)
        BOOST_CHECK(back[i]->GetHash() == expect[i]);
    // and the peg-in is the one with its extension data
    BOOST_CHECK(back[0]->HasMWEBTx());

    // with nothing remembered the block gives back what it has
    mempool.clear();
    const std::vector<CTransactionRef> only = DisconnectedTransactions(block);
    BOOST_REQUIRE_EQUAL(only.size(), 1U);
    BOOST_CHECK(!only[0]->HasMWEBTx());
}

BOOST_AUTO_TEST_CASE(what_a_block_took_is_remembered_by_kernel)
{
    const mw::SecretKey scan(std::vector<uint8_t>(32, 0x53)), spend(std::vector<uint8_t>(32, 0x54));
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spend)};
    std::vector<CTransactionRef> txs;
    std::vector<mw::Hash> kernels;
    for (int i = 0; i < 4; i++) {
        const mw::Transaction tx = MWEB::Wallet::BuildPegIn((i + 1) * COIN, FEE, addr).tx;
        txs.push_back(MakeTransactionRef(Carrying(tx, (i + 1) * COIN)));
        kernels.push_back(tx.GetKernels()[0].GetKernelID());
    }

    // the oldest kernel goes when there are more than the cache holds
    RecentMWEBTxCache three(3, 1000000);
    for (int i = 0; i < 3; i++)
        three.Put(kernels[i], txs[i]);
    BOOST_CHECK_EQUAL(three.Size(), 3U);
    const size_t full = three.DynamicMemoryUsage();
    BOOST_CHECK(full > 3 * ::GetSerializeSize(*txs[0], SER_NETWORK, PROTOCOL_VERSION));
    three.Put(kernels[1], txs[1]);
    BOOST_CHECK_EQUAL(three.DynamicMemoryUsage(), full);
    three.Put(kernels[3], txs[3]);
    BOOST_CHECK_EQUAL(three.Size(), 3U);
    BOOST_CHECK(three.Get(kernels[0]) == nullptr);
    BOOST_CHECK(three.Get(kernels[1]) == txs[1]);
    BOOST_CHECK(three.Get(kernels[3]) == txs[3]);

    // a kernel given another transaction keeps its place, and a transaction under two
    // kernels is counted once
    three.Put(kernels[1], txs[0]);
    BOOST_CHECK(three.Get(kernels[1]) == txs[0]);
    three.Put(kernels[2], txs[0]);
    const size_t shared = three.DynamicMemoryUsage();
    BOOST_CHECK(shared < full);
    BOOST_CHECK(three.EvictOldest());
    BOOST_CHECK(three.Get(kernels[1]) == nullptr);
    BOOST_CHECK(three.Get(kernels[2]) == txs[0]);
    BOOST_CHECK(three.DynamicMemoryUsage() < shared);
    BOOST_CHECK(three.EvictOldest());
    BOOST_CHECK(three.EvictOldest());
    BOOST_CHECK(!three.EvictOldest());
    BOOST_CHECK_EQUAL(three.Size(), 0U);

    // nor more bytes than it is given: one transaction fits here and two do not, and one
    // that is larger than the limit is not kept
    RecentMWEBTxCache one(100, full / 2);
    one.Put(kernels[0], txs[0]);
    BOOST_CHECK_EQUAL(one.Size(), 1U);
    one.Put(kernels[1], txs[1]);
    BOOST_CHECK_EQUAL(one.Size(), 1U);
    BOOST_CHECK(one.Get(kernels[0]) == nullptr);
    RecentMWEBTxCache none(100, 100);
    none.Put(kernels[0], txs[0]);
    BOOST_CHECK_EQUAL(none.Size(), 0U);
    BOOST_CHECK_EQUAL(none.DynamicMemoryUsage(), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
