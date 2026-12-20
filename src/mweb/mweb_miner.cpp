// Copyright (c) 2021 The Litecoin Core developers
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "mweb/mweb_miner.h"

#include "mweb/mweb_db.h"
#include "chain.h"
#include "consensus/consensus.h"
#include "consensus/validation.h"
#include "miner.h"
#include "primitives/block.h"
#include "script/script.h"
#include "util.h"
#include "chainparams.h"
#include "validation.h"

using namespace MWEB;

void Miner::NewBlock(const uint64_t nHeight, const mw::Header::CPtr& prevHeader, CAmount prevAmount)
{
    // Reset state for the new block
    pool_amount = prevAmount;
    pegin_total = 0;
    mweb_amount_change = 0;
    hogex_fees = 0;
    hogex_sigops = 0;

    // Create the block builder, seeded with the current accumulated MWEB state so
    // the header roots it computes match what the validator will accumulate when it
    // connects the block. Falls back to an empty accumulator if state is unavailable.
    const mw::MWEBState prevState = g_mweb_state ? g_mweb_state->State() : mw::MWEBState();
    mweb_builder = mw::BlockBuilder::Create(static_cast<int32_t>(nHeight), prevHeader, prevState);
}

bool Miner::ValidatePegIns(const CTransactionRef& pTx,
                            const std::vector<mw::PegInCoin>& pegins) const
{
    // Verify pegin amounts match between canonical outputs and MWEB kernels
    std::map<mw::Hash, CAmount> kernel_pegins;
    for (const mw::PegInCoin& pegin : pegins) {
        kernel_pegins[pegin.GetKernelID()] = pegin.GetAmount();
    }

    for (size_t i = 0; i < pTx->vout.size(); i++) {
        mw::Hash kernel_id;
        if (pTx->vout[i].scriptPubKey.IsMWEBPegin(&kernel_id)) {
            auto it = kernel_pegins.find(kernel_id);
            if (it == kernel_pegins.end() || it->second != pTx->vout[i].nValue) {
                return false;
            }
            kernel_pegins.erase(it);
        }
    }

    // All kernel pegins should have been matched
    return kernel_pegins.empty();
}

bool Miner::AddMWEBTransaction(CTxMemPool::txiter iter)
{
    const CTransactionRef& pTx = iter->GetSharedTx();

    if (!pTx->HasMWEBTx()) {
        return false;
    }

    std::vector<mw::PegInCoin> pegins = pTx->mweb_tx.GetPegIns();

    // Validate pegins
    if (!pegins.empty() && !ValidatePegIns(pTx, pegins)) {
        LogPrintf("Invalid MWEB pegin amounts\n");
        return false;
    }

    // Calculate pegin/pegout amounts
    CAmount pegin_amount = 0;
    for (const mw::PegInCoin& pegin : pegins) {
        pegin_amount += pegin.GetAmount();
    }

    // The pool is one output and the HogEx one transaction, so what the pool holds and what
    // a block pegs in are together a valid amount of money (CheckHogEx, and CheckTxInputs on
    // the HogEx). That is 10 billion, less than a fifteenth of the supply. A peg-in the pool
    // has no room for was staged all the same, the HogEx came out with inputs and a first
    // output above the range, and the template failed its validity check for as long as the
    // peg-in was in the mempool. It is left out, as one the builder refuses is.
    if (!MoneyRange(pegin_amount) || !MoneyRange(pool_amount + pegin_total + pegin_amount)) {
        LogPrintf("MWEB peg-in of %d left out: the pool holds %d and the block pegs in %d already\n",
                  pegin_amount, pool_amount, pegin_total);
        return false;
    }

    CAmount pegout_amount = 0;
    std::vector<mw::PegOutCoin> pegouts = pTx->mweb_tx.GetPegOuts();
    for (const mw::PegOutCoin& pegout : pegouts) {
        pegout_amount += pegout.GetAmount();
    }

    CAmount tx_fee = pTx->mweb_tx.GetFee();
    if (tx_fee < 0) {
        LogPrintf("Invalid MWEB fee amount\n");
        return false;
    }

    // Add to MWEB block builder
    if (!mweb_builder->AddTransaction(pTx->mweb_tx.m_transaction, pegins)) {
        LogPrintf("Failed to add MWEB transaction to block builder\n");
        return false;
    }

    // The HogEx's peg-in inputs are collected later, from the finalized block in
    // block order (see AddHogExTransaction). They are NOT gathered here: this
    // runs in mempool iteration order, which need not match the order the peg-in
    // transactions ended up in block.vtx, and ContextualCheckBlock matches the
    // HogEx inputs against the peg-in outputs in strict block order.
    mweb_amount_change += (CAmount(pegin_amount) - CAmount(pegout_amount + tx_fee));
    pegin_total += pegin_amount;

    // Consensus takes every kernel fee into the HogEx, a peg-in's too, and the canonical
    // entry's fee does not include it, so it is claimed here or nowhere.
    hogex_fees += tx_fee;
    if (pTx->IsMWEBOnly())
        hogex_sigops += iter->GetSigOpCost();

    return true;
}

void Miner::AddHogExTransaction(const CBlockIndex* pIndexPrev, CBlock* pblock,
                                 CBlockTemplate* pblocktemplate, CAmount& nFees)
{
    if (!mweb_builder) {
        return;
    }

    // An extension block is optional. Build one only when there is a pool to roll
    // forward or something to put in it: the first HogEx has no previous HogAddr
    // to spend, so with an empty mempool it would have no inputs at all and fail
    // bad-txns-vin-empty, leaving no valid block to mine.
    const CBlockIndex* pool = LastMWEBBlock(pIndexPrev, Params().GetConsensus(pIndexPrev->nHeight + 1));
    const bool havePool = pool != nullptr;
    bool haveContent = mweb_builder->HasTransactions();
    if (!haveContent) {
        for (size_t nTx = 1; nTx < pblock->vtx.size() && !haveContent; nTx++) {
            for (const CTxOut& out : pblock->vtx[nTx]->vout) {
                if (out.scriptPubKey.IsMWEBPegin()) { haveContent = true; break; }
            }
        }
    }
    if (!havePool && !haveContent) {
        return;
    }

    // 1. Finalize the MWEB block (may be empty)
    mw::Block::Ptr mweb_block = mweb_builder->Build();
    if (!mweb_block) {
        LogPrintf("MWEB::Miner: Failed to build MWEB block\n");
        return;
    }

    // 2. Create the HogEx transaction
    CMutableTransaction hogex;
    hogex.m_hogEx = true;

    // Input: Previous HogAddr UTXO (if the pool exists at all), taken from the
    // last block that carried an extension block.
    CAmount prev_hogex_amount = 0;
    if (pool != nullptr) {
        COutPoint prev_hogaddr(pool->hogex_hash, 0);
        hogex.vin.push_back(CTxIn(prev_hogaddr));
        prev_hogex_amount = pool->mweb_amount;
    }

    // Additional inputs: every canonical peg-in output in the block, spent by the
    // HogEx to move that value into the MWEB. Collect them from the finalized
    // block in block order (transactions in block.vtx order, outputs in index
    // order) so they match ContextualCheckBlock's scan exactly -- gathering them
    // in mempool order could mis-order the inputs when a block carries more than
    // one peg-in. The HogEx is not in the block yet, so this scans all of vtx.
    for (size_t nTx = 1; nTx < pblock->vtx.size(); nTx++) {
        const CTransactionRef& pTx = pblock->vtx[nTx];
        for (size_t nOut = 0; nOut < pTx->vout.size(); nOut++) {
            if (pTx->vout[nOut].scriptPubKey.IsMWEBPegin()) {
                hogex.vin.push_back(CTxIn(COutPoint(pTx->GetHash(), static_cast<uint32_t>(nOut))));
            }
        }
    }

    // Output 0: HogAddr — witness v8 program committing to the MWEB header hash.
    // This output holds the accumulated MWEB value (previous amount + net change).
    const mw::Hash& header_hash = mweb_block->GetHeader()->GetHash();
    CScript hogAddrScript;
    hogAddrScript << OP_8;
    hogAddrScript << std::vector<uint8_t>(header_hash.begin(), header_hash.end());
    CAmount new_hogex_amount = prev_hogex_amount + mweb_amount_change;
    hogex.vout.push_back(CTxOut(new_hogex_amount, hogAddrScript));

    // Remaining outputs: peg-out outputs from the MWEB kernels. These are the
    // only non-HogAddr outputs the HogEx carries -- canonical outputs of the
    // block's transactions (peg-in outputs, change) stay in those transactions.
    std::vector<mw::PegOutCoin> pegouts = mweb_block->GetPegOuts();
    for (const auto& pegout : pegouts) {
        hogex.vout.push_back(CTxOut(pegout.GetAmount(), pegout.GetScriptPubKey()));
    }

    // 3. Set the MWEB block on the CBlock
    pblock->mweb_block.m_block = mweb_block;

    // 4. Append HogEx as the last transaction in the block
    CTransactionRef hogex_ref = MakeTransactionRef(std::move(hogex));
    pblock->vtx.push_back(hogex_ref);
    pblocktemplate->vTxFees.push_back(hogex_fees);
    pblocktemplate->vTxSigOpsCost.push_back(hogex_sigops);

    // 5. Add collected MWEB fees to the block's total fees
    nFees += hogex_fees;

    LogPrintf("MWEB::Miner: Added HogEx transaction with %d inputs, %d outputs, fees=%d\n",
              hogex_ref->vin.size(), hogex_ref->vout.size(), hogex_fees);
}
