// Copyright (c) 2021 The Litecoin Core developers
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "mweb/mweb_node.h"

#include "mweb/mweb_db.h"

#include "chain.h"
#include "consensus/validation.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "txmempool.h"
#include "util.h"
#include "validation.h"

using namespace MWEB;

bool Node::CheckBlock(const CBlock& block, CValidationState& state)
{
    // HasMWEBTx() is true only when mweb txs being shared outside of a block (for use by mempools).
    // Blocks themselves do not store mweb txs like normal txs.
    // They are instead stored and processed separately in the mweb block.
    // So at this point, no txs should contain MWEB data.
    for (const CTransactionRef& pTx : block.vtx) {
        if (pTx->HasMWEBTx()) {
            return state.DoS(100, false, REJECT_INVALID, "unexpected-mweb-data",
                false, "Block contains transactions with MWEB data attached");
        }
    }

    return true;
}

bool Node::ContextualCheckBlock(
    const CBlock& block,
    const Consensus::Params& consensus_params,
    const CBlockIndex* pindexPrev,
    CValidationState& state,
    bool fCheckCrypto)
{
    // If MWEB is enabled, we must have an mweb_block. If it's not enabled, we must not have an MWEB block.
    if (!IsMWEBEnabled(pindexPrev, consensus_params)) {
        // No MWEB data is allowed in blocks that don't commit to MWEB data
        if (!block.mweb_block.IsNull()) {
            return state.DoS(100, false, REJECT_INVALID, "unexpected-mweb-data",
                true, "MWEB not activated, but extension block found");
        }

        // The HogEx marker is not committed by the canonical merkle root, so before
        // activation it is mutated data, just like an extension block.
        for (const CTransactionRef& pTx : block.vtx) {
            if (pTx->IsHogEx()) {
                return state.DoS(100, false, REJECT_INVALID, "unexpected-mweb-data",
                    true, "MWEB not activated, but HogEx marker found");
            }
        }

        return true;
    } else if (block.mweb_block.IsNull()) {
        // After activation an extension block is permitted, not required. A miner
        // with nothing to put in one makes an ordinary block, which is what makes
        // the feature miner opt-in and is the model litecoin ships.
        //
        // Requiring one deadlocked the chain once the HogEx needed an input: the
        // first extension block has no previous HogAddr to spend, so without a
        // peg-in in the mempool there was no valid block to mine at all, and
        // CreateNewBlock failed on bad-txns-vin-empty. It also meant any miner
        // that had not upgraded produced blocks the rest rejected, so the latch
        // at 1500 of 2000 left up to a quarter of hashrate forked off.
        for (const CTransactionRef& pTx : block.vtx) {
            if (pTx->IsHogEx()) {
                return state.DoS(100, false, REJECT_INVALID, "bad-hogex-no-mweb",
                    true, "HogEx marker without an extension block");
            }
        }
        // A block that has an extension block and reached this node without it. A peer
        // that does not offer NODE_MWEB is served a block written with SERIALIZE_NO_MWEB,
        // and serves it on the same way: the extension block is left off and the HogEx is
        // an ordinary last transaction. The hash is the same, since neither is under the
        // merkle root, so this copy cannot be what the hash is refused for. What is left
        // of the HogEx is its first output, which pays the pool script, and the mempool
        // takes no transaction that pays it there (AcceptToMemoryPoolWorker), so no
        // block a node builds ends in one. Litecoin, where every block has an extension
        // block, calls this mweb-missing and BLOCK_MUTATED as well.
        //
        // Ahead of the peg-in rule, which is a verdict on the block: a block with a
        // peg-in has a HogEx, so its short copy stops here and not there.
        if (block.vtx.size() >= 2 && !block.vtx.back()->vout.empty() &&
            block.vtx.back()->vout.front().scriptPubKey.IsMWEBHogAddr()) {
            return state.DoS(100, false, REJECT_INVALID, "mweb-missing",
                true, "Last transaction pays the pool script and no extension block came with it");
        }
        // Nor may such a block create a peg-in output. The HogEx is what moves one into the
        // pool and the kernel is what credits it inside; a block with neither confirms the
        // payment and credits nothing, and the coins stay in an output no rule protects.
        for (const CTransactionRef& pTx : block.vtx) {
            for (const CTxOut& out : pTx->vout) {
                if (out.scriptPubKey.IsMWEBPegin()) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-pegin-no-mweb",
                        false, "Peg-in output in a block with no extension block");
                }
            }
        }
        return true;
    }

    // Last transaction must be marked as HogEx. The marker is not committed by the
    // canonical merkle root, so a missing one is mutated data rather than a reason
    // to fail the hash: a valid body shares it.
    const CTransactionRef& pHogEx = block.vtx.back();
    if (!pHogEx->IsHogEx()) {
        return state.DoS(100, false, REJECT_INVALID, "bad-hogex-missing",
            true, "Last transaction is not marked as HogEx");
    }

    // Only the last transaction in the block should be marked as the HogEx.
    for (size_t i = 0; i < block.vtx.size() - 1; i++) {
        if (block.vtx[i]->IsHogEx()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-hogex-position",
                true, "HogEx marker in wrong position");
        }
    }

    // Validate each transaction in the block. HogEx placement must be checked first
    // because the marker is not committed by the canonical merkle root: otherwise a
    // marker moved onto a pegin-bearing transaction rejects here, as consensus-
    // invalid, and poisons a hash the honest block also has.
    for (const auto& tx : block.vtx) {
        // Verify that there are no pegin outputs in the coinbase or HogEx transactions.
        if (tx->IsCoinBase() || tx->IsHogEx()) {
            for (const CTxOut& out : tx->vout) {
                if (out.scriptPubKey.IsMWEBPegin()) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-tx-unexpected-pegin",
                        false, "Pegin found in coinbase or HogEx");
                }
            }
        }
    }

    // Verify that the first output of the HogEx is a valid HogAddr. Neither the marker nor
    // the extension block is committed, so a valid block with neither can have both added.
    mw::Hash mweb_hash;
    if (pHogEx->vout.empty() || !pHogEx->vout.front().scriptPubKey.IsMWEBHogAddr(&mweb_hash)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-hogex",
            true, "HogEx missing or invalid HogAddr");
    }

    // Verify that the MWEB header hash matches. The extension block is not committed
    // by the canonical merkle root either, so this is mutation and not invalidity.
    if (mweb_hash != block.mweb_block.m_block->GetHash()) {
        return state.DoS(100, false, REJECT_INVALID, "mweb-hash-mismatch",
            true, "MWEB header hash doesn't match hogex hash");
    }

    // Verify that the MWEB block's height is correct.
    if (block.mweb_block.GetHeight() != (pindexPrev->nHeight + 1)) {
        return state.DoS(100, false, REJECT_INVALID, "mweb-height-mismatch",
            false, "Invalid MWEB block height");
    }

    // Kernel feature bits must be canonical: a bit set over an empty field lets
    // the same kernel be expressed two ways. Unconditional rather than gated on
    // an activation height as upstream needs, because MWEB has never activated
    // here and there are no kernels predating the rule to grandfather.
    //
    // Mutation rather than invalidity. Nothing has authenticated the body
    // against the HogEx-committed header yet (ValidateMWEBBlock does that, and
    // runs below), so a body swapped in under an honest header reaches here
    // carrying the honest block's canonical hash. Failing it as consensus would
    // mark that hash permanently invalid and the real block could never be
    // accepted.
    for (const mw::Kernel& kernel : block.mweb_block.m_block->GetKernels()) {
        if (!kernel.HasCanonicalPegOutFeature()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mweb-empty-pegout",
                true, "Pegout feature set without pegouts");
        }
        if (!kernel.HasCanonicalExtraDataFeature()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mweb-empty-extradata",
                true, "Extra data feature set without extra data");
        }
        if (!kernel.HasCanonicalStealthExcessFeature()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mweb-empty-stealthexcess",
                true, "Stealth excess feature set without a key");
        }
        // Without a stealth excess the stealth offset is a sum of sender and owner keys in the
        // clear: a peg-in's gives its output's sender key, which re-addresses the output, and a
        // spend with no outputs gives the key of what it spends. Litecoin accepts such a kernel.
        // Nothing has been mined under these rules, so nothing needs it.
        if (!kernel.HasStealthExcess()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mweb-no-stealthexcess",
                true, "Kernel without a stealth excess");
        }
    }

    for (const mw::Input& input : block.mweb_block.m_block->GetInputs()) {
        if (!input.HasCanonicalStealthKeyFeature()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mweb-empty-stealthkey",
                true, "Stealth key feature set without a key");
        }
    }

    // The HogEx accounting is NOT checked here. It reads the previous block's
    // hogex_hash and mweb_amount, which ConnectBlock only populates when that
    // block connects, and this function runs from AcceptBlock. During a reindex
    // every block in a file is accepted before any is activated, so the previous
    // block's values are still zero and the accounting would reject a valid
    // chain. ConnectBlock calls CheckHogEx instead, where the values are present.

    // Verify that the mw::Block is valid, and the pegins and pegouts all match.
    // The HogAddr commits to the MWEB header, not to the body, so a body that
    // disagrees with an otherwise matching header is mutation: the honest body
    // has this same canonical block hash.
    if (!MWEB::Node::ValidateMWEBBlock(block, fCheckCrypto)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-mweb",
            true, "MWEB block validation failed");
    }

    return true;
}

bool Node::CheckBlockCrypto(const CBlock& block, CValidationState& state)
{
    if (block.mweb_block.IsNull()) {
        return true;
    }
    try {
        block.mweb_block.m_block->ValidateCrypto();
    } catch (const std::exception& e) {
        LogPrintf("MWEB::Node::CheckBlockCrypto: mweb block invalid: %s\n", e.what());
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-mweb",
            true, "MWEB block validation failed");
    }
    return true;
}

bool Node::CheckHogEx(
    const CBlock& block,
    const uint256& prev_hogex_hash,
    CAmount prev_mweb_amount,
    bool is_first_hogex,
    CValidationState& state)
{
    const CTransactionRef& pHogEx = block.vtx.back();

    // The first input rolls the previous pool forward. Without this the HogEx can
    // fund its HogAddr from anywhere, leaving the previous HogAddr unspent while
    // the accounting still assumes it was consumed.
    size_t next_pegin_idx = is_first_hogex ? 0 : 1;
    if (!is_first_hogex) {
        if (pHogEx->vin.empty() ||
            pHogEx->vin[0].prevout != COutPoint(prev_hogex_hash, 0)) {
            return state.DoS(100, false, REJECT_INVALID, "bad-hogex-prevout",
                false, "HogEx does not spend the previous HogAddr");
        }
    }

    // Loop through the block's txs looking for all outputs with pegin scriptPubKeys.
    // While looping, we:
    // 1. Calculate the total value of the HogEx inputs (hogex_input_amount).
    // 2. Verify the HogEx inputs exactly match the pegin outputs.
    CAmount hogex_input_amount = prev_mweb_amount;
    for (size_t nTx = 1; nTx < block.vtx.size() - 1; nTx++) {
        const CTransactionRef& pTx = block.vtx[nTx];
        for (size_t nOut = 0; nOut < pTx->vout.size(); nOut++) {
            const CTxOut& output = pTx->vout[nOut];
            if (output.scriptPubKey.IsMWEBPegin()) {
                if (pHogEx->vin.size() <= next_pegin_idx) {
                    return state.DoS(100, false, REJECT_INVALID, "missing-hogex-input",
                        false, "HogEx is missing expected pegin input");
                }

                // Verify the HogEx input matches this pegin output
                const COutPoint& hogex_input = pHogEx->vin[next_pegin_idx].prevout;
                if (hogex_input.hash != pTx->GetHash() || hogex_input.n != (uint32_t)nOut) {
                    return state.DoS(100, false, REJECT_INVALID, "pegin-mismatch",
                        false, "HogEx input does not match pegin output");
                }

                hogex_input_amount += output.nValue;
                if (!MoneyRange(hogex_input_amount)) {
                    return state.DoS(100, false, REJECT_INVALID, "accumulated-pegin-outofrange",
                        false, "Accumulated pegin amount is out of range");
                }

                next_pegin_idx++;
            }
        }
    }

    // Verify there are no extra HogEx inputs beyond what is expected.
    if (next_pegin_idx != pHogEx->vin.size()) {
        return state.DoS(100, false, REJECT_INVALID, "extra-hogex-input",
            false, "HogEx contains unexpected input(s)");
    }

    // The HogAddr carries what is left in the pool: everything pegged in, less
    // what pegs out and less the MWEB fees. ConnectBlock's input rules only cap
    // the HogEx's outputs at its inputs, so without this an under-funded HogAddr
    // hands the difference to the miner as fee -- pegged-in value leaving the
    // pool with every consensus rule still satisfied.
    CAmount pegout_amount = 0;
    for (size_t i = 1; i < pHogEx->vout.size(); i++) {
        pegout_amount += pHogEx->vout[i].nValue;
        if (!MoneyRange(pegout_amount)) {
            return state.DoS(100, false, REJECT_INVALID, "pegout-outofrange",
                false, "Accumulated pegout amount is out of range");
        }
    }

    // The fee is read off the kernels of the extension block, and nothing under the block
    // hash says which kernels those are: a transaction of a peer's own making, with a fee
    // and no offsets, can be added to the extension block of a valid block and passes
    // every check made before this one. So a mismatch here may be the copy and not the
    // block, and is not a verdict on the hash.
    const CAmount mweb_fee = block.mweb_block.m_block->GetTotalFee();
    const CAmount expected_amount = hogex_input_amount - pegout_amount - mweb_fee;
    if (!MoneyRange(expected_amount) || pHogEx->vout.front().nValue != expected_amount) {
        return state.DoS(100, false, REJECT_INVALID, "bad-hogex-amount",
            true, "HogAddr amount does not match the MWEB balance");
    }

    return true;
}

bool Node::ValidateMWEBBlock(const CBlock& block, bool fCheckCrypto)
{
    const CTransactionRef& pHogEx = block.vtx.back();

    // Find all pegin scriptPubKeys in the block.
    // We don't support pegins in the coinbase tx or the HogEx tx, so skip those.
    std::vector<mw::PegInCoin> block_pegins;
    for (size_t i = 1; i < block.vtx.size() - 1; i++) {
        for (const CTxOut& out : block.vtx[i]->vout) {
            mw::Hash kernel_id;
            if (out.scriptPubKey.IsMWEBPegin(&kernel_id)) {
                block_pegins.push_back(mw::PegInCoin{out.nValue, std::move(kernel_id)});
            }
        }
    }

    // Find all pegout outputs in the HogEx transaction.
    // The first output is not a pegout. It contains the MWEB balance and header hash.
    // The remaining outputs are all pegouts.
    std::vector<mw::PegOutCoin> block_pegouts;
    for (size_t i = 1; i < pHogEx->vout.size(); i++) {
        block_pegouts.push_back(mw::PegOutCoin{pHogEx->vout[i].nValue, pHogEx->vout[i].scriptPubKey});
    }

    try {
        block.mweb_block.m_block->Validate(block_pegins, block_pegouts, fCheckCrypto);
    } catch (const std::exception& e) {
        LogPrintf("MWEB::Node::ValidateMWEBBlock: mweb block invalid: %s (pegins=%d pegouts=%d)\n",
                  e.what(), block_pegins.size(), block_pegouts.size());
        return false;
    }

    return true;
}

// Whether the two spend one ordinary coin, which makes them conflicts to the mempool.
static bool SpendsACoinOf(const CTransaction& tx, const CTransaction& held)
{
    for (const CTxIn& in : tx.vin)
        for (const CTxIn& other : held.vin)
            if (in.prevout == other.prevout)
                return true;
    return false;
}

bool Node::CheckInputsUnspent(const CTransaction& tx, CValidationState& state, const CTxMemPool* pool)
{
    // Every MWEB input must spend an output that exists and is still unspent, and no MWEB
    // output may be one the state has seen.
    // Nothing else on the mempool path consults MWEB state, so without this a
    // body spending an output nobody created is accepted and ranked by whatever
    // fee it declares, which is what relay and eviction sort on. The builder
    // refuses to mine it, so it never leaves and never expires.
    if (tx.HasMWEBTx() && g_mweb_state) {
        for (const mw::Input& input : tx.mweb_tx.m_transaction->GetInputs()) {
            // Not scored. This is also what a spend a block has just confirmed looks like to
            // a node that connected the block before a peer's announcement of the spend
            // arrived. A spend inside the extension block has no canonical output for the
            // coins cache to know it by, so it is fetched and ends here, and at 10 a time
            // the tenth such crossing disconnected a peer that had done nothing wrong and
            // banned it for a day.
            if (!g_mweb_state->State().IsUnspentByOutputID(input.GetOutputID())) {
                // Or an output that a transaction in the pool makes, as on Litecoin: a block
                // may hold both, and the input is held to that output as to any other.
                mw::Output made;
                if (pool == NULL || g_mweb_state->State().HasOutput(input.GetOutputID()) ||
                    !pool->GetMWEBOutput(input.GetOutputID(), made)) {
                    return state.DoS(0, false, REJECT_INVALID, "bad-mweb-missing-input",
                        false, "MWEB input spends an output that is not unspent");
                }
                if (!CMWEBStateDB::InputBindsOutput(input, made)) {
                    return state.DoS(10, false, REJECT_INVALID, "bad-mweb-input-mismatch",
                        false, "MWEB input does not match the output it spends");
                }
                continue;
            }
            // And it must be the output's own commitment and one-time key. Connect checks
            // this, so a transaction that failed it was mined into a block its own miner then
            // refused, again and again for as long as it sat in the mempool.
            if (!g_mweb_state->CheckInput(input)) {
                return state.DoS(10, false, REJECT_INVALID, "bad-mweb-input-mismatch",
                    false, "MWEB input does not match the output it spends");
            }
        }
        // Nor may it carry a kernel that a transaction in the pool carries, as on Litecoin
        // (mweb-kernel-conflict). A kernel is under neither inputs nor outputs, so another
        // transaction can carry it, a block takes it once, and mining one removed the other.
        // A transaction the pool has is told so by its txid further on.
        // One that spends a coin this transaction spends is left to the replacement rules,
        // as on Litecoin: it is replaced or this transaction is refused for the conflict.
        if (pool != NULL && pool->exists(tx.GetHash()))
            pool = NULL;
        if (pool != NULL) {
            for (const mw::Hash& id : tx.mweb_tx.GetKernelIDs()) {
                const CTransactionRef held = pool->GetMWEBKernelHolder(id);
                if (held && !SpendsACoinOf(tx, *held)) {
                    return state.DoS(0, false, REJECT_NONSTANDARD, "mweb-kernel-conflict",
                        false, "MWEB kernel is carried by a transaction in the mempool");
                }
            }
        }
        // Nor may it create an output the state already holds, spent or not. A block that
        // does is refused (MWEBState::ApplyBlock) and the builder leaves the transaction out,
        // so it would keep a place here at a fee it could never be charged. Not scored, for
        // the reason a spent input is not.
        for (const mw::Output& output : tx.mweb_tx.m_transaction->GetOutputs()) {
            if (g_mweb_state->State().HasOutput(output.GetOutputID())) {
                return state.DoS(0, false, REJECT_INVALID, "bad-mweb-output-exists",
                    false, "MWEB output is already in the state");
            }
            // Nor one that another transaction in the pool makes. A block takes one of the
            // two, and what spends the output is the child of the one that is here.
            const CTransactionRef maker = pool != NULL ? pool->GetMWEBMaker(output.GetOutputID()) : nullptr;
            if (maker && !SpendsACoinOf(tx, *maker)) {
                return state.DoS(0, false, REJECT_DUPLICATE, "mweb-output-already-in-mempool",
                    false, "MWEB output is made by a transaction in the mempool");
            }
        }
    }
    return true;
}

bool Node::CheckTransaction(const CTransaction& tx, CValidationState& state, bool fCheckPayload)
{
    // Verify pegin amounts match
    if (tx.HasMWEBTx()) {
        std::vector<mw::PegInCoin> pegins = tx.mweb_tx.GetPegIns();

        // Each canonical peg-in output is one kernel's and each peg-in kernel has one output,
        // which is what a block requires of them (Block::Validate). Matched through a map
        // keyed by kernel, two outputs that named one kernel passed as one: that transaction
        // was accepted and relayed, no block could take it, and it paid no fee for its place.
        std::map<mw::Hash, CAmount> kernel_pegins;
        for (const mw::PegInCoin& pegin : pegins) {
            kernel_pegins[pegin.GetKernelID()] = pegin.GetAmount();
        }
        for (const CTxOut& out : tx.vout) {
            mw::Hash kernel_id;
            if (!out.scriptPubKey.IsMWEBPegin(&kernel_id)) {
                continue;
            }
            auto iter = kernel_pegins.find(kernel_id);
            if (iter == kernel_pegins.end() || iter->second != out.nValue) {
                return state.DoS(100, false, REJECT_INVALID, "pegin-mismatch");
            }
            kernel_pegins.erase(iter);
        }
        if (!kernel_pegins.empty()) {
            return state.DoS(100, false, REJECT_INVALID, "pegin-mismatch");
        }

        // A block refuses these; the mempool must too, or one such transaction fails every
        // template that includes it (TestBlockValidity) for as long as it is in the pool.
        for (const mw::Kernel& kernel : tx.mweb_tx.m_transaction->GetKernels()) {
            if (!kernel.HasCanonicalPegOutFeature() || !kernel.HasCanonicalExtraDataFeature() ||
                !kernel.HasCanonicalStealthExcessFeature()) {
                return state.DoS(100, false, REJECT_INVALID, "bad-mweb-noncanonical-kernel");
            }
            if (!kernel.HasStealthExcess()) {
                return state.DoS(100, false, REJECT_INVALID, "bad-mweb-no-stealthexcess");
            }
        }
        for (const mw::Input& input : tx.mweb_tx.m_transaction->GetInputs()) {
            if (!input.HasCanonicalStealthKeyFeature()) {
                return state.DoS(100, false, REJECT_INVALID, "bad-mweb-empty-stealthkey");
            }
        }
        // Peg-outs become HogEx outputs: each must be a valid output amount, and their sum
        // too, since the kernel sum is taken mod 2^64. Nor may one pay a peg-in or the pool.
        CAmount pegout_total = 0;
        for (const mw::PegOutCoin& pegout : tx.mweb_tx.m_transaction->GetPegOuts()) {
            if (!MoneyRange(pegout.GetAmount()) || !MoneyRange(pegout_total + pegout.GetAmount())) {
                return state.DoS(100, false, REJECT_INVALID, "bad-mweb-pegout-amount");
            }
            pegout_total += pegout.GetAmount();
            if (pegout.GetScriptPubKey().IsMWEBPegin() || pegout.GetScriptPubKey().IsMWEBHogAddr()) {
                return state.DoS(100, false, REJECT_INVALID, "bad-mweb-pegout-script");
            }
        }

    }

    return !fCheckPayload || CheckTransactionMWEB(tx, state);
}

bool Node::CheckTransactionMWEB(const CTransaction& tx, CValidationState& state)
{
    if (tx.HasMWEBTx()) {
        // The libmw transaction validation: every signature and range proof, and the sums.
        try {
            tx.mweb_tx.m_transaction->Validate();
        } catch (const std::exception&) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mweb-txn");
        }
    }

    return true;
}
