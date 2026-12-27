// Copyright (c) 2021 The Litecoin Core developers
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_MWEB_NODE_H
#define DOGECOIN_MWEB_NODE_H

#include <mweb/mweb_models.h>
#include <consensus/params.h>
#include <consensus/validation.h>

class CTxMemPool;

class CBlock;
class CBlockIndex;
class CTransaction;

namespace MWEB {

/// Provides MWEB-related validation functions for blocks and transactions.
class Node
{
public:
    /// Context-independent validation of the CBlock's MWEB rules.
    /// If MWEB is included in the block, this verifies:
    /// * Only the final transaction in the block is marked as the HogEx
    /// * MWEB header hash matches hash committed to by HogEx transaction
    /// * Peg-In kernels match canonical peg-in outputs
    /// * Peg-Out kernels match HogEx peg-out outputs
    /// * MWEB block does not exceed max weight
    /// * Inputs, outputs, and kernels are properly sorted
    /// * No invalid duplicate inputs, outputs, or kernels
    /// * All signatures and rangeproofs are valid
    /// * Kernel sums balance (no inflation)
    /// * Owner sums balance
    static bool CheckBlock(const CBlock& block, CValidationState& state);

    /// MWEB validation checks that require knowledge of the block's context.
    /// * MWEB is included when the feature is active, or not included when inactive
    /// * MWEB header block height matches the expected height
    /// * The first HogEx input points to the HogAddr output of the previous HogEx
    /// * The remaining HogEx inputs exactly match the pegin outputs
    /// * HogEx fee matches the total MWEB fee
    /// * HogAddr amount is correct (previous + pegins - pegouts - fees)
    static bool ContextualCheckBlock(
        const CBlock& block,
        const Consensus::Params& consensus_params,
        const CBlockIndex* pindexPrev,
        CValidationState& state,
        bool fCheckCrypto = true
    );

    /// Validates an MWEB transaction. With fCheckPayload false the signatures, range proofs
    /// and sums are left to CheckTransactionMWEB.
    static bool CheckTransaction(const CTransaction& tx, CValidationState& state, bool fCheckPayload = true);
    /// The signatures, range proofs and sums of a transaction's extension data. The mempool
    /// asks once the ordinary inputs are found, so that an orphan does not repeat the work.
    static bool CheckTransactionMWEB(const CTransaction& tx, CValidationState& state);
    /// The part that reads the state, for the mempool. A wallet loads transactions whose inputs are spent.
    static bool CheckInputsUnspent(const CTransaction& tx, CValidationState& state, const CTxMemPool* pool = NULL);

    /// Validates the MWEB extension block itself against the canonical block:
    /// the peg-in outputs in the block's transactions and the peg-out outputs in
    /// the HogEx must match the MWEB kernels, and the MWEB block's crypto (range
    /// proofs, kernel signatures, commitment balance) must be sound. Context-
    /// Checks the HogEx's inputs and its HogAddr amount against the pool it
    /// inherits: the first input must spend the previous HogAddr, the remaining
    /// inputs must be exactly the block's peg-in outputs in block order, and the
    /// new HogAddr must carry the previous amount plus peg-ins, less peg-outs and
    /// less the MWEB fees. Takes the previous pool explicitly rather than a block
    /// index so it can be exercised without chain state.
    static bool CheckHogEx(
        const CBlock& block,
        const uint256& prev_hogex_hash,
        CAmount prev_mweb_amount,
        bool is_first_hogex,
        CValidationState& state);

    /// independent; ContextualCheckBlock calls this after its structural checks.
    static bool ValidateMWEBBlock(const CBlock& block, bool fCheckCrypto = true);

    /// The range proofs, signatures and sums of the extension block, which
    /// ContextualCheckBlock leaves out when asked to. Mutation, as there.
    static bool CheckBlockCrypto(const CBlock& block, CValidationState& state);
};

} // namespace MWEB

#endif // DOGECOIN_MWEB_NODE_H
