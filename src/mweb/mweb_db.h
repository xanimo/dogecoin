// Copyright (c) 2021 The Litecoin Core developers
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_MWEB_DB_H
#define DOGECOIN_MWEB_DB_H

#include "dbwrapper.h"
#include <mw/models/block/Block.h>
#include <mw/models/block/BlockUndo.h>
#include <mw/models/tx/Output.h>
#include <mw/models/tx/UTXO.h>
#include <mw/node/MWEBState.h>

#include <limits>
#include <memory>
#include <set>
#include <vector>

/// Database key prefixes for MWEB state storage
namespace MWEBDBKeys {
    static const char UTXO       = 'u';   // unspent full output by output_id
    static const char LEAFSET    = 'l';   // leafset bitmap
    static const char BEST_HASH  = 'B';   // best block hash
    static const char OUTPUT_LOG = 'O';   // output_id by leaf index (append-only history)
    static const char KERNEL_LOG = 'K';   // kernel_id by index (append-only history)
    static const char COUNTS     = 'C';   // (num outputs, num kernels) accumulated
}

/// Persistent MWEB state database backed by LevelDB.
///
/// Stores the MWEB UTXO set and leafset bitmap in a dedicated database
/// directory (mwebstate/). This is analogous to the chainstate/ database
/// for canonical UTXOs, but tracks MW extension block outputs.
///
/// The database is updated atomically via ConnectBlock/DisconnectBlock
/// to keep it in sync with the main chain.
class CMWEBStateDB
{
public:
    CMWEBStateDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);

    /// Add an MWEB output to the UTXO set.
    bool AddOutput(const mw::Output& output);

    /// Remove an MWEB output from the UTXO set (when spent).
    bool SpendOutput(const mw::Hash& output_id);

    /// Retrieve an MWEB output by its output ID.
    /// Returns true if found.
    bool GetOutput(const mw::Hash& output_id, mw::Output& output) const;

    /// Check if an MWEB output exists in the UTXO set.
    bool HasOutput(const mw::Hash& output_id) const;

    /// The owner binding ConnectBlock applies to each input: it spends an output in the UTXO
    /// set and carries that output's commitment and one-time key. Shared with the mempool so
    /// that nothing is accepted for relay and mining that a block cannot connect with.
    bool CheckInput(const mw::Input& input) const;

    /// Whether `input` carries the commitment and the one-time key of `output`.
    static bool InputBindsOutput(const mw::Input& input, const mw::Output& output);

    /// The unspent outputs at leaf start_index and above, in leaf order, max_count
    /// at most and, after the first, max_bytes at most as they are serialized: an
    /// output may carry data of any length a block has room for. Reads the leaf
    /// set, so the caller holds cs_main.
    std::vector<mw::Output> GetUTXOs(uint64_t start_index, uint64_t max_count,
                                     uint64_t max_bytes = std::numeric_limits<uint64_t>::max());

    /// Why a connect did not happen. INVALID means the block is wrong and must
    /// be rejected as such; DB_ERROR means this node could not write and is the
    /// only case that warrants aborting. Collapsing the two lets any peer stop
    /// a node with one invalid block, so they are reported apart.
    enum class ConnectResult { OK, INVALID, DB_ERROR };

    /// Whether a block connects to the state as it stands: every input spends an unspent
    /// output, or one the block makes, with that output's commitment and key, and the
    /// block's outputs, kernels and spends give the roots and counts its header commits to.
    /// Reads and hashes only, and changes nothing. A body that passes is the body the
    /// header commits to, apart from what an input carries beside the output it names.
    bool CheckConnect(const mw::Block& block);

    /// Apply an MWEB block's changes to the state database.
    /// Adds new outputs, removes spent inputs, and updates the best block hash.
    /// Returns the undo data needed to reverse this block during a reorg.
    ConnectResult ConnectBlock(const mw::Block& block,
                      const mw::Header::CPtr& prevHeader,
                      std::vector<UTXO>& spentUTXOs,
                      std::vector<mw::Hash>& addedOutputIDs);

    /// Reverse an MWEB block's changes using the undo data.
    /// Restores spent UTXOs and removes added outputs.
    bool DisconnectBlock(const mw::BlockUndo& undo);

    /// Get the hash of the block that this state was last updated for.
    /// The block this state was last applied for. Written in the same batch as
/// the state itself, so the two cannot disagree after an unclean shutdown.
    bool GetBestBlockHash(mw::Hash& hash) const;

    /// Set the best block hash.
    bool SetBestBlockHash(const mw::Hash& hash);

    /// Empty the database and the accumulator, for a rebuild from the chain.
    bool Reset();

    /// Flush the database.
    bool Flush() { return db.Flush(); }

    /// Read-only access to the in-memory accumulator (MMR roots + leafset) that
    /// tracks the current MWEB chain state. Driven forward by ConnectBlock and
    /// rolled back by DisconnectBlock. Note: this accumulator lives only for the
    /// process lifetime; reconstructing it from the persisted UTXO set on startup
    /// is a follow-up (the output MMR is a permanent accumulator, so it needs the
    /// full output history, not just the unspent set the DB currently keeps).
    const mw::MWEBState& State() const { return m_state; }

    /// Rebuild the in-memory accumulator from the persisted append-only output/
    /// kernel logs and leafset bitmap. Called on construction so the accumulator is
    /// ready before the node connects further blocks; a no-op if nothing is stored
    /// (fresh or wiped database).
    void LoadState();

private:
    /// The part of ConnectBlock that CheckConnect shares: binds the inputs, advances the
    /// accumulator and compares it with the header. On false the accumulator is where it was.
    bool AdvanceState(const mw::Block& block, std::set<mw::Hash>& spentHere,
                      uint64_t& baseNumOutputs, uint64_t& baseNumKernels,
                      std::vector<mw::Hash>& blockAddedIDs, std::vector<mw::Hash>& blockSpentIDs);
    CDBWrapper db;
    mw::MWEBState m_state;
};

/// Global MWEB state database instance (initialized in init.cpp)
extern std::unique_ptr<CMWEBStateDB> g_mweb_state;

#endif // DOGECOIN_MWEB_DB_H
