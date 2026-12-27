// Copyright (c) 2021 The Litecoin Core developers
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "mweb/mweb_db.h"
#include "util.h"

#include <map>

std::unique_ptr<CMWEBStateDB> g_mweb_state;

CMWEBStateDB::CMWEBStateDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : db(GetDataDir() / "mwebstate", nCacheSize, fMemory, fWipe, true)
{
    LoadState();
}

void CMWEBStateDB::LoadState()
{
    std::pair<uint64_t, uint64_t> counts;
    if (!db.Read(MWEBDBKeys::COUNTS, counts)) {
        // Nothing accumulated yet (fresh or wiped database).
        return;
    }

    std::vector<mw::Hash> outputIDs;
    outputIDs.reserve(counts.first);
    for (uint64_t i = 0; i < counts.first; i++) {
        mw::Hash id;
        if (db.Read(std::make_pair(MWEBDBKeys::OUTPUT_LOG, i), id)) {
            outputIDs.push_back(id);
        }
    }

    std::vector<mw::Hash> kernelIDs;
    kernelIDs.reserve(counts.second);
    for (uint64_t j = 0; j < counts.second; j++) {
        mw::Hash id;
        if (db.Read(std::make_pair(MWEBDBKeys::KERNEL_LOG, j), id)) {
            kernelIDs.push_back(id);
        }
    }

    std::vector<uint8_t> leafsetBytes;
    db.Read(MWEBDBKeys::LEAFSET, leafsetBytes); // absent -> empty (all unspent)

    m_state.Load(outputIDs, kernelIDs, leafsetBytes);
}

bool CMWEBStateDB::AddOutput(const mw::Output& output)
{
    return db.Write(std::make_pair(MWEBDBKeys::UTXO, output.GetOutputID()), output);
}

bool CMWEBStateDB::SpendOutput(const mw::Hash& output_id)
{
    return db.Erase(std::make_pair(MWEBDBKeys::UTXO, output_id));
}

bool CMWEBStateDB::GetOutput(const mw::Hash& output_id, mw::Output& output) const
{
    return db.Read(std::make_pair(MWEBDBKeys::UTXO, output_id), output);
}

bool CMWEBStateDB::HasOutput(const mw::Hash& output_id) const
{
    return db.Exists(std::make_pair(MWEBDBKeys::UTXO, output_id));
}

bool CMWEBStateDB::CheckInput(const mw::Input& input) const
{
    mw::Output spentOutput;
    if (!GetOutput(input.GetOutputID(), spentOutput)) {
        return false; // spends an unknown or already-spent output
    }
    return InputBindsOutput(input, spentOutput);
}

bool CMWEBStateDB::InputBindsOutput(const mw::Input& input, const mw::Output& spentOutput)
{
    /* Reject null keys first: a null owner key compares equal to a null
       receiver key, so the comparison below would bind nothing. */
    if (input.GetOutputPubKey() == mw::PublicKey() ||
        spentOutput.GetReceiverPubKey() == mw::PublicKey()) {
        return false; // unbound spend: no one-time key to prove ownership of
    }
    if (input.GetCommitment() != spentOutput.GetCommitment() ||
        input.GetOutputPubKey() != spentOutput.GetReceiverPubKey()) {
        return false; // input does not match the output it claims to spend
    }
    return true;
}

std::vector<mw::Output> CMWEBStateDB::GetUTXOs(uint64_t start_index, uint64_t max_count, uint64_t max_bytes)
{
    // The unspent outputs at leaf start_index and above, in the order of their leaves. The leaf
    // set says which leaves are unspent and the log gives the output at a leaf, so a call costs
    // what it returns. This walked the table of outputs from its first entry and counted to
    // start_index, for every call: a peer's getmwebutxos that began past the end read every
    // output the node held and was answered with none.
    std::vector<mw::Output> results;
    const std::vector<uint8_t>& bits = m_state.GetLeafsetBytes();
    const uint64_t nLeaves = m_state.NumOutputs();
    uint64_t leaf = start_index;
    uint64_t nBytes = 0;
    while (leaf < nLeaves && results.size() < max_count) {
        if (leaf / 8 >= bits.size())
            break; // every leaf from here is spent
        if (leaf % 8 == 0 && bits[leaf / 8] == 0) {
            leaf += 8; // eight spent leaves
            continue;
        }
        if (m_state.IsUnspent(leaf)) {
            mw::Hash id;
            mw::Output output;
            if (db.Read(std::make_pair(MWEBDBKeys::OUTPUT_LOG, leaf), id) &&
                db.Read(std::make_pair(MWEBDBKeys::UTXO, id), output)) {
                // the first is given whatever its size, so that a caller always moves on
                const uint64_t nSize = ::GetSerializeSize(output, SER_NETWORK, PROTOCOL_VERSION);
                if (!results.empty() && (nSize > max_bytes || nBytes > max_bytes - nSize))
                    break;
                nBytes += nSize;
                results.push_back(output);
            }
        }
        ++leaf;
    }
    return results;
}

bool CMWEBStateDB::AdvanceState(const mw::Block& block, std::set<mw::Hash>& spentHere,
                                uint64_t& baseNumOutputs, uint64_t& baseNumKernels,
                                std::vector<mw::Hash>& blockAddedIDs, std::vector<mw::Hash>& blockSpentIDs)
{
    spentHere.clear();
    blockAddedIDs.clear();
    blockSpentIDs.clear();

    // Owner binding: every input must spend an output currently in the UTXO set
    // and carry that output's exact commitment and one-time (receiver) public
    // key. Combined with the input owner signature verified in Block::Validate,
    // this proves the spender owns the specific output it references -- not merely
    // that it knows some key. Checked before the accumulator advances so a bad
    // spend rejects the block without leaving state half-applied.
    //
    // The output may be one this block makes, as on Litecoin, whose view takes a
    // block's outputs before it spends its inputs. It is held to the same binding.
    std::map<mw::Hash, const mw::Output*> made;
    for (const auto& output : block.GetOutputs()) {
        made[output.GetOutputID()] = &output;
    }
    for (const auto& input : block.GetInputs()) {
        const auto it = made.find(input.GetOutputID());
        if (it == made.end()) {
            if (!CheckInput(input)) {
                return false;
            }
        } else if (!InputBindsOutput(input, *it->second) || !spentHere.insert(it->first).second) {
            return false;
        }
    }

    // Leaf indices this block's outputs/kernels will occupy in the append-only
    // history, captured before the accumulator advances.
    baseNumOutputs = m_state.NumOutputs();
    baseNumKernels = m_state.NumKernels();

    // Output/input IDs this block touches, gathered once so a reject can roll the
    // accumulator back to its pre-block state.
    for (const auto& output : block.GetOutputs()) {
        blockAddedIDs.push_back(output.GetOutputID());
    }
    for (const auto& input : block.GetInputs()) {
        // one the block made goes with the rewind and has no bit to set again
        if (spentHere.count(input.GetOutputID()) == 0) {
            blockSpentIDs.push_back(input.GetOutputID());
        }
    }

    // Drive the in-memory accumulator forward, then confirm the resulting roots are
    // exactly what this block's header commits to. This is the consensus check that
    // the MWEB body actually produces the advertised output/kernel/leafset roots and
    // that every input spends a known unspent output.
    if (!m_state.ApplyBlock(block)) {
        // Refused before anything changed, so there is nothing to roll back. Rolling back
        // anyway dropped the original of a duplicated output from the index, which left a
        // coin every other node could still spend unspendable here.
        return false;
    }
    if (block.GetHeader() && !m_state.MatchesHeader(*block.GetHeader())) {
        // Back to where the state stood before this block, which is not necessarily where
        // prevHeader says it stood: prevHeader is null when the parent carried no extension
        // block, and rewinding to its counts emptied the accumulator.
        m_state.UndoBlock(baseNumOutputs, baseNumKernels, blockAddedIDs, blockSpentIDs);
        return false;
    }

    return true;
}

bool CMWEBStateDB::CheckConnect(const mw::Block& block)
{
    std::set<mw::Hash> spentHere;
    uint64_t baseNumOutputs = 0, baseNumKernels = 0;
    std::vector<mw::Hash> blockAddedIDs, blockSpentIDs;
    if (!AdvanceState(block, spentHere, baseNumOutputs, baseNumKernels, blockAddedIDs, blockSpentIDs)) {
        return false;
    }
    // Nothing is written. The accumulator goes back to where it stood, as it does when the
    // roots do not match.
    m_state.UndoBlock(baseNumOutputs, baseNumKernels, blockAddedIDs, blockSpentIDs);
    return true;
}

CMWEBStateDB::ConnectResult CMWEBStateDB::ConnectBlock(const mw::Block& block,
                                 const mw::Header::CPtr& prevHeader,
                                 std::vector<UTXO>& spentUTXOs,
                                 std::vector<mw::Hash>& addedOutputIDs)
{
    spentUTXOs.clear();
    addedOutputIDs.clear();

    std::set<mw::Hash> spentHere; // made and spent by this block
    uint64_t baseNumOutputs = 0, baseNumKernels = 0;
    std::vector<mw::Hash> blockAddedIDs, blockSpentIDs;
    if (!AdvanceState(block, spentHere, baseNumOutputs, baseNumKernels, blockAddedIDs, blockSpentIDs)) {
        return ConnectResult::INVALID;
    }

    // Accumulator agrees with the header — commit the persistent UTXO set changes.
    CDBBatch batch(db);

    // Remove spent inputs and build undo data
    for (const auto& input : block.GetInputs()) {
        const mw::Hash& output_id = input.GetOutputID();

        // An output this block made was never in the set, so there is no row to
        // erase and nothing for a disconnect to put back.
        if (spentHere.count(output_id) > 0) {
            continue;
        }

        // Retrieve the full output for undo data
        mw::Output spentOutput;
        if (GetOutput(output_id, spentOutput)) {
            // Create a UTXO entry for undo data (with block height 0 and leaf index 0, as placeholders)
            spentUTXOs.emplace_back(0, mmr::LeafIndex(0), spentOutput);
        }

        batch.Erase(std::make_pair(MWEBDBKeys::UTXO, output_id));
    }

    // Add new outputs
    for (const auto& output : block.GetOutputs()) {
        if (spentHere.count(output.GetOutputID()) == 0) {
            batch.Write(std::make_pair(MWEBDBKeys::UTXO, output.GetOutputID()), output);
        }
        addedOutputIDs.push_back(output.GetOutputID());
    }

    // Persist the append-only output/kernel history plus the leafset and accumulated
    // counts, so the full accumulator (including the permanent output MMR) can be
    // rebuilt on restart. The 'u' entries above are only the unspent set and are
    // erased on spend, so they cannot reconstruct the permanent MMR on their own.
    const auto& newOutputs = block.GetOutputs();
    for (size_t i = 0; i < newOutputs.size(); i++) {
        batch.Write(std::make_pair(MWEBDBKeys::OUTPUT_LOG, baseNumOutputs + i),
                    newOutputs[i].GetOutputID());
    }
    const auto& newKernels = block.GetKernels();
    for (size_t j = 0; j < newKernels.size(); j++) {
        batch.Write(std::make_pair(MWEBDBKeys::KERNEL_LOG, baseNumKernels + j),
                    newKernels[j].GetKernelID());
    }
    batch.Write(MWEBDBKeys::LEAFSET, m_state.GetLeafsetBytes());
    batch.Write(MWEBDBKeys::COUNTS,
                std::make_pair(m_state.NumOutputs(), m_state.NumKernels()));

    // Record which block this state is at, in the same batch as the state it
    // describes, so the two cannot disagree. This database writes per block
    // while the coins database flushes lazily, so an unclean shutdown leaves
    // the coins database behind. ReconcileMWEBState compares this record with
    // the chain at start-up and rebuilds the state when they differ.
    batch.Write(MWEBDBKeys::BEST_HASH, block.GetHash());

    return db.WriteBatch(batch, true) ? ConnectResult::OK : ConnectResult::DB_ERROR;
}

bool CMWEBStateDB::DisconnectBlock(const mw::BlockUndo& undo)
{
    // Roll the in-memory accumulator back to the pre-block state first, using the
    // pre-block leaf counts from the stored previous header plus the added/spent
    // output IDs the undo data carries.
    const mw::Header::CPtr& prevHeader = undo.GetPreviousHeader();
    const uint64_t prevNumOutputs = prevHeader ? prevHeader->GetNumTXOs() : 0;
    const uint64_t prevNumKernels = prevHeader ? prevHeader->GetNumKernels() : 0;

    // Leaf-index ranges the block appended, captured before the accumulator rewinds.
    const uint64_t oldNumOutputs = m_state.NumOutputs();
    const uint64_t oldNumKernels = m_state.NumKernels();

    std::vector<mw::Hash> spentIDs;
    for (const auto& utxo : undo.GetCoinsSpent()) {
        spentIDs.push_back(utxo.GetOutputID());
    }
    m_state.UndoBlock(prevNumOutputs, prevNumKernels, undo.GetCoinsAdded(), spentIDs);

    CDBBatch batch(db);

    // Remove outputs that were added by this block
    for (const auto& output_id : undo.GetCoinsAdded()) {
        batch.Erase(std::make_pair(MWEBDBKeys::UTXO, output_id));
    }

    // Restore spent UTXOs
    for (const auto& utxo : undo.GetCoinsSpent()) {
        batch.Write(std::make_pair(MWEBDBKeys::UTXO, utxo.GetOutputID()), utxo.GetOutput());
    }

    // Roll back the append-only history for the outputs/kernels this block added,
    // and rewrite the leafset and counts to their pre-block values.
    for (uint64_t i = prevNumOutputs; i < oldNumOutputs; i++) {
        batch.Erase(std::make_pair(MWEBDBKeys::OUTPUT_LOG, i));
    }
    for (uint64_t j = prevNumKernels; j < oldNumKernels; j++) {
        batch.Erase(std::make_pair(MWEBDBKeys::KERNEL_LOG, j));
    }
    batch.Write(MWEBDBKeys::LEAFSET, m_state.GetLeafsetBytes());
    batch.Write(MWEBDBKeys::COUNTS,
                std::make_pair(m_state.NumOutputs(), m_state.NumKernels()));

    // The state is back at the previous extension block, so the record goes back with it.
    if (prevHeader) {
        batch.Write(MWEBDBKeys::BEST_HASH, prevHeader->GetHash());
    } else {
        batch.Erase(MWEBDBKeys::BEST_HASH);
    }

    return db.WriteBatch(batch, true);
}

bool CMWEBStateDB::Reset()
{
    CDBBatch batch(db);

    std::unique_ptr<CDBIterator> pcursor(db.NewIterator());
    pcursor->Seek(std::make_pair(MWEBDBKeys::UTXO, mw::Hash()));
    while (pcursor->Valid()) {
        std::pair<char, mw::Hash> key;
        if (!pcursor->GetKey(key) || key.first != MWEBDBKeys::UTXO)
            break;
        batch.Erase(key);
        pcursor->Next();
    }

    std::pair<uint64_t, uint64_t> counts(0, 0);
    db.Read(MWEBDBKeys::COUNTS, counts);
    for (uint64_t i = 0; i < counts.first; i++) {
        batch.Erase(std::make_pair(MWEBDBKeys::OUTPUT_LOG, i));
    }
    for (uint64_t j = 0; j < counts.second; j++) {
        batch.Erase(std::make_pair(MWEBDBKeys::KERNEL_LOG, j));
    }
    batch.Erase(MWEBDBKeys::LEAFSET);
    batch.Erase(MWEBDBKeys::COUNTS);
    batch.Erase(MWEBDBKeys::BEST_HASH);

    if (!db.WriteBatch(batch, true))
        return false;
    m_state = mw::MWEBState();
    return true;
}

bool CMWEBStateDB::GetBestBlockHash(mw::Hash& hash) const
{
    return db.Read(MWEBDBKeys::BEST_HASH, hash);
}

bool CMWEBStateDB::SetBestBlockHash(const mw::Hash& hash)
{
    return db.Write(MWEBDBKeys::BEST_HASH, hash, true);
}
