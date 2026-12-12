// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_STANDARD_H
#define BITCOIN_SCRIPT_STANDARD_H

#include "script/interpreter.h"
#include "uint256.h"

#include <boost/variant.hpp>

#include <stdint.h>

static const bool DEFAULT_ACCEPT_DATACARRIER = true;

class CKeyID;
class CScript;

/** A reference to a CScript: the Hash160 of its serialization (see script.h) */
class CScriptID : public uint160
{
public:
    CScriptID() : uint160() {}
    CScriptID(const CScript& in);
    CScriptID(const uint160& in) : uint160(in) {}
};

static const unsigned int MAX_OP_RETURN_RELAY = 83; //!< bytes (+1 for OP_RETURN, +2 for the pushdata opcodes)
extern bool fAcceptDatacarrier;
extern unsigned nMaxDatacarrierBytes;

/**
 * Mandatory script verification flags that all new blocks must comply with for
 * them to be valid. (but old blocks may not comply with) Currently just P2SH,
 * but in the future other flags may be added, such as a soft-fork to enforce
 * strict DER encoding.
 *
 * Failing one of these tests may trigger a DoS ban - see CheckInputs() for
 * details.
 */
static const unsigned int MANDATORY_SCRIPT_VERIFY_FLAGS = SCRIPT_VERIFY_P2SH;

enum txnouttype
{
    TX_NONSTANDARD,
    // 'standard' transaction types:
    TX_PUBKEY,
    TX_PUBKEYHASH,
    TX_SCRIPTHASH,
    TX_MULTISIG,
    TX_NULL_DATA,
    TX_WITNESS_V0_SCRIPTHASH,
    TX_WITNESS_V0_KEYHASH,
    TX_PQ, // the script GetScriptForPQ makes, in the output itself
    TX_MWEB_PEGIN,     //!< MWEB peg-in witness program (version 9, 32-byte)
    TX_MWEB_HOGADDR,   //!< MWEB HogAddr witness program (version 8, 32-byte)
};

class CNoDestination {
public:
    friend bool operator==(const CNoDestination &a, const CNoDestination &b) { return true; }
    friend bool operator<(const CNoDestination &a, const CNoDestination &b) { return true; }
};

/**
 * A txout script template with a specific destination. It is either:
 *  * CNoDestination: no destination set
 *  * CKeyID: TX_PUBKEYHASH destination
 *  * CScriptID: TX_SCRIPTHASH destination
 *  A CTxDestination is the internal data type encoded in a CBitcoinAddress
 */
typedef boost::variant<CNoDestination, CKeyID, CScriptID> CTxDestination;

const char* GetTxnOutputType(txnouttype t);

bool Solver(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<std::vector<unsigned char> >& vSolutionsRet);
bool ExtractDestination(const CScript& scriptPubKey, CTxDestination& addressRet);
bool ExtractDestinations(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<CTxDestination>& addressRet, int& nRequiredRet);

CScript GetScriptForDestination(const CTxDestination& dest);
CScript GetScriptForRawPubKey(const CPubKey& pubkey);
CScript GetScriptForMultisig(int nRequired, const std::vector<CPubKey>& keys);
CScript GetScriptForWitness(const CScript& redeemscript);
/** The redeem script that locks to a post-quantum key: its commitment, OP_CHECKSIGPQVERIFY, the
 *  drops for the items the check leaves, and OP_1. Empty for a commitment that names no algorithm. */
CScript GetScriptForPQ(const std::vector<unsigned char>& vchCommit);

/** Build the canonical peg-in output script for an MWEB kernel: a witness
 *  program at version MWEB_PEGIN_WITNESS_VERSION carrying the 32-byte kernel ID.
 *  This is the inverse of CScript::IsMWEBPegin -- the value sent to this script
 *  is what pegs into the MWEB from the canonical chain.
 *
 *  Inline (header-only) so it introduces no cross-library symbol: its only
 *  callers are the wallet and the tests, and an out-of-line definition in the
 *  common library would create a backward archive dependency at link time. */
inline CScript GetScriptForMWEBPegin(const mw::Hash& kernelID)
{
    // Witness program: version opcode + the 32-byte kernel ID as the program.
    // Mirrors CScript::IsMWEBPegin, which decodes exactly this shape.
    return CScript() << CScript::EncodeOP_N(MWEB_PEGIN_WITNESS_VERSION) << kernelID.vec();
}

#endif // BITCOIN_SCRIPT_STANDARD_H
