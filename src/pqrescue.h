// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_PQRESCUE_H
#define DOGECOIN_PQRESCUE_H

#include "amount.h"
#include "script/script.h"
#include "serialize.h"
#include "uint256.h"

#include <vector>

/**
 * Moving a hashed output to a post-quantum key, as doc/pq-rescue.md describes.
 *
 * x is the secret behind an output: the public key of a pay-to-pubkey-hash
 * output or the redeem script of a pay-to-script-hash output. A claim fixes
 * where everything locked by x goes, and can only be made by someone who
 * knows x.
 */

/** Tag length: an index key, with nothing resting on its collision resistance */
static const size_t PQ_CLAIM_TAG_SIZE = 14;
/** Marker, tag, destination hash and MAC */
static const size_t PQ_CLAIM_SIZE = 2 + PQ_CLAIM_TAG_SIZE + 32 + 32;

struct CPQClaim
{
    std::vector<unsigned char> tag; // PQ_CLAIM_TAG_SIZE bytes
    uint256 dest;                   // SHA256 of the destination scriptPubKey
    uint256 mac;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(tag);
        READWRITE(dest);
        READWRITE(mac);
    }
};

/** SHA256("pq-rescue/tag" || x), truncated */
std::vector<unsigned char> PQClaimTag(const std::vector<unsigned char>& x);
/** SHA256 of a scriptPubKey */
uint256 PQClaimDest(const CScript& scriptPubKey);
/** SHA256("pq-rescue/mac" || x || dest) */
uint256 PQClaimMac(const std::vector<unsigned char>& x, const uint256& dest);

/** The OP_RETURN output that carries a claim of everything locked by x for a destination */
CScript PQClaimScript(const std::vector<unsigned char>& x, const CScript& scriptDest);
/** Read a claim out of an output script, if it is one */
bool PQParseClaim(const CScript& scriptPubKey, CPQClaim& claim);

/**
 * The compressed, uncompressed and hybrid forms of the key x, or x alone if
 * it is not a key. One form on chain gives the others.
 */
std::vector<std::vector<unsigned char> > PQKeyForms(const std::vector<unsigned char>& x);

/** The most a transaction may take as fee from a rescued input of this value */
CAmount PQRescueMaxFee(CAmount nValue, CAmount nMaxFeePerInput);

#endif // DOGECOIN_PQRESCUE_H
