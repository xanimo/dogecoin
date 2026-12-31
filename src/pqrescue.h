// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_PQRESCUE_H
#define DOGECOIN_PQRESCUE_H

#include "amount.h"
#include "script/script.h"
#include "serialize.h"
#include "uint256.h"

#include <string>
#include <vector>

class CTransaction;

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

/**
 * A wrapped key hash is a pay-to-script-hash output whose redeem script pays to the hash of a key.
 * That script is the plain address's hash in a fixed template, which anyone who has seen the
 * address can rebuild, so x for it is the key. True if redeem has that form, with its key hash.
 */
bool PQIsWrappedKeyHash(const std::vector<unsigned char>& redeem, uint160& hashKey);
/**
 * The key a spend of a wrapped key hash carries: the push before the redeem script, which is
 * the scriptSig's last push, if there is one and it hashes to the key hash in redeem.
 */
bool PQWrappedKey(const CScript& scriptSig, const std::vector<unsigned char>& redeem, std::vector<unsigned char>& key);

/**
 * An opening shows that whoever made a claim of a key holds its private key. It names the claim
 * by the height of its block and its transaction's and output's positions, and carries a compact
 * signature, as the client's message signing makes, from which the claim's key is recovered.
 */
static const size_t PQ_OPENING_SIZE = 2 + 4 + 4 + 4 + 65;

struct CPQOpening
{
    uint32_t nHeight;
    uint32_t nTx;
    uint32_t nOut;
    std::vector<unsigned char> vchSig; // 65 bytes, the header byte from 27 to 34
};

/** The magic an opening is hashed under, which is not the one a signed message takes */
extern const std::string strPQOpeningMagic;
/** What an opening signs for a claim: "pq-rescue ", then the hex of the claim's t and d */
std::string PQOpeningText(const CPQClaim& claim);
/** The hash of that text under strPQOpeningMagic, in the form the client signs messages in */
uint256 PQOpeningHash(const CPQClaim& claim);
/** The OP_RETURN output that carries an opening of the claim at a position */
CScript PQOpeningScript(uint32_t nHeight, uint32_t nTx, uint32_t nOut, const std::vector<unsigned char>& vchSig);
/** Read an opening out of an output script, if it has the form of one */
bool PQParseOpening(const CScript& scriptPubKey, CPQOpening& opening);
/** The key an opening recovers for a claim, true only if the claim is a claim of that key */
bool PQOpeningKey(const CPQClaim& claim, const CPQOpening& opening, std::vector<unsigned char>& x);

#endif // DOGECOIN_PQRESCUE_H
