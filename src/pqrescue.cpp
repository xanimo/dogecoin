// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqrescue.h"

#include "crypto/common.h"
#include "crypto/sha256.h"
#include "hash.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "script/standard.h"
#include "utilstrencodings.h"
#include "validation.h"

#include <algorithm>
#include <string.h>

static const unsigned char PQ_CLAIM_MARKER[2] = {'P', 'Q'};
static const unsigned char PQ_OPENING_MARKER[2] = {'P', 'R'};
static const char PQ_TAG_DOMAIN[] = "pq-rescue/tag";
static const char PQ_MAC_DOMAIN[] = "pq-rescue/mac";

std::vector<unsigned char> PQClaimTag(const std::vector<unsigned char>& x)
{
    unsigned char hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write((const unsigned char*)PQ_TAG_DOMAIN, sizeof(PQ_TAG_DOMAIN) - 1)
             .Write(x.data(), x.size()).Finalize(hash);
    return std::vector<unsigned char>(hash, hash + PQ_CLAIM_TAG_SIZE);
}

uint256 PQClaimDest(const CScript& scriptPubKey)
{
    uint256 hash;
    CSHA256().Write(scriptPubKey.data(), scriptPubKey.size()).Finalize(hash.begin());
    return hash;
}

uint256 PQClaimMac(const std::vector<unsigned char>& x, const uint256& dest)
{
    uint256 hash;
    CSHA256().Write((const unsigned char*)PQ_MAC_DOMAIN, sizeof(PQ_MAC_DOMAIN) - 1)
             .Write(x.data(), x.size()).Write(dest.begin(), 32).Finalize(hash.begin());
    return hash;
}

CScript PQClaimScript(const std::vector<unsigned char>& x, const CScript& scriptDest)
{
    const uint256 dest = PQClaimDest(scriptDest);
    const uint256 mac = PQClaimMac(x, dest);
    std::vector<unsigned char> data(PQ_CLAIM_MARKER, PQ_CLAIM_MARKER + 2);
    const std::vector<unsigned char> tag = PQClaimTag(x);
    data.insert(data.end(), tag.begin(), tag.end());
    data.insert(data.end(), dest.begin(), dest.end());
    data.insert(data.end(), mac.begin(), mac.end());
    return CScript() << OP_RETURN << data;
}

bool PQParseClaim(const CScript& scriptPubKey, CPQClaim& claim)
{
    // OP_RETURN and one push of exactly the claim, and nothing after it
    CScript::const_iterator pc = scriptPubKey.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!scriptPubKey.GetOp(pc, opcode) || opcode != OP_RETURN)
        return false;
    if (!scriptPubKey.GetOp(pc, opcode, data) || pc != scriptPubKey.end())
        return false;
    if (data.size() != PQ_CLAIM_SIZE || memcmp(data.data(), PQ_CLAIM_MARKER, 2) != 0)
        return false;

    claim.tag.assign(data.begin() + 2, data.begin() + 2 + PQ_CLAIM_TAG_SIZE);
    memcpy(claim.dest.begin(), &data[2 + PQ_CLAIM_TAG_SIZE], 32);
    memcpy(claim.mac.begin(), &data[2 + PQ_CLAIM_TAG_SIZE + 32], 32);
    return true;
}

std::vector<std::vector<unsigned char> > PQKeyForms(const std::vector<unsigned char>& x)
{
    std::vector<std::vector<unsigned char> > forms;
    CPubKey key(x);
    if ((x.size() != 33 && x.size() != 65) || key.size() != x.size() || !key.IsFullyValid() || !key.Decompress()) {
        forms.push_back(x);
        return forms;
    }
    // 04 X Y, then 02 or 03 with X, then 06 or 07 with X and Y, by the parity of Y
    std::vector<unsigned char> full(key.begin(), key.end());
    full[0] = 4;
    const unsigned char odd = full[64] & 1;
    forms.push_back(full);
    forms.push_back(std::vector<unsigned char>(full.begin(), full.begin() + 33));
    forms.back()[0] = 2 | odd;
    forms.push_back(full);
    forms.back()[0] = 6 | odd;
    return forms;
}

CAmount PQRescueMaxFee(CAmount nValue, CAmount nMaxFeePerInput)
{
    // flat per input, so padding the transaction does not raise it, and no more than the
    // input holds, so neither does adding inputs worth less
    return std::min(nValue, nMaxFeePerInput);
}

bool PQIsWrappedKeyHash(const std::vector<unsigned char>& redeem, uint160& hashKey)
{
    // read as an output script is, so a key hash under OP_PUSHDATA1 has the form too
    txnouttype type;
    std::vector<std::vector<unsigned char> > vSolutions;
    if (!Solver(CScript(redeem.begin(), redeem.end()), type, vSolutions) || type != TX_PUBKEYHASH)
        return false;
    hashKey = uint160(vSolutions[0]);
    return true;
}

bool PQWrappedKey(const CScript& scriptSig, const std::vector<unsigned char>& redeem, std::vector<unsigned char>& key)
{
    uint160 hashKey;
    if (!PQIsWrappedKeyHash(redeem, hashKey))
        return false;
    // The redeem script takes the key from the top of the stack it leaves, which is the push
    // before it. A script-hash spend is push only, so nothing after the key moves it.
    std::vector<unsigned char> push, before;
    opcodetype opcode, opcodeBefore = OP_INVALIDOPCODE, opcodeLast = OP_INVALIDOPCODE;
    for (CScript::const_iterator pc = scriptSig.begin(); pc < scriptSig.end();) {
        before.swap(push);
        opcodeBefore = opcodeLast;
        if (!scriptSig.GetOp(pc, opcode, push))
            return false;
        opcodeLast = opcode;
    }
    if (push != redeem || opcodeBefore > OP_PUSHDATA4 || Hash160(before) != hashKey)
        return false;
    key = before;
    return true;
}

const std::string strPQOpeningMagic = "Dogecoin PQ Rescue Opening:\n";

std::string PQOpeningText(const CPQClaim& claim)
{
    return "pq-rescue " + HexStr(claim.tag) + HexStr(claim.dest.begin(), claim.dest.end());
}

uint256 PQOpeningHash(const CPQClaim& claim)
{
    // Its own magic, not the one signed messages take: an opening names a destination the signer
    // does not choose, so under that magic whoever gets a key's holder to sign a text of their
    // choosing opens a claim of their own.
    CHashWriter ss(SER_GETHASH, 0);
    ss << strPQOpeningMagic;
    ss << PQOpeningText(claim);
    return ss.GetHash();
}

CScript PQOpeningScript(uint32_t nHeight, uint32_t nTx, uint32_t nOut, const std::vector<unsigned char>& vchSig)
{
    std::vector<unsigned char> data(PQ_OPENING_MARKER, PQ_OPENING_MARKER + 2);
    data.resize(2 + 12);
    WriteLE32(&data[2], nHeight);
    WriteLE32(&data[6], nTx);
    WriteLE32(&data[10], nOut);
    data.insert(data.end(), vchSig.begin(), vchSig.end());
    return CScript() << OP_RETURN << data;
}

bool PQParseOpening(const CScript& scriptPubKey, CPQOpening& opening)
{
    // OP_RETURN and one push of exactly the opening, and nothing after it
    CScript::const_iterator pc = scriptPubKey.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!scriptPubKey.GetOp(pc, opcode) || opcode != OP_RETURN)
        return false;
    if (!scriptPubKey.GetOp(pc, opcode, data) || pc != scriptPubKey.end())
        return false;
    if (data.size() != PQ_OPENING_SIZE || memcmp(data.data(), PQ_OPENING_MARKER, 2) != 0)
        return false;
    // the header byte is 27 plus the recovery id, plus 4 for a compressed key. Recovery reads
    // any byte, so the form pins the eight that signmessage makes.
    if (data[14] < 27 || data[14] > 34)
        return false;

    opening.nHeight = ReadLE32(&data[2]);
    opening.nTx = ReadLE32(&data[6]);
    opening.nOut = ReadLE32(&data[10]);
    opening.vchSig.assign(data.begin() + 14, data.end());
    return true;
}

bool PQOpeningKey(const CPQClaim& claim, const CPQOpening& opening, std::vector<unsigned char>& x)
{
    CPubKey key;
    if (!key.RecoverCompact(PQOpeningHash(claim), opening.vchSig))
        return false;
    x.assign(key.begin(), key.end());
    return PQClaimTag(x) == claim.tag && PQClaimMac(x, claim.dest) == claim.mac;
}
