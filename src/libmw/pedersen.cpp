// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <mw/crypto/Pedersen.h>

// prefix.h renames every secp256k1_ identifier to mw_secp256k1_, matching the
// isolated symbol-prefixed zkp library (src/secp256k1-zkp). It MUST be included
// before the secp256k1 headers so the declarations and our calls resolve to the
// mw_ symbols and never collide with the consensus src/secp256k1.
#include "prefix.h"
#include <secp256k1.h>
#include <secp256k1_generator.h>
#include <secp256k1_commitment.h>

#include <stdexcept>

MW_NAMESPACE
namespace Pedersen {

namespace {
    // One shared verification/signing context for the process.
    secp256k1_context* Ctx()
    {
        static secp256k1_context* ctx =
            secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
        return ctx;
    }

    /* secp256k1 declares the commitment-array parameters nonnull, and an empty
       vector's data() may be null, which is UB even at a zero count. */
    const secp256k1_pedersen_commitment* const* Array(
        const std::vector<const secp256k1_pedersen_commitment*>& v)
    {
        static const secp256k1_pedersen_commitment* const none = nullptr;
        return v.empty() ? &none : v.data();
    }

    // Parse a 33-byte model Commitment into a secp256k1 commitment.
    secp256k1_pedersen_commitment Parse(const Commitment& commit)
    {
        secp256k1_pedersen_commitment parsed;
        if (!secp256k1_pedersen_commitment_parse(Ctx(), &parsed, commit.data())) {
            throw std::runtime_error("Pedersen: failed to parse commitment");
        }
        return parsed;
    }

    Commitment Serialize(const secp256k1_pedersen_commitment& parsed)
    {
        unsigned char out[Commitment::SIZE];
        secp256k1_pedersen_commitment_serialize(Ctx(), out, &parsed);
        return Commitment(out);
    }
}

Commitment Commit(uint64_t value, const BlindingFactor& blind)
{
    secp256k1_pedersen_commitment commit;
    if (!secp256k1_pedersen_commit(
            Ctx(), &commit, blind.data(), value,
            &secp256k1_generator_const_h, &secp256k1_generator_const_g)) {
        throw std::runtime_error("Pedersen: commit failed");
    }
    return Serialize(commit);
}

BlindingFactor BlindSwitch(const BlindingFactor& blind, uint64_t value)
{
    // Grin's and Litecoin's J. They hold it as the 64 bytes of a parsed public key, which are
    // the library's own form and are read in the byte order of the machine. Parsed from its
    // compressed form it is the same point on every machine.
    static const secp256k1_pubkey GENERATOR_J_PUB = [] {
        static const unsigned char J[33] = {
            0x02,
            0xb8, 0x60, 0xf5, 0x67, 0x95, 0xfc, 0x03, 0xf3,
            0xc2, 0x16, 0x85, 0x38, 0x3d, 0x1b, 0x5a, 0x2f,
            0x29, 0x54, 0xf4, 0x9b, 0x7e, 0x39, 0x8b, 0x8d,
            0x2a, 0x01, 0x93, 0x93, 0x36, 0x21, 0x15, 0x5f
        };
        secp256k1_pubkey parsed;
        if (!secp256k1_ec_pubkey_parse(Ctx(), &parsed, J, sizeof(J)))
            throw std::runtime_error("Pedersen: J is not a point");
        return parsed;
    }();
    std::vector<uint8_t> out(BlindingFactor::SIZE);
    if (!secp256k1_blind_switch(
            Ctx(), out.data(), blind.data(), value,
            &secp256k1_generator_const_h, &secp256k1_generator_const_g, &GENERATOR_J_PUB)) {
        throw std::runtime_error("Pedersen: blind switch failed");
    }
    return BlindingFactor(out);
}

Commitment AddCommitments(
    const std::vector<Commitment>& positive,
    const std::vector<Commitment>& negative)
{
    std::vector<secp256k1_pedersen_commitment> pos_owned, neg_owned;
    pos_owned.reserve(positive.size());
    neg_owned.reserve(negative.size());
    for (const Commitment& c : positive) pos_owned.push_back(Parse(c));
    for (const Commitment& c : negative) neg_owned.push_back(Parse(c));

    std::vector<const secp256k1_pedersen_commitment*> pos_ptrs, neg_ptrs;
    for (const auto& c : pos_owned) pos_ptrs.push_back(&c);
    for (const auto& c : neg_owned) neg_ptrs.push_back(&c);

    secp256k1_pedersen_commitment result;
    if (!secp256k1_pedersen_commit_sum(
            Ctx(), &result,
            Array(pos_ptrs), pos_ptrs.size(),
            Array(neg_ptrs), neg_ptrs.size())) {
        throw std::runtime_error("Pedersen: commit_sum failed");
    }
    return Serialize(result);
}

bool VerifyBalance(
    const std::vector<Commitment>& positive,
    const std::vector<Commitment>& negative)
{
    std::vector<secp256k1_pedersen_commitment> pos_owned, neg_owned;
    pos_owned.reserve(positive.size());
    neg_owned.reserve(negative.size());
    for (const Commitment& c : positive) pos_owned.push_back(Parse(c));
    for (const Commitment& c : negative) neg_owned.push_back(Parse(c));

    std::vector<const secp256k1_pedersen_commitment*> pos_ptrs, neg_ptrs;
    for (const auto& c : pos_owned) pos_ptrs.push_back(&c);
    for (const auto& c : neg_owned) neg_ptrs.push_back(&c);

    return secp256k1_pedersen_verify_tally(
        Ctx(),
        Array(pos_ptrs), pos_ptrs.size(),
        Array(neg_ptrs), neg_ptrs.size()) == 1;
}

PublicKey ToPublicKey(const Commitment& commit)
{
    secp256k1_pedersen_commitment parsed = Parse(commit);

    secp256k1_pubkey pubkey;
    if (!secp256k1_pedersen_commitment_to_pubkey(Ctx(), &pubkey, &parsed)) {
        throw std::runtime_error("Pedersen: commitment_to_pubkey failed");
    }

    unsigned char out[PublicKey::SIZE];
    size_t len = PublicKey::SIZE;
    secp256k1_ec_pubkey_serialize(Ctx(), out, &len, &pubkey, SECP256K1_EC_COMPRESSED);
    return PublicKey(out);
}

}
END_NAMESPACE
