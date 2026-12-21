// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// What a refused range proof leaves behind.
//
// The verifier works on a scratch space, a stack of at most five frames. A proof whose
// A, S, T1 or T2 has an x coordinate that is on no curve point returned from the
// verifier with one frame still on it. libmw kept one scratch space for the life of the
// process, so two such proofs, which anyone can send in two transactions with nothing
// else valid about them, left two frames, the next valid proof needed four more, and the
// node wrote past the stack and stopped.

#include "test/test_bitcoin.h"

#include <mw/crypto/Bulletproof.h>
#include <mw/crypto/Pedersen.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <cstring>
#include <vector>

// The zkp library under its prefix, as libmw/bulletproof.cpp includes it.
#include "prefix.h"
#include "secp256k1-zkp/include/secp256k1.h"
#include <secp256k1_generator.h>
#include <secp256k1_commitment.h>
#include <secp256k1_bulletproofs.h>

namespace {

const uint64_t VALUE = 1234567;

mw::BlindingFactor Blind() { return mw::BlindingFactor(std::vector<uint8_t>(32, 0x5c)); }

// The proof with the x coordinate of one of its four points moved to the next value that
// is on no curve point. The points follow the two scalars and a byte of signs, 32 bytes each.
std::vector<uint8_t> OffCurve(const secp256k1_context* ctx, std::vector<uint8_t> proof, size_t point)
{
    const size_t at = 64 + 1 + 32 * point;
    unsigned char compressed[33];
    secp256k1_pubkey parsed;
    compressed[0] = 2;
    do {
        proof[at + 31]++;
        memcpy(compressed + 1, &proof[at], 32);
    } while (secp256k1_ec_pubkey_parse(ctx, &parsed, compressed, sizeof(compressed)));
    return proof;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_scratch_tests, BasicTestingSetup)

// Through libmw, as a transaction or a block reaches it: refused proofs between valid
// ones, eight for each point, where two were enough.
BOOST_AUTO_TEST_CASE(refused_range_proofs_do_not_add_up)
{
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
    const mw::Commitment commit = mw::Pedersen::Commit(VALUE, Blind());
    const mw::RangeProof proof = mw::Bulletproof::Prove(VALUE, Blind());
    BOOST_REQUIRE(mw::Bulletproof::Verify(proof, commit));

    for (size_t point = 0; point < 4; point++) {
        const mw::RangeProof refused(OffCurve(ctx, proof.GetProofData(), point));
        for (int repeat = 0; repeat < 8; repeat++) {
            BOOST_CHECK(!mw::Bulletproof::Verify(refused, commit));
            BOOST_CHECK(mw::Bulletproof::Verify(proof, commit));
        }
    }

    // And a proof can still be made, which uses a scratch space too.
    const mw::RangeProof again = mw::Bulletproof::Prove(VALUE + 1, Blind());
    BOOST_CHECK(mw::Bulletproof::Verify(again, mw::Pedersen::Commit(VALUE + 1, Blind())));
    secp256k1_context_destroy(ctx);
}

// The verifier itself, on a scratch space this test owns. A frame left behind counts
// against the size of the scratch space, so at the smallest size that verifies a proof a
// refused proof before it must change nothing. With a frame left the valid proof no longer
// fits and is refused, which is how this fails without the two deallocations and without
// writing anywhere it should not.
BOOST_AUTO_TEST_CASE(zkp_refused_range_proof_releases_its_frames)
{
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    secp256k1_bulletproof_generators* gens =
        secp256k1_bulletproof_generators_create(ctx, &secp256k1_generator_const_g, 256);

    const mw::Commitment commit = mw::Pedersen::Commit(VALUE, Blind());
    const std::vector<uint8_t> proof = mw::Bulletproof::Prove(VALUE, Blind()).GetProofData();
    secp256k1_pedersen_commitment parsed;
    BOOST_REQUIRE(secp256k1_pedersen_commitment_parse(ctx, &parsed, commit.data()));

    // Verifies `first`, if there is one, and then the valid proof, on one new scratch space
    // of the given size. Returns what the two verifications returned.
    auto verify = [&](size_t size, const std::vector<uint8_t>* first) {
        secp256k1_scratch_space* scratch = secp256k1_scratch_space_create(ctx, size);
        int refused = 0;
        if (first != nullptr) {
            refused = secp256k1_bulletproof_rangeproof_verify(
                ctx, scratch, gens, first->data(), first->size(), nullptr,
                &parsed, 1, 64, &secp256k1_generator_const_h, nullptr, 0);
        }
        const int valid = secp256k1_bulletproof_rangeproof_verify(
            ctx, scratch, gens, proof.data(), proof.size(), nullptr,
            &parsed, 1, 64, &secp256k1_generator_const_h, nullptr, 0);
        secp256k1_scratch_space_destroy(scratch);
        return std::make_pair(refused, valid);
    };

    size_t too_small = 0, enough = 1024 * 1024;
    BOOST_REQUIRE_EQUAL(verify(too_small, nullptr).second, 0);
    BOOST_REQUIRE_EQUAL(verify(enough, nullptr).second, 1);
    while (enough - too_small > 1) {
        const size_t middle = too_small + (enough - too_small) / 2;
        if (verify(middle, nullptr).second == 1) {
            enough = middle;
        } else {
            too_small = middle;
        }
    }

    for (size_t point = 0; point < 4; point++) {
        const std::vector<uint8_t> refused = OffCurve(ctx, proof, point);
        const std::pair<int, int> result = verify(enough, &refused);
        BOOST_CHECK_EQUAL(result.first, 0);
        BOOST_CHECK_MESSAGE(result.second == 1,
            "a proof refused for point " << point << " left a frame on a scratch space of " << enough << " bytes");
    }

    secp256k1_bulletproof_generators_destroy(ctx, gens);
    secp256k1_context_destroy(ctx);
}

BOOST_AUTO_TEST_SUITE_END()
