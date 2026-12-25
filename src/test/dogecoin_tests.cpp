// Copyright (c) 2015-2022 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "arith_uint256.h"
#include "chainparams.h"
#include "dogecoin.h"
#include "test/test_bitcoin.h"

#include <mw/crypto/Pedersen.h>
#include <mw/crypto/Schnorr.h>
#include <mw/crypto/Bulletproof.h>
#include <mw/crypto/Keys.h>
#include <mw/consensus/InputKey.h>
#include <mw/consensus/KernelKey.h>
#include <mw/models/tx/Transaction.h>
#include <mw/models/block/Block.h>
#include <mw/models/block/Header.h>
#include <mw/mmr/MMR.h>
#include <mw/mmr/Leafset.h>
#include <mw/node/MWEBState.h>
#include <mw/node/BlockBuilder.h>
#include <mw/wallet/TxBuilder.h>
#include <mw/wallet/Stealth.h>

#include "mweb/mweb_node.h"
#include "mweb/mweb_policy.h"
#include "mweb/mweb_wallet.h"
#include "mweb/mweb_db.h"
#include "script/standard.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "primitives/block.h"
#include "undo.h"
#include "validation.h" // cs_main, for the MWEB activation latch

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(dogecoin_tests, TestingSetup)

/**
 * the maximum block reward at a given height for a block without fees
 */
uint64_t expectedMaxSubsidy(int height) {
    if (height < 100000) {
        return 1000000 * COIN;
    } else if (height < 145000) {
        return 500000 * COIN;
    } else if (height < 200000) {
        return 250000 * COIN;
    } else if (height < 300000) {
        return 125000 * COIN;
    } else if (height < 400000) {
        return  62500 * COIN;
    } else if (height < 500000) {
        return  31250 * COIN;
    } else if (height < 600000) {
        return  15625 * COIN;
    } else {
        return  10000 * COIN;
    }
}

/**
 * the minimum possible value for the maximum block reward at a given height
 * for a block without fees
 */
uint64_t expectedMinSubsidy(int height) {
    if (height < 100000) {
        return 0;
    } else if (height < 145000) {
        return 0;
    } else if (height < 200000) {
        return 250000 * COIN;
    } else if (height < 300000) {
        return 125000 * COIN;
    } else if (height < 400000) {
        return  62500 * COIN;
    } else if (height < 500000) {
        return  31250 * COIN;
    } else if (height < 600000) {
        return  15625 * COIN;
    } else {
        return  10000 * COIN;
    }
}

BOOST_AUTO_TEST_CASE(subsidy_first_100k_test)
{
    const CChainParams& mainParams = Params(CBaseChainParams::MAIN);
    CAmount nSum = 0;
    arith_uint256 prevHash = UintToArith256(uint256S("0"));

    for (int nHeight = 0; nHeight <= 100000; nHeight++) {
        const Consensus::Params& params = mainParams.GetConsensus(nHeight);
        CAmount nSubsidy = GetDogecoinBlockSubsidy(nHeight, params, ArithToUint256(prevHash));
        BOOST_CHECK(MoneyRange(nSubsidy));
        BOOST_CHECK(nSubsidy <= 1000000 * COIN);
        nSum += nSubsidy;
        // Use nSubsidy to give us some variation in previous block hash, without requiring full block templates
        prevHash += nSubsidy;
    }

    const CAmount expected = 54894174438 * COIN;
    BOOST_CHECK_EQUAL(expected, nSum);
}

BOOST_AUTO_TEST_CASE(subsidy_100k_145k_test)
{
    const CChainParams& mainParams = Params(CBaseChainParams::MAIN);
    CAmount nSum = 0;
    arith_uint256 prevHash = UintToArith256(uint256S("0"));

    for (int nHeight = 100000; nHeight <= 145000; nHeight++) {
        const Consensus::Params& params = mainParams.GetConsensus(nHeight);
        CAmount nSubsidy = GetDogecoinBlockSubsidy(nHeight, params, ArithToUint256(prevHash));
        BOOST_CHECK(MoneyRange(nSubsidy));
        BOOST_CHECK(nSubsidy <= 500000 * COIN);
        nSum += nSubsidy;
        // Use nSubsidy to give us some variation in previous block hash, without requiring full block templates
        prevHash += nSubsidy;
    }

    const CAmount expected = 12349960000 * COIN;
    BOOST_CHECK_EQUAL(expected, nSum);
}

// Check the simplified rewards after block 145,000
BOOST_AUTO_TEST_CASE(subsidy_post_145k_test)
{
    const CChainParams& mainParams = Params(CBaseChainParams::MAIN);
    const uint256 prevHash = uint256S("0");

    for (int nHeight = 145000; nHeight < 600000; nHeight++) {
        const Consensus::Params& params = mainParams.GetConsensus(nHeight);
        CAmount nSubsidy = GetDogecoinBlockSubsidy(nHeight, params, prevHash);
        CAmount nExpectedSubsidy = (500000 >> (nHeight / 100000)) * COIN;
        BOOST_CHECK(MoneyRange(nSubsidy));
        BOOST_CHECK_EQUAL(nSubsidy, nExpectedSubsidy);
    }

    // Test reward at 600k+ is constant
    CAmount nConstantSubsidy = GetDogecoinBlockSubsidy(600000, mainParams.GetConsensus(600000), prevHash);
    BOOST_CHECK_EQUAL(nConstantSubsidy, 10000 * COIN);

    nConstantSubsidy = GetDogecoinBlockSubsidy(700000, mainParams.GetConsensus(700000), prevHash);
    BOOST_CHECK_EQUAL(nConstantSubsidy, 10000 * COIN);
}

BOOST_AUTO_TEST_CASE(get_next_work_difficulty_limit)
{
    SelectParams(CBaseChainParams::MAIN);
    const Consensus::Params& params = Params().GetConsensus(0);

    CBlockIndex pindexLast;
    int64_t nLastRetargetTime = 1386474927; // Block # 1

    pindexLast.nHeight = 239;
    pindexLast.nTime = 1386475638; // Block #239
    pindexLast.nBits = 0x1e0ffff0;
    BOOST_CHECK_EQUAL(CalculateDogecoinNextWorkRequired(&pindexLast, nLastRetargetTime, params), 0x1e00ffff);
}

BOOST_AUTO_TEST_CASE(get_next_work_pre_digishield)
{
    SelectParams(CBaseChainParams::MAIN);
    const Consensus::Params& params = Params().GetConsensus(0);

    CBlockIndex pindexLast;
    int64_t nLastRetargetTime = 1386942008; // Block 9359

    pindexLast.nHeight = 9599;
    pindexLast.nTime = 1386954113;
    pindexLast.nBits = 0x1c1a1206;
    BOOST_CHECK_EQUAL(CalculateDogecoinNextWorkRequired(&pindexLast, nLastRetargetTime, params), 0x1c15ea59);
}

BOOST_AUTO_TEST_CASE(get_next_work_digishield)
{
    SelectParams(CBaseChainParams::MAIN);
    const Consensus::Params& params = Params().GetConsensus(145000);

    CBlockIndex pindexLast;
    int64_t nLastRetargetTime = 1395094427;

    // First hard-fork at 145,000, which applies to block 145,001 onwards
    pindexLast.nHeight = 145000;
    pindexLast.nTime = 1395094679;
    pindexLast.nBits = 0x1b499dfd;
    BOOST_CHECK_EQUAL(CalculateDogecoinNextWorkRequired(&pindexLast, nLastRetargetTime, params), 0x1b671062);
}

BOOST_AUTO_TEST_CASE(get_next_work_digishield_modulated_upper)
{
    SelectParams(CBaseChainParams::MAIN);
    const Consensus::Params& params = Params().GetConsensus(145000);

    CBlockIndex pindexLast;
    int64_t nLastRetargetTime = 1395100835;

    // Test the upper bound on modulated time using mainnet block #145,107
    pindexLast.nHeight = 145107;
    pindexLast.nTime = 1395101360;
    pindexLast.nBits = 0x1b3439cd;
    BOOST_CHECK_EQUAL(CalculateDogecoinNextWorkRequired(&pindexLast, nLastRetargetTime, params), 0x1b4e56b3);
}

BOOST_AUTO_TEST_CASE(get_next_work_digishield_modulated_lower)
{
    SelectParams(CBaseChainParams::MAIN);
    const Consensus::Params& params = Params().GetConsensus(145000);

    CBlockIndex pindexLast;
    int64_t nLastRetargetTime = 1395380517;

    // Test the lower bound on modulated time using mainnet block #149,423
    pindexLast.nHeight = 149423;
    pindexLast.nTime = 1395380447;
    pindexLast.nBits = 0x1b446f21;
    BOOST_CHECK_EQUAL(CalculateDogecoinNextWorkRequired(&pindexLast, nLastRetargetTime, params), 0x1b335358);
}

BOOST_AUTO_TEST_CASE(get_next_work_digishield_rounding)
{
    SelectParams(CBaseChainParams::MAIN);
    const Consensus::Params& params = Params().GetConsensus(145000);

    CBlockIndex pindexLast;
    int64_t nLastRetargetTime = 1395094679;

    // Test case for correct rounding of modulated time - this depends on
    // handling of integer division, and is not obvious from the code
    pindexLast.nHeight = 145001;
    pindexLast.nTime = 1395094727;
    pindexLast.nBits = 0x1b671062;
    BOOST_CHECK_EQUAL(CalculateDogecoinNextWorkRequired(&pindexLast, nLastRetargetTime, params), 0x1b6558a4);
}

BOOST_AUTO_TEST_CASE(hardfork_parameters)
{
    SelectParams(CBaseChainParams::MAIN);
    const Consensus::Params& initialParams = Params().GetConsensus(0);

    BOOST_CHECK_EQUAL(initialParams.nPowTargetTimespan, 14400);
    BOOST_CHECK_EQUAL(initialParams.fAllowLegacyBlocks, true);
    BOOST_CHECK_EQUAL(initialParams.fDigishieldDifficultyCalculation, false);

    const Consensus::Params& initialParamsEnd = Params().GetConsensus(144999);
    BOOST_CHECK_EQUAL(initialParamsEnd.nPowTargetTimespan, 14400);
    BOOST_CHECK_EQUAL(initialParamsEnd.fAllowLegacyBlocks, true);
    BOOST_CHECK_EQUAL(initialParamsEnd.fDigishieldDifficultyCalculation, false);

    const Consensus::Params& digishieldParams = Params().GetConsensus(145000);
    BOOST_CHECK_EQUAL(digishieldParams.nPowTargetTimespan, 60);
    BOOST_CHECK_EQUAL(digishieldParams.fAllowLegacyBlocks, true);
    BOOST_CHECK_EQUAL(digishieldParams.fDigishieldDifficultyCalculation, true);

    const Consensus::Params& digishieldParamsEnd = Params().GetConsensus(371336);
    BOOST_CHECK_EQUAL(digishieldParamsEnd.nPowTargetTimespan, 60);
    BOOST_CHECK_EQUAL(digishieldParamsEnd.fAllowLegacyBlocks, true);
    BOOST_CHECK_EQUAL(digishieldParamsEnd.fDigishieldDifficultyCalculation, true);

    const Consensus::Params& auxpowParams = Params().GetConsensus(371337);
    BOOST_CHECK_EQUAL(auxpowParams.nHeightEffective, 371337);
    BOOST_CHECK_EQUAL(auxpowParams.nPowTargetTimespan, 60);
    BOOST_CHECK_EQUAL(auxpowParams.fAllowLegacyBlocks, false);
    BOOST_CHECK_EQUAL(auxpowParams.fDigishieldDifficultyCalculation, true);

    const Consensus::Params& auxpowHighParams = Params().GetConsensus(700000); // Arbitrary point after last hard-fork
    BOOST_CHECK_EQUAL(auxpowHighParams.nPowTargetTimespan, 60);
    BOOST_CHECK_EQUAL(auxpowHighParams.fAllowLegacyBlocks, false);
    BOOST_CHECK_EQUAL(auxpowHighParams.fDigishieldDifficultyCalculation, true);
}

// MWEB: real Pedersen commitment crypto, backed by the isolated secp256k1-zkp.
// Guards the balance / no-inflation primitive that peg and kernel checks rely on.
BOOST_AUTO_TEST_CASE(mweb_pedersen_commitment_balance)
{
    const mw::BlindingFactor blindA(std::vector<uint8_t>(32, 0x11));
    const mw::BlindingFactor blindB(std::vector<uint8_t>(32, 0x22));

    // Identical value and blind -> commitments cancel: 100 - 100 == 0.
    const mw::Commitment c100a = mw::Pedersen::Commit(100, blindA);
    const mw::Commitment c100a2 = mw::Pedersen::Commit(100, blindA);
    BOOST_CHECK(mw::Pedersen::VerifyBalance({c100a}, {c100a2}));

    // Inflation must be rejected: 100 - 101 != 0.
    const mw::Commitment c101 = mw::Pedersen::Commit(101, blindA);
    BOOST_CHECK(!mw::Pedersen::VerifyBalance({c100a}, {c101}));

    // Same value but different blinding factor must not spuriously balance.
    const mw::Commitment c100b = mw::Pedersen::Commit(100, blindB);
    BOOST_CHECK(!mw::Pedersen::VerifyBalance({c100a}, {c100b}));

    // Homomorphic sum yields a usable (non-null) commitment.
    const mw::Commitment sum = mw::Pedersen::AddCommitments({c100a}, {});
    BOOST_CHECK(!sum.IsNull());
    BOOST_CHECK(sum == c100a);
}

// MWEB: real Schnorr (aggsig) kernel-signature crypto, backed by secp256k1-zkp.
BOOST_AUTO_TEST_CASE(mweb_schnorr_sign_verify)
{
    const mw::SecretKey key(std::vector<uint8_t>(32, 0x2a));
    const mw::PublicKey pubkey = mw::Schnorr::BuildPublicKey(key);

    std::vector<uint8_t> msg(32, 0x07);
    const mw::Signature sig = mw::Schnorr::Sign(key, msg.data());

    // Valid signature verifies against the matching public key.
    BOOST_CHECK(mw::Schnorr::Verify(sig, pubkey, msg.data()));

    // Tampered message must fail.
    std::vector<uint8_t> badmsg = msg; badmsg[0] ^= 0xff;
    BOOST_CHECK(!mw::Schnorr::Verify(sig, pubkey, badmsg.data()));

    // Wrong public key must fail.
    const mw::SecretKey otherKey(std::vector<uint8_t>(32, 0x3b));
    const mw::PublicKey otherPub = mw::Schnorr::BuildPublicKey(otherKey);
    BOOST_CHECK(!mw::Schnorr::Verify(sig, otherPub, msg.data()));
}

// MWEB: real bulletproof range proofs, backed by secp256k1-zkp. Verifies
// against the matching Pedersen commitment (shared H/G generator convention).
BOOST_AUTO_TEST_CASE(mweb_bulletproof_rangeproof)
{
    const mw::BlindingFactor blind(std::vector<uint8_t>(32, 0x5c));
    const uint64_t value = 1234567;

    const mw::Commitment commit = mw::Pedersen::Commit(value, blind);
    const mw::RangeProof proof = mw::Bulletproof::Prove(value, blind);

    // Proof verifies against its own commitment.
    BOOST_CHECK(mw::Bulletproof::Verify(proof, commit));

    // Proof must NOT verify against a different commitment.
    const mw::Commitment otherCommit = mw::Pedersen::Commit(value + 1, blind);
    BOOST_CHECK(!mw::Bulletproof::Verify(proof, otherCommit));

    // A range proof for value 0 is valid and verifies.
    const mw::Commitment zeroCommit = mw::Pedersen::Commit(0, blind);
    const mw::RangeProof zeroProof = mw::Bulletproof::Prove(0, blind);
    BOOST_CHECK(mw::Bulletproof::Verify(zeroProof, zeroCommit));
}

// MWEB: EC key operations + ECDH, backed by secp256k1-zkp. Underpins stealth
// addresses. Checks the two properties MWEB relies on: key homomorphism and
// ECDH symmetry.
BOOST_AUTO_TEST_CASE(mweb_ec_keys_and_ecdh)
{
    const mw::SecretKey a(std::vector<uint8_t>(32, 0x41));
    const mw::SecretKey b(std::vector<uint8_t>(32, 0x62));

    const mw::PublicKey pubA = mw::Keys::PublicKeyFrom(a);
    const mw::PublicKey pubB = mw::Keys::PublicKeyFrom(b);
    BOOST_CHECK(!pubA.IsNull());
    BOOST_CHECK(pubA != pubB);

    // Homomorphism: pub(a + b) == pub(a) + pub(b).
    const mw::SecretKey sumSec = mw::Keys::AddSecretKeys(a, b);
    const mw::PublicKey sumFromSec = mw::Keys::PublicKeyFrom(sumSec);
    const mw::PublicKey sumOfPubs = mw::Keys::AddPublicKeys(pubA, pubB);
    BOOST_CHECK(sumFromSec == sumOfPubs);

    // ECDH symmetry: ECDH(a, pub(b)) == ECDH(b, pub(a)).
    const mw::SecretKey sharedAB = mw::Keys::ECDH(a, pubB);
    const mw::SecretKey sharedBA = mw::Keys::ECDH(b, pubA);
    BOOST_CHECK(sharedAB == sharedBA);
}

// Builds a fully valid, balanced MWEB transaction, with knobs so each test can
// break exactly one invariant. The transaction is: input of 100 (blind 0),
// one output committing `commitValue` under `outBlind`, a range proof for
// `proofValue`, and a fee-10 kernel whose excess is outBlind*G, signed by
// `signKey`. Kernel offset is 0, so the excess equals the output blind and the
// tx balances when commitValue == 90 (100 == 90 + 10 fee).
// Fixed spend keys for fixtures whose inputs are not real on-chain outputs.
static mw::SecretKey MwebKey(uint8_t b)
{
    return mw::SecretKey(std::vector<uint8_t>(32, b));
}

// The owner (one-time) key of the single input BuildMWEBBody spends, and the
// sender key of its single output. Every input must carry an owner key and every
// output a sender key, so the body's stealth offset is sender - owner.
static mw::SecretKey BodyOwnerKey()
{
    return mw::SecretKey(std::vector<uint8_t>(32, 0x55));
}

static mw::SecretKey BodySenderKey()
{
    return mw::SecretKey(std::vector<uint8_t>(32, 0x66));
}

static mw::BlindingFactor BodyStealthOffset()
{
    return mw::BlindingFactor(mw::Keys::AddSecretKeys(
        BodySenderKey(), mw::Keys::NegateSecretKey(BodyOwnerKey())).vec());
}

static mw::TxBody BuildMWEBBody(uint64_t commitValue, uint64_t proofValue, const mw::SecretKey& signKey)
{
    const mw::BlindingFactor outBlind(std::vector<uint8_t>(32, 0x44));

    const mw::Commitment inCommit = mw::Pedersen::Commit(100, mw::BlindingFactor());
    const mw::PublicKey ownerPubKey = mw::Keys::PublicKeyFrom(BodyOwnerKey());
    const mw::Input unsignedIn(0, mw::Hash(), inCommit,
        mw::PublicKey(), ownerPubKey, mw::Signature());
    mw::Input input(0, mw::Hash(), inCommit,
        mw::PublicKey(), ownerPubKey,
        mw::Schnorr::Sign(BodyOwnerKey(), unsignedIn.GetSignatureMessage().data()));

    auto proof = std::make_shared<mw::RangeProof>(mw::Bulletproof::Prove(proofValue, outBlind));
    const mw::Commitment outCommit = mw::Pedersen::Commit(commitValue, outBlind);
    const mw::PublicKey senderPubKey = mw::Keys::PublicKeyFrom(BodySenderKey());
    const mw::Output unsignedOut(outCommit, senderPubKey, senderPubKey,
        mw::OutputMessage(), proof, mw::Signature());
    mw::Output output(outCommit, senderPubKey, senderPubKey, mw::OutputMessage(), proof,
        mw::Schnorr::Sign(BodySenderKey(), unsignedOut.GetSignatureMessage().data()));

    const uint8_t feat = mw::Kernel::FEE_FEATURE_BIT;
    const mw::Commitment excessCommit = mw::Pedersen::Commit(0, outBlind); // outBlind*G
    const mw::Hash msg = mw::Kernel(feat, 10, 0, 0, excessCommit, mw::Signature()).GetSignatureMessage();
    mw::Kernel kernel(feat, 10, 0, 0, excessCommit, mw::Schnorr::Sign(signKey, msg.data()));

    std::vector<mw::Input> ins;  ins.push_back(input);
    std::vector<mw::Output> outs; outs.push_back(output);
    std::vector<mw::Kernel> kers; kers.push_back(kernel);
    return mw::TxBody(std::move(ins), std::move(outs), std::move(kers));
}

// Kernel offset is 0, matching the excess = output blind convention above.
static mw::Transaction BuildMWEBTx(uint64_t commitValue, uint64_t proofValue, const mw::SecretKey& signKey)
{
    return mw::Transaction(mw::BlindingFactor(), BodyStealthOffset(),
        BuildMWEBBody(commitValue, proofValue, signKey));
}

// The excess key for a balanced tx is the output blind (outBlind above).
static mw::SecretKey CorrectExcessKey()
{
    return mw::SecretKey(std::vector<uint8_t>(32, 0x44));
}

// MWEB: a fully valid balanced transaction passes all consensus crypto checks.
BOOST_AUTO_TEST_CASE(mweb_transaction_valid)
{
    BOOST_CHECK_NO_THROW(BuildMWEBTx(90, 90, CorrectExcessKey()).Validate());
}

// MWEB: an output whose range proof is for a different value than its
// commitment is rejected (commitment still balances, so only the proof is bad).
BOOST_AUTO_TEST_CASE(mweb_transaction_bad_rangeproof)
{
    BOOST_CHECK_THROW(BuildMWEBTx(90, 91, CorrectExcessKey()).Validate(), std::runtime_error);
}

// MWEB: a kernel signed by the wrong key is rejected.
BOOST_AUTO_TEST_CASE(mweb_transaction_bad_kernel_signature)
{
    const mw::SecretKey wrongKey(std::vector<uint8_t>(32, 0x30));
    BOOST_CHECK_THROW(BuildMWEBTx(90, 90, wrongKey).Validate(), std::runtime_error);
}

// MWEB: the anti-inflation core. Committing to 91 (proof and commitment agree,
// signature valid) still violates 100 == outputs + fee, so it must be rejected.
BOOST_AUTO_TEST_CASE(mweb_transaction_balance)
{
    BOOST_CHECK_THROW(BuildMWEBTx(91, 91, CorrectExcessKey()).Validate(), std::runtime_error);
}

// MWEB: Block::Validate applies the same crypto checks as Transaction::Validate
// (they share ValidateBodyCrypto). A balanced block passes; an inflated one is
// rejected at block scope too.
BOOST_AUTO_TEST_CASE(mweb_block_validation)
{
    auto makeBlock = [](uint64_t commitValue, uint64_t proofValue, const mw::SecretKey& key) {
        auto header = std::make_shared<mw::Header>(
            1, mw::Hash(), mw::Hash(), mw::Hash(),
            mw::BlindingFactor(), // kernel offset 0
            BodyStealthOffset(), 0, 0);
        return mw::Block(header, BuildMWEBBody(commitValue, proofValue, key));
    };

    BOOST_CHECK_NO_THROW(makeBlock(90, 90, CorrectExcessKey()).Validate());
    BOOST_CHECK_THROW(makeBlock(91, 91, CorrectExcessKey()).Validate(), std::runtime_error);
}

// MWEB: the Merkle Mountain Range accumulator. Known-answer checks on structure
// (node/peak counts) and roots (folded from the same parent hash), plus
// determinism and sensitivity.
BOOST_AUTO_TEST_CASE(mweb_mmr_root)
{
    auto leaf = [](uint8_t b) { return mw::Hash(std::vector<uint8_t>(32, b)); };
    auto parent = [](const mw::Hash& l, const mw::Hash& r) {
        CHashWriter ss(SER_GETHASH, 0); ss << l << r; return mw::Hash(ss.GetHash());
    };

    // Empty.
    mmr::MMR empty;
    BOOST_CHECK(empty.NumLeaves() == 0);
    BOOST_CHECK(empty.Root().IsNull());

    // 1 leaf -> the leaf is the root; 1 node, 1 peak.
    mmr::MMR m1; m1.Add(leaf(1));
    BOOST_CHECK(m1.NumNodes() == 1 && m1.NumPeaks() == 1);
    BOOST_CHECK(m1.Root() == leaf(1));

    // 2 leaves -> l0,l1,parent = 3 nodes, 1 peak.
    mmr::MMR m2; m2.Add(leaf(1)); m2.Add(leaf(2));
    BOOST_CHECK(m2.NumNodes() == 3 && m2.NumPeaks() == 1);
    BOOST_CHECK(m2.Root() == parent(leaf(1), leaf(2)));

    // 3 leaves -> parent(l0,l1) + l2 = 4 nodes, 2 peaks; root bags them.
    mmr::MMR m3; m3.Add(leaf(1)); m3.Add(leaf(2)); m3.Add(leaf(3));
    BOOST_CHECK(m3.NumNodes() == 4 && m3.NumPeaks() == 2);
    BOOST_CHECK(m3.Root() == parent(parent(leaf(1), leaf(2)), leaf(3)));

    // 4 leaves -> full tree: 7 nodes, 1 peak.
    mmr::MMR m4; for (uint8_t b = 1; b <= 4; b++) m4.Add(leaf(b));
    BOOST_CHECK(m4.NumNodes() == 7 && m4.NumPeaks() == 1);
    BOOST_CHECK(m4.Root() == parent(parent(leaf(1), leaf(2)), parent(leaf(3), leaf(4))));

    // Determinism and sensitivity.
    mmr::MMR a, b;
    for (uint8_t i = 1; i <= 5; i++) { a.Add(leaf(i)); b.Add(leaf(i)); }
    BOOST_CHECK(a.Root() == b.Root());
    mmr::MMR c; for (uint8_t i = 1; i <= 5; i++) c.Add(leaf(i == 3 ? 99 : i));
    BOOST_CHECK(c.Root() != a.Root());
}

// MWEB: MMR inclusion proofs. Every leaf proves against the root; a wrong leaf,
// a wrong root, or a tampered proof must all fail.
BOOST_AUTO_TEST_CASE(mweb_mmr_membership_proof)
{
    auto leaf = [](uint8_t b) { return mw::Hash(std::vector<uint8_t>(32, b)); };

    mmr::MMR m;
    std::vector<mw::Hash> leaves;
    for (uint8_t i = 1; i <= 5; i++) { leaves.push_back(leaf(i)); m.Add(leaf(i)); }
    const mw::Hash root = m.Root();

    for (uint64_t i = 0; i < 5; i++) {
        mmr::MMR::Proof proof = m.ProveLeaf(i);
        BOOST_CHECK(mmr::MMR::Verify(leaves[i], proof, root));          // genuine inclusion
        BOOST_CHECK(!mmr::MMR::Verify(leaf(200), proof, root));         // wrong leaf
        BOOST_CHECK(!mmr::MMR::Verify(leaves[i], proof, leaf(123)));    // wrong root
    }

    // A tampered sibling in the path breaks verification.
    mmr::MMR::Proof tampered = m.ProveLeaf(2);
    BOOST_REQUIRE(!tampered.path.empty());
    tampered.path[0] = leaf(250);
    BOOST_CHECK(!mmr::MMR::Verify(leaves[2], tampered, root));
}

// MWEB: the leafset bitmap (spent-output tracking -> leafsetRoot).
BOOST_AUTO_TEST_CASE(mweb_leafset)
{
    mmr::Leafset ls;
    for (uint64_t i : {0u, 1u, 2u, 3u, 4u, 20u}) ls.Add(i);
    BOOST_CHECK(ls.Size() == 6);
    BOOST_CHECK(ls.Contains(2) && ls.Contains(20));
    BOOST_CHECK(!ls.Contains(5));

    const mw::Hash fullRoot = ls.Root();

    // Spending clears the bit and changes the root.
    ls.Spend(2);
    BOOST_CHECK(!ls.Contains(2));
    BOOST_CHECK(ls.Size() == 5);
    BOOST_CHECK(ls.Root() != fullRoot);

    // Re-adding restores the exact prior set and root.
    ls.Add(2);
    BOOST_CHECK(ls.Root() == fullRoot);

    // Root depends only on the set of unspent leaves, not insertion order or
    // capacity: build the same set differently and via a larger initial index.
    mmr::Leafset other;
    other.Add(20); // forces a larger backing buffer first
    for (uint64_t i : {4u, 3u, 2u, 1u, 0u}) other.Add(i);
    BOOST_CHECK(other.Root() == fullRoot);

    // An empty leafset has a stable, distinct root.
    mmr::Leafset empty;
    BOOST_CHECK(empty.Size() == 0);
    BOOST_CHECK(empty.Root() != fullRoot);
    BOOST_CHECK(empty.Root() == mmr::Leafset().Root());
}

// MWEB: the accumulated chain state (output MMR + kernel MMR + leafset). Covers
// accumulation, proof against the running output root, and the defining spend
// property: the output MMR is permanent, only the leafset changes.
BOOST_AUTO_TEST_CASE(mweb_state_accumulator)
{
    auto oh = [](uint8_t b) { return mw::Hash(std::vector<uint8_t>(32, b)); };
    auto kh = [](uint8_t b) { return mw::Hash(std::vector<uint8_t>(32, 0x80 | b)); };

    mw::MWEBState state;
    std::vector<uint64_t> leaves;
    for (uint8_t i = 1; i <= 5; i++) leaves.push_back(state.AddOutput(oh(i)).Get());
    state.AddKernel(kh(1));
    state.AddKernel(kh(2));

    BOOST_CHECK(state.NumOutputs() == 5);
    BOOST_CHECK(state.NumKernels() == 2);
    BOOST_CHECK(state.NumUnspent() == 5);
    BOOST_CHECK(!state.OutputRoot().IsNull());
    BOOST_CHECK(!state.KernelRoot().IsNull());
    BOOST_CHECK(state.OutputRoot() != state.KernelRoot());

    // An early output proves against the accumulated output MMR root.
    BOOST_CHECK(mmr::MMR::Verify(oh(2), state.ProveOutput(leaves[1]), state.OutputRoot()));

    // Spend: output root is unchanged (append-only MMR), leafset root changes,
    // and the spent output is still provably in the MMR.
    const mw::Hash beforeOutRoot = state.OutputRoot();
    const mw::Hash beforeLeafRoot = state.LeafsetRoot();
    state.SpendOutput(leaves[2]);
    BOOST_CHECK(!state.IsUnspent(leaves[2]));
    BOOST_CHECK(state.NumUnspent() == 4);
    BOOST_CHECK(state.OutputRoot() == beforeOutRoot);
    BOOST_CHECK(state.LeafsetRoot() != beforeLeafRoot);
    BOOST_CHECK(mmr::MMR::Verify(oh(3), state.ProveOutput(leaves[2]), state.OutputRoot()));
}

// MWEB: driving the state from a real block and matching its header roots -- the
// stateful connect-path logic that verifies a block's outputRoot/kernelRoot/
// leafsetRoot.
BOOST_AUTO_TEST_CASE(mweb_state_apply_block)
{
    auto mkOutput = [](uint8_t v) {
        const mw::BlindingFactor b(std::vector<uint8_t>(32, v));
        auto proof = std::make_shared<mw::RangeProof>(mw::Bulletproof::Prove(v, b));
        return mw::Output(mw::Pedersen::Commit(v, b), mw::PublicKey(), mw::PublicKey(),
                          mw::OutputMessage(), proof, mw::Signature());
    };
    const mw::Output o1 = mkOutput(10);
    const mw::Output o2 = mkOutput(20);

    auto makeBody = [&]() {
        std::vector<mw::Input> ins;
        std::vector<mw::Output> outs; outs.push_back(o1); outs.push_back(o2);
        std::vector<mw::Kernel> kers; kers.emplace_back();
        return mw::TxBody(std::move(ins), std::move(outs), std::move(kers));
    };
    auto dummyHeader = []() {
        return std::make_shared<mw::Header>(1, mw::Hash(), mw::Hash(), mw::Hash(),
            mw::BlindingFactor(), mw::BlindingFactor(), 0, 0);
    };

    // Compute the correct roots by applying the body to a scratch state.
    mw::MWEBState scratch;
    BOOST_CHECK(scratch.ApplyBlock(mw::Block(dummyHeader(), makeBody())));

    // Build the real header committing to those roots, and the block.
    auto header = std::make_shared<mw::Header>(1,
        scratch.OutputRoot(), scratch.KernelRoot(), scratch.LeafsetRoot(),
        mw::BlindingFactor(), mw::BlindingFactor(),
        scratch.NumOutputs(), scratch.NumKernels());
    const mw::Block block(header, makeBody());

    // A fresh state that applies the block matches the header it commits to.
    mw::MWEBState state;
    BOOST_CHECK(state.ApplyBlock(block));
    BOOST_CHECK(state.MatchesHeader(*block.GetHeader()));

    // A header with a wrong output root must not match.
    const mw::Header badHeader(1, mw::Hash(std::vector<uint8_t>(32, 0xEE)),
        scratch.KernelRoot(), scratch.LeafsetRoot(),
        mw::BlindingFactor(), mw::BlindingFactor(),
        scratch.NumOutputs(), scratch.NumKernels());
    BOOST_CHECK(!state.MatchesHeader(badHeader));

    // Spending an output by its ID clears it; an unknown ID is rejected.
    const mw::Hash leafBefore = state.LeafsetRoot();
    BOOST_CHECK(state.SpendByOutputID(o1.GetOutputID()));
    BOOST_CHECK(state.LeafsetRoot() != leafBefore);
    BOOST_CHECK(!state.SpendByOutputID(mw::Hash(std::vector<uint8_t>(32, 0x99))));
}

// MWEB: rewinding the accumulators. An MMR/leafset rewound to N leaves must be
// byte-for-byte the state an independent instance reaches by adding exactly N
// leaves -- this is what makes a block disconnect exact. Covers every shape
// across the binary-counter boundaries (1..8 peaks reshaping).
BOOST_AUTO_TEST_CASE(mweb_mmr_leafset_rewind)
{
    auto leaf = [](uint8_t b) { return mw::Hash(std::vector<uint8_t>(32, b)); };

    // For each target count, a full MMR rewound to it matches one built to it.
    for (uint8_t target = 0; target <= 8; target++) {
        mmr::MMR full;
        for (uint8_t i = 1; i <= 8; i++) full.Add(leaf(i));
        full.Rewind(target);

        mmr::MMR ref;
        for (uint8_t i = 1; i <= target; i++) ref.Add(leaf(i));

        BOOST_CHECK(full.NumLeaves() == ref.NumLeaves());
        BOOST_CHECK(full.NumNodes() == ref.NumNodes());
        BOOST_CHECK(full.NumPeaks() == ref.NumPeaks());
        BOOST_CHECK(full.Root() == ref.Root());
    }

    // A rewound MMR keeps growing correctly (peaks were rebuilt, not just sliced).
    mmr::MMR grow; for (uint8_t i = 1; i <= 6; i++) grow.Add(leaf(i));
    grow.Rewind(3);
    for (uint8_t i = 4; i <= 6; i++) grow.Add(leaf(i));
    mmr::MMR plain; for (uint8_t i = 1; i <= 6; i++) plain.Add(leaf(i));
    BOOST_CHECK(grow.Root() == plain.Root());

    // Leafset rewind drops the high leaves and trims capacity so the root matches
    // an instance that only ever held the low leaves.
    mmr::Leafset ls; for (uint64_t i = 0; i < 12; i++) ls.Add(i);
    ls.Rewind(5);
    mmr::Leafset ref5; for (uint64_t i = 0; i < 5; i++) ref5.Add(i);
    BOOST_CHECK(ls.Size() == 5);
    BOOST_CHECK(!ls.Contains(5) && ls.Contains(4));
    BOOST_CHECK(ls.Root() == ref5.Root());
}

// MWEB: block disconnect via UndoBlock. Connecting a block then undoing it must
// restore the exact prior accumulator state -- including re-marking as unspent
// the earlier-block outputs the undone block had spent.
BOOST_AUTO_TEST_CASE(mweb_state_undo_block)
{
    auto oh = [](uint8_t b) { return mw::Hash(std::vector<uint8_t>(32, b)); };
    auto kh = [](uint8_t b) { return mw::Hash(std::vector<uint8_t>(32, 0x80 | b)); };

    mw::MWEBState state;
    // Block 1: three outputs, one kernel.
    state.AddOutput(oh(1));
    state.AddOutput(oh(2));
    state.AddOutput(oh(3));
    state.AddKernel(kh(1));

    const uint64_t numOutAfter1 = state.NumOutputs();
    const uint64_t numKerAfter1 = state.NumKernels();
    const mw::Hash outRoot1 = state.OutputRoot();
    const mw::Hash kerRoot1 = state.KernelRoot();
    const mw::Hash leafRoot1 = state.LeafsetRoot();

    // Block 2: adds two outputs and a kernel, and spends output oh(2) from block 1.
    state.AddOutput(oh(4));
    state.AddOutput(oh(5));
    state.AddKernel(kh(2));
    BOOST_CHECK(state.SpendByOutputID(oh(2)));

    // Sanity: block 2 really changed every root and the spent bit.
    BOOST_CHECK(state.NumOutputs() == numOutAfter1 + 2);
    BOOST_CHECK(state.OutputRoot() != outRoot1);
    BOOST_CHECK(state.KernelRoot() != kerRoot1);
    BOOST_CHECK(state.LeafsetRoot() != leafRoot1);

    // Undo block 2: rewind to block-1 counts, drop oh(4)/oh(5), re-mark oh(2) unspent.
    const std::vector<mw::Hash> added2 = {oh(4), oh(5)};
    const std::vector<mw::Hash> spent2 = {oh(2)};
    BOOST_CHECK(state.UndoBlock(numOutAfter1, numKerAfter1, added2, spent2));

    // Every root and count is back to exactly the post-block-1 state.
    BOOST_CHECK(state.NumOutputs() == numOutAfter1);
    BOOST_CHECK(state.NumKernels() == numKerAfter1);
    BOOST_CHECK(state.OutputRoot() == outRoot1);
    BOOST_CHECK(state.KernelRoot() == kerRoot1);
    BOOST_CHECK(state.LeafsetRoot() == leafRoot1);
    BOOST_CHECK(state.NumUnspent() == 3);
    BOOST_CHECK(state.IsUnspent(0) && state.IsUnspent(1) && state.IsUnspent(2));
}

// MWEB: the wallet builds transactions that the consensus validator accepts --
// the build -> validate loop. Balanced values pass; unbalanced values are
// caught by Validate.
BOOST_AUTO_TEST_CASE(mweb_txbuilder_build_and_validate)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // 1 input 100 -> 1 output 90 + fee 10, with a non-zero offset.
    const std::vector<mw::wallet::Coin> ins  = {{100, blind(0x11), mw::Hash(), MwebKey(0x51)}};
    const std::vector<mw::wallet::Coin> outs = {{90, blind(0x22)}};
    BOOST_CHECK_NO_THROW(mw::wallet::TxBuilder::Build(ins, outs, 10, blind(0x33)).Validate());

    // 2 inputs -> 2 outputs, balanced: 30 + 70 == 40 + 50 + 10 fee.
    const std::vector<mw::wallet::Coin> ins2  = {{30, blind(0x41), mw::Hash(), MwebKey(0x52)},
                                                 {70, blind(0x42), mw::Hash(), MwebKey(0x53)}};
    const std::vector<mw::wallet::Coin> outs2 = {{40, blind(0x43)}, {50, blind(0x44)}};
    BOOST_CHECK_NO_THROW(mw::wallet::TxBuilder::Build(ins2, outs2, 10, blind(0x45)).Validate());

    // Unbalanced values (100 != 95 + 10) still produce valid proofs and a valid
    // signature, but must be rejected by the balance check.
    const std::vector<mw::wallet::Coin> badOut = {{95, blind(0x22)}};
    BOOST_CHECK_THROW(mw::wallet::TxBuilder::Build(ins, badOut, 10, blind(0x33)).Validate(),
                      std::runtime_error);
}

// MWEB: peg-in. Value enters MWEB from the canonical chain via the kernel's
// pegin amount and becomes a new MWEB output (no MWEB inputs).
BOOST_AUTO_TEST_CASE(mweb_txbuilder_pegin)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };
    const std::vector<mw::wallet::Coin> noInputs;
    const std::vector<mw::wallet::Coin> outs = {{90, blind(0x61)}};

    // pegin 100 == output 90 + fee 10 -> balances.
    BOOST_CHECK_NO_THROW(mw::wallet::TxBuilder::Build(noInputs, outs, 10, 100, blind(0x62)).Validate());

    // A pegin that doesn't cover output + fee (99 != 90 + 10) is rejected.
    BOOST_CHECK_THROW(mw::wallet::TxBuilder::Build(noInputs, outs, 10, 99, blind(0x62)).Validate(),
                      std::runtime_error);
}

// MWEB: peg-out. Value leaves MWEB to the canonical chain via the kernel's
// pegout, spending an MWEB input with no MWEB outputs.
BOOST_AUTO_TEST_CASE(mweb_txbuilder_pegout)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };
    const std::vector<mw::wallet::Coin> ins = {{100, blind(0x71), mw::Hash(), MwebKey(0x54)}};
    const std::vector<mw::wallet::Coin> noOutputs;

    CScript script; script << OP_TRUE; // dummy canonical destination

    // input 100 == fee 10 + pegout 90 -> balances.
    std::vector<mw::PegOutCoin> pegouts = { mw::PegOutCoin(90, script) };
    BOOST_CHECK_NO_THROW(
        mw::wallet::TxBuilder::Build(ins, noOutputs, 10, 0, pegouts, blind(0x72)).Validate());

    // A pegout that doesn't match the input minus fee (89 != 100 - 10) is rejected.
    std::vector<mw::PegOutCoin> badPegouts = { mw::PegOutCoin(89, script) };
    BOOST_CHECK_THROW(
        mw::wallet::TxBuilder::Build(ins, noOutputs, 10, 0, badPegouts, blind(0x72)).Validate(),
        std::runtime_error);
}

// MWEB: stealth (one-sided) payments. A sender pays a published address with no
// recipient interaction; the recipient detects the output and recovers the
// blind and one-time spend key, while a stranger cannot.
BOOST_AUTO_TEST_CASE(mweb_stealth_payment)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };

    // Recipient publishes (scanPub, spendPub).
    const mw::SecretKey scanKey = sk(0x11), spendKey = sk(0x22);
    const mw::wallet::StealthAddress addr{
        mw::Keys::PublicKeyFrom(scanKey), mw::Keys::PublicKeyFrom(spendKey) };

    // Sender pays 500 using an ephemeral key, without contacting the recipient.
    const mw::wallet::StealthResult sent = mw::wallet::Stealth::Send(addr, 500, sk(0x33));

    // Recipient detects it; a different recipient does not.
    BOOST_CHECK(mw::wallet::Stealth::IsMine(sent.output, scanKey, mw::Keys::PublicKeyFrom(spendKey)));
    BOOST_CHECK(!mw::wallet::Stealth::IsMine(sent.output, sk(0x44), mw::Keys::PublicKeyFrom(sk(0x55))));

    // Recipient recovers the blind and can rebuild the exact commitment.
    const mw::BlindingFactor recovered = mw::wallet::Stealth::RecoverBlind(sent.output, scanKey);
    BOOST_CHECK(recovered == sent.blind);
    BOOST_CHECK(mw::Pedersen::Commit(500, recovered) == sent.output.GetCommitment());

    // Recipient also recovers the value from the output alone (masked in the message).
    BOOST_CHECK_EQUAL(mw::wallet::Stealth::RecoverValue(sent.output, scanKey), 500u);

    // Recipient holds the one-time private key that can spend the output.
    const mw::SecretKey spend = mw::wallet::Stealth::RecoverSpendKey(sent.output, scanKey, spendKey);
    BOOST_CHECK(mw::Keys::PublicKeyFrom(spend) == sent.output.GetReceiverPubKey());
}

// MWEB: a stealth output is a switch commitment. Its blind is x + SHA256(xG+vH || xJ) with
// x from the shared secret, which the receiver derives too. The three vectors are from a
// separate implementation of that formula.
BOOST_AUTO_TEST_CASE(mweb_stealth_output_is_a_switch_commitment)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](const std::string& hex) { return mw::BlindingFactor(ParseHex(hex)); };

    BOOST_CHECK(mw::Pedersen::BlindSwitch(blind(std::string(64, '1')), 1234) ==
                blind("444c6c1453cd40fea5f4810960be5c301eeb2376c2b521020f6f22e7ff5dfcc5"));
    BOOST_CHECK(mw::Pedersen::BlindSwitch(blind(std::string(64, '2')), 100000000) ==
                blind("0ff8a33180a91d314dea4fc1e148be79c4cde5d7178ee06ef3c8534d80eb47c3"));
    BOOST_CHECK(mw::Pedersen::BlindSwitch(blind(std::string(63, '0') + "1"), 0) ==
                blind("da4ae30c2e534b4307c4813a5cb2bc39c3134e9ec3b4d89f0a54972c17fdabd1"));
    // the largest amount, a commitment that serializes with 09 and an xJ with 03: 5G + H and
    // 2G + (2^64 - 1)H, from the same separate implementation
    BOOST_CHECK(mw::Pedersen::BlindSwitch(blind(std::string(63, '0') + "5"), 1) ==
                blind("0fb0b308ec32e4d3ba20901540cd9341f8b5a242bf15376c2e3c2506d1997046"));
    BOOST_CHECK(mw::Pedersen::BlindSwitch(blind(std::string(63, '0') + "2"), std::numeric_limits<uint64_t>::max()) ==
                blind("542a4b39de33ff77f83cead60531f9a2c20c9dfc8a59404ea581818ea8315303"));

    const mw::SecretKey scanKey = sk(0x11), spendKey = sk(0x22), ephemeral = sk(0x33);
    const mw::wallet::StealthAddress addr{
        mw::Keys::PublicKeyFrom(scanKey), mw::Keys::PublicKeyFrom(spendKey) };
    const mw::wallet::StealthResult sent = mw::wallet::Stealth::Send(addr, 500, ephemeral);

    // the blind before the switch, which both sides derive from the shared secret
    const mw::BlindingFactor raw = mw::wallet::Stealth::ToBlind(mw::Keys::ECDH(ephemeral, addr.scan));
    BOOST_CHECK(raw == mw::wallet::Stealth::ToBlind(mw::Keys::ECDH(scanKey, sent.output.GetSenderPubKey())));
    BOOST_CHECK(sent.blind == mw::Pedersen::BlindSwitch(raw, 500));
    BOOST_CHECK(sent.blind != mw::Pedersen::BlindSwitch(raw, 501));
    BOOST_CHECK(mw::Pedersen::Commit(500, sent.blind) == sent.output.GetCommitment());
    BOOST_CHECK(mw::Pedersen::Commit(500, raw) != sent.output.GetCommitment());
    BOOST_CHECK(mw::wallet::Stealth::RecoverBlind(sent.output, scanKey) == sent.blind);
}

// MWEB: what opens an output does not show whose it is. The blind before the switch is what an
// owner shows with the amount to open a switch commitment. Were it the shared secret, whoever
// saw an opening could derive the key tweak and take it from the output's key, which leaves
// the public spend key of the address: the same key for every output that address is paid.
BOOST_AUTO_TEST_CASE(mweb_opening_an_output_does_not_show_whose_it_is)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    const mw::SecretKey scanKey = sk(0x11), spendKey = sk(0x22);
    const mw::PublicKey spendPub = mw::Keys::PublicKeyFrom(spendKey);
    const mw::wallet::StealthAddress addr{ mw::Keys::PublicKeyFrom(scanKey), spendPub };

    // the tweak as the wallet derives it from a secret, and the key an output would have
    // were that secret the one its tweak came from
    auto key_under = [&](const std::vector<uint8_t>& secret) {
        CHashWriter ss(SER_GETHASH, 0);
        ss.write(reinterpret_cast<const char*>(secret.data()), secret.size());
        ss << static_cast<uint8_t>('T');
        const uint256 h = ss.GetHash();
        return mw::Keys::AddPublicKeys(spendPub, mw::Keys::PublicKeyFrom(mw::SecretKey(std::vector<uint8_t>(h.begin(), h.end()))));
    };

    for (uint8_t e : {0x33, 0x34, 0x35}) {
        const uint64_t value = 700 + e;
        const mw::wallet::StealthResult sent = mw::wallet::Stealth::Send(addr, value, sk(e));
        const mw::SecretKey shared = mw::Keys::ECDH(scanKey, sent.output.GetSenderPubKey());
        const mw::BlindingFactor opening = mw::wallet::Stealth::ToBlind(shared);

        // the amount with the opening opens the commitment
        BOOST_CHECK(mw::Pedersen::Commit(value, mw::Pedersen::BlindSwitch(opening, value)) == sent.output.GetCommitment());
        // the shared secret gives the output's key from the address's, which is how the
        // owner finds the output
        BOOST_CHECK(key_under(shared.vec()) == sent.output.GetReceiverPubKey());
        // and the opening does not
        BOOST_CHECK(opening.vec() != shared.vec());
        BOOST_CHECK(key_under(opening.vec()) != sent.output.GetReceiverPubKey());
    }
}

// MWEB: the amount in an output's message is the sender's word. The sender signs the message
// and consensus compares it with nothing, so an output can commit to 5 and say 5,000,000,000,000.
// The receiver opens the commitment before it counts the output as a coin.
BOOST_AUTO_TEST_CASE(mweb_a_coin_is_an_output_whose_commitment_opens)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    const mw::SecretKey scanKey = sk(0x11), spendKey = sk(0x22), ephemeral = sk(0x33);
    const mw::PublicKey spendPub = mw::Keys::PublicKeyFrom(spendKey);
    const mw::wallet::StealthAddress addr{ mw::Keys::PublicKeyFrom(scanKey), spendPub };

    // two outputs from one ephemeral key have one shared secret, so one key and one mask
    const uint64_t held = 5, said = 5000000000000ULL;
    const mw::wallet::StealthResult honest = mw::wallet::Stealth::Send(addr, held, ephemeral);
    const mw::wallet::StealthResult other = mw::wallet::Stealth::Send(addr, said, ephemeral);
    BOOST_REQUIRE(honest.output.GetReceiverPubKey() == other.output.GetReceiverPubKey());

    // the commitment and range proof of the first under the message of the second, signed
    // by the sender as every output is
    const mw::Output unsigned_out(honest.output.GetCommitment(), honest.output.GetSenderPubKey(),
                                  honest.output.GetReceiverPubKey(), other.output.GetOutputMessage(),
                                  honest.output.GetRangeProof(), mw::Signature());
    const mw::Output lying(honest.output.GetCommitment(), honest.output.GetSenderPubKey(),
                           honest.output.GetReceiverPubKey(), other.output.GetOutputMessage(),
                           honest.output.GetRangeProof(),
                           mw::Schnorr::Sign(ephemeral, unsigned_out.GetSignatureMessage().data()));

    // what consensus checks of an output holds: the sender's signature and the range proof
    BOOST_CHECK(mw::Schnorr::Verify(lying.GetSignature(), lying.GetSenderPubKey(), lying.GetSignatureMessage().data()));
    BOOST_CHECK(mw::Bulletproof::Verify(*lying.GetRangeProof(), lying.GetCommitment()));

    // it is addressed to the wallet and its message says the larger amount
    BOOST_CHECK(mw::wallet::Stealth::IsMine(lying, scanKey, spendPub));
    BOOST_CHECK_EQUAL(mw::wallet::Stealth::RecoverValue(lying, scanKey), said);

    // and it does not open, where the honest one does
    uint64_t value = 0;
    mw::BlindingFactor blind;
    BOOST_CHECK(!mw::wallet::Stealth::Open(lying, scanKey, value, blind));
    BOOST_CHECK(mw::wallet::Stealth::Open(honest.output, scanKey, value, blind));
    BOOST_CHECK_EQUAL(value, held);
    BOOST_CHECK(blind == honest.blind);
}

// MWEB: the full wallet lifecycle -- a coin received via a stealth payment can
// be recovered and re-spent in a valid transaction.
BOOST_AUTO_TEST_CASE(mweb_stealth_receive_and_spend)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // Recipient receives a 500-value stealth payment.
    const mw::SecretKey scanKey = sk(0x11), spendKey = sk(0x22);
    const mw::wallet::StealthAddress addr{
        mw::Keys::PublicKeyFrom(scanKey), mw::Keys::PublicKeyFrom(spendKey) };
    const uint64_t received = 500;
    const mw::wallet::StealthResult sent = mw::wallet::Stealth::Send(addr, received, sk(0x33));

    // It's theirs; recover BOTH the value and the blind from the output by
    // scanning alone -- nothing is known out of band.
    BOOST_REQUIRE(mw::wallet::Stealth::IsMine(sent.output, scanKey, mw::Keys::PublicKeyFrom(spendKey)));
    const uint64_t value = mw::wallet::Stealth::RecoverValue(sent.output, scanKey);
    const mw::BlindingFactor recovered = mw::wallet::Stealth::RecoverBlind(sent.output, scanKey);
    BOOST_CHECK_EQUAL(value, received);

    // Spend the scanned coin: recover the one-time key as well and sign the input
    // with it, so the spend proves ownership -- not merely knowledge of the value.
    const mw::SecretKey oneTimeKey = mw::wallet::Stealth::RecoverSpendKey(sent.output, scanKey, spendKey);
    const std::vector<mw::wallet::Coin> ins  = {{value, recovered, sent.output.GetOutputID(), oneTimeKey}};
    const std::vector<mw::wallet::Coin> outs = {{value - 10, blind(0x99)}}; // 500 = 490 + 10 fee
    BOOST_CHECK_NO_THROW(mw::wallet::TxBuilder::Build(ins, outs, 10, blind(0xAB)).Validate());
}

// MWEB owner signatures: a spend must be signed by the one-time key of the output
// it consumes. The one-time key's public key is the output's receiver key, so the
// TxBuilder-signed input verifies; a signature by any other key is rejected.
BOOST_AUTO_TEST_CASE(mweb_input_owner_signature)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    const mw::SecretKey scanKey = sk(0x11), spendKey = sk(0x22);
    const mw::wallet::StealthAddress addr{
        mw::Keys::PublicKeyFrom(scanKey), mw::Keys::PublicKeyFrom(spendKey) };
    const uint64_t value = 500;
    const mw::wallet::StealthResult sent = mw::wallet::Stealth::Send(addr, value, sk(0x33));
    const mw::BlindingFactor recovered = mw::wallet::Stealth::RecoverBlind(sent.output, scanKey);
    const mw::SecretKey oneTimeKey = mw::wallet::Stealth::RecoverSpendKey(sent.output, scanKey, spendKey);

    // Correctly signed spend validates, and the input's owner key is the output's
    // receiver (one-time) key.
    const mw::wallet::Coin in{value, recovered, sent.output.GetOutputID(), oneTimeKey};
    const mw::Transaction tx =
        mw::wallet::TxBuilder::Build({in}, {{value - 10, blind(0x99)}}, 10, blind(0xAB));
    BOOST_CHECK_NO_THROW(tx.Validate());
    BOOST_CHECK(tx.GetInputs()[0].GetOutputPubKey() == sent.output.GetReceiverPubKey());

    // Replace the input's signature with one produced by a different key. The
    // balance and kernel are untouched (they do not depend on the owner sig), so
    // only the owner-signature check can catch it -- and it must.
    const mw::Input& orig = tx.GetInputs()[0];
    const mw::Input tampered(
        orig.GetFeatures(), orig.GetOutputID(), orig.GetCommitment(),
        orig.GetInputPubKey(), orig.GetOutputPubKey(),
        mw::Schnorr::Sign(sk(0x77), orig.GetSignatureMessage().data()));
    std::vector<mw::Input> vin = {tampered};
    std::vector<mw::Output> vout = tx.GetOutputs();
    std::vector<mw::Kernel> vker = tx.GetKernels();
    const mw::Transaction badTx(tx.GetKernelOffset(), tx.GetStealthOffset(),
        mw::TxBody(std::move(vin), std::move(vout), std::move(vker)));
    BOOST_CHECK_THROW(badTx.Validate(), std::runtime_error);
}

// MWEB stealth (owner-key) balance: a stealth output's sender key ties to the
// transaction's stealth offset, so Sum(output sender keys) - Sum(input owner
// keys) == stealthOffset*G. A peg-in with one stealth output balances only when
// the offset equals the output's ephemeral key; a wrong offset is rejected.
BOOST_AUTO_TEST_CASE(mweb_stealth_offset_balance)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // Peg in 100 as one stealth output. Sender key = ephemeral*G; with no inputs
    // the stealth offset must be the ephemeral for R - ephemeral*G to cancel.
    const mw::SecretKey ephemeral = sk(0x33);
    const mw::wallet::StealthAddress addr{
        mw::Keys::PublicKeyFrom(sk(0x11)), mw::Keys::PublicKeyFrom(sk(0x22)) };
    const uint64_t value = 100;
    const mw::wallet::StealthResult sr = mw::wallet::Stealth::Send(addr, value, ephemeral);

    // Build the kernel/body with a plain output, then swap in the stealth output.
    // The blind is pinned rather than drawn, so the balancing offset below is
    // computable: every kernel carries a stealth excess and the offset absorbs it.
    const mw::SecretKey kernelBlind = sk(0x66);
    const mw::Transaction plain = mw::wallet::TxBuilder::Build(
        {}, {{value, sr.blind}}, /*fee=*/0, /*pegin=*/value,
        std::vector<mw::PegOutCoin>{}, blind(0x44), kernelBlind);

    auto assemble = [&](const mw::BlindingFactor& stealthOffset) {
        std::vector<mw::Input>  vin  = plain.GetInputs();
        std::vector<mw::Output> vout = { sr.output };
        std::vector<mw::Kernel> vker = plain.GetKernels();
        return mw::Transaction(plain.GetKernelOffset(), stealthOffset,
            mw::TxBody(std::move(vin), std::move(vout), std::move(vker)));
    };

    // Correct offset is now the ephemeral less the kernel's stealth blind,
    // since the excess sits on the far side of the balance.
    const mw::SecretKey expected =
        mw::Keys::AddSecretKeys(ephemeral, mw::Keys::NegateSecretKey(kernelBlind));
    BOOST_CHECK_NO_THROW(assemble(mw::BlindingFactor(expected.vec())).Validate());
    // The bare ephemeral no longer balances, which is the leak that is closed.
    BOOST_CHECK_THROW(assemble(mw::BlindingFactor(ephemeral.vec())).Validate(),
                      std::runtime_error);
    BOOST_CHECK_THROW(assemble(blind(0x55)).Validate(), std::runtime_error);
}

// Every bounded reader must consume exactly what the writer produced. Reading
// an element twice still parses and still passes a value check, but leaves the
// stream short, and undo data is checksummed across the parse: a node that got
// this wrong wrote good undo data and then refused to restart, reporting a
// corrupted block database. Asserts the stream is empty afterwards, which is
// the part a value comparison misses.
template <typename T>
static void CheckRoundTripConsumesAll(const char* what)
{
    T original;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << original;
    const size_t written = ss.size();
    T back;
    ss >> back;
    BOOST_CHECK_MESSAGE(ss.empty(),
        std::string(what) + " left " + std::to_string(ss.size()) +
        " of " + std::to_string(written) + " bytes unread");
}

BOOST_AUTO_TEST_CASE(mweb_deserializers_consume_exactly_what_was_written)
{
    // Undo data is the case that bit: two vectors back to back, so a reader that
    // consumes one twice eats into the next.
    CheckRoundTripConsumesAll<mw::BlockUndo>("BlockUndo");
    CheckRoundTripConsumesAll<mw::TxBody>("TxBody");
    CheckRoundTripConsumesAll<mw::RangeProof>("RangeProof");
}

// A count read off the wire must not size a container before the elements
// behind it are read. ReadCompactSize permits 33554432, so a 78-byte message
// claiming that many outputs asked for 9.5 GiB and terminated the node. The
// stream here carries a huge count and no elements: it must throw on the short
// read rather than allocate.
BOOST_AUTO_TEST_CASE(mweb_wire_counts_do_not_size_allocations)
{
    auto claim = [](uint64_t count) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        WriteCompactSize(ss, count);   // ... and then nothing
        return ss;
    };

    // One element short of the claim is still a short read, so these throw
    // without ever reserving what the count asked for.
    for (uint64_t count : {uint64_t(1000000), uint64_t(33554432)}) {
        CDataStream a = claim(count);
        mw::TxBody body;
        BOOST_CHECK_THROW(a >> body, std::ios_base::failure);

        CDataStream b = claim(count);
        mw::RangeProof proof;
        BOOST_CHECK_THROW(b >> proof, std::ios_base::failure);
    }

    // A truthful small body still round-trips, so the bound did not break reads.
    mw::TxBody empty;
    CDataStream ok(SER_NETWORK, PROTOCOL_VERSION);
    ok << empty;
    mw::TxBody back;
    BOOST_CHECK_NO_THROW(ok >> back);
    BOOST_CHECK_EQUAL(back.GetInputs().size(), 0u);
}

// The input key aggregate K_agg = K_i + H(K_i||K_o)*K_o needs the coefficient
// for the same reason the kernel one does. Signing the unweighted sum is what a
// spender could do having chosen K_i = K - K_o without knowing k_o, so that
// signature must not verify.
BOOST_AUTO_TEST_CASE(mweb_input_key_aggregation_requires_weighting)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    const mw::SecretKey spendKey = sk(0x71);
    mw::wallet::Coin in{}; in.value = 100; in.blind = blind(0x11); in.spendKey = spendKey;
    const mw::Transaction tx = mw::wallet::TxBuilder::Build(
        {in}, {{100, blind(0x12)}}, /*fee=*/0, blind(0x44));

    BOOST_REQUIRE_EQUAL(tx.GetInputs().size(), 1u);
    const mw::Input& good = tx.GetInputs()[0];

    // The wallet sets the bit, so the aggregate is the key in use.
    BOOST_CHECK(good.HasStealthKey());
    BOOST_CHECK(good.HasCanonicalStealthKeyFeature());
    BOOST_CHECK(good.IsStandard());
    BOOST_CHECK(mw::InputVerificationKey(good) != good.GetOutputPubKey());
    BOOST_CHECK_NO_THROW(tx.Validate());

    const mw::SecretKey inputKey = mw::wallet::TxBuilder::InputStealthKeyFor(in);
    BOOST_REQUIRE(mw::Keys::PublicKeyFrom(inputKey) == good.GetInputPubKey());

    auto resign = [&](const mw::SecretKey& key) {
        const mw::Input u(good.GetFeatures(), good.GetOutputID(), good.GetCommitment(),
                          good.GetInputPubKey(), good.GetOutputPubKey(), mw::Signature());
        return mw::Input(good.GetFeatures(), good.GetOutputID(), good.GetCommitment(),
                         good.GetInputPubKey(), good.GetOutputPubKey(),
                         mw::Schnorr::Sign(key, u.GetSignatureMessage().data()));
    };
    auto withInput = [&](const mw::Input& i) {
        std::vector<mw::Input> vin = { i };
        std::vector<mw::Output> vout = tx.GetOutputs();
        std::vector<mw::Kernel> vker = tx.GetKernels();
        return mw::Transaction(tx.GetKernelOffset(), tx.GetStealthOffset(),
            mw::TxBody(std::move(vin), std::move(vout), std::move(vker)));
    };

    // Unweighted sum and either key alone are all rejected.
    BOOST_CHECK_THROW(withInput(resign(mw::Keys::AddSecretKeys(spendKey, inputKey))).Validate(),
                      std::runtime_error);
    BOOST_CHECK_THROW(withInput(resign(spendKey)).Validate(), std::runtime_error);
    BOOST_CHECK_THROW(withInput(resign(inputKey)).Validate(), std::runtime_error);

    // Only the weighted key the builder used passes.
    const mw::SecretKey coeff =
        mw::StealthKeyCoefficient(good.GetInputPubKey(), good.GetOutputPubKey());
    BOOST_CHECK_NO_THROW(withInput(resign(mw::Keys::AddSecretKeys(
        mw::Keys::MulSecretKeys(spendKey, coeff), inputKey))).Validate());
}

// Scalar multiplication is homomorphic across the two key types, which is what
// lets the kernel signer weight a secret and the verifier weight the matching
// point and arrive at the same aggregate.
BOOST_AUTO_TEST_CASE(mweb_keys_scalar_mul_homomorphism)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };

    const mw::SecretKey a = sk(0x07);
    const mw::SecretKey b = sk(0x0b);

    BOOST_CHECK(mw::Keys::PublicKeyFrom(mw::Keys::MulSecretKeys(a, b))
                == mw::Keys::MulPublicKey(mw::Keys::PublicKeyFrom(a), b));

    // Commutative in the scalars, so the signer may fold in either order.
    BOOST_CHECK(mw::Keys::MulSecretKeys(a, b) == mw::Keys::MulSecretKeys(b, a));
}

// MWEB kernel stealth excess: a kernel may carry E' = x_s*G, and then its
// signature must verify against the weighted aggregate X*H(X||X_s) + X_s rather
// than the excess alone, with E' entering the stealth balance.
BOOST_AUTO_TEST_CASE(mweb_kernel_stealth_excess)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    const mw::SecretKey stealthBlind = sk(0x5a);
    const mw::Transaction tx = mw::wallet::TxBuilder::Build(
        {}, {{100, blind(0x21)}}, /*fee=*/0, /*pegin=*/100,
        std::vector<mw::PegOutCoin>{}, blind(0x44), stealthBlind);

    // The kernel advertises the excess and carries the matching key.
    BOOST_REQUIRE_EQUAL(tx.GetKernels().size(), 1u);
    const mw::Kernel& kernel = tx.GetKernels()[0];
    BOOST_CHECK(kernel.HasStealthExcess());
    BOOST_CHECK(kernel.GetStealthExcess() == mw::Keys::PublicKeyFrom(stealthBlind));
    BOOST_CHECK(kernel.HasCanonicalStealthExcessFeature());
    BOOST_CHECK(kernel.IsStandard()); // 0x10 is below EXTRA_DATA, so it relays

    // It validates, and the verification key is not the bare excess.
    BOOST_CHECK_NO_THROW(tx.Validate());
    BOOST_CHECK(mw::KernelVerificationKey(kernel)
                != mw::Pedersen::ToPublicKey(kernel.GetExcess()));

    // The builder no longer emits a kernel without one, so a caller cannot get
    // back to the unweighted key by simply not asking for an excess.
    const mw::Transaction drawn = mw::wallet::TxBuilder::Build(
        {}, {{100, blind(0x21)}}, /*fee=*/0, /*pegin=*/100, blind(0x44));
    BOOST_CHECK(drawn.GetKernels()[0].HasStealthExcess());
    BOOST_CHECK(mw::KernelVerificationKey(drawn.GetKernels()[0])
                != mw::Pedersen::ToPublicKey(drawn.GetKernels()[0].GetExcess()));
    // And two builds of the same body differ, so the blind is drawn not derived.
    const mw::Transaction again = mw::wallet::TxBuilder::Build(
        {}, {{100, blind(0x21)}}, /*fee=*/0, /*pegin=*/100, blind(0x44));
    BOOST_CHECK(drawn.GetKernels()[0].GetStealthExcess()
                != again.GetKernels()[0].GetStealthExcess());
}

// The hash coefficient is load-bearing. Signing the unweighted aggregate
// excess + x_s is what a signer could do having chosen X_s = K - X without
// knowing the secret behind X_s, so that signature must not verify.
BOOST_AUTO_TEST_CASE(mweb_kernel_stealth_excess_requires_weighting)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    const mw::SecretKey stealthBlind = sk(0x5a);
    const mw::Transaction tx = mw::wallet::TxBuilder::Build(
        {}, {{100, blind(0x21)}}, /*fee=*/0, /*pegin=*/100,
        std::vector<mw::PegOutCoin>{}, blind(0x44), stealthBlind);
    const mw::Kernel& good = tx.GetKernels()[0];

    // Recover the excess secret the builder used, so the forged signature is
    // over the same message with only the key aggregation changed.
    const mw::SecretKey excess = mw::Keys::AddSecretKeys(
        mw::SecretKey(std::vector<uint8_t>(32, 0x21)),
        mw::Keys::NegateSecretKey(mw::SecretKey(std::vector<uint8_t>(32, 0x44))));
    BOOST_REQUIRE(mw::Pedersen::ToPublicKey(good.GetExcess())
                  == mw::Keys::PublicKeyFrom(excess));

    auto resign = [&](const mw::SecretKey& key) {
        const mw::Kernel k(good.GetFeatures(), good.GetFee(), good.GetPegIn(),
                           good.GetPegOuts(), good.GetLockHeight(),
                           good.GetStealthExcess(), good.GetExcess(), mw::Signature());
        return mw::Kernel(good.GetFeatures(), good.GetFee(), good.GetPegIn(),
                          good.GetPegOuts(), good.GetLockHeight(),
                          good.GetStealthExcess(), good.GetExcess(),
                          mw::Schnorr::Sign(key, k.GetSignatureMessage().data()));
    };

    auto withKernel = [&](const mw::Kernel& k) {
        std::vector<mw::Input>  vin  = tx.GetInputs();
        std::vector<mw::Output> vout = tx.GetOutputs();
        std::vector<mw::Kernel> vker = { k };
        return mw::Transaction(tx.GetKernelOffset(), tx.GetStealthOffset(),
            mw::TxBody(std::move(vin), std::move(vout), std::move(vker)));
    };

    // The unweighted aggregate is rejected; so is the excess alone.
    BOOST_CHECK_THROW(
        withKernel(resign(mw::Keys::AddSecretKeys(excess, stealthBlind))).Validate(),
        std::runtime_error);
    BOOST_CHECK_THROW(withKernel(resign(excess)).Validate(), std::runtime_error);

    // The weighted key the builder actually used is the one that passes.
    const mw::SecretKey coefficient = mw::StealthExcessCoefficient(
        mw::Pedersen::ToPublicKey(good.GetExcess()), good.GetStealthExcess());
    BOOST_CHECK_NO_THROW(withKernel(resign(mw::Keys::AddSecretKeys(
        mw::Keys::MulSecretKeys(excess, coefficient), stealthBlind))).Validate());
}

// The stealth excess must be accounted for in the stealth balance: the offset
// that balanced the same body without one no longer does.
BOOST_AUTO_TEST_CASE(mweb_kernel_stealth_excess_enters_balance)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    const mw::SecretKey stealthBlind = sk(0x5a);
    const mw::Transaction tx = mw::wallet::TxBuilder::Build(
        {}, {{100, blind(0x21)}}, /*fee=*/0, /*pegin=*/100,
        std::vector<mw::PegOutCoin>{}, blind(0x44), stealthBlind);
    const mw::SecretKey otherBlind = sk(0x5b);
    const mw::Transaction other = mw::wallet::TxBuilder::Build(
        {}, {{100, blind(0x21)}}, /*fee=*/0, /*pegin=*/100,
        std::vector<mw::PegOutCoin>{}, blind(0x44), otherBlind);

    // Same body, so the offsets differ by exactly the difference of the blinds.
    BOOST_CHECK(tx.GetStealthOffset() != other.GetStealthOffset());
    BOOST_CHECK(mw::Keys::AddSecretKeys(
                    mw::SecretKey(tx.GetStealthOffset().vec()), stealthBlind)
                == mw::Keys::AddSecretKeys(
                    mw::SecretKey(other.GetStealthOffset().vec()), otherBlind));

    // Swapping in an offset built for a different excess breaks the balance.
    std::vector<mw::Input>  vin  = tx.GetInputs();
    std::vector<mw::Output> vout = tx.GetOutputs();
    std::vector<mw::Kernel> vker = tx.GetKernels();
    const mw::Transaction mismatched(tx.GetKernelOffset(), other.GetStealthOffset(),
        mw::TxBody(std::move(vin), std::move(vout), std::move(vker)));
    BOOST_CHECK_THROW(mismatched.Validate(), std::runtime_error);
}

// A stealth excess feature bit with no key behind it: the all-zero key is not a
// curve point, so it is rejected as non-canonical rather than reaching the key
// arithmetic.
BOOST_AUTO_TEST_CASE(mweb_kernel_empty_stealth_excess_is_noncanonical)
{
    // A real excess commitment, so the rejection below comes from the null
    // stealth excess and not from parsing an all-zero commitment.
    const mw::Commitment excess =
        mw::Pedersen::Commit(0, mw::BlindingFactor(std::vector<uint8_t>(32, 0x21)));
    BOOST_REQUIRE_NO_THROW(mw::Pedersen::ToPublicKey(excess));

    const mw::Kernel empty(mw::Kernel::FEE_FEATURE_BIT | mw::Kernel::STEALTH_EXCESS_FEATURE_BIT,
                           0, 0, std::vector<mw::PegOutCoin>{}, 0,
                           mw::PublicKey(), excess, mw::Signature());
    BOOST_CHECK(!empty.HasCanonicalStealthExcessFeature());
    BOOST_CHECK_THROW(mw::KernelVerificationKey(empty), std::runtime_error);

    // The same kernel without the bit is canonical and keys off the excess alone.
    const mw::Kernel plain(mw::Kernel::FEE_FEATURE_BIT, 0, 0,
                           std::vector<mw::PegOutCoin>{}, 0, excess, mw::Signature());
    BOOST_CHECK(plain.HasCanonicalStealthExcessFeature());
    BOOST_CHECK(mw::KernelVerificationKey(plain) == mw::Pedersen::ToPublicKey(excess));
}

// MWEB output signatures: an output's sender key signs the output, so the
// receiver (one-time) key cannot be swapped in flight. Without it a relayed
// output can be re-addressed to a key the attacker controls: the commitment,
// range proof and kernel are untouched, so every other check still passes and
// the payment is destroyed rather than stolen.
BOOST_AUTO_TEST_CASE(mweb_output_signature_binds_receiver_key)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    const mw::SecretKey ephemeral = sk(0x33);
    const mw::wallet::StealthAddress addr{
        mw::Keys::PublicKeyFrom(sk(0x11)), mw::Keys::PublicKeyFrom(sk(0x22)) };
    const uint64_t value = 100;
    const mw::wallet::StealthResult sr = mw::wallet::Stealth::Send(addr, value, ephemeral);

    // Pinned so the balancing offset is computable; the point of this test is
    // the receiver key, not the offset.
    const mw::SecretKey kernelBlind = sk(0x66);
    const mw::Transaction plain = mw::wallet::TxBuilder::Build(
        {}, {{value, sr.blind}}, /*fee=*/0, /*pegin=*/value,
        std::vector<mw::PegOutCoin>{}, blind(0x44), kernelBlind);
    const mw::SecretKey balancing =
        mw::Keys::AddSecretKeys(ephemeral, mw::Keys::NegateSecretKey(kernelBlind));

    auto assemble = [&](const mw::Output& out) {
        std::vector<mw::Input>  vin  = plain.GetInputs();
        std::vector<mw::Output> vout = { out };
        std::vector<mw::Kernel> vker = plain.GetKernels();
        return mw::Transaction(plain.GetKernelOffset(),
            mw::BlindingFactor(balancing.vec()),
            mw::TxBody(std::move(vin), std::move(vout), std::move(vker)));
    };

    // The output as sent validates.
    BOOST_CHECK_NO_THROW(assemble(sr.output).Validate());

    // Re-address it: same commitment, same range proof, same sender key and
    // message, different receiver key. Only the output signature can catch this.
    const mw::Output readdressed(
        sr.output.GetCommitment(),
        sr.output.GetSenderPubKey(),
        mw::Keys::PublicKeyFrom(sk(0x66)),
        sr.output.GetOutputMessage(),
        sr.output.GetRangeProof(),
        sr.output.GetSignature());
    BOOST_CHECK_THROW(assemble(readdressed).Validate(), std::runtime_error);
}

// MWEB (2f bridge): a transaction built by the wallet, wrapped into a
// CTransaction, is accepted by the node's actual validation entry point
// (MWEB::Node::CheckTransaction, called from validation.cpp) -- not just by the
// libmw Validate() directly.
BOOST_AUTO_TEST_CASE(mweb_node_accepts_builder_tx)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };
    auto wrap = [](const mw::Transaction& t) {
        CMutableTransaction mtx;
        mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(t));
        return CTransaction(mtx);
    };

    // A valid wallet-built transfer passes the node's transaction check.
    const mw::Transaction good =
        mw::wallet::TxBuilder::Build({{100, blind(0x11), mw::Hash(), MwebKey(0x56)}},
                                    {{90, blind(0x22)}}, 10, blind(0x33));
    CValidationState s1;
    BOOST_CHECK(MWEB::Node::CheckTransaction(wrap(good), s1));

    // An unbalanced one is rejected by the node.
    const mw::Transaction bad =
        mw::wallet::TxBuilder::Build({{100, blind(0x11), mw::Hash(), MwebKey(0x56)}},
                                    {{95, blind(0x22)}}, 10, blind(0x33));
    CValidationState s2;
    BOOST_CHECK(!MWEB::Node::CheckTransaction(wrap(bad), s2));
}

// A transaction that a block would be refused for is refused by the mempool: otherwise it is
// relayed, the builder takes it, and every template fails TestBlockValidity until it expires.
BOOST_AUTO_TEST_CASE(mweb_mempool_refuses_what_a_block_refuses)
{
    auto sk = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };
    auto wrap = [](const mw::Transaction& t) {
        CMutableTransaction mtx;
        mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(t));
        return CTransaction(mtx);
    };
    auto refused = [](const CTransaction& tx, const std::string& reason) {
        CValidationState state;
        BOOST_CHECK(!MWEB::Node::CheckTransaction(tx, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };

    // The peg-out feature bit over no peg-outs, signed, so the body itself validates.
    const mw::SecretKey stealthBlind = sk(0x5a);
    const mw::Transaction pegin = mw::wallet::TxBuilder::Build(
        {}, {{100, blind(0x21)}}, /*fee=*/0, /*pegin=*/100,
        std::vector<mw::PegOutCoin>{}, blind(0x44), stealthBlind);
    const mw::Kernel& good = pegin.GetKernels()[0];
    const mw::SecretKey excess = mw::Keys::AddSecretKeys(sk(0x21), mw::Keys::NegateSecretKey(sk(0x44)));
    const mw::SecretKey sigKey = mw::Keys::AddSecretKeys(mw::Keys::MulSecretKeys(excess,
        mw::StealthExcessCoefficient(mw::Pedersen::ToPublicKey(good.GetExcess()), good.GetStealthExcess())),
        stealthBlind);
    const uint8_t features = good.GetFeatures() | mw::Kernel::PEGOUT_FEATURE_BIT;
    const mw::Kernel unsigned_k(features, good.GetFee(), good.GetPegIn(), std::vector<mw::PegOutCoin>(),
        good.GetLockHeight(), good.GetStealthExcess(), good.GetExcess(), mw::Signature());
    std::vector<mw::Kernel> kers = {mw::Kernel(features, good.GetFee(), good.GetPegIn(),
        std::vector<mw::PegOutCoin>(), good.GetLockHeight(), good.GetStealthExcess(), good.GetExcess(),
        mw::Schnorr::Sign(sigKey, unsigned_k.GetSignatureMessage().data()))};
    std::vector<mw::Input> vin = pegin.GetInputs();
    std::vector<mw::Output> vout = pegin.GetOutputs();
    const mw::Transaction empty_pegout(pegin.GetKernelOffset(), pegin.GetStealthOffset(),
        mw::TxBody(std::move(vin), std::move(vout), std::move(kers)));
    BOOST_REQUIRE(!empty_pegout.GetKernels()[0].HasCanonicalPegOutFeature());
    BOOST_REQUIRE_NO_THROW(empty_pegout.Validate());
    const std::vector<CTxIn> funding(1, CTxIn(COutPoint(uint256S("0x02"), 0)));
    {
        CValidationState state;
        BOOST_CHECK(MWEB::Node::CheckTransaction(MWEB::Wallet::CreatePegInTransaction(pegin, funding), state));
    }
    refused(MWEB::Wallet::CreatePegInTransaction(empty_pegout, funding), "bad-mweb-noncanonical-kernel");

    // Peg-outs: to an ordinary script, to a peg-in or the pool, and two that wrap mod 2^64.
    const std::vector<mw::wallet::Coin> ins = {{100, blind(0x71), mw::Hash(), MwebKey(0x54)}};
    auto pegout = [&](std::vector<mw::PegOutCoin> pegouts, bool fInRange = true) {
        const mw::Transaction t = mw::wallet::TxBuilder::Build(ins, {}, 10, 0, pegouts, blind(0x72));
        // amounts out of range balance mod 2^64, and Validate holds each amount to a range
        if (fInRange)
            BOOST_REQUIRE_NO_THROW(t.Validate());
        else
            BOOST_REQUIRE_THROW(t.Validate(), std::runtime_error);
        return wrap(t);
    };
    const CScript plain = CScript() << OP_TRUE;
    const std::vector<uint8_t> h(32, 0x01);
    const CScript to_pegin = CScript() << CScript::EncodeOP_N(MWEB_PEGIN_WITNESS_VERSION) << h;
    const CScript to_pool = CScript() << CScript::EncodeOP_N(MWEB_HOG_ADDR_WITNESS_VERSION) << h;
    BOOST_REQUIRE(to_pegin.IsMWEBPegin() && to_pool.IsMWEBHogAddr());
    {
        CValidationState state;
        BOOST_CHECK(MWEB::Node::CheckTransaction(pegout({mw::PegOutCoin(90, plain)}), state));
    }
    refused(pegout({mw::PegOutCoin(90, to_pegin)}), "bad-mweb-pegout-script");
    refused(pegout({mw::PegOutCoin(90, to_pool)}), "bad-mweb-pegout-script");
    refused(pegout({mw::PegOutCoin(90 + MAX_MONEY, plain), mw::PegOutCoin(-MAX_MONEY, plain)}, false),
        "bad-mweb-pegout-amount");
}

// MWEB: the wallet assembles a peg-in as a complete CTransaction -- an MWEB body
// pegging value in, paired with the canonical peg-in output the consensus rules
// require. The node accepts a well-formed one and rejects a canonical output that
// disagrees with (or is missing for) the MWEB peg-in kernel.
BOOST_AUTO_TEST_CASE(mweb_wallet_pegin_transaction)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // Wallet builds the MWEB body: peg in 100 -> one output of 90 + fee 10.
    const std::vector<mw::wallet::Coin> noInputs;
    const std::vector<mw::wallet::Coin> outs = {{90, blind(0x61)}};
    const mw::Transaction mwtx =
        mw::wallet::TxBuilder::Build(noInputs, outs, 10, /*pegin=*/100, blind(0x62));
    BOOST_REQUIRE(mwtx.GetPegIns().size() == 1);
    BOOST_CHECK(mwtx.GetPegIns()[0].GetAmount() == 100);

    // Assemble the full peg-in CTransaction (dummy funding input; coin
    // selection/signing is out of scope for this structural check).
    const std::vector<CTxIn> vin(1);
    const CTransaction tx = MWEB::Wallet::CreatePegInTransaction(mwtx, vin);

    // The canonical peg-in output is present, keyed by the kernel, with the amount.
    BOOST_REQUIRE(tx.vout.size() == 1);
    mw::Hash kid;
    BOOST_CHECK(tx.vout[0].scriptPubKey.IsMWEBPegin(&kid));
    BOOST_CHECK(kid == mwtx.GetPegIns()[0].GetKernelID());
    BOOST_CHECK(tx.vout[0].nValue == 100);

    // The node accepts the well-formed peg-in.
    CValidationState s1;
    BOOST_CHECK(MWEB::Node::CheckTransaction(tx, s1));

    // A canonical peg-in output whose amount disagrees with the kernel is rejected.
    CMutableTransaction mtxBad(tx);
    mtxBad.vout[0].nValue = 99;
    CValidationState s2;
    BOOST_CHECK(!MWEB::Node::CheckTransaction(CTransaction(mtxBad), s2));

    // A missing canonical peg-in output (kernel with no match) is rejected.
    CMutableTransaction mtxMissing(tx);
    mtxMissing.vout.clear();
    CValidationState s3;
    BOOST_CHECK(!MWEB::Node::CheckTransaction(CTransaction(mtxMissing), s3));
}

// MWEB: the miner's BlockBuilder and the validator's accumulator agree. A block
// the builder produces must carry exactly the header roots the validator computes
// when it applies that block onto the same starting state -- across two blocks, so
// the second builds correctly on top of the first (seeded from prior state).
BOOST_AUTO_TEST_CASE(mweb_blockbuilder_matches_validator)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // The validator's running accumulator; the miner is seeded from a copy of it.
    mw::MWEBState chainState;

    // --- Block 1: peg in 100 -> one output of 90 + fee 10. ---
    const mw::Transaction tx1 =
        mw::wallet::TxBuilder::Build({}, {{90, blind(0x71)}}, 10, /*pegin=*/100, blind(0x72));
    auto builder1 = mw::BlockBuilder::Create(1, /*prevHeader=*/nullptr, chainState);
    BOOST_REQUIRE(builder1->AddTransaction(std::make_shared<mw::Transaction>(tx1), tx1.GetPegIns()));
    mw::Block::Ptr block1 = builder1->Build();
    BOOST_REQUIRE(block1 != nullptr);

    // The validator accumulates the same block and the miner's header matches.
    BOOST_REQUIRE(chainState.ApplyBlock(*block1));
    BOOST_CHECK(chainState.MatchesHeader(*block1->GetHeader()));
    BOOST_CHECK_NO_THROW(block1->Validate());

    // --- Block 2: another peg-in, built ON TOP of the post-block-1 state. ---
    const mw::Transaction tx2 =
        mw::wallet::TxBuilder::Build({}, {{40, blind(0x73)}}, 10, /*pegin=*/50, blind(0x74));
    auto builder2 = mw::BlockBuilder::Create(2, block1->GetHeader(), chainState);
    BOOST_REQUIRE(builder2->AddTransaction(std::make_shared<mw::Transaction>(tx2), tx2.GetPegIns()));
    mw::Block::Ptr block2 = builder2->Build();
    BOOST_REQUIRE(block2 != nullptr);

    // Counts advanced from block 1, and the roots still match the validator.
    BOOST_CHECK(block2->GetHeader()->GetNumTXOs() == block1->GetHeader()->GetNumTXOs() + 1);
    BOOST_REQUIRE(chainState.ApplyBlock(*block2));
    BOOST_CHECK(chainState.MatchesHeader(*block2->GetHeader()));
    BOOST_CHECK_NO_THROW(block2->Validate());
}

// MWEB: a single block carrying MULTIPLE MWEB transactions balances against its
// aggregate offset. The block's kernel offset is the elliptic-curve scalar sum of
// the transactions' offsets, so the merged body validates and matches the
// accumulator. (XOR aggregation only ever balanced a one-transaction block.)
BOOST_AUTO_TEST_CASE(mweb_blockbuilder_multiple_transactions)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    mw::MWEBState chainState;

    // Two independent peg-ins with DIFFERENT kernel offsets, assembled into one
    // block. Each balances against its own offset; the block must balance against
    // the sum of the two.
    const mw::Transaction tx1 =
        mw::wallet::TxBuilder::Build({}, {{90, blind(0x71)}}, 10, /*pegin=*/100, blind(0x72));
    const mw::Transaction tx2 =
        mw::wallet::TxBuilder::Build({}, {{40, blind(0x73)}}, 10, /*pegin=*/50, blind(0x74));

    auto builder = mw::BlockBuilder::Create(1, /*prevHeader=*/nullptr, chainState);
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(tx1), tx1.GetPegIns()));
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(tx2), tx2.GetPegIns()));
    mw::Block::Ptr block = builder->Build();
    BOOST_REQUIRE(block != nullptr);

    // Both outputs and both kernels are present, and the block balances against
    // the aggregated (summed) offset -- the check XOR aggregation would fail.
    BOOST_CHECK_EQUAL(block->GetHeader()->GetNumTXOs(), 2u);
    BOOST_CHECK_EQUAL(block->GetHeader()->GetNumKernels(), 2u);
    BOOST_CHECK_NO_THROW(block->Validate());
    BOOST_REQUIRE(chainState.ApplyBlock(*block));
    BOOST_CHECK(chainState.MatchesHeader(*block->GetHeader()));
}

// MWEB: staging a transaction re-checks the staged set against both sum rules, so
// a transaction that leaves the set unable to balance is refused at that point
// rather than producing a block that fails at connect. A refusal rolls back
// cleanly: the builder is left exactly as it was.
BOOST_AUTO_TEST_CASE(mweb_blockbuilder_rejects_unbalanced_transaction)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    mw::MWEBState chainState;
    auto builder = mw::BlockBuilder::Create(1, /*prevHeader=*/nullptr, chainState);

    // 100 pegged in against an output of 91 and a fee of 10: one too many.
    const mw::Transaction bad =
        mw::wallet::TxBuilder::Build({}, {{91, blind(0x81)}}, 10, /*pegin=*/100, blind(0x82));
    BOOST_CHECK(!builder->AddTransaction(std::make_shared<mw::Transaction>(bad), bad.GetPegIns()));
    BOOST_CHECK(!builder->HasTransactions());

    // Nothing was left behind: a balanced transaction staged afterwards builds a
    // block carrying only itself, which validates and matches the accumulator.
    const mw::Transaction good =
        mw::wallet::TxBuilder::Build({}, {{90, blind(0x83)}}, 10, /*pegin=*/100, blind(0x84));
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(good), good.GetPegIns()));
    BOOST_CHECK(builder->HasTransactions());

    mw::Block::Ptr block = builder->Build();
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK_EQUAL(block->GetHeader()->GetNumTXOs(), 1u);
    BOOST_CHECK_EQUAL(block->GetHeader()->GetNumKernels(), 1u);
    BOOST_CHECK_NO_THROW(block->Validate());
    BOOST_REQUIRE(chainState.ApplyBlock(*block));
    BOOST_CHECK(chainState.MatchesHeader(*block->GetHeader()));
}

// MWEB: the staging rules Litecoin's BlockBuilder::AddTransaction enforces and
// the port previously left to Block::Validate. Each is checked against what is
// already staged, so a template cannot be assembled past them and then fail.
BOOST_AUTO_TEST_CASE(mweb_blockbuilder_staging_rules)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    mw::MWEBState chainState;

    // The caller's peg-in list must be exactly what the transaction carries.
    {
        auto builder = mw::BlockBuilder::Create(1, /*prevHeader=*/nullptr, chainState);
        const mw::Transaction tx =
            mw::wallet::TxBuilder::Build({}, {{90, blind(0x91)}}, 10, /*pegin=*/100, blind(0x92));
        const std::shared_ptr<mw::Transaction> ptx = std::make_shared<mw::Transaction>(tx);

        // Empty list against a transaction that pegs in.
        BOOST_CHECK(!builder->AddTransaction(ptx, {}));

        // Right count, wrong amount.
        std::vector<mw::PegInCoin> wrongAmount;
        for (const mw::PegInCoin& p : tx.GetPegIns())
            wrongAmount.emplace_back(p.GetAmount() + 1, p.GetKernelID());
        BOOST_CHECK(!builder->AddTransaction(ptx, wrongAmount));

        // Right amount, kernel the transaction does not carry.
        std::vector<mw::PegInCoin> wrongKernel;
        for (const mw::PegInCoin& p : tx.GetPegIns())
            wrongKernel.emplace_back(p.GetAmount(), mw::Hash(std::vector<uint8_t>(32, 0xAB)));
        BOOST_CHECK(!builder->AddTransaction(ptx, wrongKernel));

        BOOST_CHECK(!builder->HasTransactions());

        // The matching list is accepted, and none of the refusals left state.
        BOOST_REQUIRE(builder->AddTransaction(ptx, tx.GetPegIns()));
        BOOST_CHECK(builder->HasTransactions());
    }

    // The same transaction twice is a duplicate kernel and a duplicate output.
    {
        auto builder = mw::BlockBuilder::Create(1, /*prevHeader=*/nullptr, chainState);
        const mw::Transaction tx =
            mw::wallet::TxBuilder::Build({}, {{90, blind(0x93)}}, 10, /*pegin=*/100, blind(0x94));
        const std::shared_ptr<mw::Transaction> ptx = std::make_shared<mw::Transaction>(tx);

        BOOST_REQUIRE(builder->AddTransaction(ptx, tx.GetPegIns()));
        BOOST_CHECK(!builder->AddTransaction(ptx, tx.GetPegIns()));

        // Refused before the merge, so the block still carries one of each.
        mw::Block::Ptr block = builder->Build();
        BOOST_REQUIRE(block != nullptr);
        BOOST_CHECK_EQUAL(block->GetHeader()->GetNumTXOs(), 1u);
        BOOST_CHECK_EQUAL(block->GetHeader()->GetNumKernels(), 1u);
        BOOST_CHECK_NO_THROW(block->Validate());
    }

    // An input must spend something the accumulator knows and has not spent.
    {
        // Build a chain state holding one real output, then spend it twice.
        mw::MWEBState state;
        auto seedBuilder = mw::BlockBuilder::Create(1, /*prevHeader=*/nullptr, state);
        const mw::Transaction seed =
            mw::wallet::TxBuilder::Build({}, {{90, blind(0x95)}}, 10, /*pegin=*/100, blind(0x96));
        BOOST_REQUIRE(seedBuilder->AddTransaction(std::make_shared<mw::Transaction>(seed), seed.GetPegIns()));
        mw::Block::Ptr seedBlock = seedBuilder->Build();
        BOOST_REQUIRE(seedBlock != nullptr);
        BOOST_REQUIRE(state.ApplyBlock(*seedBlock));

        const mw::Hash realID = seedBlock->GetOutputs().front().GetOutputID();
        BOOST_CHECK(state.HasOutput(realID));
        BOOST_CHECK(state.IsUnspentByOutputID(realID));

        // An output the accumulator has never seen is not spendable.
        const mw::Hash unknownID(std::vector<uint8_t>(32, 0xCD));
        BOOST_CHECK(!state.HasOutput(unknownID));
        BOOST_CHECK(!state.IsUnspentByOutputID(unknownID));

        // And once spent, it stops being available.
        BOOST_REQUIRE(state.SpendByOutputID(realID));
        BOOST_CHECK(state.HasOutput(realID));
        BOOST_CHECK(!state.IsUnspentByOutputID(realID));
    }
}

// MWEB: the accumulator rebuilds exactly from its persisted append-only log. A
// state loaded from (output IDs, kernel IDs, leafset) reproduces the live state's
// roots -- including which outputs are spent, since the permanent output MMR is
// replayed and the leafset restores the spent bits.
BOOST_AUTO_TEST_CASE(mweb_state_load_reconstructs)
{
    auto oh = [](uint8_t b) { return mw::Hash(std::vector<uint8_t>(32, b)); };
    auto kh = [](uint8_t b) { return mw::Hash(std::vector<uint8_t>(32, 0x80 | b)); };

    mw::MWEBState live;
    std::vector<mw::Hash> outIDs, kerIDs;
    std::vector<uint64_t> leaves;
    for (uint8_t i = 1; i <= 5; i++) { outIDs.push_back(oh(i)); leaves.push_back(live.AddOutput(oh(i)).Get()); }
    for (uint8_t i = 1; i <= 2; i++) { kerIDs.push_back(kh(i)); live.AddKernel(kh(i)); }
    BOOST_REQUIRE(live.SpendByOutputID(oh(2)));
    BOOST_REQUIRE(live.SpendByOutputID(oh(4)));

    // Rebuild purely from the persisted log + leafset bytes.
    mw::MWEBState loaded;
    loaded.Load(outIDs, kerIDs, live.GetLeafsetBytes());

    BOOST_CHECK(loaded.OutputRoot() == live.OutputRoot());
    BOOST_CHECK(loaded.KernelRoot() == live.KernelRoot());
    BOOST_CHECK(loaded.LeafsetRoot() == live.LeafsetRoot());
    BOOST_CHECK(loaded.NumOutputs() == live.NumOutputs());
    BOOST_CHECK(loaded.NumKernels() == live.NumKernels());
    BOOST_CHECK(loaded.NumUnspent() == live.NumUnspent());
    BOOST_CHECK(!loaded.IsUnspent(leaves[1]) && !loaded.IsUnspent(leaves[3])); // oh(2), oh(4) spent
    BOOST_CHECK(loaded.IsUnspent(leaves[0]) && loaded.IsUnspent(leaves[4]));   // others unspent
    // A reloaded output can still be re-spent by ID (the output index rebuilt).
    BOOST_CHECK(loaded.SpendByOutputID(oh(1)));
}

// MWEB: the state DB survives a restart. Connecting blocks through one CMWEBStateDB
// persists the accumulator; a second instance opened on the same directory rebuilds
// an identical accumulator from disk (matching the last block's header roots).
BOOST_AUTO_TEST_CASE(mweb_state_db_persistence)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // Two peg-in blocks, built so their headers match the accumulator.
    mw::MWEBState seed;
    const mw::Transaction tx1 =
        mw::wallet::TxBuilder::Build({}, {{90, blind(0x81)}}, 10, /*pegin=*/100, blind(0x82));
    auto b1 = mw::BlockBuilder::Create(1, nullptr, seed);
    BOOST_REQUIRE(b1->AddTransaction(std::make_shared<mw::Transaction>(tx1), tx1.GetPegIns()));
    mw::Block::Ptr block1 = b1->Build();
    BOOST_REQUIRE(block1 && seed.ApplyBlock(*block1));

    const mw::Transaction tx2 =
        mw::wallet::TxBuilder::Build({}, {{40, blind(0x83)}}, 10, /*pegin=*/50, blind(0x84));
    auto b2 = mw::BlockBuilder::Create(2, block1->GetHeader(), seed);
    BOOST_REQUIRE(b2->AddTransaction(std::make_shared<mw::Transaction>(tx2), tx2.GetPegIns()));
    mw::Block::Ptr block2 = b2->Build();
    BOOST_REQUIRE(block2 != nullptr);

    mw::Hash outRoot, kerRoot, leafRoot;
    uint64_t nOut, nKer;
    {
        // Fresh DB: connect both blocks (drives + persists the accumulator).
        CMWEBStateDB db(1 << 20, /*fMemory=*/false, /*fWipe=*/true);
        std::vector<UTXO> spent;
        std::vector<mw::Hash> added;
        BOOST_REQUIRE(db.ConnectBlock(*block1, nullptr, spent, added) == CMWEBStateDB::ConnectResult::OK);
        BOOST_REQUIRE(db.ConnectBlock(*block2, block1->GetHeader(), spent, added) == CMWEBStateDB::ConnectResult::OK);
        BOOST_CHECK(db.State().MatchesHeader(*block2->GetHeader()));
        outRoot = db.State().OutputRoot();
        kerRoot = db.State().KernelRoot();
        leafRoot = db.State().LeafsetRoot();
        nOut = db.State().NumOutputs();
        nKer = db.State().NumKernels();
        BOOST_REQUIRE(db.Flush());
    } // db destroyed -> leveldb lock released

    {
        // Reopen the same directory without wiping: the accumulator must rebuild.
        CMWEBStateDB db2(1 << 20, /*fMemory=*/false, /*fWipe=*/false);
        BOOST_CHECK(db2.State().NumOutputs() == nOut);
        BOOST_CHECK(db2.State().NumKernels() == nKer);
        BOOST_CHECK(db2.State().OutputRoot() == outRoot);
        BOOST_CHECK(db2.State().KernelRoot() == kerRoot);
        BOOST_CHECK(db2.State().LeafsetRoot() == leafRoot);
        BOOST_CHECK(db2.State().MatchesHeader(*block2->GetHeader()));
    }
}

// MWEB: a full block assembled the way the miner assembles one -- coinbase, a
// canonical peg-in transaction, and a HogEx, with the MWEB extension block -- passes
// the node's block-level MWEB validation (peg-in matching + MWEB block crypto). A
// canonical peg-in output that disagrees with the MWEB kernel is rejected.
BOOST_AUTO_TEST_CASE(mweb_node_validates_full_block)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // Wallet builds the MWEB body (peg in 100 -> 90 out + 10 fee); miner builds the
    // MWEB extension block from it.
    const mw::Transaction mwtx =
        mw::wallet::TxBuilder::Build({}, {{90, blind(0x91)}}, 10, /*pegin=*/100, blind(0x92));
    auto builder = mw::BlockBuilder::Create(1, nullptr, mw::MWEBState());
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(mwtx), mwtx.GetPegIns()));
    mw::Block::Ptr mwebBlock = builder->Build();
    BOOST_REQUIRE(mwebBlock != nullptr);

    // Canonical peg-in transaction carrying the peg-in output paired with the kernel.
    const CTransaction peginTx =
        MWEB::Wallet::CreatePegInTransaction(mwtx, std::vector<CTxIn>(1));

    // Assemble the canonical block: coinbase, peg-in tx, HogEx (last), + MWEB block.
    auto makeBlock = [&](const CTransaction& pegin) {
        CBlock block;
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        coinbase.vin[0].prevout.SetNull();
        coinbase.vout.resize(1);
        block.vtx.push_back(MakeTransactionRef(coinbase));
        block.vtx.push_back(MakeTransactionRef(pegin));
        CMutableTransaction hogex;
        hogex.m_hogEx = true;
        hogex.vout.resize(1); // vout[0] is the HogAddr; no peg-outs here
        block.vtx.push_back(MakeTransactionRef(std::move(hogex)));
        block.mweb_block.m_block = mwebBlock;
        return block;
    };

    // A well-formed block validates.
    BOOST_CHECK(MWEB::Node::ValidateMWEBBlock(makeBlock(peginTx)));

    // A canonical peg-in output whose amount disagrees with the MWEB kernel fails.
    CMutableTransaction badPegin(peginTx);
    badPegin.vout[0].nValue = 99;
    BOOST_CHECK(!MWEB::Node::ValidateMWEBBlock(makeBlock(CTransaction(badPegin))));
}

// MWEB HogEx accounting: the HogEx must spend the previous HogAddr and its new
// HogAddr must carry exactly what is left in the pool. ConnectBlock's input rules
// only cap its outputs at its inputs, so an under-funded HogAddr would otherwise
// hand pegged-in value to the miner as fee.
BOOST_AUTO_TEST_CASE(mweb_hogex_accounting)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // Peg in 100 with a fee of 10, so the pool ends at 90.
    const mw::Transaction mwtx =
        mw::wallet::TxBuilder::Build({}, {{90, blind(0xA1)}}, 10, /*pegin=*/100, blind(0xA2));
    auto builder = mw::BlockBuilder::Create(1, nullptr, mw::MWEBState());
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(mwtx), mwtx.GetPegIns()));
    mw::Block::Ptr mwebBlock = builder->Build();
    BOOST_REQUIRE(mwebBlock != nullptr);
    BOOST_CHECK_EQUAL(mwebBlock->GetTotalFee(), 10);

    const CTransaction peginTx =
        MWEB::Wallet::CreatePegInTransaction(mwtx, std::vector<CTxIn>(1));
    const uint256 prevHogExHash = uint256S("0x1234");

    // coinbase, peg-in tx, HogEx(last). The HogEx spends the previous HogAddr
    // then the block's peg-in output, and pays the remaining pool to its HogAddr.
    auto makeBlock = [&](const COutPoint& rollover, CAmount hogAddrValue) {
        CBlock block;
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        coinbase.vin[0].prevout.SetNull();
        coinbase.vout.resize(1);
        block.vtx.push_back(MakeTransactionRef(coinbase));
        block.vtx.push_back(MakeTransactionRef(peginTx));

        CMutableTransaction hogex;
        hogex.m_hogEx = true;
        hogex.vin.push_back(CTxIn(rollover));
        for (size_t n = 0; n < peginTx.vout.size(); n++) {
            if (peginTx.vout[n].scriptPubKey.IsMWEBPegin()) {
                hogex.vin.push_back(CTxIn(COutPoint(peginTx.GetHash(), (uint32_t)n)));
            }
        }
        hogex.vout.resize(1);
        hogex.vout[0].nValue = hogAddrValue;
        block.vtx.push_back(MakeTransactionRef(std::move(hogex)));
        block.mweb_block.m_block = mwebBlock;
        return block;
    };

    const COutPoint rollover(prevHogExHash, 0);

    // Pool was empty, 100 pegs in, 10 is fee: the HogAddr must hold 90.
    {
        CValidationState state;
        BOOST_CHECK(MWEB::Node::CheckHogEx(makeBlock(rollover, 90), prevHogExHash,
                                           /*prev_mweb_amount=*/0, /*is_first_hogex=*/false, state));
    }

    // Under-funding the HogAddr leaves the difference as HogEx fee for the miner.
    {
        CValidationState state;
        BOOST_CHECK(!MWEB::Node::CheckHogEx(makeBlock(rollover, 80), prevHogExHash,
                                            0, false, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-hogex-amount");
        BOOST_CHECK(state.CorruptionPossible());
    }

    // Claiming more than the pool holds.
    {
        CValidationState state;
        BOOST_CHECK(!MWEB::Node::CheckHogEx(makeBlock(rollover, 95), prevHogExHash,
                                            0, false, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-hogex-amount");
        BOOST_CHECK(state.CorruptionPossible());
    }

    // Funding the new pool from somewhere other than the previous HogAddr.
    {
        CValidationState state;
        const COutPoint elsewhere(uint256S("0xbeef"), 0);
        BOOST_CHECK(!MWEB::Node::CheckHogEx(makeBlock(elsewhere, 90), prevHogExHash,
                                            0, false, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-hogex-prevout");
    }
}

// MWEB: the HogEx marker is the flag-8 serialization bit and CTransaction::
// ComputeHash serializes with SERIALIZE_NO_MWEB, so neither the marker nor the
// extension block is committed by the canonical merkle root. A peer can move a
// marker or swap the body and the block hash is unchanged. Those rejections must
// set corruptionPossible, because AcceptBlock marks BLOCK_FAILED_VALID only when
// it is clear, and the honest block shares the hash. Marker placement is checked
// before the pegin-in-HogEx rule for the same reason: that rule is real consensus
// and must not fire on a moved marker.
BOOST_AUTO_TEST_CASE(mweb_mutated_block_is_not_permanently_invalid)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // Peg in 100 with a fee of 10, so the HogAddr must hold 90.
    const mw::Transaction mwtx =
        mw::wallet::TxBuilder::Build({}, {{90, blind(0xC1)}}, 10, /*pegin=*/100, blind(0xC2));
    auto builder = mw::BlockBuilder::Create(1, nullptr, mw::MWEBState());
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(mwtx), mwtx.GetPegIns()));
    mw::Block::Ptr mwebBlock = builder->Build();
    BOOST_REQUIRE(mwebBlock != nullptr);

    // A real input: a default CTxIn has a null prevout, which would make the
    // peg-in transaction read as a coinbase and trip the pegin-in-coinbase rule.
    const CTransaction peginTx = MWEB::Wallet::CreatePegInTransaction(
        mwtx, std::vector<CTxIn>(1, CTxIn(COutPoint(uint256S("0x02"), 0))));

    // MWEB configured and already latched, so the test needs no version chain.
    Consensus::Params consensus = Params().GetConsensus(1);
    // MWEB requires SegWit, so both are configured and both latched.
    consensus.nSegwitStartHeight = 0;
    consensus.nSegwitEnforceVersion = 5;
    consensus.nMwebStartHeight = 0;
    consensus.nMwebEnforceVersion = 6;

    CBlockIndex prev;
    prev.nHeight = 0; // the MWEB block above is height 1
    prev.mweb_amount = 0;
    prev.fSegwitLatched = true;
    prev.fSegwitLatchComputed = true;
    prev.fMwebLatched = true;
    prev.fMwebLatchComputed = true;

    // This is the first HogEx (prev.pprev is null, so MWEB was inactive), which
    // means every HogEx input is a peg-in and there is no pool to roll forward.
    const CScript hogAddr = CScript()
        << CScript::EncodeOP_N(MWEB_HOG_ADDR_WITNESS_VERSION) << mwebBlock->GetHash().vec();

    auto makeBlock = [&](bool mark_pegin, bool mark_hogex, const mw::Block::CPtr& body) {
        CBlock block;
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        coinbase.vin[0].prevout.SetNull();
        coinbase.vout.resize(1);
        block.vtx.push_back(MakeTransactionRef(coinbase));

        CMutableTransaction pegin(peginTx);
        pegin.m_hogEx = mark_pegin;
        block.vtx.push_back(MakeTransactionRef(pegin));

        CMutableTransaction hogex;
        hogex.m_hogEx = mark_hogex;
        for (size_t n = 0; n < peginTx.vout.size(); n++) {
            if (peginTx.vout[n].scriptPubKey.IsMWEBPegin()) {
                hogex.vin.push_back(CTxIn(COutPoint(peginTx.GetHash(), (uint32_t)n)));
            }
        }
        hogex.vout.resize(1);
        hogex.vout[0].nValue = 90;
        hogex.vout[0].scriptPubKey = hogAddr;
        block.vtx.push_back(MakeTransactionRef(std::move(hogex)));
        block.mweb_block.m_block = body;
        return block;
    };

    const CBlock valid = makeBlock(/*mark_pegin=*/false, /*mark_hogex=*/true, mwebBlock);

    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(MWEB::Node::ContextualCheckBlock(valid, consensus, &prev, state));
    }

    // Adding a marker to the peg-in transaction leaves the canonical hash alone.
    const CBlock marked_pegin = makeBlock(true, true, mwebBlock);
    BOOST_CHECK(marked_pegin.GetHash() == valid.GetHash());

    // Without the reorder this rejects as bad-tx-unexpected-pegin, which is a
    // consensus verdict and poisons the hash the honest block also has.
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(marked_pegin, consensus, &prev, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-hogex-position");
        BOOST_CHECK(state.CorruptionPossible());
    }

    // Stripping the marker off the last transaction, likewise uncommitted.
    {
        LOCK(cs_main);
        CValidationState state;
        const CBlock no_marker = makeBlock(false, false, mwebBlock);
        BOOST_CHECK(no_marker.GetHash() == valid.GetHash());
        BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(no_marker, consensus, &prev, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-hogex-missing");
        BOOST_CHECK(state.CorruptionPossible());
    }

    // The block as a peer that does not offer NODE_MWEB is given it and passes it on:
    // written with SERIALIZE_NO_MWEB, so with neither the marker nor the extension block,
    // and with the merkle root of the honest block. Refused as bad-pegin-no-mweb this was
    // a verdict on that hash, and the whole block arriving afterwards was a duplicate of
    // an invalid one.
    {
        LOCK(cs_main);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_NO_MWEB);
        ss << valid;
        CBlock short_copy;
        ss >> short_copy;
        BOOST_CHECK(BlockMerkleRoot(short_copy) == BlockMerkleRoot(valid));
        BOOST_CHECK(short_copy.mweb_block.IsNull());
        BOOST_CHECK(!short_copy.vtx.back()->IsHogEx());
        CValidationState state;
        BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(short_copy, consensus, &prev, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "mweb-missing");
        BOOST_CHECK(state.CorruptionPossible());

        // The same with no peg-in in the block, which is a HogEx that only rolls the pool
        // forward. Nothing here refused that copy, so it was written to disk and refused
        // on connect as bad-txns-spends-mweb-output, and the copy on disk outlived
        // reconsiderblock, a restart and -reindex.
        CBlock rolled(short_copy);
        rolled.vtx.erase(rolled.vtx.begin() + 1);
        CValidationState state2;
        BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(rolled, consensus, &prev, state2));
        BOOST_CHECK_EQUAL(state2.GetRejectReason(), "mweb-missing");
        BOOST_CHECK(state2.CorruptionPossible());

        // What is still a block with no extension block: one whose last transaction
        // pays something else first, and a coinbase alone.
        CBlock ordinary(rolled);
        CMutableTransaction last(*ordinary.vtx.back());
        last.vout[0].scriptPubKey = CScript() << OP_TRUE;
        ordinary.vtx.back() = MakeTransactionRef(last);
        CValidationState state3;
        BOOST_CHECK(MWEB::Node::ContextualCheckBlock(ordinary, consensus, &prev, state3));
        CBlock alone(rolled);
        alone.vtx.resize(1);
        CValidationState state4;
        BOOST_CHECK(MWEB::Node::ContextualCheckBlock(alone, consensus, &prev, state4));

        // Either one with a marker and an extension block added, which leave its hash alone.
        for (const CBlock& base : {ordinary, alone}) {
            CBlock padded(base);
            CMutableTransaction marked(*padded.vtx.back());
            marked.m_hogEx = true;
            padded.vtx.back() = MakeTransactionRef(marked);
            padded.mweb_block.m_block = mwebBlock;
            BOOST_CHECK(padded.GetHash() == base.GetHash());
            BOOST_CHECK(BlockMerkleRoot(padded) == BlockMerkleRoot(base));
            CValidationState state5;
            BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(padded, consensus, &prev, state5));
            BOOST_CHECK_EQUAL(state5.GetRejectReason(), "bad-hogex");
            BOOST_CHECK(state5.CorruptionPossible());
        }
    }

    // A kernel whose feature bit is set over an empty field. Swapped into the
    // body under the honest header, so it arrives with the honest block's hash
    // and must be rejected as mutation rather than marked permanently invalid.
    {
        auto with_kernel = [&](const mw::Kernel& k) {
            std::vector<mw::Kernel> kers;
            kers.push_back(k);
            std::vector<mw::Input> ins = mwebBlock->GetInputs();
            std::vector<mw::Output> outs = mwebBlock->GetOutputs();
            return std::make_shared<mw::Block>(
                mwebBlock->GetHeader(),
                mw::TxBody(std::move(ins), std::move(outs), std::move(kers)));
        };
        const mw::Kernel& good = mwebBlock->GetKernels().front();

        const mw::Kernel empty_pegout(
            good.GetFeatures() | mw::Kernel::PEGOUT_FEATURE_BIT, good.GetFee(),
            good.GetPegIn(), std::vector<mw::PegOutCoin>(), good.GetLockHeight(),
            good.GetExcess(), good.GetSignature());
        BOOST_CHECK(!empty_pegout.HasCanonicalPegOutFeature());
        BOOST_CHECK(good.HasCanonicalPegOutFeature());

        LOCK(cs_main);
        CValidationState state;
        const CBlock mutated = makeBlock(false, true, with_kernel(empty_pegout));
        BOOST_CHECK(mutated.GetHash() == valid.GetHash());
        BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(mutated, consensus, &prev, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-mweb-empty-pegout");
        BOOST_CHECK(state.CorruptionPossible());

        const mw::Kernel empty_extradata(
            good.GetFeatures() | mw::Kernel::EXTRA_DATA_FEATURE_BIT, good.GetFee(),
            good.GetPegIn(), good.GetLockHeight(), good.GetExcess(), good.GetSignature());
        BOOST_CHECK(!empty_extradata.HasCanonicalExtraDataFeature());
        BOOST_CHECK(good.HasCanonicalExtraDataFeature());

        CValidationState state2;
        const CBlock mutated2 = makeBlock(false, true, with_kernel(empty_extradata));
        BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(mutated2, consensus, &prev, state2));
        BOOST_CHECK_EQUAL(state2.GetRejectReason(), "bad-mweb-empty-extradata");
        BOOST_CHECK(state2.CorruptionPossible());
    }

    // A body that disagrees with the header the HogAddr commits to. The HogAddr
    // pins the header hash, not the body, so this is mutation and not invalidity.
    // The substituted block balances and differs only in its blinds: the builder
    // refuses to stage a transaction that leaves the staged set unable to
    // balance, so an unbalanced body cannot be obtained from it.
    {
        LOCK(cs_main);
        CValidationState state;
        const auto other = mw::wallet::TxBuilder::Build(
            {}, {{90, blind(0xD1)}}, 10, /*pegin=*/100, blind(0xD2));
        auto other_builder = mw::BlockBuilder::Create(1, nullptr, mw::MWEBState());
        BOOST_REQUIRE(other_builder->AddTransaction(
            std::make_shared<mw::Transaction>(other), other.GetPegIns()));
        const CBlock swapped = makeBlock(false, true, other_builder->Build());
        BOOST_CHECK(swapped.GetHash() == valid.GetHash());
        BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(swapped, consensus, &prev, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "mweb-hash-mismatch");
        BOOST_CHECK(state.CorruptionPossible());
    }
}

// An extension block that has been added to. Nothing under the block hash says which inputs,
// outputs and kernels it has: the header's roots are checked against the state, when the block
// connects. So what a peer adds to the extension block of a valid block passes every check
// made before the block is stored, and what refuses it afterwards must not be a verdict on a
// hash the valid block has too.
BOOST_AUTO_TEST_CASE(mweb_body_added_to_is_refused_as_a_copy)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };
    auto key = [](uint8_t b) { return mw::SecretKey(std::vector<uint8_t>(32, b)); };

    // Peg in 100 with a fee of 10, so the HogAddr holds 90.
    const mw::Transaction mwtx =
        mw::wallet::TxBuilder::Build({}, {{90, blind(0xC1)}}, 10, /*pegin=*/100, blind(0xC2));
    auto builder = mw::BlockBuilder::Create(1, nullptr, mw::MWEBState());
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(mwtx), mwtx.GetPegIns()));
    mw::Block::Ptr mwebBlock = builder->Build();
    BOOST_REQUIRE(mwebBlock != nullptr);
    const CTransaction peginTx = MWEB::Wallet::CreatePegInTransaction(
        mwtx, std::vector<CTxIn>(1, CTxIn(COutPoint(uint256S("0x02"), 0))));

    Consensus::Params consensus = Params().GetConsensus(1);
    // MWEB requires SegWit, so both are configured and both latched.
    consensus.nSegwitStartHeight = 0;
    consensus.nSegwitEnforceVersion = 5;
    consensus.nMwebStartHeight = 0;
    consensus.nMwebEnforceVersion = 6;
    CBlockIndex prev;
    prev.nHeight = 0;
    prev.mweb_amount = 0;
    prev.fSegwitLatched = true;
    prev.fSegwitLatchComputed = true;
    prev.fMwebLatched = true;
    prev.fMwebLatchComputed = true;
    const CScript hogAddr = CScript()
        << CScript::EncodeOP_N(MWEB_HOG_ADDR_WITNESS_VERSION) << mwebBlock->GetHash().vec();

    auto makeBlock = [&](const mw::Block::CPtr& body) {
        CBlock block;
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        coinbase.vin[0].prevout.SetNull();
        coinbase.vout.resize(1);
        block.vtx.push_back(MakeTransactionRef(coinbase));
        block.vtx.push_back(MakeTransactionRef(CMutableTransaction(peginTx)));
        CMutableTransaction hogex;
        hogex.m_hogEx = true;
        for (size_t n = 0; n < peginTx.vout.size(); n++) {
            if (peginTx.vout[n].scriptPubKey.IsMWEBPegin())
                hogex.vin.push_back(CTxIn(COutPoint(peginTx.GetHash(), (uint32_t)n)));
        }
        hogex.vout.resize(1);
        hogex.vout[0].nValue = 90;
        hogex.vout[0].scriptPubKey = hogAddr;
        block.vtx.push_back(MakeTransactionRef(std::move(hogex)));
        block.mweb_block.m_block = body;
        return block;
    };
    auto input = [](const mw::Hash& id, const mw::Commitment& c, const mw::SecretKey& owner) {
        const mw::PublicKey pub = mw::Keys::PublicKeyFrom(owner);
        const mw::Input unsigned_in(0, id, c, mw::PublicKey(), pub, mw::Signature());
        return mw::Input(0, id, c, mw::PublicKey(), pub,
                         mw::Schnorr::Sign(owner, unsigned_in.GetSignatureMessage().data()));
    };
    auto output = [](uint64_t value, const mw::BlindingFactor& r, const mw::SecretKey& sender) {
        const mw::Commitment c = mw::Pedersen::Commit(value, r);
        const mw::PublicKey pub = mw::Keys::PublicKeyFrom(sender);
        auto proof = std::make_shared<mw::RangeProof>(mw::Bulletproof::Prove(value, r));
        const mw::Output unsigned_out(c, pub, pub, mw::OutputMessage(), proof, mw::Signature());
        return mw::Output(c, pub, pub, mw::OutputMessage(), proof,
                          mw::Schnorr::Sign(sender, unsigned_out.GetSignatureMessage().data()));
    };
    auto added = [&](const std::vector<mw::Input>& more_in, const std::vector<mw::Output>& more_out,
                     const std::vector<mw::Kernel>& more_kernels) {
        std::vector<mw::Input> ins = mwebBlock->GetInputs();
        std::vector<mw::Output> outs = mwebBlock->GetOutputs();
        std::vector<mw::Kernel> kers = mwebBlock->GetKernels();
        ins.insert(ins.end(), more_in.begin(), more_in.end());
        outs.insert(outs.end(), more_out.begin(), more_out.end());
        kers.insert(kers.end(), more_kernels.begin(), more_kernels.end());
        std::sort(ins.begin(), ins.end(), [](const mw::Input& a, const mw::Input& b) { return a.GetHash() < b.GetHash(); });
        std::sort(outs.begin(), outs.end(), [](const mw::Output& a, const mw::Output& b) { return a.GetHash() < b.GetHash(); });
        std::sort(kers.begin(), kers.end(), [](const mw::Kernel& a, const mw::Kernel& b) { return a.GetHash() < b.GetHash(); });
        return std::make_shared<mw::Block>(
            mwebBlock->GetHeader(), mw::TxBody(std::move(ins), std::move(outs), std::move(kers)));
    };

    const CBlock valid = makeBlock(mwebBlock);
    const mw::Hash nothing(std::vector<uint8_t>(32, 0xE3)); // the ID of no output

    // An input and an output that no kernel accounts for. One commitment, so they cancel in
    // the kernel sum; one key, the owner key of the first and the sender key of the second,
    // so they cancel in the stealth sum; and an input may name any output until the state is
    // asked for it.
    {
        const mw::BlindingFactor r = blind(0xE1);
        const mw::Block::CPtr body = added({input(nothing, mw::Pedersen::Commit(7, r), key(0xE2))},
                                           {output(7, r, key(0xE2))}, {});
        const CBlock block = makeBlock(body);
        BOOST_CHECK(BlockMerkleRoot(block) == BlockMerkleRoot(valid));
        {
            LOCK(cs_main);
            CValidationState state;
            BOOST_CHECK(MWEB::Node::ContextualCheckBlock(block, consensus, &prev, state));
            BOOST_CHECK(MWEB::Node::CheckHogEx(block, uint256(), 0, /*is_first_hogex=*/true, state));
        }
        // It is the state that refuses it, and ConnectBlock reports that as bad-mweb-connect
        // with corruption possible, which mweb-changed-body.py holds it to on a node.
        CMWEBStateDB db(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
        std::vector<UTXO> spent;
        std::vector<mw::Hash> created;
        BOOST_CHECK(db.ConnectBlock(*body, nullptr, spent, created) == CMWEBStateDB::ConnectResult::INVALID);
        CMWEBStateDB db2(1 << 20, /*fMemory=*/true, /*fWipe=*/true);
        BOOST_CHECK(db2.ConnectBlock(*mwebBlock, nullptr, spent, created) == CMWEBStateDB::ConnectResult::OK);
    }

    // A whole transaction of the same kind, with a kernel that carries a fee of 3. No offset,
    // so its excess is the difference of the two blinds, and its stealth blind is the sender
    // key less the owner key, so neither of the header's offsets moves. The fee the HogEx is
    // checked against is read off the kernels, so this one fails the accounting, which is not
    // a verdict either.
    {
        const mw::BlindingFactor r1 = blind(0xF1), r2 = blind(0xF2);
        const mw::SecretKey owner = key(0xF3), sender = key(0xF4);
        const mw::SecretKey stealthBlind = mw::Keys::AddSecretKeys(sender, mw::Keys::NegateSecretKey(owner));
        const mw::SecretKey excess =
            mw::Keys::AddSecretKeys(mw::SecretKey(r2.vec()), mw::Keys::NegateSecretKey(mw::SecretKey(r1.vec())));
        const mw::Commitment excessCommit = mw::Pedersen::Commit(0, mw::BlindingFactor(excess.vec()));
        const uint8_t features = mw::Kernel::FEE_FEATURE_BIT | mw::Kernel::STEALTH_EXCESS_FEATURE_BIT;
        const mw::PublicKey stealthExcess = mw::Keys::PublicKeyFrom(stealthBlind);
        const mw::SecretKey sigKey = mw::Keys::AddSecretKeys(
            mw::Keys::MulSecretKeys(excess, mw::StealthExcessCoefficient(mw::Pedersen::ToPublicKey(excessCommit), stealthExcess)),
            stealthBlind);
        const mw::Hash message = mw::Kernel(features, 3, 0, std::vector<mw::PegOutCoin>(), 0, stealthExcess,
                                            excessCommit, mw::Signature()).GetSignatureMessage();
        const mw::Kernel kernel(features, 3, 0, std::vector<mw::PegOutCoin>(), 0, stealthExcess, excessCommit,
                                mw::Schnorr::Sign(sigKey, message.data()));

        const mw::Block::CPtr body = added({input(nothing, mw::Pedersen::Commit(9, r1), owner)},
                                           {output(6, r2, sender)}, {kernel});
        BOOST_CHECK_EQUAL(body->GetTotalFee(), 13);
        const CBlock block = makeBlock(body);
        BOOST_CHECK(BlockMerkleRoot(block) == BlockMerkleRoot(valid));
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(MWEB::Node::ContextualCheckBlock(block, consensus, &prev, state));
        BOOST_CHECK(!MWEB::Node::CheckHogEx(block, uint256(), 0, /*is_first_hogex=*/true, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-hogex-amount");
        BOOST_CHECK(state.CorruptionPossible());
    }
}

// MWEB relay policy: a peg-in transaction must name exactly the kernels its MWEB
// data carries, and a relayed MWEB transaction is bounded well below the
// consensus limits so a peer cannot buy a block's worth of verification free.
BOOST_AUTO_TEST_CASE(mweb_policy_standardness)
{
    // a stealth output, since relay asks an output for the standard fields
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(mw::SecretKey(std::vector<uint8_t>(32, 0xB1))),
                                          mw::Keys::PublicKeyFrom(mw::SecretKey(std::vector<uint8_t>(32, 0xB2)))};
    const mw::Transaction mwtx = MWEB::Wallet::BuildPegIn(100, 10, addr).tx;
    const CTransaction peginTx =
        MWEB::Wallet::CreatePegInTransaction(mwtx, std::vector<CTxIn>(1));

    std::string reason;
    BOOST_CHECK(MWEB::Policy::IsStandardTx(peginTx, reason));
    BOOST_CHECK(reason.empty());
    BOOST_CHECK(MWEB::Policy::CheckWeight(peginTx, reason));

    // Re-point the canonical peg-in output at a kernel the MWEB data does not
    // carry. The MWEB side still balances; only the pairing is wrong.
    CMutableTransaction mismatched(peginTx);
    bool repointed = false;
    for (CTxOut& out : mismatched.vout) {
        if (out.scriptPubKey.IsMWEBPegin()) {
            out.scriptPubKey = GetScriptForMWEBPegin(mw::Hash(std::vector<uint8_t>(32, 0xCD)));
            repointed = true;
        }
    }
    BOOST_REQUIRE(repointed);
    reason.clear();
    BOOST_CHECK(!MWEB::Policy::IsStandardTx(CTransaction(mismatched), reason));
    BOOST_CHECK_EQUAL(reason, "kernel-mismatch");

    // Dropping the canonical peg-in output entirely is the same failure: the
    // kernel is funded by nothing on the canonical side.
    CMutableTransaction dropped(peginTx);
    dropped.vout.clear();
    dropped.vout.push_back(CTxOut(1, CScript() << OP_TRUE));
    reason.clear();
    BOOST_CHECK(!MWEB::Policy::IsStandardTx(CTransaction(dropped), reason));
    BOOST_CHECK_EQUAL(reason, "kernel-mismatch");
}

// MWEB: the wallet's peg-in builder produces a valid, balanced MWEB transaction
// creating one output worth (amount - fee), with fresh randomness each call.
BOOST_AUTO_TEST_CASE(mweb_wallet_build_pegin)
{
    const CAmount amount = 100 * COIN;
    const CAmount fee = 100000;

    MWEB::Wallet::PegInResult r = MWEB::Wallet::BuildPegIn(amount, fee);
    BOOST_CHECK(r.outputValue == amount - fee);
    BOOST_REQUIRE(r.tx.GetPegIns().size() == 1);
    BOOST_CHECK(r.tx.GetPegIns().front().GetAmount() == amount);
    BOOST_CHECK(r.tx.GetOutputs().size() == 1);
    BOOST_CHECK_NO_THROW(r.tx.Validate()); // balanced values + sound crypto

    // Fresh randomness each call -> a different kernel.
    MWEB::Wallet::PegInResult r2 = MWEB::Wallet::BuildPegIn(amount, fee);
    BOOST_CHECK(r.tx.GetPegIns().front().GetKernelID() != r2.tx.GetPegIns().front().GetKernelID());

    // The peg-in amount must exceed the fee.
    BOOST_CHECK_THROW(MWEB::Wallet::BuildPegIn(fee, fee), std::runtime_error);
}

// MWEB: a tracked output can be spent. Spending references the output by its real
// output ID (a hash of the whole output), so the accumulator finds and spends it;
// an input built with only the commitment hash would not match the added output.
BOOST_AUTO_TEST_CASE(mweb_spend_tracked_output)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // Peg in to create an MWEB output the wallet owns (knows value + blind + ID).
    MWEB::Wallet::PegInResult peg = MWEB::Wallet::BuildPegIn(100 * COIN, 100000);
    BOOST_REQUIRE(peg.tx.GetOutputs().size() == 1);
    const mw::Hash outID = peg.tx.GetOutputs()[0].GetOutputID();

    // Accumulate it, as connecting the peg-in block would.
    mw::MWEBState state;
    const uint64_t leaf = state.AddOutput(outID).Get();
    BOOST_CHECK(state.IsUnspent(leaf));

    // Spend it: input is the tracked coin carrying its real output ID; output is a
    // new coin worth value - fee.
    const CAmount fee2 = 100000;
    const mw::wallet::Coin inCoin{ (uint64_t)peg.outputValue, peg.outputBlind, outID, MwebKey(0x57) };
    const mw::wallet::Coin outCoin{ (uint64_t)(peg.outputValue - fee2), blind(0x55) };
    const mw::Transaction spend =
        mw::wallet::TxBuilder::Build({inCoin}, {outCoin}, fee2, blind(0x56));

    // The input references the real output; the tx balances; the accumulator spends it.
    BOOST_REQUIRE(spend.GetInputs().size() == 1);
    BOOST_CHECK(spend.GetInputs()[0].GetOutputID() == outID);
    BOOST_CHECK_NO_THROW(spend.Validate());
    BOOST_CHECK(state.SpendByOutputID(spend.GetInputs()[0].GetOutputID()));
    BOOST_CHECK(!state.IsUnspent(leaf));

    // An input that does not carry the output ID falls back to the commitment hash
    // and so cannot spend the accumulated output.
    const mw::wallet::Coin noId{ (uint64_t)peg.outputValue, peg.outputBlind, mw::Hash(), MwebKey(0x57) };
    const mw::Transaction badSpend =
        mw::wallet::TxBuilder::Build({noId}, {outCoin}, fee2, blind(0x56));
    mw::MWEBState fresh;
    fresh.AddOutput(outID);
    BOOST_CHECK(badSpend.GetInputs()[0].GetOutputID() != outID);
    BOOST_CHECK(!fresh.SpendByOutputID(badSpend.GetInputs()[0].GetOutputID()));
}

/* MWEB is not active on a chain where SegWit is not, whatever its own parameters say. Without
   the check in IsMWEBEnabled, a chain configured with MWEB and without SegWit, or with MWEB's
   start height below SegWit's, latches MWEB on version-6 blocks while SegWit stays off: consensus
   then enforces the extension block rules and the miner, which requires both, never builds one. */
BOOST_AUTO_TEST_CASE(mweb_requires_segwit_whatever_the_parameters)
{
    Consensus::Params consensus = Params().GetConsensus(1);
    consensus.nDeploymentThreshold = 3;
    consensus.nMajorityWindow = 4;
    consensus.nDeploymentLockIn = 0;

    // Four version-6 blocks: a supermajority for both rungs of the ladder.
    std::vector<CBlockIndex> chain(4);
    for (size_t i = 0; i < chain.size(); i++) {
        chain[i].nHeight = i;
        chain[i].nVersion = 6;
        chain[i].pprev = i ? &chain[i - 1] : NULL;
    }
    auto reset = [&]() {
        for (CBlockIndex& b : chain) {
            b.fSegwitLatched = b.fSegwitLatchComputed = false;
            b.fMwebLatched = b.fMwebLatchComputed = false;
        }
    };
    const CBlockIndex* tip = &chain.back();

    // SegWit not configured at all.
    consensus.nSegwitStartHeight = 0;
    consensus.nSegwitEnforceVersion = 0;
    consensus.nMwebStartHeight = 0;
    consensus.nMwebEnforceVersion = 6;
    reset();
    BOOST_CHECK(!IsWitnessEnabled(tip, consensus));
    BOOST_CHECK(!IsMWEBEnabled(tip, consensus));

    // SegWit configured but starting after the tip, MWEB starting at once.
    consensus.nSegwitEnforceVersion = 5;
    consensus.nSegwitStartHeight = 100;
    reset();
    BOOST_CHECK(!IsWitnessEnabled(tip, consensus));
    BOOST_CHECK(!IsMWEBEnabled(tip, consensus));

    // MWEB's version below SegWit's: version-6 blocks do not reach a SegWit version of 7.
    consensus.nSegwitStartHeight = 0;
    consensus.nSegwitEnforceVersion = 7;
    reset();
    BOOST_CHECK(!IsWitnessEnabled(tip, consensus));
    BOOST_CHECK(!IsMWEBEnabled(tip, consensus));

    // Ordered parameters: both active.
    consensus.nSegwitEnforceVersion = 5;
    reset();
    BOOST_CHECK(IsWitnessEnabled(tip, consensus));
    BOOST_CHECK(IsMWEBEnabled(tip, consensus));
}

// Undo records are read by their size: one written by 1.14, which has no MWEB undo data, and one
// for a block with an extension block both read back, and a block without one is written as
// 1.14 writes it.
BOOST_FIXTURE_TEST_CASE(mweb_undo_reads_records_of_either_kind, TestingSetup)
{
    CBlockUndo plain;
    plain.vtxundo.resize(1);
    plain.vtxundo[0].vprevout.push_back(CTxInUndo(CTxOut(5 * COIN, CScript() << OP_TRUE), false, 7, 1));
    CDataStream ss114(SER_DISK, CLIENT_VERSION);
    ss114 << plain.vtxundo;
    CDataStream ssPlain(SER_DISK, CLIENT_VERSION);
    ssPlain << plain;
    BOOST_CHECK(ssPlain.str() == ss114.str());

    CBlockUndo withMweb(plain);
    withMweb.mweb_undo = mw::BlockUndo(nullptr, {}, {mw::Hash(std::vector<uint8_t>(32, 0x42))});
    withMweb.fMweb = true;
    CDataStream ssMweb(SER_DISK, CLIENT_VERSION);
    ssMweb << withMweb;

    // two records back to back in one rev file, each as UndoWriteToDisk lays it out
    const uint256 hashBlock = uint256S("0x99");
    const CDiskBlockPos first(99, 8);
    FILE* file = fopen(GetBlockPosFilename(first, "rev").string().c_str(), "wb");
    BOOST_REQUIRE(file != NULL);
    CDiskBlockPos second(99, 0);
    {
        CAutoFile out(file, SER_DISK, CLIENT_VERSION);
        for (const CDataStream* rec : {&ss114, &ssMweb}) {
            out << FLATDATA(Params().MessageStart()) << (unsigned int)rec->size();
            if (rec == &ssMweb) second.nPos = ftell(out.Get());
            out.write(rec->data(), rec->size());
            CHashWriter hasher(SER_GETHASH, PROTOCOL_VERSION);
            hasher << hashBlock;
            hasher.write(rec->data(), rec->size());
            out << hasher.GetHash();
        }
    }

    CBlockUndo read;
    BOOST_CHECK(UndoReadFromDisk(read, first, hashBlock));
    BOOST_CHECK(!read.fMweb);
    BOOST_CHECK_EQUAL(read.vtxundo.size(), 1U);
    BOOST_CHECK(read.vtxundo[0].vprevout[0].txout == plain.vtxundo[0].vprevout[0].txout);

    CBlockUndo read2;
    BOOST_CHECK(UndoReadFromDisk(read2, second, hashBlock));
    BOOST_CHECK(read2.fMweb);
    BOOST_CHECK_EQUAL(read2.mweb_undo.GetCoinsAdded().size(), 1U);

    // a wrong block hash still fails the checksum
    BOOST_CHECK(!UndoReadFromDisk(read, first, uint256S("0x98")));
}


// MWEB: CheckBlock's size rule serializes a block with its extension block and without its
// witnesses, and GetBlockWeight serialized it with its witnesses and without its extension block.
// Each was within 1,000,000 bytes while the block was not: about a megabyte of witness and a
// megabyte of extension block passed both. The weight counts the extension block too.
BOOST_AUTO_TEST_CASE(mweb_extension_block_counts_toward_block_weight)
{
    auto blind = [](uint8_t b) { return mw::BlindingFactor(std::vector<uint8_t>(32, b)); };

    // a peg-in of 600 outputs: about half a megabyte of extension block
    std::vector<mw::wallet::Coin> outputs;
    for (int i = 0; i < 600; i++)
        { mw::wallet::Coin c{}; c.value = 1000; c.blind = blind((uint8_t)(i % 250 + 1)); outputs.push_back(c); }
    const mw::Transaction mwtx =
        mw::wallet::TxBuilder::Build({}, outputs, 10, /*pegin=*/600 * 1000 + 10, blind(0xC2));
    auto builder = mw::BlockBuilder::Create(1, nullptr, mw::MWEBState());
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(mwtx), mwtx.GetPegIns()));
    mw::Block::Ptr mwebBlock = builder->Build();
    BOOST_REQUIRE(mwebBlock != nullptr);

    CBlock block;
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vout.resize(1);
    block.vtx.push_back(MakeTransactionRef(coinbase));
    // and a transaction carrying about half a megabyte of witness
    CMutableTransaction witnessed;
    witnessed.vin.resize(1);
    witnessed.vin[0].prevout = COutPoint(uint256S("0x01"), 0);
    witnessed.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(520000, 0x42));
    witnessed.vout.resize(1);
    witnessed.vout[0].scriptPubKey = CScript() << OP_1;
    block.vtx.push_back(MakeTransactionRef(witnessed));
    CMutableTransaction hogex;
    hogex.m_hogEx = true;
    hogex.vin.push_back(CTxIn(COutPoint(uint256S("0x02"), 0)));
    hogex.vout.resize(1);
    hogex.vout[0].scriptPubKey = CScript() << CScript::EncodeOP_N(MWEB_HOG_ADDR_WITNESS_VERSION) << mwebBlock->GetHash().vec();
    block.vtx.push_back(MakeTransactionRef(std::move(hogex)));
    block.mweb_block.m_block = mwebBlock;

    const int64_t nBase = ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
    const int64_t nFull = ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
    const int64_t nWeight = GetBlockWeight(block);
    BOOST_TEST_MESSAGE("size without witnesses " << nBase << ", weight " << nWeight << ", size " << nFull);
    BOOST_CHECK(nBase <= (int64_t)MAX_BLOCK_BASE_SIZE);
    BOOST_CHECK(nFull > (int64_t)MAX_BLOCK_WEIGHT);
    BOOST_CHECK_EQUAL(nWeight, nFull);
    BOOST_CHECK(nWeight > (int64_t)MAX_BLOCK_WEIGHT);
}

BOOST_AUTO_TEST_SUITE_END()
