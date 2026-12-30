// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2021-2022 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include "uint256.h"
#include <limits>
#include <map>
#include <string>

namespace Consensus {

enum DeploymentPos
{
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_CSV, // Deployment of BIP68, BIP112, and BIP113.
    DEPLOYMENT_SEGWIT, // Deployment of BIP141, BIP143, and BIP147.
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in versionbits.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit;
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime;
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /** Used to check majorities for block version upgrade */
    int nMajorityEnforceBlockUpgrade;
    int nMajorityRejectBlockOutdated;
    int nMajorityWindow;
    /** Signalling blocks in nMajorityWindow at which a deployment locks in. */
    int nDeploymentThreshold = 0;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * (nPowTargetTimespan / nPowTargetSpacing) which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t nRuleChangeActivationThreshold;
    uint32_t nMinerConfirmationWindow;
    BIP9Deployment vDeployments[MAX_VERSION_BITS_DEPLOYMENTS];
    uint32_t nCoinbaseMaturity;
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }

    /** Dogecoin-specific parameters */
    bool fDigishieldDifficultyCalculation;
    bool fPowAllowDigishieldMinDifficultyBlocks; // Allow minimum difficulty blocks where a retarget would normally occur
    bool fSimplifiedRewards; // Use block height derived rewards rather than previous block hash derived

    uint256 nMinimumChainWork;
    uint256 defaultAssumeValid;

    /** Auxpow parameters */
    int32_t nAuxpowChainId;
    bool fStrictChainId;
    bool fAllowLegacyBlocks;
    bool fCheckSigPQ = false; // OP_NOP9 is OP_CHECKSIGPQVERIFY
    /**
     * OP_CHECKSIGPQVERIFY takes Falcon-512 as well as SLH-DSA-SHA2-128s. Falcon's
     * standard, FIPS 206, is a draft, so this is set on regtest only.
     */
    bool fCheckSigPQFalcon = false;
    /** OP_CHECKSIGPQVERIFY takes SHRINCS. Its BIP is a draft, so this is set on regtest only. */
    bool fCheckSigPQShrincs = false;
    /**
     * OP_CHECKSIGPQVERIFY also activates once blocks with this flag set in
     * the base version reach nDeploymentThreshold of nMajorityWindow,
     * at or after the start height, and stays active on every descendant.
     * The flag is tested on its own, so it says nothing about any other rule,
     * and it sits below the AuxPoW flag and chain ID. 0 means signalling is
     * not configured.
     */
    int nCheckSigPQStartHeight = 0;
    int nCheckSigPQSignalFlag = 0;
    /** Signalling cannot activate it for a block at or above this height. 0 is no expiry. */
    int nCheckSigPQExpiryHeight = 0;
    /** Blocks between signalling meeting the threshold and the opcode being enforced. */
    int nCheckSigPQLockIn = 0;
    /** A configured flag gives at least one window of notice. Regtest is exempt. */
    bool HasCheckSigPQLockInFloor() const { return nCheckSigPQSignalFlag == 0 || nCheckSigPQLockIn >= nMajorityWindow; }
    /**
     * Rescue of hashed outputs, doc/pq-rescue.md. Claims are indexed where
     * fPQClaimIndex is set. From nPQRescueHeight a spend of a hashed output
     * needs a claim at least nPQRescueClaimDepth blocks deep, and may leave at
     * most nPQRescueMaxFeePerInput of the claimed value unpaid per rescued
     * input and no more than the input holds, as fee. A claim that is not
     * opened stops counting once a later one has been open for
     * nPQRescueOpenWindow blocks. These are read from the parameters at height 0.
     */
    bool fPQClaimIndex = false;
    int nPQRescueHeight = std::numeric_limits<int>::max();
    int nPQRescueClaimDepth = 1440;
    int nPQRescueOpenWindow = 43200;
    int64_t nPQRescueMaxFeePerInput = 100000000;

    /** Height-aware consensus parameters */
    uint32_t nHeightEffective; // When these parameters come into use
    struct Params *pLeft = nullptr;      // Left hand branch
    struct Params *pRight = nullptr;     // Right hand branch
    const Consensus::Params *GetConsensus(uint32_t nTargetHeight) const;
};
} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
