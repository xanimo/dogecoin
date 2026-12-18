// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_PQKEYS_H
#define DOGECOIN_PQKEYS_H

#include <stdint.h>
#include <string>
#include <vector>

/**
 * Hardened derivation of post-quantum keys. None of the algorithms can derive a child
 * public key from a parent public key, so every step takes the parent secret, as in
 * SLIP-0010 for ed25519: a node is a 32-byte key and a 32-byte chain code, and the key
 * pair of an algorithm at a node is generated from a seed derived from both.
 */
struct CPQExtKey {
    unsigned char key[32];
    unsigned char chaincode[32];
    CPQExtKey();
    ~CPQExtKey();
};

static const size_t PQ_HD_SEED_MIN = 16;
static const size_t PQ_HD_SEED_MAX = 64;
static const size_t PQ_KEYGEN_SEED_SIZE = 48;

/** HMAC-SHA512 keyed "Dogecoin PQ seed" over the seed: the key, then the chain code. */
bool PQHDMaster(const unsigned char* seed, size_t len, CPQExtKey& master);
/** HMAC-SHA512 keyed with the chain code over 0x00, the key and the index with its top bit set. index is below 2^31. */
bool PQHDChild(const CPQExtKey& parent, uint32_t index, CPQExtKey& child);
/** The node at a path such as m/0'/3'/1', where every step is hardened and written with ' or h. */
bool PQHDPath(const CPQExtKey& master, const std::string& path, CPQExtKey& node);
/** The first 48 bytes of HMAC-SHA512 keyed with the chain code over 0x01, the key and the algorithm byte. */
void PQHDKeySeed(const CPQExtKey& node, unsigned char alg, unsigned char seed[PQ_KEYGEN_SEED_SIZE]);
/** The key pair an algorithm generates from a seed. ML-DSA reads its first 32 bytes. False for an unknown algorithm. */
bool PQKeyFromSeed(unsigned char alg, const unsigned char seed[PQ_KEYGEN_SEED_SIZE], std::vector<unsigned char>& pubkey, std::vector<unsigned char>& seckey);
/** The algorithm byte and the SHA256 of the public key. */
std::vector<unsigned char> PQCommitment(unsigned char alg, const std::vector<unsigned char>& pubkey);

/** Bech32m of the 33-byte commitment under the chain's prefix, with no version before it. Empty for another length. */
std::string EncodePQAddress(const std::string& hrp, const std::vector<unsigned char>& commit);
/** False unless str is such an address under this prefix. Says nothing of whether the algorithm is known. */
bool DecodePQAddress(const std::string& hrp, const std::string& str, std::vector<unsigned char>& commit);

class CScript;
class uint256;
/** Sign a post-quantum digest. The signature is of the algorithm's size, without the hash type. */
bool PQSignHash(unsigned char alg, const std::vector<unsigned char>& pubkey, const std::vector<unsigned char>& seckey, const uint256& hash, std::vector<unsigned char>& sig);
/** The pushes that spend an output: the signature with its hash type, then the public key, each cut to 520 bytes. */
CScript PQSpendScriptSig(unsigned char alg, const std::vector<unsigned char>& sigAndHashType, const std::vector<unsigned char>& pubkey);
/** A scriptSig of the size a spend of this commitment has, for fee estimation. Empty for no known algorithm. */
CScript PQDummyScriptSig(const std::vector<unsigned char>& commit);
/** The output script for a commitment, unless it names no algorithm or one this chain does not accept, whose outputs anyone can spend. */
bool PQOutputScript(const std::vector<unsigned char>& commit, bool fFalcon, bool fShrincs, CScript& script);

#endif // DOGECOIN_PQKEYS_H
