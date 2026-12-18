// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_SHRINCS_H
#define DOGECOIN_CRYPTO_SHRINCS_H

#include <stddef.h>

/**
 * SHRINCS verification, after draft BIP 363 at github.com/SHRINCS/shrincs-bip
 * as of commit cd5a7f96b950672368ef55ba5f4ce85265eec27b. The draft is not
 * final: a later revision may accept different signatures.
 *
 * A key is pk_seed, sl_root and sf_root, 16 bytes each. The first signature
 * byte says which root the signature leads to: 255 for the stateless one, by
 * SLH-DSA with n = 16, d = 5, h' = 9, a = 13, k = 10, and anything lower for
 * the stateful one, by a WOTS+C signature at that height of a Merkle tree.
 */
static const size_t SHRINCS_PUBLICKEY_BYTES = 48;
/** Stateful signatures: 18 + 514 + 16 per level for the shallowest leaf, 21 + 514 + 16 * 255 for the deepest. */
static const size_t SHRINCS_STATEFUL_SIG_BYTES_MIN = 548;
static const size_t SHRINCS_STATEFUL_SIG_BYTES_MAX = 4615;
static const size_t SHRINCS_STATELESS_SIG_BYTES = 5777;
static const size_t SHRINCS_CONTEXT_BYTES_MAX = 255;
/** sk_seed, sk_prf, pk_seed, sl_root, two bytes for the shape of the stateful tree, sf_root. */
static const size_t SHRINCS_SECRETKEY_BYTES = 82;
static const size_t SHRINCS_SEED_BYTES = 48;

/** The length a signature must have for its first byte. */
size_t ShrincsSignatureSize(unsigned char indicator);

/** True if sig is a signature of msg under pk and the context string ctx. */
bool ShrincsVerify(const unsigned char* pk, size_t pklen,
                   const unsigned char* msg, size_t msglen,
                   const unsigned char* ctx, size_t ctxlen,
                   const unsigned char* sig, size_t siglen);

/**
 * The key pair of a seed whose stateful tree is the smallest the draft allows,
 * which is an unbalanced tree of depth 1. This code never signs with its leaves,
 * so it keeps no state and signs with the stateless path only.
 */
void ShrincsKeyGen(const unsigned char seed[SHRINCS_SEED_BYTES], unsigned char pk[SHRINCS_PUBLICKEY_BYTES], unsigned char sk[SHRINCS_SECRETKEY_BYTES]);

/**
 * Sign with the stateless path, whatever stateful tree the key has. optrand is
 * 16 bytes that make the signature differ from one call to the next, or NULL for
 * the one signature the key and message determine. False if the key is not one
 * the draft allows or ctx is over 255 bytes.
 */
bool ShrincsSignStateless(const unsigned char sk[SHRINCS_SECRETKEY_BYTES],
                          const unsigned char* msg, size_t msglen,
                          const unsigned char* ctx, size_t ctxlen,
                          const unsigned char* optrand,
                          unsigned char sig[SHRINCS_STATELESS_SIG_BYTES]);

#endif // DOGECOIN_CRYPTO_SHRINCS_H
