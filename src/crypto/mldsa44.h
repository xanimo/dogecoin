// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_MLDSA44_H
#define DOGECOIN_CRYPTO_MLDSA44_H

#include <stddef.h>

/** ML-DSA-44 (FIPS 204). */
static const size_t MLDSA44_PUBLICKEY_BYTES = 1312;
static const size_t MLDSA44_SECRETKEY_BYTES = 2560;
static const size_t MLDSA44_SIG_BYTES = 2420;
static const size_t MLDSA44_SEED_BYTES = 32;
static const size_t MLDSA44_RND_BYTES = 32;

/** ML-DSA.KeyGen_internal (Algorithm 6). */
void MLDSA44KeyGen(const unsigned char seed[MLDSA44_SEED_BYTES],
                   unsigned char pk[MLDSA44_PUBLICKEY_BYTES],
                   unsigned char sk[MLDSA44_SECRETKEY_BYTES]);

/**
 * ML-DSA.Sign (Algorithm 2) with rnd supplied by the caller: fresh random
 * bytes for the hedged variant, zeros for the deterministic one.
 * Returns false if ctxlen exceeds 255.
 */
bool MLDSA44Sign(const unsigned char sk[MLDSA44_SECRETKEY_BYTES],
                 const unsigned char* msg, size_t msglen,
                 const unsigned char* ctx, size_t ctxlen,
                 const unsigned char rnd[MLDSA44_RND_BYTES],
                 unsigned char sig[MLDSA44_SIG_BYTES]);

/** ML-DSA.Verify (Algorithm 3). Handles no secrets. */
bool MLDSA44Verify(const unsigned char* pk, size_t pklen,
                   const unsigned char* msg, size_t msglen,
                   const unsigned char* ctx, size_t ctxlen,
                   const unsigned char* sig, size_t siglen);

#endif // DOGECOIN_CRYPTO_MLDSA44_H
