// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_MLDSA87_H
#define DOGECOIN_CRYPTO_MLDSA87_H

#include <stddef.h>

/** ML-DSA-87 (FIPS 204). */
static const size_t MLDSA87_PUBLICKEY_BYTES = 2592;
static const size_t MLDSA87_SECRETKEY_BYTES = 4896;
static const size_t MLDSA87_SIG_BYTES = 4627;
static const size_t MLDSA87_SEED_BYTES = 32;
static const size_t MLDSA87_RND_BYTES = 32;

/** ML-DSA.KeyGen_internal (Algorithm 6). */
void MLDSA87KeyGen(const unsigned char seed[MLDSA87_SEED_BYTES],
                   unsigned char pk[MLDSA87_PUBLICKEY_BYTES],
                   unsigned char sk[MLDSA87_SECRETKEY_BYTES]);

/**
 * ML-DSA.Sign (Algorithm 2) with rnd supplied by the caller: fresh random
 * bytes for the hedged variant, zeros for the deterministic one.
 * Returns false if ctxlen exceeds 255.
 */
bool MLDSA87Sign(const unsigned char sk[MLDSA87_SECRETKEY_BYTES],
                 const unsigned char* msg, size_t msglen,
                 const unsigned char* ctx, size_t ctxlen,
                 const unsigned char rnd[MLDSA87_RND_BYTES],
                 unsigned char sig[MLDSA87_SIG_BYTES]);

/** ML-DSA.Verify (Algorithm 3). Handles no secrets. */
bool MLDSA87Verify(const unsigned char* pk, size_t pklen,
                   const unsigned char* msg, size_t msglen,
                   const unsigned char* ctx, size_t ctxlen,
                   const unsigned char* sig, size_t siglen);

#endif // DOGECOIN_CRYPTO_MLDSA87_H
