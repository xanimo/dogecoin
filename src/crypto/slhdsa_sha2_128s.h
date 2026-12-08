// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_SLHDSA_SHA2_128S_H
#define DOGECOIN_CRYPTO_SLHDSA_SHA2_128S_H

#include <stddef.h>

/** SLH-DSA-SHA2-128s (FIPS 205). */
static const size_t SLHDSA_SHA2_128S_PUBLICKEY_BYTES = 32;
static const size_t SLHDSA_SHA2_128S_SECRETKEY_BYTES = 64;
static const size_t SLHDSA_SHA2_128S_SIG_BYTES = 7856;
static const size_t SLHDSA_SHA2_128S_SEED_BYTES = 48;
static const size_t SLHDSA_SHA2_128S_RND_BYTES = 16;

/** slh_keygen_internal (Algorithm 18). seed is SK.seed, SK.prf and PK.seed. */
void SLHDSASHA2128sKeyGen(const unsigned char seed[SLHDSA_SHA2_128S_SEED_BYTES],
                          unsigned char pk[SLHDSA_SHA2_128S_PUBLICKEY_BYTES],
                          unsigned char sk[SLHDSA_SHA2_128S_SECRETKEY_BYTES]);

/**
 * slh_sign (Algorithm 22). addrnd is 16 fresh random bytes for the hedged
 * variant, or NULL for the deterministic one. Returns false if ctxlen exceeds 255.
 */
bool SLHDSASHA2128sSign(const unsigned char sk[SLHDSA_SHA2_128S_SECRETKEY_BYTES],
                        const unsigned char* msg, size_t msglen,
                        const unsigned char* ctx, size_t ctxlen,
                        const unsigned char* addrnd,
                        unsigned char sig[SLHDSA_SHA2_128S_SIG_BYTES]);

/** slh_sign_internal (Algorithm 19): msg is M' and is signed as given. */
void SLHDSASHA2128sSignInternal(const unsigned char sk[SLHDSA_SHA2_128S_SECRETKEY_BYTES],
                                const unsigned char* msg, size_t msglen,
                                const unsigned char* addrnd,
                                unsigned char sig[SLHDSA_SHA2_128S_SIG_BYTES]);

/** slh_verify (Algorithm 24). Handles no secrets. */
bool SLHDSASHA2128sVerify(const unsigned char* pk, size_t pklen,
                          const unsigned char* msg, size_t msglen,
                          const unsigned char* ctx, size_t ctxlen,
                          const unsigned char* sig, size_t siglen);

/** slh_verify_internal (Algorithm 20): msg is M' and is hashed as given. */
bool SLHDSASHA2128sVerifyInternal(const unsigned char* pk, size_t pklen,
                                  const unsigned char* msg, size_t msglen,
                                  const unsigned char* sig, size_t siglen);

#endif // DOGECOIN_CRYPTO_SLHDSA_SHA2_128S_H
