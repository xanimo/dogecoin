// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_RACCOONG_SIGN_H
#define DOGECOIN_CRYPTO_RACCOONG_SIGN_H

#include "crypto/raccoong.h"

/**
 * Raccoon-G key generation and signing for tests, at the set of raccoong.h. The secret is a
 * seed of 64 bytes: the seed of A, then the seed of the key. This code has had no review.
 */
static const size_t RACCOONG_SEED_BYTES = 64;

/** Writes the public key of seed. */
void RaccoonGKeyGen(const unsigned char seed[RACCOONG_SEED_BYTES], unsigned char pk[RACCOONG_PUBLICKEY_BYTES]);

/** Signs the 32-byte mu under the key of seed, with rnd as the signer's randomness. */
void RaccoonGSign(const unsigned char seed[RACCOONG_SEED_BYTES], const unsigned char mu[RACCOONG_MU_BYTES],
                  const unsigned char rnd[32], unsigned char sig[RACCOONG_SIG_BYTES]);

#endif // DOGECOIN_CRYPTO_RACCOONG_SIGN_H
