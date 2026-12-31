// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_RACCOONG_H
#define DOGECOIN_CRYPTO_RACCOONG_H

#include <stddef.h>

/**
 * Raccoon-G verification at one parameter set: N 256, k 5, l 4, q 531628033, key rounded by 16
 * bits and commitment by 19, challenge of weight 39. The scheme is not a standard and this
 * code has had no review.
 *
 * A key is the 32-byte seed of A, a 32-byte identifier and the rounded t at 13 bits a
 * coefficient. A signature is the 32-byte challenge hash, then z and h as a sign bit, low bits
 * and a unary rest, then zero bits to the fixed length.
 */
static const size_t RACCOONG_PUBLICKEY_BYTES = 2144;
static const size_t RACCOONG_SIG_BYTES = 3656;
static const size_t RACCOONG_MU_BYTES = 32;

/** Verifies sig over the 32-byte mu. Any other length of key or signature fails. */
bool RaccoonGVerify(const unsigned char* pk, size_t pklen, const unsigned char mu[RACCOONG_MU_BYTES],
                    const unsigned char* sig, size_t siglen);

#endif // DOGECOIN_CRYPTO_RACCOONG_H
