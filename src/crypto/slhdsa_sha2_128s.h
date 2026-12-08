// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_SLHDSA_SHA2_128S_VERIFY_H
#define DOGECOIN_CRYPTO_SLHDSA_SHA2_128S_VERIFY_H

#include <stddef.h>

static const size_t SLHDSA_SHA2_128S_VERIFY_PUBLICKEY_BYTES = 32;
static const size_t SLHDSA_SHA2_128S_VERIFY_SIG_BYTES = 7856;

/** slh_verify (FIPS 205, Algorithm 24) for SLH-DSA-SHA2-128s. Handles no secrets. */
bool SLHDSASHA2128sVerify(const unsigned char* pk, size_t pklen,
                          const unsigned char* msg, size_t msglen,
                          const unsigned char* ctx, size_t ctxlen,
                          const unsigned char* sig, size_t siglen);

/** slh_verify_internal (Algorithm 20): msg is M' and is hashed as given. */
bool SLHDSASHA2128sVerifyInternal(const unsigned char* pk, size_t pklen,
                                  const unsigned char* msg, size_t msglen,
                                  const unsigned char* sig, size_t siglen);

#endif // DOGECOIN_CRYPTO_SLHDSA_SHA2_128S_VERIFY_H
