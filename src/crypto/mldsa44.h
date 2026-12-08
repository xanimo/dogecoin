// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_MLDSA44_VERIFY_H
#define DOGECOIN_CRYPTO_MLDSA44_VERIFY_H

#include <stddef.h>

static const size_t MLDSA44_VERIFY_PUBLICKEY_BYTES = 1312;
static const size_t MLDSA44_VERIFY_SIG_BYTES = 2420;

/** ML-DSA.Verify (FIPS 204, Algorithm 3) for ML-DSA-44. Handles no secrets. */
bool MLDSA44Verify(const unsigned char* pk, size_t pklen,
                   const unsigned char* msg, size_t msglen,
                   const unsigned char* ctx, size_t ctxlen,
                   const unsigned char* sig, size_t siglen);

#endif // DOGECOIN_CRYPTO_MLDSA44_VERIFY_H
