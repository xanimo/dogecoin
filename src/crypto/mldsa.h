// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/**
 * ML-DSA-44 (FIPS 204) signatures: PQClean's clean implementation for key
 * generation and signing, mldsa44_verify for verification, checked against
 * the NIST ACVP vectors in mldsa_tests. Sign and Verify are the pure
 * interface with an empty context string. Signing is hedged unless given rnd.
 *
 * Public key 1,312 bytes, secret key 2,560, signature 2,420, seed 32.
 */

#ifndef DOGECOIN_CRYPTO_MLDSA_H
#define DOGECOIN_CRYPTO_MLDSA_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <vector>

#include "crypto/mldsa44_verify.h"
#include "support/cleanse.h"

extern "C" {
#include "crypto/mldsa/api.h"
}

static const size_t MLDSA44_PUBLICKEY_BYTES = PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES;
static const size_t MLDSA44_SECRETKEY_BYTES = PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES;
static const size_t MLDSA44_SIG_BYTES = PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES;
static const size_t MLDSA44_SEED_BYTES = 32;
static const size_t MLDSA44_RND_BYTES = 32;

class CMLDSA44KeyPair
{
    unsigned char pk[MLDSA44_PUBLICKEY_BYTES];
    unsigned char sk[MLDSA44_SECRETKEY_BYTES];
    bool fValid;

public:
    CMLDSA44KeyPair() : fValid(false) {}
    ~CMLDSA44KeyPair() { memory_cleanse(sk, sizeof(sk)); }

    bool Generate() { return fValid = PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk) == 0; }

    bool GenerateFromSeed(const unsigned char* seed)
    {
        return fValid = PQCLEAN_MLDSA44_CLEAN_crypto_sign_seed_keypair(pk, sk, seed) == 0;
    }

    void SetKeys(const unsigned char* pubkey, const unsigned char* seckey)
    {
        memcpy(pk, pubkey, sizeof(pk));
        memcpy(sk, seckey, sizeof(sk));
        fValid = true;
    }

    /** Sign msg with context ctx; rnd NULL draws fresh randomness. */
    bool Sign(const unsigned char* msg, size_t msglen, std::vector<unsigned char>& sig,
              const unsigned char* ctx = NULL, size_t ctxlen = 0, const unsigned char* rnd = NULL) const
    {
        if (!fValid) return false;
        sig.resize(MLDSA44_SIG_BYTES);
        size_t siglen = 0;
        int ret = rnd ? PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx_rnd(sig.data(), &siglen, msg, msglen, ctx, ctxlen, rnd, sk)
                      : PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx(sig.data(), &siglen, msg, msglen, ctx, ctxlen, sk);
        if (ret != 0 || siglen != MLDSA44_SIG_BYTES) {
            sig.clear();
            return false;
        }
        return true;
    }

    std::vector<unsigned char> GetPubKey() const { return std::vector<unsigned char>(pk, pk + sizeof(pk)); }
    std::vector<unsigned char> GetSecKey() const { return std::vector<unsigned char>(sk, sk + sizeof(sk)); }
    bool IsValid() const { return fValid; }
};

/** Verify a pure ML-DSA-44 signature of msg under context ctx; pk and sig must have their exact sizes. */
inline bool CMLDSA44Verify(const unsigned char* pk, const unsigned char* msg, size_t msglen,
                           const unsigned char* sig, size_t siglen,
                           const unsigned char* ctx = NULL, size_t ctxlen = 0)
{
    return MLDSA44Verify(pk, MLDSA44_PUBLICKEY_BYTES, msg, msglen, ctx, ctxlen, sig, siglen);
}

#endif // DOGECOIN_CRYPTO_MLDSA_H
