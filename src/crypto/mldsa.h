// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/**
 * ML-DSA-44 (FIPS 204) signatures, implemented in mldsa44.cpp and checked
 * against the NIST ACVP vectors in mldsa_tests. Sign and Verify are the pure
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

#include "crypto/mldsa44.h"
#include "support/cleanse.h"

extern "C" {
#include "crypto/falcon/randombytes.h"
}

class CMLDSA44KeyPair
{
    unsigned char pk[MLDSA44_PUBLICKEY_BYTES];
    unsigned char sk[MLDSA44_SECRETKEY_BYTES];
    bool fValid;

public:
    CMLDSA44KeyPair() : fValid(false) {}
    ~CMLDSA44KeyPair() { memory_cleanse(sk, sizeof(sk)); }

    bool Generate()
    {
        unsigned char seed[MLDSA44_SEED_BYTES];
        PQCLEAN_randombytes(seed, sizeof(seed));
        MLDSA44KeyGen(seed, pk, sk);
        memory_cleanse(seed, sizeof(seed));
        return fValid = true;
    }

    bool GenerateFromSeed(const unsigned char* seed)
    {
        MLDSA44KeyGen(seed, pk, sk);
        return fValid = true;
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
        unsigned char fresh[MLDSA44_RND_BYTES];
        if (!rnd) PQCLEAN_randombytes(fresh, sizeof(fresh));
        sig.resize(MLDSA44_SIG_BYTES);
        const bool ok = MLDSA44Sign(sk, msg, msglen, ctx, ctxlen, rnd ? rnd : fresh, sig.data());
        memory_cleanse(fresh, sizeof(fresh));
        if (!ok) sig.clear();
        return ok;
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
