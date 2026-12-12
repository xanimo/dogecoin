// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/**
 * ML-DSA-44 and ML-DSA-87 (FIPS 204) signatures, implemented in mldsa_impl.h
 * and checked against the NIST ACVP vectors in mldsa_tests. Sign and Verify
 * are the pure interface with an empty context string. Signing is hedged
 * unless given rnd.
 *
 * ML-DSA-44: public key 1,312 bytes, secret key 2,560, signature 2,420.
 * ML-DSA-87: public key 2,592 bytes, secret key 4,896, signature 4,627.
 */

#ifndef DOGECOIN_CRYPTO_MLDSA_H
#define DOGECOIN_CRYPTO_MLDSA_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <vector>

#include "crypto/mldsa44.h"
#include "crypto/mldsa87.h"
#include "support/cleanse.h"

#include "crypto/pqrandom.h"

template <size_t PKBYTES, size_t SKBYTES, size_t SIGBYTES,
          void (*KeyGen)(const unsigned char*, unsigned char*, unsigned char*),
          bool (*SignFn)(const unsigned char*, const unsigned char*, size_t, const unsigned char*, size_t, const unsigned char*, unsigned char*)>
class CMLDSAKeyPair
{
    unsigned char pk[PKBYTES];
    unsigned char sk[SKBYTES];
    bool fValid;

public:
    CMLDSAKeyPair() : fValid(false) {}
    ~CMLDSAKeyPair() { memory_cleanse(sk, sizeof(sk)); }

    bool Generate()
    {
        unsigned char seed[MLDSA44_SEED_BYTES];
        PQRandomBytes(seed, sizeof(seed));
        KeyGen(seed, pk, sk);
        memory_cleanse(seed, sizeof(seed));
        return fValid = true;
    }

    bool GenerateFromSeed(const unsigned char* seed)
    {
        KeyGen(seed, pk, sk);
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
        if (!rnd) PQRandomBytes(fresh, sizeof(fresh));
        sig.resize(SIGBYTES);
        const bool ok = SignFn(sk, msg, msglen, ctx, ctxlen, rnd ? rnd : fresh, sig.data());
        memory_cleanse(fresh, sizeof(fresh));
        if (!ok) sig.clear();
        return ok;
    }

    std::vector<unsigned char> GetPubKey() const { return std::vector<unsigned char>(pk, pk + sizeof(pk)); }
    std::vector<unsigned char> GetSecKey() const { return std::vector<unsigned char>(sk, sk + sizeof(sk)); }
    bool IsValid() const { return fValid; }
};

typedef CMLDSAKeyPair<MLDSA44_PUBLICKEY_BYTES, MLDSA44_SECRETKEY_BYTES, MLDSA44_SIG_BYTES, MLDSA44KeyGen, MLDSA44Sign> CMLDSA44KeyPair;
typedef CMLDSAKeyPair<MLDSA87_PUBLICKEY_BYTES, MLDSA87_SECRETKEY_BYTES, MLDSA87_SIG_BYTES, MLDSA87KeyGen, MLDSA87Sign> CMLDSA87KeyPair;

/** Verify a pure ML-DSA-44 signature of msg under context ctx; pk and sig must have their exact sizes. */
inline bool CMLDSA44Verify(const unsigned char* pk, const unsigned char* msg, size_t msglen,
                           const unsigned char* sig, size_t siglen,
                           const unsigned char* ctx = NULL, size_t ctxlen = 0)
{
    return MLDSA44Verify(pk, MLDSA44_PUBLICKEY_BYTES, msg, msglen, ctx, ctxlen, sig, siglen);
}

/** Verify a pure ML-DSA-87 signature of msg under context ctx; pk and sig must have their exact sizes. */
inline bool CMLDSA87Verify(const unsigned char* pk, const unsigned char* msg, size_t msglen,
                           const unsigned char* sig, size_t siglen,
                           const unsigned char* ctx = NULL, size_t ctxlen = 0)
{
    return MLDSA87Verify(pk, MLDSA87_PUBLICKEY_BYTES, msg, msglen, ctx, ctxlen, sig, siglen);
}

#endif // DOGECOIN_CRYPTO_MLDSA_H
