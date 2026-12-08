// Copyright (c) 2024 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/**
 * @file sphincs.h
 * @brief C++ wrapper for SLH-DSA-SHA2-128s (FIPS 205) signatures.
 *
 * Implemented in slhdsa_sha2_128s.cpp and checked against the NIST ACVP
 * vectors in sphincs_tests and pqsign_tests. Sign and Verify here
 * are the pure interface with an empty context string.
 *
 * Parameters:
 *   - Public key:  32 bytes
 *   - Secret key:  64 bytes
 *   - Signature:   7,856 bytes (deterministic upper bound)
 *   - Seed:        48 bytes (SK_SEED || SK_PRF || PUB_SEED)
 *   - Security:    NIST Level 1 (128-bit)
 *   - Hash:        SHA-256
 *   - Variant:     "small" (s)
 *
 * Source: PQClean (https://github.com/PQClean/PQClean)
 * License: MIT (see src/crypto/sphincs/LICENSE)
 */

#ifndef DOGECOIN_CRYPTO_SPHINCS_H
#define DOGECOIN_CRYPTO_SPHINCS_H

#include <cstring>
#include <vector>
#include <stdint.h>
#include <stddef.h>

#include "crypto/slhdsa_sha2_128s.h"
#include "support/cleanse.h"

/* SPHINCS+-SHA2-128s-simple parameter constants */
static const size_t SPHINCS_PUBLICKEY_BYTES = 32;
static const size_t SPHINCS_SECRETKEY_BYTES = 64;
static const size_t SPHINCS_SIG_BYTES       = 7856;
static const size_t SPHINCS_SEED_BYTES      = 48;

extern "C" {
#include "crypto/falcon/randombytes.h"
}

/**
 * SPHINCS+-SHA2-128s-simple key pair.
 *
 * Manages key generation, signing, and provides access to
 * public and secret key material for Dogecoin Core integration.
 */
class CSphincsKeyPair {
private:
    unsigned char pk[SPHINCS_PUBLICKEY_BYTES];
    unsigned char sk[SPHINCS_SECRETKEY_BYTES];
    bool fValid;

public:
    CSphincsKeyPair() : fValid(false) {
        memset(pk, 0, sizeof(pk));
        memset(sk, 0, sizeof(sk));
    }

    ~CSphincsKeyPair() {
        /* Secure erase secret key material */
        memset(sk, 0, sizeof(sk));
        fValid = false;
    }

    /** Generate a new random SPHINCS+ key pair. */
    bool Generate() {
        unsigned char seed[SPHINCS_SEED_BYTES];
        PQCLEAN_randombytes(seed, sizeof(seed));
        SLHDSASHA2128sKeyGen(seed, pk, sk);
        memory_cleanse(seed, sizeof(seed));
        return fValid = true;
    }

    /** Generate a SPHINCS+ key pair from a 48-byte seed (deterministic). */
    bool GenerateFromSeed(const unsigned char* seed) {
        SLHDSASHA2128sKeyGen(seed, pk, sk);
        return fValid = true;
    }

    /** Create a detached signature for a message. */
    bool Sign(const unsigned char* msg, size_t msglen,
              std::vector<unsigned char>& sig,
              const unsigned char* ctx = NULL, size_t ctxlen = 0) const {
        if (!fValid || ctxlen > 255) return false;
        sig.resize(SPHINCS_SIG_BYTES);
        // hedged: 16 fresh random bytes go into the randomizer
        unsigned char addrnd[SLHDSA_SHA2_128S_RND_BYTES];
        PQCLEAN_randombytes(addrnd, sizeof(addrnd));
        const bool ok = SLHDSASHA2128sSign(sk, msg, msglen, ctx, ctxlen, addrnd, sig.data());
        memory_cleanse(addrnd, sizeof(addrnd));
        if (!ok) sig.clear();
        return ok;
    }

    /** Create a signed message (signature || message). */
    bool SignMessage(const unsigned char* msg, size_t msglen,
                     std::vector<unsigned char>& sm) const {
        if (!fValid) return false;
        sm.resize(SPHINCS_SIG_BYTES + msglen);
        unsigned char addrnd[SLHDSA_SHA2_128S_RND_BYTES];
        PQCLEAN_randombytes(addrnd, sizeof(addrnd));
        SLHDSASHA2128sSignInternal(sk, msg, msglen, addrnd, sm.data());
        memory_cleanse(addrnd, sizeof(addrnd));
        if (msglen) memcpy(sm.data() + SPHINCS_SIG_BYTES, msg, msglen);
        return true;
    }

    /** Get public key as a vector. */
    std::vector<unsigned char> GetPubKey() const {
        return std::vector<unsigned char>(pk, pk + SPHINCS_PUBLICKEY_BYTES);
    }

    /** Get secret key as a vector. */
    std::vector<unsigned char> GetSecKey() const {
        return std::vector<unsigned char>(sk, sk + SPHINCS_SECRETKEY_BYTES);
    }

    /** Get raw pointer to public key. */
    const unsigned char* GetPubKeyData() const { return pk; }

    /** Get raw pointer to secret key. */
    const unsigned char* GetSecKeyData() const { return sk; }

    /** Import existing key material. */
    void SetKeys(const unsigned char* pubkey, const unsigned char* seckey) {
        memcpy(pk, pubkey, SPHINCS_PUBLICKEY_BYTES);
        memcpy(sk, seckey, SPHINCS_SECRETKEY_BYTES);
        fValid = true;
    }

    /** Check if key pair has been generated or imported. */
    bool IsValid() const { return fValid; }
};

inline bool CSphincsVerify(const unsigned char* pk,
                           const unsigned char* msg, size_t msglen,
                           const unsigned char* ctx, size_t ctxlen,
                           const unsigned char* sig, size_t siglen);

/**
 * Verify a detached SPHINCS+ signature.
 * @param pk      Public key (vector)
 * @param msg     Message bytes
 * @param msglen  Message length
 * @param sig     Signature (vector)
 * @return true if signature is valid
 */
inline bool CSphincsVerify(const std::vector<unsigned char>& pk,
                           const unsigned char* msg, size_t msglen,
                           const std::vector<unsigned char>& sig) {
    if (pk.size() != SPHINCS_PUBLICKEY_BYTES) return false;
    return CSphincsVerify(pk.data(), msg, msglen, NULL, 0, sig.data(), sig.size());
}

/**
 * Verify a detached SPHINCS+ signature (raw pointer version).
 * @param pk      Public key pointer (32 bytes)
 * @param msg     Message bytes
 * @param msglen  Message length
 * @param sig     Signature pointer
 * @param siglen  Signature length
 * @return true if signature is valid
 */
inline bool CSphincsVerify(const unsigned char* pk,
                           const unsigned char* msg, size_t msglen,
                           const unsigned char* sig, size_t siglen) {
    return CSphincsVerify(pk, msg, msglen, NULL, 0, sig, siglen);
}

/** Verify over the message as given, which is slh_verify_internal of FIPS 205. */
inline bool CSphincsVerifyInternal(const unsigned char* pk,
                                   const unsigned char* msg, size_t msglen,
                                   const unsigned char* sig, size_t siglen) {
    return SLHDSASHA2128sVerifyInternal(pk, SPHINCS_PUBLICKEY_BYTES, msg, msglen, sig, siglen);
}

/** Verify with a context string of up to 255 bytes, which is slh_verify of FIPS 205. */
inline bool CSphincsVerify(const unsigned char* pk,
                           const unsigned char* msg, size_t msglen,
                           const unsigned char* ctx, size_t ctxlen,
                           const unsigned char* sig, size_t siglen) {
    return SLHDSASHA2128sVerify(pk, SPHINCS_PUBLICKEY_BYTES, msg, msglen, ctx, ctxlen, sig, siglen);
}

/**
 * Open a signed message (verify and extract).
 * @param pk        Public key pointer (32 bytes)
 * @param sm        Signed message (signature || message)
 * @param smlen     Signed message length
 * @param msg_out   Recovered message output
 * @return true if signature is valid and message was recovered
 */
inline bool CSphincsOpen(const unsigned char* pk,
                         const unsigned char* sm, size_t smlen,
                         std::vector<unsigned char>& msg_out) {
    msg_out.clear();
    if (smlen < SPHINCS_SIG_BYTES) return false;
    const unsigned char* msg = sm + SPHINCS_SIG_BYTES;
    if (!SLHDSASHA2128sVerifyInternal(pk, SPHINCS_PUBLICKEY_BYTES, msg, smlen - SPHINCS_SIG_BYTES, sm, SPHINCS_SIG_BYTES)) return false;
    msg_out.assign(msg, sm + smlen);
    return true;
}

#endif // DOGECOIN_CRYPTO_SPHINCS_H
