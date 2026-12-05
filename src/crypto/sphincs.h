// Copyright (c) 2024 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/**
 * @file sphincs.h
 * @brief C++ wrapper for SLH-DSA-SHA2-128s (FIPS 205) signatures.
 *
 * The PQClean SPHINCS+ round 3 code with the 128s parameters and the two
 * changes FIPS 205 made to it. Checked against the NIST ACVP vectors for
 * key generation and verification in sphincs_tests. Sign and Verify here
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

/* SPHINCS+-SHA2-128s-simple parameter constants */
static const size_t SPHINCS_PUBLICKEY_BYTES = 32;
static const size_t SPHINCS_SECRETKEY_BYTES = 64;
static const size_t SPHINCS_SIG_BYTES       = 7856;
static const size_t SPHINCS_SEED_BYTES      = 48;

/* C API declarations (implemented in sphincs/sign.c) */
extern "C" {

int PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_seed_keypair(
        uint8_t *pk, uint8_t *sk, const uint8_t *seed);

int PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_keypair(
        uint8_t *pk, uint8_t *sk);

int PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_signature(
        uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen,
        const uint8_t *sk);

int PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_verify(
        const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen,
        const uint8_t *pk);

int PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign(
        uint8_t *sm, size_t *smlen,
        const uint8_t *m, size_t mlen,
        const uint8_t *sk);

int PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_open(
        uint8_t *m, size_t *mlen,
        const uint8_t *sm, size_t smlen,
        const uint8_t *pk);

} // extern "C"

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
        int ret = PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_keypair(pk, sk);
        fValid = (ret == 0);
        return fValid;
    }

    /** Generate a SPHINCS+ key pair from a 48-byte seed (deterministic). */
    bool GenerateFromSeed(const unsigned char* seed) {
        int ret = PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_seed_keypair(pk, sk, seed);
        fValid = (ret == 0);
        return fValid;
    }

    /** Create a detached signature for a message. */
    bool Sign(const unsigned char* msg, size_t msglen,
              std::vector<unsigned char>& sig,
              const unsigned char* ctx = NULL, size_t ctxlen = 0) const {
        if (!fValid || ctxlen > 255) return false;
        sig.resize(SPHINCS_SIG_BYTES);
        size_t siglen = 0;
        // pure interface: 0x00, the context length, the context, the message
        std::vector<unsigned char> m;
        m.push_back(0);
        m.push_back((unsigned char)ctxlen);
        if (ctxlen > 0) m.insert(m.end(), ctx, ctx + ctxlen);
        m.insert(m.end(), msg, msg + msglen);
        int ret = PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_signature(
                sig.data(), &siglen, m.data(), m.size(), sk);
        if (ret != 0) {
            sig.clear();
            return false;
        }
        sig.resize(siglen);
        return true;
    }

    /** Create a signed message (signature || message). */
    bool SignMessage(const unsigned char* msg, size_t msglen,
                     std::vector<unsigned char>& sm) const {
        if (!fValid) return false;
        sm.resize(SPHINCS_SIG_BYTES + msglen);
        size_t smlen = 0;
        int ret = PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign(
                sm.data(), &smlen, msg, msglen, sk);
        if (ret != 0) {
            sm.clear();
            return false;
        }
        sm.resize(smlen);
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
    return PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_verify(
            sig, siglen, msg, msglen, pk) == 0;
}

/** Verify with a context string of up to 255 bytes, which is slh_verify of FIPS 205. */
inline bool CSphincsVerify(const unsigned char* pk,
                           const unsigned char* msg, size_t msglen,
                           const unsigned char* ctx, size_t ctxlen,
                           const unsigned char* sig, size_t siglen) {
    if (ctxlen > 255) return false;
    std::vector<unsigned char> m;
    m.reserve(2 + ctxlen + msglen);
    m.push_back(0);
    m.push_back((unsigned char)ctxlen);
    if (ctxlen > 0) m.insert(m.end(), ctx, ctx + ctxlen);
    m.insert(m.end(), msg, msg + msglen);
    return CSphincsVerifyInternal(pk, m.data(), m.size(), sig, siglen);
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
    msg_out.resize(smlen);
    size_t mlen = 0;
    int ret = PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_open(
            msg_out.data(), &mlen, sm, smlen, pk);
    if (ret != 0) {
        msg_out.clear();
        return false;
    }
    msg_out.resize(mlen);
    return true;
}

#endif // DOGECOIN_CRYPTO_SPHINCS_H
