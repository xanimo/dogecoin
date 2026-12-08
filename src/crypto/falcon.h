// Copyright (c) 2024 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_FALCON512_H
#define DOGECOIN_CRYPTO_FALCON512_H

/**
 * @file falcon.h
 * @brief Post-Quantum Digital Signature: Falcon-512 (NIST PQC Round 3 / FN-DSA)
 *
 * Falcon-512 is a lattice-based digital signature scheme selected by NIST
 * for standardization as part of the Post-Quantum Cryptography project.
 * It provides NIST Security Level 1 (equivalent to AES-128).
 *
 * Parameters (Falcon-512):
 *   - Polynomial degree:     n = 512, logn = 9
 *   - Modulus:               q = 12289
 *   - Public key size:       897 bytes
 *   - Secret key size:       1281 bytes
 *   - Signature size:        max 752 bytes (variable, compressed)
 *   - Security level:        NIST Level 1 (~128-bit classical)
 *
 * This implementation is based on the PQClean reference implementation
 * (Thomas Pornin, Falcon Project, MIT License).
 *
 * Usage:
 *   CFalcon512KeyPair kp;
 *   if (!kp.Generate()) { error; }
 *
 *   std::vector<unsigned char> sig;
 *   if (!kp.Sign(msg, msglen, sig)) { error; }
 *
 *   if (!CFalcon512Verify(kp.GetPubKey(), msg, msglen, sig)) { error; }
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "crypto/falcon512.h"

/** Falcon-512 public key size in bytes */
static const size_t FALCON512_PUBLICKEY_BYTES = 897;

/** Falcon-512 secret key size in bytes */
static const size_t FALCON512_SECRETKEY_BYTES = 1281;

/** Falcon-512 maximum signature size in bytes (header + nonce + compressed sig) */
static const size_t FALCON512_SIG_BYTES = 752;

/** Falcon-512 nonce size in bytes */
static const size_t FALCON512_NONCE_BYTES = 40;

/** Falcon-512 algorithm name */
static const char* const FALCON512_ALGNAME = "Falcon-512";

// Forward declarations for the C API
#include "crypto/falcon/randombytes.h"
#include "support/cleanse.h"

/**
 * Falcon-512 key pair container and signing interface.
 *
 * Holds a public key and secret key, provides key generation and signing.
 */
class CFalcon512KeyPair {
private:
    unsigned char pk[FALCON512_PUBLICKEY_BYTES];
    unsigned char sk[FALCON512_SECRETKEY_BYTES];
    bool fValid;

public:
    CFalcon512KeyPair() : fValid(false) {
        memset(pk, 0, sizeof(pk));
        memset(sk, 0, sizeof(sk));
    }

    ~CFalcon512KeyPair() {
        // Securely wipe the secret key
        memset(sk, 0, sizeof(sk));
    }

    /**
     * Generate a new Falcon-512 key pair.
     * @return true on success, false on error
     */
    bool Generate() {
        unsigned char seed[FALCON512_SIGN_SEED_BYTES];
        PQCLEAN_randombytes(seed, sizeof(seed));
        Falcon512KeyGen(seed, pk, sk);
        memory_cleanse(seed, sizeof(seed));
        fValid = true;
        return fValid;
    }

    /**
     * Check if this key pair has been generated and is valid.
     */
    bool IsValid() const { return fValid; }

    /**
     * Get the public key bytes.
     * @return vector containing the 897-byte public key
     */
    std::vector<unsigned char> GetPubKey() const {
        return std::vector<unsigned char>(pk, pk + FALCON512_PUBLICKEY_BYTES);
    }

    /**
     * Get the secret key bytes.
     * @return vector containing the 1281-byte secret key
     */
    std::vector<unsigned char> GetSecKey() const {
        return std::vector<unsigned char>(sk, sk + FALCON512_SECRETKEY_BYTES);
    }

    /**
     * Get a pointer to the raw public key data.
     */
    const unsigned char* GetPubKeyData() const { return pk; }

    /**
     * Get a pointer to the raw secret key data.
     */
    const unsigned char* GetSecKeyData() const { return sk; }

    /**
     * Set the key pair from raw bytes.
     * @param pubkey public key bytes (must be FALCON512_PUBLICKEY_BYTES)
     * @param seckey secret key bytes (must be FALCON512_SECRETKEY_BYTES)
     */
    void SetKeys(const unsigned char* pubkey, const unsigned char* seckey) {
        memcpy(pk, pubkey, FALCON512_PUBLICKEY_BYTES);
        memcpy(sk, seckey, FALCON512_SECRETKEY_BYTES);
        fValid = true;
    }

    /**
     * Sign a message using this key pair.
     * @param msg message to sign
     * @param msglen length of the message
     * @param sig output signature
     * @return true on success, false on error
     */
    bool Sign(const unsigned char* msg, size_t msglen,
              std::vector<unsigned char>& sig) const
    {
        if (!fValid) return false;
        // The nonce first, then the sampler seed.
        unsigned char nonce[FALCON512_SIGN_NONCE_BYTES], seed[FALCON512_SIGN_SEED_BYTES];
        PQCLEAN_randombytes(nonce, sizeof(nonce));
        PQCLEAN_randombytes(seed, sizeof(seed));
        sig.resize(FALCON512_SIG_BYTES);
        size_t siglen = 0;
        const bool fOk = Falcon512Sign(sk, msg, msglen, nonce, seed, sig.data(), &siglen);
        memory_cleanse(seed, sizeof(seed));
        sig.resize(fOk ? siglen : 0);
        return fOk;
    }

    /**
     * Sign a message and prepend the signature (NR-style signed message).
     * @param msg message to sign
     * @param msglen length of the message
     * @param sm output: signature || message
     * @return true on success, false on error
     */
    bool SignMessage(const unsigned char* msg, size_t msglen,
                     std::vector<unsigned char>& sm) const
    {
        // The signature length, the nonce, the message, 0x29 and the compressed s2.
        std::vector<unsigned char> sig;
        sm.clear();
        if (!Sign(msg, msglen, sig)) return false;
        const size_t nBody = sig.size() - FALCON512_NONCE_BYTES;
        sm.push_back((unsigned char)(nBody >> 8));
        sm.push_back((unsigned char)nBody);
        sm.insert(sm.end(), sig.begin() + 1, sig.begin() + 1 + FALCON512_NONCE_BYTES);
        if (msglen) sm.insert(sm.end(), msg, msg + msglen);
        sm.push_back(0x29);
        sm.insert(sm.end(), sig.begin() + 1 + FALCON512_NONCE_BYTES, sig.end());
        return true;
    }
};

/**
 * Verify a Falcon-512 signature.
 * @param pubkey public key (FALCON512_PUBLICKEY_BYTES bytes)
 * @param msg message that was signed
 * @param msglen length of the message
 * @param sig signature to verify
 * @param siglen length of the signature
 * @return true if signature is valid, false otherwise
 */
inline bool CFalcon512Verify(const unsigned char* pubkey,
                             const unsigned char* msg, size_t msglen,
                             const unsigned char* sig, size_t siglen)
{
    return Falcon512Verify(pubkey, FALCON512_PUBLICKEY_BYTES, msg, msglen, sig, siglen);
}

/**
 * Verify a Falcon-512 signature (vector overload).
 */
inline bool CFalcon512Verify(const std::vector<unsigned char>& pubkey,
                             const unsigned char* msg, size_t msglen,
                             const std::vector<unsigned char>& sig)
{
    if (pubkey.size() != FALCON512_PUBLICKEY_BYTES) return false;
    return CFalcon512Verify(pubkey.data(), msg, msglen, sig.data(), sig.size());
}

/**
 * Open a signed message (verify and extract message).
 * @param pubkey public key (FALCON512_PUBLICKEY_BYTES bytes)
 * @param sm signed message (signature || message)
 * @param smlen length of the signed message
 * @param msg output: extracted message
 * @return true if signature is valid, false otherwise
 */
inline bool CFalcon512Open(const unsigned char* pubkey,
                           const unsigned char* sm, size_t smlen,
                           std::vector<unsigned char>& msg)
{
    msg.clear();
    const size_t nHead = 2 + FALCON512_NONCE_BYTES;
    if (smlen < nHead + 1) return false;
    const size_t nBody = ((size_t)sm[0] << 8) | sm[1];
    if (nBody < 1 || nBody > smlen - nHead) return false;
    const size_t msglen = smlen - nHead - nBody;
    const unsigned char* body = sm + nHead + msglen;
    if (body[0] != 0x29) return false;

    std::vector<unsigned char> sig(1, 0x39);
    sig.insert(sig.end(), sm + 2, sm + nHead);
    sig.insert(sig.end(), body + 1, body + nBody);
    if (!Falcon512Verify(pubkey, FALCON512_PUBLICKEY_BYTES, sm + nHead, msglen, sig.data(), sig.size())) return false;
    msg.assign(sm + nHead, sm + nHead + msglen);
    return true;
}

#endif // DOGECOIN_CRYPTO_FALCON512_H
