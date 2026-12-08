// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_FALCON512_H_STANDALONE
#define DOGECOIN_CRYPTO_FALCON512_H_STANDALONE

#include <stddef.h>
#include <stdint.h>

static const size_t FALCON512_VERIFY_PUBLICKEY_BYTES = 897;
static const size_t FALCON512_VERIFY_PADDED_SIG_BYTES = 666;

/**
 * Falcon-512 verification (round 3 specification, section 3.10). Handles no secrets.
 * sig is 0x39, a 40-byte nonce and the compressed s2. It must end with s2,
 * or be 666 bytes with zeros after s2.
 */
bool Falcon512Verify(const unsigned char* pk, size_t pklen,
                     const unsigned char* msg, size_t msglen,
                     const unsigned char* sig, size_t siglen);

static const size_t FALCON512_SIGN_SECRETKEY_BYTES = 1281;
static const size_t FALCON512_SIGN_NONCE_BYTES = 40;
static const size_t FALCON512_SIGN_SEED_BYTES = 48;
static const size_t FALCON512_SIGN_MAX_SIG_BYTES = 752;

/**
 * Falcon-512 signing (specification algorithm 10) with the tree computed as it
 * is walked. sk is 0x59 then f, g and F. The nonce is public and the seed is
 * secret, and a pair must never be used for two messages. sig takes up to 752
 * bytes. Returns false for a malformed key, or if s2 does not fit, in which
 * case sign again with a new nonce and seed.
 *
 * Time depends on the key and seed only through how often a sample or a
 * signature is rejected.
 */
bool Falcon512Sign(const unsigned char* sk,
                   const unsigned char* msg, size_t msglen,
                   const unsigned char* nonce, const unsigned char* seed,
                   unsigned char* sig, size_t* siglen);

/**
 * The first half of key generation (specification algorithm 5, lines 1 to 9),
 * until the NTRU solver is in place: the first count pairs (f, g) a 48-byte
 * seed gives that pass every check before the solve, each with h = g / f.
 * f, g and h take 512 values per pair.
 */
void Falcon512KeyGenCandidates(const unsigned char* seed, unsigned int count, int8_t* f, int8_t* g, uint16_t* h);

#endif // DOGECOIN_CRYPTO_FALCON512_H_STANDALONE
