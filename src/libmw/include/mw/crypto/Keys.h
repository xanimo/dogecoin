// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef MW_CRYPTO_KEYS_H
#define MW_CRYPTO_KEYS_H

#include <mw/common/Macros.h>
#include <mw/models/crypto/PublicKey.h>
#include <mw/models/crypto/SecretKey.h>
#include <mw/models/crypto/BlindingFactor.h>

#include <vector>

MW_NAMESPACE

// Elliptic-curve key operations, backed by the isolated symbol-prefixed
// secp256k1-zkp. These are the building blocks for MWEB stealth addresses and
// one-sided payments: deriving public keys, homomorphically combining keys,
// and computing ECDH shared secrets between a scan/spend key and an ephemeral
// sender key.
namespace Keys {

    // Public key P = k*G for secret key k.
    PublicKey PublicKeyFrom(const SecretKey& key);

    // Whether the 33 bytes are a point on the curve. Does not throw.
    bool IsValidPublicKey(const PublicKey& pubkey) noexcept;

    // Scalar sum (a + b) mod n. Used to combine blinding factors / derive keys.
    SecretKey AddSecretKeys(const SecretKey& a, const SecretKey& b);

    // Scalar negation (-a) mod n. With AddSecretKeys this gives subtraction,
    // needed to compute a kernel excess (Sum(out blinds) - Sum(in blinds) - offset).
    SecretKey NegateSecretKey(const SecretKey& a);

    // Point sum A + B. Homomorphic partner of AddSecretKeys:
    // PublicKeyFrom(AddSecretKeys(a,b)) == AddPublicKeys(PublicKeyFrom(a), PublicKeyFrom(b)).
    PublicKey AddPublicKeys(const PublicKey& a, const PublicKey& b);

    // Scalar product (a * b) mod n. Pairs with MulPublicKey to build the
    // hash-weighted keys a kernel stealth excess needs.
    SecretKey MulSecretKeys(const SecretKey& a, const SecretKey& b);

    // Point scalar multiple k*P. Homomorphic partner of MulSecretKeys:
    // PublicKeyFrom(MulSecretKeys(a,b)) == MulPublicKey(PublicKeyFrom(a), b).
    PublicKey MulPublicKey(const PublicKey& p, const SecretKey& k);

    // ECDH shared secret (32 bytes) between our secret key and their public key.
    // Symmetric: ECDH(a, P_b) == ECDH(b, P_a). Basis for stealth-address scanning.
    SecretKey ECDH(const SecretKey& mine, const PublicKey& theirs);

    // True iff Sum(positive) - Sum(negative) == offset*G, i.e. the signed point
    // sum (positives minus negatives minus offset*G) is the point at infinity.
    // Used for the MWEB stealth (owner-key) balance. Handles the all-cancel case
    // that plain point arithmetic cannot represent, because the underlying
    // pubkey-combine reports the point at infinity distinctly. A null offset
    // contributes no offset*G term.
    bool VerifyKeyBalance(const std::vector<PublicKey>& positive,
                          const std::vector<PublicKey>& negative,
                          const BlindingFactor& offset);

}

END_NAMESPACE

#endif // MW_CRYPTO_KEYS_H
