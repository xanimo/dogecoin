// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef MW_WALLET_STEALTH_H
#define MW_WALLET_STEALTH_H

#include <mw/common/Macros.h>
#include <mw/models/tx/Output.h>
#include <mw/crypto/Keys.h>
#include <mw/crypto/Pedersen.h>
#include <mw/crypto/Bulletproof.h>
#include <mw/crypto/Schnorr.h>

#include <hash.h>
#include <uint256.h>

#include <memory>
#include <vector>

MW_NAMESPACE
namespace wallet {

// A recipient's stealth address: a scan key (used to detect incoming outputs)
// and a spend key (used to authorize spending them). Published once; every
// payment to it is unlinkable.
struct StealthAddress {
    PublicKey scan;  // A = a*G
    PublicKey spend; // B = b*G
};

// Result of building a stealth output: the output plus the blind, which the
// recipient can independently recover from the shared secret.
struct StealthResult {
    Output output;
    BlindingFactor blind;
};

// One-sided (stealth) payments. The sender derives an ECDH shared secret with
// the recipient's scan key and from it a per-output blind and a one-time spend
// key B + tweak*G; the recipient recovers both via the symmetric ECDH, so no
// interaction is needed and outputs are unlinkable.
class Stealth {
public:
    // Sender: pay `value` to `address`, using ephemeral secret `ephemeralKey`.
    static StealthResult Send(const StealthAddress& address, uint64_t value, const SecretKey& ephemeralKey)
    {
        const SecretKey shared = Keys::ECDH(ephemeralKey, address.scan); // e*A
        const BlindingFactor blind = ToBlind(shared);
        const SecretKey tweak = Tweak(shared);

        // Ephemeral pubkey R = e*G goes in the output so the recipient can
        // recompute the shared secret; the one-time key is B + tweak*G.
        const PublicKey R = Keys::PublicKeyFrom(ephemeralKey);
        const PublicKey oneTimeKey = Keys::AddPublicKeys(address.spend, Keys::PublicKeyFrom(tweak));

        const Commitment commit = Pedersen::Commit(value, blind);
        auto proof = std::make_shared<RangeProof>(Bulletproof::Prove(value, blind));

        // Carry the value, masked with a keystream from the shared secret, so the
        // recipient can recover it by scanning alone -- without it a scanner can
        // recognise the output and recover the blind but not the amount, and so
        // cannot spend it. The view tag is a one-byte quick-reject for scanning.
        const OutputMessage message(OutputMessage::STANDARD_FIELDS_FEATURE_BIT, R,
                                    ViewTag(shared), value ^ ValueMask(shared), 0);

        // Sign with the ephemeral key, whose public key R is the output's sender
        // key, binding the receiver key and message to this output.
        const Output unsigned_out(commit, R, oneTimeKey, message, proof, Signature());
        Output output(commit, R, oneTimeKey, message, proof,
                      Schnorr::Sign(ephemeralKey, unsigned_out.GetSignatureMessage().data()));
        return StealthResult{ output, blind };
    }

    // Recipient: is this output addressed to (scanKey, spendPubKey)?
    static bool IsMine(const Output& output, const SecretKey& scanKey, const PublicKey& spendPubKey)
    {
        const SecretKey shared = Keys::ECDH(scanKey, output.GetSenderPubKey()); // a*R = e*A
        // Quick reject on the view tag before the more expensive key comparison.
        if (output.GetOutputMessage().HasStandardFields() &&
            output.GetOutputMessage().GetViewTag() != ViewTag(shared)) {
            return false;
        }
        const PublicKey expected = Keys::AddPublicKeys(spendPubKey, Keys::PublicKeyFrom(Tweak(shared)));
        return expected == output.GetReceiverPubKey();
    }

    // Recipient: recover the value carried in the output (masked with the shared
    // secret). Only meaningful for an output that IsMine.
    static uint64_t RecoverValue(const Output& output, const SecretKey& scanKey)
    {
        const SecretKey shared = Keys::ECDH(scanKey, output.GetSenderPubKey());
        return output.GetOutputMessage().GetMaskedValue() ^ ValueMask(shared);
    }

    // Recipient: recover the blinding factor (needed to spend / reconstruct).
    static BlindingFactor RecoverBlind(const Output& output, const SecretKey& scanKey)
    {
        return ToBlind(Keys::ECDH(scanKey, output.GetSenderPubKey()));
    }

    // The blind a shared secret gives.
    static BlindingFactor BlindOf(const SecretKey& shared) { return ToBlind(shared); }

    /* Full verification: the shared secret alone reproduces the commitment
       from the masked value. Holds against a solver of discrete logarithms. */
    static bool VerifyFull(const Output& output, const SecretKey& shared, uint64_t& value)
    {
        if (!output.GetOutputMessage().HasStandardFields()) return false;
        value = output.GetOutputMessage().GetMaskedValue() ^ ValueMask(shared);
        return Pedersen::Commit(value, ToBlind(shared)) == output.GetCommitment();
    }
    static bool VerifyFull(const Output& output, const SecretKey& shared)
    {
        uint64_t value;
        return VerifyFull(output, shared, value);
    }

    // Recipient: the private key that authorizes spending this output
    // (spendKey + tweak), whose public key is the output's one-time key.
    static SecretKey RecoverSpendKey(const Output& output, const SecretKey& scanKey, const SecretKey& spendKey)
    {
        const SecretKey shared = Keys::ECDH(scanKey, output.GetSenderPubKey());
        return Keys::AddSecretKeys(spendKey, Tweak(shared));
    }

private:
    /* Hashed, so the commitment and the masked value bind the amount to the
       shared secret without the discrete logarithm (ePrint 2026/2173, Lemma 5). */
    static BlindingFactor ToBlind(const SecretKey& shared)
    {
        CHashWriter ss(SER_GETHASH, 0);
        ss.write(reinterpret_cast<const char*>(shared.data()), SecretKey::SIZE);
        ss << static_cast<uint8_t>('B');
        const uint256 h = ss.GetHash();
        return BlindingFactor(std::vector<uint8_t>(h.begin(), h.end()));
    }

    // Domain-separated scalar derived from the shared secret, used to offset the
    // recipient's spend key into a fresh one-time key per output.
    static SecretKey Tweak(const SecretKey& shared)
    {
        CHashWriter ss(SER_GETHASH, 0);
        ss.write(reinterpret_cast<const char*>(shared.data()), SecretKey::SIZE);
        ss << static_cast<uint8_t>('T');
        const uint256 h = ss.GetHash();
        return SecretKey(std::vector<uint8_t>(h.begin(), h.end()));
    }

    // Domain-separated 64-bit keystream from the shared secret, XORed with the
    // value to mask it in the output message.
    static uint64_t ValueMask(const SecretKey& shared)
    {
        CHashWriter ss(SER_GETHASH, 0);
        ss.write(reinterpret_cast<const char*>(shared.data()), SecretKey::SIZE);
        ss << static_cast<uint8_t>('V');
        const uint256 h = ss.GetHash();
        uint64_t mask = 0;
        memcpy(&mask, h.begin(), sizeof(mask));
        return mask;
    }

    // One-byte scanning quick-reject tag derived from the shared secret.
    static uint8_t ViewTag(const SecretKey& shared)
    {
        CHashWriter ss(SER_GETHASH, 0);
        ss.write(reinterpret_cast<const char*>(shared.data()), SecretKey::SIZE);
        ss << static_cast<uint8_t>('t');
        return ss.GetHash().begin()[0];
    }
};

}
END_NAMESPACE

#endif // MW_WALLET_STEALTH_H
