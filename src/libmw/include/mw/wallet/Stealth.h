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

#include <crypto/common.h>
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
        // A switch commitment, as Litecoin's: the receiver derives the same blind.
        const BlindingFactor blind = Pedersen::BlindSwitch(ToBlind(shared), value);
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
        const SecretKey shared = Keys::ECDH(scanKey, output.GetSenderPubKey());
        return Pedersen::BlindSwitch(ToBlind(shared), output.GetOutputMessage().GetMaskedValue() ^ ValueMask(shared));
    }

    // Recipient: the amount and the blind of an output that IsMine, and whether the
    // output's commitment is the one they open. The amount is what the sender wrote in
    // the message and nothing in consensus compares it with the commitment, so until
    // this has been checked a coin is worth whatever its sender says.
    static bool Open(const Output& output, const SecretKey& scanKey, uint64_t& value, BlindingFactor& blind)
    {
        try {
            value = RecoverValue(output, scanKey);
            blind = RecoverBlind(output, scanKey);
            return Pedersen::Commit(value, blind) == output.GetCommitment();
        } catch (const std::exception&) {
            return false;
        }
    }

    // Recipient: the private key that authorizes spending this output
    // (spendKey + tweak), whose public key is the output's one-time key.
    static SecretKey RecoverSpendKey(const Output& output, const SecretKey& scanKey, const SecretKey& spendKey)
    {
        const SecretKey shared = Keys::ECDH(scanKey, output.GetSenderPubKey());
        return Keys::AddSecretKeys(spendKey, Tweak(shared));
    }

    // The blind before the switch, x of the wallet rule: a hash of the shared secret under
    // its own tag, as the key tweak, the amount mask and the view tag each are. It is what an
    // owner would show to open the output. Were it the shared secret itself, whoever saw an
    // opening could derive the tweak, take it from the output's key, and be left with the
    // public spend key of the address the output was paid to.
    static BlindingFactor ToBlind(const SecretKey& shared)
    {
        CHashWriter ss(SER_GETHASH, 0);
        ss.write(reinterpret_cast<const char*>(shared.data()), SecretKey::SIZE);
        ss << static_cast<uint8_t>('B');
        const uint256 h = ss.GetHash();
        return BlindingFactor(std::vector<uint8_t>(h.begin(), h.end()));
    }

private:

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
        // the first eight bytes of the hash as a little-endian number, on any machine
        const uint256 h = ss.GetHash();
        return ReadLE64(h.begin());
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
