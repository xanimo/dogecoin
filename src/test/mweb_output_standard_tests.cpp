// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// What relay asks of an extension block output: the standard fields and no
// other feature, with a key exchange key and a receiver key that are points.

#include "test/test_bitcoin.h"

#include <mw/crypto/Keys.h>
#include <mw/crypto/Schnorr.h>
#include <mw/models/tx/Output.h>
#include <mw/models/tx/Transaction.h>
#include <mw/wallet/Stealth.h>

#include "mweb/mweb_policy.h"
#include "mweb/mweb_wallet.h"
#include "script/standard.h"
#include "streams.h"
#include "version.h"

#include <boost/test/unit_test.hpp>

namespace {

const CAmount PEGIN = 10 * COIN;
const CAmount FEE = 100000;

// The peg-in `tx` as the canonical transaction that would carry it.
CTransaction Carry(const mw::Transaction& tx)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(uint256S("01"), 0));
    mtx.vout.emplace_back(PEGIN, GetScriptForMWEBPegin(tx.GetKernels()[0].GetKernelID()));
    mtx.mweb_tx = MWEB::Tx(std::make_shared<mw::Transaction>(tx));
    return CTransaction(mtx);
}

// `tx` with its one output given another receiver key and message.
mw::Transaction WithOutput(const mw::Transaction& tx, const mw::PublicKey& receiver, const mw::OutputMessage& msg)
{
    const mw::Output& o = tx.GetOutputs()[0];
    std::vector<mw::Input> inputs;
    std::vector<mw::Output> outputs = {
        mw::Output(o.GetCommitment(), o.GetSenderPubKey(), receiver, msg, o.GetRangeProof(), o.GetSignature())};
    std::vector<mw::Kernel> kernels = tx.GetKernels();
    return mw::Transaction(tx.GetKernelOffset(), tx.GetStealthOffset(),
                           mw::TxBody(std::move(inputs), std::move(outputs), std::move(kernels)));
}

bool Standard(const mw::Transaction& tx, std::string& reason)
{
    reason.clear();
    return MWEB::Policy::IsStandardTx(Carry(tx), reason);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_output_standard_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(relay_asks_an_output_for_the_standard_fields_only)
{
    const mw::SecretKey scan(std::vector<uint8_t>(32, 0x33)), spend(std::vector<uint8_t>(32, 0x44));
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spend)};
    std::string reason;

    // what the wallet makes
    const mw::Transaction paid = MWEB::Wallet::BuildPegIn(PEGIN, FEE, addr).tx;
    const mw::Output& out = paid.GetOutputs()[0];
    const mw::OutputMessage& msg = out.GetOutputMessage();
    BOOST_CHECK(out.IsStandard());
    BOOST_CHECK(Standard(paid, reason));

    // the same message with one byte of extra data
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << msg;
    std::vector<unsigned char> raw(ss.begin(), ss.end());
    raw[0] |= mw::OutputMessage::EXTRA_DATA_FEATURE_BIT;
    raw.push_back(1);
    raw.push_back(0x5a);
    CDataStream es(raw, SER_NETWORK, PROTOCOL_VERSION);
    mw::OutputMessage extra;
    es >> extra;
    BOOST_REQUIRE_EQUAL(extra.GetExtraData().size(), 1U);
    BOOST_CHECK(!Standard(WithOutput(paid, out.GetReceiverPubKey(), extra), reason));
    BOOST_CHECK_EQUAL(reason, "non-standard-mweb-tx");

    // no standard fields
    BOOST_CHECK(!Standard(WithOutput(paid, out.GetReceiverPubKey(), mw::OutputMessage()), reason));
    BOOST_CHECK_EQUAL(reason, "non-standard-mweb-tx");

    // a feature bit that has no meaning yet
    const mw::OutputMessage unknown(mw::OutputMessage::STANDARD_FIELDS_FEATURE_BIT | 0x04, msg.GetKeyExchangePubKey(),
                                    msg.GetViewTag(), msg.GetMaskedValue(), msg.GetMaskedNonce());
    BOOST_CHECK(!Standard(WithOutput(paid, out.GetReceiverPubKey(), unknown), reason));

    // a key exchange key that is no point
    const mw::OutputMessage nokey(mw::OutputMessage::STANDARD_FIELDS_FEATURE_BIT, mw::PublicKey(),
                                  msg.GetViewTag(), msg.GetMaskedValue(), msg.GetMaskedNonce());
    BOOST_CHECK(!Standard(WithOutput(paid, out.GetReceiverPubKey(), nokey), reason));

    // a receiver key that is no point
    std::vector<uint8_t> bad = out.GetReceiverPubKey().vec();
    bad[0] = 0x05;
    BOOST_CHECK(!mw::Keys::IsValidPublicKey(mw::PublicKey(bad)));
    BOOST_CHECK(!Standard(WithOutput(paid, mw::PublicKey(bad), msg), reason));
    BOOST_CHECK_EQUAL(reason, "non-standard-mweb-tx");
}

BOOST_AUTO_TEST_SUITE_END()
