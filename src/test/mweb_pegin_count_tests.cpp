// An extension block declares the peg-ins its block pays for, no more and no fewer.

#include "test/test_bitcoin.h"

#include <mw/crypto/Keys.h>
#include <mw/models/block/Block.h>
#include <mw/node/MWEBState.h>
#include <mw/node/BlockBuilder.h>
#include <mw/wallet/Stealth.h>

#include "amount.h"
#include "mweb/mweb_wallet.h"

#include <boost/test/unit_test.hpp>

#include <stdexcept>
#include <string>

BOOST_FIXTURE_TEST_SUITE(mweb_pegin_count_tests, TestingSetup)

static std::string Refusal(const mw::Block& block, const std::vector<mw::PegInCoin>& pegins)
{
    try {
        block.Validate(pegins, {});
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

BOOST_AUTO_TEST_CASE(a_peg_in_no_output_pays_for_is_refused)
{
    const mw::SecretKey scan(std::vector<uint8_t>(32, 0x11)), spend(std::vector<uint8_t>(32, 0x22));
    const mw::wallet::StealthAddress addr{mw::Keys::PublicKeyFrom(scan), mw::Keys::PublicKeyFrom(spend)};
    const MWEB::Wallet::PegInResult a = MWEB::Wallet::BuildPegIn(7 * COIN, 100000, addr);
    const MWEB::Wallet::PegInResult b = MWEB::Wallet::BuildPegIn(5 * COIN, 100000, addr);

    mw::MWEBState state;
    auto builder = mw::BlockBuilder::Create(1, nullptr, state);
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(a.tx), a.tx.GetPegIns()));
    BOOST_REQUIRE(builder->AddTransaction(std::make_shared<mw::Transaction>(b.tx), b.tx.GetPegIns()));
    const mw::Block::Ptr block = builder->Build();
    BOOST_REQUIRE(block != nullptr);

    const mw::PegInCoin paidA = a.tx.GetPegIns().at(0), paidB = b.tx.GetPegIns().at(0);
    // both paid for, in either order
    BOOST_CHECK_EQUAL(Refusal(*block, {paidA, paidB}), "");
    BOOST_CHECK_EQUAL(Refusal(*block, {paidB, paidA}), "");
    // one of the two the extension block declares is not paid for, or neither is
    BOOST_CHECK_EQUAL(Refusal(*block, {paidA}), "Pegin count mismatch");
    BOOST_CHECK_EQUAL(Refusal(*block, {paidB}), "Pegin count mismatch");
    BOOST_CHECK_EQUAL(Refusal(*block, {}), "Pegin count mismatch");
    // one paid for twice
    BOOST_CHECK_EQUAL(Refusal(*block, {paidA, paidB, paidA}), "Pegin count mismatch");
    BOOST_CHECK_EQUAL(Refusal(*block, {paidA, paidA}), "Pegin mismatch: no kernel for canonical peg-in output");
}

BOOST_AUTO_TEST_SUITE_END()
