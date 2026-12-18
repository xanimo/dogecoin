// Copyright (c) 2017 Pieter Wuille
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_BECH32_H
#define DOGECOIN_BECH32_H

#include <stdint.h>
#include <string>
#include <vector>

/** Bech32m of BIP350: a prefix, "1", values of 5 bits and a 6-character checksum. */
namespace bech32m
{
/** Empty if the prefix or a value cannot be encoded. */
std::string Encode(const std::string& hrp, const std::vector<uint8_t>& values);
/** False unless str is all of one case, at most 90 characters and has a Bech32m checksum. hrp is lower case. */
bool Decode(const std::string& str, std::string& hrp, std::vector<uint8_t>& values);
/** Regroup bits, most significant first. With pad a short last group is filled with zeros, and without it nonzero or whole spare groups fail. */
bool ConvertBits(std::vector<uint8_t>& out, const std::vector<uint8_t>& in, int from, int to, bool pad);
} // namespace bech32m

#endif // DOGECOIN_BECH32_H
