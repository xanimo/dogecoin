// Copyright (c) 2017 Pieter Wuille
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "bech32.h"

namespace
{
const char* const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const uint32_t BECH32M = 0x2bc830a3;

int CharValue(char c)
{
    for (int i = 0; i < 32; i++)
        if (CHARSET[i] == c) return i;
    return -1;
}

uint32_t PolyMod(const std::vector<uint8_t>& v)
{
    static const uint32_t GEN[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    uint32_t c = 1;
    for (size_t i = 0; i < v.size(); i++) {
        const uint8_t top = c >> 25;
        c = ((c & 0x1ffffff) << 5) ^ v[i];
        for (int j = 0; j < 5; j++)
            if ((top >> j) & 1) c ^= GEN[j];
    }
    return c;
}

std::vector<uint8_t> ExpandHRP(const std::string& hrp)
{
    std::vector<uint8_t> out;
    for (size_t i = 0; i < hrp.size(); i++) out.push_back((unsigned char)hrp[i] >> 5);
    out.push_back(0);
    for (size_t i = 0; i < hrp.size(); i++) out.push_back((unsigned char)hrp[i] & 31);
    return out;
}
} // namespace

namespace bech32m
{
std::string Encode(const std::string& hrp, const std::vector<uint8_t>& values)
{
    if (hrp.empty() || hrp.size() + 7 + values.size() > 90) return std::string();
    for (size_t i = 0; i < hrp.size(); i++)
        if (hrp[i] < 33 || hrp[i] > 126 || (hrp[i] >= 'A' && hrp[i] <= 'Z')) return std::string();
    std::vector<uint8_t> enc = ExpandHRP(hrp);
    for (size_t i = 0; i < values.size(); i++) {
        if (values[i] > 31) return std::string();
        enc.push_back(values[i]);
    }
    enc.resize(enc.size() + 6);
    const uint32_t mod = PolyMod(enc) ^ BECH32M;
    std::string out = hrp + '1';
    for (size_t i = 0; i < values.size(); i++) out += CHARSET[values[i]];
    for (int i = 0; i < 6; i++) out += CHARSET[(mod >> (5 * (5 - i))) & 31];
    return out;
}

bool Decode(const std::string& str, std::string& hrp, std::vector<uint8_t>& values)
{
    bool fLower = false, fUpper = false;
    for (size_t i = 0; i < str.size(); i++) {
        const unsigned char c = str[i];
        if (c < 33 || c > 126) return false;
        if (c >= 'a' && c <= 'z') fLower = true;
        if (c >= 'A' && c <= 'Z') fUpper = true;
    }
    if (fLower && fUpper) return false;
    const size_t pos = str.rfind('1');
    if (str.size() > 90 || pos == std::string::npos || pos == 0 || pos + 7 > str.size()) return false;

    hrp.clear();
    for (size_t i = 0; i < pos; i++) {
        const char c = str[i];
        hrp += (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    std::vector<uint8_t> enc = ExpandHRP(hrp);
    std::vector<uint8_t> data;
    for (size_t i = pos + 1; i < str.size(); i++) {
        const char c = str[i];
        const int v = CharValue((c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c);
        if (v < 0) return false;
        data.push_back((uint8_t)v);
        enc.push_back((uint8_t)v);
    }
    if (PolyMod(enc) != BECH32M) return false;
    values.assign(data.begin(), data.end() - 6);
    return true;
}

bool ConvertBits(std::vector<uint8_t>& out, const std::vector<uint8_t>& in, int from, int to, bool pad)
{
    uint32_t acc = 0;
    int bits = 0;
    const uint32_t maxv = (1 << to) - 1;
    out.clear();
    for (size_t i = 0; i < in.size(); i++) {
        if (in[i] >> from) return false;
        acc = (acc << from) | in[i];
        bits += from;
        while (bits >= to) {
            bits -= to;
            out.push_back((acc >> bits) & maxv);
        }
    }
    if (pad) {
        if (bits) out.push_back((acc << (to - bits)) & maxv);
    } else if (bits >= from || ((acc << (to - bits)) & maxv)) {
        return false;
    }
    return true;
}
} // namespace bech32m
