// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/pqrandom.h"

#include "random.h"

#include <algorithm>

void PQRandomBytes(unsigned char* out, size_t len)
{
    // GetStrongRandBytes gives at most 32 bytes a call
    while (len > 0) {
        const size_t n = std::min<size_t>(len, 32);
        GetStrongRandBytes(out, n);
        out += n;
        len -= n;
    }
}
