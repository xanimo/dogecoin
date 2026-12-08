// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_PQRANDOM_H
#define DOGECOIN_CRYPTO_PQRANDOM_H

#include <stddef.h>

/** Random bytes for post-quantum keys and signatures. Defined in pqrandom.cpp, outside the consensus library. */
void PQRandomBytes(unsigned char* out, size_t len);

#endif // DOGECOIN_CRYPTO_PQRANDOM_H
