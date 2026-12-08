// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_FALCON512_NTRU_H
#define DOGECOIN_CRYPTO_FALCON512_NTRU_H

#include <stdint.h>

/**
 * Find F and G with coefficients in [-127, 127] such that f G - g F = 12289
 * modulo X^512 + 1 (specification algorithm 6). False if there are none or
 * the reduction does not get that far, which a key generator answers by
 * drawing f and g again.
 *
 * The result is the one the Falcon reference code gives: every rounding step
 * of its Babai reduction is repeated in the same order. Time depends on f and
 * g only through the verdict.
 */
bool Falcon512SolveNTRU(int8_t F[512], int8_t G[512], const int8_t f[512], const int8_t g[512]);

#endif // DOGECOIN_CRYPTO_FALCON512_NTRU_H
