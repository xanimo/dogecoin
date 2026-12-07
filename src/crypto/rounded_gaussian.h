// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_ROUNDED_GAUSSIAN_H
#define BITCOIN_CRYPTO_ROUNDED_GAUSSIAN_H

#include <stddef.h>
#include <stdint.h>

/** Largest supported log2 of sigma squared. */
static const unsigned int ROUNDED_GAUSSIAN_MAX_LG_SIGMA2 = 96;

/**
 * One Marsaglia polar attempt in integer arithmetic. With x = a * 2^-63,
 * s = x0^2 + x1^2 and f = sqrt((2 * 2^lg_sigma2 - 1/6) * -ln(s) / s), sets
 * out[i] = floor(f * xi + 1/2) and returns true if 0 < s < 1. Returns false
 * otherwise, with out zeroed.
 *
 * Runs the same instructions for every a0 and a1. The result differs from the
 * exact one only if f * xi lies within 2^-127 of a half-integer.
 * lg_sigma2 must not exceed ROUNDED_GAUSSIAN_MAX_LG_SIGMA2.
 */
bool RoundedGaussianPair(int64_t a0, int64_t a1, unsigned int lg_sigma2, int64_t out[2]);

/**
 * Fill out[0..n) from a stream of 16-byte attempts, each two little-endian
 * signed 64-bit integers. n must be even. Returns false if the stream runs out.
 * The number of attempts is not hidden.
 */
bool RoundedGaussianFromStream(const unsigned char* stream, size_t len, unsigned int lg_sigma2,
                               int64_t* out, size_t n, size_t* consumed = NULL);

#endif // BITCOIN_CRYPTO_ROUNDED_GAUSSIAN_H
