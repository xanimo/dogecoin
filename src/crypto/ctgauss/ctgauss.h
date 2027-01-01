/* Copyright (c) 2026 xanimo
 * Distributed under the MIT software license, see the accompanying
 * file LICENSE or http://www.opensource.org/licenses/mit-license.php. */

#ifndef CTGAUSS_H
#define CTGAUSS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Largest supported log2 of sigma squared. */
#define CTGAUSS_MAX_LG_SIGMA2 96

/*
 * One Marsaglia polar attempt in integer arithmetic. a0 and a1 are signed
 * 128-bit integers, each two little-endian 64-bit words. With x = a * 2^-127,
 * s = x0^2 + x1^2 and f = sqrt((2 * 2^lg_sigma2 - 1/6) * -ln(s) / s), sets
 * out[i] = floor(f * xi + 1/2) and returns 1 if 0 < s < 1. Returns 0
 * otherwise, or if lg_sigma2 is out of range, with out zeroed.
 *
 * Runs the same instructions for every a0 and a1. The result differs from the
 * exact one only if f * xi lies within 2^-128 + 2^-148 of a half-integer.
 */
int ctgauss_pair(const uint64_t a0[2], const uint64_t a1[2], unsigned int lg_sigma2, int64_t out[2]);

/*
 * Fill out[0..n) from a stream of 32-byte attempts, each two little-endian
 * signed 128-bit integers. n must be even. Returns 0 if the stream runs out, in
 * which case every sample already written to out is zeroed again. consumed may
 * be NULL; otherwise it receives the number of bytes read, on success and when
 * the stream runs out (not when the arguments are rejected). The number of
 * attempts is not hidden.
 */
int ctgauss_from_stream(const uint8_t* stream, size_t len, unsigned int lg_sigma2,
                        int64_t* out, size_t n, size_t* consumed);

#ifdef __cplusplus
}
#endif

#endif /* CTGAUSS_H */
