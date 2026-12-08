// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_FALCON512_FPR_H
#define DOGECOIN_CRYPTO_FALCON512_FPR_H

#include <stdint.h>

/**
 * IEEE 754 binary64 arithmetic on integers, rounding to nearest even, with no
 * branch or memory access that depends on a value. A number is its 64-bit
 * encoding. Zeros and normal numbers only: no infinities, NaNs or subnormals,
 * and a result too small to be normal is zero.
 */
typedef uint64_t Fpr;

/** i 2^sc */
Fpr FprScaled(int64_t i, int sc);
inline Fpr FprOf(int64_t i) { return FprScaled(i, 0); }

Fpr FprAdd(Fpr x, Fpr y);
Fpr FprMul(Fpr x, Fpr y);
/** y must not be zero. */
Fpr FprDiv(Fpr x, Fpr y);
/** x must not be negative. */
Fpr FprSqrt(Fpr x);

inline Fpr FprNeg(Fpr x) { return x ^ ((uint64_t)1 << 63); }
inline Fpr FprSub(Fpr x, Fpr y) { return FprAdd(x, FprNeg(y)); }
inline Fpr FprSqr(Fpr x) { return FprMul(x, x); }
inline Fpr FprInv(Fpr x) { return FprDiv((uint64_t)1023 << 52, x); }
Fpr FprHalf(Fpr x);
Fpr FprDouble(Fpr x);

/** Nearest integer, ties to even. |x| must be below 2^63. */
int64_t FprRint(Fpr x);
/** Largest integer not above x. |x| must be below 2^63. */
int64_t FprFloor(Fpr x);
/** x rounded toward zero. |x| must be below 2^63. */
int64_t FprTrunc(Fpr x);
/** 1 if x < y, else 0. */
int FprLt(Fpr x, Fpr y);

#endif // DOGECOIN_CRYPTO_FALCON512_FPR_H
