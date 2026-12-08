// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_FALCON512_FFT_H
#define DOGECOIN_CRYPTO_FALCON512_FFT_H

#include "crypto/falcon512_fpr.h"

/**
 * Polynomials modulo X^n + 1 for n = 2^logn, logn from 1 to 10, as n Fpr.
 *
 * In FFT form a polynomial is its values at the n/2 roots of X^n + 1 with
 * positive imaginary part, in bit-reversed order: real parts in the first half
 * of the array and imaginary parts in the second. The values at the other
 * roots are the conjugates. Nothing here branches or indexes on a value.
 */

/** Coefficients to FFT form, in place. */
void FalconFFT(Fpr* f, unsigned int logn);
/** FFT form to coefficients, in place. */
void FalconInvFFT(Fpr* f, unsigned int logn);

/** a += b, a -= b and a = -a, in either form. */
void FalconPolyAdd(Fpr* a, const Fpr* b, unsigned int logn);
void FalconPolySub(Fpr* a, const Fpr* b, unsigned int logn);
void FalconPolyNeg(Fpr* a, unsigned int logn);
/** a *= x for a real constant x, in either form. */
void FalconPolyMulConst(Fpr* a, Fpr x, unsigned int logn);

/** The rest take FFT form. adj(a) is the conjugate of a at every root. */
void FalconPolyAdj(Fpr* a, unsigned int logn);
/** a *= b */
void FalconPolyMul(Fpr* a, const Fpr* b, unsigned int logn);
/** a *= adj(b) */
void FalconPolyMulAdj(Fpr* a, const Fpr* b, unsigned int logn);
/** a *= adj(a) */
void FalconPolyMulSelfAdj(Fpr* a, unsigned int logn);
/** a /= b */
void FalconPolyDiv(Fpr* a, const Fpr* b, unsigned int logn);
/** d = 1 / (a adj(a) + b adj(b)), which is real: only the first half of d is written. */
void FalconPolyInvNorm2(Fpr* d, const Fpr* a, const Fpr* b, unsigned int logn);
/** d = F adj(f) + G adj(g) */
void FalconPolyAddMulAdj(Fpr* d, const Fpr* F, const Fpr* G, const Fpr* f, const Fpr* g, unsigned int logn);
/** a *= b and a /= b for a real b, of which only the first half is read. */
void FalconPolyMulReal(Fpr* a, const Fpr* b, unsigned int logn);
void FalconPolyDivReal(Fpr* a, const Fpr* b, unsigned int logn);

/**
 * LDL decomposition of the self-adjoint matrix [[g00, g01], [adj(g01), g11]]:
 * l10 = adj(g01 / g00) and d11 = g11 - l10 adj(l10) g00. g00 is its own d00.
 */
void FalconPolyLDL(Fpr* d11, Fpr* l10, const Fpr* g00, const Fpr* g01, const Fpr* g11, unsigned int logn);

/** f(x) = f0(x^2) + x f1(x^2), with f0 and f1 of half the degree. */
void FalconPolySplit(Fpr* f0, Fpr* f1, const Fpr* f, unsigned int logn);
void FalconPolyMerge(Fpr* f, const Fpr* f0, const Fpr* f1, unsigned int logn);

#endif // DOGECOIN_CRYPTO_FALCON512_FFT_H
