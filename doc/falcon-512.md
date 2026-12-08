# Falcon-512 Post-Quantum Cryptography

## Overview

Dogecoin Core includes a Falcon-512 implementation, a lattice-based digital
signature scheme selected by NIST for standardization as part of the
Post-Quantum Cryptography (PQC) project (also known as FN-DSA).

Falcon-512 provides **NIST Security Level 1** (equivalent to AES-128 security),
offering protection against both classical and quantum computing attacks on
digital signatures.

## Parameters

| Parameter | Value |
|-----------|-------|
| Polynomial degree (n) | 512 |
| Log degree (logn) | 9 |
| Modulus (q) | 12289 |
| Public key size | 897 bytes |
| Secret key size | 1281 bytes |
| Max signature size | 752 bytes |
| Nonce size | 40 bytes |
| NIST security level | 1 |

## Architecture

The implementation is in the tree. For the same seed it gives the keys and
signatures of the reference implementation (Thomas Pornin, Falcon Project).

### Core Modules (`src/crypto/`)

- **falcon512.cpp/h** — Verification, signing, key encoding, hash-to-point
- **falcon512_ntru.cpp/h** — Key generation: sampling f and g, solving the NTRU equation
- **falcon512_fft.cpp/h** — FFT and polynomial arithmetic for signing
- **falcon512_fpr.cpp/h** — Constant-time IEEE-754 binary64 arithmetic in integers
- **shake.cpp/h** — SHAKE256
- **pqrandom.h**, `src/pqrandom.cpp` — Random bytes from the node's generator

### Public Interface (`src/crypto/falcon.h`)

C++ wrapper providing:
- `CFalcon512KeyPair` — Key pair container with generation, signing, export/import
- `CFalcon512Verify()` — Standalone signature verification
- `CFalcon512Open()` — Signed message verification and extraction

## Algorithm Description

### Key Generation
1. Generate small polynomials f, g using discrete Gaussian sampling
2. Solve the NTRU equation: fG − gF = q (mod x^n + 1)
3. Public key: h = g/f mod q (encoded as NTT coefficients)
4. Private key: (f, g, F) encoded with trim encoding

### Signing
1. Hash nonce||message to polynomial c using SHAKE256
2. Use Fast Fourier Sampling to find short vector (s1, s2) such that
   s1 + s2·h ≡ c (mod q)
3. Signature: nonce || compressed(s2)

### Verification
1. Decode signature to recover s2
2. Hash nonce||message to recover c
3. Compute s1 = c − s2·h mod q
4. Check ‖(s1, s2)‖² ≤ bound

## NIST KAT Validation

Reference checksums for NIST Known Answer Tests:

```
nistkat-sha256:     da27fe8a462de7307ddf1f9b00072a457d9c5b14e838c148fbe2662094b9a2ca
testvectors-sha256: e6d6d5b0ee34ccdeabfc9d7e5487adafedec13b425f2fe991a1fa6efff3be68a
```

These checksums correspond to the PQClean v20211101 reference implementation.
The unit tests reproduce 20 of its known answers from `src/test/data/falcon512_kat.json`.

## Usage Example

```cpp
#include "crypto/falcon.h"

// Generate key pair
CFalcon512KeyPair kp;
if (!kp.Generate()) { /* error */ }

// Sign a message
const unsigned char msg[] = "Hello, post-quantum world!";
std::vector<unsigned char> sig;
if (!kp.Sign(msg, sizeof(msg) - 1, sig)) { /* error */ }

// Verify signature
std::vector<unsigned char> pk = kp.GetPubKey();
if (!CFalcon512Verify(pk, msg, sizeof(msg) - 1, sig)) {
    // Invalid signature
}
```

## License

The Falcon-512 implementation is distributed under the MIT License, see `COPYING`.

Falcon was designed by the Falcon Project. The reference implementation is by Thomas Pornin
and is under the same licence, Copyright (c) 2017-2019 Falcon Project. `src/crypto/falcon512*.cpp`
follow its arithmetic and carry that notice.
