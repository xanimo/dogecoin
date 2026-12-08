// Copyright (c) 2017-2019 Falcon Project
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon512_fft.h"

#include <stddef.h>

namespace
{
struct Cplx {
    Fpr re, im;
};

inline Cplx Add(Cplx a, Cplx b) { return Cplx{FprAdd(a.re, b.re), FprAdd(a.im, b.im)}; }
inline Cplx Sub(Cplx a, Cplx b) { return Cplx{FprSub(a.re, b.re), FprSub(a.im, b.im)}; }
inline Cplx Conj(Cplx a) { return Cplx{a.re, FprNeg(a.im)}; }

inline Cplx Mul(Cplx a, Cplx b)
{
    return Cplx{FprSub(FprMul(a.re, b.re), FprMul(a.im, b.im)),
                FprAdd(FprMul(a.re, b.im), FprMul(a.im, b.re))};
}

/** |a|^2 */
inline Fpr Norm(Cplx a) { return FprAdd(FprSqr(a.re), FprSqr(a.im)); }

/** a / b as a times conj(b) / |b|^2 */
inline Cplx Div(Cplx a, Cplx b)
{
    const Fpr inv = FprInv(Norm(b));
    return Mul(a, Cplx{FprMul(b.re, inv), FprMul(FprNeg(b.im), inv)});
}

/**
 * ROOTS[k] is exp(2 i pi rev(k) / 2048) for the 10-bit reversal rev, as the
 * nearest doubles to its cosine and sine. Entry 0 is not used. Entry 1 is i,
 * with a real part of -0. n = 1024 reaches index 767.
 */
const Cplx ROOTS[768] = {
    {0x0000000000000000ULL, 0x0000000000000000ULL},
    {0x8000000000000000ULL, 0x3ff0000000000000ULL},
    {0x3fe6a09e667f3bcdULL, 0x3fe6a09e667f3bcdULL},
    {0xbfe6a09e667f3bcdULL, 0x3fe6a09e667f3bcdULL},
    {0x3fed906bcf328d46ULL, 0x3fd87de2a6aea963ULL},
    {0xbfd87de2a6aea963ULL, 0x3fed906bcf328d46ULL},
    {0x3fd87de2a6aea963ULL, 0x3fed906bcf328d46ULL},
    {0xbfed906bcf328d46ULL, 0x3fd87de2a6aea963ULL},
    {0x3fef6297cff75cb0ULL, 0x3fc8f8b83c69a60bULL},
    {0xbfc8f8b83c69a60bULL, 0x3fef6297cff75cb0ULL},
    {0x3fe1c73b39ae68c8ULL, 0x3fea9b66290ea1a3ULL},
    {0xbfea9b66290ea1a3ULL, 0x3fe1c73b39ae68c8ULL},
    {0x3fea9b66290ea1a3ULL, 0x3fe1c73b39ae68c8ULL},
    {0xbfe1c73b39ae68c8ULL, 0x3fea9b66290ea1a3ULL},
    {0x3fc8f8b83c69a60bULL, 0x3fef6297cff75cb0ULL},
    {0xbfef6297cff75cb0ULL, 0x3fc8f8b83c69a60bULL},
    {0x3fefd88da3d12526ULL, 0x3fb917a6bc29b42cULL},
    {0xbfb917a6bc29b42cULL, 0x3fefd88da3d12526ULL},
    {0x3fe44cf325091dd6ULL, 0x3fe8bc806b151741ULL},
    {0xbfe8bc806b151741ULL, 0x3fe44cf325091dd6ULL},
    {0x3fec38b2f180bdb1ULL, 0x3fde2b5d3806f63bULL},
    {0xbfde2b5d3806f63bULL, 0x3fec38b2f180bdb1ULL},
    {0x3fd294062ed59f06ULL, 0x3fee9f4156c62ddaULL},
    {0xbfee9f4156c62ddaULL, 0x3fd294062ed59f06ULL},
    {0x3fee9f4156c62ddaULL, 0x3fd294062ed59f06ULL},
    {0xbfd294062ed59f06ULL, 0x3fee9f4156c62ddaULL},
    {0x3fde2b5d3806f63bULL, 0x3fec38b2f180bdb1ULL},
    {0xbfec38b2f180bdb1ULL, 0x3fde2b5d3806f63bULL},
    {0x3fe8bc806b151741ULL, 0x3fe44cf325091dd6ULL},
    {0xbfe44cf325091dd6ULL, 0x3fe8bc806b151741ULL},
    {0x3fb917a6bc29b42cULL, 0x3fefd88da3d12526ULL},
    {0xbfefd88da3d12526ULL, 0x3fb917a6bc29b42cULL},
    {0x3feff621e3796d7eULL, 0x3fa91f65f10dd814ULL},
    {0xbfa91f65f10dd814ULL, 0x3feff621e3796d7eULL},
    {0x3fe57d69348ceca0ULL, 0x3fe7b5df226aafafULL},
    {0xbfe7b5df226aafafULL, 0x3fe57d69348ceca0ULL},
    {0x3feced7af43cc773ULL, 0x3fdb5d1009e15cc0ULL},
    {0xbfdb5d1009e15cc0ULL, 0x3feced7af43cc773ULL},
    {0x3fd58f9a75ab1fddULL, 0x3fee212104f686e5ULL},
    {0xbfee212104f686e5ULL, 0x3fd58f9a75ab1fddULL},
    {0x3fef0a7efb9230d7ULL, 0x3fcf19f97b215f1bULL},
    {0xbfcf19f97b215f1bULL, 0x3fef0a7efb9230d7ULL},
    {0x3fe073879922ffeeULL, 0x3feb728345196e3eULL},
    {0xbfeb728345196e3eULL, 0x3fe073879922ffeeULL},
    {0x3fe9b3e047f38741ULL, 0x3fe30ff7fce17035ULL},
    {0xbfe30ff7fce17035ULL, 0x3fe9b3e047f38741ULL},
    {0x3fc2c8106e8e613aULL, 0x3fefa7557f08a517ULL},
    {0xbfefa7557f08a517ULL, 0x3fc2c8106e8e613aULL},
    {0x3fefa7557f08a517ULL, 0x3fc2c8106e8e613aULL},
    {0xbfc2c8106e8e613aULL, 0x3fefa7557f08a517ULL},
    {0x3fe30ff7fce17035ULL, 0x3fe9b3e047f38741ULL},
    {0xbfe9b3e047f38741ULL, 0x3fe30ff7fce17035ULL},
    {0x3feb728345196e3eULL, 0x3fe073879922ffeeULL},
    {0xbfe073879922ffeeULL, 0x3feb728345196e3eULL},
    {0x3fcf19f97b215f1bULL, 0x3fef0a7efb9230d7ULL},
    {0xbfef0a7efb9230d7ULL, 0x3fcf19f97b215f1bULL},
    {0x3fee212104f686e5ULL, 0x3fd58f9a75ab1fddULL},
    {0xbfd58f9a75ab1fddULL, 0x3fee212104f686e5ULL},
    {0x3fdb5d1009e15cc0ULL, 0x3feced7af43cc773ULL},
    {0xbfeced7af43cc773ULL, 0x3fdb5d1009e15cc0ULL},
    {0x3fe7b5df226aafafULL, 0x3fe57d69348ceca0ULL},
    {0xbfe57d69348ceca0ULL, 0x3fe7b5df226aafafULL},
    {0x3fa91f65f10dd814ULL, 0x3feff621e3796d7eULL},
    {0xbfeff621e3796d7eULL, 0x3fa91f65f10dd814ULL},
    {0x3feffd886084cd0dULL, 0x3f992155f7a3667eULL},
    {0xbf992155f7a3667eULL, 0x3feffd886084cd0dULL},
    {0x3fe610b7551d2cdfULL, 0x3fe72d0837efff96ULL},
    {0xbfe72d0837efff96ULL, 0x3fe610b7551d2cdfULL},
    {0x3fed4134d14dc93aULL, 0x3fd9ef7943a8ed8aULL},
    {0xbfd9ef7943a8ed8aULL, 0x3fed4134d14dc93aULL},
    {0x3fd7088530fa459fULL, 0x3feddb13b6ccc23cULL},
    {0xbfeddb13b6ccc23cULL, 0x3fd7088530fa459fULL},
    {0x3fef38f3ac64e589ULL, 0x3fcc0b826a7e4f63ULL},
    {0xbfcc0b826a7e4f63ULL, 0x3fef38f3ac64e589ULL},
    {0x3fe11eb3541b4b23ULL, 0x3feb090a58150200ULL},
    {0xbfeb090a58150200ULL, 0x3fe11eb3541b4b23ULL},
    {0x3fea29a7a0462782ULL, 0x3fe26d054cdd12dfULL},
    {0xbfe26d054cdd12dfULL, 0x3fea29a7a0462782ULL},
    {0x3fc5e214448b3fc6ULL, 0x3fef8764fa714ba9ULL},
    {0xbfef8764fa714ba9ULL, 0x3fc5e214448b3fc6ULL},
    {0x3fefc26470e19fd3ULL, 0x3fbf564e56a9730eULL},
    {0xbfbf564e56a9730eULL, 0x3fefc26470e19fd3ULL},
    {0x3fe3affa292050b9ULL, 0x3fe93a22499263fbULL},
    {0xbfe93a22499263fbULL, 0x3fe3affa292050b9ULL},
    {0x3febd7c0ac6f952aULL, 0x3fdf8ba4dbf89abaULL},
    {0xbfdf8ba4dbf89abaULL, 0x3febd7c0ac6f952aULL},
    {0x3fd111d262b1f677ULL, 0x3feed740e7684963ULL},
    {0xbfeed740e7684963ULL, 0x3fd111d262b1f677ULL},
    {0x3fee6288ec48e112ULL, 0x3fd4135c94176601ULL},
    {0xbfd4135c94176601ULL, 0x3fee6288ec48e112ULL},
    {0x3fdcc66e9931c45eULL, 0x3fec954b213411f5ULL},
    {0xbfec954b213411f5ULL, 0x3fdcc66e9931c45eULL},
    {0x3fe83b0e0bff976eULL, 0x3fe4e6cabbe3e5e9ULL},
    {0xbfe4e6cabbe3e5e9ULL, 0x3fe83b0e0bff976eULL},
    {0x3fb2d52092ce19f6ULL, 0x3fefe9cdad01883aULL},
    {0xbfefe9cdad01883aULL, 0x3fb2d52092ce19f6ULL},
    {0x3fefe9cdad01883aULL, 0x3fb2d52092ce19f6ULL},
    {0xbfb2d52092ce19f6ULL, 0x3fefe9cdad01883aULL},
    {0x3fe4e6cabbe3e5e9ULL, 0x3fe83b0e0bff976eULL},
    {0xbfe83b0e0bff976eULL, 0x3fe4e6cabbe3e5e9ULL},
    {0x3fec954b213411f5ULL, 0x3fdcc66e9931c45eULL},
    {0xbfdcc66e9931c45eULL, 0x3fec954b213411f5ULL},
    {0x3fd4135c94176601ULL, 0x3fee6288ec48e112ULL},
    {0xbfee6288ec48e112ULL, 0x3fd4135c94176601ULL},
    {0x3feed740e7684963ULL, 0x3fd111d262b1f677ULL},
    {0xbfd111d262b1f677ULL, 0x3feed740e7684963ULL},
    {0x3fdf8ba4dbf89abaULL, 0x3febd7c0ac6f952aULL},
    {0xbfebd7c0ac6f952aULL, 0x3fdf8ba4dbf89abaULL},
    {0x3fe93a22499263fbULL, 0x3fe3affa292050b9ULL},
    {0xbfe3affa292050b9ULL, 0x3fe93a22499263fbULL},
    {0x3fbf564e56a9730eULL, 0x3fefc26470e19fd3ULL},
    {0xbfefc26470e19fd3ULL, 0x3fbf564e56a9730eULL},
    {0x3fef8764fa714ba9ULL, 0x3fc5e214448b3fc6ULL},
    {0xbfc5e214448b3fc6ULL, 0x3fef8764fa714ba9ULL},
    {0x3fe26d054cdd12dfULL, 0x3fea29a7a0462782ULL},
    {0xbfea29a7a0462782ULL, 0x3fe26d054cdd12dfULL},
    {0x3feb090a58150200ULL, 0x3fe11eb3541b4b23ULL},
    {0xbfe11eb3541b4b23ULL, 0x3feb090a58150200ULL},
    {0x3fcc0b826a7e4f63ULL, 0x3fef38f3ac64e589ULL},
    {0xbfef38f3ac64e589ULL, 0x3fcc0b826a7e4f63ULL},
    {0x3feddb13b6ccc23cULL, 0x3fd7088530fa459fULL},
    {0xbfd7088530fa459fULL, 0x3feddb13b6ccc23cULL},
    {0x3fd9ef7943a8ed8aULL, 0x3fed4134d14dc93aULL},
    {0xbfed4134d14dc93aULL, 0x3fd9ef7943a8ed8aULL},
    {0x3fe72d0837efff96ULL, 0x3fe610b7551d2cdfULL},
    {0xbfe610b7551d2cdfULL, 0x3fe72d0837efff96ULL},
    {0x3f992155f7a3667eULL, 0x3feffd886084cd0dULL},
    {0xbfeffd886084cd0dULL, 0x3f992155f7a3667eULL},
    {0x3fefff62169b92dbULL, 0x3f8921d1fcdec784ULL},
    {0xbf8921d1fcdec784ULL, 0x3fefff62169b92dbULL},
    {0x3fe6591925f0783dULL, 0x3fe6e74454eaa8afULL},
    {0xbfe6e74454eaa8afULL, 0x3fe6591925f0783dULL},
    {0x3fed696173c9e68bULL, 0x3fd9372a63bc93d7ULL},
    {0xbfd9372a63bc93d7ULL, 0x3fed696173c9e68bULL},
    {0x3fd7c3a9311dcce7ULL, 0x3fedb6526238a09bULL},
    {0xbfedb6526238a09bULL, 0x3fd7c3a9311dcce7ULL},
    {0x3fef4e603b0b2f2dULL, 0x3fca82a025b00451ULL},
    {0xbfca82a025b00451ULL, 0x3fef4e603b0b2f2dULL},
    {0x3fe1734d63dedb49ULL, 0x3fead2bc9e21d511ULL},
    {0xbfead2bc9e21d511ULL, 0x3fe1734d63dedb49ULL},
    {0x3fea63091b02fae2ULL, 0x3fe21a799933eb59ULL},
    {0xbfe21a799933eb59ULL, 0x3fea63091b02fae2ULL},
    {0x3fc76dd9de50bf31ULL, 0x3fef7599a3a12077ULL},
    {0xbfef7599a3a12077ULL, 0x3fc76dd9de50bf31ULL},
    {0x3fefce15fd6da67bULL, 0x3fbc3785c79ec2d5ULL},
    {0xbfbc3785c79ec2d5ULL, 0x3fefce15fd6da67bULL},
    {0x3fe3fed9534556d4ULL, 0x3fe8fbcca3ef940dULL},
    {0xbfe8fbcca3ef940dULL, 0x3fe3fed9534556d4ULL},
    {0x3fec08c426725549ULL, 0x3fdedc1952ef78d6ULL},
    {0xbfdedc1952ef78d6ULL, 0x3fec08c426725549ULL},
    {0x3fd1d3443f4cdb3eULL, 0x3feebbd8c8df0b74ULL},
    {0xbfeebbd8c8df0b74ULL, 0x3fd1d3443f4cdb3eULL},
    {0x3fee817bab4cd10dULL, 0x3fd35410c2e18152ULL},
    {0xbfd35410c2e18152ULL, 0x3fee817bab4cd10dULL},
    {0x3fdd79775b86e389ULL, 0x3fec678b3488739bULL},
    {0xbfec678b3488739bULL, 0x3fdd79775b86e389ULL},
    {0x3fe87c400fba2ebfULL, 0x3fe49a449b9b0939ULL},
    {0xbfe49a449b9b0939ULL, 0x3fe87c400fba2ebfULL},
    {0x3fb5f6d00a9aa419ULL, 0x3fefe1cafcbd5b09ULL},
    {0xbfefe1cafcbd5b09ULL, 0x3fb5f6d00a9aa419ULL},
    {0x3feff095658e71adULL, 0x3faf656e79f820e0ULL},
    {0xbfaf656e79f820e0ULL, 0x3feff095658e71adULL},
    {0x3fe5328292a35596ULL, 0x3fe7f8ece3571771ULL},
    {0xbfe7f8ece3571771ULL, 0x3fe5328292a35596ULL},
    {0x3fecc1f0f3fcfc5cULL, 0x3fdc1249d8011ee7ULL},
    {0xbfdc1249d8011ee7ULL, 0x3fecc1f0f3fcfc5cULL},
    {0x3fd4d1e24278e76aULL, 0x3fee426a4b2bc17eULL},
    {0xbfee426a4b2bc17eULL, 0x3fd4d1e24278e76aULL},
    {0x3feef178a3e473c2ULL, 0x3fd04fb80e37fdaeULL},
    {0xbfd04fb80e37fdaeULL, 0x3feef178a3e473c2ULL},
    {0x3fe01cfc874c3eb7ULL, 0x3feba5aa673590d2ULL},
    {0xbfeba5aa673590d2ULL, 0x3fe01cfc874c3eb7ULL},
    {0x3fe9777ef4c7d742ULL, 0x3fe36058b10659f3ULL},
    {0xbfe36058b10659f3ULL, 0x3fe9777ef4c7d742ULL},
    {0x3fc139f0cedaf577ULL, 0x3fefb5797195d741ULL},
    {0xbfefb5797195d741ULL, 0x3fc139f0cedaf577ULL},
    {0x3fef97f924c9099bULL, 0x3fc45576b1293e5aULL},
    {0xbfc45576b1293e5aULL, 0x3fef97f924c9099bULL},
    {0x3fe2bedb25faf3eaULL, 0x3fe9ef43ef29af94ULL},
    {0xbfe9ef43ef29af94ULL, 0x3fe2bedb25faf3eaULL},
    {0x3feb3e4d3ef55712ULL, 0x3fe0c9704d5d898fULL},
    {0xbfe0c9704d5d898fULL, 0x3feb3e4d3ef55712ULL},
    {0x3fcd934fe5454311ULL, 0x3fef2252f7763adaULL},
    {0xbfef2252f7763adaULL, 0x3fcd934fe5454311ULL},
    {0x3fedfeae622dbe2bULL, 0x3fd64c7ddd3f27c6ULL},
    {0xbfd64c7ddd3f27c6ULL, 0x3fedfeae622dbe2bULL},
    {0x3fdaa6c82b6d3fcaULL, 0x3fed17e7743e35dcULL},
    {0xbfed17e7743e35dcULL, 0x3fdaa6c82b6d3fcaULL},
    {0x3fe771e75f037261ULL, 0x3fe5c77bbe65018cULL},
    {0xbfe5c77bbe65018cULL, 0x3fe771e75f037261ULL},
    {0x3fa2d865759455cdULL, 0x3feffa72effef75dULL},
    {0xbfeffa72effef75dULL, 0x3fa2d865759455cdULL},
    {0x3feffa72effef75dULL, 0x3fa2d865759455cdULL},
    {0xbfa2d865759455cdULL, 0x3feffa72effef75dULL},
    {0x3fe5c77bbe65018cULL, 0x3fe771e75f037261ULL},
    {0xbfe771e75f037261ULL, 0x3fe5c77bbe65018cULL},
    {0x3fed17e7743e35dcULL, 0x3fdaa6c82b6d3fcaULL},
    {0xbfdaa6c82b6d3fcaULL, 0x3fed17e7743e35dcULL},
    {0x3fd64c7ddd3f27c6ULL, 0x3fedfeae622dbe2bULL},
    {0xbfedfeae622dbe2bULL, 0x3fd64c7ddd3f27c6ULL},
    {0x3fef2252f7763adaULL, 0x3fcd934fe5454311ULL},
    {0xbfcd934fe5454311ULL, 0x3fef2252f7763adaULL},
    {0x3fe0c9704d5d898fULL, 0x3feb3e4d3ef55712ULL},
    {0xbfeb3e4d3ef55712ULL, 0x3fe0c9704d5d898fULL},
    {0x3fe9ef43ef29af94ULL, 0x3fe2bedb25faf3eaULL},
    {0xbfe2bedb25faf3eaULL, 0x3fe9ef43ef29af94ULL},
    {0x3fc45576b1293e5aULL, 0x3fef97f924c9099bULL},
    {0xbfef97f924c9099bULL, 0x3fc45576b1293e5aULL},
    {0x3fefb5797195d741ULL, 0x3fc139f0cedaf577ULL},
    {0xbfc139f0cedaf577ULL, 0x3fefb5797195d741ULL},
    {0x3fe36058b10659f3ULL, 0x3fe9777ef4c7d742ULL},
    {0xbfe9777ef4c7d742ULL, 0x3fe36058b10659f3ULL},
    {0x3feba5aa673590d2ULL, 0x3fe01cfc874c3eb7ULL},
    {0xbfe01cfc874c3eb7ULL, 0x3feba5aa673590d2ULL},
    {0x3fd04fb80e37fdaeULL, 0x3feef178a3e473c2ULL},
    {0xbfeef178a3e473c2ULL, 0x3fd04fb80e37fdaeULL},
    {0x3fee426a4b2bc17eULL, 0x3fd4d1e24278e76aULL},
    {0xbfd4d1e24278e76aULL, 0x3fee426a4b2bc17eULL},
    {0x3fdc1249d8011ee7ULL, 0x3fecc1f0f3fcfc5cULL},
    {0xbfecc1f0f3fcfc5cULL, 0x3fdc1249d8011ee7ULL},
    {0x3fe7f8ece3571771ULL, 0x3fe5328292a35596ULL},
    {0xbfe5328292a35596ULL, 0x3fe7f8ece3571771ULL},
    {0x3faf656e79f820e0ULL, 0x3feff095658e71adULL},
    {0xbfeff095658e71adULL, 0x3faf656e79f820e0ULL},
    {0x3fefe1cafcbd5b09ULL, 0x3fb5f6d00a9aa419ULL},
    {0xbfb5f6d00a9aa419ULL, 0x3fefe1cafcbd5b09ULL},
    {0x3fe49a449b9b0939ULL, 0x3fe87c400fba2ebfULL},
    {0xbfe87c400fba2ebfULL, 0x3fe49a449b9b0939ULL},
    {0x3fec678b3488739bULL, 0x3fdd79775b86e389ULL},
    {0xbfdd79775b86e389ULL, 0x3fec678b3488739bULL},
    {0x3fd35410c2e18152ULL, 0x3fee817bab4cd10dULL},
    {0xbfee817bab4cd10dULL, 0x3fd35410c2e18152ULL},
    {0x3feebbd8c8df0b74ULL, 0x3fd1d3443f4cdb3eULL},
    {0xbfd1d3443f4cdb3eULL, 0x3feebbd8c8df0b74ULL},
    {0x3fdedc1952ef78d6ULL, 0x3fec08c426725549ULL},
    {0xbfec08c426725549ULL, 0x3fdedc1952ef78d6ULL},
    {0x3fe8fbcca3ef940dULL, 0x3fe3fed9534556d4ULL},
    {0xbfe3fed9534556d4ULL, 0x3fe8fbcca3ef940dULL},
    {0x3fbc3785c79ec2d5ULL, 0x3fefce15fd6da67bULL},
    {0xbfefce15fd6da67bULL, 0x3fbc3785c79ec2d5ULL},
    {0x3fef7599a3a12077ULL, 0x3fc76dd9de50bf31ULL},
    {0xbfc76dd9de50bf31ULL, 0x3fef7599a3a12077ULL},
    {0x3fe21a799933eb59ULL, 0x3fea63091b02fae2ULL},
    {0xbfea63091b02fae2ULL, 0x3fe21a799933eb59ULL},
    {0x3fead2bc9e21d511ULL, 0x3fe1734d63dedb49ULL},
    {0xbfe1734d63dedb49ULL, 0x3fead2bc9e21d511ULL},
    {0x3fca82a025b00451ULL, 0x3fef4e603b0b2f2dULL},
    {0xbfef4e603b0b2f2dULL, 0x3fca82a025b00451ULL},
    {0x3fedb6526238a09bULL, 0x3fd7c3a9311dcce7ULL},
    {0xbfd7c3a9311dcce7ULL, 0x3fedb6526238a09bULL},
    {0x3fd9372a63bc93d7ULL, 0x3fed696173c9e68bULL},
    {0xbfed696173c9e68bULL, 0x3fd9372a63bc93d7ULL},
    {0x3fe6e74454eaa8afULL, 0x3fe6591925f0783dULL},
    {0xbfe6591925f0783dULL, 0x3fe6e74454eaa8afULL},
    {0x3f8921d1fcdec784ULL, 0x3fefff62169b92dbULL},
    {0xbfefff62169b92dbULL, 0x3f8921d1fcdec784ULL},
    {0x3fefffd8858e8a92ULL, 0x3f7921f0fe670071ULL},
    {0xbf7921f0fe670071ULL, 0x3fefffd8858e8a92ULL},
    {0x3fe67cf78491af10ULL, 0x3fe6c40d73c18275ULL},
    {0xbfe6c40d73c18275ULL, 0x3fe67cf78491af10ULL},
    {0x3fed7d0b02b8ecf9ULL, 0x3fd8daa52ec8a4b0ULL},
    {0xbfd8daa52ec8a4b0ULL, 0x3fed7d0b02b8ecf9ULL},
    {0x3fd820e3b04eaac4ULL, 0x3feda383a9668988ULL},
    {0xbfeda383a9668988ULL, 0x3fd820e3b04eaac4ULL},
    {0x3fef58a2b1789e84ULL, 0x3fc9bdcbf2dc4366ULL},
    {0xbfc9bdcbf2dc4366ULL, 0x3fef58a2b1789e84ULL},
    {0x3fe19d5a09f2b9b8ULL, 0x3feab7325916c0d4ULL},
    {0xbfeab7325916c0d4ULL, 0x3fe19d5a09f2b9b8ULL},
    {0x3fea7f58529fe69dULL, 0x3fe1f0f08bbc861bULL},
    {0xbfe1f0f08bbc861bULL, 0x3fea7f58529fe69dULL},
    {0x3fc83366e89c64c6ULL, 0x3fef6c3f7df5bbb7ULL},
    {0xbfef6c3f7df5bbb7ULL, 0x3fc83366e89c64c6ULL},
    {0x3fefd37914220b84ULL, 0x3fbaa7b724495c03ULL},
    {0xbfbaa7b724495c03ULL, 0x3fefd37914220b84ULL},
    {0x3fe425ff178e6bb1ULL, 0x3fe8dc45331698ccULL},
    {0xbfe8dc45331698ccULL, 0x3fe425ff178e6bb1ULL},
    {0x3fec20de3fa971b0ULL, 0x3fde83e0eaf85114ULL},
    {0xbfde83e0eaf85114ULL, 0x3fec20de3fa971b0ULL},
    {0x3fd233bbabc3bb71ULL, 0x3feeadb2e8e7a88eULL},
    {0xbfeeadb2e8e7a88eULL, 0x3fd233bbabc3bb71ULL},
    {0x3fee9084361df7f2ULL, 0x3fd2f422daec0387ULL},
    {0xbfd2f422daec0387ULL, 0x3fee9084361df7f2ULL},
    {0x3fddd28f1481cc58ULL, 0x3fec5042012b6907ULL},
    {0xbfec5042012b6907ULL, 0x3fddd28f1481cc58ULL},
    {0x3fe89c7e9a4dd4aaULL, 0x3fe473b51b987347ULL},
    {0xbfe473b51b987347ULL, 0x3fe89c7e9a4dd4aaULL},
    {0x3fb787586a5d5b21ULL, 0x3fefdd539ff1f456ULL},
    {0xbfefdd539ff1f456ULL, 0x3fb787586a5d5b21ULL},
    {0x3feff3830f8d575cULL, 0x3fac428d12c0d7e3ULL},
    {0xbfac428d12c0d7e3ULL, 0x3feff3830f8d575cULL},
    {0x3fe5581038975137ULL, 0x3fe7d7836cc33db2ULL},
    {0xbfe7d7836cc33db2ULL, 0x3fe5581038975137ULL},
    {0x3fecd7d9898b32f6ULL, 0x3fdbb7cf2304bd01ULL},
    {0xbfdbb7cf2304bd01ULL, 0x3fecd7d9898b32f6ULL},
    {0x3fd530d880af3c24ULL, 0x3fee31eae870ce25ULL},
    {0xbfee31eae870ce25ULL, 0x3fd530d880af3c24ULL},
    {0x3feefe220c0b95ecULL, 0x3fcfdcdc1adfedf9ULL},
    {0xbfcfdcdc1adfedf9ULL, 0x3feefe220c0b95ecULL},
    {0x3fe0485626ae221aULL, 0x3feb8c38d27504e9ULL},
    {0xbfeb8c38d27504e9ULL, 0x3fe0485626ae221aULL},
    {0x3fe995cf2ed80d22ULL, 0x3fe338400d0c8e57ULL},
    {0xbfe338400d0c8e57ULL, 0x3fe995cf2ed80d22ULL},
    {0x3fc20116d4ec7bcfULL, 0x3fefae8e8e46cfbbULL},
    {0xbfefae8e8e46cfbbULL, 0x3fc20116d4ec7bcfULL},
    {0x3fef9fce55adb2c8ULL, 0x3fc38edbb0cd8d14ULL},
    {0xbfc38edbb0cd8d14ULL, 0x3fef9fce55adb2c8ULL},
    {0x3fe2e780e3e8ea17ULL, 0x3fe9d1b1f5ea80d5ULL},
    {0xbfe9d1b1f5ea80d5ULL, 0x3fe2e780e3e8ea17ULL},
    {0x3feb5889fe921405ULL, 0x3fe09e907417c5e1ULL},
    {0xbfe09e907417c5e1ULL, 0x3feb5889fe921405ULL},
    {0x3fce56ca1e101a1bULL, 0x3fef168f53f7205dULL},
    {0xbfef168f53f7205dULL, 0x3fce56ca1e101a1bULL},
    {0x3fee100cca2980acULL, 0x3fd5ee27379ea693ULL},
    {0xbfd5ee27379ea693ULL, 0x3fee100cca2980acULL},
    {0x3fdb020d6c7f4009ULL, 0x3fed02d4feb2bd92ULL},
    {0xbfed02d4feb2bd92ULL, 0x3fdb020d6c7f4009ULL},
    {0x3fe79400574f55e5ULL, 0x3fe5a28d2a5d7250ULL},
    {0xbfe5a28d2a5d7250ULL, 0x3fe79400574f55e5ULL},
    {0x3fa5fc00d290cd43ULL, 0x3feff871dadb81dfULL},
    {0xbfeff871dadb81dfULL, 0x3fa5fc00d290cd43ULL},
    {0x3feffc251df1d3f8ULL, 0x3f9f693731d1cf01ULL},
    {0xbf9f693731d1cf01ULL, 0x3feffc251df1d3f8ULL},
    {0x3fe5ec3495837074ULL, 0x3fe74f948da8d28dULL},
    {0xbfe74f948da8d28dULL, 0x3fe5ec3495837074ULL},
    {0x3fed2cb220e0ef9fULL, 0x3fda4b4127dea1e5ULL},
    {0xbfda4b4127dea1e5ULL, 0x3fed2cb220e0ef9fULL},
    {0x3fd6aa9d7dc77e17ULL, 0x3feded05f7de47daULL},
    {0xbfeded05f7de47daULL, 0x3fd6aa9d7dc77e17ULL},
    {0x3fef2dc9c9089a9dULL, 0x3fcccf8cb312b286ULL},
    {0xbfcccf8cb312b286ULL, 0x3fef2dc9c9089a9dULL},
    {0x3fe0f426bb2a8e7eULL, 0x3feb23cd470013b4ULL},
    {0xbfeb23cd470013b4ULL, 0x3fe0f426bb2a8e7eULL},
    {0x3fea0c95eabaf937ULL, 0x3fe2960727629ca8ULL},
    {0xbfe2960727629ca8ULL, 0x3fea0c95eabaf937ULL},
    {0x3fc51bdf8597c5f2ULL, 0x3fef8fd5ffae41dbULL},
    {0xbfef8fd5ffae41dbULL, 0x3fc51bdf8597c5f2ULL},
    {0x3fefbc1617e44186ULL, 0x3fc072a047ba831dULL},
    {0xbfc072a047ba831dULL, 0x3fefbc1617e44186ULL},
    {0x3fe3884185dfeb22ULL, 0x3fe958efe48e6dd7ULL},
    {0xbfe958efe48e6dd7ULL, 0x3fe3884185dfeb22ULL},
    {0x3febbed7c49380eaULL, 0x3fdfe2f64be71210ULL},
    {0xbfdfe2f64be71210ULL, 0x3febbed7c49380eaULL},
    {0x3fd0b0d9cfdbdb90ULL, 0x3feee482e25a9dbcULL},
    {0xbfeee482e25a9dbcULL, 0x3fd0b0d9cfdbdb90ULL},
    {0x3fee529f04729ffcULL, 0x3fd472b8a5571054ULL},
    {0xbfd472b8a5571054ULL, 0x3fee529f04729ffcULL},
    {0x3fdc6c7f4997000bULL, 0x3fecabc169a0b900ULL},
    {0xbfecabc169a0b900ULL, 0x3fdc6c7f4997000bULL},
    {0x3fe81a1b33b57accULL, 0x3fe50cc09f59a09bULL},
    {0xbfe50cc09f59a09bULL, 0x3fe81a1b33b57accULL},
    {0x3fb1440134d709b3ULL, 0x3fefed58ecb673c4ULL},
    {0xbfefed58ecb673c4ULL, 0x3fb1440134d709b3ULL},
    {0x3fefe5f3af2e3940ULL, 0x3fb4661179272096ULL},
    {0xbfb4661179272096ULL, 0x3fefe5f3af2e3940ULL},
    {0x3fe4c0a145ec0004ULL, 0x3fe85bc51ae958ccULL},
    {0xbfe85bc51ae958ccULL, 0x3fe4c0a145ec0004ULL},
    {0x3fec7e8e52233cf3ULL, 0x3fdd2016e8e9db5bULL},
    {0xbfdd2016e8e9db5bULL, 0x3fec7e8e52233cf3ULL},
    {0x3fd3b3cefa0414b7ULL, 0x3fee7227db6a9744ULL},
    {0xbfee7227db6a9744ULL, 0x3fd3b3cefa0414b7ULL},
    {0x3feec9b2d3c3bf84ULL, 0x3fd172a0d7765177ULL},
    {0xbfd172a0d7765177ULL, 0x3feec9b2d3c3bf84ULL},
    {0x3fdf3405963fd067ULL, 0x3febf064e15377ddULL},
    {0xbfebf064e15377ddULL, 0x3fdf3405963fd067ULL},
    {0x3fe91b166fd49da2ULL, 0x3fe3d78238c58344ULL},
    {0xbfe3d78238c58344ULL, 0x3fe91b166fd49da2ULL},
    {0x3fbdc70ecbae9fc9ULL, 0x3fefc8646cfeb721ULL},
    {0xbfefc8646cfeb721ULL, 0x3fbdc70ecbae9fc9ULL},
    {0x3fef7ea629e63d6eULL, 0x3fc6a81304f64ab2ULL},
    {0xbfc6a81304f64ab2ULL, 0x3fef7ea629e63d6eULL},
    {0x3fe243d5fb98ac1fULL, 0x3fea4678c8119ac8ULL},
    {0xbfea4678c8119ac8ULL, 0x3fe243d5fb98ac1fULL},
    {0x3feaee04b43c1474ULL, 0x3fe14915af336cebULL},
    {0xbfe14915af336cebULL, 0x3feaee04b43c1474ULL},
    {0x3fcb4732ef3d6722ULL, 0x3fef43d085ff92ddULL},
    {0xbfef43d085ff92ddULL, 0x3fcb4732ef3d6722ULL},
    {0x3fedc8d7cb410260ULL, 0x3fd766340f2418f6ULL},
    {0xbfd766340f2418f6ULL, 0x3fedc8d7cb410260ULL},
    {0x3fd993716141bdffULL, 0x3fed556f52e93eb1ULL},
    {0xbfed556f52e93eb1ULL, 0x3fd993716141bdffULL},
    {0x3fe70a42b3176d7aULL, 0x3fe63503a31c1be9ULL},
    {0xbfe63503a31c1be9ULL, 0x3fe70a42b3176d7aULL},
    {0x3f92d936bbe30efdULL, 0x3feffe9cb44b51a1ULL},
    {0xbfeffe9cb44b51a1ULL, 0x3f92d936bbe30efdULL},
    {0x3feffe9cb44b51a1ULL, 0x3f92d936bbe30efdULL},
    {0xbf92d936bbe30efdULL, 0x3feffe9cb44b51a1ULL},
    {0x3fe63503a31c1be9ULL, 0x3fe70a42b3176d7aULL},
    {0xbfe70a42b3176d7aULL, 0x3fe63503a31c1be9ULL},
    {0x3fed556f52e93eb1ULL, 0x3fd993716141bdffULL},
    {0xbfd993716141bdffULL, 0x3fed556f52e93eb1ULL},
    {0x3fd766340f2418f6ULL, 0x3fedc8d7cb410260ULL},
    {0xbfedc8d7cb410260ULL, 0x3fd766340f2418f6ULL},
    {0x3fef43d085ff92ddULL, 0x3fcb4732ef3d6722ULL},
    {0xbfcb4732ef3d6722ULL, 0x3fef43d085ff92ddULL},
    {0x3fe14915af336cebULL, 0x3feaee04b43c1474ULL},
    {0xbfeaee04b43c1474ULL, 0x3fe14915af336cebULL},
    {0x3fea4678c8119ac8ULL, 0x3fe243d5fb98ac1fULL},
    {0xbfe243d5fb98ac1fULL, 0x3fea4678c8119ac8ULL},
    {0x3fc6a81304f64ab2ULL, 0x3fef7ea629e63d6eULL},
    {0xbfef7ea629e63d6eULL, 0x3fc6a81304f64ab2ULL},
    {0x3fefc8646cfeb721ULL, 0x3fbdc70ecbae9fc9ULL},
    {0xbfbdc70ecbae9fc9ULL, 0x3fefc8646cfeb721ULL},
    {0x3fe3d78238c58344ULL, 0x3fe91b166fd49da2ULL},
    {0xbfe91b166fd49da2ULL, 0x3fe3d78238c58344ULL},
    {0x3febf064e15377ddULL, 0x3fdf3405963fd067ULL},
    {0xbfdf3405963fd067ULL, 0x3febf064e15377ddULL},
    {0x3fd172a0d7765177ULL, 0x3feec9b2d3c3bf84ULL},
    {0xbfeec9b2d3c3bf84ULL, 0x3fd172a0d7765177ULL},
    {0x3fee7227db6a9744ULL, 0x3fd3b3cefa0414b7ULL},
    {0xbfd3b3cefa0414b7ULL, 0x3fee7227db6a9744ULL},
    {0x3fdd2016e8e9db5bULL, 0x3fec7e8e52233cf3ULL},
    {0xbfec7e8e52233cf3ULL, 0x3fdd2016e8e9db5bULL},
    {0x3fe85bc51ae958ccULL, 0x3fe4c0a145ec0004ULL},
    {0xbfe4c0a145ec0004ULL, 0x3fe85bc51ae958ccULL},
    {0x3fb4661179272096ULL, 0x3fefe5f3af2e3940ULL},
    {0xbfefe5f3af2e3940ULL, 0x3fb4661179272096ULL},
    {0x3fefed58ecb673c4ULL, 0x3fb1440134d709b3ULL},
    {0xbfb1440134d709b3ULL, 0x3fefed58ecb673c4ULL},
    {0x3fe50cc09f59a09bULL, 0x3fe81a1b33b57accULL},
    {0xbfe81a1b33b57accULL, 0x3fe50cc09f59a09bULL},
    {0x3fecabc169a0b900ULL, 0x3fdc6c7f4997000bULL},
    {0xbfdc6c7f4997000bULL, 0x3fecabc169a0b900ULL},
    {0x3fd472b8a5571054ULL, 0x3fee529f04729ffcULL},
    {0xbfee529f04729ffcULL, 0x3fd472b8a5571054ULL},
    {0x3feee482e25a9dbcULL, 0x3fd0b0d9cfdbdb90ULL},
    {0xbfd0b0d9cfdbdb90ULL, 0x3feee482e25a9dbcULL},
    {0x3fdfe2f64be71210ULL, 0x3febbed7c49380eaULL},
    {0xbfebbed7c49380eaULL, 0x3fdfe2f64be71210ULL},
    {0x3fe958efe48e6dd7ULL, 0x3fe3884185dfeb22ULL},
    {0xbfe3884185dfeb22ULL, 0x3fe958efe48e6dd7ULL},
    {0x3fc072a047ba831dULL, 0x3fefbc1617e44186ULL},
    {0xbfefbc1617e44186ULL, 0x3fc072a047ba831dULL},
    {0x3fef8fd5ffae41dbULL, 0x3fc51bdf8597c5f2ULL},
    {0xbfc51bdf8597c5f2ULL, 0x3fef8fd5ffae41dbULL},
    {0x3fe2960727629ca8ULL, 0x3fea0c95eabaf937ULL},
    {0xbfea0c95eabaf937ULL, 0x3fe2960727629ca8ULL},
    {0x3feb23cd470013b4ULL, 0x3fe0f426bb2a8e7eULL},
    {0xbfe0f426bb2a8e7eULL, 0x3feb23cd470013b4ULL},
    {0x3fcccf8cb312b286ULL, 0x3fef2dc9c9089a9dULL},
    {0xbfef2dc9c9089a9dULL, 0x3fcccf8cb312b286ULL},
    {0x3feded05f7de47daULL, 0x3fd6aa9d7dc77e17ULL},
    {0xbfd6aa9d7dc77e17ULL, 0x3feded05f7de47daULL},
    {0x3fda4b4127dea1e5ULL, 0x3fed2cb220e0ef9fULL},
    {0xbfed2cb220e0ef9fULL, 0x3fda4b4127dea1e5ULL},
    {0x3fe74f948da8d28dULL, 0x3fe5ec3495837074ULL},
    {0xbfe5ec3495837074ULL, 0x3fe74f948da8d28dULL},
    {0x3f9f693731d1cf01ULL, 0x3feffc251df1d3f8ULL},
    {0xbfeffc251df1d3f8ULL, 0x3f9f693731d1cf01ULL},
    {0x3feff871dadb81dfULL, 0x3fa5fc00d290cd43ULL},
    {0xbfa5fc00d290cd43ULL, 0x3feff871dadb81dfULL},
    {0x3fe5a28d2a5d7250ULL, 0x3fe79400574f55e5ULL},
    {0xbfe79400574f55e5ULL, 0x3fe5a28d2a5d7250ULL},
    {0x3fed02d4feb2bd92ULL, 0x3fdb020d6c7f4009ULL},
    {0xbfdb020d6c7f4009ULL, 0x3fed02d4feb2bd92ULL},
    {0x3fd5ee27379ea693ULL, 0x3fee100cca2980acULL},
    {0xbfee100cca2980acULL, 0x3fd5ee27379ea693ULL},
    {0x3fef168f53f7205dULL, 0x3fce56ca1e101a1bULL},
    {0xbfce56ca1e101a1bULL, 0x3fef168f53f7205dULL},
    {0x3fe09e907417c5e1ULL, 0x3feb5889fe921405ULL},
    {0xbfeb5889fe921405ULL, 0x3fe09e907417c5e1ULL},
    {0x3fe9d1b1f5ea80d5ULL, 0x3fe2e780e3e8ea17ULL},
    {0xbfe2e780e3e8ea17ULL, 0x3fe9d1b1f5ea80d5ULL},
    {0x3fc38edbb0cd8d14ULL, 0x3fef9fce55adb2c8ULL},
    {0xbfef9fce55adb2c8ULL, 0x3fc38edbb0cd8d14ULL},
    {0x3fefae8e8e46cfbbULL, 0x3fc20116d4ec7bcfULL},
    {0xbfc20116d4ec7bcfULL, 0x3fefae8e8e46cfbbULL},
    {0x3fe338400d0c8e57ULL, 0x3fe995cf2ed80d22ULL},
    {0xbfe995cf2ed80d22ULL, 0x3fe338400d0c8e57ULL},
    {0x3feb8c38d27504e9ULL, 0x3fe0485626ae221aULL},
    {0xbfe0485626ae221aULL, 0x3feb8c38d27504e9ULL},
    {0x3fcfdcdc1adfedf9ULL, 0x3feefe220c0b95ecULL},
    {0xbfeefe220c0b95ecULL, 0x3fcfdcdc1adfedf9ULL},
    {0x3fee31eae870ce25ULL, 0x3fd530d880af3c24ULL},
    {0xbfd530d880af3c24ULL, 0x3fee31eae870ce25ULL},
    {0x3fdbb7cf2304bd01ULL, 0x3fecd7d9898b32f6ULL},
    {0xbfecd7d9898b32f6ULL, 0x3fdbb7cf2304bd01ULL},
    {0x3fe7d7836cc33db2ULL, 0x3fe5581038975137ULL},
    {0xbfe5581038975137ULL, 0x3fe7d7836cc33db2ULL},
    {0x3fac428d12c0d7e3ULL, 0x3feff3830f8d575cULL},
    {0xbfeff3830f8d575cULL, 0x3fac428d12c0d7e3ULL},
    {0x3fefdd539ff1f456ULL, 0x3fb787586a5d5b21ULL},
    {0xbfb787586a5d5b21ULL, 0x3fefdd539ff1f456ULL},
    {0x3fe473b51b987347ULL, 0x3fe89c7e9a4dd4aaULL},
    {0xbfe89c7e9a4dd4aaULL, 0x3fe473b51b987347ULL},
    {0x3fec5042012b6907ULL, 0x3fddd28f1481cc58ULL},
    {0xbfddd28f1481cc58ULL, 0x3fec5042012b6907ULL},
    {0x3fd2f422daec0387ULL, 0x3fee9084361df7f2ULL},
    {0xbfee9084361df7f2ULL, 0x3fd2f422daec0387ULL},
    {0x3feeadb2e8e7a88eULL, 0x3fd233bbabc3bb71ULL},
    {0xbfd233bbabc3bb71ULL, 0x3feeadb2e8e7a88eULL},
    {0x3fde83e0eaf85114ULL, 0x3fec20de3fa971b0ULL},
    {0xbfec20de3fa971b0ULL, 0x3fde83e0eaf85114ULL},
    {0x3fe8dc45331698ccULL, 0x3fe425ff178e6bb1ULL},
    {0xbfe425ff178e6bb1ULL, 0x3fe8dc45331698ccULL},
    {0x3fbaa7b724495c03ULL, 0x3fefd37914220b84ULL},
    {0xbfefd37914220b84ULL, 0x3fbaa7b724495c03ULL},
    {0x3fef6c3f7df5bbb7ULL, 0x3fc83366e89c64c6ULL},
    {0xbfc83366e89c64c6ULL, 0x3fef6c3f7df5bbb7ULL},
    {0x3fe1f0f08bbc861bULL, 0x3fea7f58529fe69dULL},
    {0xbfea7f58529fe69dULL, 0x3fe1f0f08bbc861bULL},
    {0x3feab7325916c0d4ULL, 0x3fe19d5a09f2b9b8ULL},
    {0xbfe19d5a09f2b9b8ULL, 0x3feab7325916c0d4ULL},
    {0x3fc9bdcbf2dc4366ULL, 0x3fef58a2b1789e84ULL},
    {0xbfef58a2b1789e84ULL, 0x3fc9bdcbf2dc4366ULL},
    {0x3feda383a9668988ULL, 0x3fd820e3b04eaac4ULL},
    {0xbfd820e3b04eaac4ULL, 0x3feda383a9668988ULL},
    {0x3fd8daa52ec8a4b0ULL, 0x3fed7d0b02b8ecf9ULL},
    {0xbfed7d0b02b8ecf9ULL, 0x3fd8daa52ec8a4b0ULL},
    {0x3fe6c40d73c18275ULL, 0x3fe67cf78491af10ULL},
    {0xbfe67cf78491af10ULL, 0x3fe6c40d73c18275ULL},
    {0x3f7921f0fe670071ULL, 0x3fefffd8858e8a92ULL},
    {0xbfefffd8858e8a92ULL, 0x3f7921f0fe670071ULL},
    {0x3feffff621621d02ULL, 0x3f6921f8becca4baULL},
    {0xbf6921f8becca4baULL, 0x3feffff621621d02ULL},
    {0x3fe68ed1eaa19c71ULL, 0x3fe6b25ced2fe29cULL},
    {0xbfe6b25ced2fe29cULL, 0x3fe68ed1eaa19c71ULL},
    {0x3fed86c48445a44fULL, 0x3fd8ac4b86d5ed44ULL},
    {0xbfd8ac4b86d5ed44ULL, 0x3fed86c48445a44fULL},
    {0x3fd84f6aaaf3903fULL, 0x3fed9a00dd8b3d46ULL},
    {0xbfed9a00dd8b3d46ULL, 0x3fd84f6aaaf3903fULL},
    {0x3fef5da6ed43685dULL, 0x3fc95b49e9b62afaULL},
    {0xbfc95b49e9b62afaULL, 0x3fef5da6ed43685dULL},
    {0x3fe1b250171373bfULL, 0x3feaa9547a2cb98eULL},
    {0xbfeaa9547a2cb98eULL, 0x3fe1b250171373bfULL},
    {0x3fea8d676e545ad2ULL, 0x3fe1dc1b64dc4872ULL},
    {0xbfe1dc1b64dc4872ULL, 0x3fea8d676e545ad2ULL},
    {0x3fc8961727c41804ULL, 0x3fef677556883ceeULL},
    {0xbfef677556883ceeULL, 0x3fc8961727c41804ULL},
    {0x3fefd60d2da75c9eULL, 0x3fb9dfb6eb24a85cULL},
    {0xbfb9dfb6eb24a85cULL, 0x3fefd60d2da75c9eULL},
    {0x3fe4397f5b2a4380ULL, 0x3fe8cc6a75184655ULL},
    {0xbfe8cc6a75184655ULL, 0x3fe4397f5b2a4380ULL},
    {0x3fec2cd14931e3f1ULL, 0x3fde57a86d3cd825ULL},
    {0xbfde57a86d3cd825ULL, 0x3fec2cd14931e3f1ULL},
    {0x3fd263e6995554baULL, 0x3feea68393e65800ULL},
    {0xbfeea68393e65800ULL, 0x3fd263e6995554baULL},
    {0x3fee97ec36016b30ULL, 0x3fd2c41a4e954520ULL},
    {0xbfd2c41a4e954520ULL, 0x3fee97ec36016b30ULL},
    {0x3fddfeff66a941deULL, 0x3fec44833141c004ULL},
    {0xbfec44833141c004ULL, 0x3fddfeff66a941deULL},
    {0x3fe8ac871ede1d88ULL, 0x3fe4605a692b32a2ULL},
    {0xbfe4605a692b32a2ULL, 0x3fe8ac871ede1d88ULL},
    {0x3fb84f8712c130a1ULL, 0x3fefdafa7514538cULL},
    {0xbfefdafa7514538cULL, 0x3fb84f8712c130a1ULL},
    {0x3feff4dc54b1bed3ULL, 0x3faab101bd5f8317ULL},
    {0xbfaab101bd5f8317ULL, 0x3feff4dc54b1bed3ULL},
    {0x3fe56ac35197649fULL, 0x3fe7c6b89ce2d333ULL},
    {0xbfe7c6b89ce2d333ULL, 0x3fe56ac35197649fULL},
    {0x3fece2b32799a060ULL, 0x3fdb8a7814fd5693ULL},
    {0xbfdb8a7814fd5693ULL, 0x3fece2b32799a060ULL},
    {0x3fd5604012f467b4ULL, 0x3fee298f4439197aULL},
    {0xbfee298f4439197aULL, 0x3fd5604012f467b4ULL},
    {0x3fef045a14cf738cULL, 0x3fcf7b7480bd3802ULL},
    {0xbfcf7b7480bd3802ULL, 0x3fef045a14cf738cULL},
    {0x3fe05df3ec31b8b7ULL, 0x3feb7f6686e792e9ULL},
    {0xbfeb7f6686e792e9ULL, 0x3fe05df3ec31b8b7ULL},
    {0x3fe9a4dfa42b06b2ULL, 0x3fe32421ec49a61fULL},
    {0xbfe32421ec49a61fULL, 0x3fe9a4dfa42b06b2ULL},
    {0x3fc264994dfd3409ULL, 0x3fefaafbcb0cfddcULL},
    {0xbfefaafbcb0cfddcULL, 0x3fc264994dfd3409ULL},
    {0x3fefa39bac7a1791ULL, 0x3fc32b7bf94516a7ULL},
    {0xbfc32b7bf94516a7ULL, 0x3fefa39bac7a1791ULL},
    {0x3fe2fbc24b441015ULL, 0x3fe9c2d110f075c2ULL},
    {0xbfe9c2d110f075c2ULL, 0x3fe2fbc24b441015ULL},
    {0x3feb658f14fdbc47ULL, 0x3fe089112032b08cULL},
    {0xbfe089112032b08cULL, 0x3feb658f14fdbc47ULL},
    {0x3fceb86b462de348ULL, 0x3fef1090bc898f5fULL},
    {0xbfef1090bc898f5fULL, 0x3fceb86b462de348ULL},
    {0x3fee18a02fdc66d9ULL, 0x3fd5bee78b9db3b6ULL},
    {0xbfd5bee78b9db3b6ULL, 0x3fee18a02fdc66d9ULL},
    {0x3fdb2f971db31972ULL, 0x3fecf830e8ce467bULL},
    {0xbfecf830e8ce467bULL, 0x3fdb2f971db31972ULL},
    {0x3fe7a4f707bf97d2ULL, 0x3fe59001d5f723dfULL},
    {0xbfe59001d5f723dfULL, 0x3fe7a4f707bf97d2ULL},
    {0x3fa78dbaa5874686ULL, 0x3feff753bb1b9164ULL},
    {0xbfeff753bb1b9164ULL, 0x3fa78dbaa5874686ULL},
    {0x3feffce09ce2a679ULL, 0x3f9c454f4ce53b1dULL},
    {0xbf9c454f4ce53b1dULL, 0x3feffce09ce2a679ULL},
    {0x3fe5fe7cbde56a10ULL, 0x3fe73e558e079942ULL},
    {0xbfe73e558e079942ULL, 0x3fe5fe7cbde56a10ULL},
    {0x3fed36fc7bcbfbdcULL, 0x3fda1d6543b50ac0ULL},
    {0xbfda1d6543b50ac0ULL, 0x3fed36fc7bcbfbdcULL},
    {0x3fd6d998638a0cb6ULL, 0x3fede4160f6d8d81ULL},
    {0xbfede4160f6d8d81ULL, 0x3fd6d998638a0cb6ULL},
    {0x3fef33685a3aaef0ULL, 0x3fcc6d90535d74ddULL},
    {0xbfcc6d90535d74ddULL, 0x3fef33685a3aaef0ULL},
    {0x3fe1097248d0a957ULL, 0x3feb16742a4ca2f5ULL},
    {0xbfeb16742a4ca2f5ULL, 0x3fe1097248d0a957ULL},
    {0x3fea1b26d2c0a75eULL, 0x3fe2818bef4d3cbaULL},
    {0xbfe2818bef4d3cbaULL, 0x3fea1b26d2c0a75eULL},
    {0x3fc57f008654cbdeULL, 0x3fef8ba737cb4b78ULL},
    {0xbfef8ba737cb4b78ULL, 0x3fc57f008654cbdeULL},
    {0x3fefbf470f0a8d88ULL, 0x3fc00ee8ad6fb85bULL},
    {0xbfc00ee8ad6fb85bULL, 0x3fefbf470f0a8d88ULL},
    {0x3fe39c23e3d63029ULL, 0x3fe94990e3ac4a6cULL},
    {0xbfe94990e3ac4a6cULL, 0x3fe39c23e3d63029ULL},
    {0x3febcb54cb0d2327ULL, 0x3fdfb7575c24d2deULL},
    {0xbfdfb7575c24d2deULL, 0x3febcb54cb0d2327ULL},
    {0x3fd0e15b4e1749ceULL, 0x3feeddeb6a078651ULL},
    {0xbfeeddeb6a078651ULL, 0x3fd0e15b4e1749ceULL},
    {0x3fee5a9d550467d3ULL, 0x3fd44310dc8936f0ULL},
    {0xbfd44310dc8936f0ULL, 0x3fee5a9d550467d3ULL},
    {0x3fdc997fc3865389ULL, 0x3feca08f19b9c449ULL},
    {0xbfeca08f19b9c449ULL, 0x3fdc997fc3865389ULL},
    {0x3fe82a9c13f545ffULL, 0x3fe4f9cc25cca486ULL},
    {0xbfe4f9cc25cca486ULL, 0x3fe82a9c13f545ffULL},
    {0x3fb20c9674ed444dULL, 0x3fefeb9d2530410fULL},
    {0xbfefeb9d2530410fULL, 0x3fb20c9674ed444dULL},
    {0x3fefe7ea85482d60ULL, 0x3fb39d9f12c5a299ULL},
    {0xbfb39d9f12c5a299ULL, 0x3fefe7ea85482d60ULL},
    {0x3fe4d3bc6d589f7fULL, 0x3fe84b7111af83faULL},
    {0xbfe84b7111af83faULL, 0x3fe4d3bc6d589f7fULL},
    {0x3fec89f587029c13ULL, 0x3fdcf34baee1cd21ULL},
    {0xbfdcf34baee1cd21ULL, 0x3fec89f587029c13ULL},
    {0x3fd3e39be96ec271ULL, 0x3fee6a61c55d53a7ULL},
    {0xbfee6a61c55d53a7ULL, 0x3fd3e39be96ec271ULL},
    {0x3feed0835e999009ULL, 0x3fd1423eefc69378ULL},
    {0xbfd1423eefc69378ULL, 0x3feed0835e999009ULL},
    {0x3fdf5fdee656cda3ULL, 0x3febe41b611154c1ULL},
    {0xbfebe41b611154c1ULL, 0x3fdf5fdee656cda3ULL},
    {0x3fe92aa41fc5a815ULL, 0x3fe3c3c44981c518ULL},
    {0xbfe3c3c44981c518ULL, 0x3fe92aa41fc5a815ULL},
    {0x3fbe8eb7fde4aa3fULL, 0x3fefc56e3b7d9af6ULL},
    {0xbfefc56e3b7d9af6ULL, 0x3fbe8eb7fde4aa3fULL},
    {0x3fef830f4a40c60cULL, 0x3fc6451a831d830dULL},
    {0xbfc6451a831d830dULL, 0x3fef830f4a40c60cULL},
    {0x3fe258734cbb7110ULL, 0x3fea38184a593bc6ULL},
    {0xbfea38184a593bc6ULL, 0x3fe258734cbb7110ULL},
    {0x3feafb8fd89f57b6ULL, 0x3fe133e9cfee254fULL},
    {0xbfe133e9cfee254fULL, 0x3feafb8fd89f57b6ULL},
    {0x3fcba96334f15dadULL, 0x3fef3e6bbc1bbc65ULL},
    {0xbfef3e6bbc1bbc65ULL, 0x3fcba96334f15dadULL},
    {0x3fedd1fef38a915aULL, 0x3fd73763c9261092ULL},
    {0xbfd73763c9261092ULL, 0x3fedd1fef38a915aULL},
    {0x3fd9c17d440df9f2ULL, 0x3fed4b5b1b187524ULL},
    {0xbfed4b5b1b187524ULL, 0x3fd9c17d440df9f2ULL},
    {0x3fe71bac960e41bfULL, 0x3fe622e44fec22ffULL},
    {0xbfe622e44fec22ffULL, 0x3fe71bac960e41bfULL},
    {0x3f95fd4d21fab226ULL, 0x3feffe1c6870cb77ULL},
    {0xbfeffe1c6870cb77ULL, 0x3f95fd4d21fab226ULL},
    {0x3fefff0943c53bd1ULL, 0x3f8f6a296ab997cbULL},
    {0xbf8f6a296ab997cbULL, 0x3fefff0943c53bd1ULL},
    {0x3fe64715437f535bULL, 0x3fe6f8ca99c95b75ULL},
    {0xbfe6f8ca99c95b75ULL, 0x3fe64715437f535bULL},
    {0x3fed5f7172888a7fULL, 0x3fd96555b7ab948fULL},
    {0xbfd96555b7ab948fULL, 0x3fed5f7172888a7fULL},
    {0x3fd794f5e613dfaeULL, 0x3fedbf9e4395759aULL},
    {0xbfedbf9e4395759aULL, 0x3fd794f5e613dfaeULL},
    {0x3fef492206bcabb4ULL, 0x3fcae4f1d5f3b9abULL},
    {0xbfcae4f1d5f3b9abULL, 0x3fef492206bcabb4ULL},
    {0x3fe15e36e4dbe2bcULL, 0x3feae068f345ecefULL},
    {0xbfeae068f345ecefULL, 0x3fe15e36e4dbe2bcULL},
    {0x3fea54c91090f523ULL, 0x3fe22f2d662c13e2ULL},
    {0xbfe22f2d662c13e2ULL, 0x3fea54c91090f523ULL},
    {0x3fc70afd8d08c4ffULL, 0x3fef7a299c1a322aULL},
    {0xbfef7a299c1a322aULL, 0x3fc70afd8d08c4ffULL},
    {0x3fefcb4703914354ULL, 0x3fbcff533b307dc1ULL},
    {0xbfbcff533b307dc1ULL, 0x3fefcb4703914354ULL},
    {0x3fe3eb33eabe0680ULL, 0x3fe90b7943575efeULL},
    {0xbfe90b7943575efeULL, 0x3fe3eb33eabe0680ULL},
    {0x3febfc9d25a1b147ULL, 0x3fdf081906bff7feULL},
    {0xbfdf081906bff7feULL, 0x3febfc9d25a1b147ULL},
    {0x3fd1a2f7fbe8f243ULL, 0x3feec2cf4b1af6b2ULL},
    {0xbfeec2cf4b1af6b2ULL, 0x3fd1a2f7fbe8f243ULL},
    {0x3fee79db29a5165aULL, 0x3fd383f5e353b6abULL},
    {0xbfd383f5e353b6abULL, 0x3fee79db29a5165aULL},
    {0x3fdd4cd02ba8609dULL, 0x3fec7315899eaad7ULL},
    {0xbfec7315899eaad7ULL, 0x3fdd4cd02ba8609dULL},
    {0x3fe86c0a1d9aa195ULL, 0x3fe4ad79516722f1ULL},
    {0xbfe4ad79516722f1ULL, 0x3fe86c0a1d9aa195ULL},
    {0x3fb52e774a4d4d0aULL, 0x3fefe3e92be9d886ULL},
    {0xbfefe3e92be9d886ULL, 0x3fb52e774a4d4d0aULL},
    {0x3fefef0102826191ULL, 0x3fb07b614e463064ULL},
    {0xbfb07b614e463064ULL, 0x3fefef0102826191ULL},
    {0x3fe51fa81cd99aa6ULL, 0x3fe8098b756e52faULL},
    {0xbfe8098b756e52faULL, 0x3fe51fa81cd99aa6ULL},
    {0x3fecb6e20a00da99ULL, 0x3fdc3f6d47263129ULL},
    {0xbfdc3f6d47263129ULL, 0x3fecb6e20a00da99ULL},
    {0x3fd4a253d11b82f3ULL, 0x3fee4a8dff81ce5eULL},
    {0xbfee4a8dff81ce5eULL, 0x3fd4a253d11b82f3ULL},
    {0x3feeeb074c50a544ULL, 0x3fd0804e05eb661eULL},
    {0xbfd0804e05eb661eULL, 0x3feeeb074c50a544ULL},
    {0x3fe00740c82b82e1ULL, 0x3febb249a0b6c40dULL},
    {0xbfebb249a0b6c40dULL, 0x3fe00740c82b82e1ULL},
    {0x3fe9683f42bd7fe1ULL, 0x3fe374531b817f8dULL},
    {0xbfe374531b817f8dULL, 0x3fe9683f42bd7fe1ULL},
    {0x3fc0d64dbcb26786ULL, 0x3fefb8d18d66adb7ULL},
    {0xbfefb8d18d66adb7ULL, 0x3fc0d64dbcb26786ULL},
    {0x3fef93f14f85ac08ULL, 0x3fc4b8b17f79fa88ULL},
    {0xbfc4b8b17f79fa88ULL, 0x3fef93f14f85ac08ULL},
    {0x3fe2aa76e87aeb58ULL, 0x3fe9fdf4f13149deULL},
    {0xbfe9fdf4f13149deULL, 0x3fe2aa76e87aeb58ULL},
    {0x3feb3115a5f37bf3ULL, 0x3fe0ded0b84bc4b6ULL},
    {0xbfe0ded0b84bc4b6ULL, 0x3feb3115a5f37bf3ULL},
    {0x3fcd31774d2cbdeeULL, 0x3fef2817fc4609ceULL},
    {0xbfef2817fc4609ceULL, 0x3fcd31774d2cbdeeULL},
    {0x3fedf5e36a9ba59cULL, 0x3fd67b949cad63cbULL},
    {0xbfd67b949cad63cbULL, 0x3fedf5e36a9ba59cULL},
    {0x3fda790cd3dbf31bULL, 0x3fed2255c6e5a4e1ULL},
    {0xbfed2255c6e5a4e1ULL, 0x3fda790cd3dbf31bULL},
    {0x3fe760c52c304764ULL, 0x3fe5d9dee73e345cULL},
    {0xbfe5d9dee73e345cULL, 0x3fe760c52c304764ULL},
    {0x3fa14685db42c17fULL, 0x3feffb55e425fdaeULL},
    {0xbfeffb55e425fdaeULL, 0x3fa14685db42c17fULL},
    {0x3feff97c4208c014ULL, 0x3fa46a396ff86179ULL},
    {0xbfa46a396ff86179ULL, 0x3feff97c4208c014ULL},
    {0x3fe5b50b264f7448ULL, 0x3fe782fb1b90b35bULL},
    {0xbfe782fb1b90b35bULL, 0x3fe5b50b264f7448ULL},
    {0x3fed0d672f59d2b9ULL, 0x3fdad473125cdc09ULL},
    {0xbfdad473125cdc09ULL, 0x3fed0d672f59d2b9ULL},
    {0x3fd61d595c88c202ULL, 0x3fee0766d9280f54ULL},
    {0xbfee0766d9280f54ULL, 0x3fd61d595c88c202ULL},
    {0x3fef1c7abe284708ULL, 0x3fcdf5163f01099aULL},
    {0xbfcdf5163f01099aULL, 0x3fef1c7abe284708ULL},
    {0x3fe0b405878f85ecULL, 0x3feb4b7409de7925ULL},
    {0xbfeb4b7409de7925ULL, 0x3fe0b405878f85ecULL},
    {0x3fe9e082edb42472ULL, 0x3fe2d333d34e9bb8ULL},
    {0xbfe2d333d34e9bb8ULL, 0x3fe9e082edb42472ULL},
    {0x3fc3f22f57db4893ULL, 0x3fef9bed7cfbde29ULL},
    {0xbfef9bed7cfbde29ULL, 0x3fc3f22f57db4893ULL},
    {0x3fefb20dc681d54dULL, 0x3fc19d8940be24e7ULL},
    {0xbfc19d8940be24e7ULL, 0x3fefb20dc681d54dULL},
    {0x3fe34c5252c14de1ULL, 0x3fe986aef1457594ULL},
    {0xbfe986aef1457594ULL, 0x3fe34c5252c14de1ULL},
    {0x3feb98fa1fd9155eULL, 0x3fe032ae55edbd96ULL},
    {0xbfe032ae55edbd96ULL, 0x3feb98fa1fd9155eULL},
    {0x3fd01f1806b9fdd2ULL, 0x3feef7d6e51ca3c0ULL},
    {0xbfeef7d6e51ca3c0ULL, 0x3fd01f1806b9fdd2ULL},
    {0x3fee3a33ec75ce85ULL, 0x3fd50163dc197048ULL},
    {0xbfd50163dc197048ULL, 0x3fee3a33ec75ce85ULL},
    {0x3fdbe51517ffc0d9ULL, 0x3fecccee20c2dea0ULL},
    {0xbfecccee20c2dea0ULL, 0x3fdbe51517ffc0d9ULL},
    {0x3fe7e83f87b03686ULL, 0x3fe5454ff5159dfcULL},
    {0xbfe5454ff5159dfcULL, 0x3fe7e83f87b03686ULL},
    {0x3fadd406f9808ec9ULL, 0x3feff21614e131edULL},
    {0xbfeff21614e131edULL, 0x3fadd406f9808ec9ULL},
    {0x3fefdf9922f73307ULL, 0x3fb6bf1b3e79b129ULL},
    {0xbfb6bf1b3e79b129ULL, 0x3fefdf9922f73307ULL},
    {0x3fe48703306091ffULL, 0x3fe88c66e7481ba1ULL},
    {0xbfe88c66e7481ba1ULL, 0x3fe48703306091ffULL},
    {0x3fec5bef59fef85aULL, 0x3fdda60c5cfa10d9ULL},
    {0xbfdda60c5cfa10d9ULL, 0x3fec5bef59fef85aULL},
    {0x3fd3241fb638baafULL, 0x3fee89095bad6025ULL},
    {0xbfee89095bad6025ULL, 0x3fd3241fb638baafULL},
    {0x3feeb4cf515b8811ULL, 0x3fd2038583d727beULL},
    {0xbfd2038583d727beULL, 0x3feeb4cf515b8811ULL},
    {0x3fdeb00695f25620ULL, 0x3fec14d9dc465e57ULL},
    {0xbfec14d9dc465e57ULL, 0x3fdeb00695f25620ULL},
    {0x3fe8ec109b486c49ULL, 0x3fe41272663d108cULL},
    {0xbfe41272663d108cULL, 0x3fe8ec109b486c49ULL},
    {0x3fbb6fa6ec38f64cULL, 0x3fefd0d158d86087ULL},
    {0xbfefd0d158d86087ULL, 0x3fbb6fa6ec38f64cULL},
    {0x3fef70f6434b7eb7ULL, 0x3fc7d0a7bbd2cb1cULL},
    {0xbfc7d0a7bbd2cb1cULL, 0x3fef70f6434b7eb7ULL},
    {0x3fe205baa17560d6ULL, 0x3fea7138de9d60f5ULL},
    {0xbfea7138de9d60f5ULL, 0x3fe205baa17560d6ULL},
    {0x3feac4ffbd3efac8ULL, 0x3fe188591f3a46e5ULL},
    {0xbfe188591f3a46e5ULL, 0x3feac4ffbd3efac8ULL},
    {0x3fca203e1b1831daULL, 0x3fef538b1faf2d07ULL},
    {0xbfef538b1faf2d07ULL, 0x3fca203e1b1831daULL},
    {0x3fedacf42ce68ab9ULL, 0x3fd7f24dd37341e4ULL},
    {0xbfd7f24dd37341e4ULL, 0x3fedacf42ce68ab9ULL},
    {0x3fd908ef81ef7bd1ULL, 0x3fed733f508c0dffULL},
    {0xbfed733f508c0dffULL, 0x3fd908ef81ef7bd1ULL},
    {0x3fe6d5afef4aafcdULL, 0x3fe66b0f3f52b386ULL},
    {0xbfe66b0f3f52b386ULL, 0x3fe6d5afef4aafcdULL},
    {0x3f82d96b0e509703ULL, 0x3fefffa72c978c4fULL},
    {0xbfefffa72c978c4fULL, 0x3f82d96b0e509703ULL},
};
} // namespace

void FalconFFT(Fpr* f, unsigned int logn)
{
    // The first layer pairs f[j] with i f[j + n/2], which is how the halves
    // of the array are read already. Each later layer halves the block size t.
    const size_t hn = (size_t)1 << (logn - 1);
    size_t t = hn;
    for (size_t m = 2; m < 2 * hn; m <<= 1) {
        const size_t ht = t >> 1;
        for (size_t i = 0; i < (m >> 1); i++) {
            const Cplx s = ROOTS[m + i];
            for (size_t j = i * t; j < i * t + ht; j++) {
                const Cplx x = {f[j], f[j + hn]};
                const Cplx y = Mul(Cplx{f[j + ht], f[j + ht + hn]}, s);
                const Cplx sum = Add(x, y), diff = Sub(x, y);
                f[j] = sum.re;
                f[j + hn] = sum.im;
                f[j + ht] = diff.re;
                f[j + ht + hn] = diff.im;
            }
        }
        t = ht;
    }
}

void FalconInvFFT(Fpr* f, unsigned int logn)
{
    const size_t n = (size_t)1 << logn, hn = n >> 1;
    size_t t = 1;
    for (size_t m = n; m > 2; m >>= 1) {
        const size_t hm = m >> 1;
        for (size_t i = 0; i * 2 * t < hn; i++) {
            const Cplx s = Conj(ROOTS[hm + i]);
            for (size_t j = i * 2 * t; j < i * 2 * t + t; j++) {
                const Cplx x = {f[j], f[j + hn]};
                const Cplx y = {f[j + t], f[j + t + hn]};
                const Cplx sum = Add(x, y), diff = Mul(Sub(x, y), s);
                f[j] = sum.re;
                f[j + hn] = sum.im;
                f[j + t] = diff.re;
                f[j + t + hn] = diff.im;
            }
        }
        t <<= 1;
    }
    // The last layer would only double, so divide by n / 2 where n is due.
    const Fpr scale = (uint64_t)(1024 - logn) << 52;
    for (size_t u = 0; u < n; u++) {
        f[u] = FprMul(f[u], scale);
    }
}

void FalconPolyAdd(Fpr* a, const Fpr* b, unsigned int logn)
{
    for (size_t u = 0; u < (size_t)1 << logn; u++) {
        a[u] = FprAdd(a[u], b[u]);
    }
}

void FalconPolySub(Fpr* a, const Fpr* b, unsigned int logn)
{
    for (size_t u = 0; u < (size_t)1 << logn; u++) {
        a[u] = FprSub(a[u], b[u]);
    }
}

void FalconPolyNeg(Fpr* a, unsigned int logn)
{
    for (size_t u = 0; u < (size_t)1 << logn; u++) {
        a[u] = FprNeg(a[u]);
    }
}

void FalconPolyMulConst(Fpr* a, Fpr x, unsigned int logn)
{
    for (size_t u = 0; u < (size_t)1 << logn; u++) {
        a[u] = FprMul(a[u], x);
    }
}

void FalconPolyAdj(Fpr* a, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = hn; u < 2 * hn; u++) {
        a[u] = FprNeg(a[u]);
    }
}

void FalconPolyMul(Fpr* a, const Fpr* b, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = 0; u < hn; u++) {
        const Cplx r = Mul(Cplx{a[u], a[u + hn]}, Cplx{b[u], b[u + hn]});
        a[u] = r.re;
        a[u + hn] = r.im;
    }
}

void FalconPolyMulAdj(Fpr* a, const Fpr* b, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = 0; u < hn; u++) {
        const Cplx r = Mul(Cplx{a[u], a[u + hn]}, Conj(Cplx{b[u], b[u + hn]}));
        a[u] = r.re;
        a[u + hn] = r.im;
    }
}

void FalconPolyMulSelfAdj(Fpr* a, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = 0; u < hn; u++) {
        a[u] = Norm(Cplx{a[u], a[u + hn]});
        a[u + hn] = 0;
    }
}

void FalconPolyDiv(Fpr* a, const Fpr* b, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = 0; u < hn; u++) {
        const Cplx r = Div(Cplx{a[u], a[u + hn]}, Cplx{b[u], b[u + hn]});
        a[u] = r.re;
        a[u + hn] = r.im;
    }
}

void FalconPolyInvNorm2(Fpr* d, const Fpr* a, const Fpr* b, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = 0; u < hn; u++) {
        d[u] = FprInv(FprAdd(Norm(Cplx{a[u], a[u + hn]}), Norm(Cplx{b[u], b[u + hn]})));
    }
}

void FalconPolyAddMulAdj(Fpr* d, const Fpr* F, const Fpr* G, const Fpr* f, const Fpr* g, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = 0; u < hn; u++) {
        const Cplx r = Add(Mul(Cplx{F[u], F[u + hn]}, Conj(Cplx{f[u], f[u + hn]})),
                           Mul(Cplx{G[u], G[u + hn]}, Conj(Cplx{g[u], g[u + hn]})));
        d[u] = r.re;
        d[u + hn] = r.im;
    }
}

void FalconPolyMulReal(Fpr* a, const Fpr* b, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = 0; u < hn; u++) {
        a[u] = FprMul(a[u], b[u]);
        a[u + hn] = FprMul(a[u + hn], b[u]);
    }
}

void FalconPolyDivReal(Fpr* a, const Fpr* b, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = 0; u < hn; u++) {
        const Fpr inv = FprInv(b[u]);
        a[u] = FprMul(a[u], inv);
        a[u + hn] = FprMul(a[u + hn], inv);
    }
}

void FalconPolyLDL(Fpr* d11, Fpr* l10, const Fpr* g00, const Fpr* g01, const Fpr* g11, unsigned int logn)
{
    // d11 and l10 may be g11 and g01.
    const size_t hn = (size_t)1 << (logn - 1);
    for (size_t u = 0; u < hn; u++) {
        const Cplx b = {g01[u], g01[u + hn]};
        const Cplx mu = Div(b, Cplx{g00[u], g00[u + hn]});
        const Cplx d = Sub(Cplx{g11[u], g11[u + hn]}, Mul(mu, Conj(b)));
        d11[u] = d.re;
        d11[u + hn] = d.im;
        l10[u] = mu.re;
        l10[u + hn] = FprNeg(mu.im);
    }
}

void FalconPolySplit(Fpr* f0, Fpr* f1, const Fpr* f, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1), qn = hn >> 1;
    // For n = 2 the single value is f0 + i f1.
    f0[0] = f[0];
    f1[0] = f[hn];
    // Slots 2u and 2u + 1 hold the values at w and -w.
    for (size_t u = 0; u < qn; u++) {
        const Cplx a = {f[2 * u], f[2 * u + hn]};
        const Cplx b = {f[2 * u + 1], f[2 * u + 1 + hn]};
        const Cplx even = Add(a, b);
        const Cplx odd = Mul(Sub(a, b), Conj(ROOTS[u + hn]));
        f0[u] = FprHalf(even.re);
        f0[u + qn] = FprHalf(even.im);
        f1[u] = FprHalf(odd.re);
        f1[u + qn] = FprHalf(odd.im);
    }
}

void FalconPolyMerge(Fpr* f, const Fpr* f0, const Fpr* f1, unsigned int logn)
{
    const size_t hn = (size_t)1 << (logn - 1), qn = hn >> 1;
    f[0] = f0[0];
    f[hn] = f1[0];
    for (size_t u = 0; u < qn; u++) {
        const Cplx a = {f0[u], f0[u + qn]};
        const Cplx b = Mul(Cplx{f1[u], f1[u + qn]}, ROOTS[u + hn]);
        const Cplx sum = Add(a, b), diff = Sub(a, b);
        f[2 * u] = sum.re;
        f[2 * u + hn] = sum.im;
        f[2 * u + 1] = diff.re;
        f[2 * u + 1 + hn] = diff.im;
    }
}
