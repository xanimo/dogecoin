provenance of this vendored tree
================================

upstream is mimblewimble/secp256k1-zkp. the vendored base is

    4b185b1e0d521087a0800fa82609dc9fd67a1a2c
    "Merge pull request #70 from wiesche89/scratch_leak"

which is b247e1ec8ed62b9abf123dc83189d253e17d488d, the base until 2026-12-21,
and the one commit after it.

every other file in this directory is that commit verbatim, including the
upstream README.md above. `include/` is byte-identical to the base.

local changes
-------------

one source change, in `src/secp256k1.c`: a single added

    #include "../prefix.h"

prefix.h renames every `secp256k1_` identifier to `mw_secp256k1_`, so this
library and the consensus `src/secp256k1` link into one binary without
colliding. the include is in the source rather than only a build flag so the
rename applies in every build environment; prefix.h is include-guarded, so a
duplicate `-include` is harmless. the built archive exports 87 `mw_secp256k1_*`
symbols and no unprefixed ones, which is what makes the isolation real rather
than assumed.

`src/java` (the JNI bindings) is dropped. the generated build files present here
and absent upstream (`libsecp256k1-config.h`, `ecmult_static_context.h`,
`stamp-h1`) are build artefacts, not source edits.

why a second secp256k1
----------------------

mweb needs pedersen commitments, bulletproof rangeproofs, aggsig kernel
signatures, the alternate H generator and ecdh. the consensus secp has none of
those modules. porting them onto the modern baseline crosses the ecmult_context
refactor, so the fork is vendored whole instead and kept away from consensus
code by the symbol prefix.

one consequence worth knowing: this fork predates the upstream `privkey` to
`seckey` rename, so it exports `secp256k1_ec_privkey_tweak_add` and a 4-argument
ecdh where the consensus copy has `secp256k1_ec_seckey_tweak_add` and a
6-argument ecdh. `Makefile.am` puts `secp256k1/include` on the include path
before `secp256k1-zkp/include`, so `#include <secp256k1.h>` inside libmw
resolves to the *consensus* header. `libmw/keys.cpp` forward-declares the two
signatures that actually differ rather than pull in the wrong header, and that
is why the build prints deprecation warnings naming `mw_secp256k1_*` symbols:
the attribute comes from the consensus header, macro-renamed, for a symbol that
at link time comes from this library, which deprecates nothing.

distance from upstream
----------------------

none as of 2026-12-21. upstream master is `4b185b1`, the merge of `0eefced "fix
scratch leak"`, and that commit is here verbatim: the two
`secp256k1_scratch_deallocate_frame` calls on the malformed-point paths of
`secp256k1_bulletproof_rangeproof_verify_impl`, and upstream's test for them.

this file used to say the leak was not reachable through libmw. it was. the
single-proof wrapper `secp256k1_bulletproof_rangeproof_verify` allocates a frame
and deallocates one after the impl returns, and that is one pop, not a rewind:
when the impl has left its own frame on the stack the pop takes the impl's and
the wrapper's stays. a proof whose A, S, T1 or T2 has an x coordinate that is on
no curve point therefore left one frame each time. libmw kept one scratch space
for the life of the process, a valid proof nests four frames, and the stack
holds five, with the bound a `VERIFY_CHECK` that release builds compile out. so
after two such proofs the next valid one wrote past the frame arrays. measured
against this tree's library before the fix: 1, 2, 3 and 4 such proofs left 1, 2,
3 and 4 frames, and from two on the first valid proof after them ended in a
segmentation fault. on a node it took two transactions from two peers and then
any transaction with a valid proof, whether or not the extension block was
active on its chain. the measurement cited here before, 4000 malformed proofs
with a valid one verified after each, cannot have included two that fail at
those points.

libmw no longer keeps a scratch space. `libmw/bulletproof.cpp` creates one for
each call and destroys it, as litecoin does, so nothing one call leaves can
reach the next and no two threads are on one stack of frames. it includes this
library's `secp256k1.h` by path to do so: `secp256k1_scratch_space_destroy`
takes a context and then the scratch space in the consensus header, and the
scratch space alone here.

this library's own tests
------------------------

the tree does not build or run them: `make check` at the top runs the consensus
library's. inside this directory the `all` and `check` targets stop on the
`src/java` headers that were dropped, and the test program does not compile as
configured, because it includes headers before `secp256k1.c` brings in
prefix.h. it does build with the prefix forced in:

    make tests CPPFLAGS="-include $PWD/prefix.h"
    ./tests

where the system's openssl is 3.x, configure this directory with
`--disable-openssl-tests` first, or the run stops at the DER comparison with
openssl (`src/tests.c:4753`), which is about that openssl and not this library.
run that way on a copy of this directory at this commit, with the modules the
tree enables: `no problems found`, in 47 seconds. with upstream's test and
without its two deallocations the same run stops at
`tests_impl.h:149: test condition failed: scratch->frame == 0`.

`src/test/mweb_scratch_tests.cpp` covers the same two paths from test_dogecoin,
which `make check` does run.
