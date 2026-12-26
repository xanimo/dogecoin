# litecoin mweb fix triage

triages every litecoin commit touching `src/libmw` or `src/mweb` after
v0.21.5.6 (2026-07-29), the version the divergence writeup pins, against this
port. sorted by the buckets that writeup argues for: applicable, applicable with
a different shape, and not-applicable-for-absence, which is a different claim
than behavioural equivalence and is recorded as such.

five commits. one is not applicable, four are ported, none remain.

four more commits after the tag change how mweb behaves from outside those two
directories, in `net_processing.cpp`, `validation.cpp` and `txmempool.cpp`.
they are in the last section. three are ported and one has a counterpart here
that was not compared with it case by case.

ported since this was written: a399fc4ca73d, 70ea696f361c, b4313c34d27b (with
the hogex accounting move ahead of it), f6afd2682620. each section below records
what actually landed, which in two cases is not the shape the upstream diff has.
ported work is named by what the commit does rather than by hash, since the
branch rebases and hashes do not survive it.

## a399fc4ca73d  validate: reject empty MWEB kernel extradata  (2026-08-07)

PORTED, with both halves of the pair rather than one: the commit adding
`HasCanonicalPegOutFeature` and `HasCanonicalExtraDataFeature`.

adds `Kernel::HasCanonicalExtraDataFeature()` and rejects a block whose kernels
set the extra-data feature bit without carrying extra data, gated on a new
`mweb_extradata_feature_activation_height`. mirrors the pegout rule already
upstream.

the port was missing both halves of that pair, so both landed together:
`HasCanonicalPegOutFeature` and `HasCanonicalExtraDataFeature` on `Kernel`, both
enforced in `ContextualCheckBlock`.

two deliberate divergences. no activation height, because mweb has never
activated here and there are no kernels predating the rule to grandfather, so
`consensus/params.h` gains neither of upstream's two params. and the rejection
is classified as mutation rather than consensus, though not for upstream's
stated reason: `ReadCompactSize` rejects non-canonical encodings and the
features byte differs, so such a kernel does not reserialize to the same mmr
leaf. it must still not be a consensus verdict because nothing has
authenticated the body against the hogex-committed header at that point, so a
body swapped in under an honest header carries the honest block's hash.

policy already kept these off the relay path (`Kernel::IsStandard()` is
`m_features < EXTRA_DATA_FEATURE_BIT`), but a miner could put one in a block,
which is what the consensus rule is for.

## f6afd2682620  mweb: validate staged block aggregates incrementally  (2026-09-05)

PORTED in two commits: the one extracting the sum validators, and the one
validating the staged set in `BlockBuilder::AddTransaction`.

validates kernel and stealth aggregates as transactions are staged into a block
rather than only when the block is built, so a staged set that cannot balance is
rejected at the point it stops balancing.

upstream carries this in `KernelSumValidator.h` and `StealthSumValidator.h`. the
port had no such files: both sums were inline in `ValidateBodyCrypto`
(`libmw.cpp`), which the divergence writeup records, so the fix could not be
taken as a diff. the first extracts the two sums into headers of those names
under `mw/consensus` with no behaviour change, and the second has
`BlockBuilder::AddTransaction` merge into a running body, run both rules over
it, and roll the merge back on failure. `Build()` consumes that body rather than
re-merging, so there is one accumulation.

the port checks the whole staged set where upstream carries running sum state.
the two agree on what they reject: balanced transactions sum to a balanced set
whenever the block offset is the scalar sum of theirs. checking the set does not
assume `CombineOffsets` produces that sum, which is the bug the XOR aggregation
had. the cost is a sum over the staged set per addition, paid by the builder.

## 70ea696f361c  mweb: harden same-hash block mutation handling  (2026-09-05)

PORTED, in the commit classifying mutated blocks as mutation rather than
consensus failure.

upstream moved the HogEx marker check ahead of the loop that rejects peg-in
outputs in the coinbase or HogEx, because the marker is not committed by the
canonical merkle root: a mutated block carrying the same hash would otherwise be
rejected as consensus-invalid rather than mutated, which poisons the hash as
permanently failed. it also factors out `Block::HasValidKernelMMR`.

the port ran them in the pre-fix order and landed the reorder, plus the check
that only the last transaction carries the marker, which the port never had.
the five rejections reachable by mutating the marker or the extension block now
set `corruptionPossible`, which is 1.14's equivalent of `BLOCK_MUTATED`:
`AcceptBlock` (`validation.cpp:3581`) sets `BLOCK_FAILED_VALID` only when it is
clear.

the `HasValidKernelMMR` factoring is NOT ported. upstream uses it to
authenticate the body before making feature-bit decisions permanent; here those
decisions are classified as mutation instead, which is safe but coarser. worth
revisiting if the feature rules ever need a consensus verdict.

## b4313c34d27b  mweb: prevent disk-reparse validation bypass  (2026-09-05)

PORTED, in the commit revalidating the body `ConnectBlock` applies, after the
commit moving the hogex accounting to connect made it possible.

calls `ContextualCheckBlock` at the top of `Node::ConnectBlock` so the body
actually being applied is revalidated, including after a reload from disk.

the port has no `MWEB::Node::ConnectBlock` to patch, so the call went where the
accumulator is actually mutated, in `ConnectBlock` (`validation.cpp`), ahead of
the `fJustCheck` return so a mining template is checked too.

porting it first required moving the hogex accounting. it reads the previous
block's `hogex_hash` and `mweb_amount`, which only `ConnectBlock` populates, and
it was running from `AcceptBlock`. `LoadExternalBlockFile` accepts every block in
a file before activating anything, so a reindex of a chain with mweb active died
at the second mweb block with `bad-hogex-prevout`. measured: 751 of 800 blocks
before, 800 of 800 after.

## b8ccaf3552a9  libmw: close POSIX copy file descriptors  (2026-09-08)

not applicable, for absence.

a two-line fix in the vendored `ghc::filesystem` header
(`src/libmw/deps/ghc/include/ghc/filesystem.hpp`). the port vendors no
dependencies under `src/libmw`: there is no `deps` directory, and filesystem
access goes through the tree's own `fs`. nothing to port rather than already
equivalent.

## outside the two directories

found by listing `v0.21.5.6..v0.21.5.8` over `src/net_processing.cpp`,
`src/validation.cpp`, `src/txmempool.cpp`, `src/miner.cpp`, `src/primitives`,
`src/blockencodings.cpp` and `src/script`, and reading each subject. nine
commits touch those paths or the two directories; five are the ones above.

### c07d6228c  net: avoid MWEB recentRejects censorship  (2026-09-08)

PORTED, in the commit that forgets a refused transaction whose txid omits its
mweb data.

a txid covers neither the extension data nor the hogex marker, so a peg-in sent
without its extension data has the txid of the whole one. it was refused as
`pegin-without-kernel` and put in `recentRejects`, and the node then did not ask
for the whole transaction until the next block. upstream leaves such a
transaction out of the filter in `ProcessOrphanTx` and in the `tx` handler. 1.14
has one insert in each of those two places and the port guards both. upstream's
test is `mweb_wtxid_recentrejects.py`, the port's is `mweb-recentrejects.py`.

### 0cb141964  validation: defer MWEB fast relay until after connect  (2026-09-08)

PORTED, in the commit that takes a copy whose extension block does not connect
for a copy.

upstream signals `NewPoWValidBlock` for a block with an extension block from
`ConnectTip` and not from `AcceptBlock`, because the extension block is not
under the block hash and is only checked against the state on connect. the port
does the same.

the same port commit carries two things upstream already had at the tag and the
port did not: a failure to connect the extension block is corruption possible
(`mweb-connect-failed` is `BLOCK_MUTATED` there), and the stored copy is dropped
(`EraseBlockData`). upstream keeps the transaction counts of the block it drops
and marks it with a status bit; the port clears them and unlinks what is stored
above, as `RewindBlockIndex` does, which needs no new status bit and walks the
candidate set once.

upstream also takes a mutex around `ProcessNewBlock`, so that of two bodies
under one hash one cannot be connected while the other is the one stored. NOT
ported. whether 1.14's single message thread and its rpc threads can produce
that was not looked at.

### 32413709d  validation: Fix script check data lifetime  (2026-05-06, merged after the tag)

PORTED, in the commit that declares the per-transaction data ahead of the
script check queue's control.

not an mweb fix, but it is in `ConnectBlock` and the port inherits the same
order from 1.14: the control is declared before the vector its queued checks
point into, so a return taken before `control.Wait()` destroys the vector and
then waits for the checks. only a witness v0 signature hash reads that data, so
nothing reads it on a chain without witnesses.

### 36f06455f  mempool: evict MWEB conflicts when blocks connect  (2026-09-05)

DIFFERENT SHAPE, compared, PORTED IN PART.

the port has `CTxMemPool::removeForMWEBBlock`, which removes what the block
mined and then, as conflicts with their descendants, what shares only some
kernels with the block, what makes an output the block made and what spends an
output the block spent. upstream separates an aggregate that shares only some of
its kernels with the block, removes the child of an output the block cut
through, and keeps the child of a mined transaction whose output survives the
block.

the last two are a mempool transaction with an MWEB input spending the output
of another mempool transaction. the mempool takes one now: the input is held to
the output the other transaction makes (`MWEB::Node::CheckInputsUnspent`), the
maker is its parent (`mapMWEBOutputs`), and a second transaction that makes the
same output is refused. a mined transaction goes alone and its child stays,
since the child's input is then in the state. a child of an output the block
also spent goes as a conflict, through the block's spent ids. there is no
cut-through here.

conflicts leave before what was mined, as upstream. a mined transaction whose
parent made a copy of an output the block makes has lost that parent by then,
and its child stays and counts no ancestor. the one case left over is a block
that holds a mempool transaction's kernel and none of its inputs: the parent
stays, and the mined transaction's descendants go with it.

the first is ported as before. an aggregate that shares only some kernels with
the block, or whose canonical side the block does not have, left the port as
BLOCK, and MemPoolConflictRemovalTracker passes only CONFLICT on to the wallet,
so the wallet was never told. it now leaves as CONFLICT, and
partly_mined_is_a_conflict fails with every shared kernel counted as mined.

upstream's cache of mined transactions by kernel (`RecentMWEBTxCache`, 1000
kernels and 20 MB) is ported. a block does not keep the transactions its
extension block came from, so when a block leaves the chain `DisconnectTip`
takes them from the cache, parents first, and a peg-in returns whole and keeps
the spend of its output as its child. `ResolveMempoolParentsForReorg` is
upstream's. the cache is in memory and a restart empties it.

upstream's refusal of a transaction that carries the kernel of a mempool
transaction (mweb-kernel-conflict) is ported, with its exception: a transaction
that replaces the one with the kernel may carry it and make the same output. the
port tells the two apart by an ordinary coin that both spend, which is what makes
them conflicts, and leaves the rest to the replacement rules. without the
exception a peg-in's fee could not be raised, and `bumpfee` recorded a
transaction that the mempool had refused.

### 520df9f38161  policy: price MWEB weight as virtual bytes in mempool ranking and admission  (2026-12-01)

DIFFERENT SHAPE, PORTED.

a transaction with no ordinary half is 10 bytes without its extension data,
and that was its size to the mempool: at the relay floor it outranked every
ordinary transaction, so a full mempool evicted them for it and then asked the
rate of 10 bytes of what came after. upstream counts extension weight as bytes
in the comparators, in the rate of an evicted package and in the charge for
admission, and keeps a flat charge for the template's cutoff.

the port counts it once, in `CTxMemPoolEntry::GetTxSize`, at
`mw::BYTES_PER_WEIGHT` for each unit, which is the size the relay floor
(`MWEB::Policy::CheckFee`) already charges. eviction, the mempool's minimum fee,
the fee filter, replacement, the estimates and the template all read that size.
the template differs from upstream here: extension bytes count toward the block
on this chain, so it ranks and cuts off by the same size, and `-blockmintxfee`,
which is ten times the relay floor, is asked of extension weight as of any other
byte. the wallet rpcs' default fee is 0.01 for that reason.

a transaction's fee is its ordinary fee and the fees of its kernels, as upstream
(`Consensus::CheckTxInputs`). a peg-in's kernel fee was left out. the template
counts kernel fees with the HogEx, which collects them, and the rest with the
transaction.

## order

that order was followed, with one correction found on the way: b4313c34d27b
could not land as written until the hogex accounting moved, so that went ahead
of it. a399fc4ca73d followed with both halves of its pair.

f6afd2682620 went last, since it needed the port's inline sums restructured
before the fix had anywhere to go. nothing in the list remains.

## not verified here

every ported fix carries unit tests and, for the reindex half, a functional one.

the mweb functional tests could not run in the sanitiser tree at all, which is
configured `--disable-wallet`, so `mweb-version6-activation.py` and
`mweb-p2p-relay.py` had never executed locally before this round. a
wallet-enabled build is needed for them, and running them is what surfaced the
stealth-offset bug fixed by building the stealth output's coin with the key it
will carry.

they have now run against the branch tip in a wallet-enabled tree:
`mweb-version6-activation.py` and `mweb-p2p-relay.py` both pass. that covers
the miner path the staging change touches, which the `--disable-wallet` tree
cannot reach. unit counts are not quoted here because they move with the branch; the commit
messages carry them. the wallet tree is built `--disable-tests` and has no test
binary, so its functional runs are the only evidence it produces.

the upstream corpus carries no ci signal. litecoin has `.cirrus.yml` and a
`ci/` directory inherited from bitcoin core but no github actions, and a merge
commit there reports zero check runs with a combined status of pending and no
statuses. the fixes triaged above therefore landed on review alone, and the
port's own tests are the only automated evidence for the ported versions.

the first commit list is everything touching those two directories after the
pinned tag. the second was drawn from the paths its section names and no
others, and by subject line, so a fix to mweb that landed under another path or
another subject is not covered.
