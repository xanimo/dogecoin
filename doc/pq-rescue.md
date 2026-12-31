# moving a hashed output to a post-quantum key

implemented on regtest only, where claims are indexed and the spend rule is
off unless -pqrescueheight sets a height. nothing here is in consensus on
mainnet or testnet.

an output paying to a hash keeps its public key or redeem script secret until
it is spent, so a quantum attacker has nothing to work on while it sits. the
spend publishes the secret in the mempool, and an attacker who can recover the
private key before the spend confirms replaces it with their own. this lets the
owner fix the destination on chain before publishing anything, so that by the
time the key is known there is nothing left to take.

measured on mainnet at height 6467423: 4219963 pubkey hashes holding 42.50
billion doge and 585685 script hashes holding 1.21 billion have never been
spent from, which is 27.9% of spendable supply. this is the set the scheme
protects. the other 72.1% sits behind a key or script that is already public
and the scheme does nothing for it, see the last section.

## the claim

write x for the secret behind the output: the serialized public key of a
pay-to-pubkey-hash output or of a wrapped key hash, which is a
pay-to-script-hash output whose redeem script is a pay-to-pubkey-hash script,
or the redeem script of any other pay-to-script-hash output. a wrapped key
hash's redeem script is the plain address's 20 bytes in a fixed template, so
anyone who has seen that address can rebuild it, and its x is the key. a claim
is three values in an OP_RETURN output:

    t   = SHA256("pq-rescue/tag" || x), truncated to 14 bytes
    d   = SHA256 of the destination scriptPubKey
    mac = SHA256("pq-rescue/mac" || x || d)

with a 2 byte marker this is 80 bytes, which is the standard data carrier
size. the claim says that everything locked by x goes to the script hashing to
d.

t indexes the claim and reveals nothing about the output, since it is a
different hash of x from the one in the scriptPubKey. mac is what makes a claim
count: it cannot be computed without x, so until x is published only someone
who knows it can make a claim that will later be honoured. knowing a key is not
holding it, and the opening below tells the two apart.

anyone can put a claim on chain. the transaction carrying it does not need the
owner's signature and learns nothing from it, so a holder whose only coins are
the ones being moved can hand the 80 bytes to someone else to publish.

the transaction that carries a claim must not itself publish x. paying its fee
from the address being rescued publishes x one step too early.

## the opening

an opening is 79 bytes in an OP_RETURN output: the marker 0x50 0x52, the
height of the block that carries a claim, the position of the claim's
transaction in that block and of its output in the transaction, each four bytes
little-endian, and a 65 byte compact signature. the signature is over the hash
of the text "pq-rescue ", then the hex of the claim's t and d, in the form
signmessage hashes a text but under the magic "Dogecoin PQ Rescue Opening:\n".
a signed message is therefore not an opening, since d is not the signer's to
choose and one signature over a text someone else supplied would open their
claim. signpqopening makes one. a node recovers a key from the signature and that hash, and the opening is
valid if the claim is in its block or an ancestor and the key has the claim's t
and mac. only the holder of the private key can make one, and only a key can be
opened: a redeem script has no single key to sign under.

an opening opens its claim if it is at least N blocks above it, so that a reorg
of fewer blocks cannot put a claim below the owner's, made and opened by someone
who derived the private key from the opening. a claim is displaced when it is not opened and a
later claim that counts has been opened for W blocks: from the block W above
that opening the earlier claim stops counting, for as long as it stays
unopened, and the claim that counts is the first opened one. someone who learnt
x from an extended public key or a signed message, and claimed it first, can
never open, so the owner claims after them, opens, and the outputs follow the
owner's claim W blocks later. an owner whose claim is first and unopened has W
blocks to open it once a later claim is opened. only a holder of the key can
open that one: the owner, replacing a claim of their own, or a quantum attacker
who knew x before it was on chain.

an opening counts only in a block below the height. from the height a signature
no longer shows who holds a key, so an opening there is nothing: it opens no
claim, starts no window and does not put its key on chain. a window that
started below the height ends where it ends, above the height if need be. so an
owner answers an earlier claim of its key by opening before the height or not
at all, and a claim pushed aside below the height is not taken back from it,
by the owner or by whoever derived the private key from the owner's opening.
since an opening opens only N above its claim, a claim made less than N below
the height is never opened, so an owner who answers someone else's claim claims
at least N blocks before the height.

a valid opening puts its key on chain at any depth, since anyone can recover
the key from it, and a claim that does not count displaces nothing. so no claim
made after the first opening of x counts, and whoever recovers the key once it
is public, from an opening or from a spend, cannot claim and open their way past
an earlier claim. an opening beside its claim, in the same block, puts the key
on chain at the claim's height, so that claim does not count.

the opening gives up the secrecy of x that an unopened claim keeps, and below
the height an output whose key is on chain is spent by a signature alone. a
wallet opens before the height and only when a later claim of one of its keys
is opened, or when it finds an earlier claim of one that is not its own. an
owner whose claim pushed an earlier one aside spends once the window ends.

from the height an output of the opening form is a data carrier like any
other, and a node recovers no key from it. below the height each one that names
a claim costs a node a key recovery, and nothing limits their number in a block.

## the spend

after activation, an input spending a pay-to-pubkey-hash or pay-to-script-hash
output that is not a post-quantum output is valid only if all of this holds.
a post-quantum output counts as one only where OP_CHECKSIGPQVERIFY is enforced
and its algorithm is accepted, since otherwise anyone who has seen its redeem
script can spend it:

    1. the script verifies as it does today, signature included.
    2. take x from the scriptSig: for a wrapped key hash the push before the
       redeem script, which must hash to the key hash in it, and otherwise the
       last push. among the claims indexed under t(x) whose mac verifies
       against x, in chain order, keep those below the first block that has x
       on chain and at least N blocks below the first block that gives x as the
       key or script of a spend of an output locked to its hash. take the first
       of them that is not displaced. it must exist and be at least N blocks
       deep. if there is none such and x is on chain, rules 2 and 3 do not
       apply to the input.
    3. the outputs of the transaction paying the script that hashes to that
       claim's d sum to at least the value of all such inputs for that d, less
       at most F per such input and no more than the input's own value. the
       outputs paying no claimed d, together with
       what any claimed d is paid above its inputs' value, sum to at most the
       value of the inputs that claim nothing. what is withheld is therefore
       fee, and it cannot reach another claimed d.

rule 2 is first valid claim wins, unless its maker never opens it and someone
who holds the key has opened a later one W blocks ago. a claim whose mac does
not verify is skipped, so an attacker who sees t in the mempool and gets a
garbage claim mined ahead of the owner's achieves nothing. an attacker who
learns x from the spend can make claims that verify, but each is less than N
below the spend or above it, so none counts, none is first and none displaces
the owner's, opened or not.

a claim counts only if its block is below the first block that has x on chain,
and at least N blocks below the first spend that gives x. x is public from the
moment a spend that carries it is broadcast, so a miner who sees it can confirm
a claim of its own a block ahead of it, and with a bound of one block that
claim would be first and leave the owner one valid spend, which pays the miner.
with a bound of N the miner has to keep the spend out of N blocks in a row. x
put on chain any other way, in an OP_RETURN or any other push, moves no claim
made before it: anyone who has learnt x can put it there, so a key that leaked
from a refused broadcast, or a block that replaced the tip once the owner had
broadcast, would otherwise void a matured claim and leave the output to a
signature alone. a spend that gives x is valid from the height only under a
claim that has matured, so nobody can put x on chain that way ahead of the
owner. before the height, where a spend needs no claim, a wallet that has
claimed waits N blocks before it broadcasts a spend that gives x, and as many
more as it would wait for a payment: broadcast at N, the spend can confirm one
block lower in a block that replaces the tip, where it is less than N above the
claim and voids it. from the height it is not valid any lower. an x on chain
with no claim that counts is spent as it always was, and
that includes an x someone else pushed in an OP_RETURN before any claim. from the height a spend gives x only in the form it carries: the other two forms
of a key go on chain with it and move no claim, since a spend of another form's
output is under no rule once the key is pushed anywhere. below the height a
spend gives all three, since it needs the key's signature and only its owner can
make one, and a miner that saw it could otherwise claim another form a block
ahead and hold that form's outputs. a pay-to-script-hash output can carry a
key's hash, and its redeem script is then the key's bytes run as a script, which
for one key in about 150 anyone can satisfy. a spend of one carries no signature
under the key, so it gives nothing: the key goes on chain as a push and no claim
moves. a pay-to-pubkey-hash spend gives its key whichever push of its scriptSig
carries it and not only the last. a scriptSig is not signed, so a miner can
confirm a spend it has seen with an opcode added after the key, and if that form
gave nothing a claim the miner confirmed one block earlier would stand. a spend
of a wrapped key hash gives its key, the push before the redeem script, as a
pay-to-pubkey-hash spend does, since it needs the key's signature, and gives no
script. its scriptSig is push only, and a push added before the key leaves the
key where it is. a wallet claims every form it holds outputs
under before it spends any of them. x is on chain when an input gives it for a hashed output, when
it is a key pushed in a redeem script given that way, when a valid opening
recovers it, or when it is a valid
public key pushed in any scriptSig, a coinbase's included, or any output script. the last covers a key
of a pay-to-pubkey or bare multisig output and a key pushed beside a redeem
script that hashes it, as an HTLC does. a key on chain in
one form puts its compressed, uncompressed and hybrid forms on chain.

rule 3 binds the claim to a destination, not to one transaction. the claim
therefore covers every output locked by x, including ones that arrive after it,
and a spend that fails to confirm can be rebuilt freely. once x is public the
attacker can sign too, but every transaction they can make pays the owner's
destination. what they withhold can only go to miners, and only up to F per
input whatever the size of the transaction. an input worth less than F adds
only its own value, so dust paid to the address does not raise the cap, and an
output worth F or less can be withheld whole.

the depth exists because of reorgs. without it a miner who sees the spend
could mine an earlier block carrying their own claim. N should be chosen against what a merge-mined
majority could plausibly reorg, not against confirmation times. 1440, a day of
blocks, is a placeholder.

## what a node stores

an index from t to the claims under it in chain order, which is d, mac and the
hash of the block for each claim, keyed by t and the claim's position. nothing
is erased on a disconnect: a lookup reads only the entries whose block is an
ancestor of the block being checked, so an entry from an abandoned branch is
never honoured. looking up an x costs one SHA256 per claim under its t, and the
result is kept per tip, so a block or a mempool pays it once per x and not once
per transaction. nothing caps the number of claims under one t, since a cap
would let an attacker crowd out the owner; the cost of filling it is the
attacker's fees.

the claims again by position alone, which an opening names, so that it finds
its claim with one read, and an index of valid openings under the claim's t, by
the height of the block that carries the opening, then the claim's position and
that block's hash. an opening is recorded when it is valid and below the
height, at any depth, and
whether it opens its claim is read with N, so N and W can change without a
rebuild. a lookup reads the claims under t up to the first whose mac verifies
and the openings under t, and resumes each where it stopped: a claim after the
first is read when it is opened, and only a holder of the key can open one. the
blocks that carry a valid opening are recorded too. the claim of x can change
at the block after one and at the block W above it, and the mempool is checked
again at both, as after a reorg.

an index of the HASH160 of every x on chain, with the block that carries it,
read the same way. the first entry on the chain being checked is the height x
is on chain at. a key is three entries, one for each form, in every block that
pushes it, and six in every block below the height that spends from it, three
for the push and three for the spend. a key spent from in 20 blocks is 120.

both are written as blocks connect and both are dropped when the chain state is
rebuilt from empty, by -reindex or -reindex-chainstate. reading by ancestry
keeps out what an abandoned branch left, and not what other rules wrote for a
block that is still on the chain, which a rebuild would otherwise leave beside
what the rules now give. the flag that says the index covers the chain is
renamed whenever what is written changes, and a datadir under an older name is
refused until its chain state is rebuilt. the tip the index is checked against
at start is written before each flush of the coins, as the tip on disk and the
tip about to be, so a node killed at any point finds its coins at one of the two.
the height of the rule is kept with the index, since a spend below it leaves
other entries than one above, and a node started under another height is refused
the same way.

## what it does not do

it does not protect an output whose x is already on chain. no claim for it is
honoured and it is spent by a signature as before. that covers reused
addresses, pay-to-pubkey outputs and bare multisig, which hold 113.14 billion
doge, 101.91 billion of it in 200 addresses. those have to be moved by an
ordinary spend while ECDSA can still be trusted. what consensus does with the
ones that are not moved by then is a separate decision. about 112 million x
are on chain today.

an x that has left the wallet without reaching the chain is public and the
node cannot tell: an extended public key given to a server, a key in a signed
message, a redeem script shared with cosigners, a key reused on another chain,
and a redeem script rebuilt from keys that are each on chain, which for a
multisig of reused keys is a guess over their order. whoever has it can make the
first claim, to a script of their own. for a key the owner claims after them
and opens, and the outputs follow the owner's claim W blocks later, with the key
on chain from the opening. a redeem script cannot be opened, so for one the
first claim stands and the owner's outputs are spent only to its script, which
takes no quantum computer. someone who has x and its private key before x is on
chain, which takes one, can claim after the owner and open before the height,
and an owner whose claim is first then has W blocks to open it and must open
below the height. the measurement above cannot see
any of these.

it does not check that the destination is post-quantum. d is a hash of a
script, and a pay-to-script-hash destination hides what is inside. a wallet has
to get this right. a dedicated output type would let consensus check it.

its security is that of the 160 bit hash in the output. an attacker who finds
any x' with the same hash and a key they control can claim under t(x'). grover
puts that near 2^80 quantum evaluations of the hash, which is the same bound
the hashed output had before this scheme and is not improved by it.

a wrong destination is permanent once its claim is opened, and for a redeem
script, which cannot be opened, it is permanent from the start: a claim to a
script the owner cannot spend loses the coins, the same as paying a wrong
address. an unopened claim of a key to a wrong script can be replaced while the
key is not on chain, by a later claim to the right one, opened, W blocks after
the opening.

## open

the cost of a lookup. the node walks the claims under a tag once for each x
and keeps where it stopped, with the first claim that verifies, for any chain
that contains the block it stopped at, so a claim is read once per x and not
once per tip: 108000 under one tag take 92 ms the first time and under a
millisecond at every tip after. the record is in memory and holds 100000 x, so
a peer that asks about more than that many keys makes the node walk again.

the depth N, the window W and the fee cap F. the code has 1440 blocks, 43200
blocks and 1 doge per rescued input as placeholders. W is how long an owner has
to answer an opening of a later claim, and how long someone who knew x and
claimed first keeps the outputs once the owner has opened. an opening below the
height starts its window where it is, so an owner watches for openings from the
time it claims and not from the height.

an opening for a redeem script, which would need a signature under the keys the
script names in place of one key, and a rule for which of them suffice.

whether activation is one flag day or the two phases of BIP 361, the first of
which stops new payments to outputs that are not post-quantum.

whether the signature in rule 1 is worth keeping after activation. it proves
nothing once x is public, and dropping it would let a holder who has lost
nothing but trust in ECDSA skip it. keeping it changes no existing script path.

prior work, from memory and not rechecked: fawkescoin by bonneau and miller,
ruffing's commit, delay and reveal on bitcoin-dev in 2018, stewart and others'
"committing to quantum resistance" of the same year, and the rescue protocol
BIP 361 calls for in its second phase without specifying.
