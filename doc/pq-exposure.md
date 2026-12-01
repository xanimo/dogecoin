# how much of the supply sits behind a published key

72.1% of spendable dogecoin is locked by a public key or redeem script that is
already on chain, because the address has been spent from before or never hid
the key at all, and 90% of that is held by 200 addresses.

an output that pays to a hash gives a quantum attacker nothing until it is
spent. an output whose key is public can be taken at rest by anyone who can
recover the private key from it. this counts the two.

measured at height 6467423, 2026-11-21, from one node's chainstate and undo
files. the tools are in `contrib/pq-exposure`.

## the unspent outputs by type

    $ ./utxo scan chainstate records.bin
    unspent outputs: 202475660 (unreadable 0)
    multisig           419642 outputs          150812.52 DOGE
    nonstandard            39 outputs          120058.59 DOGE
    pubkey               9360 outputs        30867032.36 DOGE
    pubkeyhash      186079873 outputs    144572329606.53 DOGE
    scripthash       15966746 outputs     12243265350.16 DOGE
    pubkey created at height       0+       8177 outputs        20210409.28 DOGE
    pubkey created at height  500000+        270 outputs         3107829.90 DOGE
    pubkey created at height 1000000+        156 outputs         1562592.37 DOGE
    ...

pay-to-pubkey and bare multisig carry the key in the output, so they are
public from the start. together they hold 31.02 million doge which is 0.02% of
the total, and two thirds of the pay-to-pubkey value is in 8177 outputs from
the first 500000 blocks.

## which hashes have been spent from

an undo record holds the previous output of every input its block spent, so a
hash whose key or script has been published is one that appears in a rev file.

    $ ./spent.py --datadir ~/.dogecoin --out spent
    {
      "rev_files": 1364,
      "inputs_p2pkh": 554529472,
      "inputs_p2sh": 214671444,
      "inputs_p2pk": 3387271,
      "inputs_other": 2859,
      "undo_parse_errors": 0,
      "hashes_written": 159280499
    }

772.6 million inputs, which reduce to 112232053 distinct hashes.

## the join

    $ ./join.py --records records.bin --spent spent --work funded
    {
      "records": 202046619,
      "spent_hashes_distinct": 112232053,
      "pubkeyhash_not_revealed": {
        "hashes": 4219963,
        "outputs": 45820725,
        "doge": 42500019163.62238
      },
      "pubkeyhash_revealed": {
        "hashes": 2750836,
        "outputs": 140259148,
        "doge": 102072310442.90874
      },
      "scripthash_not_revealed": {
        "hashes": 585685,
        "outputs": 1433745,
        "doge": 1205713521.5648656
      },
      "scripthash_revealed": {
        "hashes": 537541,
        "outputs": 14533001,
        "doge": 11037551828.598276
      },
      "revealed_top10_doge": 69194156730.27692,
      "revealed_top100_doge": 96391004197.28773,
      "revealed_top200_doge": 101911010334.49898
    }

published: 102.07 billion behind pubkey hashes, 11.04 billion behind script
hashes and 0.03 billion in outputs that never hid the key, 113.14 billion of
156.85 billion which is 72.1%. not published: 43.71 billion in 4805648 hashes
which is 27.9%.

the ten largest published balances hold 69.19 billion, the largest hundred
96.39 billion and the largest two hundred 101.91 billion. the other 11.2
billion is spread over about 3.3 million hashes.

## checks

the two halves of each type sum to the scan's total for that type, to the two
decimal places the scan prints: 144572329606.53 and 12243265350.16.

the input counts agree with an independent pass over the same chain 17370
blocks earlier, which read both blocks and undo data and matched each undo
record to its block by checksum: 553.84 million pay-to-pubkey-hash inputs
there against 554.53 million here, 214.22 million pay-to-script-hash against
214.67 million, 3.384 million pay-to-pubkey against 3.387 million.

## what this does not measure

a redeem script counts as published when it has appeared in a spend. i did not
parse each script to confirm it contains a key, so a script hash that guards
coins with something other than a signature is counted as exposed when it is
not.

a key that has left its wallet without reaching the chain is not counted: an
extended public key held by a server, a key in a signed message, a transaction
that was broadcast and never confirmed. the published share is a lower bound.

no address is attributed to an owner. balances of the size in the top 200 are
likely custodial but that is inference.

an undo record of a block that was later reorganised out still counts, since
its inputs were broadcast.

one node, one height. the 39 nonstandard outputs and the provably unspendable
ones are left out of both sides.

## running it

`utxo.cpp` links against a built tree and reads a chainstate in the per-output
layout. opening a LevelDB directory writes to it, so give it a copy: hard link
the table files and copy the rest. the two python tools need only numpy and
read rev files and the scan's records directly, with no node running.
