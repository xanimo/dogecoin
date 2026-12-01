// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Classify the UTXO set by script type, and write one record for each output
// that pays to a pubkey hash or a script hash.
//
//   utxo scan <chainstate copy> <records out>
//
// Run it on a copy: opening a LevelDB directory writes to it.
#include "coins.h"
#include "compressor.h"
#include "serialize.h"
#include "dbwrapper.h"
#include "hash.h"
#include "primitives/block.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "uint256.h"
#include "version.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#pragma pack(push, 1)
struct Rec { unsigned char type; unsigned char h[20]; int64_t value; uint32_t height; };
#pragma pack(pop)

// per-output chainstate entries: 'C', txid, varint index -> varint (height * 2 + coinbase), compressed output
struct CoinKey {
    char c; uint256 txid; uint32_t n;
    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) { READWRITE(c); READWRITE(txid); READWRITE(VARINT(n)); }
};
struct CoinVal {
    uint32_t code; CTxOut out;
    template <typename Stream> void Unserialize(Stream& s) { s >> VARINT(code); s >> REF(CTxOutCompressor(out)); }
};

static int Scan(const char* dir, const char* out)
{
    CDBWrapper db(dir, 64 << 20, false, false, true);
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    FILE* f = fopen(out, "wb");
    if (!f) return 1;

    // a sum in koinu: the supply is past the range of int64
    struct Stat { uint64_t n; long double v; };
    std::map<std::string, Stat> stats;
    // P2PK by the era it was created in
    std::map<int, Stat> p2pkEra;
    uint64_t nTx = 0, nBad = 0;

    for (it->Seek('C'); it->Valid(); it->Next()) {
        CoinKey key;
        if (!it->GetKey(key) || key.c != 'C') break;
        CoinVal coin;
        if (!it->GetValue(coin)) { nBad++; continue; }
        nTx++;
        {
            const CTxOut& o = coin.out;
            const uint32_t nHeight = coin.code >> 1;
            txnouttype type;
            std::vector<std::vector<unsigned char> > sol;
            std::string name;
            if (o.scriptPubKey.IsUnspendable()) name = "unspendable";
            else if (!Solver(o.scriptPubKey, type, sol)) name = "nonstandard";
            else name = GetTxnOutputType(type);
            Stat& s = stats[name];
            s.n++; s.v += o.nValue;
            if (name == "pubkey") {
                Stat& e = p2pkEra[nHeight / 500000];
                e.n++; e.v += o.nValue;
            }
            if (name == "pubkeyhash" || name == "scripthash") {
                Rec r;
                r.type = name == "pubkeyhash" ? 1 : 2;
                memcpy(r.h, sol[0].data(), 20);
                r.value = o.nValue;
                r.height = nHeight;
                fwrite(&r, sizeof(r), 1, f);
            }
        }
        if (nTx % 20000000 == 0) { fprintf(stderr, "%llu outputs\n", (unsigned long long)nTx); }
    }
    fclose(f);
    printf("unspent outputs: %llu (unreadable %llu)\n", (unsigned long long)nTx, (unsigned long long)nBad);
    for (auto& s : stats)
        printf("%-12s %12llu outputs %18.2f DOGE\n", s.first.c_str(), (unsigned long long)s.second.n, (double)(s.second.v / 1e8));
    for (auto& e : p2pkEra)
        printf("pubkey created at height %7d+ %10llu outputs %18.2f DOGE\n", e.first * 500000, (unsigned long long)e.second.n, (double)(e.second.v / 1e8));
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 4 && !strcmp(argv[1], "scan")) return Scan(argv[2], argv[3]);
    fprintf(stderr, "usage: utxo scan <chainstate copy> <records out>\n");
    return 2;
}
