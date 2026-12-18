// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqkeys.h"

#include "bech32.h"
#include "crypto/falcon512.h"
#include "crypto/hmac_sha512.h"
#include "crypto/mldsa44.h"
#include "crypto/mldsa87.h"
#include "crypto/sha256.h"
#include "crypto/shrincs.h"
#include "crypto/slhdsa_sha2_128s.h"
#include "script/script.h"
#include "script/standard.h"
#include "support/cleanse.h"

#include <string.h>

CPQExtKey::CPQExtKey()
{
    memset(key, 0, sizeof(key));
    memset(chaincode, 0, sizeof(chaincode));
}

CPQExtKey::~CPQExtKey()
{
    memory_cleanse(key, sizeof(key));
    memory_cleanse(chaincode, sizeof(chaincode));
}

static void Split(const unsigned char out[64], CPQExtKey& node)
{
    memcpy(node.key, out, 32);
    memcpy(node.chaincode, out + 32, 32);
}

bool PQHDMaster(const unsigned char* seed, size_t len, CPQExtKey& master)
{
    if (len < PQ_HD_SEED_MIN || len > PQ_HD_SEED_MAX) return false;
    static const unsigned char hashkey[] = {'D','o','g','e','c','o','i','n',' ','P','Q',' ','s','e','e','d'};
    unsigned char out[64];
    CHMAC_SHA512(hashkey, sizeof(hashkey)).Write(seed, len).Finalize(out);
    Split(out, master);
    memory_cleanse(out, sizeof(out));
    return true;
}

bool PQHDChild(const CPQExtKey& parent, uint32_t index, CPQExtKey& child)
{
    if (index >> 31) return false;
    const unsigned char zero = 0;
    const unsigned char ser[4] = {(unsigned char)(0x80 | (index >> 24)), (unsigned char)(index >> 16), (unsigned char)(index >> 8), (unsigned char)index};
    unsigned char out[64];
    CHMAC_SHA512(parent.chaincode, 32).Write(&zero, 1).Write(parent.key, 32).Write(ser, 4).Finalize(out);
    Split(out, child);
    memory_cleanse(out, sizeof(out));
    return true;
}

bool PQHDPath(const CPQExtKey& master, const std::string& path, CPQExtKey& node)
{
    if (path.empty() || path[0] != 'm') return false;
    CPQExtKey at;
    memcpy(at.key, master.key, 32);
    memcpy(at.chaincode, master.chaincode, 32);
    size_t pos = 1;
    while (pos < path.size()) {
        if (path[pos++] != '/') return false;
        uint64_t index = 0;
        size_t digits = 0;
        while (pos < path.size() && path[pos] >= '0' && path[pos] <= '9') {
            index = index * 10 + (path[pos++] - '0');
            if (++digits > 10 || index >> 31) return false;
        }
        // no leading zero, and no step that is not hardened
        if (digits == 0 || (digits > 1 && path[pos - digits] == '0')) return false;
        if (pos >= path.size() || (path[pos] != '\'' && path[pos] != 'h')) return false;
        pos++;
        CPQExtKey next;
        PQHDChild(at, (uint32_t)index, next);
        memcpy(at.key, next.key, 32);
        memcpy(at.chaincode, next.chaincode, 32);
    }
    memcpy(node.key, at.key, 32);
    memcpy(node.chaincode, at.chaincode, 32);
    return true;
}

void PQHDKeySeed(const CPQExtKey& node, unsigned char alg, unsigned char seed[PQ_KEYGEN_SEED_SIZE])
{
    const unsigned char one = 1;
    unsigned char out[64];
    CHMAC_SHA512(node.chaincode, 32).Write(&one, 1).Write(node.key, 32).Write(&alg, 1).Finalize(out);
    memcpy(seed, out, PQ_KEYGEN_SEED_SIZE);
    memory_cleanse(out, sizeof(out));
}

bool PQKeyFromSeed(unsigned char alg, const unsigned char seed[PQ_KEYGEN_SEED_SIZE], std::vector<unsigned char>& pubkey, std::vector<unsigned char>& seckey)
{
    if (alg == PQ_ALG_FALCON512) {
        pubkey.resize(FALCON512_VERIFY_PUBLICKEY_BYTES);
        seckey.resize(FALCON512_SIGN_SECRETKEY_BYTES);
        Falcon512KeyGen(seed, pubkey.data(), seckey.data());
    } else if (alg == PQ_ALG_SPHINCS128S) {
        pubkey.resize(SLHDSA_SHA2_128S_PUBLICKEY_BYTES);
        seckey.resize(SLHDSA_SHA2_128S_SECRETKEY_BYTES);
        SLHDSASHA2128sKeyGen(seed, pubkey.data(), seckey.data());
    } else if (alg == PQ_ALG_MLDSA44) {
        pubkey.resize(MLDSA44_PUBLICKEY_BYTES);
        seckey.resize(MLDSA44_SECRETKEY_BYTES);
        MLDSA44KeyGen(seed, pubkey.data(), seckey.data());
    } else if (alg == PQ_ALG_SHRINCS) {
        pubkey.resize(SHRINCS_PUBLICKEY_BYTES);
        seckey.resize(SHRINCS_SECRETKEY_BYTES);
        ShrincsKeyGen(seed, pubkey.data(), seckey.data());
    } else if (alg == PQ_ALG_MLDSA87) {
        pubkey.resize(MLDSA87_PUBLICKEY_BYTES);
        seckey.resize(MLDSA87_SECRETKEY_BYTES);
        MLDSA87KeyGen(seed, pubkey.data(), seckey.data());
    } else {
        return false;
    }
    return true;
}

std::vector<unsigned char> PQCommitment(unsigned char alg, const std::vector<unsigned char>& pubkey)
{
    std::vector<unsigned char> commit(33);
    commit[0] = alg;
    CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
    return commit;
}

std::string EncodePQAddress(const std::string& hrp, const std::vector<unsigned char>& commit)
{
    std::vector<uint8_t> values;
    if (commit.size() != 33 || !bech32m::ConvertBits(values, commit, 8, 5, true)) return std::string();
    return bech32m::Encode(hrp, values);
}

bool DecodePQAddress(const std::string& hrp, const std::string& str, std::vector<unsigned char>& commit)
{
    std::string got;
    std::vector<uint8_t> values, bytes;
    if (!bech32m::Decode(str, got, values) || got != hrp) return false;
    if (!bech32m::ConvertBits(bytes, values, 5, 8, false) || bytes.size() != 33) return false;
    commit = bytes;
    return true;
}

bool PQOutputScript(const std::vector<unsigned char>& commit, bool fFalcon, bool fShrincs, CScript& script)
{
    if (commit.size() != 33) return false;
    if (commit[0] == PQ_ALG_FALCON512 && !fFalcon) return false;
    if (commit[0] == PQ_ALG_SHRINCS && !fShrincs) return false;
    script = GetScriptForPQ(commit);
    return !script.empty();
}
