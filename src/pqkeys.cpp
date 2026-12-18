// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqkeys.h"

#include "bech32.h"
#include "crypto/falcon.h"
#include "crypto/falcon512.h"
#include "crypto/mldsa.h"
#include "crypto/sphincs.h"
#include "random.h"
#include "script/interpreter.h"
#include "uint256.h"
#include "crypto/hmac_sha512.h"
#include "crypto/mldsa44.h"
#include "crypto/mldsa87.h"
#include "crypto/sha256.h"
#include "crypto/shrincs.h"
#include "crypto/slhdsa_sha2_128s.h"
#include "script/script.h"
#include "script/standard.h"
#include "support/cleanse.h"

#include <algorithm>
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

bool PQSignHash(unsigned char alg, const std::vector<unsigned char>& pubkey, const std::vector<unsigned char>& seckey, const uint256& hash, std::vector<unsigned char>& sig)
{
    const unsigned char* ctx = (const unsigned char*)PQ_SIG_CONTEXT.data();
    if (alg == PQ_ALG_FALCON512) {
        if (pubkey.size() != FALCON512_PUBLICKEY_BYTES || seckey.size() != FALCON512_SECRETKEY_BYTES) return false;
        CFalcon512KeyPair key;
        key.SetKeys(pubkey.data(), seckey.data());
        // sign again until the signature fits the padded length
        const std::vector<unsigned char> msg = PQFalconMessage(hash);
        do {
            if (!key.Sign(msg.data(), msg.size(), sig)) return false;
        } while (sig.size() > PQ_FALCON512_SIG_SIZE);
        sig.resize(PQ_FALCON512_SIG_SIZE, 0);
        return true;
    }
    if (alg == PQ_ALG_MLDSA44) {
        if (pubkey.size() != MLDSA44_PUBLICKEY_BYTES || seckey.size() != MLDSA44_SECRETKEY_BYTES) return false;
        CMLDSA44KeyPair key;
        key.SetKeys(pubkey.data(), seckey.data());
        return key.Sign(hash.begin(), 32, sig, ctx, PQ_SIG_CONTEXT.size()) && sig.size() == PQ_MLDSA44_SIG_SIZE;
    }
    if (alg == PQ_ALG_MLDSA87) {
        if (pubkey.size() != MLDSA87_PUBLICKEY_BYTES || seckey.size() != MLDSA87_SECRETKEY_BYTES) return false;
        CMLDSA87KeyPair key;
        key.SetKeys(pubkey.data(), seckey.data());
        return key.Sign(hash.begin(), 32, sig, ctx, PQ_SIG_CONTEXT.size()) && sig.size() == PQ_MLDSA87_SIG_SIZE;
    }
    if (alg == PQ_ALG_SHRINCS) {
        if (pubkey.size() != SHRINCS_PUBLICKEY_BYTES || seckey.size() != SHRINCS_SECRETKEY_BYTES) return false;
        unsigned char rnd[16];
        GetStrongRandBytes(rnd, sizeof(rnd));
        sig.resize(PQ_SHRINCS_SIG_SIZE_MAX);
        return ShrincsSignStateless(seckey.data(), hash.begin(), 32, ctx, PQ_SIG_CONTEXT.size(), rnd, sig.data());
    }
    if (alg == PQ_ALG_SPHINCS128S) {
        if (pubkey.size() != SPHINCS_PUBLICKEY_BYTES || seckey.size() != SPHINCS_SECRETKEY_BYTES) return false;
        CSphincsKeyPair key;
        key.SetKeys(pubkey.data(), seckey.data());
        return key.Sign(hash.begin(), 32, sig, ctx, PQ_SIG_CONTEXT.size()) && sig.size() == PQ_SPHINCS128S_SIG_SIZE;
    }
    return false;
}

static void PushSplit(CScript& script, const std::vector<unsigned char>& data)
{
    for (size_t pos = 0; pos < data.size(); pos += MAX_SCRIPT_ELEMENT_SIZE) {
        const size_t n = std::min((size_t)MAX_SCRIPT_ELEMENT_SIZE, data.size() - pos);
        script << std::vector<unsigned char>(data.begin() + pos, data.begin() + pos + n);
    }
}

CScript PQSpendScriptSig(unsigned char alg, const std::vector<unsigned char>& sig, const std::vector<unsigned char>& pubkey)
{
    CScript scriptSig;
    PushSplit(scriptSig, sig);
    if (alg == PQ_ALG_SHRINCS) {
        // a shorter signature than the longest leaves empty pushes
        for (size_t n = (sig.size() + MAX_SCRIPT_ELEMENT_SIZE - 1) / MAX_SCRIPT_ELEMENT_SIZE; n * MAX_SCRIPT_ELEMENT_SIZE < PQ_SHRINCS_SIG_SIZE_MAX + 1; n++)
            scriptSig << std::vector<unsigned char>();
    }
    PushSplit(scriptSig, pubkey);
    return scriptSig;
}

CScript PQDummyScriptSig(const std::vector<unsigned char>& commit)
{
    size_t nPubKey, nSig;
    if (commit.size() != 33) return CScript();
    if (commit[0] == PQ_ALG_FALCON512) { nPubKey = PQ_FALCON512_PUBKEY_SIZE; nSig = PQ_FALCON512_SIG_SIZE; }
    else if (commit[0] == PQ_ALG_SPHINCS128S) { nPubKey = PQ_SPHINCS128S_PUBKEY_SIZE; nSig = PQ_SPHINCS128S_SIG_SIZE; }
    else if (commit[0] == PQ_ALG_MLDSA44) { nPubKey = PQ_MLDSA44_PUBKEY_SIZE; nSig = PQ_MLDSA44_SIG_SIZE; }
    else if (commit[0] == PQ_ALG_SHRINCS) { nPubKey = PQ_SHRINCS_PUBKEY_SIZE; nSig = PQ_SHRINCS_SIG_SIZE_MAX; }
    else if (commit[0] == PQ_ALG_MLDSA87) { nPubKey = PQ_MLDSA87_PUBKEY_SIZE; nSig = PQ_MLDSA87_SIG_SIZE; }
    else return CScript();
    // filled with a byte that no push of one byte may carry under the minimal push rule
    return PQSpendScriptSig(commit[0], std::vector<unsigned char>(nSig + 1, 0x7f), std::vector<unsigned char>(nPubKey, 0x7f));
}
