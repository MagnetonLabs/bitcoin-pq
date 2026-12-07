// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <bench/data/fndsa_512_verify.raw.h>
#include <crypto/fndsa.h>
#include <crypto/fndsa_sign.h>
#include <crypto/sha3.h>
#include <key.h>
#include <pqkey.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <span>
#include <vector>

namespace {
/** One message and its signature from the benchmark data. */
struct Signed {
    std::span<const unsigned char> msg;
    std::span<const unsigned char> sig;
};
} // namespace

/**
 * Falcon-512 Verify (padded format) of 128 signatures of different 32-byte messages, in turn, under
 * one public key, from the encoded key and signature, as a signature check in a script does. No
 * signature cache is involved. The signatures were made by the test framework's Python signer
 * (write_bench_data in test/functional/test_framework/fndsa.py).
 */
static void FNDSAVerify(benchmark::Bench& bench)
{
    constexpr size_t MSG_SIZE{32};
    const auto data{std::as_bytes(benchmark::data::fndsa_512_verify)};
    const std::span<const unsigned char> bytes{reinterpret_cast<const unsigned char*>(data.data()), data.size()};
    assert((bytes.size() - fndsa::PUBLIC_KEY_SIZE) % (MSG_SIZE + fndsa::SIGNATURE_SIZE) == 0);
    const auto pk{bytes.first(fndsa::PUBLIC_KEY_SIZE)};
    std::vector<Signed> sigs;
    for (size_t pos{fndsa::PUBLIC_KEY_SIZE}; pos < bytes.size(); pos += MSG_SIZE + fndsa::SIGNATURE_SIZE) {
        sigs.push_back({bytes.subspan(pos, MSG_SIZE), bytes.subspan(pos + MSG_SIZE, fndsa::SIGNATURE_SIZE)});
    }
    assert(sigs.size() == 128);
    size_t i{0};
    bench.unit("signature").run([&] {
        const bool ok{fndsa::Verify(sigs[i].msg, sigs[i].sig, pk)};
        assert(ok);
        i = (i + 1) % sigs.size();
    });
}


/** Fill `out` with bytes that differ in every call (SHAKE256 of a counter); not a random source. */
static void NextBytes(uint64_t& counter, std::span<unsigned char> out)
{
    unsigned char ctr[8];
    for (int i = 0; i < 8; ++i) ctr[i] = static_cast<unsigned char>(counter >> (8 * i));
    ++counter;
    SHAKE256().Write(ctr).Squeeze(out);
}

/**
 * Falcon-512 key generation from a 48-byte seed (a different seed in every iteration), with the
 * reference implementation's emulated floating point, including the encoding of both keys.
 */
static void FNDSAKeyGen(benchmark::Bench& bench)
{
    uint64_t counter{0};
    std::array<unsigned char, fndsa::KEYGEN_SEED_SIZE> seed;
    std::array<unsigned char, fndsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, fndsa::PUBLIC_KEY_SIZE> pk;
    bench.unit("key").run([&] {
        NextBytes(counter, seed);
        fndsa::KeyGen(seed, sk, pk);
        assert(pk[0] == fndsa::PUBLIC_KEY_HEADER);
    });
}

/**
 * Falcon-512 signing (padded format) of a different 32-byte message in every iteration, with a
 * different nonce and sampler seed each time, from the encoded secret key: each signature decodes
 * f, g and F, recomputes G and builds the tree, as the wallet does. Emulated floating point. The
 * randomness is not drawn from the operating system here.
 */
static void FNDSASign(benchmark::Bench& bench)
{
    uint64_t counter{0};
    std::array<unsigned char, fndsa::KEYGEN_SEED_SIZE> kg_seed{};
    std::array<unsigned char, fndsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, fndsa::PUBLIC_KEY_SIZE> pk;
    fndsa::KeyGen(kg_seed, sk, pk);
    std::array<unsigned char, 32> msg;
    std::array<unsigned char, fndsa::NONCE_SIZE> nonce;
    std::array<unsigned char, fndsa::SIGN_SEED_SIZE> seed;
    std::array<unsigned char, fndsa::SIGNATURE_SIZE> sig;
    bench.unit("signature").run([&] {
        NextBytes(counter, msg);
        NextBytes(counter, nonce);
        NextBytes(counter, seed);
        const bool ok{fndsa::Sign(sk, msg, nonce, seed, sig)};
        assert(ok);
    });
    assert(fndsa::Verify(msg, sig, pk));
}

/** The private key of a BIP 32 child, a different one for each counter value. */
static CKey ChildKey(uint64_t& counter)
{
    std::array<unsigned char, 32> bytes;
    CKey key;
    do {
        NextBytes(counter, bytes);
        key.Set(bytes.begin(), bytes.end(), /*fCompressedIn=*/true);
    } while (!key.IsValid());
    return key;
}

/**
 * What the wallet does to have a Falcon-512 key: FNDSAKey::FromBIP32Child, i.e. HMAC-SHA512 of the
 * child's private key and key generation from its first 48 bytes, keeping the secret key in locked
 * memory. A different child in every iteration. The wallet does this for each key of its key pool
 * and again, for the key of each input, when it signs.
 */
static void FNDSAKeyDerive(benchmark::Bench& bench)
{
    uint64_t counter{0};
    bench.unit("key").run([&] {
        const FNDSAKey key{FNDSAKey::FromBIP32Child(ChildKey(counter))};
        assert(key.IsValid());
    });
}

/**
 * FNDSAKey::Sign with a key that is held: the nonce and the sampler seed from GetStrongRandBytes,
 * then signing from the encoded secret key. What signing costs if the secret key is stored.
 */
static void FNDSAKeySign(benchmark::Bench& bench)
{
    uint64_t counter{0};
    const FNDSAKey key{FNDSAKey::FromBIP32Child(ChildKey(counter))};
    uint256 sighash;
    std::vector<unsigned char> sig;
    bench.unit("signature").run([&] {
        NextBytes(counter, sighash);
        const bool ok{key.Sign(sighash, sig)};
        assert(ok);
    });
    assert(fndsa::Verify(sighash, sig, key.GetPubKey().Bytes()));
}

/**
 * Deriving the key and signing with it, as the wallet does for each input (the secret key is not
 * stored): FNDSAKeyDerive and FNDSAKeySign together.
 */
static void FNDSAKeyDeriveAndSign(benchmark::Bench& bench)
{
    uint64_t counter{0};
    uint256 sighash;
    std::vector<unsigned char> sig;
    bench.unit("signature").run([&] {
        const FNDSAKey key{FNDSAKey::FromBIP32Child(ChildKey(counter))};
        NextBytes(counter, sighash);
        const bool ok{key.Sign(sighash, sig)};
        assert(ok);
    });
}

BENCHMARK(FNDSAKeyGen);
BENCHMARK(FNDSASign);
BENCHMARK(FNDSAVerify);
BENCHMARK(FNDSAKeyDerive);
BENCHMARK(FNDSAKeySign);
BENCHMARK(FNDSAKeyDeriveAndSign);
