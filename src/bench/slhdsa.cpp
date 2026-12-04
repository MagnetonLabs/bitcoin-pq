// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <key.h>
#include <pubkey.h>
#include <random.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <cstdint>

namespace {
struct SLHDSAKey {
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk;

    SLHDSAKey()
    {
        const std::array<uint8_t, slhdsa::N> sk_seed{1}, sk_prf{2}, pk_seed{3};
        slhdsa::KeyGenInternal(sk_seed, sk_prf, pk_seed, sk, pk);
    }
};
} // namespace

static void SLHDSAKeyGen(benchmark::Bench& bench)
{
    std::array<uint8_t, slhdsa::N> sk_seed{1};
    const std::array<uint8_t, slhdsa::N> sk_prf{2}, pk_seed{3};
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk;
    bench.unit("key").run([&] {
        slhdsa::KeyGenInternal(sk_seed, sk_prf, pk_seed, sk, pk);
        sk_seed[0] = pk[slhdsa::N];
    });
}

static void SLHDSASign(benchmark::Bench& bench)
{
    const SLHDSAKey key;
    uint256 msg{1};
    std::array<uint8_t, slhdsa::SIGNATURE_SIZE> sig;
    bench.unit("signature").run([&] {
        const bool ok{slhdsa::Sign(msg, key.sk, /*ctx=*/{}, /*addrnd=*/{}, sig)};
        assert(ok);
        // Sign a different message in every iteration.
        std::copy(sig.begin(), sig.begin() + slhdsa::N, msg.begin());
    });
}

static void SLHDSAVerify(benchmark::Bench& bench)
{
    const SLHDSAKey key;
    // The time to verify depends on the message through the lengths of the WOTS+ chains, so
    // verify a set of signatures of different messages.
    constexpr size_t SIGNATURES{16};
    std::array<uint256, SIGNATURES> msgs;
    std::vector<std::array<uint8_t, slhdsa::SIGNATURE_SIZE>> sigs(SIGNATURES);
    for (size_t i{0}; i < SIGNATURES; ++i) {
        msgs[i] = uint256{static_cast<uint8_t>(i)};
        const bool ok{slhdsa::Sign(msgs[i], key.sk, /*ctx=*/{}, /*addrnd=*/{}, sigs[i])};
        assert(ok);
    }
    size_t i{0};
    bench.unit("signature").run([&] {
        const bool ok{slhdsa::Verify(msgs[i], sigs[i], key.pk)};
        assert(ok);
        i = (i + 1) % SIGNATURES;
    });
}

//! SLHDSAVerify with the portable SHA-256 code, as on a CPU without SHA-256 instructions.
static void SLHDSAVerifyPortableSHA256(benchmark::Bench& bench)
{
    SHA256AutoDetect(sha256_implementation::STANDARD);
    SLHDSAVerify(bench);
    SHA256AutoDetect();
}

//! BIP 340 verification of one signature, for comparison with SLHDSAVerify.
static void SchnorrVerify(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};
    FastRandomContext rng;
    const CKey key{GenerateRandomKey()};
    const XOnlyPubKey pubkey{key.GetPubKey()};
    const uint256 msg{rng.rand256()};
    std::array<unsigned char, 64> sig;
    const bool signed_ok{key.SignSchnorr(msg, sig, /*merkle_root=*/nullptr, /*aux=*/rng.rand256())};
    assert(signed_ok);
    bench.unit("signature").run([&] {
        const bool ok{pubkey.VerifySchnorr(msg, sig)};
        assert(ok);
    });
}

BENCHMARK(SLHDSAKeyGen);
BENCHMARK(SLHDSASign);
BENCHMARK(SLHDSAVerify);
BENCHMARK(SLHDSAVerifyPortableSHA256);
BENCHMARK(SchnorrVerify);
