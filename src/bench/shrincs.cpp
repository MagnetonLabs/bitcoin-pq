// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <crypto/sha256.h>
#include <crypto/shrincs.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <optional>
#include <vector>

namespace {
//! A key pair with the tree that the draft recommends: unbalanced, depth 255, 256 one-time keys.
struct SHRINCSKey {
    std::array<uint8_t, shrincs::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, shrincs::PUBLIC_KEY_SIZE> pk;

    SHRINCSKey()
    {
        std::array<uint8_t, shrincs::SEED_SIZE> seed{1};
        const bool ok{shrincs::KeyGen(seed, shrincs::DEFAULT_STRUCTURE, sk, pk)};
        assert(ok);
    }
};

/**
 * Sign with the one-time key that `counter` selects, or statelessly without a counter. The same
 * one-time key signs a different message in every iteration, which no signer may do; the key
 * pair exists only here.
 *
 * This signer keeps nothing between signatures: each stateful signature computes the other 255
 * one-time public keys again, whichever key signs.
 */
void Sign(benchmark::Bench& bench, std::optional<uint64_t> counter)
{
    const SHRINCSKey key;
    uint256 msg{1};
    std::vector<uint8_t> sig;
    bench.unit("signature").run([&] {
        const bool ok{shrincs::SignWithCounter(msg, key.sk, /*ctx=*/{}, counter, /*addrnd=*/{}, sig)};
        assert(ok);
        // Sign a different message in every iteration: bytes of the randomizer, which follows the first byte.
        std::copy(sig.begin() + 1, sig.begin() + 1 + shrincs::N, msg.begin());
    });
}

/**
 * Verify signatures of 16 messages. Neither path goes through the signature cache: this is
 * shrincs::Verify, below the script interpreter.
 *
 * A stateful signature always takes 240 chain steps (the 32 digits sum to 240), so its time
 * depends on the depth of the one-time key only. The time of a stateless one depends on the
 * message through the lengths of the WOTS chains.
 */
void Verify(benchmark::Bench& bench, std::optional<uint64_t> counter)
{
    const SHRINCSKey key;
    constexpr size_t SIGNATURES{16};
    std::array<uint256, SIGNATURES> msgs;
    std::vector<std::vector<uint8_t>> sigs(SIGNATURES);
    for (size_t i{0}; i < SIGNATURES; ++i) {
        msgs[i] = uint256{static_cast<uint8_t>(i)};
        const bool ok{shrincs::SignWithCounter(msgs[i], key.sk, /*ctx=*/{}, counter, /*addrnd=*/{}, sigs[i])};
        assert(ok);
    }
    size_t i{0};
    bench.unit("signature").run([&] {
        const bool ok{shrincs::Verify(msgs[i], sigs[i], key.pk)};
        assert(ok);
        i = (i + 1) % SIGNATURES;
    });
}

void VerifyPortable(benchmark::Bench& bench, std::optional<uint64_t> counter)
{
    SHA256AutoDetect(sha256_implementation::STANDARD);
    Verify(bench, counter);
    SHA256AutoDetect();
}
} // namespace

static void SHRINCSKeyGen(benchmark::Bench& bench)
{
    std::array<uint8_t, shrincs::SEED_SIZE> seed{1};
    std::array<uint8_t, shrincs::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, shrincs::PUBLIC_KEY_SIZE> pk;
    bench.unit("key").run([&] {
        const bool ok{shrincs::KeyGen(seed, shrincs::DEFAULT_STRUCTURE, sk, pk)};
        assert(ok);
        seed[0] = pk[shrincs::N];
    });
}

// The counters: 0 is the first signature of a key pair (one-time key at depth 1, 548 bytes), 9 the
// tenth (depth 10, 693 bytes), 254 the deepest key (depth 255, 4619 bytes: the most hashes a
// stateful verification can take), and none is the stateless path (5777 bytes).
static void SHRINCSSignStatefulFirst(benchmark::Bench& bench) { Sign(bench, 0); }
static void SHRINCSSignStatefulTenth(benchmark::Bench& bench) { Sign(bench, 9); }
static void SHRINCSSignStatefulDeepest(benchmark::Bench& bench) { Sign(bench, 254); }
static void SHRINCSSignStateless(benchmark::Bench& bench) { Sign(bench, std::nullopt); }
static void SHRINCSVerifyStatefulFirst(benchmark::Bench& bench) { Verify(bench, 0); }
static void SHRINCSVerifyStatefulTenth(benchmark::Bench& bench) { Verify(bench, 9); }
static void SHRINCSVerifyStatefulDeepest(benchmark::Bench& bench) { Verify(bench, 254); }
static void SHRINCSVerifyStateless(benchmark::Bench& bench) { Verify(bench, std::nullopt); }
//! The same with the portable SHA-256 code, as on a CPU without SHA-256 instructions.
static void SHRINCSVerifyStatefulFirstPortableSHA256(benchmark::Bench& bench) { VerifyPortable(bench, 0); }
static void SHRINCSVerifyStatefulDeepestPortableSHA256(benchmark::Bench& bench) { VerifyPortable(bench, 254); }
static void SHRINCSVerifyStatelessPortableSHA256(benchmark::Bench& bench) { VerifyPortable(bench, std::nullopt); }

BENCHMARK(SHRINCSKeyGen);
BENCHMARK(SHRINCSSignStatefulFirst);
BENCHMARK(SHRINCSSignStatefulTenth);
BENCHMARK(SHRINCSSignStatefulDeepest);
BENCHMARK(SHRINCSSignStateless);
BENCHMARK(SHRINCSVerifyStatefulFirst);
BENCHMARK(SHRINCSVerifyStatefulTenth);
BENCHMARK(SHRINCSVerifyStatefulDeepest);
BENCHMARK(SHRINCSVerifyStateless);
BENCHMARK(SHRINCSVerifyStatefulFirstPortableSHA256);
BENCHMARK(SHRINCSVerifyStatefulDeepestPortableSHA256);
BENCHMARK(SHRINCSVerifyStatelessPortableSHA256);
