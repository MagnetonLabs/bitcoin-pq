// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <vector>

namespace {
/** Number of different messages the signing and verification benchmarks cycle through. */
constexpr size_t MESSAGES{1024};

struct MLDSAKey {
    std::array<uint8_t, mldsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, mldsa::PUBLIC_KEY_SIZE> pk;

    MLDSAKey()
    {
        std::array<uint8_t, mldsa::SEED_SIZE> seed;
        seed.fill(1);
        mldsa::KeyGenInternal(seed, sk, pk);
    }
};

/** Message i is SHA-256 of the 8-byte little-endian encoding of i, like a 32-byte signature hash. */
std::vector<uint256> Messages()
{
    std::vector<uint256> msgs(MESSAGES);
    for (uint64_t i{0}; i < MESSAGES; ++i) {
        uint8_t le[8];
        for (int b{0}; b < 8; ++b) le[b] = static_cast<uint8_t>(i >> (8 * b));
        CSHA256().Write(le, sizeof(le)).Finalize(msgs[i].begin());
    }
    return msgs;
}
} // namespace

static void MLDSAKeyGen(benchmark::Bench& bench)
{
    std::array<uint8_t, mldsa::SEED_SIZE> seed{};
    std::array<uint8_t, mldsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, mldsa::PUBLIC_KEY_SIZE> pk;
    bench.unit("key").run([&] {
        mldsa::KeyGenInternal(seed, sk, pk);
        // A different seed in every iteration.
        std::copy(pk.begin() + 32, pk.begin() + 64, seed.begin());
    });
}

/**
 * Deterministic ML-DSA.Sign with an empty context, as for a signature hash. The time depends on the
 * number of rejected attempts, which depends on the message, so the benchmark cycles through
 * MESSAGES different messages (see Messages()) and the reported time is an average over them.
 */
static void MLDSASign(benchmark::Bench& bench)
{
    const MLDSAKey key;
    const std::vector<uint256> msgs{Messages()};
    std::array<uint8_t, mldsa::SIGNATURE_SIZE> sig;
    size_t i{0};
    bench.unit("signature").run([&] {
        const bool ok{mldsa::Sign(msgs[i], key.sk, /*ctx=*/{}, /*rnd=*/{}, sig)};
        assert(ok);
        i = (i + 1) % MESSAGES;
    });
}

/** ML-DSA.Verify of signatures of MESSAGES different messages, in turn. No signature cache is involved. */
static void MLDSAVerify(benchmark::Bench& bench)
{
    const MLDSAKey key;
    const std::vector<uint256> msgs{Messages()};
    std::vector<std::array<uint8_t, mldsa::SIGNATURE_SIZE>> sigs(MESSAGES);
    for (size_t i{0}; i < MESSAGES; ++i) {
        const bool ok{mldsa::Sign(msgs[i], key.sk, /*ctx=*/{}, /*rnd=*/{}, sigs[i])};
        assert(ok);
    }
    size_t i{0};
    bench.unit("signature").run([&] {
        const bool ok{mldsa::Verify(msgs[i], sigs[i], key.pk)};
        assert(ok);
        i = (i + 1) % MESSAGES;
    });
}

BENCHMARK(MLDSAKeyGen);
BENCHMARK(MLDSASign);
BENCHMARK(MLDSAVerify);
