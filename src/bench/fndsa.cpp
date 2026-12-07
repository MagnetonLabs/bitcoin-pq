// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <bench/data/fndsa_512_verify.raw.h>
#include <crypto/fndsa.h>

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
 * (write_bench_data in test/functional/test_framework/fndsa.py): there is no C++ signer.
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

BENCHMARK(FNDSAVerify);
