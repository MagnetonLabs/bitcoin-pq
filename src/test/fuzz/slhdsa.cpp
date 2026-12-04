// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/slhdsa.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <vector>

namespace {
const std::vector<uint8_t> MESSAGE{'f', 'u', 'z', 'z'};

//! A key pair and a valid signature of MESSAGE. Key generation and signing are too slow to run per input.
struct Signed {
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk;
    std::array<uint8_t, slhdsa::SIGNATURE_SIZE> sig;

    Signed()
    {
        const std::array<uint8_t, slhdsa::N> sk_seed{1}, sk_prf{2}, pk_seed{3};
        slhdsa::KeyGenInternal(sk_seed, sk_prf, pk_seed, sk, pk);
        const bool ok{slhdsa::Sign(MESSAGE, sk, /*ctx=*/{}, /*addrnd=*/{}, sig)};
        assert(ok);
    }
};

const Signed& GetSigned()
{
    static const Signed signed_message;
    return signed_message;
}
} // namespace

FUZZ_TARGET(slhdsa)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const Signed& s{GetSigned()};

    if (provider.ConsumeBool()) {
        // Arbitrary inputs of arbitrary sizes: must not crash. Inputs of a wrong size must not verify.
        // Inputs of the right sizes can be a valid signature that the corpus took from somewhere else
        // (a test vector), so the only thing asserted for them is that the answer does not change.
        const auto pk{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, slhdsa::PUBLIC_KEY_SIZE + 1))};
        const auto ctx{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, slhdsa::MAX_CONTEXT_SIZE + 1))};
        const auto msg{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 128))};
        const auto sig{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, slhdsa::SIGNATURE_SIZE + 1))};
        const bool right_sizes{pk.size() == slhdsa::PUBLIC_KEY_SIZE && sig.size() == slhdsa::SIGNATURE_SIZE};
        const bool valid{slhdsa::Verify(msg, sig, pk, ctx)};
        const bool valid_internal{slhdsa::VerifyInternal(msg, sig, pk)};
        assert(!valid || (right_sizes && ctx.size() <= slhdsa::MAX_CONTEXT_SIZE));
        assert(!valid_internal || right_sizes);
        assert(valid == slhdsa::Verify(msg, sig, pk, ctx));
        assert(valid_internal == slhdsa::VerifyInternal(msg, sig, pk));
        return;
    }

    // Changes to a valid signature, its public key, message or context: it verifies if and only if
    // nothing was changed.
    auto sig{s.sig};
    auto pk{s.pk};
    auto msg{MESSAGE};
    std::vector<uint8_t> ctx;
    bool changed{false};
    LIMITED_WHILE(provider.ConsumeBool(), 8)
    {
        const uint8_t mask{provider.ConsumeIntegralInRange<uint8_t>(1, 255)};
        CallOneOf(
            provider,
            [&] { sig[provider.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)] ^= mask; },
            [&] { pk[provider.ConsumeIntegralInRange<size_t>(0, pk.size() - 1)] ^= mask; },
            [&] { msg[provider.ConsumeIntegralInRange<size_t>(0, msg.size() - 1)] ^= mask; },
            [&] { msg.push_back(mask); },
            [&] { ctx.push_back(mask); });
    }
    changed = sig != s.sig || pk != s.pk || msg != MESSAGE || !ctx.empty();
    assert(slhdsa::Verify(msg, sig, pk, ctx) == !changed);
}
