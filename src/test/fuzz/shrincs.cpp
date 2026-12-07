// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/shrincs.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace {
const std::vector<uint8_t> MESSAGE{'f', 'u', 'z', 'z'};

//! A key pair and valid signatures of MESSAGE: the first, the tenth and the last stateful one, and a
//! stateless one. Key generation and signing are too slow to run per input.
struct Signed {
    std::array<uint8_t, shrincs::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, shrincs::PUBLIC_KEY_SIZE> pk;
    std::vector<std::vector<uint8_t>> sigs;

    Signed()
    {
        const std::array<uint8_t, shrincs::SEED_SIZE> seed{1, 2, 3};
        const bool keygen_ok{shrincs::KeyGen(seed, shrincs::DEFAULT_STRUCTURE, sk, pk)};
        assert(keygen_ok);
        for (const std::optional<uint64_t> counter : {std::optional<uint64_t>{0}, std::optional<uint64_t>{9}, std::optional<uint64_t>{shrincs::FXMSS_HEIGHT}, std::optional<uint64_t>{}}) {
            std::vector<uint8_t> sig;
            const bool ok{shrincs::SignWithCounter(MESSAGE, sk, /*ctx=*/{}, counter, /*addrnd=*/{}, sig)};
            // A valid signature verifies.
            assert(ok && shrincs::Verify(MESSAGE, sig, pk));
            sigs.push_back(std::move(sig));
        }
        assert(sigs[0].size() == shrincs::STATEFUL_SIGNATURE_SIZE_MIN);
        assert(sigs[2].size() == shrincs::STATEFUL_SIGNATURE_SIZE_MAX);
        assert(sigs[3].size() == shrincs::STATELESS_SIGNATURE_SIZE);
    }
};

const Signed& GetSigned()
{
    static const Signed signed_message;
    return signed_message;
}

//! Flip one bit of a non-empty one of the parts, chosen by the provider.
void FlipOneBit(FuzzedDataProvider& provider, std::vector<std::vector<uint8_t>*> parts)
{
    std::erase_if(parts, [](const std::vector<uint8_t>* part) { return part->empty(); });
    assert(!parts.empty());
    auto& part{*parts[provider.ConsumeIntegralInRange<size_t>(0, parts.size() - 1)]};
    const size_t bit{provider.ConsumeIntegralInRange<size_t>(0, 8 * part.size() - 1)};
    part[bit / 8] ^= uint8_t(1 << (bit % 8));
}
} // namespace

FUZZ_TARGET(shrincs)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    if (provider.ConsumeBool()) {
        // Arbitrary inputs of arbitrary sizes: must not crash, and the answer does not change when
        // asked again. A key, context or signature of a wrong size never verifies. A valid signature
        // can come from the corpus (a test vector): with one bit of its signature, key, message or
        // context flipped it no longer verifies.
        auto pk{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, shrincs::PUBLIC_KEY_SIZE + 1))};
        auto ctx{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, shrincs::MAX_CONTEXT_SIZE + 1))};
        auto msg{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 512))};
        auto sig{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, shrincs::MAX_SIGNATURE_SIZE + 1))};
        const bool right_size{!sig.empty() && sig.size() == shrincs::SignatureSizeFor(sig[0])};
        if (right_size) assert(shrincs::IsSignatureSize(sig.size()));
        const bool valid{shrincs::Verify(msg, sig, pk, ctx)};
        assert(!valid || (right_size && pk.size() == shrincs::PUBLIC_KEY_SIZE && ctx.size() <= shrincs::MAX_CONTEXT_SIZE));
        assert(valid == shrincs::Verify(msg, sig, pk, ctx));
        if (valid) {
            FlipOneBit(provider, {&sig, &pk, &msg, &ctx});
            assert(!shrincs::Verify(msg, sig, pk, ctx));
        }
        return;
    }

    // Changes to a valid signature, its public key, message or context: it verifies if and only if
    // nothing was changed.
    const Signed& s{GetSigned()};
    const auto& original{s.sigs[provider.ConsumeIntegralInRange<size_t>(0, s.sigs.size() - 1)]};
    auto sig{original};
    std::vector<uint8_t> pk{s.pk.begin(), s.pk.end()};
    auto msg{MESSAGE};
    std::vector<uint8_t> ctx;
    if (provider.ConsumeBool()) {
        FlipOneBit(provider, {&sig, &pk, &msg});
        assert(!shrincs::Verify(msg, sig, pk, ctx));
        return;
    }
    LIMITED_WHILE(provider.ConsumeBool(), 8)
    {
        const uint8_t mask{provider.ConsumeIntegralInRange<uint8_t>(1, 255)};
        CallOneOf(
            provider,
            [&] { sig[provider.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)] ^= mask; },
            [&] { pk[provider.ConsumeIntegralInRange<size_t>(0, pk.size() - 1)] ^= mask; },
            [&] { msg[provider.ConsumeIntegralInRange<size_t>(0, msg.size() - 1)] ^= mask; },
            [&] { msg.push_back(mask); },
            [&] { ctx.push_back(mask); },
            [&] { sig.push_back(mask); },
            [&] { if (sig.size() > 1) sig.pop_back(); });
    }
    const bool changed{sig != original || pk != std::vector<uint8_t>{s.pk.begin(), s.pk.end()} || msg != MESSAGE || !ctx.empty()};
    assert(shrincs::Verify(msg, sig, pk, ctx) == !changed);
}
