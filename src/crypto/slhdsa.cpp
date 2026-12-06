// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/slhdsa.h>

#include <crypto/slhdsa_impl.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>

namespace slhdsa {
namespace {

using impl::Message;
using impl::Node;
using impl::Overlap;

// Parameters of SLH-DSA-SHA2-128s (FIPS 205, Table 2): h = 63, d = 7, a = 12, k = 14.
using Scheme = impl::Scheme<63, 7, 12, 14>;
static_assert(impl::N == N);
static_assert(Scheme::HP == 9 && Scheme::M == 30);
static_assert(Scheme::SIGNATURE_SIZE == SIGNATURE_SIZE);

/** slh_verify_internal (FIPS 205, Algorithm 20) for a message with an optional prefix. */
bool VerifyMessage(const Message& msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk)
{
    if (sig.size() != SIGNATURE_SIZE || pk.size() != PUBLIC_KEY_SIZE) return false;
    return Scheme::VerifyMessage(msg, sig, pk.data(), pk.data() + N);
}

/**
 * Overwrite the stack below the caller, where the functions it has called kept their variables.
 *
 * Signing and key generation hash secret values. Context::Hash cleanses its own copies, but the
 * SHA-256 compression functions keep the message schedule of the block in their stack frame and
 * leave it there. Words of the schedule of a block whose input was SK.seed, or a value of a WOTS+
 * chain below the one a signature reveals, were found on the stack after signing in x86-64 builds.
 *
 * This is best effort. C++ does not say where a function keeps its variables, so nothing but a
 * measurement shows that the buffer here lies where those frames were. For that the function must
 * not be inlined. A scan of the stack after signing and after key generation found none of these
 * values in five builds, all on one Mac: x86-64 with the portable and with the SSE4 compression
 * function (both under Rosetta 2), arm64 with the portable and with the ARM SHA one, and arm64
 * without optimization. No other compiler or platform was measured. With another compiler, an
 * instrumented stack or another calling convention the frames may be somewhere else, and the
 * values then stay.
 */
SLHDSA_NOINLINE void CleanseStackBelowCaller()
{
    //! Signing was measured to use up to 2,872 bytes below its caller in optimized builds
    //! (x86-64 and arm64), and 5,356 bytes in one that is not optimized.
    uint8_t stack[16384];
    memory_cleanse(stack, sizeof(stack));
}

/** slh_sign_internal (FIPS 205, Algorithm 19) for a message with an optional prefix. */
SLHDSA_NOINLINE bool SignMessage(const Message& msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> addrnd, std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    if (!addrnd.empty() && addrnd.size() != N) return false;
    // The signature is written while the message and the key are still read.
    if (Overlap(msg.body, sig) || Overlap(sk, sig)) return false;
    Scheme::SignMessage(msg, sk.data(), sk.data() + N, sk.data() + 2 * N, sk.data() + 3 * N, addrnd, sig);
    return true;
}

/** slh_keygen_internal (FIPS 205, Algorithm 18): PK.root, the root of the top XMSS tree. */
SLHDSA_NOINLINE Node PublicRoot(const uint8_t* sk_seed, const uint8_t* pk_seed)
{
    return Scheme::PublicRoot(sk_seed, pk_seed);
}

/** The domain separation prefix of the pure variant: 0 || len(ctx) || ctx (FIPS 205, Algorithm 22, line 8). */
struct PurePrefix {
    std::array<uint8_t, 2 + MAX_CONTEXT_SIZE> bytes;
    size_t size;

    explicit PurePrefix(std::span<const uint8_t> ctx) : size{2 + ctx.size()}
    {
        assert(ctx.size() <= MAX_CONTEXT_SIZE);
        bytes[0] = 0;
        bytes[1] = static_cast<uint8_t>(ctx.size());
        std::copy(ctx.begin(), ctx.end(), bytes.begin() + 2);
    }
    std::span<const uint8_t> Span() const { return {bytes.data(), size}; }
};

} // namespace

bool VerifyInternal(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk)
{
    return VerifyMessage({.prefix = {}, .body = msg}, sig, pk);
}

bool Verify(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk, std::span<const uint8_t> ctx)
{
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const PurePrefix prefix{ctx};
    return VerifyMessage({.prefix = prefix.Span(), .body = msg}, sig, pk);
}

void KeyGenInternal(std::span<const uint8_t, N> sk_seed, std::span<const uint8_t, N> sk_prf, std::span<const uint8_t, N> pk_seed,
                    std::span<uint8_t, SECRET_KEY_SIZE> sk, std::span<uint8_t, PUBLIC_KEY_SIZE> pk)
{
    const Node pk_root{PublicRoot(sk_seed.data(), pk_seed.data())};
    CleanseStackBelowCaller();

    std::copy(pk_seed.begin(), pk_seed.end(), pk.begin());
    std::copy(pk_root.begin(), pk_root.end(), pk.begin() + N);
    std::copy(sk_seed.begin(), sk_seed.end(), sk.begin());
    std::copy(sk_prf.begin(), sk_prf.end(), sk.begin() + N);
    std::copy(pk.begin(), pk.end(), sk.begin() + 2 * N);
}

bool SignInternal(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> addrnd,
                  std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    const bool ret{SignMessage({.prefix = {}, .body = msg}, sk, addrnd, sig)};
    CleanseStackBelowCaller();
    return ret;
}

bool Sign(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx,
          std::span<const uint8_t> addrnd, std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const PurePrefix prefix{ctx};
    const bool ret{SignMessage({.prefix = prefix.Span(), .body = msg}, sk, addrnd, sig)};
    CleanseStackBelowCaller();
    return ret;
}

} // namespace slhdsa
