// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/fndsa.h>

#include <crypto/sha3.h>

#include <cassert>

namespace fndsa {
namespace {

constexpr uint32_t PowMod(uint32_t base, uint32_t exp)
{
    uint64_t r{1}, b{base % Q};
    while (exp) {
        if (exp & 1) r = r * b % Q;
        b = b * b % Q;
        exp >>= 1;
    }
    return static_cast<uint32_t>(r);
}

//! A primitive 1024-th root of unity modulo q, so that x^512 + 1 splits into linear factors.
constexpr uint32_t PSI{49};
static_assert(PowMod(PSI, N) == Q - 1 && PowMod(PSI, 2 * N) == 1);
//! 512^-1 mod q.
constexpr uint32_t N_INV{PowMod(N, Q - 2)};
static_assert(N_INV * N % Q == 1);

constexpr unsigned BitReverse9(unsigned x)
{
    unsigned r{0};
    for (int i = 0; i < 9; ++i) r |= ((x >> i) & 1) << (8 - i);
    return r;
}

//! PSI^bitreverse(k) mod q: the twiddle factors of the NTT below, in the order it uses them.
constexpr std::array<uint16_t, N> ZETAS{[] {
    std::array<uint16_t, N> z{};
    for (unsigned k = 0; k < N; ++k) z[k] = static_cast<uint16_t>(PowMod(PSI, BitReverse9(k)));
    return z;
}()};

using Poly32 = std::array<uint32_t, N>;

/** Number-theoretic transform modulo (x^512 + 1, q), Cooley-Tukey, coefficients in [0, q) in and
 *  out, output in bit-reversed order. */
void NTT(Poly32& a)
{
    size_t k{0};
    for (size_t len = N / 2; len >= 1; len >>= 1) {
        for (size_t start = 0; start < N; start += 2 * len) {
            const uint32_t zeta{ZETAS[++k]};
            for (size_t j = start; j < start + len; ++j) {
                const uint32_t t{zeta * a[j + len] % Q};
                a[j + len] = (a[j] + Q - t) % Q;
                a[j] = (a[j] + t) % Q;
            }
        }
    }
}

/** Inverse of NTT (Gentleman-Sande), including the factor 1/512. */
void InvNTT(Poly32& a)
{
    size_t k{N};
    for (size_t len = 1; len < N; len <<= 1) {
        for (size_t start = 0; start < N; start += 2 * len) {
            const uint32_t zeta{Q - ZETAS[--k]};
            for (size_t j = start; j < start + len; ++j) {
                const uint32_t t{a[j]};
                a[j] = (t + a[j + len]) % Q;
                a[j + len] = (t + Q - a[j + len]) % Q * zeta % Q;
            }
        }
    }
    for (auto& x : a) x = x * N_INV % Q;
}

} // namespace

bool DecodePublicKey(std::span<const unsigned char> pk, PolyQ& h)
{
    if (pk.size() != PUBLIC_KEY_SIZE || pk[0] != PUBLIC_KEY_HEADER) return false;
    // 512 values of 14 bits, most significant bit first, fill the 896 bytes exactly.
    static_assert((PUBLIC_KEY_SIZE - 1) * 8 == N * 14);
    uint32_t acc{0};
    unsigned acc_len{0};
    size_t u{0};
    for (size_t i = 1; i < PUBLIC_KEY_SIZE; ++i) {
        acc = (acc << 8) | pk[i];
        acc_len += 8;
        if (acc_len >= 14) {
            acc_len -= 14;
            const uint32_t w{(acc >> acc_len) & 0x3fff};
            if (w >= Q) return false;
            h[u++] = static_cast<uint16_t>(w);
        }
    }
    assert(u == N && acc_len == 0);
    return true;
}

bool Decompress(std::span<const unsigned char> in, PolyS& s2)
{
    // acc holds the bits read so far; its acc_len lowest bits are not consumed yet.
    uint32_t acc{0};
    unsigned acc_len{0};
    size_t v{0};
    for (size_t u = 0; u < N; ++u) {
        // Sign bit and the 7 low bits of the absolute value: the next 8 bits.
        if (v >= in.size()) return false;
        acc = (acc << 8) | in[v++];
        const uint32_t b{acc >> acc_len};
        const bool negative{(b & 0x80) != 0};
        int m = b & 0x7f;
        // The high bits in unary: one 0 bit per 128, then a 1 bit.
        while (true) {
            if (acc_len == 0) {
                if (v >= in.size()) return false;
                acc = (acc << 8) | in[v++];
                acc_len = 8;
            }
            --acc_len;
            if (((acc >> acc_len) & 1) != 0) break;
            m += 128;
            if (m > MAX_S2_COEFFICIENT) return false;
        }
        // Zero has one encoding only, with the sign bit 0.
        if (negative && m == 0) return false;
        s2[u] = static_cast<int16_t>(negative ? -m : m);
    }
    // Every bit after the last coefficient is zero: the rest of the last byte, and the padding.
    if ((acc & ((1U << acc_len) - 1)) != 0) return false;
    for (; v < in.size(); ++v) {
        if (in[v] != 0) return false;
    }
    return true;
}

void HashToPoint(std::span<const unsigned char> nonce, std::span<const unsigned char> msg, PolyQ& c)
{
    // floor(2^16 / q) * q: 16-bit values from here up are rejected, so that t mod q is uniform.
    constexpr uint32_t LIMIT{(65536 / Q) * Q};
    static_assert(LIMIT == 61445);
    SHAKE256 xof;
    xof.Write(nonce).Write(msg);
    unsigned char buf[SHAKE256::RATE];
    static_assert(SHAKE256::RATE % 2 == 0);
    size_t i{0};
    while (i < N) {
        xof.Squeeze(buf);
        for (size_t j = 0; j < sizeof(buf) && i < N; j += 2) {
            // 16 bits, big-endian.
            const uint32_t t{(uint32_t{buf[j]} << 8) | buf[j + 1]};
            if (t < LIMIT) c[i++] = static_cast<uint16_t>(t % Q);
        }
    }
}

bool VerifyPoint(const PolyQ& c, const PolyS& s2, const PolyQ& h)
{
    // -s1 = s2 * h - c mod (x^512 + 1, q), the product through the NTT.
    Poly32 t, hh;
    for (size_t i = 0; i < N; ++i) {
        t[i] = static_cast<uint32_t>((int32_t{s2[i]} % int32_t{Q} + int32_t{Q}) % int32_t{Q});
        hh[i] = h[i] % Q;
    }
    NTT(t);
    NTT(hh);
    for (size_t i = 0; i < N; ++i) t[i] = t[i] * hh[i] % Q;
    InvNTT(t);

    // Squared norm of (s1, s2), with s1 normalized to [-(q-1)/2, (q-1)/2]. At most
    // 512 * (6144^2 + 32768^2), which fits in 64 bits.
    uint64_t norm{0};
    for (size_t i = 0; i < N; ++i) {
        int32_t s1 = static_cast<int32_t>((c[i] % Q + Q - t[i]) % Q);
        if (s1 > int32_t{Q / 2}) s1 -= int32_t{Q};
        norm += static_cast<uint64_t>(int64_t{s1} * s1);
        norm += static_cast<uint64_t>(int32_t{s2[i]} * int32_t{s2[i]});
    }
    return norm <= SQUARED_NORM_BOUND;
}

bool Verify(std::span<const unsigned char> msg, std::span<const unsigned char> sig, std::span<const unsigned char> pk)
{
    if (sig.size() != SIGNATURE_SIZE || sig[0] != SIGNATURE_HEADER) return false;
    PolyQ h;
    if (!DecodePublicKey(pk, h)) return false;
    PolyS s2;
    if (!Decompress(sig.subspan(1 + NONCE_SIZE), s2)) return false;
    PolyQ c;
    HashToPoint(sig.subspan(1, NONCE_SIZE), msg, c);
    return VerifyPoint(c, s2, h);
}

} // namespace fndsa
