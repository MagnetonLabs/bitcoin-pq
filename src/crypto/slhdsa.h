// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SLHDSA_H
#define BITCOIN_CRYPTO_SLHDSA_H

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * SLH-DSA-SHA2-128s, the stateless hash-based signature scheme of FIPS 205 with its smallest
 * SHA-256 based parameter set (n=16, h=63, d=7, h'=9, a=12, k=14, lg_w=4, m=30).
 *
 * The functions are named after the algorithms of FIPS 205. Only the "pure" variant is
 * provided; the pre-hash variant (HashSLH-DSA) is not.
 */
namespace slhdsa {

/** Security parameter n: the size in bytes of every hash value in the scheme. */
inline constexpr size_t N{16};
inline constexpr size_t PUBLIC_KEY_SIZE{2 * N};
inline constexpr size_t SECRET_KEY_SIZE{4 * N};
inline constexpr size_t SIGNATURE_SIZE{7856};
/** Largest context string accepted by Sign and Verify. */
inline constexpr size_t MAX_CONTEXT_SIZE{255};

/**
 * slh_verify (FIPS 205, Algorithm 24): verify a pure SLH-DSA signature.
 *
 * Returns false unless sig has SIGNATURE_SIZE bytes, pk has PUBLIC_KEY_SIZE bytes and ctx has at
 * most MAX_CONTEXT_SIZE bytes. There is no other encoding to check: every byte string of the
 * right size is a well-formed signature or public key.
 */
[[nodiscard]] bool Verify(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk, std::span<const uint8_t> ctx = {});

/** slh_verify_internal (FIPS 205, Algorithm 20). Exposed for known-answer tests. */
[[nodiscard]] bool VerifyInternal(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk);

/**
 * slh_keygen_internal (FIPS 205, Algorithm 18): derive a key pair from three secret random seeds.
 *
 * sk is SK.seed || SK.prf || PK.seed || PK.root, pk is PK.seed || PK.root.
 */
void KeyGenInternal(std::span<const uint8_t, N> sk_seed, std::span<const uint8_t, N> sk_prf, std::span<const uint8_t, N> pk_seed,
                    std::span<uint8_t, SECRET_KEY_SIZE> sk, std::span<uint8_t, PUBLIC_KEY_SIZE> pk);

/**
 * slh_sign (FIPS 205, Algorithm 22): create a pure SLH-DSA signature.
 *
 * addrnd is either empty, which selects the deterministic variant, or N bytes of fresh randomness
 * (the hedged variant). Returns false, without writing to sig, if ctx is longer than
 * MAX_CONTEXT_SIZE, if addrnd has any other size, or if msg or sk has a byte in common with sig.
 */
[[nodiscard]] bool Sign(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx,
                        std::span<const uint8_t> addrnd, std::span<uint8_t, SIGNATURE_SIZE> sig);

/** slh_sign_internal (FIPS 205, Algorithm 19). Exposed for known-answer tests. addrnd as for Sign. */
[[nodiscard]] bool SignInternal(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> addrnd,
                                std::span<uint8_t, SIGNATURE_SIZE> sig);

} // namespace slhdsa

#endif // BITCOIN_CRYPTO_SLHDSA_H
