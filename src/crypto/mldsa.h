// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_MLDSA_H
#define BITCOIN_CRYPTO_MLDSA_H

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * ML-DSA-44, the module-lattice-based signature scheme of FIPS 204 (August 2024) with its
 * smallest parameter set (q=8380417, d=13, tau=39, lambda=128, gamma1=2^17, gamma2=(q-1)/88,
 * k=4, l=4, eta=2, omega=80).
 *
 * The functions are named after the algorithms of FIPS 204. Only the "pure" variant is provided;
 * the pre-hash variant (HashML-DSA) is not. Signatures and public keys have exactly one valid
 * encoding: every check of sigDecode (Algorithm 27) and HintBitUnpack (Algorithm 21) is made.
 */
namespace mldsa {

inline constexpr size_t SEED_SIZE{32};
inline constexpr size_t PUBLIC_KEY_SIZE{1312};
inline constexpr size_t SECRET_KEY_SIZE{2560};
inline constexpr size_t SIGNATURE_SIZE{2420};
/** Size of the per-signature randomness of the hedged variant. */
inline constexpr size_t RND_SIZE{32};
/** Size of mu, the message representative (FIPS 204, Algorithm 7, line 6). */
inline constexpr size_t MU_SIZE{64};
/** Largest context string accepted by Sign and Verify. */
inline constexpr size_t MAX_CONTEXT_SIZE{255};

/**
 * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6): derive a key pair from a 32-byte seed.
 *
 * ML-DSA.KeyGen (Algorithm 1) is this function applied to 32 fresh random bytes.
 */
void KeyGenInternal(std::span<const uint8_t, SEED_SIZE> seed, std::span<uint8_t, SECRET_KEY_SIZE> sk, std::span<uint8_t, PUBLIC_KEY_SIZE> pk);

/**
 * ML-DSA.Sign (FIPS 204, Algorithm 2): create a pure ML-DSA signature of msg with context ctx.
 *
 * rnd is either empty, which selects the deterministic variant (rnd is then 32 zero bytes), or
 * RND_SIZE bytes of fresh randomness (the hedged variant, the default of FIPS 204). Returns false,
 * without writing to sig, if ctx is longer than MAX_CONTEXT_SIZE or rnd has any other size. The
 * signature is computed before sig is written, so sig may overlap the other arguments.
 */
[[nodiscard]] bool Sign(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx,
                        std::span<const uint8_t> rnd, std::span<uint8_t, SIGNATURE_SIZE> sig);

/** ML-DSA.Sign_internal (FIPS 204, Algorithm 7) of the formatted message M'. rnd as for Sign. */
[[nodiscard]] bool SignInternal(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> rnd,
                                std::span<uint8_t, SIGNATURE_SIZE> sig);

/** ML-DSA.Sign_internal with mu computed by the caller ("external mu"). rnd as for Sign. */
[[nodiscard]] bool SignMu(std::span<const uint8_t, MU_SIZE> mu, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> rnd,
                          std::span<uint8_t, SIGNATURE_SIZE> sig);

/**
 * ML-DSA.Verify (FIPS 204, Algorithm 3): verify a pure ML-DSA signature of msg with context ctx.
 *
 * Returns false unless sig has SIGNATURE_SIZE bytes, pk has PUBLIC_KEY_SIZE bytes and ctx has at
 * most MAX_CONTEXT_SIZE bytes.
 */
[[nodiscard]] bool Verify(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk, std::span<const uint8_t> ctx = {});

/** ML-DSA.Verify_internal (FIPS 204, Algorithm 8) of the formatted message M'. */
[[nodiscard]] bool VerifyInternal(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk);

/** ML-DSA.Verify_internal with mu computed by the caller ("external mu"). */
[[nodiscard]] bool VerifyMu(std::span<const uint8_t, MU_SIZE> mu, std::span<const uint8_t> sig, std::span<const uint8_t> pk);

} // namespace mldsa

#endif // BITCOIN_CRYPTO_MLDSA_H
