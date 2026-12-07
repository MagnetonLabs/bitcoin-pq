// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_FNDSA_SIGN_H
#define BITCOIN_CRYPTO_FNDSA_SIGN_H

#include <crypto/fndsa.h>

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * Key generation and signing for Falcon-512 (specification v1.2 of 2020-10-01, round 3 of the NIST
 * post-quantum process; FIPS 206, FN-DSA, is not published and may differ).
 *
 * The arithmetic is the round 3 reference implementation in src/crypto/falcon/, the variant that
 * emulates IEEE-754 binary64 with integer operations (FALCON_FPEMU): no native floating-point type
 * is used, so a key generated from a seed is the same on every machine and compiler, and the code
 * is the reference's constant-time path. Signatures use the padded format that fndsa::Verify
 * accepts (666 bytes, header 0x39).
 *
 * Not part of the consensus library: only fndsa::Verify is.
 */
namespace fndsa {

//! Seed bytes for KeyGen; crypto_sign_keypair of the reference draws as many.
inline constexpr size_t KEYGEN_SEED_SIZE{48};
//! Seed bytes for the sampler of Sign; crypto_sign of the reference draws as many.
inline constexpr size_t SIGN_SEED_SIZE{48};
//! Secret key of the reference: header 0x59, then f and g (6 bits per coefficient), then F (8 bits).
inline constexpr size_t SECRET_KEY_SIZE{1281};
inline constexpr uint8_t SECRET_KEY_HEADER{0x59};

/**
 * Generate a key pair from 48 bytes of seed, as crypto_sign_keypair of the reference does with the
 * 48 bytes it draws: SHAKE256 absorbs the seed, and key generation reads its output. The result
 * depends only on the seed.
 */
void KeyGen(std::span<const unsigned char, KEYGEN_SEED_SIZE> seed, std::span<unsigned char, SECRET_KEY_SIZE> sk, std::span<unsigned char, PUBLIC_KEY_SIZE> pk);

/**
 * Sign `msg` in the padded format: header 0x39, the 40-byte nonce, then the compressed s2 padded
 * with zero bytes to 666 bytes. The point is HashToPoint(nonce || msg); the sampler reads from
 * SHAKE256(seed), as crypto_sign of the reference does. If the compressed s2 does not fit 625
 * bytes, sampling is repeated, with the same nonce and the sampler stream continuing, as
 * falcon_sign_dyn_finish of the reference does for its padded format. The nonce and the seed must
 * come from a strong random source and must not be reused.
 *
 * Returns false if `sk` is not a valid encoding, or if G cannot be recomputed from it. `sk` must
 * come from KeyGen: sign_dyn of the reference samples again until the signature is short
 * enough, so for a crafted key whose basis is not short it may never return.
 */
[[nodiscard]] bool Sign(std::span<const unsigned char, SECRET_KEY_SIZE> sk, std::span<const unsigned char> msg,
                        std::span<const unsigned char, NONCE_SIZE> nonce, std::span<const unsigned char, SIGN_SEED_SIZE> seed,
                        std::span<unsigned char, SIGNATURE_SIZE> sig);

/** The public key of a secret key. Returns false if `sk` is not a valid secret key. */
[[nodiscard]] bool PublicKeyFromSecretKey(std::span<const unsigned char, SECRET_KEY_SIZE> sk, std::span<unsigned char, PUBLIC_KEY_SIZE> pk);

namespace detail {
/** Sign as Sign does, but with the compressed s2 limited to `max_compressed` bytes (at most
 *  COMPRESSED_SIZE), so that tests can reach the repeated sampling. `attempts`, if given, receives
 *  the number of sampling rounds. */
[[nodiscard]] bool SignPadded(std::span<const unsigned char, SECRET_KEY_SIZE> sk, std::span<const unsigned char> msg,
                              std::span<const unsigned char, NONCE_SIZE> nonce, std::span<const unsigned char, SIGN_SEED_SIZE> seed,
                              std::span<unsigned char, SIGNATURE_SIZE> sig, size_t max_compressed, unsigned* attempts);
} // namespace detail

} // namespace fndsa

#endif // BITCOIN_CRYPTO_FNDSA_SIGN_H
