// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_FNDSA_H
#define BITCOIN_CRYPTO_FNDSA_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

/**
 * Verification of Falcon-512 signatures, as specified in "Falcon: Fast-Fourier Lattice-based
 * Compact Signatures over NTRU", specification v1.2 of 2020-10-01 (round 3 of the NIST
 * post-quantum process). FIPS 206 (FN-DSA), which will be derived from it, is not published, and
 * may differ from it.
 *
 * Only one encoding is accepted for each input:
 * - a public key is 897 bytes: the header byte 0x09, then 512 coefficients of 14 bits, each
 *   below q (section 3.11.4);
 * - a signature is 666 bytes, the padded compressed format (section 3.11.3): the header byte
 *   0x39, the 40-byte nonce r, then the compressed s2 (Algorithm 18 with slen = 5000 bits), whose
 *   unused bits and bytes are all zero.
 *
 * Verification uses integer arithmetic only. There is no signing and no key generation here.
 */
namespace fndsa {

inline constexpr size_t N{512};
inline constexpr uint32_t Q{12289};
inline constexpr size_t PUBLIC_KEY_SIZE{897};
inline constexpr size_t SIGNATURE_SIZE{666};
inline constexpr size_t NONCE_SIZE{40};
//! Bytes of the compressed s2 in a padded signature: 8 * 666 - 328 bits.
inline constexpr size_t COMPRESSED_SIZE{SIGNATURE_SIZE - 1 - NONCE_SIZE};
inline constexpr uint8_t PUBLIC_KEY_HEADER{0x09};
inline constexpr uint8_t SIGNATURE_HEADER{0x39};
//! Largest accepted squared norm of (s1, s2), floor(beta^2) of Table 3.3.
inline constexpr uint32_t SQUARED_NORM_BOUND{34034726};
//! Largest absolute value of a coefficient of s2 that the decoder accepts.
inline constexpr int MAX_S2_COEFFICIENT{2047};

using PolyQ = std::array<uint16_t, N>;   //!< Coefficients in [0, Q).
using PolyS = std::array<int16_t, N>;    //!< Signed coefficients.

/** Decode a public key (section 3.11.4). Fails unless it is 897 bytes, has header 0x09 and
 *  every coefficient is below Q. */
[[nodiscard]] bool DecodePublicKey(std::span<const unsigned char> pk, PolyQ& h);

/** Decompress (Algorithm 18) s2 from exactly `in.size()` bytes, which are slen / 8 bytes. Fails
 *  if the input ends before 512 coefficients are read, if a coefficient is "minus zero", if a
 *  coefficient is larger than MAX_S2_COEFFICIENT in absolute value, or if any bit after the last
 *  coefficient is not zero. */
[[nodiscard]] bool Decompress(std::span<const unsigned char> in, PolyS& s2);

/** HashToPoint (Algorithm 3) of nonce || msg, on SHAKE256. */
void HashToPoint(std::span<const unsigned char> nonce, std::span<const unsigned char> msg, PolyQ& c);

/** Steps 5 and 6 of Verify (Algorithm 16): whether (c - s2 * h mod q, s2), with the first part
 *  normalized to [-(q-1)/2, (q-1)/2], has a squared norm of at most SQUARED_NORM_BOUND. */
[[nodiscard]] bool VerifyPoint(const PolyQ& c, const PolyS& s2, const PolyQ& h);

/** Verify (Algorithm 16) a 666-byte padded signature of `msg` under a 897-byte public key. */
[[nodiscard]] bool Verify(std::span<const unsigned char> msg, std::span<const unsigned char> sig, std::span<const unsigned char> pk);

} // namespace fndsa

#endif // BITCOIN_CRYPTO_FNDSA_H
