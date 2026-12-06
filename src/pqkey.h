// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQKEY_H
#define BITCOIN_PQKEY_H

#include <crypto/mldsa.h>
#include <crypto/slhdsa.h>
#include <serialize.h>
#include <support/allocators/secure.h>

#include <algorithm>
#include <array>
#include <compare>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

class CKey;
class uint256;

/** HMAC-SHA512 key that separates SLH-DSA key derivation from every other use of a BIP 32 key. */
inline constexpr std::string_view SLHDSA_DERIVATION_TAG{"bitcoin-pq SLH-DSA-SHA2-128s"};
/** HMAC-SHA512 key that separates ML-DSA-44 key derivation from every other use of a BIP 32 key. */
inline constexpr std::string_view MLDSA_DERIVATION_TAG{"bitcoin-pq ML-DSA-44"};

/** An SLH-DSA-SHA2-128s public key: PK.seed || PK.root, as OP_CHECKSLHDSA takes it. */
class SLHDSAPubKey
{
public:
    static constexpr size_t SIZE{slhdsa::PUBLIC_KEY_SIZE};

    SLHDSAPubKey() = default;
    explicit SLHDSAPubKey(std::span<const uint8_t, SIZE> bytes) { std::ranges::copy(bytes, m_bytes.begin()); }

    std::span<const uint8_t> Bytes() const { return m_bytes; }

    friend bool operator==(const SLHDSAPubKey&, const SLHDSAPubKey&) = default;
    friend auto operator<=>(const SLHDSAPubKey&, const SLHDSAPubKey&) = default;

    //! 32 bytes, without a length.
    SERIALIZE_METHODS(SLHDSAPubKey, obj) { READWRITE(obj.m_bytes); }

private:
    std::array<uint8_t, SIZE> m_bytes{};
};

/** An SLH-DSA-SHA2-128s secret key. The 64 bytes are kept in locked memory and wiped when freed. */
class SLHDSAKey
{
public:
    //! A key that is not valid.
    SLHDSAKey() = default;
    SLHDSAKey(const SLHDSAKey& other) { *this = other; }
    SLHDSAKey& operator=(const SLHDSAKey& other);
    SLHDSAKey(SLHDSAKey&&) noexcept = default;
    SLHDSAKey& operator=(SLHDSAKey&&) noexcept = default;

    /**
     * Derive a key from the private key of a BIP 32 child (which should be a hardened child, so
     * that no extended public key leads to it). The first 48 bytes of
     * HMAC-SHA512(key=SLHDSA_DERIVATION_TAG, data=the 32-byte private key) are SK.seed, SK.prf and
     * PK.seed of slh_keygen_internal (FIPS 205, Algorithm 18).
     *
     * Returns a key that is not valid if child is not valid.
     */
    static SLHDSAKey FromBIP32Child(const CKey& child);

    bool IsValid() const { return m_secret != nullptr; }

    //! The key must be valid.
    SLHDSAPubKey GetPubKey() const;

    /**
     * Sign a signature hash as OP_CHECKSLHDSA verifies it: slh_sign with an empty context string,
     * in the deterministic variant. sig gets the 7,856 bytes of the signature, without a hash type.
     * Returns false, and leaves sig as it is, if the key is not valid.
     */
    [[nodiscard]] bool Sign(const uint256& sighash, std::vector<unsigned char>& sig) const;

private:
    using Secret = std::array<uint8_t, slhdsa::SECRET_KEY_SIZE>;
    //! SK.seed || SK.prf || PK.seed || PK.root, or nullptr.
    secure_unique_ptr<Secret> m_secret;
};

/** An ML-DSA-44 public key (FIPS 204, 1,312 bytes), as OP_CHECKMLDSA takes it. */
class MLDSAPubKey
{
public:
    static constexpr size_t SIZE{mldsa::PUBLIC_KEY_SIZE};

    MLDSAPubKey() = default;
    explicit MLDSAPubKey(std::span<const uint8_t, SIZE> bytes) { std::ranges::copy(bytes, m_bytes.begin()); }

    std::span<const uint8_t> Bytes() const { return m_bytes; }

    friend bool operator==(const MLDSAPubKey&, const MLDSAPubKey&) = default;
    friend auto operator<=>(const MLDSAPubKey&, const MLDSAPubKey&) = default;

    //! 1,312 bytes, without a length.
    SERIALIZE_METHODS(MLDSAPubKey, obj) { READWRITE(obj.m_bytes); }

private:
    std::array<uint8_t, SIZE> m_bytes{};
};

/** An ML-DSA-44 key. Only the 32-byte seed of key generation is kept, in locked memory, and wiped
 *  when freed; the secret key is made again from it for each signature and wiped after use. */
class MLDSAKey
{
public:
    //! A key that is not valid.
    MLDSAKey() = default;
    MLDSAKey(const MLDSAKey& other) { *this = other; }
    MLDSAKey& operator=(const MLDSAKey& other);
    MLDSAKey(MLDSAKey&&) noexcept = default;
    MLDSAKey& operator=(MLDSAKey&&) noexcept = default;

    /**
     * Derive a key from the private key of a BIP 32 child (which should be a hardened child, so
     * that no extended public key leads to it). The first 32 bytes of
     * HMAC-SHA512(key=MLDSA_DERIVATION_TAG, data=the 32-byte private key) are the seed of
     * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6).
     *
     * Returns a key that is not valid if child is not valid.
     */
    static MLDSAKey FromBIP32Child(const CKey& child);

    bool IsValid() const { return m_seed != nullptr; }

    //! The key must be valid.
    const MLDSAPubKey& GetPubKey() const;

    /**
     * Sign a signature hash as OP_CHECKMLDSA verifies it: ML-DSA.Sign (FIPS 204, Algorithm 2) with
     * an empty context string, in the deterministic variant. sig gets the 2,420 bytes of the
     * signature, without a hash type. Returns false, and leaves sig as it is, if the key is not
     * valid.
     */
    [[nodiscard]] bool Sign(const uint256& sighash, std::vector<unsigned char>& sig) const;

private:
    using Seed = std::array<uint8_t, mldsa::SEED_SIZE>;
    //! The seed of key generation, or nullptr.
    secure_unique_ptr<Seed> m_seed;
    //! The public key made from it.
    MLDSAPubKey m_pubkey;
};

#endif // BITCOIN_PQKEY_H
