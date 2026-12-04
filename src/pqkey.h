// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQKEY_H
#define BITCOIN_PQKEY_H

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

#endif // BITCOIN_PQKEY_H
