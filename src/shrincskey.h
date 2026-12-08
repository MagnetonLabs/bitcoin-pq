// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SHRINCSKEY_H
#define BITCOIN_SHRINCSKEY_H

#include <crypto/shrincs.h>
#include <serialize.h>
#include <support/allocators/secure.h>

#include <algorithm>
#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

class CKey;
class uint256;

/** HMAC-SHA512 key that separates SHRINCS key derivation from every other use of a BIP 32 key. */
inline constexpr std::string_view SHRINCS_DERIVATION_TAG{"bitcoin-pq SHRINCS"};

/** Number of one-time keys of a wallet's SHRINCS key: its stateful tree is shrincs::DEFAULT_STRUCTURE
 *  (unbalanced, depth 255), which has one at each depth 1 to 255 and a second one at depth 255. */
inline constexpr uint64_t SHRINCS_ONE_TIME_KEYS{shrincs::FXMSS_HEIGHT + 1};

/**
 * The size of the signature that a wallet's SHRINCS key makes with one-time key `index` (0 is the
 * first), or with the stateless path if there is no index or it is past the last one-time key.
 */
constexpr size_t ShrincsSignatureSize(std::optional<uint64_t> index)
{
    if (!index || *index >= SHRINCS_ONE_TIME_KEYS) return shrincs::STATELESS_SIGNATURE_SIZE;
    // One-time key c < 255 is at depth c + 1; the last one shares depth 255 with the one before it.
    return shrincs::StatefulSignatureSize(std::min<unsigned>(*index + 1, shrincs::FXMSS_HEIGHT));
}

/**
 * The one-time key that a stateful signature of a wallet's SHRINCS key was made with, read from
 * the signature (a hash type byte after it is allowed). Nothing for a stateless signature, and for
 * bytes that are not a signature of a tree of that shape. The signature is not verified.
 */
std::optional<uint64_t> ShrincsOneTimeIndex(std::span<const uint8_t> sig);

/** A SHRINCS public key, as OP_CHECKSHRINCS takes it: pk_seed || sl_root || sf_root. */
class ShrincsPubKey
{
public:
    static constexpr size_t SIZE{shrincs::PUBLIC_KEY_SIZE};

    ShrincsPubKey() = default;
    explicit ShrincsPubKey(std::span<const uint8_t, SIZE> bytes) { std::ranges::copy(bytes, m_bytes.begin()); }

    std::span<const uint8_t> Bytes() const { return m_bytes; }

    friend bool operator==(const ShrincsPubKey&, const ShrincsPubKey&) = default;
    friend auto operator<=>(const ShrincsPubKey&, const ShrincsPubKey&) = default;

    //! 48 bytes, without a length.
    SERIALIZE_METHODS(ShrincsPubKey, obj) { READWRITE(obj.m_bytes); }

private:
    std::array<uint8_t, SIZE> m_bytes{};
};

/**
 * A SHRINCS secret key of a wallet. The 82 bytes are kept in locked memory and wiped when freed.
 *
 * The key knows nothing of which one-time keys it has used: that is the state, which the wallet
 * keeps. SignWithIndex signs with the one-time key it is given.
 */
class ShrincsKey
{
public:
    //! A key that is not valid.
    ShrincsKey() = default;
    ShrincsKey(const ShrincsKey& other) { *this = other; }
    ShrincsKey& operator=(const ShrincsKey& other);
    ShrincsKey(ShrincsKey&&) noexcept = default;
    ShrincsKey& operator=(ShrincsKey&&) noexcept = default;

    /**
     * Derive a key from the private key of a BIP 32 child (which should be a hardened child, so
     * that no extended public key leads to it). The first 48 bytes of
     * HMAC-SHA512(key=SHRINCS_DERIVATION_TAG, data=the 32-byte private key) are the seed of
     * shrincs_keygen, with the tree shrincs::DEFAULT_STRUCTURE.
     *
     * Returns a key that is not valid if child is not valid.
     */
    static ShrincsKey FromBIP32Child(const CKey& child);

    bool IsValid() const { return m_secret != nullptr; }

    //! The key must be valid.
    ShrincsPubKey GetPubKey() const;

    /**
     * Sign a signature hash as OP_CHECKSHRINCS verifies it (empty context string): with one-time
     * key `index`, or with the stateless path (deterministic variant) if there is no index or it
     * is past the last one-time key. sig gets the signature, without a hash type.
     *
     * Nothing here prevents the reuse of a one-time key. The caller must have recorded durably
     * that `index` is used before it calls this. Returns false, and leaves sig as it is, if the
     * key is not valid.
     *
     * Hazard: any index is accepted. Two calls with one index and two messages give away the coins
     * of the key. Pass an index only as a ShrincsStateKeeper::Reserve() gave it for this key and
     * this message (as MutableTransactionSignatureCreator::CreateShrincsSig does), and nothing
     * (the stateless path) otherwise.
     */
    [[nodiscard]] bool SignWithIndex(const uint256& sighash, std::optional<uint64_t> index, std::vector<unsigned char>& sig) const;

private:
    using Secret = std::array<uint8_t, shrincs::SECRET_KEY_SIZE>;
    //! sk_seed || sk_prf || pk_seed || sl_root || structure || sf_root, or nullptr.
    secure_unique_ptr<Secret> m_secret;
};

#endif // BITCOIN_SHRINCSKEY_H
