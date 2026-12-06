// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <shrincskey.h>

#include <crypto/hmac_sha512.h>
#include <key.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <cassert>

ShrincsKey& ShrincsKey::operator=(const ShrincsKey& other)
{
    if (this == &other) return *this;
    if (other.m_secret) {
        if (!m_secret) m_secret = make_secure_unique<Secret>();
        *m_secret = *other.m_secret;
    } else {
        m_secret.reset();
    }
    return *this;
}

ShrincsKey ShrincsKey::FromBIP32Child(const CKey& child)
{
    ShrincsKey key;
    if (!child.IsValid()) return key;

    // The seed is secret, like the key it comes from: keep it in locked memory too.
    const auto hmac_out{make_secure_unique<std::array<uint8_t, CHMAC_SHA512::OUTPUT_SIZE>>()};
    static_assert(CHMAC_SHA512::OUTPUT_SIZE >= shrincs::SEED_SIZE);
    CHMAC_SHA512 hmac{UCharCast(SHRINCS_DERIVATION_TAG.data()), SHRINCS_DERIVATION_TAG.size()};
    hmac.Write(UCharCast(child.data()), child.size()).Finalize(hmac_out->data());
    // The hasher keeps the end of its input, which is the private key, in its buffer.
    memory_cleanse(&hmac, sizeof(hmac));

    const std::span<const uint8_t, CHMAC_SHA512::OUTPUT_SIZE> all{*hmac_out};
    key.m_secret = make_secure_unique<Secret>();
    std::array<uint8_t, shrincs::PUBLIC_KEY_SIZE> pubkey;
    if (!shrincs::KeyGen(all.first<shrincs::SEED_SIZE>(), shrincs::DEFAULT_STRUCTURE, *key.m_secret, pubkey)) key.m_secret.reset();
    return key;
}

ShrincsPubKey ShrincsKey::GetPubKey() const
{
    assert(IsValid());
    // The secret key ends in pk_seed || sl_root || structure || sf_root.
    const std::span<const uint8_t, shrincs::SECRET_KEY_SIZE> secret{*m_secret};
    std::array<uint8_t, shrincs::PUBLIC_KEY_SIZE> bytes;
    std::ranges::copy(secret.subspan<2 * shrincs::N, 2 * shrincs::N>(), bytes.begin());
    std::ranges::copy(secret.last<shrincs::N>(), bytes.begin() + 2 * shrincs::N);
    return ShrincsPubKey{bytes};
}

bool ShrincsKey::SignWithIndex(const uint256& sighash, std::optional<uint64_t> index, std::vector<unsigned char>& sig) const
{
    if (!IsValid()) return false;
    if (index && *index >= SHRINCS_ONE_TIME_KEYS) index.reset();
    std::vector<unsigned char> signature;
    if (!shrincs::SignWithCounter(sighash, *m_secret, /*ctx=*/{}, index, /*addrnd=*/{}, signature)) return false;
    sig = std::move(signature);
    return true;
}

std::optional<uint64_t> ShrincsOneTimeIndex(std::span<const uint8_t> sig)
{
    if (sig.empty() || sig[0] == shrincs::STATELESS_INDICATOR) return std::nullopt;
    const size_t size{shrincs::SignatureSizeFor(sig[0])};
    // A hash type byte may follow the signature.
    if (sig.size() != size && sig.size() != size + 1) return std::nullopt;
    const unsigned depth{shrincs::FXMSS_HEIGHT - sig[0]};
    const size_t index_size{(std::min(depth, 64U) + 7) / 8};
    uint64_t leaf_index{0};
    for (const uint8_t byte : sig.subspan(1 + shrincs::N, index_size)) leaf_index = (leaf_index << 8) | byte;
    // The wallet's tree has the leaf at index 1 on each level 1 to 255 for one-time keys 0 to 254,
    // and the leaf at index 0 on level 255 for one-time key 255.
    if (leaf_index == 1) return depth - 1;
    if (leaf_index == 0 && depth == shrincs::FXMSS_HEIGHT) return shrincs::FXMSS_HEIGHT;
    return std::nullopt;
}
