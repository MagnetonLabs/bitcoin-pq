// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqkey.h>

#include <crypto/hmac_sha512.h>
#include <key.h>
#include <random.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>

SLHDSAKey& SLHDSAKey::operator=(const SLHDSAKey& other)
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

SLHDSAKey SLHDSAKey::FromBIP32Child(const CKey& child)
{
    SLHDSAKey key;
    if (!child.IsValid()) return key;

    // The seeds are secret, like the key they come from: keep them in locked memory too.
    const auto seeds{make_secure_unique<std::array<uint8_t, CHMAC_SHA512::OUTPUT_SIZE>>()};
    static_assert(CHMAC_SHA512::OUTPUT_SIZE >= 3 * slhdsa::N);
    CHMAC_SHA512 hmac{UCharCast(SLHDSA_DERIVATION_TAG.data()), SLHDSA_DERIVATION_TAG.size()};
    hmac.Write(UCharCast(child.data()), child.size()).Finalize(seeds->data());
    // The hasher keeps the end of its input, which is the private key, in its buffer.
    memory_cleanse(&hmac, sizeof(hmac));

    const std::span<const uint8_t, CHMAC_SHA512::OUTPUT_SIZE> all{*seeds};
    key.m_secret = make_secure_unique<Secret>();
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pubkey;
    slhdsa::KeyGenInternal(all.subspan<0, slhdsa::N>(), all.subspan<slhdsa::N, slhdsa::N>(), all.subspan<2 * slhdsa::N, slhdsa::N>(), *key.m_secret, pubkey);
    return key;
}

SLHDSAPubKey SLHDSAKey::GetPubKey() const
{
    assert(IsValid());
    return SLHDSAPubKey{std::span<const uint8_t, slhdsa::SECRET_KEY_SIZE>{*m_secret}.last<slhdsa::PUBLIC_KEY_SIZE>()};
}

bool SLHDSAKey::Sign(const uint256& sighash, std::vector<unsigned char>& sig) const
{
    if (!IsValid()) return false;
    sig.resize(slhdsa::SIGNATURE_SIZE);
    return slhdsa::Sign(sighash, *m_secret, /*ctx=*/{}, /*addrnd=*/{}, std::span<uint8_t, slhdsa::SIGNATURE_SIZE>{sig});
}

FNDSAKey& FNDSAKey::operator=(const FNDSAKey& other)
{
    if (this == &other) return *this;
    if (other.m_secret) {
        if (!m_secret) m_secret = make_secure_unique<Secret>();
        *m_secret = *other.m_secret;
    } else {
        m_secret.reset();
    }
    m_pubkey = other.m_pubkey;
    return *this;
}

FNDSAKey FNDSAKey::FromBIP32Child(const CKey& child)
{
    FNDSAKey key;
    if (!child.IsValid()) return key;

    const auto digest{make_secure_unique<std::array<uint8_t, CHMAC_SHA512::OUTPUT_SIZE>>()};
    static_assert(CHMAC_SHA512::OUTPUT_SIZE >= fndsa::KEYGEN_SEED_SIZE);
    CHMAC_SHA512 hmac{UCharCast(FNDSA_DERIVATION_TAG.data()), FNDSA_DERIVATION_TAG.size()};
    hmac.Write(UCharCast(child.data()), child.size()).Finalize(digest->data());
    // The hasher keeps the end of its input, which is the private key, in its buffer.
    memory_cleanse(&hmac, sizeof(hmac));

    key.m_secret = make_secure_unique<Secret>();
    std::array<uint8_t, fndsa::PUBLIC_KEY_SIZE> pubkey;
    fndsa::KeyGen(std::span<const uint8_t, CHMAC_SHA512::OUTPUT_SIZE>{*digest}.first<fndsa::KEYGEN_SEED_SIZE>(), *key.m_secret, pubkey);
    key.m_pubkey = FNDSAPubKey{pubkey};
    return key;
}

const FNDSAPubKey& FNDSAKey::GetPubKey() const
{
    assert(IsValid());
    return m_pubkey;
}

bool FNDSAKey::Sign(const uint256& sighash, std::vector<unsigned char>& sig) const
{
    if (!IsValid()) return false;
    const auto randomness{make_secure_unique<std::array<uint8_t, fndsa::NONCE_SIZE + fndsa::SIGN_SEED_SIZE>>()};
    // GetStrongRandBytes gives at most 32 bytes per call.
    for (size_t pos{0}; pos < randomness->size(); pos += 32) {
        GetStrongRandBytes(std::span{*randomness}.subspan(pos, std::min<size_t>(32, randomness->size() - pos)));
    }
    const std::span<const uint8_t, fndsa::NONCE_SIZE + fndsa::SIGN_SEED_SIZE> all{*randomness};
    return SignWithRandomness(sighash, all.first<fndsa::NONCE_SIZE>(), all.last<fndsa::SIGN_SEED_SIZE>(), sig);
}

bool FNDSAKey::SignWithRandomness(const uint256& sighash, std::span<const uint8_t, fndsa::NONCE_SIZE> nonce,
                                  std::span<const uint8_t, fndsa::SIGN_SEED_SIZE> seed, std::vector<unsigned char>& sig) const
{
    if (!IsValid()) return false;
    std::vector<unsigned char> signature(fndsa::SIGNATURE_SIZE);
    if (!fndsa::Sign(*m_secret, sighash, nonce, seed, std::span<uint8_t, fndsa::SIGNATURE_SIZE>{signature})) return false;
    sig = std::move(signature);
    return true;
}
