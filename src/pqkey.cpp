// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqkey.h>

#include <crypto/hmac_sha512.h>
#include <key.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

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

MLDSAKey& MLDSAKey::operator=(const MLDSAKey& other)
{
    if (this == &other) return *this;
    if (other.m_seed) {
        if (!m_seed) m_seed = make_secure_unique<Seed>();
        *m_seed = *other.m_seed;
    } else {
        m_seed.reset();
    }
    m_pubkey = other.m_pubkey;
    return *this;
}

MLDSAKey MLDSAKey::FromBIP32Child(const CKey& child)
{
    MLDSAKey key;
    if (!child.IsValid()) return key;

    const auto digest{make_secure_unique<std::array<uint8_t, CHMAC_SHA512::OUTPUT_SIZE>>()};
    static_assert(CHMAC_SHA512::OUTPUT_SIZE >= mldsa::SEED_SIZE);
    CHMAC_SHA512 hmac{UCharCast(MLDSA_DERIVATION_TAG.data()), MLDSA_DERIVATION_TAG.size()};
    hmac.Write(UCharCast(child.data()), child.size()).Finalize(digest->data());
    // The hasher keeps the end of its input, which is the private key, in its buffer.
    memory_cleanse(&hmac, sizeof(hmac));

    key.m_seed = make_secure_unique<Seed>();
    std::copy_n(digest->begin(), mldsa::SEED_SIZE, key.m_seed->begin());
    const auto sk{make_secure_unique<std::array<uint8_t, mldsa::SECRET_KEY_SIZE>>()};
    std::array<uint8_t, mldsa::PUBLIC_KEY_SIZE> pubkey;
    mldsa::KeyGenInternal(*key.m_seed, *sk, pubkey);
    key.m_pubkey = MLDSAPubKey{pubkey};
    return key;
}

const MLDSAPubKey& MLDSAKey::GetPubKey() const
{
    assert(IsValid());
    return m_pubkey;
}

bool MLDSAKey::Sign(const uint256& sighash, std::vector<unsigned char>& sig) const
{
    if (!IsValid()) return false;
    // The secret key is made again from the seed, in locked memory that is wiped when freed.
    const auto sk{make_secure_unique<std::array<uint8_t, mldsa::SECRET_KEY_SIZE>>()};
    std::array<uint8_t, mldsa::PUBLIC_KEY_SIZE> pubkey;
    mldsa::KeyGenInternal(*m_seed, *sk, pubkey);
    std::vector<unsigned char> signature(mldsa::SIGNATURE_SIZE);
    if (!mldsa::Sign(sighash, *sk, /*ctx=*/{}, /*rnd=*/{}, std::span<uint8_t, mldsa::SIGNATURE_SIZE>{signature})) return false;
    sig = std::move(signature);
    return true;
}
