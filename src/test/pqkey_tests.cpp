// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqkey.h>

#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <key.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <numeric>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {
//! The private key of a BIP 32 child, as the wallet passes it.
CKey Child(std::string_view hex)
{
    const auto bytes{ParseHex(hex)};
    CKey key;
    key.Set(bytes.begin(), bytes.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

const std::string ONES{"0101010101010101010101010101010101010101010101010101010101010101"};
//! The largest valid secp256k1 private key.
const std::string LARGEST{"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"};
//! SHA256("pqkey/3").
const std::string HASHED{"2b483c8355cdc225f3672038c93a23f0d4638ef7f1d9175e25f3d335443c132c"};

uint256 CountingHash()
{
    uint256 hash;
    std::iota(hash.begin(), hash.end(), 0);
    return hash;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqkey_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(derivation_vectors)
{
    // Public keys computed by derive_from_bip32_child in test/functional/test_framework/slhdsa.py.
    const std::vector<std::pair<std::string, std::string>> vectors{
        {ONES, "c2c2241235f7a5539bbb85b9ef97ca72609212f0978cfa0538f8632a2b8ae261"},
        {LARGEST, "906b9928fc6abe73bf21961f80985bfedfcbf4f0612465040c7e4ee71c9e0a1c"},
        {HASHED, "116db5f3755126ea2bb528e75d96195a72cb3a47c7b5e51aba02936255072033"},
    };
    for (const auto& [secret, pubkey] : vectors) {
        const SLHDSAKey key{SLHDSAKey::FromBIP32Child(Child(secret))};
        BOOST_REQUIRE(key.IsValid());
        BOOST_CHECK_EQUAL(HexStr(key.GetPubKey().Bytes()), pubkey);
    }
    BOOST_CHECK_EQUAL(SLHDSA_DERIVATION_TAG, "bitcoin-pq SLH-DSA-SHA2-128s");
}

BOOST_AUTO_TEST_CASE(sign_and_verify)
{
    const SLHDSAKey key{SLHDSAKey::FromBIP32Child(Child(ONES))};
    const SLHDSAPubKey pubkey{key.GetPubKey()};
    const uint256 sighash{CountingHash()};

    std::vector<unsigned char> sig;
    BOOST_REQUIRE(key.Sign(sighash, sig));
    BOOST_CHECK_EQUAL(sig.size(), slhdsa::SIGNATURE_SIZE);
    // What consensus checks: FIPS 205 slh_verify with an empty context string.
    BOOST_CHECK(slhdsa::Verify(sighash, sig, pubkey.Bytes()));
    BOOST_CHECK(!slhdsa::Verify(uint256::ONE, sig, pubkey.Bytes()));
    BOOST_CHECK(!slhdsa::Verify(sighash, sig, SLHDSAKey::FromBIP32Child(Child(HASHED)).GetPubKey().Bytes()));

    // The deterministic variant: the signature that the Python implementation makes for the same
    // key and message (its SHA-256, and its first bytes).
    uint256 digest;
    CSHA256().Write(sig.data(), sig.size()).Finalize(digest.begin());
    BOOST_CHECK_EQUAL(HexStr(digest), "a708f184bc2f8dabbc52e019f6037fa88679e75943bfcf96b9a9078b59e87037");
    BOOST_CHECK_EQUAL(HexStr(std::span{sig}.first(16)), "42a41534b16b07453f1b4acca4f49a8d");

    // Signing replaces what the vector held.
    std::vector<unsigned char> again(3, 0x55);
    BOOST_REQUIRE(key.Sign(sighash, again));
    BOOST_CHECK(again == sig);
}

BOOST_AUTO_TEST_CASE(children_differ)
{
    std::set<SLHDSAPubKey> pubkeys;
    for (const auto& secret : {ONES, LARGEST, HASHED}) {
        const CKey child{Child(secret)};
        const SLHDSAPubKey pubkey{SLHDSAKey::FromBIP32Child(child).GetPubKey()};
        // Deriving twice gives the same key.
        BOOST_CHECK(pubkey == SLHDSAKey::FromBIP32Child(child).GetPubKey());
        // The secp256k1 public key of the child is not part of the SLH-DSA public key.
        BOOST_CHECK(HexStr(pubkey.Bytes()) != HexStr(XOnlyPubKey{child.GetPubKey()}));
        pubkeys.insert(pubkey);
    }
    BOOST_CHECK_EQUAL(pubkeys.size(), 3U);
}

BOOST_AUTO_TEST_CASE(invalid_keys)
{
    const SLHDSAKey none;
    BOOST_CHECK(!none.IsValid());
    std::vector<unsigned char> sig(5, 0x55);
    BOOST_CHECK(!none.Sign(CountingHash(), sig));
    BOOST_CHECK(sig == std::vector<unsigned char>(5, 0x55));

    // A child key that is not valid gives no key.
    BOOST_CHECK(!SLHDSAKey::FromBIP32Child(CKey{}).IsValid());

    // A copy signs as the original does, and outlives it.
    std::vector<unsigned char> expected, got;
    SLHDSAKey copy;
    {
        const SLHDSAKey key{SLHDSAKey::FromBIP32Child(Child(HASHED))};
        BOOST_REQUIRE(key.Sign(CountingHash(), expected));
        copy = key;
    }
    BOOST_REQUIRE(copy.IsValid());
    BOOST_REQUIRE(copy.Sign(CountingHash(), got));
    BOOST_CHECK(got == expected);
}

BOOST_AUTO_TEST_CASE(pubkey_bytes_order_and_serialization)
{
    std::array<uint8_t, 32> low{}, high{};
    low[31] = 1;
    high[0] = 1;
    const SLHDSAPubKey a{low}, b{high};
    BOOST_CHECK(a < b);
    BOOST_CHECK(a != b);
    BOOST_CHECK(a == SLHDSAPubKey{low});
    BOOST_CHECK_EQUAL(a.Bytes().size(), slhdsa::PUBLIC_KEY_SIZE);
    BOOST_CHECK(std::ranges::equal(b.Bytes(), high));
    const std::array<uint8_t, 32> zero{};
    BOOST_CHECK(SLHDSAPubKey{} == SLHDSAPubKey{zero});

    // 32 bytes, without a length.
    DataStream stream;
    stream << b;
    BOOST_CHECK_EQUAL(stream.size(), 32U);
    BOOST_CHECK_EQUAL(HexStr(stream), HexStr(high));
    SLHDSAPubKey read;
    stream >> read;
    BOOST_CHECK(read == b);
    BOOST_CHECK(stream.empty());
    // A short stream is an error.
    DataStream truncated{std::span{high}.first(31)};
    BOOST_CHECK_THROW(truncated >> read, std::ios_base::failure);
}

//! SHA-256 of an ML-DSA public key, in hex: the vectors below name a key of 1,312 bytes by it.
std::string MLDSAKeyDigest(const MLDSAPubKey& pubkey)
{
    uint256 digest;
    CSHA256().Write(pubkey.Bytes().data(), pubkey.Bytes().size()).Finalize(digest.begin());
    return HexStr(digest);
}

BOOST_AUTO_TEST_CASE(mldsa_derivation_vectors)
{
    // Computed by derive_from_bip32_child in test/functional/test_framework/mldsa.py: the SHA-256
    // of the 1,312-byte public key, and its first 16 bytes.
    const std::vector<std::tuple<std::string, std::string, std::string>> vectors{
        {ONES, "a6e9d9a03bd5a0936f5b18163b01e8adbf47f02f9cae4f92d369e8b65fc52ee7", "c304f6f3f0ff110eecc7448765aa1b58"},
        {LARGEST, "1463238e3f12de933ce65e2f17cb4b028695cd3f9615e3c85d5df739182410d8", "3d0f1f44e5aaa7855e647722b5f0a9e8"},
        {HASHED, "c9393b70bebcb1e0abf479b773e9d324179b941df02b02498271d04dfd6a0a4e", "acc32c012672e644bc2c06425bbe8a2d"},
    };
    for (const auto& [secret, digest, first] : vectors) {
        const MLDSAKey key{MLDSAKey::FromBIP32Child(Child(secret))};
        BOOST_REQUIRE(key.IsValid());
        const MLDSAPubKey pubkey{key.GetPubKey()};
        BOOST_CHECK_EQUAL(pubkey.Bytes().size(), mldsa::PUBLIC_KEY_SIZE);
        BOOST_CHECK_EQUAL(MLDSAKeyDigest(pubkey), digest);
        BOOST_CHECK_EQUAL(HexStr(pubkey.Bytes().first(16)), first);
    }
    BOOST_CHECK_EQUAL(MLDSA_DERIVATION_TAG, "bitcoin-pq ML-DSA-44");
    // The seed of the first vector, HMAC-SHA512(tag, 01 x 32)[0:32]: key generation from it gives
    // the same public key.
    const auto seed{ParseHex("f2629e5cce8396e92fcc80ec6f259c543edbf7c7dc767193403a45690954cb64")};
    std::array<uint8_t, mldsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, mldsa::PUBLIC_KEY_SIZE> pk;
    mldsa::KeyGenInternal(std::span<const uint8_t, mldsa::SEED_SIZE>{seed}, sk, pk);
    BOOST_CHECK(std::ranges::equal(pk, MLDSAKey::FromBIP32Child(Child(ONES)).GetPubKey().Bytes()));
}

BOOST_AUTO_TEST_CASE(mldsa_sign_and_verify)
{
    const MLDSAKey key{MLDSAKey::FromBIP32Child(Child(ONES))};
    const MLDSAPubKey pubkey{key.GetPubKey()};
    const uint256 sighash{CountingHash()};

    std::vector<unsigned char> sig;
    BOOST_REQUIRE(key.Sign(sighash, sig));
    BOOST_CHECK_EQUAL(sig.size(), mldsa::SIGNATURE_SIZE);
    // What consensus checks: FIPS 204 ML-DSA.Verify with an empty context string.
    BOOST_CHECK(mldsa::Verify(sighash, sig, pubkey.Bytes()));
    BOOST_CHECK(!mldsa::Verify(uint256::ONE, sig, pubkey.Bytes()));
    BOOST_CHECK(!mldsa::Verify(sighash, sig, MLDSAKey::FromBIP32Child(Child(HASHED)).GetPubKey().Bytes()));

    // The deterministic variant: the signature that the Python implementation makes for the same
    // key and message (its SHA-256, and its first bytes).
    uint256 digest;
    CSHA256().Write(sig.data(), sig.size()).Finalize(digest.begin());
    BOOST_CHECK_EQUAL(HexStr(digest), "9bdb177c637d4d0a3175314ada69d4d32a18f6ddb06d171b3340c3bf4b34a3a5");
    BOOST_CHECK_EQUAL(HexStr(std::span{sig}.first(16)), "806d734660498d46efa7a2b2f8546a3b");

    // Signing replaces what the vector held.
    std::vector<unsigned char> again(3, 0x55);
    BOOST_REQUIRE(key.Sign(sighash, again));
    BOOST_CHECK(again == sig);
}

BOOST_AUTO_TEST_CASE(mldsa_children_differ)
{
    std::set<MLDSAPubKey> pubkeys;
    for (const auto& secret : {ONES, LARGEST, HASHED}) {
        const CKey child{Child(secret)};
        const MLDSAPubKey pubkey{MLDSAKey::FromBIP32Child(child).GetPubKey()};
        BOOST_CHECK(pubkey == MLDSAKey::FromBIP32Child(child).GetPubKey());
        // Not the SLH-DSA key of the same child.
        BOOST_CHECK(!std::ranges::equal(pubkey.Bytes().first(SLHDSAPubKey::SIZE), SLHDSAKey::FromBIP32Child(child).GetPubKey().Bytes()));
        pubkeys.insert(pubkey);
    }
    BOOST_CHECK_EQUAL(pubkeys.size(), 3U);
}

BOOST_AUTO_TEST_CASE(mldsa_invalid_keys)
{
    const MLDSAKey none;
    BOOST_CHECK(!none.IsValid());
    std::vector<unsigned char> sig(5, 0x55);
    BOOST_CHECK(!none.Sign(CountingHash(), sig));
    BOOST_CHECK(sig == std::vector<unsigned char>(5, 0x55));

    BOOST_CHECK(!MLDSAKey::FromBIP32Child(CKey{}).IsValid());

    // A copy signs as the original does, and outlives it.
    std::vector<unsigned char> expected, got;
    MLDSAKey copy;
    {
        const MLDSAKey key{MLDSAKey::FromBIP32Child(Child(HASHED))};
        BOOST_REQUIRE(key.Sign(CountingHash(), expected));
        copy = key;
    }
    BOOST_REQUIRE(copy.IsValid());
    BOOST_CHECK(copy.GetPubKey() == MLDSAKey::FromBIP32Child(Child(HASHED)).GetPubKey());
    BOOST_REQUIRE(copy.Sign(CountingHash(), got));
    BOOST_CHECK(got == expected);
}

BOOST_AUTO_TEST_CASE(mldsa_pubkey_serialization)
{
    std::array<uint8_t, MLDSAPubKey::SIZE> low{}, high{};
    low[MLDSAPubKey::SIZE - 1] = 1;
    high[0] = 1;
    const MLDSAPubKey a{low}, b{high};
    BOOST_CHECK(a < b);
    BOOST_CHECK(a != b);
    const std::array<uint8_t, MLDSAPubKey::SIZE> zero{};
    BOOST_CHECK(MLDSAPubKey{} == MLDSAPubKey{zero});

    // 1,312 bytes, without a length.
    DataStream stream;
    stream << b;
    BOOST_CHECK_EQUAL(stream.size(), MLDSAPubKey::SIZE);
    MLDSAPubKey read;
    stream >> read;
    BOOST_CHECK(read == b);
    BOOST_CHECK(stream.empty());
    DataStream truncated{std::span{high}.first(MLDSAPubKey::SIZE - 1)};
    BOOST_CHECK_THROW(truncated >> read, std::ios_base::failure);
}

BOOST_AUTO_TEST_SUITE_END()
