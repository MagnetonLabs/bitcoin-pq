// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqkey.h>

#include <crypto/fndsa.h>
#include <crypto/fndsa_sign.h>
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

//! SHA-256 of a Falcon-512 public key, in hex: the vectors below name a key of 897 bytes by it.
std::string FNDSAKeyDigest(const FNDSAPubKey& pubkey)
{
    uint256 digest;
    CSHA256().Write(pubkey.Bytes().data(), pubkey.Bytes().size()).Finalize(digest.begin());
    return HexStr(digest);
}

BOOST_AUTO_TEST_CASE(fndsa_derivation_vectors)
{
    // The SHA-256 of the 897-byte public key, and its first 16 bytes. Computed outside this
    // repository: the seed with Python's hmac (HMAC-SHA512 with the tag, first 48 bytes), the key
    // by crypto_sign_keypair of the untouched round 3 reference implementation (falcon512int)
    // given that seed as its 48 random bytes.
    const std::vector<std::tuple<std::string, std::string, std::string>> vectors{
        {ONES, "472d876202754ef0fc4e2d200e13510193500830973e743f9903d06996cc2843", "0940080be8c9df9f6505d3a17d98eb97"},
        {LARGEST, "7ed2a638cc8c9816bc06af31ab2a9693978c900c1ed2229036fc5f0bd22b8cea", "09b359b43030ce7129c4f4329f1f4461"},
        {HASHED, "742df626d6be3d925b99434adc472216b4d12c93983e13b7f1af0a9dac34a81e", "096582f6d7d12aa7af61ef9a4281564e"},
    };
    for (const auto& [secret, digest, first] : vectors) {
        const FNDSAKey key{FNDSAKey::FromBIP32Child(Child(secret))};
        BOOST_REQUIRE(key.IsValid());
        const FNDSAPubKey pubkey{key.GetPubKey()};
        BOOST_CHECK_EQUAL(pubkey.Bytes().size(), fndsa::PUBLIC_KEY_SIZE);
        BOOST_CHECK_EQUAL(FNDSAKeyDigest(pubkey), digest);
        BOOST_CHECK_EQUAL(HexStr(pubkey.Bytes().first(16)), first);
    }
    BOOST_CHECK_EQUAL(FNDSA_DERIVATION_TAG, "bitcoin-pq Falcon-512");
    // The seed of the first vector, HMAC-SHA512(tag, 01 x 32)[0:48]: key generation from it gives
    // the same public key.
    const auto seed{ParseHex("b86636c1ccb7312625fe868e329b822f32239ad42ca9c57c853d0505d5c3b9b695f260db3c7f88681a0b1c8da2a86a5d")};
    std::array<uint8_t, fndsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, fndsa::PUBLIC_KEY_SIZE> pk;
    fndsa::KeyGen(std::span<const uint8_t, fndsa::KEYGEN_SEED_SIZE>{seed}, sk, pk);
    BOOST_CHECK(std::ranges::equal(pk, FNDSAKey::FromBIP32Child(Child(ONES)).GetPubKey().Bytes()));
}

BOOST_AUTO_TEST_CASE(fndsa_sign_and_verify)
{
    const FNDSAKey key{FNDSAKey::FromBIP32Child(Child(ONES))};
    const FNDSAPubKey pubkey{key.GetPubKey()};
    const uint256 sighash{CountingHash()};

    std::vector<unsigned char> sig;
    BOOST_REQUIRE(key.Sign(sighash, sig));
    BOOST_CHECK_EQUAL(sig.size(), fndsa::SIGNATURE_SIZE);
    // What consensus checks.
    BOOST_CHECK(fndsa::Verify(sighash, sig, pubkey.Bytes()));
    BOOST_CHECK(!fndsa::Verify(uint256::ONE, sig, pubkey.Bytes()));
    BOOST_CHECK(!fndsa::Verify(sighash, sig, FNDSAKey::FromBIP32Child(Child(HASHED)).GetPubKey().Bytes()));

    // The nonce and the sampler seed are drawn for each signature: a second signature of the same
    // hash differs (in its nonce at least), and verifies too.
    std::vector<unsigned char> again(3, 0x55);
    BOOST_REQUIRE(key.Sign(sighash, again));
    BOOST_CHECK(again != sig);
    BOOST_CHECK(!std::ranges::equal(std::span{again}.subspan(1, fndsa::NONCE_SIZE), std::span{sig}.subspan(1, fndsa::NONCE_SIZE)));
    BOOST_CHECK(fndsa::Verify(sighash, again, pubkey.Bytes()));

    // With a given nonce (40 x 0x11) and sampler seed (48 x 0x22), the signature that
    // falcon_sign_dyn_finish of the untouched reference implementation (Extra/c, padded format,
    // both with emulated and with native floating point) makes for the same key and message: its
    // SHA-256, and its first bytes after the nonce.
    const std::array<uint8_t, fndsa::NONCE_SIZE> nonce{[] { std::array<uint8_t, fndsa::NONCE_SIZE> a; a.fill(0x11); return a; }()};
    const std::array<uint8_t, fndsa::SIGN_SEED_SIZE> seed{[] { std::array<uint8_t, fndsa::SIGN_SEED_SIZE> a; a.fill(0x22); return a; }()};
    std::vector<unsigned char> fixed;
    BOOST_REQUIRE(key.SignWithRandomness(sighash, nonce, seed, fixed));
    uint256 digest;
    CSHA256().Write(fixed.data(), fixed.size()).Finalize(digest.begin());
    BOOST_CHECK_EQUAL(HexStr(digest), "e8db588d1e46e403e8e2a27275343d3456143cd9c9db943ecafba29b18fbbe41");
    BOOST_CHECK_EQUAL(HexStr(std::span{fixed}.subspan(1 + fndsa::NONCE_SIZE, 16)), "a3abc0daad1528ba9648269fb3a2581d");
}

BOOST_AUTO_TEST_CASE(fndsa_children_differ)
{
    std::set<FNDSAPubKey> pubkeys;
    for (const auto& secret : {ONES, LARGEST, HASHED}) {
        const CKey child{Child(secret)};
        const FNDSAPubKey pubkey{FNDSAKey::FromBIP32Child(child).GetPubKey()};
        BOOST_CHECK(pubkey == FNDSAKey::FromBIP32Child(child).GetPubKey());
        // Not the SLH-DSA key of the same child.
        BOOST_CHECK(!std::ranges::equal(pubkey.Bytes().first(SLHDSAPubKey::SIZE), SLHDSAKey::FromBIP32Child(child).GetPubKey().Bytes()));
        pubkeys.insert(pubkey);
    }
    BOOST_CHECK_EQUAL(pubkeys.size(), 3U);
}

BOOST_AUTO_TEST_CASE(fndsa_invalid_keys)
{
    const FNDSAKey none;
    BOOST_CHECK(!none.IsValid());
    std::vector<unsigned char> sig(5, 0x55);
    BOOST_CHECK(!none.Sign(CountingHash(), sig));
    BOOST_CHECK(sig == std::vector<unsigned char>(5, 0x55));

    BOOST_CHECK(!FNDSAKey::FromBIP32Child(CKey{}).IsValid());

    // A copy signs as the original does, and outlives it.
    const std::array<uint8_t, fndsa::NONCE_SIZE> nonce{};
    const std::array<uint8_t, fndsa::SIGN_SEED_SIZE> seed{};
    std::vector<unsigned char> expected, got;
    FNDSAKey copy;
    {
        const FNDSAKey key{FNDSAKey::FromBIP32Child(Child(HASHED))};
        BOOST_REQUIRE(key.SignWithRandomness(CountingHash(), nonce, seed, expected));
        copy = key;
    }
    BOOST_REQUIRE(copy.IsValid());
    BOOST_CHECK(copy.GetPubKey() == FNDSAKey::FromBIP32Child(Child(HASHED)).GetPubKey());
    BOOST_REQUIRE(copy.SignWithRandomness(CountingHash(), nonce, seed, got));
    BOOST_CHECK(got == expected);
}

BOOST_AUTO_TEST_CASE(fndsa_pubkey_serialization)
{
    std::array<uint8_t, FNDSAPubKey::SIZE> low{}, high{};
    low[FNDSAPubKey::SIZE - 1] = 1;
    high[0] = 1;
    const FNDSAPubKey a{low}, b{high};
    BOOST_CHECK(a < b);
    BOOST_CHECK(a != b);
    const std::array<uint8_t, FNDSAPubKey::SIZE> zero{};
    BOOST_CHECK(FNDSAPubKey{} == FNDSAPubKey{zero});

    // 897 bytes, without a length.
    DataStream stream;
    stream << b;
    BOOST_CHECK_EQUAL(stream.size(), FNDSAPubKey::SIZE);
    FNDSAPubKey read;
    stream >> read;
    BOOST_CHECK(read == b);
    BOOST_CHECK(stream.empty());
    DataStream truncated{std::span{high}.first(FNDSAPubKey::SIZE - 1)};
    BOOST_CHECK_THROW(truncated >> read, std::ios_base::failure);
}

BOOST_AUTO_TEST_SUITE_END()
