// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <shrincskey.h>

#include <crypto/sha256.h>
#include <crypto/shrincs.h>
#include <key.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <numeric>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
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

std::string Sha256Hex(std::span<const unsigned char> data)
{
    uint256 digest;
    CSHA256().Write(data.data(), data.size()).Finalize(digest.begin());
    return HexStr(digest);
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincskey_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(derivation_vectors)
{
    // Public keys computed by derive_from_bip32_child in test/functional/test_framework/shrincs.py.
    const std::vector<std::pair<std::string, std::string>> vectors{
        {ONES, "f5c149344cdab852a3892586aca834ef18d4656e03aa48cfbb6fb513a731af2e526a0b44716781d7a43ab494d1f26495"},
        {LARGEST, "26a2cc1c7ba816c8c4787841019ef479234ce280e25f3317825283b468bef4180bdd7b2dab298980735d91bd98ed2169"},
        {HASHED, "cbc304bd7993281eed3cf92d900cb9720e8b936aa2c20dc50b1aaf875117810542f30d948aa02e4ba875f4e1aa2f233e"},
    };
    for (const auto& [secret, pubkey] : vectors) {
        const ShrincsKey key{ShrincsKey::FromBIP32Child(Child(secret))};
        BOOST_REQUIRE(key.IsValid());
        BOOST_CHECK_EQUAL(HexStr(key.GetPubKey().Bytes()), pubkey);
    }
    BOOST_CHECK_EQUAL(SHRINCS_DERIVATION_TAG, "bitcoin-pq SHRINCS");
}

BOOST_AUTO_TEST_CASE(sign_with_index)
{
    const ShrincsKey key{ShrincsKey::FromBIP32Child(Child(ONES))};
    BOOST_REQUIRE(key.IsValid());
    const ShrincsPubKey pubkey{key.GetPubKey()};
    const uint256 sighash{CountingHash()};

    // (one-time key, size, SHA-256 of the signature) as test/functional/test_framework/shrincs.py
    // signs the same message with the same key.
    const std::vector<std::tuple<std::optional<uint64_t>, size_t, std::string>> vectors{
        {0, 548, "ae5254a20dd399264f26bf41c3da456332f9c742b11c7cc9a58e45ef59c0447a"},
        {1, 564, "f5e6f8b0efc7008908bc5340792856a68b01699a3d8c2148c72d374d612880d7"},
        {254, 4619, "c55ef2b8098e0566394c0afbe5ca4b28d89eb9027de019348f213c5620e6dd68"},
        {255, 4619, "aa9b578f529cef7eb671c7b12a005fd85c120dc6d254388e6d0cf9c1bbb1d4a5"},
        {std::nullopt, 5777, "3192056321e71cdd479953b1d1e056b4962daa60743b275aa7e8350e9579566c"},
        // Past the last one-time key: the stateless path.
        {256, 5777, "3192056321e71cdd479953b1d1e056b4962daa60743b275aa7e8350e9579566c"},
        // Values other than 256, the old sentinel of the check of the index read back.
        {257, 5777, "3192056321e71cdd479953b1d1e056b4962daa60743b275aa7e8350e9579566c"},
        {std::numeric_limits<uint64_t>::max(), 5777, "3192056321e71cdd479953b1d1e056b4962daa60743b275aa7e8350e9579566c"},
    };
    for (const auto& [index, size, digest] : vectors) {
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.SignWithIndex(sighash, index, sig));
        BOOST_CHECK_EQUAL(sig.size(), size);
        BOOST_CHECK_EQUAL(ShrincsSignatureSize(index), size);
        BOOST_CHECK_EQUAL(Sha256Hex(sig), digest);
        // What consensus checks: shrincs_verify with an empty context string.
        BOOST_CHECK(shrincs::Verify(sighash, sig, pubkey.Bytes()));
        BOOST_CHECK(!shrincs::Verify(uint256::ONE, sig, pubkey.Bytes()));
        // The index read back from the signature, with and without a hash type byte: the
        // one-time key of a stateful signature, none for a stateless one.
        // An index past the last one-time key signs statelessly, as no index does.
        const uint64_t expected{index && *index < SHRINCS_ONE_TIME_KEYS ? *index : SHRINCS_ONE_TIME_KEYS};
        const bool stateful{expected < SHRINCS_ONE_TIME_KEYS};
        const std::optional<uint64_t> read{ShrincsOneTimeIndex(sig)};
        BOOST_CHECK_EQUAL(read.has_value(), stateful);
        BOOST_CHECK_EQUAL(read.value_or(SHRINCS_ONE_TIME_KEYS), expected);
        sig.push_back(0x01);
        const std::optional<uint64_t> read_with_hash_type{ShrincsOneTimeIndex(sig)};
        BOOST_CHECK_EQUAL(read_with_hash_type.has_value(), stateful);
        BOOST_CHECK_EQUAL(read_with_hash_type.value_or(SHRINCS_ONE_TIME_KEYS), expected);
    }
}

BOOST_AUTO_TEST_CASE(one_time_index_of_bytes)
{
    // Every one-time key of the tree, from its size and first bytes alone.
    for (uint64_t index{0}; index < SHRINCS_ONE_TIME_KEYS; ++index) {
        const unsigned depth{std::min<unsigned>(index + 1, shrincs::FXMSS_HEIGHT)};
        std::vector<unsigned char> sig(shrincs::StatefulSignatureSize(depth), 0);
        sig[0] = shrincs::FXMSS_HEIGHT - depth;
        // The index of the leaf in its level: 1 for the first 255 keys, 0 for the last.
        sig[1 + shrincs::N + (std::min(depth, 64U) + 7) / 8 - 1] = index < shrincs::FXMSS_HEIGHT ? 1 : 0;
        BOOST_CHECK(ShrincsOneTimeIndex(sig) == index);
    }
    // Not a signature of the wallet's tree: other leaf indexes, wrong sizes, nothing at all.
    std::vector<unsigned char> sig(shrincs::StatefulSignatureSize(3), 0);
    sig[0] = shrincs::FXMSS_HEIGHT - 3;
    BOOST_CHECK(!ShrincsOneTimeIndex(sig));
    sig[1 + shrincs::N] = 2;
    BOOST_CHECK(!ShrincsOneTimeIndex(sig));
    sig[1 + shrincs::N] = 1;
    BOOST_CHECK(ShrincsOneTimeIndex(sig) == 2U);
    sig.push_back(0);
    sig.push_back(0);
    BOOST_CHECK(!ShrincsOneTimeIndex(sig));
    BOOST_CHECK(!ShrincsOneTimeIndex({}));
    std::vector<unsigned char> stateless(shrincs::STATELESS_SIGNATURE_SIZE, 0);
    stateless[0] = shrincs::STATELESS_INDICATOR;
    BOOST_CHECK(!ShrincsOneTimeIndex(stateless));
}

BOOST_AUTO_TEST_CASE(children_differ_and_invalid_keys)
{
    std::set<ShrincsPubKey> pubkeys;
    for (const auto& secret : {ONES, LARGEST, HASHED}) {
        const CKey child{Child(secret)};
        const ShrincsPubKey pubkey{ShrincsKey::FromBIP32Child(child).GetPubKey()};
        BOOST_CHECK(pubkey == ShrincsKey::FromBIP32Child(child).GetPubKey());
        pubkeys.insert(pubkey);
    }
    BOOST_CHECK_EQUAL(pubkeys.size(), 3U);

    const ShrincsKey none;
    BOOST_CHECK(!none.IsValid());
    std::vector<unsigned char> sig(5, 0x55);
    BOOST_CHECK(!none.SignWithIndex(CountingHash(), 0, sig));
    BOOST_CHECK(sig == std::vector<unsigned char>(5, 0x55));
    BOOST_CHECK(!ShrincsKey::FromBIP32Child(CKey{}).IsValid());

    // A copy signs as the original does, and outlives it.
    std::vector<unsigned char> expected, got;
    ShrincsKey copy;
    {
        const ShrincsKey key{ShrincsKey::FromBIP32Child(Child(HASHED))};
        BOOST_REQUIRE(key.SignWithIndex(CountingHash(), 3, expected));
        copy = key;
    }
    BOOST_REQUIRE(copy.IsValid());
    BOOST_REQUIRE(copy.SignWithIndex(CountingHash(), 3, got));
    BOOST_CHECK(got == expected);

    // 48 bytes, without a length.
    DataStream stream;
    stream << *pubkeys.begin();
    BOOST_CHECK_EQUAL(stream.size(), ShrincsPubKey::SIZE);
    ShrincsPubKey read;
    stream >> read;
    BOOST_CHECK(read == *pubkeys.begin());
}

BOOST_AUTO_TEST_SUITE_END()
