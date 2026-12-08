// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/shrincs_draft_keygen.json.h>
#include <test/data/shrincs_draft_signatures.json.h>
#include <test/data/shrincs_reference_keygen.json.h>
#include <test/data/shrincs_reference_signatures.json.h>
#include <test/data/shrincs_reference_verify.json.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <crypto/shrincs.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <numeric>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

namespace {
using Bytes = std::vector<unsigned char>;
using Seed = std::array<uint8_t, shrincs::SEED_SIZE>;
using Structure = std::array<uint8_t, shrincs::STRUCTURE_SIZE>;
using SecretKey = std::array<uint8_t, shrincs::SECRET_KEY_SIZE>;
using PublicKey = std::array<uint8_t, shrincs::PUBLIC_KEY_SIZE>;

UniValue ReadVectors(std::string_view json)
{
    UniValue vectors;
    Assert(vectors.read(json));
    return vectors;
}

Bytes Hex(const UniValue& test, const std::string& key) { return ParseHex(test[key].get_str()); }

template <size_t SIZE>
std::array<uint8_t, SIZE> HexArray(const UniValue& test, const std::string& key)
{
    const Bytes bytes{Hex(test, key)};
    std::array<uint8_t, SIZE> ret{};
    BOOST_REQUIRE_EQUAL(bytes.size(), SIZE);
    std::copy(bytes.begin(), bytes.end(), ret.begin());
    return ret;
}

std::optional<uint64_t> Counter(const UniValue& test)
{
    if (test["state_ctr"].isNull()) return std::nullopt;
    return test["state_ctr"].getInt<uint64_t>();
}

//! The message that the tests without vectors sign: 32 bytes, as a transaction digest.
const Bytes MESSAGE(32, 0x6d);

struct TestKey {
    SecretKey sk;
    PublicKey pk;

    explicit TestKey(Structure structure, uint8_t tag = 1)
    {
        Seed seed;
        std::iota(seed.begin(), seed.end(), tag);
        BOOST_REQUIRE(shrincs::KeyGen(seed, structure, sk, pk));
    }
};

Bytes SignAt(const TestKey& key, std::optional<uint64_t> counter, std::span<const uint8_t> msg = MESSAGE)
{
    Bytes sig;
    BOOST_REQUIRE(shrincs::SignWithCounter(msg, key.sk, /*ctx=*/{}, counter, /*addrnd=*/{}, sig));
    return sig;
}

Bytes WithBitFlipped(Bytes bytes, size_t bit)
{
    bytes[bit / 8] ^= 1 << (bit % 8);
    return bytes;
}

/** The checks of the signature vectors of the draft and of the further ones made with its reference implementation. */
void CheckSignatureVectors(const UniValue& vectors)
{
    for (const auto& test : vectors.getValues()) {
        const auto sk{HexArray<shrincs::SECRET_KEY_SIZE>(test, "seckey")};
        const Bytes pk{Hex(test, "pubkey")}, msg{Hex(test, "message")}, ctx{Hex(test, "ctx")}, addrnd{Hex(test, "opt_rand")}, expected{Hex(test, "signature")};
        const std::string name{"counter " + test["state_ctr"].write() + ", size " + util::ToString(expected.size())};

        Bytes sig;
        BOOST_REQUIRE_MESSAGE(shrincs::SignWithCounter(msg, sk, ctx, Counter(test), addrnd, sig), name);
        BOOST_CHECK_MESSAGE(sig == expected, name);
        BOOST_CHECK_MESSAGE(shrincs::Verify(msg, expected, pk, ctx), name);
        BOOST_CHECK_MESSAGE(shrincs::IsSignatureSize(expected.size()), name);
        BOOST_CHECK_MESSAGE(shrincs::SignatureSizeFor(expected[0]) == expected.size(), name);
    }
}

/**
 * The 32 digits that a stateful signature signs, computed here from the draft rather than taken
 * from the implementation: the digest is H_msg_sf and the digits are the half bytes of H_grind.
 */
struct StatefulParts {
    uint8_t height;
    uint64_t index{0};
    size_t chains_offset;
    std::array<uint8_t, 32> digits;
    unsigned sum{0};

    StatefulParts(std::span<const uint8_t> sig, std::span<const uint8_t> pk, std::span<const uint8_t> msg)
    {
        height = sig[0];
        const unsigned depth{255U - height};
        const size_t index_size{(std::min(depth, 64U) + 7) / 8};
        for (size_t i{0}; i < index_size; ++i) index = (index << 8) | sig[17 + i];
        const size_t counter_offset{17 + index_size};
        chains_offset = counter_offset + 2;

        uint8_t leaf[9];
        leaf[0] = height;
        WriteBE64(leaf + 1, index);
        // bound message: 0 || len(ctx) || ctx || sl_root || message, with an empty context
        const uint8_t prefix[2]{0, 0};
        uint8_t inner[32], digest[32], grind[32];
        CSHA256().Write(sig.data() + 1, 16).Write(pk.data(), 16).Write(pk.data() + 32, 16).Write(leaf, 9).Write(prefix, 2).Write(pk.data() + 16, 16).Write(msg.data(), msg.size()).Finalize(inner);
        CSHA256().Write(sig.data() + 1, 16).Write(pk.data(), 16).Write(inner, 32).Write(leaf, 9).Finalize(digest);
        const uint8_t zeros[48]{};
        const uint8_t type{22};
        CSHA256().Write(pk.data(), 16).Write(zeros, 48).Write(leaf, 9).Write(&type, 1).Write(digest, 32).Write(zeros, 8).Write(sig.data() + counter_offset, 2).Finalize(grind);
        for (size_t i{0}; i < 16; ++i) {
            digits[2 * i] = grind[i] >> 4;
            digits[2 * i + 1] = grind[i] & 15;
        }
        for (const uint8_t digit : digits) sum += digit;
    }

    /** F: one step of chain `chain` of this one-time key, from position `step` to `step + 1`. */
    std::array<uint8_t, 16> ChainStep(std::span<const uint8_t> pk, unsigned chain, unsigned step, std::span<const uint8_t> value) const
    {
        uint8_t adrs[22]{};
        adrs[0] = height;
        WriteBE64(adrs + 1, index);
        adrs[9] = 16;
        WriteBE32(adrs + 14, chain);
        WriteBE32(adrs + 18, step);
        const uint8_t zeros[48]{};
        uint8_t full[32];
        CSHA256().Write(pk.data(), 16).Write(zeros, 48).Write(adrs, 22).Write(value.data(), 16).Finalize(full);
        std::array<uint8_t, 16> ret;
        std::copy(full, full + 16, ret.begin());
        return ret;
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincs_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(draft_keygen)
{
    // The key generation vectors of the draft (gen_test_vectors.py at commit 0dc3bf3).
    const UniValue vectors{ReadVectors(json_tests::shrincs_draft_keygen)};
    BOOST_CHECK_EQUAL(vectors.size(), 6U);
    for (const auto& test : vectors.getValues()) {
        SecretKey sk;
        PublicKey pk;
        BOOST_REQUIRE(shrincs::KeyGen(HexArray<shrincs::SEED_SIZE>(test, "seed"), HexArray<shrincs::STRUCTURE_SIZE>(test, "structure"), sk, pk));
        BOOST_CHECK_MESSAGE(HexStr(sk) == test["seckey"].get_str(), test["structure"].get_str());
        BOOST_CHECK_MESSAGE(HexStr(pk) == test["pubkey"].get_str(), test["structure"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(draft_signatures)
{
    // The signature vectors of the draft: two unbalanced, one balanced, one stateless.
    const UniValue vectors{ReadVectors(json_tests::shrincs_draft_signatures)};
    BOOST_CHECK_EQUAL(vectors.size(), 4U);
    CheckSignatureVectors(vectors);
}

BOOST_AUTO_TEST_CASE(reference_keygen)
{
    // Keys made with the reference implementation of the draft, including trees of depth 0.
    const UniValue vectors{ReadVectors(json_tests::shrincs_reference_keygen)};
    BOOST_CHECK_EQUAL(vectors.size(), 6U);
    for (const auto& test : vectors.getValues()) {
        SecretKey sk;
        PublicKey pk;
        BOOST_REQUIRE(shrincs::KeyGen(HexArray<shrincs::SEED_SIZE>(test, "seed"), HexArray<shrincs::STRUCTURE_SIZE>(test, "structure"), sk, pk));
        BOOST_CHECK_MESSAGE(HexStr(sk) == test["seckey"].get_str(), test["name"].get_str());
        BOOST_CHECK_MESSAGE(HexStr(pk) == test["pubkey"].get_str(), test["name"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(reference_signatures)
{
    // Signatures made with the reference implementation: the tree of depth 255 at its first, its
    // deepest and its last one-time key, indexes of 1 to 8 bytes, counters past the last key,
    // contexts, empty and long messages, and the hedged stateless variant.
    const UniValue vectors{ReadVectors(json_tests::shrincs_reference_signatures)};
    BOOST_CHECK_EQUAL(vectors.size(), 37U);
    CheckSignatureVectors(vectors);
}

BOOST_AUTO_TEST_CASE(reference_verify)
{
    // The verdicts of the reference implementation on valid signatures and on changed ones.
    const UniValue vectors{ReadVectors(json_tests::shrincs_reference_verify)};
    BOOST_CHECK_EQUAL(vectors.size(), 210U);
    size_t valid{0};
    for (const auto& test : vectors.getValues()) {
        BOOST_REQUIRE(test["exception"].isNull());
        const bool expected{test["valid"].get_bool()};
        valid += expected;
        BOOST_CHECK_MESSAGE(shrincs::Verify(Hex(test, "message"), Hex(test, "signature"), Hex(test, "pubkey"), Hex(test, "ctx")) == expected, test["what"].get_str());
    }
    BOOST_CHECK_EQUAL(valid, 7U);
}

BOOST_AUTO_TEST_CASE(sizes)
{
    BOOST_CHECK_EQUAL(shrincs::PUBLIC_KEY_SIZE, 48U);
    BOOST_CHECK_EQUAL(shrincs::SECRET_KEY_SIZE, 82U);
    BOOST_CHECK_EQUAL(shrincs::STATELESS_SIGNATURE_SIZE, 5777U);
    BOOST_CHECK_EQUAL(shrincs::StatefulSignatureSize(1), 548U);
    BOOST_CHECK_EQUAL(shrincs::StatefulSignatureSize(8), 660U);
    BOOST_CHECK_EQUAL(shrincs::StatefulSignatureSize(9), 677U);
    BOOST_CHECK_EQUAL(shrincs::StatefulSignatureSize(64), 1563U);
    BOOST_CHECK_EQUAL(shrincs::StatefulSignatureSize(65), 1579U);
    BOOST_CHECK_EQUAL(shrincs::StatefulSignatureSize(255), 4619U);

    // Exactly 256 sizes: one for each first byte.
    std::set<size_t> sizes;
    for (size_t size{0}; size <= 2 * shrincs::MAX_SIGNATURE_SIZE; ++size) {
        if (shrincs::IsSignatureSize(size)) sizes.insert(size);
    }
    BOOST_CHECK_EQUAL(sizes.size(), 256U);
    std::set<size_t> by_indicator;
    for (unsigned indicator{0}; indicator <= 255; ++indicator) by_indicator.insert(shrincs::SignatureSizeFor(indicator));
    BOOST_CHECK(sizes == by_indicator);
    BOOST_CHECK_EQUAL(*sizes.begin(), 548U);
    BOOST_CHECK_EQUAL(*sizes.rbegin(), 5777U);
    // A signature with one more byte (a hash type) never has the size of another signature.
    for (const size_t size : sizes) BOOST_CHECK(!sizes.contains(size + 1));
}

BOOST_AUTO_TEST_CASE(length_checks)
{
    const TestKey key{shrincs::DEFAULT_STRUCTURE};
    const Bytes pk{key.pk.begin(), key.pk.end()};
    const Bytes ctx_max(shrincs::MAX_CONTEXT_SIZE, 0x63), ctx_long(shrincs::MAX_CONTEXT_SIZE + 1, 0x63);

    // One-time keys at depth 1 (index of 1 byte), 9 (2 bytes) and 255 (8 bytes), and the stateless path.
    for (const std::optional<uint64_t> counter : {std::optional<uint64_t>{0}, std::optional<uint64_t>{8}, std::optional<uint64_t>{254}, std::optional<uint64_t>{}}) {
        const Bytes sig{SignAt(key, counter)};
        BOOST_CHECK(shrincs::Verify(MESSAGE, sig, pk));

        // The signature: every other length fails, also the lengths of other signatures.
        BOOST_CHECK(!shrincs::Verify(MESSAGE, {}, pk));
        BOOST_CHECK(!shrincs::Verify(MESSAGE, std::span{sig}.first(1), pk));
        BOOST_CHECK(!shrincs::Verify(MESSAGE, std::span{sig}.first(sig.size() - 1), pk));
        for (const size_t extra : {size_t{1}, size_t{2}, shrincs::N, 2 * shrincs::N}) {
            Bytes longer{sig};
            longer.resize(sig.size() + extra);
            BOOST_CHECK(!shrincs::Verify(MESSAGE, longer, pk));
            if (sig.size() > shrincs::STATEFUL_SIGNATURE_SIZE_MIN + extra) BOOST_CHECK(!shrincs::Verify(MESSAGE, std::span{sig}.first(sig.size() - extra), pk));
        }
        for (unsigned depth{1}; depth <= shrincs::FXMSS_HEIGHT; ++depth) {
            Bytes resized{sig};
            resized.resize(shrincs::StatefulSignatureSize(depth));
            BOOST_CHECK_EQUAL(shrincs::Verify(MESSAGE, resized, pk), resized.size() == sig.size());
        }

        // The public key: 48 bytes.
        for (const size_t size : {size_t{0}, size_t{16}, size_t{32}, size_t{47}, size_t{49}, size_t{64}}) {
            Bytes other{pk};
            other.resize(size);
            BOOST_CHECK(!shrincs::Verify(MESSAGE, sig, other));
        }

        // The context: at most 255 bytes.
        Bytes with_ctx;
        BOOST_REQUIRE(shrincs::SignWithCounter(MESSAGE, key.sk, ctx_max, counter, {}, with_ctx));
        BOOST_CHECK(shrincs::Verify(MESSAGE, with_ctx, pk, ctx_max));
        BOOST_CHECK(!shrincs::Verify(MESSAGE, with_ctx, pk, ctx_long));
        BOOST_CHECK(!shrincs::Verify(MESSAGE, with_ctx, pk));
        Bytes untouched{1, 2, 3};
        BOOST_CHECK(!shrincs::SignWithCounter(MESSAGE, key.sk, ctx_long, counter, {}, untouched));
        BOOST_CHECK(untouched == (Bytes{1, 2, 3}));
    }

    // The additional randomness of the stateless path: absent or 16 bytes.
    Bytes sig;
    for (const size_t size : {size_t{1}, size_t{15}, size_t{17}, size_t{32}}) {
        BOOST_CHECK(!shrincs::SignWithCounter(MESSAGE, key.sk, {}, std::nullopt, Bytes(size), sig));
    }
    BOOST_CHECK(sig.empty());
}

BOOST_AUTO_TEST_CASE(tree_structures)
{
    Seed seed{};
    SecretKey sk{};
    PublicKey pk{};
    const SecretKey sk_before{sk};
    // Shapes other than 0 and 1, balanced trees deeper than 64 (the draft) and deeper than this signer builds.
    for (const Structure structure : {Structure{2, 6}, Structure{255, 6}, Structure{1, 65}, Structure{1, 255}, Structure{1, 64}, Structure{1, shrincs::BALANCED_MAX_SIGNER_DEPTH + 1}}) {
        BOOST_CHECK(!shrincs::KeyGen(seed, structure, sk, pk));
        BOOST_CHECK(sk == sk_before);

        // A secret key that names such a tree signs nothing, not even statelessly.
        TestKey key{shrincs::DEFAULT_STRUCTURE};
        std::copy(structure.begin(), structure.end(), key.sk.begin() + 64);
        Bytes sig;
        auto state{shrincs::SignerState::Fresh()};
        BOOST_CHECK(!shrincs::Sign(MESSAGE, key.sk, {}, state, {}, sig));
        BOOST_CHECK(state.Counter() == 0U);
        if (structure[0] > 1 || structure[1] > shrincs::BALANCED_MAX_DEPTH) {
            BOOST_CHECK(!shrincs::SignWithCounter(MESSAGE, key.sk, {}, std::nullopt, {}, sig));
        }
        BOOST_CHECK(sig.empty());
    }
    BOOST_CHECK(shrincs::KeyGen(seed, Structure{1, 0}, sk, pk));
    BOOST_CHECK(shrincs::KeyGen(seed, Structure{0, 0}, sk, pk));
}

BOOST_AUTO_TEST_CASE(one_path_presented_as_the_other)
{
    const TestKey key{shrincs::DEFAULT_STRUCTURE};
    const Bytes stateless{SignAt(key, std::nullopt)};
    BOOST_CHECK_EQUAL(stateless[0], shrincs::STATELESS_INDICATOR);
    BOOST_CHECK(shrincs::Verify(MESSAGE, stateless, key.pk));

    // A stateless signature behind the first byte of every stateful one, at its own size and cut
    // or padded to the size that the first byte asks for.
    for (unsigned indicator{0}; indicator < shrincs::STATELESS_INDICATOR; ++indicator) {
        Bytes relabelled{stateless};
        relabelled[0] = indicator;
        BOOST_CHECK(!shrincs::Verify(MESSAGE, relabelled, key.pk));
        relabelled.resize(shrincs::SignatureSizeFor(indicator));
        BOOST_CHECK(!shrincs::Verify(MESSAGE, relabelled, key.pk));
    }

    // A stateful signature behind the first byte of a stateless one.
    for (const uint64_t counter : {0, 8, 254, 255}) {
        const Bytes stateful{SignAt(key, counter)};
        BOOST_CHECK(shrincs::Verify(MESSAGE, stateful, key.pk));
        Bytes relabelled{stateful};
        relabelled[0] = shrincs::STATELESS_INDICATOR;
        BOOST_CHECK(!shrincs::Verify(MESSAGE, relabelled, key.pk));
        relabelled.resize(shrincs::STATELESS_SIGNATURE_SIZE);
        BOOST_CHECK(!shrincs::Verify(MESSAGE, relabelled, key.pk));
    }

    // The two paths sign different things: each commits to the root of the other. A key pair with
    // the same stateless tree and another stateful tree does not accept the stateless signature.
    PublicKey other{key.pk};
    other[47] ^= 1;
    BOOST_CHECK(!shrincs::Verify(MESSAGE, stateless, other));
    other = key.pk;
    other[31] ^= 1;
    BOOST_CHECK(!shrincs::Verify(MESSAGE, SignAt(key, 0), other));
}

BOOST_AUTO_TEST_CASE(stateful_index)
{
    const TestKey key{shrincs::DEFAULT_STRUCTURE};

    // The position of the one-time key is in the signature: the height in byte 0, the index after
    // the randomizer. In the tree of depth 255 the first 255 keys have index 1.
    for (const auto& [counter, depth, index] : {std::tuple{0, 1U, 1}, std::tuple{1, 2U, 1}, std::tuple{8, 9U, 1}, std::tuple{254, 255U, 1}, std::tuple{255, 255U, 0}}) {
        const Bytes sig{SignAt(key, counter)};
        BOOST_CHECK_EQUAL(sig.size(), shrincs::StatefulSignatureSize(depth));
        const StatefulParts parts{sig, key.pk, MESSAGE};
        BOOST_CHECK_EQUAL(255U - parts.height, depth);
        BOOST_CHECK_EQUAL(parts.index, static_cast<uint64_t>(index));
        BOOST_CHECK_EQUAL(parts.sum, shrincs::WOTS_C_CONSTANT_SUM);
    }

    // Depth 1: indexes 0 and 1 exist. Every other value of the index byte is out of range. Index 0
    // is in range, and fails because the signature is not one of that position.
    const Bytes depth1{SignAt(key, 0)};
    for (unsigned value{0}; value <= 255; ++value) {
        Bytes changed{depth1};
        changed[17] = value;
        BOOST_CHECK_EQUAL(shrincs::Verify(MESSAGE, changed, key.pk), value == 1);
    }
    // Depth 9: the index has 2 bytes and 9 bits. No other value of the two bytes verifies, in
    // range (below 512) or not.
    const Bytes depth9{SignAt(key, 8)};
    BOOST_CHECK_EQUAL(depth9.size(), 677U);
    for (unsigned value{0}; value <= 0xffff; ++value) {
        Bytes changed{depth9};
        WriteBE16(changed.data() + 17, value);
        BOOST_CHECK_EQUAL(shrincs::Verify(MESSAGE, changed, key.pk), value == 1);
    }
    // Depth 255: the index has 8 bytes, and every value is in range.
    const Bytes depth255{SignAt(key, 254)};
    for (size_t bit{0}; bit < 64; ++bit) {
        BOOST_CHECK(!shrincs::Verify(MESSAGE, WithBitFlipped(depth255, 8 * 17 + bit), key.pk));
    }

    // A signature moved to another height: the size no longer fits, and with the size corrected
    // the position is not the one that was signed.
    for (const int delta : {-1, 1}) {
        Bytes changed{depth9};
        changed[0] += delta;
        BOOST_CHECK(!shrincs::Verify(MESSAGE, changed, key.pk));
        changed.resize(shrincs::SignatureSizeFor(changed[0]));
        BOOST_CHECK(!shrincs::Verify(MESSAGE, changed, key.pk));
    }

    // A counter past the last one-time key (256 keys: counters 0 to 255) gives a stateless signature.
    for (const uint64_t counter : {uint64_t{256}, uint64_t{257}, uint64_t{1} << 32, ~uint64_t{0}}) {
        BOOST_CHECK_EQUAL(SignAt(key, counter).size(), shrincs::STATELESS_SIGNATURE_SIZE);
    }
    BOOST_CHECK(SignAt(key, 256) == SignAt(key, std::nullopt));

    // Verification keeps no record of the one-time keys it has seen: a second signature with the
    // same one-time key verifies like the first. Only the signer can prevent the reuse.
    const Bytes other_message(32, 0x6e);
    const Bytes first{SignAt(key, 3)}, second{SignAt(key, 3, other_message)};
    BOOST_CHECK(first != second);
    BOOST_CHECK(shrincs::Verify(MESSAGE, first, key.pk));
    BOOST_CHECK(shrincs::Verify(other_message, second, key.pk));
    // Signing the same message again with the same one-time key gives the same bytes, and nothing new.
    BOOST_CHECK(first == SignAt(key, 3));
}

BOOST_AUTO_TEST_CASE(no_second_encoding)
{
    const TestKey key{shrincs::DEFAULT_STRUCTURE};

    // Stateful: no signature that differs in one bit verifies (index of 1 byte and of 2 bytes).
    for (const uint64_t counter : {0, 8}) {
        const Bytes sig{SignAt(key, counter)};
        size_t accepted{0};
        for (size_t bit{0}; bit < 8 * sig.size(); ++bit) accepted += shrincs::Verify(MESSAGE, WithBitFlipped(sig, bit), key.pk);
        BOOST_CHECK_EQUAL(accepted, 0U);

        // The WOTS+C counter: the signer takes the lowest one whose digits have the required sum.
        // About one counter in 66 has it; none of the others verifies with these chain values.
        const size_t counter_offset{counter == 0 ? size_t{18} : size_t{19}};
        const uint16_t signed_counter{ReadBE16(sig.data() + counter_offset)};
        size_t with_sum{0};
        for (unsigned value{0}; value <= 0xffff; ++value) {
            Bytes changed{sig};
            WriteBE16(changed.data() + counter_offset, value);
            const StatefulParts parts{changed, key.pk, MESSAGE};
            with_sum += parts.sum == shrincs::WOTS_C_CONSTANT_SUM;
            if (value < signed_counter) BOOST_CHECK(parts.sum != shrincs::WOTS_C_CONSTANT_SUM);
            BOOST_CHECK_EQUAL(shrincs::Verify(MESSAGE, changed, key.pk), value == signed_counter);
        }
        BOOST_CHECK(with_sum > 500 && with_sum < 1500);
    }

    // Stateless: every bit of the randomizer and of the first values, and one bit of every byte.
    const Bytes sig{SignAt(key, std::nullopt)};
    size_t accepted{0};
    for (size_t bit{0}; bit < 8 * 80; ++bit) accepted += shrincs::Verify(MESSAGE, WithBitFlipped(sig, bit), key.pk);
    for (size_t byte{80}; byte < sig.size(); ++byte) accepted += shrincs::Verify(MESSAGE, WithBitFlipped(sig, 8 * byte + byte % 8), key.pk);
    BOOST_CHECK_EQUAL(accepted, 0U);
}

BOOST_AUTO_TEST_CASE(signer_state)
{
    // A tree of depth 2 has three one-time keys.
    const TestKey key{Structure{shrincs::SHAPE_UNBALANCED, 2}};
    auto state{shrincs::SignerState::Fresh()};
    BOOST_CHECK(state.Counter() == 0U);
    BOOST_CHECK(!state.IsLost());

    std::vector<Bytes> sigs;
    for (const auto& [size, counter_after] : {std::pair{548U, std::optional<uint64_t>{1}}, std::pair{564U, std::optional<uint64_t>{2}}, std::pair{564U, std::optional<uint64_t>{}},
                                              std::pair{5777U, std::optional<uint64_t>{}}, std::pair{5777U, std::optional<uint64_t>{}}}) {
        Bytes sig;
        BOOST_REQUIRE(shrincs::Sign(MESSAGE, key.sk, {}, state, {}, sig));
        BOOST_CHECK_EQUAL(sig.size(), size);
        BOOST_CHECK(state.Counter() == counter_after);
        BOOST_CHECK(shrincs::Verify(MESSAGE, sig, key.pk));
        sigs.push_back(sig);
    }
    // Each stateful signature used another one-time key, and they are what the counters 0, 1, 2 give.
    for (uint64_t counter{0}; counter < 3; ++counter) BOOST_CHECK(sigs[counter] == SignAt(key, counter));
    BOOST_CHECK(sigs[3] == SignAt(key, std::nullopt));
    BOOST_CHECK(state.IsLost());

    // A call that fails does not use up a one-time key.
    auto fresh{shrincs::SignerState::Fresh()};
    Bytes sig;
    BOOST_CHECK(!shrincs::Sign(MESSAGE, key.sk, Bytes(256), fresh, {}, sig));
    BOOST_CHECK(!shrincs::Sign(MESSAGE, key.sk, {}, fresh, Bytes(15), sig));
    BOOST_CHECK(fresh.Counter() == 0U);
    BOOST_CHECK(sig.empty());

    // A signer made from a backup has the seed and the structure, and so the same keys, but not
    // the counter: it signs statelessly, whatever the original signer has done since.
    auto restored{shrincs::SignerState::Lost()};
    BOOST_CHECK(restored.IsLost());
    BOOST_REQUIRE(shrincs::Sign(MESSAGE, key.sk, {}, restored, {}, sig));
    BOOST_CHECK_EQUAL(sig.size(), shrincs::STATELESS_SIGNATURE_SIZE);
    BOOST_CHECK(shrincs::Verify(MESSAGE, sig, key.pk));
    BOOST_CHECK(restored.IsLost());

    // A counter read back from storage continues where it was.
    auto stored{shrincs::SignerState::FromStorage(2)};
    BOOST_REQUIRE(shrincs::Sign(MESSAGE, key.sk, {}, stored, {}, sig));
    BOOST_CHECK(sig == sigs[2]);
    BOOST_CHECK(stored.IsLost());
    auto past_the_end{shrincs::SignerState::FromStorage(3)};
    BOOST_REQUIRE(shrincs::Sign(MESSAGE, key.sk, {}, past_the_end, {}, sig));
    BOOST_CHECK_EQUAL(sig.size(), shrincs::STATELESS_SIGNATURE_SIZE);
    BOOST_CHECK(past_the_end.IsLost());

    // The stateless path is hedged with fresh randomness, or deterministic without.
    Bytes hedged;
    auto lost{shrincs::SignerState::Lost()};
    BOOST_REQUIRE(shrincs::Sign(MESSAGE, key.sk, {}, lost, Bytes(shrincs::N, 7), hedged));
    BOOST_CHECK(hedged != sigs[3]);
    BOOST_CHECK(shrincs::Verify(MESSAGE, hedged, key.pk));

    // A balanced tree of depth 2: four one-time keys, all at depth 2.
    const TestKey balanced{Structure{shrincs::SHAPE_BALANCED, 2}};
    auto balanced_state{shrincs::SignerState::Fresh()};
    for (const size_t size : {564U, 564U, 564U, 564U, 5777U}) {
        BOOST_REQUIRE(shrincs::Sign(MESSAGE, balanced.sk, {}, balanced_state, {}, sig));
        BOOST_CHECK_EQUAL(sig.size(), size);
        BOOST_CHECK(shrincs::Verify(MESSAGE, sig, balanced.pk));
    }
    BOOST_CHECK(balanced_state.IsLost());
}

BOOST_AUTO_TEST_CASE(signer_state_is_not_moved)
{
    // A copy, or a move that left the source engaged, would be a second counter for the same key.
    BOOST_CHECK(!std::is_copy_constructible_v<shrincs::SignerState>);
    BOOST_CHECK(!std::is_copy_assignable_v<shrincs::SignerState>);
    BOOST_CHECK(!std::is_move_constructible_v<shrincs::SignerState>);
    BOOST_CHECK(!std::is_move_assignable_v<shrincs::SignerState>);
    // The factories still make a state in place.
    const auto state{shrincs::SignerState::Fresh()};
    BOOST_CHECK(state.Counter() == 0U);
}

BOOST_AUTO_TEST_CASE(one_time_key_reuse)
{
    // What two signatures made with one one-time key give to somebody who sees both.
    //
    // A WOTS+C signature shows, for each of the 32 chains, the value at the position that the
    // digit of the message selects; the values at all higher positions follow by hashing. A
    // verifier accepts any 32 digits with the sum 240, so one signature gives nothing: another
    // message with that sum has a lower digit in some chain. Two signatures show each chain from
    // the lower of two digits on, and the sum of those minima is below 240: every message whose
    // digits are at or above the minima and sum to 240 can now be signed without the secret key.
    const TestKey key{shrincs::DEFAULT_STRUCTURE};
    const Bytes message_a(32, 0x61), message_b(32, 0x62);
    const Bytes sig_a{SignAt(key, 0, message_a)}, sig_b{SignAt(key, 0, message_b)};
    BOOST_CHECK(shrincs::Verify(message_a, sig_a, key.pk));
    BOOST_CHECK(shrincs::Verify(message_b, sig_b, key.pk));

    const StatefulParts a{sig_a, key.pk, message_a}, b{sig_b, key.pk, message_b};
    BOOST_CHECK_EQUAL(a.height, b.height);
    BOOST_CHECK_EQUAL(a.index, b.index);
    BOOST_CHECK_EQUAL(a.sum, shrincs::WOTS_C_CONSTANT_SUM);
    BOOST_CHECK_EQUAL(b.sum, shrincs::WOTS_C_CONSTANT_SUM);
    // The authentication path is that of the same key.
    BOOST_CHECK(std::equal(sig_a.end() - shrincs::N, sig_a.end(), sig_b.end() - shrincs::N));

    unsigned minima{0}, chains_lowered{0};
    for (unsigned chain{0}; chain < shrincs::WOTS_C_CHAINS; ++chain) {
        const auto value_a{std::span{sig_a}.subspan(a.chains_offset + chain * shrincs::N, shrincs::N)};
        const auto value_b{std::span{sig_b}.subspan(b.chains_offset + chain * shrincs::N, shrincs::N)};
        const bool a_lower{a.digits[chain] <= b.digits[chain]};
        const unsigned low{std::min(a.digits[chain], b.digits[chain])}, high{std::max(a.digits[chain], b.digits[chain])};
        minima += low;
        chains_lowered += low != high;

        // Hashing forward from the lower value gives the value in the other signature.
        std::array<uint8_t, 16> value;
        std::copy_n((a_lower ? value_a : value_b).begin(), shrincs::N, value.begin());
        for (unsigned step{low}; step < high; ++step) value = a.ChainStep(key.pk, chain, step, value);
        BOOST_CHECK(std::ranges::equal(value, a_lower ? value_b : value_a));
    }
    // The room the two signatures leave: digits may be raised by 240 minus the sum of the minima.
    BOOST_CHECK(minima < shrincs::WOTS_C_CONSTANT_SUM);
    BOOST_CHECK(chains_lowered > 0);
    BOOST_TEST_MESSAGE("one-time key used twice: sum of the lower digits " << minima << " of " << shrincs::WOTS_C_CONSTANT_SUM << ", " << chains_lowered << " of 32 chains differ");
}

BOOST_AUTO_TEST_SUITE_END()
