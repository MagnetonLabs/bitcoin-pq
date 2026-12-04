// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/slhdsa_sha2_128s_keygen.json.h>
#include <test/data/slhdsa_sha2_128s_siggen.json.h>
#include <test/data/slhdsa_sha2_128s_sigver.json.h>

#include <crypto/slhdsa.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <span>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<unsigned char>;
using SecretKey = std::array<uint8_t, slhdsa::SECRET_KEY_SIZE>;
using PublicKey = std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE>;
using Signature = std::array<uint8_t, slhdsa::SIGNATURE_SIZE>;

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
    std::array<uint8_t, SIZE> ret;
    BOOST_REQUIRE_EQUAL(bytes.size(), SIZE);
    std::copy(bytes.begin(), bytes.end(), ret.begin());
    return ret;
}

std::string Name(const UniValue& test) { return "tcId " + util::ToString(test["tcId"].getInt<int>()); }

//! A key pair and a signature of MESSAGE made with it, for the tests that do not use vectors.
const Bytes MESSAGE{'m', 'e', 's', 's', 'a', 'g', 'e'};
struct Signed {
    SecretKey sk;
    PublicKey pk;
    Signature sig;

    Signed()
    {
        const std::array<uint8_t, slhdsa::N> sk_seed{1}, sk_prf{2}, pk_seed{3};
        slhdsa::KeyGenInternal(sk_seed, sk_prf, pk_seed, sk, pk);
        BOOST_REQUIRE(slhdsa::Sign(MESSAGE, sk, /*ctx=*/{}, /*addrnd=*/{}, sig));
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(slhdsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    const UniValue vectors{ReadVectors(json_tests::slhdsa_sha2_128s_keygen)};
    BOOST_CHECK_EQUAL(vectors.size(), 10U);
    for (const auto& test : vectors.getValues()) {
        SecretKey sk;
        PublicKey pk;
        slhdsa::KeyGenInternal(HexArray<slhdsa::N>(test, "skSeed"), HexArray<slhdsa::N>(test, "skPrf"), HexArray<slhdsa::N>(test, "pkSeed"), sk, pk);
        BOOST_CHECK_MESSAGE(HexStr(sk) == test["sk"].get_str(), Name(test));
        BOOST_CHECK_MESSAGE(HexStr(pk) == test["pk"].get_str(), Name(test));
    }
}

BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    const UniValue vectors{ReadVectors(json_tests::slhdsa_sha2_128s_siggen)};
    unsigned internal{0}, external{0}, deterministic{0}, hedged{0};
    for (const auto& test : vectors.getValues()) {
        const auto sk{HexArray<slhdsa::SECRET_KEY_SIZE>(test, "sk")};
        const Bytes msg{Hex(test, "message")}, ctx{Hex(test, "context")}, addrnd{Hex(test, "additionalRandomness")};
        const bool is_internal{test["interface"].get_str() == "internal"};
        BOOST_CHECK_EQUAL(test["deterministic"].get_bool(), addrnd.empty());

        Signature sig;
        if (is_internal) {
            BOOST_REQUIRE(ctx.empty());
            BOOST_REQUIRE(slhdsa::SignInternal(msg, sk, addrnd, sig));
        } else {
            BOOST_REQUIRE(slhdsa::Sign(msg, sk, ctx, addrnd, sig));
        }
        BOOST_CHECK_MESSAGE(HexStr(sig) == test["signature"].get_str(), Name(test));

        // The public key is the second half of the secret key.
        const std::span pk{std::span{sk}.subspan(slhdsa::PUBLIC_KEY_SIZE)};
        BOOST_CHECK_MESSAGE(is_internal ? slhdsa::VerifyInternal(msg, sig, pk) : slhdsa::Verify(msg, sig, pk, ctx), Name(test));
        // A signature of one interface is not valid for the other one.
        BOOST_CHECK_MESSAGE(!(is_internal ? slhdsa::Verify(msg, sig, pk, ctx) : slhdsa::VerifyInternal(msg, sig, pk)), Name(test));

        ++(is_internal ? internal : external);
        ++(addrnd.empty() ? deterministic : hedged);
    }
    BOOST_CHECK_EQUAL(internal, 6U);
    BOOST_CHECK_EQUAL(external, 6U);
    BOOST_CHECK_EQUAL(deterministic, 6U);
    BOOST_CHECK_EQUAL(hedged, 6U);
}

BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    const UniValue vectors{ReadVectors(json_tests::slhdsa_sha2_128s_sigver)};
    unsigned valid{0}, invalid{0};
    for (const auto& test : vectors.getValues()) {
        const Bytes pk{Hex(test, "pk")}, msg{Hex(test, "message")}, ctx{Hex(test, "context")}, sig{Hex(test, "signature")};
        const bool is_internal{test["interface"].get_str() == "internal"};
        const bool expected{test["testPassed"].get_bool()};
        const bool result{is_internal ? slhdsa::VerifyInternal(msg, sig, pk) : slhdsa::Verify(msg, sig, pk, ctx)};
        BOOST_CHECK_MESSAGE(result == expected, Name(test) << ": " << test["reason"].get_str());
        ++(expected ? valid : invalid);
    }
    BOOST_CHECK_EQUAL(valid, 4U);
    BOOST_CHECK_EQUAL(invalid, 24U);
}

BOOST_AUTO_TEST_CASE(sizes)
{
    const Signed s;
    BOOST_CHECK(slhdsa::Verify(MESSAGE, s.sig, s.pk));

    // Only the exact signature and public key sizes are accepted.
    Bytes sig{s.sig.begin(), s.sig.end()};
    BOOST_CHECK(!slhdsa::Verify(MESSAGE, std::span{sig}.first(sig.size() - 1), s.pk));
    BOOST_CHECK(!slhdsa::Verify(MESSAGE, std::span{sig}.first(0), s.pk));
    sig.push_back(0);
    BOOST_CHECK(!slhdsa::Verify(MESSAGE, sig, s.pk));
    Bytes pk{s.pk.begin(), s.pk.end()};
    BOOST_CHECK(!slhdsa::Verify(MESSAGE, s.sig, std::span{pk}.first(pk.size() - 1)));
    BOOST_CHECK(!slhdsa::Verify(MESSAGE, s.sig, std::span{pk}.first(0)));
    pk.push_back(0);
    BOOST_CHECK(!slhdsa::Verify(MESSAGE, s.sig, pk));

    // The context is limited to 255 bytes, and addrnd is either absent or n bytes.
    const Bytes ctx_max(slhdsa::MAX_CONTEXT_SIZE, 0x42), ctx_too_long(slhdsa::MAX_CONTEXT_SIZE + 1, 0x42);
    Signature sig_ctx;
    BOOST_CHECK(slhdsa::Sign(MESSAGE, s.sk, ctx_max, {}, sig_ctx));
    BOOST_CHECK(slhdsa::Verify(MESSAGE, sig_ctx, s.pk, ctx_max));
    BOOST_CHECK(!slhdsa::Verify(MESSAGE, sig_ctx, s.pk, ctx_too_long));
    BOOST_CHECK(!slhdsa::Sign(MESSAGE, s.sk, ctx_too_long, {}, sig_ctx));
    const Bytes addrnd_short(slhdsa::N - 1, 0x01), addrnd_long(slhdsa::N + 1, 0x01);
    BOOST_CHECK(!slhdsa::Sign(MESSAGE, s.sk, {}, addrnd_short, sig_ctx));
    BOOST_CHECK(!slhdsa::Sign(MESSAGE, s.sk, {}, addrnd_long, sig_ctx));
    BOOST_CHECK(!slhdsa::SignInternal(MESSAGE, s.sk, addrnd_short, sig_ctx));
}

BOOST_AUTO_TEST_CASE(modified_inputs)
{
    const Signed s;

    // Every part of the signature is covered: flip one bit at a time across the whole signature.
    unsigned flipped{0};
    for (size_t pos{0}; pos < s.sig.size(); pos += 61) {
        Signature sig{s.sig};
        sig[pos] ^= uint8_t(1 << (pos % 8));
        BOOST_CHECK_MESSAGE(!slhdsa::Verify(MESSAGE, sig, s.pk), "byte " << pos);
        ++flipped;
    }
    {
        Signature sig{s.sig};
        sig.back() ^= 0x80;
        BOOST_CHECK(!slhdsa::Verify(MESSAGE, sig, s.pk));
    }
    BOOST_CHECK_EQUAL(flipped, 129U);

    // Both halves of the public key are covered.
    for (size_t pos{0}; pos < s.pk.size(); ++pos) {
        PublicKey pk{s.pk};
        pk[pos] ^= 1;
        BOOST_CHECK_MESSAGE(!slhdsa::Verify(MESSAGE, s.sig, pk), "byte " << pos);
    }

    // The message and the context are covered.
    Bytes msg{MESSAGE};
    msg[0] ^= 1;
    BOOST_CHECK(!slhdsa::Verify(msg, s.sig, s.pk));
    msg = MESSAGE;
    msg.push_back(0);
    BOOST_CHECK(!slhdsa::Verify(msg, s.sig, s.pk));
    BOOST_CHECK(!slhdsa::Verify({}, s.sig, s.pk));
    const Bytes ctx{0x00};
    BOOST_CHECK(!slhdsa::Verify(MESSAGE, s.sig, s.pk, ctx));
    // Moving a byte between the context and the message changes the signed data.
    const Bytes msg_tail{MESSAGE.begin() + 1, MESSAGE.end()}, ctx_head{MESSAGE.front()};
    BOOST_CHECK(!slhdsa::Verify(msg_tail, s.sig, s.pk, ctx_head));
}

BOOST_AUTO_TEST_CASE(deterministic_and_hedged)
{
    const Signed s;
    Signature again, hedged1, hedged2;
    BOOST_REQUIRE(slhdsa::Sign(MESSAGE, s.sk, {}, {}, again));
    BOOST_CHECK(again == s.sig);

    const std::array<uint8_t, slhdsa::N> rnd1{1}, rnd2{2};
    BOOST_REQUIRE(slhdsa::Sign(MESSAGE, s.sk, {}, rnd1, hedged1));
    BOOST_REQUIRE(slhdsa::Sign(MESSAGE, s.sk, {}, rnd2, hedged2));
    BOOST_CHECK(hedged1 != s.sig);
    BOOST_CHECK(hedged1 != hedged2);
    BOOST_CHECK(slhdsa::Verify(MESSAGE, hedged1, s.pk));
    BOOST_CHECK(slhdsa::Verify(MESSAGE, hedged2, s.pk));
}

BOOST_AUTO_TEST_CASE(sign_refuses_overlapping_buffers)
{
    // The signature is written while the message and the secret key are still being read, so a
    // message or a key inside the signature buffer would give a signature that does not verify.
    const Signed s;
    Bytes buffer(slhdsa::SIGNATURE_SIZE + 64, 0x5a);
    const std::span<uint8_t, slhdsa::SIGNATURE_SIZE> sig{buffer.data(), slhdsa::SIGNATURE_SIZE};
    const std::span<const uint8_t> all{buffer};
    const Bytes before{buffer};

    const std::vector<std::pair<std::string, std::span<const uint8_t>>> overlapping{
        {"at the start", all.first(32)},
        {"the first byte", all.first(1)},
        {"in the middle", all.subspan(4000, 32)},
        {"the last byte", all.subspan(slhdsa::SIGNATURE_SIZE - 1, 1)},
        {"across the end", all.subspan(slhdsa::SIGNATURE_SIZE - 16, 32)},
        {"all of it and more", all},
    };
    for (const auto& [name, msg] : overlapping) {
        BOOST_CHECK_MESSAGE(!slhdsa::Sign(msg, s.sk, {}, {}, sig), "Sign accepted a message " + name + " of the signature buffer");
        BOOST_CHECK_MESSAGE(!slhdsa::SignInternal(msg, s.sk, {}, sig), "SignInternal accepted a message " + name + " of the signature buffer");
        BOOST_CHECK_MESSAGE(buffer == before, "the signature buffer was written to for a message " + name);
    }

    // A secret key inside the signature buffer.
    std::copy(s.sk.begin(), s.sk.end(), buffer.begin() + 100);
    const Bytes with_key{buffer};
    const std::span<const uint8_t, slhdsa::SECRET_KEY_SIZE> key_inside{buffer.data() + 100, slhdsa::SECRET_KEY_SIZE};
    BOOST_CHECK(!slhdsa::Sign(MESSAGE, key_inside, {}, {}, sig));
    BOOST_CHECK(!slhdsa::SignInternal(MESSAGE, key_inside, {}, sig));
    BOOST_CHECK(buffer == with_key);

    // Buffers that only touch are fine, and so is an empty message wherever it points.
    const std::span<const uint8_t> adjacent{all.subspan(slhdsa::SIGNATURE_SIZE, 32)};
    const Bytes adjacent_copy{adjacent.begin(), adjacent.end()};
    BOOST_REQUIRE(slhdsa::Sign(adjacent, s.sk, {}, {}, sig));
    BOOST_CHECK(slhdsa::Verify(adjacent_copy, sig, s.pk));
    BOOST_REQUIRE(slhdsa::Sign(all.subspan(10, 0), s.sk, {}, {}, sig));
    BOOST_CHECK(slhdsa::Verify({}, sig, s.pk));
}

BOOST_AUTO_TEST_SUITE_END()
