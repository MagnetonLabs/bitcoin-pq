// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/mldsa_44_edge.json.h>
#include <test/data/mldsa_44_keygen.json.h>
#include <test/data/mldsa_44_siggen.json.h>
#include <test/data/mldsa_44_sigver.json.h>

#include <crypto/mldsa.h>
#include <crypto/sha3.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<unsigned char>;
using SecretKey = std::array<uint8_t, mldsa::SECRET_KEY_SIZE>;
using PublicKey = std::array<uint8_t, mldsa::PUBLIC_KEY_SIZE>;
using Signature = std::array<uint8_t, mldsa::SIGNATURE_SIZE>;
using Mu = std::array<uint8_t, mldsa::MU_SIZE>;

// Layout of a signature (FIPS 204, Algorithm 26): c~ (32 bytes), z (4 polynomials of 256
// coefficients of 18 bits), then the hint: OMEGA indices followed by K cumulative counts.
constexpr size_t CTILDE_SIZE{32};
constexpr size_t Z_SIZE{4 * 256 * 18 / 8};
constexpr size_t OMEGA{80};
constexpr size_t K{4};
constexpr size_t HINT_POS{CTILDE_SIZE + Z_SIZE};
static_assert(HINT_POS + OMEGA + K == mldsa::SIGNATURE_SIZE);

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

//! A key pair and a deterministic signature of MESSAGE made with it, for the tests that do not use vectors.
const Bytes MESSAGE{'m', 'e', 's', 's', 'a', 'g', 'e'};
struct Signed {
    SecretKey sk;
    PublicKey pk;
    Signature sig;

    explicit Signed(uint8_t seed_byte = 1)
    {
        std::array<uint8_t, mldsa::SEED_SIZE> seed;
        seed.fill(seed_byte);
        mldsa::KeyGenInternal(seed, sk, pk);
        BOOST_REQUIRE(mldsa::Sign(MESSAGE, sk, /*ctx=*/{}, /*rnd=*/{}, sig));
    }

    //! Indices of the hint, and the cumulative count after each of the K polynomials.
    std::span<const uint8_t> Counts() const { return std::span{sig}.subspan(HINT_POS + OMEGA, K); }
};

//! mu = H(tr || M', 64) with tr = H(pk, 64) (FIPS 204, Algorithm 7, line 6, and Algorithm 8, line 6).
Mu ComputeMu(std::span<const uint8_t> pk, std::span<const uint8_t> formatted_msg)
{
    std::array<uint8_t, 64> tr;
    SHAKE256{}.Write(pk).Squeeze(tr);
    Mu mu;
    SHAKE256{}.Write(tr).Write(formatted_msg).Squeeze(mu);
    return mu;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(mldsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    const UniValue vectors{ReadVectors(json_tests::mldsa_44_keygen)};
    BOOST_CHECK_EQUAL(vectors.size(), 25U);
    for (const auto& test : vectors.getValues()) {
        SecretKey sk;
        PublicKey pk;
        mldsa::KeyGenInternal(HexArray<mldsa::SEED_SIZE>(test, "seed"), sk, pk);
        BOOST_CHECK_MESSAGE(HexStr(pk) == test["pk"].get_str(), Name(test));
        BOOST_CHECK_MESSAGE(HexStr(sk) == test["sk"].get_str(), Name(test));
    }
}

BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    const UniValue vectors{ReadVectors(json_tests::mldsa_44_siggen)};
    unsigned external{0}, internal{0}, external_mu{0}, deterministic{0}, hedged{0};
    for (const auto& test : vectors.getValues()) {
        const auto sk{HexArray<mldsa::SECRET_KEY_SIZE>(test, "sk")};
        const Bytes pk{Hex(test, "pk")}, rnd{Hex(test, "rnd")};
        const bool is_internal{test["interface"].get_str() == "internal"};
        const bool is_mu{test["externalMu"].get_bool()};
        BOOST_CHECK_EQUAL(test["deterministic"].get_bool(), rnd.empty());

        Signature sig;
        if (is_mu) {
            BOOST_REQUIRE(is_internal);
            const auto mu{HexArray<mldsa::MU_SIZE>(test, "mu")};
            BOOST_REQUIRE(mldsa::SignMu(mu, sk, rnd, sig));
            BOOST_CHECK_MESSAGE(HexStr(sig) == test["signature"].get_str(), Name(test));
            BOOST_CHECK_MESSAGE(mldsa::VerifyMu(mu, sig, pk), Name(test));
            ++external_mu;
        } else {
            const Bytes msg{Hex(test, "message")}, ctx{Hex(test, "context")};
            if (is_internal) {
                BOOST_REQUIRE(ctx.empty());
                BOOST_REQUIRE(mldsa::SignInternal(msg, sk, rnd, sig));
            } else {
                BOOST_REQUIRE(mldsa::Sign(msg, sk, ctx, rnd, sig));
            }
            BOOST_CHECK_MESSAGE(HexStr(sig) == test["signature"].get_str(), Name(test));
            BOOST_CHECK_MESSAGE(is_internal ? mldsa::VerifyInternal(msg, sig, pk) : mldsa::Verify(msg, sig, pk, ctx), Name(test));
            // A signature of one interface is not valid for the other one.
            BOOST_CHECK_MESSAGE(!(is_internal ? mldsa::Verify(msg, sig, pk, ctx) : mldsa::VerifyInternal(msg, sig, pk)), Name(test));
            ++(is_internal ? internal : external);
        }
        ++(rnd.empty() ? deterministic : hedged);
    }
    BOOST_CHECK_EQUAL(external, 20U);
    BOOST_CHECK_EQUAL(internal, 10U);
    BOOST_CHECK_EQUAL(external_mu, 10U);
    BOOST_CHECK_EQUAL(deterministic, 25U);
    BOOST_CHECK_EQUAL(hedged, 15U);
}

BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    const UniValue vectors{ReadVectors(json_tests::mldsa_44_sigver)};
    unsigned valid{0}, invalid{0};
    for (const auto& test : vectors.getValues()) {
        const Bytes pk{Hex(test, "pk")}, sig{Hex(test, "signature")};
        const bool expected{test["testPassed"].get_bool()};
        bool result;
        if (test["externalMu"].get_bool()) {
            result = mldsa::VerifyMu(HexArray<mldsa::MU_SIZE>(test, "mu"), sig, pk);
        } else {
            const Bytes msg{Hex(test, "message")}, ctx{Hex(test, "context")};
            result = test["interface"].get_str() == "internal" ? mldsa::VerifyInternal(msg, sig, pk) : mldsa::Verify(msg, sig, pk, ctx);
        }
        BOOST_CHECK_MESSAGE(result == expected, Name(test) << ": " << test["reason"].get_str());
        ++(expected ? valid : invalid);
    }
    BOOST_CHECK_EQUAL(valid, 9U);
    BOOST_CHECK_EQUAL(invalid, 36U);
}

BOOST_AUTO_TEST_CASE(sizes)
{
    const Signed s;
    BOOST_CHECK(mldsa::Verify(MESSAGE, s.sig, s.pk));

    // Only the exact signature and public key sizes are accepted.
    Bytes sig{s.sig.begin(), s.sig.end()};
    BOOST_CHECK(!mldsa::Verify(MESSAGE, std::span{sig}.first(sig.size() - 1), s.pk));
    BOOST_CHECK(!mldsa::Verify(MESSAGE, std::span{sig}.first(0), s.pk));
    sig.push_back(0);
    BOOST_CHECK(!mldsa::Verify(MESSAGE, sig, s.pk));
    Bytes pk{s.pk.begin(), s.pk.end()};
    BOOST_CHECK(!mldsa::Verify(MESSAGE, s.sig, std::span{pk}.first(pk.size() - 1)));
    BOOST_CHECK(!mldsa::Verify(MESSAGE, s.sig, std::span{pk}.first(0)));
    pk.push_back(0);
    BOOST_CHECK(!mldsa::Verify(MESSAGE, s.sig, pk));
    BOOST_CHECK(!mldsa::VerifyInternal(MESSAGE, std::span{sig}.first(sig.size() - 2), s.pk));
    BOOST_CHECK(!mldsa::VerifyMu(Mu{}, std::span{sig}.first(sig.size() - 2), std::span{pk}.first(pk.size() - 1)));

    // The context is limited to 255 bytes, and rnd is either absent or 32 bytes.
    const Bytes ctx_max(mldsa::MAX_CONTEXT_SIZE, 0x42), ctx_too_long(mldsa::MAX_CONTEXT_SIZE + 1, 0x42);
    Signature sig_ctx;
    BOOST_CHECK(mldsa::Sign(MESSAGE, s.sk, ctx_max, {}, sig_ctx));
    BOOST_CHECK(mldsa::Verify(MESSAGE, sig_ctx, s.pk, ctx_max));
    BOOST_CHECK(!mldsa::Verify(MESSAGE, sig_ctx, s.pk, ctx_too_long));
    const Signature before{sig_ctx};
    BOOST_CHECK(!mldsa::Sign(MESSAGE, s.sk, ctx_too_long, {}, sig_ctx));
    const Bytes rnd_short(mldsa::RND_SIZE - 1, 0x01), rnd_long(mldsa::RND_SIZE + 1, 0x01);
    BOOST_CHECK(!mldsa::Sign(MESSAGE, s.sk, {}, rnd_short, sig_ctx));
    BOOST_CHECK(!mldsa::Sign(MESSAGE, s.sk, {}, rnd_long, sig_ctx));
    BOOST_CHECK(!mldsa::SignInternal(MESSAGE, s.sk, rnd_short, sig_ctx));
    BOOST_CHECK(!mldsa::SignMu(Mu{}, s.sk, rnd_long, sig_ctx));
    // A refused call does not write the signature.
    BOOST_CHECK(sig_ctx == before);
}

BOOST_AUTO_TEST_CASE(modified_inputs)
{
    const Signed s;

    // Every part of the signature is covered: flip one bit at a time across the whole signature.
    // A flip in the unused tail of the hint indices is caught by the padding check.
    unsigned flipped{0};
    for (size_t pos{0}; pos < s.sig.size(); pos += 7) {
        Signature sig{s.sig};
        sig[pos] ^= uint8_t(1 << (pos % 8));
        BOOST_CHECK_MESSAGE(!mldsa::Verify(MESSAGE, sig, s.pk), "byte " << pos);
        ++flipped;
    }
    BOOST_CHECK_EQUAL(flipped, 346U);
    for (size_t pos{mldsa::SIGNATURE_SIZE - K}; pos < mldsa::SIGNATURE_SIZE; ++pos) {
        Signature sig{s.sig};
        sig[pos] ^= 0x80;
        BOOST_CHECK_MESSAGE(!mldsa::Verify(MESSAGE, sig, s.pk), "byte " << pos);
    }

    // rho and t1 of the public key are covered.
    for (size_t pos{0}; pos < s.pk.size(); pos += 5) {
        PublicKey pk{s.pk};
        pk[pos] ^= uint8_t(1 << (pos % 8));
        BOOST_CHECK_MESSAGE(!mldsa::Verify(MESSAGE, s.sig, pk), "byte " << pos);
    }

    // The message and the context are covered.
    Bytes msg{MESSAGE};
    msg[0] ^= 1;
    BOOST_CHECK(!mldsa::Verify(msg, s.sig, s.pk));
    msg = MESSAGE;
    msg.push_back(0);
    BOOST_CHECK(!mldsa::Verify(msg, s.sig, s.pk));
    BOOST_CHECK(!mldsa::Verify({}, s.sig, s.pk));
    const Bytes ctx{0x00};
    BOOST_CHECK(!mldsa::Verify(MESSAGE, s.sig, s.pk, ctx));
    // Moving a byte between the context and the message changes the signed data.
    const Bytes msg_tail{MESSAGE.begin() + 1, MESSAGE.end()}, ctx_head{MESSAGE.front()};
    BOOST_CHECK(!mldsa::Verify(msg_tail, s.sig, s.pk, ctx_head));
}

BOOST_AUTO_TEST_CASE(external_interfaces_agree)
{
    // Sign(msg, ctx) is Sign_internal(0 || |ctx| || ctx || msg), which is SignMu(mu of that).
    const Signed s;
    const Bytes ctx{'c', 't', 'x'};
    Bytes formatted{0x00, static_cast<uint8_t>(ctx.size())};
    formatted.insert(formatted.end(), ctx.begin(), ctx.end());
    formatted.insert(formatted.end(), MESSAGE.begin(), MESSAGE.end());
    Signature external, internal, with_mu;
    BOOST_REQUIRE(mldsa::Sign(MESSAGE, s.sk, ctx, {}, external));
    BOOST_REQUIRE(mldsa::SignInternal(formatted, s.sk, {}, internal));
    const Mu mu{ComputeMu(s.pk, formatted)};
    BOOST_REQUIRE(mldsa::SignMu(mu, s.sk, {}, with_mu));
    BOOST_CHECK(external == internal);
    BOOST_CHECK(external == with_mu);
    BOOST_CHECK(mldsa::Verify(MESSAGE, external, s.pk, ctx));
    BOOST_CHECK(mldsa::VerifyInternal(formatted, external, s.pk));
    BOOST_CHECK(mldsa::VerifyMu(mu, external, s.pk));
}

BOOST_AUTO_TEST_CASE(deterministic_and_hedged)
{
    const Signed s;
    Signature again, zeros, hedged1, hedged2;
    BOOST_REQUIRE(mldsa::Sign(MESSAGE, s.sk, {}, {}, again));
    BOOST_CHECK(again == s.sig);
    // The deterministic variant is the hedged one with rnd = 32 zero bytes (FIPS 204, Algorithm 2, line 5).
    const std::array<uint8_t, mldsa::RND_SIZE> rnd0{}, rnd1{1}, rnd2{2};
    BOOST_REQUIRE(mldsa::Sign(MESSAGE, s.sk, {}, rnd0, zeros));
    BOOST_CHECK(zeros == s.sig);

    BOOST_REQUIRE(mldsa::Sign(MESSAGE, s.sk, {}, rnd1, hedged1));
    BOOST_REQUIRE(mldsa::Sign(MESSAGE, s.sk, {}, rnd2, hedged2));
    BOOST_CHECK(hedged1 != s.sig);
    BOOST_CHECK(hedged1 != hedged2);
    BOOST_CHECK(mldsa::Verify(MESSAGE, hedged1, s.pk));
    BOOST_CHECK(mldsa::Verify(MESSAGE, hedged2, s.pk));
}

BOOST_AUTO_TEST_CASE(hint_encoding)
{
    // Find a signature with two ones in one polynomial of the hint, at least one polynomial
    // without any, and unused index slots. Deterministic, so the search always ends the same way.
    std::optional<Signed> found;
    size_t poly{0};
    for (uint8_t seed{1}; !found; ++seed) {
        BOOST_REQUIRE(seed < 50);
        const Signed s{seed};
        const auto counts{s.Counts()};
        if (counts[K - 1] >= OMEGA) continue;
        for (size_t i{0}; i < K; ++i) {
            const size_t start{i == 0 ? 0U : counts[i - 1]};
            if (counts[i] >= start + 2) {
                found.emplace(s);
                poly = i;
                break;
            }
        }
    }
    const Signed& s{*found};
    BOOST_REQUIRE(mldsa::Verify(MESSAGE, s.sig, s.pk));
    const auto counts{s.Counts()};
    const size_t first{poly == 0 ? 0U : counts[poly - 1]};
    const size_t used{counts[K - 1]};

    // Each of the following encodes the same hint as s.sig. A decoder that accepted any of them
    // would accept a second encoding of one signature, and a transaction could be changed in flight.
    {
        // The indices of one polynomial out of order.
        Signature sig{s.sig};
        std::swap(sig[HINT_POS + first], sig[HINT_POS + first + 1]);
        BOOST_CHECK(!mldsa::Verify(MESSAGE, sig, s.pk));
    }
    for (size_t pos{used}; pos < OMEGA; ++pos) {
        // A non-zero byte in an unused index slot. Every value is refused.
        for (unsigned value : {1U, 0x80U, 0xffU, unsigned{s.sig[HINT_POS + first]}}) {
            if (value == 0) continue;
            Signature sig{s.sig};
            sig[HINT_POS + pos] = static_cast<uint8_t>(value);
            BOOST_CHECK_MESSAGE(!mldsa::Verify(MESSAGE, sig, s.pk), "slot " << pos << " value " << value);
        }
    }

    // Malformed hints that do not decode at all.
    {
        // An index repeated: not strictly increasing.
        Signature sig{s.sig};
        sig[HINT_POS + first + 1] = sig[HINT_POS + first];
        BOOST_CHECK(!mldsa::Verify(MESSAGE, sig, s.pk));
    }
    {
        // More than OMEGA ones in total.
        Signature sig{s.sig};
        sig[HINT_POS + OMEGA + K - 1] = OMEGA + 1;
        BOOST_CHECK(!mldsa::Verify(MESSAGE, sig, s.pk));
        sig[HINT_POS + OMEGA + K - 1] = 0xff;
        BOOST_CHECK(!mldsa::Verify(MESSAGE, sig, s.pk));
    }
    {
        // Counts that decrease.
        Signature sig{s.sig};
        for (size_t i{0}; i + 1 < K; ++i) {
            if (counts[i] == 0) continue;
            sig[HINT_POS + OMEGA + i + 1] = counts[i] - 1;
            BOOST_CHECK_MESSAGE(!mldsa::Verify(MESSAGE, sig, s.pk), "count " << i + 1);
            sig[HINT_POS + OMEGA + i + 1] = counts[i + 1];
        }
        BOOST_CHECK(sig == s.sig);
    }
}

BOOST_AUTO_TEST_CASE(z_bound)
{
    // Signatures made by the independent Python implementation (test/functional/test_framework/mldsa.py)
    // with the key of seed 07...07. The invalid ones were made with the rejection on ||z|| skipped and
    // are valid in every other respect, so only the check ||z||inf < gamma1 - beta refuses them.
    std::array<uint8_t, mldsa::SEED_SIZE> seed;
    seed.fill(7);
    SecretKey sk;
    PublicKey pk;
    mldsa::KeyGenInternal(seed, sk, pk);
    const UniValue vectors{ReadVectors(json_tests::mldsa_44_edge)};
    unsigned valid{0}, invalid{0};
    for (const auto& test : vectors.getValues()) {
        const std::string name{test["name"].get_str()};
        BOOST_REQUIRE_EQUAL(test["pk"].get_str(), HexStr(pk));
        const Bytes msg{Hex(test, "message")}, sig{Hex(test, "signature")};
        const bool expected{test["testPassed"].get_bool()};
        BOOST_CHECK_MESSAGE(mldsa::Verify(msg, sig, pk) == expected, name);
        if (expected) {
            // The deterministic signature of the C++ signer is the same.
            Signature mine;
            BOOST_REQUIRE(mldsa::Sign(msg, sk, {}, {}, mine));
            BOOST_CHECK_MESSAGE(HexStr(mine) == test["signature"].get_str(), name);
        }
        ++(expected ? valid : invalid);
    }
    BOOST_CHECK_EQUAL(valid, 2U);
    BOOST_CHECK_EQUAL(invalid, 3U);
}

BOOST_AUTO_TEST_CASE(overlapping_buffers)
{
    // The signature is computed before it is written, so the buffers may overlap.
    const Signed s;
    Bytes buffer(mldsa::SECRET_KEY_SIZE + 64, 0x5a);
    std::copy(MESSAGE.begin(), MESSAGE.end(), buffer.begin() + 100);
    const std::span<uint8_t, mldsa::SIGNATURE_SIZE> sig{buffer.data(), mldsa::SIGNATURE_SIZE};
    BOOST_REQUIRE(mldsa::Sign(std::span{buffer}.subspan(100, MESSAGE.size()), s.sk, {}, {}, sig));
    BOOST_CHECK(std::equal(sig.begin(), sig.end(), s.sig.begin()));

    std::copy(s.sk.begin(), s.sk.end(), buffer.begin());
    const std::span<const uint8_t, mldsa::SECRET_KEY_SIZE> key_inside{buffer.data(), mldsa::SECRET_KEY_SIZE};
    BOOST_REQUIRE(mldsa::Sign(MESSAGE, key_inside, {}, {}, sig));
    BOOST_CHECK(std::equal(sig.begin(), sig.end(), s.sig.begin()));
}

BOOST_AUTO_TEST_SUITE_END()
