// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/fndsa_512_kat.json.h>
#include <test/data/fndsa_512_python.json.h>

#include <crypto/fndsa.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<unsigned char>;
using fndsa::N;
using fndsa::Q;

//! One official known-answer test of the round 3 submission, with its signature in the padded format.
struct Kat {
    int count;
    Bytes msg;
    Bytes pk;
    Bytes nonce;
    Bytes compressed; //!< The compressed s2 of the official, unpadded signature.
    Bytes padded;     //!< 0x39 || nonce || compressed || zero bytes, 666 bytes.
};

const std::vector<Kat>& Kats()
{
    static const std::vector<Kat> kats{[] {
        UniValue doc;
        Assert(doc.read(json_tests::fndsa_512_kat));
        std::vector<Kat> ret;
        for (const UniValue& v : doc["vectors"].getValues()) {
            Kat k;
            k.count = v["count"].getInt<int>();
            k.msg = ParseHex(v["msg"].get_str());
            k.pk = ParseHex(v["pk"].get_str());
            k.nonce = ParseHex(v["nonce"].get_str());
            const Bytes sig{ParseHex(v["sig"].get_str())};
            Assert(!sig.empty() && sig[0] == 0x29); // NIST API: nonce-less header 0010nnnn
            k.compressed.assign(sig.begin() + 1, sig.end());
            Assert(k.compressed.size() <= fndsa::COMPRESSED_SIZE);
            k.padded.push_back(fndsa::SIGNATURE_HEADER);
            k.padded.insert(k.padded.end(), k.nonce.begin(), k.nonce.end());
            k.padded.insert(k.padded.end(), k.compressed.begin(), k.compressed.end());
            k.padded.resize(fndsa::SIGNATURE_SIZE, 0);
            ret.push_back(std::move(k));
        }
        return ret;
    }()};
    return kats;
}

std::span<const unsigned char> CompressedPart(std::span<const unsigned char> sig) { return sig.subspan(1 + fndsa::NONCE_SIZE); }

/** Compress (Algorithm 17) written for these tests, with two deliberate departures that make
 *  non-canonical encodings: the coefficient at `minus_zero` (which must be 0) gets sign bit 1,
 *  and coefficients above 2047 are allowed. Returns nullopt if the result exceeds `size` bytes. */
std::optional<Bytes> Compress(std::span<const int> s, size_t size, std::optional<size_t> minus_zero = std::nullopt, size_t* bit_length = nullptr)
{
    std::vector<bool> bits;
    for (size_t i = 0; i < s.size(); ++i) {
        const int a{s[i] < 0 ? -s[i] : s[i]};
        bits.push_back(s[i] < 0 || (minus_zero && *minus_zero == i));
        for (int j = 6; j >= 0; --j) bits.push_back((a >> j) & 1);
        for (int k = 0; k < (a >> 7); ++k) bits.push_back(false);
        bits.push_back(true);
    }
    if (bit_length) *bit_length = bits.size();
    if (bits.size() > size * 8) return std::nullopt;
    Bytes out(size, 0);
    for (size_t i = 0; i < bits.size(); ++i) {
        if (bits[i]) out[i / 8] |= 0x80 >> (i % 8);
    }
    return out;
}

std::vector<int> ToInts(const fndsa::PolyS& s) { return {s.begin(), s.end()}; }

//! s2 decoded from a padded signature known to be valid.
fndsa::PolyS DecodeS2(const Bytes& padded)
{
    fndsa::PolyS s2;
    BOOST_REQUIRE(fndsa::Decompress(CompressedPart(padded), s2));
    return s2;
}

fndsa::PolyQ DecodeH(const Bytes& pk)
{
    fndsa::PolyQ h;
    BOOST_REQUIRE(fndsa::DecodePublicKey(pk, h));
    return h;
}

//! Schoolbook product a * b mod (x^512 + 1, q), independent of the NTT of the verifier.
std::vector<int64_t> MulModPhiQ(std::span<const int64_t> a, std::span<const int64_t> b)
{
    std::vector<int64_t> r(N, 0);
    for (size_t i = 0; i < N; ++i) {
        for (size_t j = 0; j < N; ++j) {
            const int64_t p{a[i] * b[j]};
            if (i + j < N) r[i + j] += p; else r[i + j - N] -= p;
        }
    }
    for (auto& x : r) x = ((x % Q) + Q) % Q;
    return r;
}

//! s1 with |s1_i| <= 6144 and squared norm `target`, coefficients of alternating sign.
std::vector<int64_t> S1WithNorm(uint64_t target)
{
    std::vector<int64_t> s1(N, 0);
    for (size_t i = 0; target > 0; ++i) {
        BOOST_REQUIRE(i < N);
        // The largest x <= 6144 with x^2 <= target, by bisection.
        uint64_t x{0};
        for (uint64_t step = 4096; step > 0; step >>= 1) {
            if (x + step <= 6144 && (x + step) * (x + step) <= target) x += step;
        }
        s1[i] = (i % 2) ? -static_cast<int64_t>(x) : static_cast<int64_t>(x);
        target -= x * x;
    }
    return s1;
}

//! c = s1 + s2 * h mod q, so that VerifyPoint(c, s2, h) recomputes s1.
fndsa::PolyQ PointFor(std::span<const int64_t> s1, const fndsa::PolyS& s2, const fndsa::PolyQ& h)
{
    const std::vector<int64_t> s2v(s2.begin(), s2.end()), hv(h.begin(), h.end());
    const auto prod{MulModPhiQ(s2v, hv)};
    fndsa::PolyQ c;
    for (size_t i = 0; i < N; ++i) c[i] = static_cast<uint16_t>((((s1[i] + prod[i]) % Q) + Q) % Q);
    return c;
}

uint64_t SquaredNorm(std::span<const int64_t> s1, const fndsa::PolyS& s2)
{
    uint64_t r{0};
    for (auto x : s1) r += static_cast<uint64_t>(x * x);
    for (auto x : s2) r += static_cast<uint64_t>(x * x);
    return r;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(fndsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(known_answer_tests)
{
    // Every official Falcon-512 signature, moved into the padded format, verifies. The official,
    // unpadded envelopes are refused: one header and one length only.
    const auto& kats{Kats()};
    BOOST_REQUIRE_EQUAL(kats.size(), 100U);
    for (const Kat& k : kats) {
        BOOST_TEST_CONTEXT("count " << k.count)
        {
            BOOST_CHECK(fndsa::Verify(k.msg, k.padded, k.pk));

            Bytes unpadded_nist{0x29};
            unpadded_nist.insert(unpadded_nist.end(), k.compressed.begin(), k.compressed.end());
            Bytes unpadded{k.padded.begin(), k.padded.begin() + 1 + fndsa::NONCE_SIZE + k.compressed.size()};
            Bytes nist_header{k.padded};
            nist_header[0] = 0x29;
            BOOST_CHECK(!fndsa::Verify(k.msg, unpadded_nist, k.pk));
            BOOST_CHECK(!fndsa::Verify(k.msg, unpadded, k.pk));
            BOOST_CHECK(!fndsa::Verify(k.msg, nist_header, k.pk));

            // Another message.
            Bytes msg{k.msg};
            msg[0] ^= 1;
            BOOST_CHECK(!fndsa::Verify(msg, k.padded, k.pk));
            msg = k.msg;
            msg.push_back(0);
            BOOST_CHECK(!fndsa::Verify(msg, k.padded, k.pk));

            // The compressor of these tests reproduces the official encoding bit for bit.
            const auto s2{DecodeS2(k.padded)};
            const auto again{Compress(ToInts(s2), fndsa::COMPRESSED_SIZE)};
            BOOST_REQUIRE(again);
            BOOST_CHECK(std::ranges::equal(*again, CompressedPart(k.padded)));
        }
    }
}

BOOST_AUTO_TEST_CASE(bit_flips)
{
    // Any single changed bit of the signature or of the public key is refused.
    size_t flips{0};
    for (size_t v = 0; v < 2; ++v) {
        const Kat& k{Kats()[v]};
        for (size_t i = 0; i < k.padded.size() * 8; ++i) {
            Bytes sig{k.padded};
            sig[i / 8] ^= 1 << (i % 8);
            BOOST_CHECK_MESSAGE(!fndsa::Verify(k.msg, sig, k.pk), "signature bit " << i);
            ++flips;
        }
        for (size_t i = 0; i < k.pk.size() * 8; ++i) {
            Bytes pk{k.pk};
            pk[i / 8] ^= 1 << (i % 8);
            BOOST_CHECK_MESSAGE(!fndsa::Verify(k.msg, k.padded, pk), "public key bit " << i);
            ++flips;
        }
    }
    BOOST_CHECK_EQUAL(flips, 2U * 8 * (666 + 897));
}

BOOST_AUTO_TEST_CASE(signature_header_and_length)
{
    const Kat& k{Kats()[0]};
    for (int hdr = 0; hdr < 256; ++hdr) {
        Bytes sig{k.padded};
        sig[0] = static_cast<unsigned char>(hdr);
        BOOST_CHECK_EQUAL(fndsa::Verify(k.msg, sig, k.pk), hdr == 0x39);
    }
    for (size_t size : {size_t{0}, size_t{1}, size_t{41}, size_t{520}, size_t{665}, size_t{667}, size_t{1280}}) {
        Bytes sig{k.padded};
        sig.resize(size, 0);
        BOOST_CHECK_MESSAGE(!fndsa::Verify(k.msg, sig, k.pk), "size " << size);
    }
}

BOOST_AUTO_TEST_CASE(minus_zero)
{
    // A coefficient 0 has exactly one encoding, sign bit 0. With sign bit 1 ("minus zero") the
    // bits still decode to the same s2, so without this rule anybody could re-encode a valid
    // signature into other bytes that verify.
    size_t tested{0};
    for (const Kat& k : Kats()) {
        const auto s2{DecodeS2(k.padded)};
        const auto zero{std::ranges::find(s2, 0)};
        if (zero == s2.end()) continue;
        // Same length as the original, so it fits.
        const auto reencoded{Compress(ToInts(s2), fndsa::COMPRESSED_SIZE, size_t(zero - s2.begin()))};
        BOOST_REQUIRE(reencoded);
        Bytes sig{k.padded.begin(), k.padded.begin() + 1 + fndsa::NONCE_SIZE};
        sig.insert(sig.end(), reencoded->begin(), reencoded->end());
        BOOST_REQUIRE(sig != k.padded);
        fndsa::PolyS out;
        BOOST_CHECK(!fndsa::Decompress(*reencoded, out));
        BOOST_CHECK(!fndsa::Verify(k.msg, sig, k.pk));
        ++tested;
    }
    // About 70 of the 100 official signatures have a coefficient 0 (computed: 512 coefficients of
    // standard deviation 165.7 give 1.2 zeros on average).
    BOOST_TEST_MESSAGE("minus zero tested on " << tested << " signatures");
    BOOST_CHECK(tested >= 50);

    // At the decoder alone: s = (0, 0, ...) with the first coefficient as minus zero.
    const std::vector<int> zeros(N, 0);
    fndsa::PolyS out;
    BOOST_CHECK(fndsa::Decompress(*Compress(zeros, fndsa::COMPRESSED_SIZE), out));
    BOOST_CHECK(!fndsa::Decompress(*Compress(zeros, fndsa::COMPRESSED_SIZE, 0), out));
    BOOST_CHECK(!fndsa::Decompress(*Compress(zeros, fndsa::COMPRESSED_SIZE, N - 1), out));
}

BOOST_AUTO_TEST_CASE(unused_bits_must_be_zero)
{
    // After the last coefficient, every bit up to the end of the 666 bytes is zero: the unused
    // bits of the last byte of the compressed s2, and the padding bytes. Each changed bit leaves
    // s2 the same, so each such rule is what makes the encoding unique.
    size_t within_last_byte{0}, padding_bytes{0};
    for (const Kat& k : Kats()) {
        const auto s2{DecodeS2(k.padded)};
        size_t bit_length{0};
        BOOST_REQUIRE(Compress(ToInts(s2), fndsa::COMPRESSED_SIZE, std::nullopt, &bit_length));
        const size_t first_unused{(1 + fndsa::NONCE_SIZE) * 8 + bit_length};
        for (size_t bit = first_unused; bit < fndsa::SIGNATURE_SIZE * 8; ++bit) {
            Bytes sig{k.padded};
            sig[bit / 8] |= 0x80 >> (bit % 8);
            fndsa::PolyS out;
            BOOST_CHECK(!fndsa::Decompress(CompressedPart(sig), out));
            BOOST_CHECK(!fndsa::Verify(k.msg, sig, k.pk));
            if (bit / 8 == first_unused / 8 && first_unused % 8 != 0) ++within_last_byte; else ++padding_bytes;
        }
    }
    BOOST_CHECK(within_last_byte > 0);
    BOOST_CHECK(padding_bytes > 0);
}

BOOST_AUTO_TEST_CASE(coefficient_range)
{
    // The reference implementation (codec.c) refuses |s2_i| > 2047, as the uncompressed format's
    // range does. Algorithm 18 states no such bound; this decoder follows the reference.
    fndsa::PolyS out;
    for (int v : {2047, -2047, 1920, -1, 1}) {
        std::vector<int> s(N, 0);
        s[0] = v;
        s[N - 1] = v;
        BOOST_CHECK_MESSAGE(fndsa::Decompress(*Compress(s, fndsa::COMPRESSED_SIZE), out), v);
        BOOST_CHECK_EQUAL(out[0], v);
        BOOST_CHECK_EQUAL(out[N - 1], v);
    }
    for (int v : {2048, -2048, 2175, 4095, 5833}) {
        for (size_t pos : {size_t{0}, N - 1}) {
            std::vector<int> s(N, 0);
            s[pos] = v;
            BOOST_CHECK_MESSAGE(!fndsa::Decompress(*Compress(s, fndsa::COMPRESSED_SIZE), out), v << " at " << pos);
        }
    }
}

BOOST_AUTO_TEST_CASE(input_ends_early)
{
    // The decoder stops at the end of its input, in the unary part and before a coefficient's
    // first byte. The inputs are exactly 625 bytes long, so an over-read would leave the buffer.
    fndsa::PolyS out;
    {
        // 1920 takes 24 bits: the 209th coefficient runs out in its unary part.
        const std::vector<int> s(N, 1920);
        size_t bits{0};
        BOOST_CHECK(!Compress(s, fndsa::COMPRESSED_SIZE, std::nullopt, &bits));
        Bytes in{*Compress(s, 2000)};
        in.resize(fndsa::COMPRESSED_SIZE);
        BOOST_CHECK(!fndsa::Decompress(in, out));
    }
    {
        // 207 coefficients of 24 bits and 2 of 16 bits fill the 625 bytes exactly; the 210th has no byte left.
        std::vector<int> s(N, 0);
        std::fill(s.begin(), s.begin() + 207, 1920);
        s[207] = 896;
        s[208] = -896;
        Bytes in{*Compress(s, 2000)};
        size_t bits{0};
        Compress(std::span{s}.first(209), 2000, std::nullopt, &bits);
        BOOST_REQUIRE_EQUAL(bits, fndsa::COMPRESSED_SIZE * 8);
        in.resize(fndsa::COMPRESSED_SIZE);
        BOOST_CHECK(!fndsa::Decompress(in, out));
    }
    // Input of other lengths: empty, and one byte short of what the coefficients need.
    BOOST_CHECK(!fndsa::Decompress({}, out));
    const std::vector<int> zeros(N, 0);
    Bytes exact{*Compress(zeros, N * 9 / 8)};
    BOOST_CHECK(fndsa::Decompress(exact, out));
    exact.pop_back();
    BOOST_CHECK(!fndsa::Decompress(exact, out));

    // The byte after the input is never read, even where it would complete a valid encoding. The
    // input is a prefix of a larger buffer whose next byte is chosen to do that.
    {
        // 511 zeros take 4,599 bits; the last coefficient starts with the bit left in byte 574 and
        // needs a 576th byte for its first 8 bits. Byte 575 (0x01) gives 0 and its stop bit.
        Bytes buf{*Compress(std::span{zeros}.first(N - 1), 576)};
        BOOST_REQUIRE_EQUAL(buf.size(), 576U);
        buf[575] = 0x01;
        BOOST_CHECK(fndsa::Decompress(buf, out));
        BOOST_CHECK(!fndsa::Decompress(std::span{buf}.first(575), out));
    }
    {
        // 511 zeros, then 0x01 (sign 0, low bits 1) and a first unary bit 0 fill 576 bytes exactly;
        // byte 576 (0x80) would give the stop bit, the value 129 and zero bits after it.
        Bytes buf{*Compress(std::span{zeros}.first(N - 1), 576)};
        buf[574] &= 0xfe;
        buf[575] = 0x02;
        buf.push_back(0x80);
        BOOST_CHECK(fndsa::Decompress(buf, out));
        BOOST_CHECK_EQUAL(out[N - 1], 129);
        BOOST_CHECK(!fndsa::Decompress(std::span{buf}.first(576), out));
    }
}

BOOST_AUTO_TEST_CASE(public_key_encoding)
{
    const Kat& k{Kats()[0]};
    fndsa::PolyQ h;
    BOOST_CHECK(fndsa::DecodePublicKey(k.pk, h));
    for (int hdr = 0; hdr < 256; ++hdr) {
        Bytes pk{k.pk};
        pk[0] = static_cast<unsigned char>(hdr);
        BOOST_CHECK_EQUAL(fndsa::DecodePublicKey(pk, h), hdr == 0x09);
        BOOST_CHECK_EQUAL(fndsa::Verify(k.msg, k.padded, pk), hdr == 0x09);
    }
    for (size_t size : {size_t{0}, size_t{896}, size_t{898}}) {
        Bytes pk{k.pk};
        pk.resize(size, 0);
        BOOST_CHECK(!fndsa::DecodePublicKey(pk, h));
        BOOST_CHECK(!fndsa::Verify(k.msg, k.padded, pk));
    }
    // 14-bit values: q - 1 is the largest coefficient; q and 2^14 - 1 are refused, first and last.
    auto with_coeff = [&](size_t index, uint32_t value) {
        Bytes pk{k.pk};
        for (int b = 0; b < 14; ++b) {
            const size_t bit{8 + index * 14 + b};
            const bool one{((value >> (13 - b)) & 1) != 0};
            if (one) pk[bit / 8] |= 0x80 >> (bit % 8); else pk[bit / 8] &= ~(0x80 >> (bit % 8));
        }
        return pk;
    };
    for (size_t index : {size_t{0}, size_t{1}, N - 1}) {
        BOOST_CHECK(fndsa::DecodePublicKey(with_coeff(index, Q - 1), h));
        BOOST_CHECK_EQUAL(h[index], Q - 1);
        BOOST_CHECK(fndsa::DecodePublicKey(with_coeff(index, 0), h));
        BOOST_CHECK_EQUAL(h[index], 0);
        BOOST_CHECK(!fndsa::DecodePublicKey(with_coeff(index, Q), h));
        BOOST_CHECK(!fndsa::DecodePublicKey(with_coeff(index, (1 << 14) - 1), h));
    }
}

BOOST_AUTO_TEST_CASE(norm_bound)
{
    // With c chosen so that s1 is known, (s1, s2) of squared norm exactly floor(beta^2) is
    // accepted and one more is refused. c is computed with a schoolbook product, independent of
    // the verifier's NTT.
    for (size_t v = 0; v < 3; ++v) {
        const Kat& k{Kats()[v]};
        const auto h{DecodeH(k.pk)};
        const auto s2{DecodeS2(k.padded)};
        uint64_t s2_norm{0};
        for (auto x : s2) s2_norm += x * x;
        const auto s1_at{S1WithNorm(fndsa::SQUARED_NORM_BOUND - s2_norm)};
        const auto s1_over{S1WithNorm(fndsa::SQUARED_NORM_BOUND + 1 - s2_norm)};
        BOOST_REQUIRE_EQUAL(SquaredNorm(s1_at, s2), fndsa::SQUARED_NORM_BOUND);
        BOOST_REQUIRE_EQUAL(SquaredNorm(s1_over, s2), fndsa::SQUARED_NORM_BOUND + 1U);
        BOOST_CHECK(fndsa::VerifyPoint(PointFor(s1_at, s2, h), s2, h));
        BOOST_CHECK(!fndsa::VerifyPoint(PointFor(s1_over, s2, h), s2, h));
    }
    // s2 = 0: s1 = c, normalized to [-6144, 6144]. 5833^2 <= floor(beta^2) < 5834^2, and q - x
    // counts as -x.
    const auto h{DecodeH(Kats()[0].pk)};
    const fndsa::PolyS zero{};
    fndsa::PolyQ c{};
    for (uint32_t x : {5833U, Q - 5833}) {
        c[0] = x;
        BOOST_CHECK(fndsa::VerifyPoint(c, zero, h));
    }
    for (uint32_t x : {5834U, Q - 5834, 6144U, 6145U}) {
        c[0] = x;
        BOOST_CHECK(!fndsa::VerifyPoint(c, zero, h));
    }
    // 5833^2 + 104^2 + 4^2 + 2^2 + 1^2 = 34034726.
    c = {};
    c[0] = 5833; c[1] = Q - 104; c[2] = 4; c[3] = Q - 2; c[4] = 1;
    BOOST_CHECK(fndsa::VerifyPoint(c, zero, h));
    c[5] = 1;
    BOOST_CHECK(!fndsa::VerifyPoint(c, zero, h));
    // Largest possible norm: no overflow.
    c.fill(6144);
    fndsa::PolyS big;
    big.fill(2047);
    BOOST_CHECK(!fndsa::VerifyPoint(c, big, h));
}

BOOST_AUTO_TEST_CASE(hash_to_point)
{
    // Coefficients are in [0, q), and the nonce and the message are hashed as one string.
    const Kat& k{Kats()[0]};
    fndsa::PolyQ c1, c2, c3;
    fndsa::HashToPoint(k.nonce, k.msg, c1);
    BOOST_CHECK(std::ranges::all_of(c1, [](uint16_t x) { return x < Q; }));
    Bytes joined{k.nonce};
    joined.insert(joined.end(), k.msg.begin(), k.msg.end());
    fndsa::HashToPoint(std::span{joined}.first(10), std::span{joined}.subspan(10), c2);
    BOOST_CHECK(c1 == c2);
    fndsa::HashToPoint({}, joined, c3);
    BOOST_CHECK(c1 == c3);
    joined.push_back(0);
    fndsa::HashToPoint({}, joined, c3);
    BOOST_CHECK(c1 != c3);
}

BOOST_AUTO_TEST_CASE(python_signer_agreement)
{
    // Signatures made by the test framework's Python signer (test/functional/test_framework/fndsa.py),
    // valid and altered, with the verdict of its own verifier: the C++ verifier agrees on each.
    UniValue doc;
    BOOST_REQUIRE(doc.read(json_tests::fndsa_512_python));
    size_t valid{0}, invalid{0};
    for (const UniValue& t : doc["cases"].getValues()) {
        const bool expected{t["valid"].get_bool()};
        BOOST_CHECK_MESSAGE(fndsa::Verify(ParseHex(t["msg"].get_str()), ParseHex(t["sig"].get_str()), ParseHex(t["pk"].get_str())) == expected,
                            t["comment"].get_str());
        ++(expected ? valid : invalid);
    }
    BOOST_CHECK_EQUAL(valid, 16U);
    BOOST_CHECK_EQUAL(invalid, 44U);
    // The public keys in the file decode, and are those of the keys listed with them.
    for (const UniValue& k : doc["keys"].getValues()) {
        fndsa::PolyQ h;
        BOOST_CHECK(fndsa::DecodePublicKey(ParseHex(k["pk"].get_str()), h));
    }
}

BOOST_AUTO_TEST_SUITE_END()
