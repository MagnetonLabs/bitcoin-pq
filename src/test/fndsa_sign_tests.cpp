// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/fndsa_512_kat.json.h>
#include <test/data/fndsa_512_kat_seeds.json.h>

#include <crypto/aes.h>
#include <crypto/fndsa.h>
#include <crypto/fndsa_sign.h>
#include <crypto/sha256.h>
#include <random.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<unsigned char>;

/**
 * The AES-256 CTR DRBG of the NIST known-answer test generator (KAT/generator/katrng.c of the Falcon
 * round 3 package: randombytes_init without personalization, and randombytes), on the AES-256 of
 * src/crypto/aes.h. For tests only.
 */
class KatDrbg
{
    std::array<unsigned char, 32> m_key{};
    std::array<unsigned char, 16> m_v{};

    static void Increment(std::array<unsigned char, 16>& v)
    {
        for (int j = 15; j >= 0; --j) {
            if (v[j] == 0xff) {
                v[j] = 0x00;
            } else {
                ++v[j];
                break;
            }
        }
    }

    void Update(const unsigned char* provided)
    {
        unsigned char temp[48];
        const AES256Encrypt aes{m_key.data()};
        for (int i = 0; i < 3; ++i) {
            Increment(m_v);
            aes.Encrypt(temp + 16 * i, m_v.data());
        }
        if (provided) {
            for (int i = 0; i < 48; ++i) temp[i] ^= provided[i];
        }
        std::memcpy(m_key.data(), temp, 32);
        std::memcpy(m_v.data(), temp + 32, 16);
    }

public:
    explicit KatDrbg(std::span<const unsigned char> seed)
    {
        Assert(seed.size() == 48);
        Update(seed.data());
    }

    void Generate(std::span<unsigned char> out)
    {
        {
            const AES256Encrypt aes{m_key.data()};
            unsigned char block[16];
            while (!out.empty()) {
                Increment(m_v);
                aes.Encrypt(block, m_v.data());
                const size_t n{std::min<size_t>(16, out.size())};
                std::memcpy(out.data(), block, n);
                out = out.subspan(n);
            }
        }
        Update(nullptr);
    }
};

//! One known-answer test of the round 3 submission: the generator seed, the expected public key,
//! the SHA256 of the expected secret key, the message, and the expected signature in padded form.
struct Kat {
    int count;
    Bytes seed;
    std::string sk_sha256;
    Bytes msg;
    Bytes pk;
    Bytes padded;
};

const std::vector<Kat>& Kats()
{
    static const std::vector<Kat> kats{[] {
        UniValue doc, seeds;
        Assert(doc.read(json_tests::fndsa_512_kat));
        Assert(seeds.read(json_tests::fndsa_512_kat_seeds));
        Assert(doc["rsp_sha256"].get_str() == seeds["rsp_sha256"].get_str());
        const auto& v{doc["vectors"].getValues()};
        const auto& s{seeds["vectors"].getValues()};
        Assert(v.size() == 100 && s.size() == 100);
        std::vector<Kat> ret;
        for (size_t i = 0; i < v.size(); ++i) {
            Assert(v[i]["count"].getInt<int>() == s[i]["count"].getInt<int>());
            Kat k;
            k.count = v[i]["count"].getInt<int>();
            k.seed = ParseHex(s[i]["seed"].get_str());
            k.sk_sha256 = s[i]["sk_sha256"].get_str();
            k.msg = ParseHex(v[i]["msg"].get_str());
            k.pk = ParseHex(v[i]["pk"].get_str());
            const Bytes nonce{ParseHex(v[i]["nonce"].get_str())};
            const Bytes sig{ParseHex(v[i]["sig"].get_str())};
            Assert(!sig.empty() && sig[0] == 0x29); // NIST API: header 0010nnnn, then the compressed s2
            k.padded.push_back(fndsa::SIGNATURE_HEADER);
            k.padded.insert(k.padded.end(), nonce.begin(), nonce.end());
            k.padded.insert(k.padded.end(), sig.begin() + 1, sig.end());
            k.padded.resize(fndsa::SIGNATURE_SIZE, 0);
            ret.push_back(std::move(k));
        }
        return ret;
    }()};
    return kats;
}

std::string Sha256Hex(std::span<const unsigned char> data)
{
    unsigned char out[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(out);
    return HexStr(out);
}

struct FalconKeyPair {
    std::array<unsigned char, fndsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, fndsa::PUBLIC_KEY_SIZE> pk;
};

FalconKeyPair MakeKey(std::span<const unsigned char, fndsa::KEYGEN_SEED_SIZE> seed)
{
    FalconKeyPair kp;
    fndsa::KeyGen(seed, kp.sk, kp.pk);
    return kp;
}

//! Bytes of the compressed s2 before the zero padding (the last non-zero byte and those before it).
size_t CompressedLength(std::span<const unsigned char, fndsa::SIGNATURE_SIZE> sig)
{
    size_t len{fndsa::SIGNATURE_SIZE};
    while (len > 1 + fndsa::NONCE_SIZE && sig[len - 1] == 0) --len;
    return len - 1 - fndsa::NONCE_SIZE;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(fndsa_sign_tests, BasicTestingSetup)

// Key generation and signing reproduce the 100 official known-answer tests: from each generator
// seed, the DRBG gives the 48 key generation bytes, then the 40-byte nonce and the 48-byte sampler
// seed, as crypto_sign_keypair and crypto_sign of the reference draw them. The public key, the
// secret key (by its SHA256) and the signature (converted to the padded format) must all match.
BOOST_AUTO_TEST_CASE(known_answer_tests)
{
    for (const Kat& k : Kats()) {
        KatDrbg drbg{k.seed};
        std::array<unsigned char, fndsa::KEYGEN_SEED_SIZE> kg_seed;
        drbg.Generate(kg_seed);
        const FalconKeyPair kp{MakeKey(kg_seed)};
        BOOST_CHECK_MESSAGE(std::ranges::equal(kp.pk, k.pk), "public key of count " << k.count);
        BOOST_CHECK_MESSAGE(Sha256Hex(kp.sk) == k.sk_sha256, "secret key of count " << k.count);

        std::array<unsigned char, fndsa::PUBLIC_KEY_SIZE> pk2;
        BOOST_CHECK(fndsa::PublicKeyFromSecretKey(kp.sk, pk2));
        BOOST_CHECK(pk2 == kp.pk);

        std::array<unsigned char, fndsa::NONCE_SIZE> nonce;
        std::array<unsigned char, fndsa::SIGN_SEED_SIZE> sign_seed;
        drbg.Generate(nonce);
        drbg.Generate(sign_seed);
        std::array<unsigned char, fndsa::SIGNATURE_SIZE> sig;
        BOOST_CHECK(fndsa::Sign(kp.sk, k.msg, nonce, sign_seed, sig));
        BOOST_CHECK_MESSAGE(std::ranges::equal(sig, k.padded), "signature of count " << k.count);
        BOOST_CHECK(fndsa::Verify(k.msg, sig, kp.pk));
    }
}

// 1,000 signatures of random 32-byte messages under 20 keys from random seeds all verify with the
// verifier of the consensus code, and none verifies for another message or under another key.
BOOST_AUTO_TEST_CASE(sign_then_verify)
{
    constexpr int KEYS{20};
    constexpr int MESSAGES_PER_KEY{50};
    std::vector<FalconKeyPair> keys;
    for (int i = 0; i < KEYS; ++i) {
        std::array<unsigned char, fndsa::KEYGEN_SEED_SIZE> seed;
        m_rng.fillrand(std::as_writable_bytes(std::span{seed}));
        keys.push_back(MakeKey(seed));
        BOOST_CHECK_EQUAL(keys.back().pk[0], fndsa::PUBLIC_KEY_HEADER);
        BOOST_CHECK_EQUAL(keys.back().sk[0], fndsa::SECRET_KEY_HEADER);
    }
    int verified{0};
    for (int i = 0; i < KEYS; ++i) {
        for (int j = 0; j < MESSAGES_PER_KEY; ++j) {
            const auto msg{m_rng.randbytes<unsigned char>(32)};
            std::array<unsigned char, fndsa::NONCE_SIZE> nonce;
            std::array<unsigned char, fndsa::SIGN_SEED_SIZE> seed;
            m_rng.fillrand(std::as_writable_bytes(std::span{nonce}));
            m_rng.fillrand(std::as_writable_bytes(std::span{seed}));
            std::array<unsigned char, fndsa::SIGNATURE_SIZE> sig;
            BOOST_REQUIRE(fndsa::Sign(keys[i].sk, msg, nonce, seed, sig));
            BOOST_CHECK_EQUAL(sig[0], fndsa::SIGNATURE_HEADER);
            BOOST_CHECK(std::ranges::equal(std::span{sig}.subspan(1, fndsa::NONCE_SIZE), nonce));
            if (fndsa::Verify(msg, sig, keys[i].pk)) ++verified;
            auto other{msg};
            other[j % 32] ^= 1;
            BOOST_CHECK(!fndsa::Verify(other, sig, keys[i].pk));
            BOOST_CHECK(!fndsa::Verify(msg, sig, keys[(i + 1) % KEYS].pk));
        }
    }
    BOOST_CHECK_EQUAL(verified, KEYS * MESSAGES_PER_KEY);
}

// The same inputs give the same signature; another nonce or another sampler seed gives another
// signature that verifies too.
BOOST_AUTO_TEST_CASE(randomness_inputs)
{
    std::array<unsigned char, fndsa::KEYGEN_SEED_SIZE> kg_seed{};
    kg_seed[0] = 1;
    const FalconKeyPair kp{MakeKey(kg_seed)};
    const FalconKeyPair kp2{MakeKey(kg_seed)};
    BOOST_CHECK(kp.sk == kp2.sk && kp.pk == kp2.pk);
    kg_seed[47] = 1;
    BOOST_CHECK(MakeKey(kg_seed).pk != kp.pk);

    const Bytes msg(32, 0x5a);
    std::array<unsigned char, fndsa::NONCE_SIZE> nonce{};
    std::array<unsigned char, fndsa::SIGN_SEED_SIZE> seed{};
    std::array<unsigned char, fndsa::SIGNATURE_SIZE> a, b, c, d;
    BOOST_REQUIRE(fndsa::Sign(kp.sk, msg, nonce, seed, a));
    BOOST_REQUIRE(fndsa::Sign(kp.sk, msg, nonce, seed, b));
    BOOST_CHECK(a == b);
    seed[0] = 1;
    BOOST_REQUIRE(fndsa::Sign(kp.sk, msg, nonce, seed, c));
    BOOST_CHECK(c != a);
    BOOST_CHECK(std::ranges::equal(std::span{c}.first(1 + fndsa::NONCE_SIZE), std::span{a}.first(1 + fndsa::NONCE_SIZE)));
    nonce[0] = 1;
    BOOST_REQUIRE(fndsa::Sign(kp.sk, msg, nonce, seed, d));
    BOOST_CHECK(d != c);
    for (const auto& s : {a, c, d}) BOOST_CHECK(fndsa::Verify(msg, s, kp.pk));
}

// When the compressed s2 does not fit, sampling is repeated until it does. The real limit (625
// bytes) is exceeded about once in 10^8 attempts, so the test lowers it to 612 bytes, below the
// median length of a signature.
BOOST_AUTO_TEST_CASE(repeat_until_it_fits)
{
    constexpr size_t LIMIT{612};
    std::array<unsigned char, fndsa::KEYGEN_SEED_SIZE> kg_seed{};
    kg_seed[0] = 2;
    const FalconKeyPair kp{MakeKey(kg_seed)};
    unsigned total_attempts{0};
    unsigned repeated{0};
    for (int i = 0; i < 20; ++i) {
        const auto msg{m_rng.randbytes<unsigned char>(32)};
        std::array<unsigned char, fndsa::NONCE_SIZE> nonce;
        std::array<unsigned char, fndsa::SIGN_SEED_SIZE> seed;
        m_rng.fillrand(std::as_writable_bytes(std::span{nonce}));
        m_rng.fillrand(std::as_writable_bytes(std::span{seed}));
        std::array<unsigned char, fndsa::SIGNATURE_SIZE> sig;
        unsigned attempts{0};
        BOOST_REQUIRE(fndsa::detail::SignPadded(kp.sk, msg, nonce, seed, sig, LIMIT, &attempts));
        BOOST_CHECK_GE(attempts, 1U);
        BOOST_CHECK_LE(CompressedLength(sig), LIMIT);
        BOOST_CHECK(fndsa::Verify(msg, sig, kp.pk));
        total_attempts += attempts;
        if (attempts > 1) ++repeated;
        // At the real limit the first attempt fits, with the same nonce and seed.
        std::array<unsigned char, fndsa::SIGNATURE_SIZE> sig2;
        attempts = 0;
        BOOST_REQUIRE(fndsa::detail::SignPadded(kp.sk, msg, nonce, seed, sig2, fndsa::COMPRESSED_SIZE, &attempts));
        BOOST_CHECK_EQUAL(attempts, 1U);
        if (CompressedLength(sig2) <= LIMIT) BOOST_CHECK(sig2 == sig);
    }
    BOOST_CHECK_GT(repeated, 0U);
    BOOST_TEST_MESSAGE("repeat_until_it_fits: " << total_attempts << " attempts for 20 signatures at " << LIMIT << " bytes, " << repeated << " repeated");
}

// A secret key that is not a valid encoding is refused.
BOOST_AUTO_TEST_CASE(invalid_secret_keys)
{
    std::array<unsigned char, fndsa::KEYGEN_SEED_SIZE> kg_seed{};
    const FalconKeyPair kp{MakeKey(kg_seed)};
    const Bytes msg(32, 1);
    const std::array<unsigned char, fndsa::NONCE_SIZE> nonce{};
    const std::array<unsigned char, fndsa::SIGN_SEED_SIZE> seed{};
    std::array<unsigned char, fndsa::SIGNATURE_SIZE> sig;
    std::array<unsigned char, fndsa::PUBLIC_KEY_SIZE> pk;
    BOOST_CHECK(fndsa::Sign(kp.sk, msg, nonce, seed, sig));

    for (unsigned header : {0x00U, 0x09U, 0x39U, 0x50U, 0x58U, 0x5aU, 0xd9U}) {
        auto bad{kp.sk};
        bad[0] = static_cast<unsigned char>(header);
        BOOST_CHECK(!fndsa::Sign(bad, msg, nonce, seed, sig));
        BOOST_CHECK(!fndsa::PublicKeyFromSecretKey(bad, pk));
    }
    // A coefficient of f equal to -32, which the 6-bit trimmed encoding forbids.
    auto bad{kp.sk};
    bad[1] = static_cast<unsigned char>(0x80 | (kp.sk[1] & 0x03));
    BOOST_CHECK(!fndsa::Sign(bad, msg, nonce, seed, sig));
    // All-zero f, g and F: f is not invertible.
    std::array<unsigned char, fndsa::SECRET_KEY_SIZE> zero{};
    zero[0] = fndsa::SECRET_KEY_HEADER;
    BOOST_CHECK(!fndsa::Sign(zero, msg, nonce, seed, sig));
    BOOST_CHECK(!fndsa::PublicKeyFromSecretKey(zero, pk));
}

BOOST_AUTO_TEST_SUITE_END()
