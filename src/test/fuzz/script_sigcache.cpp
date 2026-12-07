// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <crypto/shrincs.h>
#include <crypto/slhdsa.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/sigcache.h>
#include <span.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace {
//! A valid SLH-DSA signature, so that the accepting path and a cache hit are reached.
struct ValidSLHDSASignature {
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk;
    uint256 sighash{uint256::ONE};
    std::array<uint8_t, slhdsa::SIGNATURE_SIZE> sig;
};
const ValidSLHDSASignature* g_valid_slhdsa;

//! Valid SHRINCS signatures of one key: the first stateful one and a stateless one.
struct ValidSHRINCSSignatures {
    std::array<uint8_t, shrincs::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, shrincs::PUBLIC_KEY_SIZE> pk;
    uint256 sighash{uint256::ONE};
    std::array<std::vector<uint8_t>, 2> sigs;
};
const ValidSHRINCSSignatures* g_valid_shrincs;
} // namespace

void initialize_script_sigcache()
{
    static const auto testing_setup = MakeNoLogFileContext<>();
    static ValidSLHDSASignature valid;
    const std::array<uint8_t, slhdsa::N> sk_seed{1}, sk_prf{2}, pk_seed{3};
    slhdsa::KeyGenInternal(sk_seed, sk_prf, pk_seed, valid.sk, valid.pk);
    const bool signed_ok{slhdsa::Sign(valid.sighash, valid.sk, /*ctx=*/{}, /*addrnd=*/{}, valid.sig)};
    assert(signed_ok);
    g_valid_slhdsa = &valid;

    static ValidSHRINCSSignatures valid_shrincs;
    const std::array<uint8_t, shrincs::SEED_SIZE> seed{1, 2, 3};
    const bool keygen_ok{shrincs::KeyGen(seed, shrincs::DEFAULT_STRUCTURE, valid_shrincs.sk, valid_shrincs.pk)};
    assert(keygen_ok);
    const bool stateful_ok{shrincs::SignWithCounter(valid_shrincs.sighash, valid_shrincs.sk, /*ctx=*/{}, /*counter=*/0, /*addrnd=*/{}, valid_shrincs.sigs[0])};
    const bool stateless_ok{shrincs::SignWithCounter(valid_shrincs.sighash, valid_shrincs.sk, /*ctx=*/{}, /*counter=*/std::nullopt, /*addrnd=*/{}, valid_shrincs.sigs[1])};
    assert(stateful_ok && stateless_ok);
    assert(valid_shrincs.sigs[0].size() == shrincs::STATEFUL_SIGNATURE_SIZE_MIN && valid_shrincs.sigs[1].size() == shrincs::STATELESS_SIGNATURE_SIZE);
    g_valid_shrincs = &valid_shrincs;
}

FUZZ_TARGET(script_sigcache, .init = initialize_script_sigcache)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    const auto max_sigcache_bytes{fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, DEFAULT_SIGNATURE_CACHE_BYTES)};
    SignatureCache signature_cache{max_sigcache_bytes};

    const std::optional<CMutableTransaction> mutable_transaction = ConsumeDeserializable<CMutableTransaction>(fuzzed_data_provider, TX_WITH_WITNESS);
    const CTransaction tx{mutable_transaction ? *mutable_transaction : CMutableTransaction{}};
    const unsigned int n_in = fuzzed_data_provider.ConsumeIntegral<unsigned int>();
    const CAmount amount = ConsumeMoney(fuzzed_data_provider);
    const bool store = fuzzed_data_provider.ConsumeBool();
    PrecomputedTransactionData tx_data;
    CachingTransactionSignatureChecker caching_transaction_signature_checker{mutable_transaction ? &tx : nullptr, n_in, amount, store, signature_cache, tx_data};
    if (fuzzed_data_provider.ConsumeBool()) {
        const auto random_bytes = fuzzed_data_provider.ConsumeBytes<unsigned char>(64);
        const XOnlyPubKey pub_key(ConsumeUInt256(fuzzed_data_provider));
        if (random_bytes.size() == 64) {
            (void)caching_transaction_signature_checker.VerifySchnorrSignature(random_bytes, pub_key, ConsumeUInt256(fuzzed_data_provider));
        }
    } else {
        const auto random_bytes = ConsumeRandomLengthByteVector(fuzzed_data_provider);
        const auto pub_key = ConsumeDeserializable<CPubKey>(fuzzed_data_provider);
        if (pub_key) {
            if (!random_bytes.empty()) {
                (void)caching_transaction_signature_checker.VerifyECDSASignature(random_bytes, *pub_key, ConsumeUInt256(fuzzed_data_provider));
            }
        }
    }
    if (fuzzed_data_provider.ConsumeBool()) {
        // The valid signature, with any of its parts changed in one byte or none.
        std::vector<unsigned char> sig{g_valid_slhdsa->sig.begin(), g_valid_slhdsa->sig.end()};
        std::vector<unsigned char> pub_key{g_valid_slhdsa->pk.begin(), g_valid_slhdsa->pk.end()};
        uint256 sighash{g_valid_slhdsa->sighash};
        if (fuzzed_data_provider.ConsumeBool()) sig[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)] ^= fuzzed_data_provider.ConsumeIntegral<uint8_t>();
        if (fuzzed_data_provider.ConsumeBool()) pub_key[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, pub_key.size() - 1)] ^= fuzzed_data_provider.ConsumeIntegral<uint8_t>();
        if (fuzzed_data_provider.ConsumeBool()) sighash.data()[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 31)] ^= fuzzed_data_provider.ConsumeIntegral<uint8_t>();
        // Whether the result comes from the cache or not, it is the result of the verification.
        const bool valid{slhdsa::Verify(sighash, sig, pub_key)};
        for (int i{0}; i < 3; ++i) {
            assert(caching_transaction_signature_checker.VerifySLHDSASignature(sig, pub_key, sighash) == valid);
        }
        // A changed signature is never accepted because the unchanged one is in the cache.
        std::vector<unsigned char> other{sig};
        other[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, other.size() - 1)] ^= 0x01;
        assert(caching_transaction_signature_checker.VerifySLHDSASignature(other, pub_key, sighash) == slhdsa::Verify(sighash, other, pub_key));
    }
    if (fuzzed_data_provider.ConsumeBool()) {
        // The same for a valid SHRINCS signature, stateful or stateless.
        std::vector<unsigned char> sig{g_valid_shrincs->sigs[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, g_valid_shrincs->sigs.size() - 1)]};
        std::vector<unsigned char> pub_key{g_valid_shrincs->pk.begin(), g_valid_shrincs->pk.end()};
        uint256 sighash{g_valid_shrincs->sighash};
        if (fuzzed_data_provider.ConsumeBool()) sig[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)] ^= fuzzed_data_provider.ConsumeIntegral<uint8_t>();
        if (fuzzed_data_provider.ConsumeBool()) pub_key[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, pub_key.size() - 1)] ^= fuzzed_data_provider.ConsumeIntegral<uint8_t>();
        if (fuzzed_data_provider.ConsumeBool()) sighash.data()[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 31)] ^= fuzzed_data_provider.ConsumeIntegral<uint8_t>();
        const bool valid{shrincs::Verify(sighash, sig, pub_key)};
        for (int i{0}; i < 3; ++i) {
            assert(caching_transaction_signature_checker.VerifySHRINCSSignature(sig, pub_key, sighash) == valid);
        }
        std::vector<unsigned char> other{sig};
        other[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, other.size() - 1)] ^= 0x01;
        assert(caching_transaction_signature_checker.VerifySHRINCSSignature(other, pub_key, sighash) == shrincs::Verify(sighash, other, pub_key));
        // An entry of the SHRINCS cache is never taken for an SLH-DSA signature of the same bytes.
        assert(!caching_transaction_signature_checker.VerifySLHDSASignature(sig, pub_key, sighash));
    }
}
