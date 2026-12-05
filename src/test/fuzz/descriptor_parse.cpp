// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <key_io.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util/descriptor.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

//! The converter of mocked descriptors, needs to be initialized when the target is.
MockedDescriptorConverter MOCKED_DESC_CONVERTER;

//! Making an SLH-DSA key from a private key takes about 10 ms, a thousand times more than a
//! secp256k1 key. Whether a descriptor has more slh() keys than are useful to try.
static bool HasTooManySLHKeys(std::string_view descriptor)
{
    static constexpr std::string_view SLH{"slh("};
    int count{0};
    for (size_t pos{descriptor.find(SLH)}; pos != std::string_view::npos; pos = descriptor.find(SLH, pos + SLH.size())) {
        if (++count > 2) return true;
    }
    return false;
}

/** Test a successfully parsed descriptor. */
static void TestDescriptor(const Descriptor& desc, FlatSigningProvider& sig_provider, std::string& dummy, std::optional<bool>& is_ranged, std::optional<bool>& is_solvable)
{
    // Trivial helpers.
    (void)desc.IsRange();
    (void)desc.IsSingleType();
    (void)desc.GetOutputType();

    if (is_ranged.has_value()) {
        assert(desc.IsRange() == *is_ranged);
    } else {
        is_ranged = desc.IsRange();
    }
    if (is_solvable.has_value()) {
        assert(desc.IsSolvable() == *is_solvable);
    } else {
        is_solvable = desc.IsSolvable();
    }

    // Serialization to string representation.
    (void)desc.ToString();
    (void)desc.ToPrivateString(sig_provider, dummy);
    (void)desc.ToNormalizedString(sig_provider, dummy);

    // Serialization to Script.
    DescriptorCache cache;
    std::vector<CScript> out_scripts;
    (void)desc.Expand(0, sig_provider, out_scripts, sig_provider, &cache);
    (void)desc.ExpandPrivate(0, sig_provider, sig_provider);
    (void)desc.ExpandFromCache(0, cache, out_scripts, sig_provider);

    // If we could serialize to script we must be able to infer using the same provider.
    if (!out_scripts.empty()) {
        const auto inferred{InferDescriptor(out_scripts.back(), sig_provider)};
        assert(inferred);
        // The output of mr() is described as mr() again (and not as its address), which gives the
        // same script. Not if a leaf is in the tree twice: the signing provider has one control
        // block for such a leaf, which is not enough to find the tree again. Each leaf of mr() has
        // one key, so then the tree has fewer leaves that are known than the descriptor has keys.
        if (desc.ToString().starts_with("mr(")) {
            const CScript& script{out_scripts.back()};
            assert(script.IsPayToMerkleRoot());
            P2MRSpendData spenddata;
            assert(sig_provider.GetP2MRSpendData(uint256{std::span<const unsigned char>{script}.subspan(2)}, spenddata));
            if (spenddata.scripts.size() == desc.GetKeyCount()) {
                assert(inferred->ToString().starts_with("mr("));
                FlatSigningProvider inferred_provider;
                std::vector<CScript> inferred_scripts;
                assert(inferred->Expand(0, DUMMY_SIGNING_PROVIDER, inferred_scripts, inferred_provider));
                assert(inferred_scripts.size() == 1 && inferred_scripts[0] == script);
            } else {
                assert(spenddata.scripts.size() < desc.GetKeyCount());
            }
        }

        // The ScriptSize() must match the size of the serialized Script. (ScriptSize() is set for all descs but 'combo()'.)
        const bool is_combo{!desc.IsSingleType()};
        assert(is_combo || desc.ScriptSize() == out_scripts.back().size());
    }

    const auto max_sat_maxsig{desc.MaxSatisfactionWeight(true)};
    const auto max_sat_nonmaxsig{desc.MaxSatisfactionWeight(false)};
    // Whether an estimate is available must not depend on the signature-size
    // assumption, and assuming non-max-size signatures must never increase it.
    assert(max_sat_maxsig.has_value() == max_sat_nonmaxsig.has_value());
    assert(max_sat_nonmaxsig <= max_sat_maxsig);
    const auto max_elems{desc.MaxSatisfactionElems()};
    // We must be able to estimate the max satisfaction size for any solvable descriptor (but combo).
    const bool is_nontop_or_nonsolvable{!*is_solvable || !desc.GetOutputType()};
    const bool is_input_size_info_set{max_sat_maxsig && max_sat_nonmaxsig && max_elems};
    assert(is_input_size_info_set || is_nontop_or_nonsolvable);

    auto max_key_expr = desc.GetMaxKeyExpr();
    auto key_count = desc.GetKeyCount();
    assert((max_key_expr == 0 && key_count == 0) || max_key_expr + 1 == key_count);
}

void initialize_descriptor_parse()
{
    static ECC_Context ecc_context{};
    SelectParams(ChainType::MAIN);
}

void initialize_mocked_descriptor_parse()
{
    initialize_descriptor_parse();
    MOCKED_DESC_CONVERTER.Init();
}

FUZZ_TARGET(mocked_descriptor_parse, .init = initialize_mocked_descriptor_parse)
{
    const std::string mocked_descriptor{buffer.begin(), buffer.end()};
    if (const auto descriptor = MOCKED_DESC_CONVERTER.GetDescriptor(mocked_descriptor)) {
        if (IsTooExpensive(MakeUCharSpan(*descriptor))) return;
        FlatSigningProvider signing_provider;
        std::string error;
        for (const bool allow_p2mr : {false, true}) {
            if (allow_p2mr && HasTooManySLHKeys(*descriptor)) continue;
            const auto desc = Parse(*descriptor, signing_provider, error, /*require_checksum=*/false, allow_p2mr);
            std::optional<bool> is_ranged;
            std::optional<bool> is_solvable;
            for (const auto& d : desc) {
                assert(d);
                TestDescriptor(*d, signing_provider, error, is_ranged, is_solvable);
            }
        }
    }
}

FUZZ_TARGET(descriptor_parse, .init = initialize_descriptor_parse)
{
    if (IsTooExpensive(buffer)) return;

    const std::string descriptor(buffer.begin(), buffer.end());
    FlatSigningProvider signing_provider;
    std::string error;
    for (const bool allow_p2mr : {false, true}) {
        if (allow_p2mr && HasTooManySLHKeys(descriptor)) continue;
        for (const bool require_checksum : {true, false}) {
            const auto desc = Parse(descriptor, signing_provider, error, require_checksum, allow_p2mr);
            // mr() is read only where it is allowed.
            assert(allow_p2mr || !descriptor.starts_with("mr(") || desc.empty());
            std::optional<bool> is_ranged;
            std::optional<bool> is_solvable;
            for (const auto& d : desc) {
                assert(d);
                TestDescriptor(*d, signing_provider, error, is_ranged, is_solvable);
            }
        }
    }
}
