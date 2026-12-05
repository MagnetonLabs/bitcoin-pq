// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <common/types.h>
#include <consensus/amount.h>
#include <key.h>
#include <key_io.h>
#include <pqkey.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/keyorigin.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using common::PSBTError;
using common::PSBTFillOptions;

namespace {
//! The descriptor of p2mr_descriptor_tests: a Schnorr leaf and an SLH-DSA leaf from BIP 32 test vector 1.
const std::string XPRV{"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"};
const std::string ACCOUNT_XPRV{"xprv9yVHuDUH3kuy54UMsBLzePydpRKkcUf7xvwWSoisxEBUmF59Ag6Zb1cMztDYtdwgsrZYoszgjuHMi7iDciEtXVVsuH6zFNudPCSQdxTXTVv"};
const std::string DESCRIPTOR{"mr({pk([3442193e/360h/0h/0h]" + ACCOUNT_XPRV + "/0/*),slh(" + XPRV + "/360h/0h/1h/0h/*h)})"};
const std::string FINGERPRINT{"3442193e"};

constexpr uint32_t H{0x80000000};
constexpr CAmount AMOUNT{50'000};
constexpr size_t SCHNORR_WITNESS_SIZE{135}; //!< count, 64-byte signature, 34-byte script, 33-byte control block
constexpr size_t SLHDSA_WITNESS_SIZE{7929}; //!< the same with a signature of 7,856 bytes
//! The start of the key of every "bitcoin-pq" field: the type, and the identifier with its length.
const std::string KEY_PREFIX{"fc0a626974636f696e2d7071"};

using Leaf = std::pair<std::vector<unsigned char>, int>;

PSBTFillOptions Options(P2MRLeaf leaf, bool finalize, std::optional<int> sighash_type = std::nullopt)
{
    return {.sighash_type = sighash_type, .finalize = finalize, .p2mr_active = true, .p2mr_leaf = leaf};
}

//! One output of the descriptor: its script, its script tree and its keys.
struct Output {
    CScript script;
    uint256 root;
    P2MRSpendData tree;
    Leaf schnorr_leaf, slhdsa_leaf;
    uint256 schnorr_leaf_hash, slhdsa_leaf_hash;
    XOnlyPubKey xonly;
    std::optional<SLHDSAPubKey> slhdsa_pubkey;
};

//! A PSBT that spends output 0 of the descriptor and pays to output 1 of it, as its creator
//! leaves it: with the output that is spent, and nothing else.
struct Test {
    FlatSigningProvider keys;
    std::vector<Output> outputs;
    PartiallySignedTransaction psbt{CMutableTransaction{}};

    Test()
    {
        FlatSigningProvider parse_keys;
        std::string error;
        auto parsed{Parse(DESCRIPTOR, parse_keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
        BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
        for (int i{0}; i < 2; ++i) {
            std::vector<CScript> scripts;
            FlatSigningProvider out;
            BOOST_REQUIRE(parsed[0]->Expand(i, parse_keys, scripts, out));
            parsed[0]->ExpandPrivate(i, parse_keys, out);
            BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
            Output output;
            output.script = scripts[0];
            output.root = uint256{std::span{scripts[0]}.subspan(2)};
            output.tree = out.mr_trees.at(output.root);
            BOOST_REQUIRE_EQUAL(output.tree.scripts.size(), 2U);
            for (const auto& [leaf, control] : output.tree.scripts) {
                BOOST_REQUIRE_EQUAL(leaf.first.size(), 34U);
                const std::span key{std::span{leaf.first}.subspan(1, 32)};
                if (leaf.first.back() == OP_CHECKSIG) {
                    output.schnorr_leaf = leaf;
                    output.schnorr_leaf_hash = ComputeTapleafHash(leaf.second, leaf.first);
                    output.xonly = XOnlyPubKey{key};
                } else {
                    BOOST_REQUIRE_EQUAL(leaf.first.back(), OP_CHECKSLHDSA);
                    output.slhdsa_leaf = leaf;
                    output.slhdsa_leaf_hash = ComputeTapleafHash(leaf.second, leaf.first);
                    output.slhdsa_pubkey.emplace(key.first<SLHDSAPubKey::SIZE>());
                }
            }
            BOOST_REQUIRE(output.slhdsa_pubkey && !output.schnorr_leaf.first.empty());
            outputs.push_back(std::move(output));
            keys.Merge(std::move(out));
        }
        psbt = MakePSBT(outputs[0].script, outputs[1].script);
    }

    static PartiallySignedTransaction MakePSBT(const CScript& spent, const CScript& paid_to)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        tx.vout.emplace_back(AMOUNT - 1000, paid_to);
        PartiallySignedTransaction psbt{tx};
        psbt.inputs[0].witness_utxo = CTxOut{AMOUNT, spent};
        return psbt;
    }

    //! The keys and trees without the private keys, as a watch-only wallet has them.
    HidingSigningProvider Public() const { return HidingSigningProvider{&keys, /*hide_secret=*/true, /*hide_origin=*/false}; }
};

util::Expected<void, PSBTError> Sign(const SigningProvider& provider, PartiallySignedTransaction& psbt, const PSBTFillOptions& options)
{
    const auto txdata{PrecomputePSBTData(psbt)};
    BOOST_REQUIRE(txdata.has_value());
    return SignPSBTInput(provider, psbt, 0, &*txdata, options);
}

bool IsIncomplete(const util::Expected<void, PSBTError>& result)
{
    return !result.has_value() && result.error() == PSBTError::INCOMPLETE;
}

bool IsFinalAndValid(const PartiallySignedTransaction& psbt, bool p2mr_active = true)
{
    const auto txdata{PrecomputePSBTData(psbt)};
    BOOST_REQUIRE(txdata.has_value());
    return PSBTInputSignedAndVerified(psbt, 0, &*txdata, p2mr_active);
}

std::vector<unsigned char> Bytes(const PartiallySignedTransaction& psbt)
{
    DataStream stream;
    stream << psbt;
    const auto bytes{MakeUCharSpan(stream)};
    return {bytes.begin(), bytes.end()};
}

PartiallySignedTransaction Read(const std::vector<unsigned char>& bytes)
{
    const auto read{DecodeRawPSBT(MakeByteSpan(bytes))};
    BOOST_REQUIRE(read.has_value());
    return *read;
}

size_t WitnessSize(const PSBTInput& input) { return GetSerializeSize(input.final_script_witness.stack); }

std::vector<unsigned char> Concat(std::span<const unsigned char> a, std::span<const unsigned char> b)
{
    std::vector<unsigned char> out{a.begin(), a.end()};
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

bool SameFields(const PSBTP2MRInputFields& a, const PSBTP2MRInputFields& b)
{
    return a.spenddata.merkle_root == b.spenddata.merkle_root && a.spenddata.scripts == b.spenddata.scripts && a.slhdsa_sigs == b.slhdsa_sigs &&
           a.slhdsa_derivations.size() == b.slhdsa_derivations.size() &&
           std::equal(a.slhdsa_derivations.begin(), a.slhdsa_derivations.end(), b.slhdsa_derivations.begin(), [](const auto& x, const auto& y) {
               return x.first == y.first && x.second.first == y.second.first && x.second.second == y.second.second;
           });
}

bool NoFields(const PSBTP2MRInputFields& fields)
{
    return fields.spenddata.merkle_root.IsNull() && fields.spenddata.scripts.empty() && fields.slhdsa_sigs.empty() && fields.slhdsa_derivations.empty();
}

const PSBTProprietary& FieldOf(const std::set<PSBTProprietary>& fields, uint64_t subtype)
{
    const auto it{std::ranges::find_if(fields, [&](const auto& field) { return field.identifier == PSBT_PQ_IDENTIFIER && field.subtype == subtype; })};
    BOOST_REQUIRE(it != fields.end());
    return *it;
}

bool Contains(const std::vector<unsigned char>& haystack, std::span<const unsigned char> needle)
{
    return std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end()) != haystack.end();
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_psbt_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(updater_adds_the_fields)
{
    Test test;
    const Output& spent{test.outputs[0]};
    BOOST_CHECK(NoFields(test.psbt.inputs[0].GetP2MRFields()));
    BOOST_CHECK(IsIncomplete(Sign(test.Public(), test.psbt, Options(P2MRLeaf::SCHNORR, /*finalize=*/true))));

    const PSBTInput& input{test.psbt.inputs[0]};
    const auto fields{input.GetP2MRFields()};
    BOOST_CHECK(fields.spenddata.merkle_root == spent.root);
    BOOST_CHECK(fields.spenddata.scripts == spent.tree.scripts);
    BOOST_CHECK(fields.slhdsa_sigs.empty());
    BOOST_CHECK(input.m_tap_script_sigs.empty());
    BOOST_CHECK(input.final_script_witness.IsNull());
    BOOST_CHECK(!input.sighash_type.has_value());

    // Where the two keys come from: the Schnorr key in the field that Taproot leaves use, the
    // SLH-DSA key in a field of its own.
    BOOST_REQUIRE_EQUAL(fields.slhdsa_derivations.size(), 1U);
    const auto& [slhdsa_pubkey, slhdsa_origin]{*fields.slhdsa_derivations.begin()};
    BOOST_CHECK(slhdsa_pubkey == *spent.slhdsa_pubkey);
    BOOST_CHECK(slhdsa_origin.first == std::set<uint256>{spent.slhdsa_leaf_hash});
    BOOST_CHECK_EQUAL(HexStr(slhdsa_origin.second.fingerprint), FINGERPRINT);
    BOOST_CHECK((slhdsa_origin.second.path == std::vector<uint32_t>{H | 360, H, H | 1, H, H}));
    BOOST_REQUIRE_EQUAL(input.m_tap_bip32_paths.size(), 1U);
    const auto& [xonly, schnorr_origin]{*input.m_tap_bip32_paths.begin()};
    BOOST_CHECK(xonly == spent.xonly);
    BOOST_CHECK(schnorr_origin.first == std::set<uint256>{spent.schnorr_leaf_hash});
    BOOST_CHECK_EQUAL(HexStr(schnorr_origin.second.fingerprint), FINGERPRINT);
    BOOST_CHECK((schnorr_origin.second.path == std::vector<uint32_t>{H | 360, H, H, 0, 0}));
    BOOST_CHECK(input.hd_keypaths.empty() && input.m_tap_scripts.empty() && input.m_tap_merkle_root.IsNull() && input.m_tap_internal_key.IsNull());

    // The fields as they are written: two leaf scripts, the derivation, the Merkle root.
    BOOST_REQUIRE_EQUAL(input.m_proprietary.size(), 4U);
    for (const auto& field : input.m_proprietary) BOOST_CHECK(field.identifier == PSBT_PQ_IDENTIFIER);
    const auto& root_field{FieldOf(input.m_proprietary, PSBT_IN_PQ_P2MR_MERKLE_ROOT)};
    BOOST_CHECK_EQUAL(HexStr(root_field.key), KEY_PREFIX + "03");
    BOOST_CHECK_EQUAL(HexStr(root_field.value), HexStr(spent.root));
    const auto& derivation_field{FieldOf(input.m_proprietary, PSBT_IN_PQ_SLHDSA_DERIVATION)};
    BOOST_CHECK_EQUAL(HexStr(derivation_field.key), KEY_PREFIX + "02" + HexStr(spent.slhdsa_pubkey->Bytes()));
    BOOST_CHECK_EQUAL(HexStr(derivation_field.value), "01" + HexStr(spent.slhdsa_leaf_hash) + FINGERPRINT + "68010080" "00000080" "01000080" "00000080" "00000080");
    for (const Leaf& leaf : {spent.schnorr_leaf, spent.slhdsa_leaf}) {
        const auto& control{spent.tree.scripts.at(leaf)};
        const auto field{input.m_proprietary.find(MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, control, {}))};
        BOOST_REQUIRE(field != input.m_proprietary.end());
        BOOST_CHECK_EQUAL(HexStr(field->key), KEY_PREFIX + "00" + HexStr(control));
        BOOST_CHECK_EQUAL(HexStr(field->value), HexStr(leaf.first) + "c0");
    }

    // Written and read again, the PSBT and its fields are the same.
    const auto bytes{Bytes(test.psbt)};
    const auto read{Read(bytes)};
    BOOST_CHECK(Bytes(read) == bytes);
    BOOST_CHECK(SameFields(read.inputs[0].GetP2MRFields(), fields));

    // Updated again, it does not change.
    BOOST_CHECK(IsIncomplete(Sign(test.Public(), test.psbt, Options(P2MRLeaf::SLHDSA, /*finalize=*/true))));
    BOOST_CHECK(Bytes(test.psbt) == bytes);

    // Without the key origins, the tree is all that is added.
    Test hidden;
    BOOST_CHECK(IsIncomplete(Sign(HidingSigningProvider{&hidden.keys, /*hide_secret=*/true, /*hide_origin=*/true}, hidden.psbt, Options(P2MRLeaf::SCHNORR, /*finalize=*/true))));
    BOOST_CHECK_EQUAL(hidden.psbt.inputs[0].m_proprietary.size(), 3U);
    BOOST_CHECK(hidden.psbt.inputs[0].GetP2MRFields().slhdsa_derivations.empty());
    BOOST_CHECK(hidden.psbt.inputs[0].m_tap_bip32_paths.empty());
}

BOOST_AUTO_TEST_CASE(signer_and_finalizer)
{
    for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
        const bool schnorr{leaf == P2MRLeaf::SCHNORR};
        Test test;
        const Output& spent{test.outputs[0]};

        // The signer adds one signature, for the leaf of the options.
        BOOST_CHECK(Sign(test.keys, test.psbt, Options(leaf, /*finalize=*/false)).has_value());
        const PSBTInput& input{test.psbt.inputs[0]};
        const auto fields{input.GetP2MRFields()};
        BOOST_CHECK(input.final_script_witness.IsNull());
        BOOST_CHECK(!input.sighash_type.has_value());
        BOOST_CHECK(fields.spenddata.scripts == spent.tree.scripts);
        BOOST_CHECK_EQUAL(input.m_tap_script_sigs.size(), schnorr ? 1U : 0U);
        BOOST_CHECK_EQUAL(fields.slhdsa_sigs.size(), schnorr ? 0U : 1U);
        if (schnorr) {
            BOOST_CHECK_EQUAL(input.m_tap_script_sigs.at({spent.xonly, spent.schnorr_leaf_hash}).size(), 64U);
        } else {
            const auto& signature{fields.slhdsa_sigs.at({*spent.slhdsa_pubkey, spent.slhdsa_leaf_hash})};
            BOOST_CHECK_EQUAL(signature.size(), SLHDSA_SIGNATURE_SIZE);
            const auto& field{FieldOf(input.m_proprietary, PSBT_IN_PQ_SLHDSA_SIG)};
            BOOST_CHECK_EQUAL(HexStr(field.key), KEY_PREFIX + "01" + HexStr(spent.slhdsa_pubkey->Bytes()) + HexStr(spent.slhdsa_leaf_hash));
            BOOST_CHECK(field.value == signature);
        }
        BOOST_CHECK(!IsFinalAndValid(test.psbt));
        const auto bytes{Bytes(test.psbt)};
        BOOST_CHECK(Bytes(Read(bytes)) == bytes);
        BOOST_CHECK(SameFields(Read(bytes).inputs[0].GetP2MRFields(), fields));

        // Without the rules, the finalizer does what Bitcoin Core does with such an input: nothing.
        auto inactive{test.psbt};
        BOOST_CHECK(!FinalizePSBT(inactive));
        BOOST_CHECK(Bytes(inactive) == bytes);

        // The finalizer makes the witness from what is in the PSBT.
        BOOST_CHECK(FinalizePSBT(test.psbt, /*p2mr_active=*/true));
        BOOST_REQUIRE_EQUAL(input.final_script_witness.stack.size(), 3U);
        BOOST_CHECK_EQUAL(WitnessSize(input), schnorr ? SCHNORR_WITNESS_SIZE : SLHDSA_WITNESS_SIZE);
        const Leaf& used{schnorr ? spent.schnorr_leaf : spent.slhdsa_leaf};
        BOOST_CHECK(input.final_script_witness.stack[1] == used.first);
        BOOST_CHECK(input.final_script_witness.stack[2] == spent.tree.scripts.at(used));
        BOOST_CHECK(IsFinalAndValid(test.psbt));
        BOOST_CHECK(!IsFinalAndValid(test.psbt, /*p2mr_active=*/false));
        CMutableTransaction tx;
        BOOST_CHECK(FinalizeAndExtractPSBT(test.psbt, tx, /*p2mr_active=*/true));
        BOOST_CHECK(tx.vin[0].scriptWitness.stack == input.final_script_witness.stack);

        // A signer that also finalizes gives the same witness in one step.
        Test one_step;
        BOOST_CHECK(Sign(one_step.keys, one_step.psbt, Options(leaf, /*finalize=*/true)).has_value());
        BOOST_CHECK_EQUAL(WitnessSize(one_step.psbt.inputs[0]), schnorr ? SCHNORR_WITNESS_SIZE : SLHDSA_WITNESS_SIZE);
        BOOST_CHECK(IsFinalAndValid(one_step.psbt));
    }
}

BOOST_AUTO_TEST_CASE(only_the_leaf_of_the_options_is_signed)
{
    // With the key of the other leaf only, nothing is signed.
    for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
        Test test;
        if (leaf == P2MRLeaf::SCHNORR) {
            test.keys.keys.clear();
        } else {
            test.keys.slh_keys.clear();
        }
        for (const bool finalize : {false, true}) {
            BOOST_CHECK(IsIncomplete(Sign(test.keys, test.psbt, Options(leaf, finalize))));
            const PSBTInput& input{test.psbt.inputs[0]};
            BOOST_CHECK(input.m_tap_script_sigs.empty());
            BOOST_CHECK(input.GetP2MRFields().slhdsa_sigs.empty());
            BOOST_CHECK(input.final_script_witness.IsNull());
        }
        BOOST_CHECK(!FinalizePSBT(test.psbt, /*p2mr_active=*/true));
    }
}

BOOST_AUTO_TEST_CASE(combiner)
{
    Test test;
    auto with_schnorr{test.psbt}, with_slhdsa{test.psbt};
    BOOST_CHECK(Sign(test.keys, with_schnorr, Options(P2MRLeaf::SCHNORR, /*finalize=*/false)).has_value());
    BOOST_CHECK(Sign(test.keys, with_slhdsa, Options(P2MRLeaf::SLHDSA, /*finalize=*/false)).has_value());

    const auto combined{CombinePSBTs({with_schnorr, with_slhdsa})};
    BOOST_REQUIRE(combined.has_value());
    BOOST_CHECK_EQUAL(combined->inputs[0].m_tap_script_sigs.size(), 1U);
    BOOST_CHECK_EQUAL(combined->inputs[0].GetP2MRFields().slhdsa_sigs.size(), 1U);
    BOOST_CHECK(SameFields(combined->inputs[0].GetP2MRFields(), with_slhdsa.inputs[0].GetP2MRFields()));

    // With both signatures, the witness is made for the leaf of the options...
    for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
        auto psbt{*combined};
        BOOST_CHECK(Sign(DUMMY_SIGNING_PROVIDER, psbt, Options(leaf, /*finalize=*/true)).has_value());
        BOOST_CHECK_EQUAL(WitnessSize(psbt.inputs[0]), leaf == P2MRLeaf::SCHNORR ? SCHNORR_WITNESS_SIZE : SLHDSA_WITNESS_SIZE);
        BOOST_CHECK(IsFinalAndValid(psbt));
    }
    // ...and a finalizer that was not told takes the smaller one.
    auto both{*combined};
    BOOST_CHECK(FinalizePSBT(both, /*p2mr_active=*/true));
    BOOST_CHECK_EQUAL(WitnessSize(both.inputs[0]), SCHNORR_WITNESS_SIZE);

    // With the signature of one leaf, that leaf is the witness, whatever the options say. No
    // signature is made for that: the signature that is there was made by whoever chose the leaf.
    for (const bool has_schnorr : {false, true}) {
        const P2MRLeaf other{has_schnorr ? P2MRLeaf::SLHDSA : P2MRLeaf::SCHNORR};
        const size_t expected_size{has_schnorr ? SCHNORR_WITNESS_SIZE : SLHDSA_WITNESS_SIZE};
        const auto& with_one{has_schnorr ? with_schnorr : with_slhdsa};

        auto finalized{with_one};
        BOOST_CHECK(FinalizePSBT(finalized, /*p2mr_active=*/true));
        BOOST_CHECK_EQUAL(WitnessSize(finalized.inputs[0]), expected_size);
        BOOST_CHECK(IsFinalAndValid(finalized));

        // A signer that has no key for the leaf of its options.
        FlatSigningProvider keys{test.keys};
        if (has_schnorr) {
            keys.slh_keys.clear();
        } else {
            keys.keys.clear();
        }
        auto not_final{with_one};
        BOOST_CHECK(Sign(keys, not_final, Options(other, /*finalize=*/false)).has_value());
        BOOST_CHECK(Bytes(not_final) == Bytes(with_one));
        auto signed_psbt{with_one};
        BOOST_CHECK(Sign(keys, signed_psbt, Options(other, /*finalize=*/true)).has_value());
        BOOST_CHECK_EQUAL(WitnessSize(signed_psbt.inputs[0]), expected_size);
        BOOST_CHECK_EQUAL(signed_psbt.inputs[0].m_tap_script_sigs.size(), has_schnorr ? 1U : 0U);
        BOOST_CHECK_EQUAL(signed_psbt.inputs[0].GetP2MRFields().slhdsa_sigs.size(), has_schnorr ? 0U : 1U);
        BOOST_CHECK(IsFinalAndValid(signed_psbt));
    }
}

BOOST_AUTO_TEST_CASE(fields_that_are_not_well_formed)
{
    Test test;
    const Output& spent{test.outputs[0]};
    auto good{test.psbt};
    BOOST_CHECK(Sign(test.keys, good, Options(P2MRLeaf::SLHDSA, /*finalize=*/false)).has_value());
    const auto good_fields{good.inputs[0].GetP2MRFields()};
    const auto& signature{good_fields.slhdsa_sigs.begin()->second};

    const std::vector<unsigned char> control{spent.tree.scripts.at(spent.slhdsa_leaf)};
    const std::vector<unsigned char> script_value{Concat(spent.slhdsa_leaf.first, std::vector<unsigned char>{0xc0})};
    const std::vector<unsigned char> pubkey{spent.slhdsa_pubkey->Bytes().begin(), spent.slhdsa_pubkey->Bytes().end()};
    const std::vector<unsigned char> sig_key{Concat(pubkey, spent.slhdsa_leaf_hash)};
    const std::vector<unsigned char> origin{ParseHex(FINGERPRINT + "68010080" "00000080" "01000080" "00000080" "00000080")};
    const std::vector<unsigned char> one_hash{Concat(std::vector<unsigned char>{1}, spent.slhdsa_leaf_hash)};
    const std::vector<unsigned char> low(32, 0x01), high(32, 0x02);
    const std::vector<unsigned char> root{spent.root.begin(), spent.root.end()};
    const auto shorter{[](std::vector<unsigned char> bytes) { bytes.pop_back(); return bytes; }};
    const auto longer{[](std::vector<unsigned char> bytes) { bytes.push_back(0); return bytes; }};

    //! A field, and whether a well-formed field with the same key is written by the signer.
    struct Case {
        std::string name;
        PSBTProprietary field;
        bool same_key_as_a_good_field;
    };
    std::vector<Case> cases{
        {"leaf script without control block", MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, {}, script_value), false},
        {"leaf script with control block of 2 bytes", MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, std::vector<unsigned char>{0xc1, 0x00}, script_value), false},
        {"leaf script with control block of 32 bytes", MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, shorter(control), script_value), false},
        {"leaf script with control block of 34 bytes", MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, longer(control), script_value), false},
        {"leaf script with control block too long", MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, std::vector<unsigned char>(P2MR_CONTROL_MAX_SIZE + 32, 0xc1), script_value), false},
        {"leaf script without value", MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, control, {}), true},
        {"signature without key", MakePQField(PSBT_IN_PQ_SLHDSA_SIG, {}, signature), false},
        {"signature with key of 63 bytes", MakePQField(PSBT_IN_PQ_SLHDSA_SIG, shorter(sig_key), signature), false},
        {"signature with key of 65 bytes", MakePQField(PSBT_IN_PQ_SLHDSA_SIG, longer(sig_key), signature), false},
        {"signature of 7,855 bytes", MakePQField(PSBT_IN_PQ_SLHDSA_SIG, sig_key, shorter(signature)), true},
        {"signature of 7,858 bytes", MakePQField(PSBT_IN_PQ_SLHDSA_SIG, sig_key, longer(longer(signature))), true},
        {"signature without value", MakePQField(PSBT_IN_PQ_SLHDSA_SIG, sig_key, {}), true},
        {"derivation with key of 31 bytes", MakePQField(PSBT_IN_PQ_SLHDSA_DERIVATION, shorter(pubkey), Concat(one_hash, origin)), false},
        {"derivation with key of 33 bytes", MakePQField(PSBT_IN_PQ_SLHDSA_DERIVATION, longer(pubkey), Concat(one_hash, origin)), false},
        {"derivation without value", MakePQField(PSBT_IN_PQ_SLHDSA_DERIVATION, pubkey, {}), true},
        {"derivation with fewer hashes than it says", MakePQField(PSBT_IN_PQ_SLHDSA_DERIVATION, pubkey, Concat(std::vector<unsigned char>{2}, Concat(spent.slhdsa_leaf_hash, origin))), true},
        {"derivation without fingerprint", MakePQField(PSBT_IN_PQ_SLHDSA_DERIVATION, pubkey, one_hash), true},
        {"derivation with part of a path element", MakePQField(PSBT_IN_PQ_SLHDSA_DERIVATION, pubkey, Concat(one_hash, shorter(origin))), true},
        {"derivation with hashes out of order", MakePQField(PSBT_IN_PQ_SLHDSA_DERIVATION, pubkey, Concat(std::vector<unsigned char>{2}, Concat(Concat(high, low), origin))), true},
        {"derivation with a hash twice", MakePQField(PSBT_IN_PQ_SLHDSA_DERIVATION, pubkey, Concat(std::vector<unsigned char>{2}, Concat(Concat(low, low), origin))), true},
        {"derivation with a count that is not the shortest", MakePQField(PSBT_IN_PQ_SLHDSA_DERIVATION, pubkey, Concat(std::vector<unsigned char>{0xfd, 0x01, 0x00}, Concat(spent.slhdsa_leaf_hash, origin))), true},
        {"Merkle root with key data", MakePQField(PSBT_IN_PQ_P2MR_MERKLE_ROOT, std::vector<unsigned char>{0}, root), false},
        {"Merkle root of 31 bytes", MakePQField(PSBT_IN_PQ_P2MR_MERKLE_ROOT, {}, shorter(root)), true},
        {"Merkle root of 33 bytes", MakePQField(PSBT_IN_PQ_P2MR_MERKLE_ROOT, {}, longer(root)), true},
        {"subtype that is not known", MakePQField(0x04, pubkey, root), false},
        {"subtype that is not known, of two bytes", MakePQField(0x1234, {}, {}), false},
    };
    // A field of another identifier.
    {
        PSBTProprietary other{MakePQField(PSBT_IN_PQ_P2MR_MERKLE_ROOT, {}, root)};
        other.identifier.back() = 'r';
        other.key[11] = 'r';
        cases.push_back({"other identifier", other, false});
    }

    for (const auto& [name, field, same_key] : cases) {
        // The field is not taken for anything, and it is read and written as it is.
        auto psbt{test.psbt};
        psbt.inputs[0].m_proprietary.insert(field);
        BOOST_CHECK_MESSAGE(NoFields(psbt.inputs[0].GetP2MRFields()), name);
        const auto bytes{Bytes(psbt)};
        const auto read{Read(bytes)};
        BOOST_CHECK_MESSAGE(Bytes(read) == bytes, name);
        BOOST_REQUIRE_MESSAGE(read.inputs[0].m_proprietary.size() == 1 && read.inputs[0].m_proprietary.begin()->key == field.key && read.inputs[0].m_proprietary.begin()->value == field.value, name);
        BOOST_CHECK_MESSAGE(read.inputs[0].m_proprietary.begin()->identifier == field.identifier && read.inputs[0].m_proprietary.begin()->subtype == field.subtype, name);

        // Without the rules nothing in the PSBT changes.
        auto inactive{psbt};
        BOOST_CHECK_MESSAGE(IsIncomplete(Sign(test.keys, inactive, {})), name);
        BOOST_CHECK_MESSAGE(Bytes(inactive) == bytes, name);

        // It does not stand in the way of a signer. Where the signer writes a field with the same
        // key, that one replaces it; otherwise it stays.
        BOOST_CHECK_MESSAGE(Sign(test.keys, psbt, Options(P2MRLeaf::SLHDSA, /*finalize=*/false)).has_value(), name);
        BOOST_CHECK_MESSAGE(SameFields(psbt.inputs[0].GetP2MRFields(), good_fields), name);
        const auto kept{psbt.inputs[0].m_proprietary.find(field)};
        BOOST_REQUIRE_MESSAGE(kept != psbt.inputs[0].m_proprietary.end(), name);
        BOOST_CHECK_MESSAGE((kept->value == field.value) == !same_key, name);
        BOOST_CHECK_MESSAGE(psbt.inputs[0].m_proprietary.size() == good.inputs[0].m_proprietary.size() + (same_key ? 0 : 1), name);
        BOOST_CHECK_MESSAGE(FinalizePSBT(psbt, /*p2mr_active=*/true) && IsFinalAndValid(psbt), name);
    }
}

BOOST_AUTO_TEST_CASE(derivation_that_is_there_already)
{
    // Somebody wrote where the SLH-DSA key comes from, in their own way, and named a leaf. The
    // signer leaves that as it is and adds the leaf that it knows the key to be in.
    Test test;
    const Output& spent{test.outputs[0]};
    KeyOriginInfo other_origin;
    other_origin.fingerprint[0] = 0xde;
    other_origin.path = {1, H | 2};
    SignatureData from_updater;
    from_updater.slhdsa_misc_pubkeys.emplace(*spent.slhdsa_pubkey, std::pair{std::set<uint256>{uint256::ONE}, other_origin});
    test.psbt.inputs[0].FromSignatureData(from_updater);
    BOOST_REQUIRE_EQUAL(test.psbt.inputs[0].GetP2MRFields().slhdsa_derivations.size(), 1U);

    BOOST_CHECK(Sign(test.keys, test.psbt, Options(P2MRLeaf::SLHDSA, /*finalize=*/false)).has_value());
    const auto fields{test.psbt.inputs[0].GetP2MRFields()};
    BOOST_REQUIRE_EQUAL(fields.slhdsa_derivations.size(), 1U);
    const auto& [leaf_hashes, origin]{fields.slhdsa_derivations.at(*spent.slhdsa_pubkey)};
    BOOST_CHECK(origin == other_origin);
    BOOST_CHECK((leaf_hashes == std::set<uint256>{uint256::ONE, spent.slhdsa_leaf_hash}));
    BOOST_CHECK_EQUAL(fields.slhdsa_sigs.size(), 1U);
}

BOOST_AUTO_TEST_CASE(only_leaves_with_a_control_block_are_written)
{
    Test test;
    SignatureData odd;
    odd.p2mr_spenddata.scripts[{{0x51}, 0xc0}] = {0xc1, 0x00};
    odd.p2mr_spenddata.scripts[{{0x52}, 0xc0}] = {};
    odd.p2mr_spenddata.scripts[{{0x53}, 0x1c0}] = std::vector<unsigned char>(33, 0xc1);
    odd.p2mr_spenddata.scripts[{{0x54}, -0x40}] = std::vector<unsigned char>(33, 0xc1);
    odd.p2mr_spenddata.scripts[{{0x55}, 0xc0}] = std::vector<unsigned char>(P2MR_CONTROL_MAX_SIZE + 32, 0xc1);
    test.psbt.inputs[0].FromSignatureData(odd);
    BOOST_CHECK(test.psbt.inputs[0].m_proprietary.empty());

    odd.p2mr_spenddata.scripts[{{0x56}, 0xfe}] = std::vector<unsigned char>(P2MR_CONTROL_MAX_SIZE, 0xff);
    odd.p2mr_spenddata.scripts[{{0x57}, 0}] = {0x01};
    test.psbt.inputs[0].FromSignatureData(odd);
    BOOST_CHECK_EQUAL(test.psbt.inputs[0].m_proprietary.size(), 2U);
    BOOST_CHECK_EQUAL(test.psbt.inputs[0].GetP2MRFields().spenddata.scripts.size(), 2U);
}

BOOST_AUTO_TEST_CASE(other_inputs_are_signed_as_without_the_rules)
{
    Test test;
    const CKey key{GenerateRandomKey()};
    for (const std::string& descriptor : {"wpkh(" + EncodeSecret(key) + ")", "tr(" + EncodeSecret(key) + ")"}) {
        FlatSigningProvider keys;
        std::string error;
        const auto parsed{Parse(descriptor, keys, error)};
        BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
        std::vector<CScript> scripts;
        BOOST_REQUIRE(parsed[0]->Expand(0, keys, scripts, keys));
        parsed[0]->ExpandPrivate(0, keys, keys);

        for (const std::optional<int> hash_type : {std::optional<int>{}, std::optional<int>{SIGHASH_DEFAULT}, std::optional<int>{SIGHASH_ALL}, std::optional<int>{SIGHASH_SINGLE}}) {
            for (const bool finalize : {false, true}) {
                auto with_rules{Test::MakePSBT(scripts[0], test.outputs[1].script)};
                auto without_rules{with_rules};
                const auto result{Sign(keys, with_rules, {.sighash_type = hash_type, .finalize = finalize, .p2mr_active = true, .p2mr_leaf = P2MRLeaf::SLHDSA})};
                const auto result_without{Sign(keys, without_rules, {.sighash_type = hash_type, .finalize = finalize})};
                BOOST_CHECK(result.has_value() && result_without.has_value());
                BOOST_CHECK(with_rules.inputs[0].sighash_type == without_rules.inputs[0].sighash_type);
                BOOST_CHECK(Bytes(with_rules) == Bytes(without_rules));
                BOOST_CHECK_EQUAL(with_rules.inputs[0].final_script_witness.IsNull(), !finalize);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(tree_that_the_signer_does_not_know)
{
    Test test;
    const Output& own{test.outputs[0]};

    // A tree that somebody else made with the wallet's Schnorr leaf in it, next to a leaf of theirs.
    std::vector<unsigned char> foreign_leaf(34, 0x42);
    foreign_leaf[0] = 32;
    foreign_leaf[33] = OP_CHECKSLHDSA;
    const auto foreign{*Assert(BuildP2MRTree({{1, own.schnorr_leaf.first, 0xc0}, {1, foreign_leaf, 0xc0}}))};
    // The wallet's own tree, on a signer that has the keys and not the tree.
    FlatSigningProvider keys_only{test.keys};
    keys_only.mr_trees.clear();

    struct Case {
        std::string name;
        const SigningProvider& provider;
        CScript spent;
        P2MRSpendData in_psbt;
    };
    const std::vector<Case> cases{
        {"tree of another party with a leaf of the wallet", test.keys, GetScriptForDestination(WitnessV2P2MR{foreign.merkle_root}), foreign},
        {"tree of the wallet that the signer does not have", keys_only, own.script, own.tree},
        {"tree of the wallet in an input that spends another output", test.keys, GetScriptForDestination(WitnessV2P2MR{foreign.merkle_root}), own.tree},
    };
    for (const auto& [name, provider, spent, in_psbt] : cases) {
        for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
            for (const bool finalize : {false, true}) {
                auto psbt{Test::MakePSBT(spent, test.outputs[1].script)};
                SignatureData from_other_party;
                from_other_party.p2mr_spenddata = in_psbt;
                psbt.inputs[0].FromSignatureData(from_other_party);
                BOOST_REQUIRE_MESSAGE(psbt.inputs[0].GetP2MRFields().spenddata.scripts == in_psbt.scripts, name);
                const auto before{Bytes(psbt)};

                BOOST_CHECK_MESSAGE(IsIncomplete(Sign(provider, psbt, Options(leaf, finalize))), name);
                const PSBTInput& input{psbt.inputs[0]};
                BOOST_CHECK_MESSAGE(input.m_tap_script_sigs.empty() && input.GetP2MRFields().slhdsa_sigs.empty(), name);
                BOOST_CHECK_MESSAGE(input.final_script_witness.IsNull() && input.final_script_sig.empty(), name);
                BOOST_CHECK_MESSAGE(input.partial_sigs.empty() && input.m_tap_key_sig.empty(), name);
                BOOST_CHECK_MESSAGE(!IsFinalAndValid(psbt), name);
                BOOST_CHECK_MESSAGE(!FinalizePSBT(psbt, /*p2mr_active=*/true), name);
                BOOST_CHECK_MESSAGE(!IsFinalAndValid(psbt), name);
                // Nothing of the signer's got into the PSBT either: no key origin, no leaf.
                BOOST_CHECK_MESSAGE(Bytes(psbt) == before, name);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(control_block_of_another_tree_beside_the_right_one)
{
    // Two leaf script fields for one leaf: one with the control block of the tree that is spent,
    // and one with a shorter control block that is not of that tree. The shorter one does not
    // take the place of the right one.
    Test test;
    const Leaf& leaf{test.outputs[0].schnorr_leaf};
    const XOnlyPubKey& xonly{test.outputs[0].xonly};
    std::vector<unsigned char> leaf_value{leaf.first};
    leaf_value.push_back(0xc0);
    std::vector<unsigned char> foreign_a(34, 0x42), foreign_b(34, 0x43);
    for (auto* foreign : {&foreign_a, &foreign_b}) {
        (*foreign)[0] = 32;
        (*foreign)[33] = OP_CHECKSLHDSA;
    }
    //! A PSBT with the signature of a signer that knows the tree, and one more leaf script field.
    const auto signed_with_field{[&](const P2MRSpendData& tree, const std::vector<unsigned char>& control) {
        FlatSigningProvider keys{test.keys};
        keys.mr_trees.emplace(tree.merkle_root, tree);
        auto psbt{Test::MakePSBT(GetScriptForDestination(WitnessV2P2MR{tree.merkle_root}), test.outputs[1].script)};
        BOOST_CHECK(Sign(keys, psbt, Options(P2MRLeaf::SCHNORR, /*finalize=*/false)).has_value());
        BOOST_REQUIRE(psbt.inputs[0].m_tap_script_sigs.contains({xonly, ComputeTapleafHash(0xc0, leaf.first)}));
        psbt.inputs[0].m_proprietary.insert(MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, control, leaf_value));
        return psbt;
    }};
    //! The control block of the final witness, if there is one.
    const auto final_control{[](const PartiallySignedTransaction& psbt) {
        const auto& stack{psbt.inputs[0].final_script_witness.stack};
        return stack.size() == 3 ? stack[2] : std::vector<unsigned char>{};
    }};
    const auto has_field{[](const PartiallySignedTransaction& psbt, const std::vector<unsigned char>& control) {
        return psbt.inputs[0].m_proprietary.contains(MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, control, {}));
    }};

    {
        // The leaf at depth 2, and its control block in the tree of the descriptor, at depth 1.
        const auto tree{*Assert(BuildP2MRTree({{2, leaf.first, 0xc0}, {2, foreign_a, 0xc0}, {1, foreign_b, 0xc0}}))};
        const auto& right{tree.scripts.at(leaf)};
        const auto& shorter{test.outputs[0].tree.scripts.at(leaf)};
        BOOST_REQUIRE_EQUAL(right.size(), 65U);
        BOOST_REQUIRE_EQUAL(shorter.size(), 33U);
        auto psbt{signed_with_field(tree, shorter)};
        BOOST_REQUIRE(has_field(psbt, right) && has_field(psbt, shorter));
        // Read without the output, the fields say the shorter one.
        BOOST_CHECK(psbt.inputs[0].GetP2MRFields().spenddata.scripts.at(leaf) == shorter);
        BOOST_CHECK(psbt.inputs[0].GetP2MRFields(&tree.merkle_root).spenddata.scripts == tree.scripts);
        const auto before{Bytes(psbt)};

        // A signer without keys and without the tree has nothing to add, and both fields stay.
        auto not_final{psbt};
        BOOST_CHECK(Sign(DUMMY_SIGNING_PROVIDER, not_final, Options(P2MRLeaf::SCHNORR, /*finalize=*/false)).has_value());
        BOOST_CHECK(Bytes(not_final) == before);

        BOOST_CHECK(FinalizePSBT(psbt, /*p2mr_active=*/true));
        BOOST_CHECK(IsFinalAndValid(psbt));
        BOOST_CHECK(final_control(psbt) == right);
        BOOST_CHECK(has_field(psbt, right) && has_field(psbt, shorter));
    }
    {
        // The leaf twice, at depth 1 and at depth 2. The shorter control block has the right
        // path and a control byte that the leaf version does not go with: the signer does not
        // use it, and the block of depth 2 is the one that is left.
        const auto tree{*Assert(BuildP2MRTree({{1, leaf.first, 0xc0}, {2, leaf.first, 0xc0}, {2, foreign_a, 0xc0}}))};
        const uint256 leaf_hash{ComputeTapleafHash(0xc0, leaf.first)}, foreign_hash{ComputeTapleafHash(0xc0, foreign_a)};
        std::vector<unsigned char> right{0xc1};
        right.insert(right.end(), foreign_hash.begin(), foreign_hash.end());
        right.insert(right.end(), leaf_hash.begin(), leaf_hash.end());
        BOOST_REQUIRE(ComputeP2MRMerkleRoot(right, leaf_hash) == tree.merkle_root);
        std::vector<unsigned char> shorter{tree.scripts.at(leaf)};
        BOOST_REQUIRE_EQUAL(shorter.size(), 33U);
        auto psbt{signed_with_field(tree, right)};
        BOOST_REQUIRE(has_field(psbt, shorter));
        psbt.inputs[0].m_proprietary.erase(MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, shorter, {}));
        shorter[0] = 0xc3;
        psbt.inputs[0].m_proprietary.insert(MakePQField(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, shorter, leaf_value));
        BOOST_CHECK(psbt.inputs[0].GetP2MRFields().spenddata.scripts.at(leaf) == shorter);
        BOOST_CHECK(psbt.inputs[0].GetP2MRFields(&tree.merkle_root).spenddata.scripts.at(leaf) == right);

        BOOST_CHECK(FinalizePSBT(psbt, /*p2mr_active=*/true));
        BOOST_CHECK(IsFinalAndValid(psbt));
        BOOST_CHECK(final_control(psbt) == right);
        BOOST_CHECK(has_field(psbt, right) && has_field(psbt, shorter));
    }
}

BOOST_AUTO_TEST_CASE(wrong_signature_in_the_psbt)
{
    // A signature that is not one, for a leaf of the wallet: the input is not complete.
    for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
        Test test;
        const Output& spent{test.outputs[0]};
        BOOST_CHECK(IsIncomplete(Sign(test.Public(), test.psbt, Options(leaf, /*finalize=*/false))));
        if (leaf == P2MRLeaf::SCHNORR) {
            test.psbt.inputs[0].m_tap_script_sigs.emplace(std::pair{spent.xonly, spent.schnorr_leaf_hash}, std::vector<unsigned char>(64, 0x01));
        } else {
            test.psbt.inputs[0].m_proprietary.insert(MakePQField(PSBT_IN_PQ_SLHDSA_SIG, Concat(spent.slhdsa_pubkey->Bytes(), spent.slhdsa_leaf_hash), std::vector<unsigned char>(SLHDSA_SIGNATURE_SIZE, 0x01)));
        }
        for (const SigningProvider* provider : {static_cast<const SigningProvider*>(&test.keys), &DUMMY_SIGNING_PROVIDER}) {
            auto psbt{test.psbt};
            BOOST_CHECK(IsIncomplete(Sign(*provider, psbt, Options(leaf, /*finalize=*/true))));
            BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull());
            BOOST_CHECK(!FinalizePSBT(psbt, /*p2mr_active=*/true));
            BOOST_CHECK(!IsFinalAndValid(psbt));
        }
    }
}

BOOST_AUTO_TEST_CASE(wrong_signature_beside_a_valid_one_for_another_leaf_of_its_kind)
{
    // A tree of two leaves of one kind at the same depth. A signature that is not one, for one
    // of the leaves, does not stand in the way of the other leaf.
    const Test test;
    for (const P2MRLeaf kind : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
        const bool schnorr{kind == P2MRLeaf::SCHNORR};
        std::array<std::vector<unsigned char>, 2> pubkeys;
        std::array<Leaf, 2> leaves;
        std::array<FlatSigningProvider, 2> keys; //!< The tree, and the key of one leaf.
        for (size_t i{0}; i < 2; ++i) {
            const std::vector<unsigned char> secret(32, static_cast<unsigned char>(i + 1));
            CKey key;
            key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
            BOOST_REQUIRE(key.IsValid());
            if (schnorr) {
                pubkeys[i] = ToByteVector(XOnlyPubKey{key.GetPubKey()});
                keys[i].keys.emplace(key.GetPubKey().GetID(), key);
            } else {
                const SLHDSAKey slhdsa_key{SLHDSAKey::FromBIP32Child(key)};
                const SLHDSAPubKey slhdsa_pubkey{slhdsa_key.GetPubKey()};
                const auto bytes{slhdsa_pubkey.Bytes()};
                pubkeys[i].assign(bytes.begin(), bytes.end());
                keys[i].slh_keys.emplace(slhdsa_pubkey, slhdsa_key);
            }
            std::vector<unsigned char> script{32};
            script.insert(script.end(), pubkeys[i].begin(), pubkeys[i].end());
            script.push_back(schnorr ? OP_CHECKSIG : OP_CHECKSLHDSA);
            leaves[i] = {std::move(script), 0xc0};
        }
        const auto tree{*Assert(BuildP2MRTree({{1, leaves[0].first, 0xc0}, {1, leaves[1].first, 0xc0}}))};
        BOOST_REQUIRE_EQUAL(tree.scripts.at(leaves[0]).size(), tree.scripts.at(leaves[1]).size());
        for (auto& provider : keys) provider.mr_trees.emplace(tree.merkle_root, tree);
        const CScript spent{GetScriptForDestination(WitnessV2P2MR{tree.merkle_root})};

        const auto add_wrong_signature{[&](PSBTInput& input, size_t i) {
            const uint256 leaf_hash{ComputeTapleafHash(leaves[i].second, leaves[i].first)};
            if (schnorr) {
                input.m_tap_script_sigs.emplace(std::pair{XOnlyPubKey{pubkeys[i]}, leaf_hash}, std::vector<unsigned char>(64, 0x01));
            } else {
                input.m_proprietary.insert(MakePQField(PSBT_IN_PQ_SLHDSA_SIG, Concat(pubkeys[i], leaf_hash), std::vector<unsigned char>(SLHDSA_SIGNATURE_SIZE, 0x01)));
            }
        }};
        const auto signatures{[&](const PSBTInput& input) { return schnorr ? input.m_tap_script_sigs.size() : input.GetP2MRFields().slhdsa_sigs.size(); }};

        //! The leaf script of the final witness, if there is one.
        const auto final_leaf{[](const PSBTInput& input) {
            const auto& stack{input.final_script_witness.stack};
            return stack.size() == 3 ? stack[1] : std::vector<unsigned char>{};
        }};

        // The wrong signature for the one leaf and for the other, so that each of them is once
        // the leaf that the signer looks at first.
        for (const size_t wrong : {0U, 1U}) {
            const size_t valid{1 - wrong};
            const std::string name{strprintf("%s leaves, wrong signature for leaf %d", schnorr ? "Schnorr" : "SLH-DSA", wrong)};

            // The valid signature is in the PSBT: a finalizer without keys completes the input.
            auto with_both{Test::MakePSBT(spent, test.outputs[1].script)};
            BOOST_CHECK_MESSAGE(Sign(keys[valid], with_both, Options(kind, /*finalize=*/false)).has_value(), name);
            add_wrong_signature(with_both.inputs[0], wrong);
            BOOST_REQUIRE_MESSAGE(signatures(with_both.inputs[0]) == 2, name);
            for (const bool finalizer : {false, true}) {
                auto psbt{with_both};
                if (finalizer) {
                    BOOST_CHECK_MESSAGE(FinalizePSBT(psbt, /*p2mr_active=*/true), name);
                } else {
                    BOOST_CHECK_MESSAGE(Sign(DUMMY_SIGNING_PROVIDER, psbt, Options(kind, /*finalize=*/true)).has_value(), name);
                }
                BOOST_CHECK_MESSAGE(IsFinalAndValid(psbt), name);
                BOOST_CHECK_MESSAGE(final_leaf(psbt.inputs[0]) == leaves[valid].first, name);
            }

            // The valid signature is not there yet: a signer with the key of the other leaf makes
            // it. The wrong signature stays where it is.
            auto with_wrong{Test::MakePSBT(spent, test.outputs[1].script)};
            BOOST_CHECK_MESSAGE(IsIncomplete(Sign(HidingSigningProvider{&keys[valid], /*hide_secret=*/true, /*hide_origin=*/false}, with_wrong, Options(kind, /*finalize=*/false))), name);
            add_wrong_signature(with_wrong.inputs[0], wrong);
            BOOST_REQUIRE_MESSAGE(signatures(with_wrong.inputs[0]) == 1, name);
            BOOST_CHECK_MESSAGE(Sign(keys[valid], with_wrong, Options(kind, /*finalize=*/false)).has_value(), name);
            BOOST_CHECK_MESSAGE(signatures(with_wrong.inputs[0]) == 2, name);
            BOOST_CHECK_MESSAGE(FinalizePSBT(with_wrong, /*p2mr_active=*/true), name);
            BOOST_CHECK_MESSAGE(IsFinalAndValid(with_wrong), name);
            BOOST_CHECK_MESSAGE(final_leaf(with_wrong.inputs[0]) == leaves[valid].first, name);
        }

        // Two wrong signatures are no better than one.
        auto with_two_wrong{Test::MakePSBT(spent, test.outputs[1].script)};
        BOOST_CHECK(IsIncomplete(Sign(HidingSigningProvider{&keys[0], /*hide_secret=*/true, /*hide_origin=*/false}, with_two_wrong, Options(kind, /*finalize=*/false))));
        add_wrong_signature(with_two_wrong.inputs[0], 0);
        add_wrong_signature(with_two_wrong.inputs[0], 1);
        BOOST_CHECK(!FinalizePSBT(with_two_wrong, /*p2mr_active=*/true));
        BOOST_CHECK(with_two_wrong.inputs[0].final_script_witness.IsNull());
    }
}

BOOST_AUTO_TEST_CASE(rules_not_active)
{
    // With the rules off, the "bitcoin-pq" fields are proprietary fields that nothing looks at:
    // a PSBT with them is handled as the same PSBT without them, and it is not changed.
    Test test;
    auto with_tree{test.psbt};
    BOOST_CHECK(IsIncomplete(Sign(test.Public(), with_tree, Options(P2MRLeaf::SLHDSA, /*finalize=*/false))));
    UpdatePSBTOutput(test.keys, with_tree, 0, /*p2mr_active=*/true);
    BOOST_CHECK(!with_tree.outputs[0].m_proprietary.empty());
    auto with_slhdsa{with_tree};
    BOOST_CHECK(Sign(test.keys, with_slhdsa, Options(P2MRLeaf::SLHDSA, /*finalize=*/false)).has_value());
    auto with_both{with_slhdsa};
    BOOST_CHECK(Sign(test.keys, with_both, Options(P2MRLeaf::SCHNORR, /*finalize=*/false)).has_value());
    BOOST_CHECK_EQUAL(with_both.inputs[0].m_tap_script_sigs.size(), 1U);
    BOOST_CHECK_EQUAL(with_both.inputs[0].GetP2MRFields().slhdsa_sigs.size(), 1U);
    auto with_hash_type{test.psbt};
    BOOST_CHECK(Sign(test.keys, with_hash_type, Options(P2MRLeaf::SLHDSA, /*finalize=*/false, SIGHASH_NONE)).has_value());

    for (const auto& original : {test.psbt, with_tree, with_slhdsa, with_both, with_hash_type}) {
        auto without{original};
        without.inputs[0].m_proprietary.clear();
        without.outputs[0].m_proprietary.clear();
        const auto bytes{Bytes(original)}, bytes_without{Bytes(without)};

        for (const std::optional<int> hash_type : {std::optional<int>{}, std::optional<int>{SIGHASH_DEFAULT}, std::optional<int>{SIGHASH_ALL}, std::optional<int>{SIGHASH_NONE}}) {
            for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
                for (const bool finalize : {false, true}) {
                    const PSBTFillOptions options{.sighash_type = hash_type, .finalize = finalize, .p2mr_leaf = leaf};
                    auto psbt{original}, twin{without};
                    const auto result{Sign(test.keys, psbt, options)}, result_twin{Sign(test.keys, twin, options)};
                    // Never signed, and for the same reason.
                    BOOST_REQUIRE(!result.has_value() && !result_twin.has_value());
                    BOOST_CHECK(result.error() == result_twin.error());
                    // The fields are as they were, and the rest is what it is without them.
                    BOOST_CHECK(psbt.inputs[0].m_proprietary == original.inputs[0].m_proprietary);
                    BOOST_CHECK_EQUAL(psbt.inputs[0].m_proprietary.size(), original.inputs[0].m_proprietary.size());
                    psbt.inputs[0].m_proprietary.clear();
                    psbt.outputs[0].m_proprietary.clear();
                    BOOST_CHECK(Bytes(psbt) == Bytes(twin));
                    BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull());
                }
            }
        }
        // Without a hash type asked for, nothing at all changes.
        auto psbt{original};
        BOOST_CHECK(!Sign(test.keys, psbt, {}).has_value());
        BOOST_CHECK(!FinalizePSBT(psbt));
        UpdatePSBTOutput(test.keys, psbt, 0);
        BOOST_CHECK(Bytes(psbt) == bytes);
        BOOST_CHECK(!IsFinalAndValid(psbt, /*p2mr_active=*/false));
    }
    // The plain PSBT is not complete; that is what Bitcoin Core says of a witness program of an
    // unknown version.
    auto plain{test.psbt};
    BOOST_CHECK(IsIncomplete(Sign(test.keys, plain, {})));
    BOOST_CHECK(IsIncomplete(Sign(test.keys, with_slhdsa, {})));
}

BOOST_AUTO_TEST_CASE(hash_types)
{
    for (const int hash_type : {int{SIGHASH_ALL}, SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}) {
        for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
            const bool schnorr{leaf == P2MRLeaf::SCHNORR};
            Test test;
            BOOST_CHECK(Sign(test.keys, test.psbt, Options(leaf, /*finalize=*/false, hash_type)).has_value());
            const PSBTInput& input{test.psbt.inputs[0]};
            BOOST_CHECK(input.sighash_type == hash_type);
            const auto slhdsa_sigs{input.GetP2MRFields().slhdsa_sigs};
            BOOST_REQUIRE_EQUAL(input.m_tap_script_sigs.size() + slhdsa_sigs.size(), 1U);
            const std::vector<unsigned char> signature{schnorr ? input.m_tap_script_sigs.begin()->second : slhdsa_sigs.begin()->second};
            BOOST_CHECK_EQUAL(signature.size(), (schnorr ? 64U : SLHDSA_SIGNATURE_SIZE) + 1);
            BOOST_CHECK_EQUAL(signature.back(), hash_type);

            // Another hash type than the one of the signature that is there is refused.
            for (const std::optional<int> other : {std::optional<int>{}, std::optional<int>{SIGHASH_DEFAULT}, std::optional<int>{SIGHASH_NONE}}) {
                auto psbt{test.psbt};
                const auto result{Sign(test.keys, psbt, Options(leaf, /*finalize=*/true, other))};
                BOOST_CHECK(!result.has_value() && result.error() == PSBTError::SIGHASH_MISMATCH);
                // Also when the PSBT does not say which hash type it wants.
                psbt.inputs[0].sighash_type.reset();
                const auto unnamed{Sign(test.keys, psbt, Options(leaf, /*finalize=*/true, other))};
                BOOST_CHECK(!unnamed.has_value() && unnamed.error() == PSBTError::SIGHASH_MISMATCH);
                BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull());
            }

            BOOST_CHECK(Sign(DUMMY_SIGNING_PROVIDER, test.psbt, Options(leaf, /*finalize=*/true, hash_type)).has_value());
            BOOST_CHECK_EQUAL(WitnessSize(input), (schnorr ? SCHNORR_WITNESS_SIZE : SLHDSA_WITNESS_SIZE) + 1);
            BOOST_CHECK(IsFinalAndValid(test.psbt));
        }
    }

    // A signature without a hash type byte, and a signer that is asked for a hash type.
    for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
        Test test;
        BOOST_CHECK(Sign(test.keys, test.psbt, Options(leaf, /*finalize=*/false)).has_value());
        const auto result{Sign(test.keys, test.psbt, Options(leaf, /*finalize=*/true, SIGHASH_ALL))};
        BOOST_CHECK(!result.has_value() && result.error() == PSBTError::SIGHASH_MISMATCH);
        BOOST_CHECK(test.psbt.inputs[0].final_script_witness.IsNull());
    }
}

BOOST_AUTO_TEST_CASE(output_fields)
{
    Test test;
    const Output& paid_to{test.outputs[1]};
    const auto untouched{Bytes(test.psbt)};

    UpdatePSBTOutput(test.Public(), test.psbt, 0, /*p2mr_active=*/true);
    const PSBTOutput& output{test.psbt.outputs[0]};
    const auto fields{output.GetP2MRFields()};
    BOOST_REQUIRE_EQUAL(fields.tree.size(), 2U);
    std::set<Leaf> leaves;
    for (const auto& [depth, script, leaf_version] : fields.tree) {
        BOOST_CHECK_EQUAL(depth, 1);
        leaves.emplace(script, leaf_version);
    }
    BOOST_CHECK((leaves == std::set<Leaf>{paid_to.schnorr_leaf, paid_to.slhdsa_leaf}));
    const auto rebuilt{BuildP2MRTree(fields.tree)};
    BOOST_REQUIRE(rebuilt.has_value());
    BOOST_CHECK(rebuilt->merkle_root == paid_to.root);

    BOOST_REQUIRE_EQUAL(fields.slhdsa_derivations.size(), 1U);
    const auto& [slhdsa_pubkey, slhdsa_origin]{*fields.slhdsa_derivations.begin()};
    BOOST_CHECK(slhdsa_pubkey == *paid_to.slhdsa_pubkey);
    BOOST_CHECK(slhdsa_origin.first == std::set<uint256>{paid_to.slhdsa_leaf_hash});
    BOOST_CHECK((slhdsa_origin.second.path == std::vector<uint32_t>{H | 360, H, H | 1, H, H | 1}));
    BOOST_REQUIRE_EQUAL(output.m_tap_bip32_paths.size(), 1U);
    BOOST_CHECK(output.m_tap_bip32_paths.begin()->first == paid_to.xonly);
    BOOST_CHECK((output.m_tap_bip32_paths.begin()->second.second.path == std::vector<uint32_t>{H | 360, H, H, 0, 1}));
    BOOST_CHECK(output.m_tap_tree.empty() && output.m_tap_internal_key.IsNull() && output.hd_keypaths.empty());

    // The fields as they are written.
    BOOST_REQUIRE_EQUAL(output.m_proprietary.size(), 2U);
    const auto& tree_field{FieldOf(output.m_proprietary, PSBT_OUT_PQ_P2MR_TREE)};
    BOOST_CHECK_EQUAL(HexStr(tree_field.key), KEY_PREFIX + "00");
    std::string tree_hex;
    for (const auto& [depth, script, leaf_version] : fields.tree) tree_hex += "01c022" + HexStr(script);
    BOOST_CHECK_EQUAL(HexStr(tree_field.value), tree_hex);
    const auto& derivation_field{FieldOf(output.m_proprietary, PSBT_OUT_PQ_SLHDSA_DERIVATION)};
    BOOST_CHECK_EQUAL(HexStr(derivation_field.key), KEY_PREFIX + "01" + HexStr(paid_to.slhdsa_pubkey->Bytes()));
    BOOST_CHECK_EQUAL(HexStr(derivation_field.value), "01" + HexStr(paid_to.slhdsa_leaf_hash) + FINGERPRINT + "68010080" "00000080" "01000080" "00000080" "01000080");

    // Nothing was signed for it, the input is as it was, and it reads back the same.
    BOOST_CHECK(test.psbt.inputs[0].m_proprietary.empty() && test.psbt.inputs[0].m_tap_script_sigs.empty());
    const auto bytes{Bytes(test.psbt)};
    BOOST_CHECK(Bytes(Read(bytes)) == bytes);
    BOOST_CHECK(Read(bytes).outputs[0].GetP2MRFields().tree == fields.tree);
    UpdatePSBTOutput(test.keys, test.psbt, 0, /*p2mr_active=*/true);
    BOOST_CHECK(Bytes(test.psbt) == bytes);

    // A tree in the output that is not the tree of the output is replaced.
    {
        auto psbt{Read(untouched)};
        psbt.outputs[0].m_proprietary.insert(MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, ParseHex("01c00151" "01c00152")));
        BOOST_CHECK_EQUAL(psbt.outputs[0].GetP2MRFields().tree.size(), 2U);
        UpdatePSBTOutput(test.Public(), psbt, 0, /*p2mr_active=*/true);
        BOOST_CHECK(Bytes(psbt) == bytes);
    }
    // Without the key origins, the tree is all there is.
    {
        auto psbt{Read(untouched)};
        UpdatePSBTOutput(HidingSigningProvider{&test.keys, /*hide_secret=*/true, /*hide_origin=*/true}, psbt, 0, /*p2mr_active=*/true);
        BOOST_CHECK_EQUAL(psbt.outputs[0].m_proprietary.size(), 1U);
        BOOST_CHECK(psbt.outputs[0].GetP2MRFields().tree == fields.tree);
        BOOST_CHECK(psbt.outputs[0].m_tap_bip32_paths.empty());
    }
    // Nothing is added without the rules, or for a tree that is not known.
    {
        auto psbt{Read(untouched)};
        UpdatePSBTOutput(test.keys, psbt, 0);
        UpdatePSBTOutput(test.keys, psbt, 0, /*p2mr_active=*/false);
        UpdatePSBTOutput(DUMMY_SIGNING_PROVIDER, psbt, 0, /*p2mr_active=*/true);
        FlatSigningProvider keys_only{test.keys};
        keys_only.mr_trees.clear();
        UpdatePSBTOutput(keys_only, psbt, 0, /*p2mr_active=*/true);
        BOOST_CHECK(Bytes(psbt) == untouched);
    }
    // An output of another kind is updated as without the rules.
    {
        const CKey key{GenerateRandomKey()};
        FlatSigningProvider provider;
        provider.pubkeys.emplace(key.GetPubKey().GetID(), key.GetPubKey());
        provider.origins.emplace(key.GetPubKey().GetID(), std::pair{key.GetPubKey(), KeyOriginInfo{}});
        auto with_rules{Test::MakePSBT(test.outputs[0].script, GetScriptForDestination(WitnessV0KeyHash{key.GetPubKey()}))};
        auto without_rules{with_rules};
        UpdatePSBTOutput(provider, with_rules, 0, /*p2mr_active=*/true);
        UpdatePSBTOutput(provider, without_rules, 0);
        BOOST_CHECK_EQUAL(with_rules.outputs[0].hd_keypaths.size(), 1U);
        BOOST_CHECK(Bytes(with_rules) == Bytes(without_rules));

        // Also where the update needs what the output says about itself: here its redeem script.
        const CScript redeem_script{GetScriptForDestination(WitnessV0KeyHash{key.GetPubKey()})};
        auto wrapped{Test::MakePSBT(test.outputs[0].script, GetScriptForDestination(ScriptHash{redeem_script}))};
        wrapped.outputs[0].redeem_script = redeem_script;
        auto wrapped_without_rules{wrapped};
        UpdatePSBTOutput(provider, wrapped, 0, /*p2mr_active=*/true);
        UpdatePSBTOutput(provider, wrapped_without_rules, 0);
        BOOST_CHECK_EQUAL(wrapped.outputs[0].hd_keypaths.size(), 1U);
        BOOST_CHECK(Bytes(wrapped) == Bytes(wrapped_without_rules));
    }
}

BOOST_AUTO_TEST_CASE(output_fields_that_are_not_well_formed)
{
    Test test;
    const std::vector<std::pair<std::string, PSBTProprietary>> cases{
        {"tree with key data", MakePQField(PSBT_OUT_PQ_P2MR_TREE, std::vector<unsigned char>{0}, ParseHex("01c00151" "01c00152"))},
        {"tree without leaves", MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, {})},
        {"tree of one leaf that is not at the root", MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, ParseHex("01c00151"))},
        {"tree that is not complete", MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, ParseHex("01c00151" "02c00152"))},
        {"tree with an odd leaf version", MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, ParseHex("01c10151" "01c00152"))},
        {"tree with a script that ends early", MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, ParseHex("01c00151" "01c00252"))},
        {"tree with bytes after it", MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, ParseHex("01c00151" "01c00152" "01"))},
        {"tree with a script length that is not the shortest", MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, ParseHex("01c0fd010051" "01c00152"))},
        {"derivation with key of 31 bytes", MakePQField(PSBT_OUT_PQ_SLHDSA_DERIVATION, std::vector<unsigned char>(31, 1), ParseHex("00" "aabbccdd"))},
        {"derivation with key of 33 bytes", MakePQField(PSBT_OUT_PQ_SLHDSA_DERIVATION, std::vector<unsigned char>(33, 1), ParseHex("00" "aabbccdd"))},
        {"derivation without fingerprint", MakePQField(PSBT_OUT_PQ_SLHDSA_DERIVATION, std::vector<unsigned char>(32, 1), ParseHex("00"))},
        {"subtype that is not known", MakePQField(0x02, {}, ParseHex("00"))},
    };
    for (const auto& [name, field] : cases) {
        auto psbt{test.psbt};
        psbt.outputs[0].m_proprietary.insert(field);
        const auto fields{psbt.outputs[0].GetP2MRFields()};
        BOOST_CHECK_MESSAGE(fields.tree.empty() && fields.slhdsa_derivations.empty(), name);
        const auto bytes{Bytes(psbt)};
        BOOST_CHECK_MESSAGE(Bytes(Read(bytes)) == bytes, name);
        UpdatePSBTOutput(test.keys, psbt, 0);
        BOOST_CHECK_MESSAGE(Bytes(psbt) == bytes, name);
    }
    // Well-formed ones, for comparison.
    auto psbt{test.psbt};
    psbt.outputs[0].m_proprietary.insert(MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, ParseHex("01c00151" "01c00152")));
    psbt.outputs[0].m_proprietary.insert(MakePQField(PSBT_OUT_PQ_SLHDSA_DERIVATION, std::vector<unsigned char>(32, 1), ParseHex("00" "aabbccdd")));
    const auto fields{psbt.outputs[0].GetP2MRFields()};
    BOOST_CHECK_EQUAL(fields.tree.size(), 2U);
    BOOST_CHECK_EQUAL(fields.slhdsa_derivations.size(), 1U);
    // BIP 360 has trees of one leaf; only descriptors and the wallet refuse to make them.
    auto one_leaf{test.psbt};
    one_leaf.outputs[0].m_proprietary.insert(MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, ParseHex("00c00151")));
    BOOST_CHECK_EQUAL(one_leaf.outputs[0].GetP2MRFields().tree.size(), 1U);
}

BOOST_AUTO_TEST_CASE(no_public_key_above_an_slhdsa_key)
{
    // A quantum computer gets the private key from a public key. Whoever has the private key of
    // a node above an SLH-DSA key, or of the child that the key is made from, has the SLH-DSA key.
    // So no public key on the way to one may be in a PSBT.
    Test test;
    std::vector<std::pair<std::string, std::vector<unsigned char>>> secrets;
    {
        CExtKey node{DecodeExtKey(XPRV)};
        BOOST_REQUIRE(node.key.IsValid());
        const auto add{[&](const std::string& name, const CExtKey& ext) {
            const CPubKey pubkey{ext.key.GetPubKey()};
            secrets.emplace_back("public key of " + name, std::vector<unsigned char>{pubkey.begin(), pubkey.end()});
            secrets.emplace_back("x-only public key of " + name, std::vector<unsigned char>{pubkey.begin() + 1, pubkey.end()});
            secrets.emplace_back("private key of " + name, std::vector<unsigned char>{UCharCast(ext.key.begin()), UCharCast(ext.key.end())});
            secrets.emplace_back("chain code of " + name, std::vector<unsigned char>{ext.chaincode.begin(), ext.chaincode.end()});
        }};
        add("m", node);
        std::string name{"m"};
        for (const uint32_t child : {H | 360, H, H | 1, H}) {
            CExtKey next;
            BOOST_REQUIRE(node.Derive(next, child));
            node = next;
            name += "/" + util::ToString(child & ~H) + "h";
            add(name, node);
        }
        for (const uint32_t index : {0U, 1U}) {
            CExtKey child;
            BOOST_REQUIRE(node.Derive(child, H | index));
            add(name + "/" + util::ToString(index) + "h", child);
        }
    }
    BOOST_REQUIRE_EQUAL(secrets.size(), 28U);

    // Every state of a PSBT: updated, signed through each leaf, combined, finalized.
    std::vector<PartiallySignedTransaction> states;
    auto psbt{test.psbt};
    BOOST_CHECK(IsIncomplete(Sign(test.Public(), psbt, Options(P2MRLeaf::SCHNORR, /*finalize=*/false))));
    UpdatePSBTOutput(test.Public(), psbt, 0, /*p2mr_active=*/true);
    states.push_back(psbt);
    for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
        auto signed_psbt{psbt};
        BOOST_CHECK(Sign(test.keys, signed_psbt, Options(leaf, /*finalize=*/false)).has_value());
        UpdatePSBTOutput(test.keys, signed_psbt, 0, /*p2mr_active=*/true);
        states.push_back(signed_psbt);
        BOOST_CHECK(FinalizePSBT(signed_psbt, /*p2mr_active=*/true));
        states.push_back(signed_psbt);
    }
    const auto combined{CombinePSBTs({states[1], states[3]})};
    BOOST_REQUIRE(combined.has_value());
    states.push_back(*combined);
    BOOST_CHECK_EQUAL(states.size(), 6U);

    for (const auto& state : states) {
        const auto bytes{Bytes(state)};
        // The keys that are meant to be there are found this way.
        BOOST_CHECK(Contains(bytes, test.outputs[0].slhdsa_pubkey->Bytes()));
        BOOST_CHECK(Contains(bytes, test.outputs[1].slhdsa_pubkey->Bytes()));
        BOOST_CHECK(Contains(bytes, test.outputs[0].xonly));
        for (const auto& [name, secret] : secrets) BOOST_CHECK_MESSAGE(!Contains(bytes, secret), name);
        BOOST_CHECK(state.m_xpubs.empty());
    }
}

BOOST_AUTO_TEST_SUITE_END()
