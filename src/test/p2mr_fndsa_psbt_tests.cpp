// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/types.h>
#include <consensus/amount.h>
#include <pqkey.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

using common::PSBTError;
using common::PSBTFillOptions;

namespace {
//! A Schnorr leaf and a Falcon-512 leaf from BIP 32 test vector 1, as in p2mr_fndsa_descriptor_tests.
const std::string XPRV{"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"};
const std::string ACCOUNT_XPRV{"xprv9yVHuDUH3kuy54UMsBLzePydpRKkcUf7xvwWSoisxEBUmF59Ag6Zb1cMztDYtdwgsrZYoszgjuHMi7iDciEtXVVsuH6zFNudPCSQdxTXTVv"};
const std::string DESCRIPTOR{"mr({pk([3442193e/360h/0h/0h]" + ACCOUNT_XPRV + "/0/*),fndsa(" + XPRV + "/360h/0h/4h/0h/*h)})"};
const std::string FINGERPRINT{"3442193e"};
//! The start of the key of every "bitcoin-pq" field: the type, and the identifier with its length.
const std::string KEY_PREFIX{"fc0a626974636f696e2d7071"};

constexpr CAmount AMOUNT{50'000};
//! count (1), signature (3 + 666), script (3 + 901), control block (1 + 33)
constexpr size_t FNDSA_WITNESS_SIZE{1 + 3 + 666 + 3 + 901 + 1 + 33};

using Leaf = std::pair<std::vector<unsigned char>, int>;

PSBTFillOptions Options(P2MRLeaf leaf, bool finalize, bool fndsa_active = true, std::optional<int> sighash_type = std::nullopt)
{
    return {.sighash_type = sighash_type, .finalize = finalize, .p2mr_active = true, .p2mr_leaf = leaf, .fndsa_active = fndsa_active};
}

struct Output {
    CScript script;
    P2MRSpendData tree;
    Leaf fndsa_leaf;
    uint256 fndsa_leaf_hash;
    FNDSAPubKey pubkey;
};

//! A PSBT that spends output 0 of the descriptor and pays to output 1 of it.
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
            Output output;
            output.script = scripts.at(0);
            output.tree = out.mr_trees.at(uint256{std::span{scripts[0]}.subspan(2)});
            for (const auto& [leaf, control] : output.tree.scripts) {
                if (leaf.first.back() != OP_CHECKFNDSA) continue;
                output.fndsa_leaf = leaf;
                output.fndsa_leaf_hash = ComputeTapleafHash(leaf.second, leaf.first);
                output.pubkey = FNDSAPubKey{std::span{leaf.first}.subspan(3).first<FNDSAPubKey::SIZE>()};
            }
            BOOST_REQUIRE_EQUAL(output.fndsa_leaf.first.size(), 901U);
            outputs.push_back(std::move(output));
            keys.Merge(std::move(out));
        }
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        tx.vout.emplace_back(AMOUNT - 1000, outputs[1].script);
        psbt = PartiallySignedTransaction{tx};
        psbt.inputs[0].witness_utxo = CTxOut{AMOUNT, outputs[0].script};
    }

    HidingSigningProvider Public() const { return HidingSigningProvider{&keys, /*hide_secret=*/true, /*hide_origin=*/false}; }
};

util::Expected<void, PSBTError> Sign(const SigningProvider& provider, PartiallySignedTransaction& psbt, const PSBTFillOptions& options)
{
    const auto txdata{PrecomputePSBTData(psbt)};
    BOOST_REQUIRE(txdata.has_value());
    return SignPSBTInput(provider, psbt, 0, &*txdata, options);
}

bool IsFinalAndValid(const PartiallySignedTransaction& psbt, bool fndsa_active)
{
    const auto txdata{PrecomputePSBTData(psbt)};
    BOOST_REQUIRE(txdata.has_value());
    return PSBTInputSignedAndVerified(psbt, 0, &*txdata, /*p2mr_active=*/true, /*pq_sunset=*/false, fndsa_active);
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

const PSBTProprietary& FieldOf(const std::set<PSBTProprietary>& fields, uint64_t subtype)
{
    const auto it{std::ranges::find_if(fields, [&](const auto& field) { return field.identifier == PSBT_PQ_IDENTIFIER && field.subtype == subtype; })};
    BOOST_REQUIRE(it != fields.end());
    return *it;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_fndsa_psbt_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(updater_adds_the_derivation)
{
    Test test;
    const Output& spent{test.outputs[0]};
    BOOST_CHECK(!Sign(test.Public(), test.psbt, Options(P2MRLeaf::FNDSA, /*finalize=*/true)).has_value());
    const PSBTInput& input{test.psbt.inputs[0]};
    const auto fields{input.GetP2MRFields()};
    BOOST_CHECK(fields.spenddata.scripts == spent.tree.scripts);
    BOOST_CHECK(fields.fndsa_sigs.empty());
    BOOST_REQUIRE_EQUAL(fields.fndsa_derivations.size(), 1U);
    const auto& [pubkey, origin]{*fields.fndsa_derivations.begin()};
    BOOST_CHECK(pubkey == spent.pubkey);
    BOOST_CHECK(origin.first == std::set<uint256>{spent.fndsa_leaf_hash});
    BOOST_CHECK_EQUAL(HexStr(origin.second.fingerprint), FINGERPRINT);

    // Subtype 0x09: the key is the public key, the value as for SLH-DSA keys.
    const auto& field{FieldOf(input.m_proprietary, PSBT_IN_PQ_FNDSA_DERIVATION)};
    BOOST_CHECK_EQUAL(HexStr(field.key), KEY_PREFIX + "09" + HexStr(spent.pubkey.Bytes()));
    BOOST_CHECK_EQUAL(HexStr(field.value), "01" + HexStr(spent.fndsa_leaf_hash) + FINGERPRINT + "68010080" "00000080" "04000080" "00000080" "00000080");
    const auto bytes{Bytes(test.psbt)};
    BOOST_CHECK(Bytes(Read(bytes)) == bytes);
    BOOST_CHECK_EQUAL(Read(bytes).inputs[0].GetP2MRFields().fndsa_derivations.size(), 1U);
}

BOOST_AUTO_TEST_CASE(signer_and_finalizer)
{
    Test test;
    const Output& spent{test.outputs[0]};
    BOOST_CHECK(Sign(test.keys, test.psbt, Options(P2MRLeaf::FNDSA, /*finalize=*/false)).has_value());
    const PSBTInput& input{test.psbt.inputs[0]};
    BOOST_CHECK(input.final_script_witness.IsNull());
    const auto fields{input.GetP2MRFields()};
    BOOST_REQUIRE_EQUAL(fields.fndsa_sigs.size(), 1U);
    const auto& signature{fields.fndsa_sigs.at({spent.pubkey, spent.fndsa_leaf_hash})};
    BOOST_CHECK_EQUAL(signature.size(), FNDSA_SIGNATURE_SIZE);
    // Subtype 0x08: the key is the public key and the leaf hash, the value the signature.
    const auto& field{FieldOf(input.m_proprietary, PSBT_IN_PQ_FNDSA_SIG)};
    BOOST_CHECK_EQUAL(HexStr(field.key), KEY_PREFIX + "08" + HexStr(spent.pubkey.Bytes()) + HexStr(spent.fndsa_leaf_hash));
    BOOST_CHECK(field.value == signature);
    BOOST_CHECK(input.m_tap_script_sigs.empty() && fields.slhdsa_sigs.empty());
    const auto bytes{Bytes(test.psbt)};
    BOOST_CHECK(Bytes(Read(bytes)) == bytes);
    BOOST_CHECK(Read(bytes).inputs[0].GetP2MRFields().fndsa_sigs == fields.fndsa_sigs);

    // A finalizer that does not know that OP_CHECKFNDSA is defined does not finalize the input:
    // the witness would be refused by the mempool.
    auto unaware{test.psbt};
    BOOST_CHECK(!FinalizePSBT(unaware, /*p2mr_active=*/true));
    BOOST_CHECK(Bytes(unaware) == bytes);

    BOOST_CHECK(FinalizePSBT(test.psbt, /*p2mr_active=*/true, /*fndsa_active=*/true));
    BOOST_REQUIRE_EQUAL(input.final_script_witness.stack.size(), 3U);
    BOOST_CHECK_EQUAL(GetSerializeSize(input.final_script_witness.stack), FNDSA_WITNESS_SIZE);
    BOOST_CHECK(input.final_script_witness.stack[0] == signature);
    BOOST_CHECK(input.final_script_witness.stack[1] == spent.fndsa_leaf.first);
    BOOST_CHECK(IsFinalAndValid(test.psbt, /*fndsa_active=*/true));
    BOOST_CHECK(!IsFinalAndValid(test.psbt, /*fndsa_active=*/false));

    // A signer of another leaf completes the input from the signature in the PSBT while the
    // deployment is active, and not before.
    Test other;
    BOOST_CHECK(Sign(other.keys, other.psbt, Options(P2MRLeaf::FNDSA, /*finalize=*/false)).has_value());
    auto before{other.psbt};
    BOOST_CHECK(!Sign(DUMMY_SIGNING_PROVIDER, before, Options(P2MRLeaf::SCHNORR, /*finalize=*/true, /*fndsa_active=*/false)).has_value());
    BOOST_CHECK(before.inputs[0].final_script_witness.IsNull());
    BOOST_CHECK(Sign(DUMMY_SIGNING_PROVIDER, other.psbt, Options(P2MRLeaf::SCHNORR, /*finalize=*/true)).has_value());
    BOOST_CHECK_EQUAL(GetSerializeSize(other.psbt.inputs[0].final_script_witness.stack), FNDSA_WITNESS_SIZE);
}

BOOST_AUTO_TEST_CASE(hash_types_and_fields_that_are_not_well_formed)
{
    // The hash type follows the signature in the field.
    Test test;
    BOOST_CHECK(Sign(test.keys, test.psbt, Options(P2MRLeaf::FNDSA, /*finalize=*/false, /*fndsa_active=*/true, SIGHASH_ALL)).has_value());
    const auto signed_fields{test.psbt.inputs[0].GetP2MRFields()};
    BOOST_REQUIRE_EQUAL(signed_fields.fndsa_sigs.size(), 1U);
    const auto& signature{signed_fields.fndsa_sigs.begin()->second};
    BOOST_CHECK_EQUAL(signature.size(), FNDSA_SIGNATURE_SIZE + 1);
    BOOST_CHECK_EQUAL(signature.back(), SIGHASH_ALL);
    // A signer asked for another hash type refuses the PSBT.
    auto other_type{test.psbt};
    const auto result{Sign(test.keys, other_type, Options(P2MRLeaf::FNDSA, /*finalize=*/true, /*fndsa_active=*/true, SIGHASH_NONE))};
    BOOST_CHECK(!result.has_value() && result.error() == PSBTError::SIGHASH_MISMATCH);

    // Fields with a key or a value of another size are not read.
    const Output& spent{test.outputs[0]};
    PSBTInput input{test.psbt.inputs[0]};
    input.m_proprietary.clear();
    const auto key{spent.pubkey.Bytes()};
    std::vector<unsigned char> key_leaf{key.begin(), key.end()};
    key_leaf.insert(key_leaf.end(), spent.fndsa_leaf_hash.begin(), spent.fndsa_leaf_hash.end());
    input.m_proprietary.insert(MakePQField(PSBT_IN_PQ_FNDSA_SIG, std::span{key_leaf}.first(key_leaf.size() - 1), std::vector<unsigned char>(FNDSA_SIGNATURE_SIZE)));
    input.m_proprietary.insert(MakePQField(PSBT_IN_PQ_FNDSA_SIG, key_leaf, std::vector<unsigned char>(FNDSA_SIGNATURE_SIZE + 2)));
    input.m_proprietary.insert(MakePQField(PSBT_IN_PQ_FNDSA_DERIVATION, std::span{key}.first(32), {0x00, 0x34, 0x42, 0x19, 0x3e}));
    const auto fields{input.GetP2MRFields()};
    BOOST_CHECK(fields.fndsa_sigs.empty() && fields.fndsa_derivations.empty());
}

BOOST_AUTO_TEST_CASE(output_fields)
{
    Test test;
    const Output& paid_to{test.outputs[1]};
    UpdatePSBTOutput(test.Public(), test.psbt, 0, /*p2mr_active=*/true);
    const PSBTOutput& output{test.psbt.outputs[0]};
    const auto fields{output.GetP2MRFields()};
    BOOST_REQUIRE_EQUAL(fields.fndsa_derivations.size(), 1U);
    BOOST_CHECK(fields.fndsa_derivations.begin()->first == paid_to.pubkey);
    // Subtype 0x04 of an output.
    const auto& field{FieldOf(output.m_proprietary, PSBT_OUT_PQ_FNDSA_DERIVATION)};
    BOOST_CHECK_EQUAL(HexStr(field.key), KEY_PREFIX + "04" + HexStr(paid_to.pubkey.Bytes()));
    BOOST_CHECK_EQUAL(HexStr(field.value), "01" + HexStr(paid_to.fndsa_leaf_hash) + FINGERPRINT + "68010080" "00000080" "04000080" "00000080" "01000080");
    const auto bytes{Bytes(test.psbt)};
    BOOST_CHECK(Bytes(Read(bytes)) == bytes);
}

BOOST_AUTO_TEST_SUITE_END()
