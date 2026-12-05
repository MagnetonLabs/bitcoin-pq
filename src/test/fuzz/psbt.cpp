// Copyright (c) 2019-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/psbt.h>
#include <psbt.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/util/random.h>
#include <uint256.h>
#include <util/check.h>

#include <cstdint>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using node::AnalyzePSBT;
using node::PSBTAnalysis;
using node::PSBTInputAnalysis;

namespace {
using P2MRTree = std::vector<std::tuple<int, std::vector<unsigned char>, int>>;

//! The Merkle root of a script tree given as BuildP2MRTree takes it, computed here without
//! TaprootBuilder: each leaf is joined to the subtree on its left as long as that subtree is at the
//! same depth. std::nullopt if the leaves are not a tree.
std::optional<uint256> P2MRTreeRoot(const P2MRTree& tree)
{
    std::vector<std::pair<int, uint256>> subtrees;
    for (const auto& [leaf_depth, script, leaf_version] : tree) {
        int depth{leaf_depth};
        uint256 hash{ComputeTapleafHash(static_cast<uint8_t>(leaf_version), script)};
        while (!subtrees.empty() && subtrees.back().first == depth) {
            hash = ComputeTapbranchHash(subtrees.back().second, hash);
            subtrees.pop_back();
            --depth;
        }
        subtrees.emplace_back(depth, hash);
    }
    if (subtrees.size() != 1 || subtrees.back().first != 0) return std::nullopt;
    return subtrees.back().second;
}

//! Check what the "bitcoin-pq" fields of an output say, and that the writer of an output writes it
//! all again. They are not in SignatureData (a signer takes the tree of an output from its
//! descriptor), so they are given to the writer here.
void CheckP2MROutputFields(const PSBTOutput& output, uint32_t psbt_version)
{
    const PSBTP2MROutputFields fields{output.GetP2MRFields()};
    SignatureData sigdata;
    std::optional<P2MRSpendData> spenddata;
    if (!fields.tree.empty()) {
        // A tree that the fields of an output give is one that a P2MR output can have: its leaves
        // give one Merkle root, and the control block of each leaf leads from the leaf to that
        // root. (The tree need not be the one of the script of the output: nothing checks that.)
        spenddata = BuildP2MRTree(fields.tree);
        Assert(spenddata);
        Assert(P2MRTreeRoot(fields.tree) == spenddata->merkle_root);
        Assert(!spenddata->scripts.empty() && spenddata->scripts.size() <= fields.tree.size());
        for (const auto& [leaf, control] : spenddata->scripts) {
            const auto& [script, leaf_version] = leaf;
            Assert(ComputeP2MRMerkleRoot(control, ComputeTapleafHash(static_cast<uint8_t>(leaf_version), script)) == spenddata->merkle_root);
        }
        sigdata.p2mr_spenddata = *spenddata;
    }
    sigdata.slhdsa_misc_pubkeys = fields.slhdsa_derivations;

    PSBTOutput output_fill{psbt_version, output.amount, output.script};
    output_fill.FromSignatureData(sigdata);
    const PSBTP2MROutputFields fields_fill{output_fill.GetP2MRFields()};
    Assert(fields_fill.slhdsa_derivations == fields.slhdsa_derivations);
    if (!fields_fill.tree.empty()) {
        // The same tree, though two siblings can come back in the other order.
        Assert(spenddata);
        const auto spenddata_fill{BuildP2MRTree(fields_fill.tree)};
        Assert(spenddata_fill);
        Assert(spenddata_fill->merkle_root == spenddata->merkle_root);
        Assert(spenddata_fill->scripts == spenddata->scripts);
    } else if (spenddata) {
        // The tree comes back unless a leaf is in it twice: the spending data has one control
        // block for such a leaf, which is not enough to find the tree again.
        Assert(spenddata->scripts.size() < fields.tree.size());
    }
    // Each field that is written is a field of the output, and has the value that it had there,
    // but for the order of siblings in the tree.
    const std::vector<unsigned char> tree_key{MakePQField(PSBT_OUT_PQ_P2MR_TREE, {}, {}).key};
    for (const auto& field : output_fill.m_proprietary) {
        const auto original{output.m_proprietary.find(field)};
        Assert(original != output.m_proprietary.end());
        Assert(field.key == tree_key || original->value == field.value);
    }
}
} // namespace

FUZZ_TARGET(psbt)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    FuzzedDataProvider fuzzed_data_provider{buffer.data(), buffer.size()};
    auto str = fuzzed_data_provider.ConsumeRandomLengthString();
    util::Result<PartiallySignedTransaction> psbt_res = DecodeRawPSBT(MakeByteSpan(str));
    if (!psbt_res) {
        return;
    }
    PartiallySignedTransaction psbt_mut = *psbt_res;
    const PartiallySignedTransaction psbt = psbt_mut;

    // We are on purpose not forward compatible, and version 1 is disabled.
    const auto psbt_version{psbt.GetVersion()};
    Assert(psbt_version == 0 || psbt_version == 2);

    // A PSBT must roundtrip.
    std::vector<uint8_t> psbt_ser;
    VectorWriter{psbt_ser, 0, psbt};
    SpanReader reader{psbt_ser};
    PartiallySignedTransaction psbt_roundtrip(deserialize, reader);

    // And be stable across roundtrips.
    std::vector<uint8_t> roundtrip_ser;
    VectorWriter{roundtrip_ser, 0, psbt_roundtrip};
    Assert(psbt_ser == roundtrip_ser);

    const PSBTAnalysis analysis = AnalyzePSBT(psbt);
    (void)PSBTRoleName(analysis.next);
    for (const PSBTInputAnalysis& input_analysis : analysis.inputs) {
        (void)PSBTRoleName(input_analysis.next);
    }

    (void)psbt.GetUnsignedTx();

    for (const PSBTInput& input : psbt.inputs) {
        (void)PSBTInputSigned(input);
        (void)input.GetP2MRFields();
        PSBTInput input_mod = input;
        CTxOut tx_out;
        if (input.GetUTXO(tx_out)) {
            (void)tx_out.IsNull();
            (void)tx_out.ToString();
        }
        // A PSBT input must roundtrip to signature data.
        PSBTInput input_fill{psbt_version, input_mod.prev_txid, input_mod.prev_out, input_mod.sequence};
        SignatureData sig_data;
        input_mod.FillSignatureData(sig_data);
        input_fill.FromSignatureData(sig_data);

        // Only final_script_sig and final_script_witness are filled when sigdata is complete
        if (sig_data.complete) {
            Assert(input_mod.final_script_sig == input_fill.final_script_sig);
            Assert(input_mod.final_script_witness == input_fill.final_script_witness);
        } else {
            // UTXOs don't go into SignatureData
            input_mod.non_witness_utxo.reset();
            input_mod.witness_utxo.SetNull();
            // Sighash type doesn't go into SignatureData
            input_mod.sighash_type.reset();
            // Timelocks don't go into SignatureData
            input_mod.time_locktime.reset();
            input_mod.height_locktime.reset();
            // Of the proprietary fields, only the well-formed "bitcoin-pq" fields are included in
            // SignatureData. All that they say comes back, so that a writer that leaves out a
            // field is found.
            const PSBTP2MRInputFields fields{input_mod.GetP2MRFields()};
            const PSBTP2MRInputFields fields_fill{input_fill.GetP2MRFields()};
            Assert(fields_fill.spenddata.merkle_root == fields.spenddata.merkle_root);
            Assert(fields_fill.spenddata.scripts == fields.spenddata.scripts);
            Assert(fields_fill.slhdsa_sigs == fields.slhdsa_sigs);
            Assert(fields_fill.slhdsa_derivations == fields.slhdsa_derivations);
            // And each one comes back as the field that it was, so that a PSBT that is read and
            // written again does not change.
            for (const auto& field : input_fill.m_proprietary) {
                const auto original{input_mod.m_proprietary.find(field)};
                Assert(original != input_mod.m_proprietary.end());
                Assert(original->value == field.value);
            }
            input_fill.m_proprietary.clear();
            input_mod.m_proprietary.clear();
            // Unknown fields are not included in SignatureData
            input_mod.unknown.clear();

            Assert(input_mod == input_fill);
        }
    }
    (void)CountPSBTUnsignedInputs(psbt);

    for (const PSBTOutput& output : psbt.outputs) {
        CheckP2MROutputFields(output, psbt_version);
        PSBTOutput output_mod = output;
        // A PSBT output must roundtrip to signature data.
        PSBTOutput output_fill{psbt_version, output_mod.amount, output_mod.script};
        SignatureData sig_data;
        output_mod.FillSignatureData(sig_data);
        output_fill.FromSignatureData(sig_data);

        // FillSignatureData will not fill tap tree or internal key if the tree is empty or
        // the key is not fully valid. These need to be cleared before checking for equivalence
        if (output_mod.m_tap_tree.empty() || !output_mod.m_tap_internal_key.IsFullyValid()) {
            output_mod.m_tap_tree.clear();
            std::fill(output_mod.m_tap_internal_key.begin(), output_mod.m_tap_internal_key.end(), 0);
        }
        // Sort m_tap_tree to ensure the vectors match
        std::sort(output_mod.m_tap_tree.begin(), output_mod.m_tap_tree.end());
        std::sort(output_fill.m_tap_tree.begin(), output_fill.m_tap_tree.end());
        // Proprietary fields are not included in SignatureData
        output_mod.m_proprietary.clear();
        // Unknown fields are not included in SignatureData
        output_mod.unknown.clear();

        Assert(output_mod.m_tap_internal_key == output_fill.m_tap_internal_key);
        Assert(output_mod == output_fill);
    }

    psbt_mut = psbt;
    (void)FinalizePSBT(psbt_mut);

    psbt_mut = psbt;
    CMutableTransaction result;
    if (FinalizeAndExtractPSBT(psbt_mut, result)) {
        const PartiallySignedTransaction psbt_from_tx{result};
    }

    PartiallySignedTransaction psbt_merge = psbt;
    str = fuzzed_data_provider.ConsumeRandomLengthString();
    util::Result<PartiallySignedTransaction> psbt_merge_res = DecodeRawPSBT(MakeByteSpan(str));
    if (psbt_merge_res) {
        psbt_merge = *psbt_merge_res;
    }
    psbt_mut = psbt;
    (void)psbt_mut.Merge(psbt_merge);
    psbt_mut = psbt;
    std::optional<PartiallySignedTransaction> comb_res = CombinePSBTs({psbt_mut, psbt_merge});
    if (comb_res) {
        psbt_mut = *comb_res;
    }
    for (const auto& psbt_in : psbt_merge.inputs) {
        (void)psbt_mut.AddInput(psbt_in);
    }
    for (const auto& psbt_out : psbt_merge.outputs) {
        (void)psbt_mut.AddOutput(psbt_out);
    }
    psbt_mut.unknown.insert(psbt_merge.unknown.begin(), psbt_merge.unknown.end());

    RemoveUnnecessaryTransactions(psbt_mut);
}
