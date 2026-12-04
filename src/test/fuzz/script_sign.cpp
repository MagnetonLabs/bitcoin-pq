// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <key.h>
#include <psbt.h>
#include <pubkey.h>
#include <script/keyorigin.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/transaction_utils.h>
#include <util/chaintype.h>
#include <util/translation.h>

#include <cassert>
#include <cstdint>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <vector>

void initialize_script_sign()
{
    static ECC_Context ecc_context{};
    SelectParams(ChainType::REGTEST);
}

FUZZ_TARGET(script_sign, .init = initialize_script_sign)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    const std::vector<uint8_t> key = ConsumeRandomLengthByteVector(fuzzed_data_provider, 128);

    {
        DataStream random_data_stream{ConsumeDataStream(fuzzed_data_provider)};
        std::map<CPubKey, KeyOriginInfo> hd_keypaths;
        try {
            DeserializeHDKeypaths(random_data_stream, key, hd_keypaths);
        } catch (const std::ios_base::failure&) {
        }
        DataStream serialized{};
        SerializeHDKeypaths(serialized, hd_keypaths, CompactSizeWriter(fuzzed_data_provider.ConsumeIntegral<uint8_t>()));
    }

    {
        std::map<CPubKey, KeyOriginInfo> hd_keypaths;
        LIMITED_WHILE (fuzzed_data_provider.ConsumeBool(), 10000) {
            const std::optional<CPubKey> pub_key = ConsumeDeserializable<CPubKey>(fuzzed_data_provider);
            if (!pub_key) {
                break;
            }
            const std::optional<KeyOriginInfo> key_origin_info = ConsumeDeserializable<KeyOriginInfo>(fuzzed_data_provider);
            if (!key_origin_info) {
                break;
            }
            hd_keypaths[*pub_key] = *key_origin_info;
        }
        DataStream serialized{};
        try {
            SerializeHDKeypaths(serialized, hd_keypaths, CompactSizeWriter(fuzzed_data_provider.ConsumeIntegral<uint8_t>()));
        } catch (const std::ios_base::failure&) {
        }
        std::map<CPubKey, KeyOriginInfo> deserialized_hd_keypaths;
        try {
            DeserializeHDKeypaths(serialized, key, deserialized_hd_keypaths);
        } catch (const std::ios_base::failure&) {
        }
        assert(hd_keypaths.size() >= deserialized_hd_keypaths.size());
    }

    {
        SignatureData signature_data_1{ConsumeScript(fuzzed_data_provider)};
        SignatureData signature_data_2{ConsumeScript(fuzzed_data_provider)};
        signature_data_1.MergeSignatureData(signature_data_2);
    }

    FillableSigningProvider provider;
    CKey k = ConsumePrivateKey(fuzzed_data_provider);
    if (k.IsValid()) {
        provider.AddKey(k);
    }

    {
        const std::optional<CMutableTransaction> mutable_transaction = ConsumeDeserializable<CMutableTransaction>(fuzzed_data_provider, TX_WITH_WITNESS);
        const std::optional<CTxOut> tx_out = ConsumeDeserializable<CTxOut>(fuzzed_data_provider);
        const unsigned int n_in = fuzzed_data_provider.ConsumeIntegral<unsigned int>();
        if (mutable_transaction && tx_out && mutable_transaction->vin.size() > n_in) {
            SignatureData signature_data_1 = DataFromTransaction(*mutable_transaction, n_in, *tx_out);
            CTxIn input;
            UpdateInput(input, signature_data_1);
            const CScript script = ConsumeScript(fuzzed_data_provider);
            SignatureData signature_data_2{script};
            signature_data_1.MergeSignatureData(signature_data_2);
        }
        if (mutable_transaction) {
            CTransaction tx_from{*mutable_transaction};
            CMutableTransaction tx_to;
            const std::optional<CMutableTransaction> opt_tx_to = ConsumeDeserializable<CMutableTransaction>(fuzzed_data_provider, TX_WITH_WITNESS);
            if (opt_tx_to) {
                tx_to = *opt_tx_to;
            }
            CMutableTransaction script_tx_to = tx_to;
            CMutableTransaction sign_transaction_tx_to = tx_to;
            if (n_in < tx_to.vin.size() && tx_to.vin[n_in].prevout.n < tx_from.vout.size()) {
                SignatureData empty;
                (void)SignSignature(provider, tx_from, tx_to, n_in, fuzzed_data_provider.ConsumeIntegral<int>(), empty);
            }
            if (n_in < script_tx_to.vin.size()) {
                SignatureData empty;
                auto from_pub_key = ConsumeScript(fuzzed_data_provider);
                auto amount = ConsumeMoney(fuzzed_data_provider);
                auto n_hash_type = fuzzed_data_provider.ConsumeIntegral<int>();
                (void)SignSignature(provider, from_pub_key, script_tx_to, n_in, amount, n_hash_type, empty);
                MutableTransactionSignatureCreator signature_creator{tx_to, n_in, ConsumeMoney(fuzzed_data_provider), {.sighash_type = fuzzed_data_provider.ConsumeIntegral<int>()}};
                std::vector<unsigned char> vch_sig;
                CKeyID address;
                if (fuzzed_data_provider.ConsumeBool()) {
                    if (k.IsValid()) {
                        address = k.GetPubKey().GetID();
                    }
                } else {
                    address = CKeyID{ConsumeUInt160(fuzzed_data_provider)};
                }
                auto script_code = ConsumeScript(fuzzed_data_provider);
                auto sigversion = fuzzed_data_provider.PickValueInArray({SigVersion::BASE, SigVersion::WITNESS_V0});
                (void)signature_creator.CreateSig(provider, vch_sig, address, script_code, sigversion);
            }
            std::map<COutPoint, Coin> coins{ConsumeCoins(fuzzed_data_provider)};
            std::map<int, bilingual_str> input_errors;
            const int sighash_type{fuzzed_data_provider.ConsumeIntegral<int>()};
            const bool p2mr_active{fuzzed_data_provider.ConsumeBool()};
            const P2MRLeaf p2mr_leaf{fuzzed_data_provider.ConsumeBool() ? P2MRLeaf::SLHDSA : P2MRLeaf::SCHNORR};
            (void)SignTransaction(sign_transaction_tx_to, &provider, coins, {.sighash_type = sighash_type, .p2mr_active = p2mr_active, .p2mr_leaf = p2mr_leaf}, input_errors);
        }
    }

    {
        SignatureData signature_data_1;
        (void)ProduceSignature(provider, DUMMY_SIGNATURE_CREATOR, ConsumeScript(fuzzed_data_provider), signature_data_1);
        SignatureData signature_data_2;
        (void)ProduceSignature(provider, DUMMY_MAXIMUM_SIGNATURE_CREATOR, ConsumeScript(fuzzed_data_provider), signature_data_2);
    }

    {
        // A P2MR output, and what a signing provider and the signature data say its script tree
        // is: the tree, with changes. Only leaves of the tree may be left afterwards.
        std::vector<std::tuple<int, std::vector<unsigned char>, int>> leaves;
        LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 8) {
            std::vector<unsigned char> script;
            if (fuzzed_data_provider.ConsumeBool()) {
                script = ConsumeFixedLengthByteVector(fuzzed_data_provider, 32);
                script.insert(script.begin(), 32);
                script.push_back(fuzzed_data_provider.ConsumeBool() ? OP_CHECKSIG : OP_CHECKSLHDSA);
            } else {
                script = ConsumeRandomLengthByteVector(fuzzed_data_provider, 40);
            }
            leaves.emplace_back(fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 4), std::move(script), fuzzed_data_provider.ConsumeBool() ? int{TAPROOT_LEAF_TAPSCRIPT} : fuzzed_data_provider.ConsumeIntegral<int>());
        }
        const auto tree{BuildP2MRTree(leaves)};
        const uint256 root{tree ? tree->merkle_root : ConsumeUInt256(fuzzed_data_provider)};
        const auto changed_tree{[&] {
            P2MRSpendData changed;
            if (tree && fuzzed_data_provider.ConsumeBool()) changed = *tree;
            if (fuzzed_data_provider.ConsumeBool()) changed.merkle_root = ConsumeUInt256(fuzzed_data_provider);
            for (auto& [leaf, control] : changed.scripts) {
                if (fuzzed_data_provider.ConsumeBool()) control = ConsumeRandomLengthByteVector(fuzzed_data_provider, 200);
            }
            LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 4) {
                changed.scripts[{ConsumeRandomLengthByteVector(fuzzed_data_provider, 40), fuzzed_data_provider.ConsumeIntegral<int>()}] = ConsumeRandomLengthByteVector(fuzzed_data_provider, 200);
            }
            return changed;
        }};
        FlatSigningProvider tree_provider;
        tree_provider.mr_trees[root] = changed_tree();
        SignatureData sigdata;
        sigdata.p2mr_spenddata = changed_tree();
        const bool for_this_output{sigdata.p2mr_spenddata.merkle_root.IsNull() || sigdata.p2mr_spenddata.merkle_root == root};
        const P2MRLeaf leaf{fuzzed_data_provider.ConsumeBool() ? P2MRLeaf::SLHDSA : P2MRLeaf::SCHNORR};
        const bool complete{ProduceSignature(tree_provider, DummySignatureCreatorP2MR(leaf, fuzzed_data_provider.ConsumeBool()), GetScriptForDestination(WitnessV2P2MR{root}), sigdata)};
        if (for_this_output) {
            for (const auto& [script_and_version, control] : sigdata.p2mr_spenddata.scripts) {
                assert(control.size() >= P2MR_CONTROL_BASE_SIZE && control.size() <= P2MR_CONTROL_MAX_SIZE && (control.size() - P2MR_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE == 0);
                assert(script_and_version.second >= 0 && script_and_version.second <= 0xfe && control[0] == (script_and_version.second | 1));
                assert(ComputeP2MRMerkleRoot(control, ComputeTapleafHash(script_and_version.second, script_and_version.first)) == root);
            }
        }
        if (complete) {
            // Signed through a leaf of the kind that was asked for, with its script and control block.
            assert(for_this_output && sigdata.scriptWitness.stack.size() == 3);
            const auto& stack{sigdata.scriptWitness.stack};
            assert(stack[0].size() == (leaf == P2MRLeaf::SLHDSA ? size_t{SLHDSA_SIGNATURE_SIZE} : size_t{64}));
            assert(stack[1].size() == 34 && stack[1].back() == (leaf == P2MRLeaf::SLHDSA ? OP_CHECKSLHDSA : OP_CHECKSIG));
            assert(sigdata.p2mr_spenddata.scripts.at({stack[1], int{TAPROOT_LEAF_TAPSCRIPT}}) == stack[2]);
        }
    }
}
