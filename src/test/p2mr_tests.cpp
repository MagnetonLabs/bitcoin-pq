// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/bip360_p2mr_construction.json.h>
#include <test/data/bip360_p2mr_spending.json.h>

#include <addresstype.h>
#include <chainparams.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <key_io.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <map>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {
//! Consensus flags of a block in which the P2MR rules are active.
const script_verify_flags P2MR_CONSENSUS_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};
//! Consensus flags of a block in which the P2MR rules are not active.
const script_verify_flags PRE_P2MR_CONSENSUS_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};

const std::map<std::string, ScriptError> EXPECTED_ERRORS{
    {"invalid signature", SCRIPT_ERR_SCHNORR_SIG},
    {"invalid hash type", SCRIPT_ERR_SCHNORR_SIG_HASHTYPE},
    {"witness program mismatch", SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH},
    {"invalid control byte", SCRIPT_ERR_P2MR_WRONG_CONTROL_BYTE},
    {"invalid control block size", SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE},
    {"empty witness", SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY},
    {"fewer than two witness elements", SCRIPT_ERR_P2MR_WRONG_WITNESS_SIZE},
    {"annex with fewer than two remaining witness elements", SCRIPT_ERR_P2MR_WRONG_WITNESS_SIZE},
};

CScript ScriptFromHex(const std::string& hex)
{
    const auto bytes{ParseHex(hex)};
    return CScript{bytes.begin(), bytes.end()};
}

CTxOut UtxoFromJSON(const UniValue& utxo)
{
    return CTxOut{CAmount{utxo["amountSats"].getInt<int64_t>()}, ScriptFromHex(utxo["scriptPubKey"].get_str())};
}

CMutableTransaction TxFromHex(const std::string& hex)
{
    const auto bytes{ParseHex(hex)};
    CMutableTransaction tx;
    SpanReader{bytes} >> TX_WITH_WITNESS(tx);
    return tx;
}

//! Verify the spend of input `in` of `tx`, which spends `utxos[in]`.
bool VerifyInput(const CMutableTransaction& mtx, const std::vector<CTxOut>& utxos, unsigned int in, script_verify_flags flags, ScriptError& err)
{
    const CTransaction tx{mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{utxos});
    const TransactionSignatureChecker checker{&tx, in, utxos[in].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    return VerifyScript(tx.vin[in].scriptSig, utxos[in].scriptPubKey, &tx.vin[in].scriptWitness, flags, checker, &err);
}

//! Collect the leaves of a script tree in the order of their "id".
void CollectLeaves(const UniValue& tree, std::map<int, const UniValue*>& leaves)
{
    if (tree.isArray()) {
        for (const auto& child : tree.getValues()) CollectLeaves(child, leaves);
    } else if (tree.isObject()) {
        leaves[tree["id"].getInt<int>()] = &tree;
    }
}

//! The leaves of a script tree of the BIP 360 vectors as BuildP2MRTree takes them, with their ids.
void CollectLeavesWithDepth(const UniValue& tree, int depth, std::vector<std::tuple<int, std::vector<unsigned char>, int>>& leaves, std::vector<int>& ids)
{
    if (tree.isArray()) {
        for (const auto& child : tree.getValues()) CollectLeavesWithDepth(child, depth + 1, leaves, ids);
    } else if (tree.isObject()) {
        leaves.emplace_back(depth, ParseHex(tree["script"].get_str()), tree["leafVersion"].getInt<int>());
        ids.push_back(tree["id"].getInt<int>());
    }
}

using valtype = std::vector<unsigned char>;

struct SpendResult {
    bool ok;
    ScriptError err;
};

//! Verify the spend of an output with the given scriptPubKey by a transaction with one input and one output.
SpendResult Spend(const CScript& script_pubkey, const CScript& script_sig, const std::vector<valtype>& witness, script_verify_flags flags)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(Txid::FromUint256(uint256::ONE), 0);
    tx.vin[0].scriptSig = script_sig;
    tx.vin[0].scriptWitness.stack = witness;
    tx.vout.emplace_back(CAmount{1}, CScript() << OP_TRUE);
    ScriptError err;
    const bool ok{VerifyInput(tx, {CTxOut{CAmount{1000}, script_pubkey}}, 0, flags, err)};
    return {ok, err};
}

CScript P2MRScript(const uint256& merkle_root) { return CScript() << OP_2 << ToByteVector(merkle_root); }

valtype ControlBlock(uint8_t control_byte, const std::vector<uint256>& path)
{
    valtype control{control_byte};
    for (const auto& node : path) control.insert(control.end(), node.begin(), node.end());
    return control;
}

uint256 MerkleRoot(uint8_t leaf_version, const valtype& script, const std::vector<uint256>& path)
{
    uint256 node{ComputeTapleafHash(leaf_version, script)};
    for (const auto& sibling : path) node = ComputeTapbranchHash(node, sibling);
    return node;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(bip360_construction_vectors)
{
    UniValue tests;
    Assert(tests.read(json_tests::bip360_p2mr_construction));

    unsigned int checked{0};
    for (const auto& vec : tests["test_vectors"].getValues()) {
        const auto& expected{vec["expected"]};
        if (!expected.exists("scriptPathControlBlocks")) continue; // Vectors about wallet-side errors
        const std::string id{vec["id"].get_str()};

        const CScript spk{ScriptFromHex(expected["scriptPubKey"].get_str())};
        const uint256 merkle_root{ParseHex(vec["intermediary"]["merkleRoot"].get_str())};

        // The scriptPubKey is OP_2 followed by a push of the Merkle root.
        BOOST_CHECK_MESSAGE(spk == (CScript() << OP_2 << ToByteVector(merkle_root)), id);

        // The output type is recognized.
        std::vector<std::vector<unsigned char>> solutions;
        BOOST_CHECK_MESSAGE(Solver(spk, solutions) == TxoutType::WITNESS_V2_P2MR, id);
        BOOST_REQUIRE_EQUAL(solutions.size(), 1U);
        BOOST_CHECK_MESSAGE(solutions[0] == ToByteVector(merkle_root), id);

        // The destination round-trips through the script and the address.
        CTxDestination dest;
        BOOST_CHECK_MESSAGE(ExtractDestination(spk, dest), id);
        BOOST_REQUIRE_MESSAGE(std::holds_alternative<WitnessV2P2MR>(dest), id);
        BOOST_CHECK_MESSAGE(std::get<WitnessV2P2MR>(dest).GetMerkleRoot() == merkle_root, id);
        BOOST_CHECK_MESSAGE(GetScriptForDestination(dest) == spk, id);
        BOOST_CHECK_MESSAGE(IsValidDestination(dest), id);
        const std::string address{expected["bip350Address"].get_str()};
        BOOST_CHECK_EQUAL(EncodeDestination(dest), address);
        const CTxDestination decoded{DecodeDestination(address)};
        BOOST_REQUIRE_MESSAGE(std::holds_alternative<WitnessV2P2MR>(decoded), id);
        BOOST_CHECK_MESSAGE(GetScriptForDestination(decoded) == spk, id);

        // Every leaf commits to the Merkle root through its control block.
        std::map<int, const UniValue*> leaves;
        CollectLeaves(vec["given"]["scriptTree"], leaves);
        const auto& leaf_hashes{vec["intermediary"]["leafHashes"].getValues()};
        const auto& control_blocks{expected["scriptPathControlBlocks"].getValues()};
        BOOST_REQUIRE_EQUAL(leaves.size(), leaf_hashes.size());
        BOOST_REQUIRE_EQUAL(leaves.size(), control_blocks.size());
        for (const auto& [leaf_id, leaf] : leaves) {
            const auto script{ParseHex((*leaf)["script"].get_str())};
            const uint8_t leaf_version{(*leaf)["leafVersion"].getInt<uint8_t>()};
            const uint256 leaf_hash{ComputeTapleafHash(leaf_version, script)};
            BOOST_CHECK_EQUAL(HexStr(leaf_hash), leaf_hashes[leaf_id].get_str());

            const auto control{ParseHex(control_blocks[leaf_id].get_str())};
            BOOST_REQUIRE_MESSAGE(control.size() >= P2MR_CONTROL_BASE_SIZE && control.size() <= P2MR_CONTROL_MAX_SIZE, id);
            BOOST_REQUIRE_MESSAGE((control.size() - P2MR_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE == 0, id);
            BOOST_CHECK_MESSAGE(control[0] == (leaf_version | 1), id);
            BOOST_CHECK_MESSAGE(ComputeP2MRMerkleRoot(control, leaf_hash) == merkle_root, id);
        }
        ++checked;
    }
    BOOST_CHECK_EQUAL(checked, 7U);
}

BOOST_AUTO_TEST_CASE(bip360_construction_vectors_tree_builder)
{
    UniValue tests;
    Assert(tests.read(json_tests::bip360_p2mr_construction));

    unsigned int checked{0}, with_duplicates{0};
    for (const auto& vec : tests["test_vectors"].getValues()) {
        const auto& expected{vec["expected"]};
        if (!expected.exists("scriptPathControlBlocks")) continue; // Vectors about wallet-side errors
        const std::string id{vec["id"].get_str()};
        const auto& control_blocks{expected["scriptPathControlBlocks"].getValues()};

        std::vector<std::tuple<int, std::vector<unsigned char>, int>> leaves;
        std::vector<int> ids;
        CollectLeavesWithDepth(vec["given"]["scriptTree"], 0, leaves, ids);
        BOOST_REQUIRE_EQUAL(leaves.size(), control_blocks.size());

        const auto tree{BuildP2MRTree(leaves)};
        BOOST_REQUIRE_MESSAGE(tree, id);
        BOOST_CHECK_EQUAL(HexStr(tree->merkle_root), vec["intermediary"]["merkleRoot"].get_str());
        BOOST_CHECK_EQUAL(HexStr(GetScriptForDestination(WitnessV2P2MR{tree->merkle_root})), expected["scriptPubKey"].get_str());

        // The control block of every leaf is the one of the vector. A script that is in the tree
        // more than once has the shortest of its control blocks.
        std::map<std::pair<std::vector<unsigned char>, int>, std::vector<std::string>> expected_controls;
        for (size_t i{0}; i < leaves.size(); ++i) {
            const auto& [depth, script, leaf_version] = leaves[i];
            expected_controls[{script, leaf_version}].push_back(control_blocks[ids[i]].get_str());
            BOOST_CHECK_EQUAL(control_blocks[ids[i]].get_str().size(), 2 * (P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * depth));
        }
        BOOST_CHECK_EQUAL(tree->scripts.size(), expected_controls.size());
        for (auto& [leaf, controls] : expected_controls) {
            std::ranges::sort(controls, {}, [](const std::string& control) { return control.size(); });
            BOOST_REQUIRE_MESSAGE(tree->scripts.contains(leaf), id);
            BOOST_CHECK_EQUAL(HexStr(tree->scripts.at(leaf)), controls.front());
        }

        // The tree is found again from the control blocks, unless one of several for a script
        // was left out.
        const auto inferred{InferP2MRTree(*tree)};
        if (expected_controls.size() == leaves.size()) {
            BOOST_REQUIRE_MESSAGE(inferred, id);
            BOOST_CHECK_EQUAL(inferred->size(), leaves.size());
            const auto again{BuildP2MRTree(*inferred)};
            BOOST_REQUIRE_MESSAGE(again, id);
            BOOST_CHECK(again->merkle_root == tree->merkle_root);
            BOOST_CHECK(again->scripts == tree->scripts);
        } else {
            ++with_duplicates;
        }
        ++checked;
    }
    BOOST_CHECK_EQUAL(checked, 7U);
    BOOST_CHECK_EQUAL(with_duplicates, 1U);
}

BOOST_AUTO_TEST_CASE(tree_builder_refuses_what_is_not_a_tree)
{
    const std::vector<unsigned char> script{OP_TRUE};
    using Leaves = std::vector<std::tuple<int, std::vector<unsigned char>, int>>;
    BOOST_CHECK(!BuildP2MRTree(Leaves{}));
    // One leaf is a tree; its control block is the control byte alone.
    const auto single{BuildP2MRTree(Leaves{{0, script, 0xc0}})};
    BOOST_REQUIRE(single);
    BOOST_CHECK(single->merkle_root == ComputeTapleafHash(0xc0, script));
    BOOST_CHECK_EQUAL(HexStr(single->scripts.at({script, 0xc0})), "c1");
    // Depths that do not make a tree.
    BOOST_CHECK(!BuildP2MRTree(Leaves{{1, script, 0xc0}}));
    BOOST_CHECK(!BuildP2MRTree(Leaves{{0, script, 0xc0}, {0, script, 0xc0}}));
    BOOST_CHECK(!BuildP2MRTree(Leaves{{1, script, 0xc0}, {2, script, 0xc0}}));
    BOOST_CHECK(!BuildP2MRTree(Leaves{{-1, script, 0xc0}}));
    BOOST_CHECK(!BuildP2MRTree(Leaves{{129, script, 0xc0}}));
    BOOST_CHECK(BuildP2MRTree(Leaves{{1, script, 0xc0}, {2, script, 0xc0}, {2, script, 0xc2}}));
    // Leaf versions with the lowest bit set, or that are not a byte.
    for (const int leaf_version : {0xc1, 0x01, 0x100, 0x1c0, -2}) {
        BOOST_CHECK(!BuildP2MRTree(Leaves{{0, script, leaf_version}}));
        BOOST_CHECK(!BuildP2MRTree(Leaves{{1, script, 0xc0}, {1, script, leaf_version}}));
    }

    // Inference refuses data that is not the tree of its Merkle root.
    auto tree{*Assert(BuildP2MRTree(Leaves{{1, script, 0xc0}, {1, {OP_FALSE}, 0xc0}}))};
    BOOST_CHECK_EQUAL(Assert(InferP2MRTree(tree))->size(), 2U);
    P2MRSpendData other_root{tree};
    other_root.merkle_root = uint256::ONE;
    BOOST_CHECK(!InferP2MRTree(other_root));
    other_root.merkle_root = uint256::ZERO;
    BOOST_CHECK(!InferP2MRTree(other_root));
    P2MRSpendData one_missing{tree};
    one_missing.scripts.erase(std::pair<std::vector<unsigned char>, int>{script, 0xc0});
    BOOST_CHECK(!InferP2MRTree(one_missing));
    // Control blocks of impossible sizes are passed over.
    for (const size_t size : {size_t{0}, size_t{2}, size_t{32}, P2MR_CONTROL_MAX_SIZE + 32}) {
        P2MRSpendData bad_control{tree};
        bad_control.scripts.at({script, 0xc0}).resize(size);
        BOOST_CHECK(!InferP2MRTree(bad_control));
    }
}

BOOST_AUTO_TEST_CASE(bip360_valid_spending_vectors)
{
    UniValue tests;
    Assert(tests.read(json_tests::bip360_p2mr_spending));

    unsigned int checked{0};
    for (const auto& vec : tests["scriptPathSpending"].getValues()) {
        const CMutableTransaction tx{TxFromHex(vec["auxiliary"]["fullySignedTx"].get_str())};
        std::vector<CTxOut> utxos;
        for (const auto& utxo : vec["given"]["utxosSpent"].getValues()) utxos.push_back(UtxoFromJSON(utxo));
        BOOST_REQUIRE_EQUAL(tx.vin.size(), utxos.size());

        for (const auto& input : vec["inputSpending"].getValues()) {
            const unsigned int in{input["given"]["txinIndex"].getInt<unsigned int>()};
            const std::string comment{input["comment"].get_str()};

            // The witness in the signed transaction is the expected one.
            const auto& expected_witness{input["expected"]["witness"].getValues()};
            BOOST_REQUIRE_EQUAL(tx.vin[in].scriptWitness.stack.size(), expected_witness.size());
            for (size_t i{0}; i < expected_witness.size(); ++i) {
                BOOST_CHECK_EQUAL(HexStr(tx.vin[in].scriptWitness.stack[i]), expected_witness[i].get_str());
            }

            ScriptError err;
            // Valid under the P2MR rules.
            BOOST_CHECK_MESSAGE(VerifyInput(tx, utxos, in, P2MR_CONSENSUS_FLAGS, err), comment << ": " << ScriptErrorString(err));
            BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, comment);
            // Valid for nodes that do not enforce the P2MR rules.
            BOOST_CHECK_MESSAGE(VerifyInput(tx, utxos, in, PRE_P2MR_CONSENSUS_FLAGS, err), comment);
            // Not relayed while the P2MR rules are not active.
            BOOST_CHECK_MESSAGE(!VerifyInput(tx, utxos, in, STANDARD_SCRIPT_VERIFY_FLAGS, err), comment);
            BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, comment);
            ++checked;
        }
    }
    BOOST_CHECK_EQUAL(checked, 12U);
}

BOOST_AUTO_TEST_CASE(bip360_invalid_spending_vectors)
{
    UniValue tests;
    Assert(tests.read(json_tests::bip360_p2mr_spending));

    unsigned int checked{0};
    for (const auto& vec : tests["invalidSpending"].getValues()) {
        const std::string id{vec["id"].get_str()};
        const CMutableTransaction tx{TxFromHex(vec["given"]["rawTx"].get_str())};
        const std::vector<CTxOut> utxos{UtxoFromJSON(vec["given"]["utxoSpent"])};
        BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);

        const auto expected_error{EXPECTED_ERRORS.find(vec["expected"]["error"].get_str())};
        BOOST_REQUIRE_MESSAGE(expected_error != EXPECTED_ERRORS.end(), id);

        ScriptError err;
        // Invalid under the P2MR rules, for the expected reason.
        BOOST_CHECK_MESSAGE(!VerifyInput(tx, utxos, 0, P2MR_CONSENSUS_FLAGS, err), id);
        BOOST_CHECK_MESSAGE(err == expected_error->second, id << ": " << ScriptErrorString(err));
        // The P2MR rules are a soft fork: nodes that do not enforce them accept the same spend.
        BOOST_CHECK_MESSAGE(VerifyInput(tx, utxos, 0, PRE_P2MR_CONSENSUS_FLAGS, err), id);
        ++checked;
    }
    BOOST_CHECK_EQUAL(checked, 10U);
}

BOOST_AUTO_TEST_CASE(p2mr_not_p2sh_wrapped_or_other_sizes)
{
    // Only a native witness version 2 program of exactly 32 bytes is P2MR.
    const std::vector<unsigned char> program31(31, 0x42);
    const std::vector<unsigned char> program33(33, 0x42);
    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK(Solver(CScript() << OP_2 << program31, solutions) == TxoutType::WITNESS_UNKNOWN);
    BOOST_CHECK(Solver(CScript() << OP_2 << program33, solutions) == TxoutType::WITNESS_UNKNOWN);
    BOOST_CHECK(Solver(CScript() << OP_3 << std::vector<unsigned char>(32, 0x42), solutions) == TxoutType::WITNESS_UNKNOWN);
    BOOST_CHECK(Solver(CScript() << OP_1 << std::vector<unsigned char>(32, 0x42), solutions) == TxoutType::WITNESS_V1_TAPROOT);
}

BOOST_AUTO_TEST_CASE(p2mr_inputs_standardness)
{
    // Spending a P2MR output is only standard while the P2MR rules are active. Otherwise it is rejected like
    // any other undefined witness program, with the same reason.
    CCoinsViewCache coins{&CoinsViewEmpty::Get()};
    CMutableTransaction tx_create;
    tx_create.vout.emplace_back(CAmount{1000}, GetScriptForDestination(WitnessV2P2MR{uint256::ONE}));
    AddCoins(coins, CTransaction{tx_create}, 0, false);
    CMutableTransaction tx_spend;
    tx_spend.vin.emplace_back(tx_create.GetHash(), 0);

    for (const auto& res : {ValidateInputsStandardness(CTransaction{tx_spend}, coins),
                            ValidateInputsStandardness(CTransaction{tx_spend}, coins, /*p2mr_active=*/false)}) {
        BOOST_CHECK(res.IsInvalid());
        BOOST_CHECK_EQUAL(res.GetRejectReason(), "bad-txns-nonstandard-inputs");
        BOOST_CHECK_EQUAL(res.GetDebugMessage(), "input 0 witness program is undefined");
    }
    BOOST_CHECK(ValidateInputsStandardness(CTransaction{tx_spend}, coins, /*p2mr_active=*/true).IsValid());
}

BOOST_AUTO_TEST_CASE(p2mr_witness_standardness)
{
    const CScript leaf_script{CScript() << OP_DROP << OP_TRUE};
    const uint256 leaf_hash{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_script)};
    const uint256 sibling{uint256::ONE};
    const std::vector<unsigned char> script{leaf_script.begin(), leaf_script.end()};
    std::vector<unsigned char> control{TAPROOT_LEAF_TAPSCRIPT | 1};
    control.insert(control.end(), sibling.begin(), sibling.end());

    CCoinsViewCache coins{&CoinsViewEmpty::Get()};
    CMutableTransaction tx_create;
    // A tree with two leaves, and a tree that consists of the leaf only.
    tx_create.vout.emplace_back(CAmount{1000}, GetScriptForDestination(WitnessV2P2MR{ComputeTapbranchHash(leaf_hash, sibling)}));
    tx_create.vout.emplace_back(CAmount{1000}, GetScriptForDestination(WitnessV2P2MR{leaf_hash}));
    AddCoins(coins, CTransaction{tx_create}, 0, false);

    const auto is_standard{[&](uint32_t vout, const std::vector<std::vector<unsigned char>>& witness) {
        CMutableTransaction tx_spend;
        tx_spend.vin.emplace_back(tx_create.GetHash(), vout);
        tx_spend.vin[0].scriptWitness.stack = witness;
        // The spend is valid by consensus in every case.
        ScriptError err;
        BOOST_CHECK(VerifyInput(tx_spend, {tx_create.vout[vout]}, 0, P2MR_CONSENSUS_FLAGS, err));
        return IsWitnessStandard(CTransaction{tx_spend}, coins);
    }};

    const std::vector<unsigned char> item{0x42};
    const std::vector<unsigned char> annex{ANNEX_TAG, 0x00};
    BOOST_CHECK(is_standard(0, {item, script, control}));
    BOOST_CHECK(is_standard(0, {std::vector<unsigned char>(MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE, 0x42), script, control}));
    // Stack items are limited as they are for Taproot script path spends.
    BOOST_CHECK(!is_standard(0, {std::vector<unsigned char>(MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE + 1, 0x42), script, control}));
    // An annex has no defined meaning.
    BOOST_CHECK(!is_standard(0, {item, script, control, annex}));
    // A leaf at depth zero is not executed, so that spend path is reserved for future rules. Any number of
    // unused stack items could be attached to such a spend.
    const std::vector<unsigned char> control_depth_zero{TAPROOT_LEAF_TAPSCRIPT | 1};
    BOOST_CHECK(!is_standard(1, {script, control_depth_zero}));
    BOOST_CHECK(!is_standard(1, {item, script, control_depth_zero}));
    BOOST_CHECK(!is_standard(1, {item, item, item, script, control_depth_zero}));
}

BOOST_AUTO_TEST_CASE(control_block_sizes)
{
    // A leaf with an unknown leaf version, so that the script is not executed at any depth.
    const valtype script{OP_RETURN};
    for (size_t depth{0}; depth <= 130; ++depth) {
        std::vector<uint256> path;
        for (size_t i{0}; i < depth; ++i) path.emplace_back(static_cast<uint8_t>(i + 1));
        const CScript script_pubkey{P2MRScript(MerkleRoot(0xc2, script, path))};
        const valtype control{ControlBlock(0xc3, path)};

        const auto spend{Spend(script_pubkey, {}, {script, control}, P2MR_CONSENSUS_FLAGS)};
        if (depth <= 128) {
            BOOST_CHECK_MESSAGE(spend.ok, depth);
        } else {
            BOOST_CHECK_MESSAGE(!spend.ok && spend.err == SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE, depth);
        }
        BOOST_CHECK(Spend(script_pubkey, {}, {script, control}, PRE_P2MR_CONSENSUS_FLAGS).ok);

        // Sizes that are not 1 + 32 * m.
        for (const int delta : {-1, 1, 31, 33}) {
            valtype resized{control};
            resized.resize(static_cast<size_t>(static_cast<int>(control.size()) + delta), 0);
            if (resized.size() % 32 == 1) continue;
            const auto bad_size{Spend(script_pubkey, {}, {script, resized}, P2MR_CONSENSUS_FLAGS)};
            BOOST_CHECK_MESSAGE(!bad_size.ok && bad_size.err == SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE, depth);
            BOOST_CHECK(Spend(script_pubkey, {}, {script, resized}, PRE_P2MR_CONSENSUS_FLAGS).ok);
        }

        // The lowest bit of the control byte must be set at every depth.
        const auto bad_byte{Spend(script_pubkey, {}, {script, ControlBlock(0xc2, path)}, P2MR_CONSENSUS_FLAGS)};
        BOOST_CHECK_MESSAGE(!bad_byte.ok && bad_byte.err == (depth <= 128 ? SCRIPT_ERR_P2MR_WRONG_CONTROL_BYTE : SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE), depth);
    }
}

BOOST_AUTO_TEST_CASE(branch_is_not_a_leaf)
{
    // The two child hashes of a branch, given as the script of a leaf at depth zero, do not
    // open the commitment for any leaf version: leaves and branches are hashed with different tags.
    const uint256 left{ComputeTapleafHash(0xc0, valtype{OP_TRUE})}, right{ComputeTapleafHash(0xc0, valtype{OP_2})};
    const CScript script_pubkey{P2MRScript(ComputeTapbranchHash(left, right))};
    for (const auto& [first, second] : {std::pair{left, right}, std::pair{right, left}}) {
        valtype children{first.begin(), first.end()};
        children.insert(children.end(), second.begin(), second.end());
        for (int leaf_version{0}; leaf_version < 256; leaf_version += 2) {
            const auto spend{Spend(script_pubkey, {}, {children, ControlBlock(leaf_version | 1, {})}, P2MR_CONSENSUS_FLAGS)};
            BOOST_CHECK_MESSAGE(!spend.ok && spend.err == SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH, leaf_version);
        }
    }
}

BOOST_AUTO_TEST_CASE(other_programs_unchanged)
{
    // The P2MR flag changes nothing for a P2SH-wrapped version 2 program of 32 bytes, for
    // version 2 programs of other sizes, or for programs of other versions.
    const valtype script{OP_RETURN};
    const uint256 merkle_root{MerkleRoot(0xc0, script, {uint256::ONE})};
    const CScript native{P2MRScript(merkle_root)};
    const std::vector<std::vector<valtype>> witnesses{
        {},
        {valtype{}},
        {valtype{0x01}},
        {script, valtype{0xc0}},
        {script, valtype{0x50}},
        {script, ControlBlock(0xc1, {uint256::ONE})},
        {script, ControlBlock(0xc1, {uint256::ONE}), valtype{0x50}},
        {valtype(600, 1), valtype(5000, 2)},
    };

    std::vector<std::pair<CScript, CScript>> outputs; // scriptPubKey and the scriptSig that spends it
    outputs.emplace_back(GetScriptForDestination(ScriptHash(native)), CScript() << ToByteVector(native));
    for (const size_t size : {2, 20, 31, 33, 40}) outputs.emplace_back(CScript() << OP_2 << valtype(size, 0x42), CScript());
    outputs.emplace_back(CScript() << OP_3 << ToByteVector(merkle_root), CScript());
    outputs.emplace_back(CScript() << OP_16 << ToByteVector(merkle_root), CScript());
    outputs.emplace_back(CScript() << OP_1 << valtype(31, 1), CScript());

    for (const auto& [script_pubkey, script_sig] : outputs) {
        for (const auto& witness : witnesses) {
            for (const auto& flags : {PRE_P2MR_CONSENSUS_FLAGS, STANDARD_SCRIPT_VERIFY_FLAGS, MANDATORY_SCRIPT_VERIFY_FLAGS}) {
                const auto without{Spend(script_pubkey, script_sig, witness, flags)};
                const auto with{Spend(script_pubkey, script_sig, witness, flags | SCRIPT_VERIFY_P2MR)};
                BOOST_CHECK(without.ok == with.ok && without.err == with.err);
            }
        }
    }

    for (const auto& witness : witnesses) {
        // Without the flag every witness is valid for the native output...
        BOOST_CHECK(Spend(native, {}, witness, PRE_P2MR_CONSENSUS_FLAGS).ok);
        // ...and a scriptSig that is not empty is invalid with and without it.
        const auto with{Spend(native, CScript() << OP_TRUE, witness, P2MR_CONSENSUS_FLAGS)};
        const auto without{Spend(native, CScript() << OP_TRUE, witness, PRE_P2MR_CONSENSUS_FLAGS)};
        BOOST_CHECK(!with.ok && !without.ok && with.err == without.err);
    }
}

BOOST_AUTO_TEST_CASE(tapscript_rules_in_leaves)
{
    const uint256 sibling{uint256::ONE};
    const auto spend_leaf = [&](const valtype& script, std::vector<valtype> stack, script_verify_flags flags = P2MR_CONSENSUS_FLAGS) {
        stack.push_back(script);
        stack.push_back(ControlBlock(0xc1, {sibling}));
        return Spend(P2MRScript(MerkleRoot(0xc0, script, {sibling})), {}, stack, flags);
    };

    // OP_SUCCESSx makes the script valid, whatever follows it.
    const valtype op_success{0x50, 0xff, 0x4c};
    BOOST_CHECK(spend_leaf(op_success, {}).ok);
    auto spend{spend_leaf(op_success, {}, P2MR_CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS)};
    BOOST_CHECK(!spend.ok && spend.err == SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);

    // Every signature check with a signature that is not empty costs 50 units of a budget of
    // 50 + the size of the serialized witness.
    for (const int checks : {1, 2, 3, 10}) {
        valtype script;
        for (int i{0}; i < checks; ++i) script.insert(script.end(), {0x01, 0x01, OP_CHECKSIGVERIFY}); // unknown public key type
        script.push_back(OP_1);
        std::vector<valtype> stack(checks, valtype{0x01});
        std::vector<valtype> witness{stack};
        witness.push_back(script);
        witness.push_back(ControlBlock(0xc1, {sibling}));
        const int64_t budget{static_cast<int64_t>(::GetSerializeSize(witness)) + 50};
        BOOST_REQUIRE_LT(budget, 150);
        spend = spend_leaf(script, stack);
        if (50 * checks <= budget) {
            BOOST_CHECK_MESSAGE(spend.ok, checks);
        } else {
            BOOST_CHECK_MESSAGE(!spend.ok && spend.err == SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT, checks);
        }
    }

    // Stack element of more than 520 bytes.
    spend = spend_leaf({OP_DROP, OP_1}, {valtype(521, 0)});
    BOOST_CHECK(!spend.ok && spend.err == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(spend_leaf({OP_DROP, OP_1}, {valtype(520, 0)}).ok);
    // More than 1000 stack elements.
    spend = spend_leaf({OP_1}, std::vector<valtype>(1001, valtype{}));
    BOOST_CHECK(!spend.ok && spend.err == SCRIPT_ERR_STACK_SIZE);
    // OP_CHECKMULTISIG is disabled.
    spend = spend_leaf({OP_0, OP_0, OP_0, OP_CHECKMULTISIG}, {});
    BOOST_CHECK(!spend.ok && spend.err == SCRIPT_ERR_TAPSCRIPT_CHECKMULTISIG);
    // Exactly one element must be left on the stack.
    spend = spend_leaf({OP_1, OP_1}, {});
    BOOST_CHECK(!spend.ok && spend.err == SCRIPT_ERR_CLEANSTACK);
}

BOOST_AUTO_TEST_CASE(pq_deployment_only_changeable_on_regtest)
{
    const auto start_time = [](const ArgsManager& args, ChainType chain) {
        return CreateChainParams(args, chain)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime;
    };

    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET}) {
        BOOST_CHECK_EQUAL(start_time(ArgsManager{}, chain), Consensus::BIP9Deployment::NEVER_ACTIVE);
        // No -vbparams value can turn the rules on, or start signalling for them, outside regtest.
        for (const std::string value : {"pq:-1:9223372036854775807", "pq:0:9223372036854775807", "pq:-2:9223372036854775807"}) {
            ArgsManager args;
            args.ForceSetArg("-vbparams", value);
            BOOST_CHECK_EXCEPTION(CreateChainParams(args, chain), std::runtime_error, HasReason{"The pq deployment can only be changed on regtest"});
        }
        // The same holds for a caller that builds the parameters without the argument parser.
        CChainParams::DeploymentOptions pq_on;
        pq_on.version_bits_parameters[Consensus::DEPLOYMENT_PQ] = {.start_time = Consensus::BIP9Deployment::ALWAYS_ACTIVE, .timeout = Consensus::BIP9Deployment::NO_TIMEOUT, .min_activation_height = 0};
        const auto create{[&]() -> std::unique_ptr<const CChainParams> {
            switch (chain) {
            case ChainType::MAIN: return CChainParams::Main(CChainParams::MainNetOptions{.dep_opts = pq_on});
            case ChainType::TESTNET: return CChainParams::TestNet(CChainParams::TestNetOptions{.dep_opts = pq_on});
            case ChainType::TESTNET4: return CChainParams::TestNet4(CChainParams::TestNetOptions{.dep_opts = pq_on});
            case ChainType::SIGNET: return CChainParams::SigNet(CChainParams::SigNetOptions{.dep_opts = pq_on});
            case ChainType::PQSIGNET:
            case ChainType::REGTEST: break;
            }
            assert(false);
        }};
        BOOST_CHECK_EXCEPTION(create(), std::runtime_error, HasReason{"The pq deployment can only be changed on regtest"});
        // Other deployments can be changed as before.
        ArgsManager args;
        args.ForceSetArg("-vbparams", "testdummy:1199145601:1230767999");
        BOOST_CHECK_EQUAL(start_time(args, chain), Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK_EQUAL(CreateChainParams(args, chain)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime, 1199145601);
    }

    BOOST_CHECK_EQUAL(start_time(ArgsManager{}, ChainType::REGTEST), Consensus::BIP9Deployment::ALWAYS_ACTIVE);
    ArgsManager args;
    args.ForceSetArg("-vbparams", "pq:-2:9223372036854775807");
    BOOST_CHECK_EQUAL(start_time(args, ChainType::REGTEST), Consensus::BIP9Deployment::NEVER_ACTIVE);
}

BOOST_AUTO_TEST_SUITE_END()
