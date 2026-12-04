// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <key.h>
#include <policy/policy.h>
#include <pqkey.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {
//! The descriptor of p2mr_descriptor_tests: a Schnorr leaf and an SLH-DSA leaf from BIP 32 test vector 1.
const std::string XPRV{"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"};
const std::string ACCOUNT_XPRV{"xprv9yVHuDUH3kuy54UMsBLzePydpRKkcUf7xvwWSoisxEBUmF59Ag6Zb1cMztDYtdwgsrZYoszgjuHMi7iDciEtXVVsuH6zFNudPCSQdxTXTVv"};
const std::string DESCRIPTOR{"mr({pk([3442193e/360h/0h/0h]" + ACCOUNT_XPRV + "/0/*),slh(" + XPRV + "/360h/0h/1h/0h/*h)})"};

constexpr size_t SCHNORR_WITNESS_SIZE{135}; //!< count, 64-byte signature, 34-byte script, 33-byte control block
constexpr size_t SLHDSA_WITNESS_SIZE{7929}; //!< the same with a signature of 7,856 bytes
const std::string ERR_WITNESS_EMPTY{"Witness program was passed an empty witness"};
const std::string ERR_UPGRADABLE{"Witness version reserved for soft-fork upgrades"};

const SignOptions SCHNORR{.p2mr_active = true, .p2mr_leaf = P2MRLeaf::SCHNORR};
const SignOptions SLHDSA{.p2mr_active = true, .p2mr_leaf = P2MRLeaf::SLHDSA};

std::unique_ptr<Descriptor> ParseMR(const std::string& text, FlatSigningProvider& keys)
{
    std::string error;
    auto parsed{Parse(text, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, text + ": " + error);
    return std::move(parsed[0]);
}

//! Outputs of a descriptor, with all that is needed to spend them.
struct Outputs {
    FlatSigningProvider keys;
    std::vector<CScript> scripts;
};

Outputs MakeOutputs(const std::string& descriptor, FlatSigningProvider parse_keys, int count)
{
    Outputs outputs;
    const auto desc{ParseMR(descriptor, parse_keys)};
    for (int i{0}; i < count; ++i) {
        std::vector<CScript> scripts;
        FlatSigningProvider out;
        BOOST_REQUIRE(desc->Expand(i, parse_keys, scripts, out));
        desc->ExpandPrivate(i, parse_keys, out);
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        outputs.scripts.push_back(scripts[0]);
        outputs.keys.Merge(std::move(out));
    }
    return outputs;
}

Outputs MakeOutputs(int count) { return MakeOutputs(DESCRIPTOR, {}, count); }

constexpr CAmount AMOUNT{50'000};

//! A transaction that spends one output with each of the scripts, and the coins it spends.
std::pair<CMutableTransaction, std::map<COutPoint, Coin>> MakeSpend(const std::vector<CScript>& scripts)
{
    CMutableTransaction tx;
    std::map<COutPoint, Coin> coins;
    for (uint32_t i{0}; i < scripts.size(); ++i) {
        const COutPoint prevout{Txid::FromUint256(uint256::ONE), i};
        tx.vin.emplace_back(prevout);
        coins.emplace(prevout, Coin{CTxOut{AMOUNT + i, scripts[i]}, /*nHeightIn=*/1, /*fCoinBaseIn=*/false});
    }
    tx.vout.emplace_back(CAmount{1000}, CScript{} << OP_TRUE);
    return {tx, coins};
}

//! Whether an input is valid by the rules of the mempool, with or without the P2MR rules.
bool Verifies(const CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, unsigned int in, bool p2mr_active = true, ScriptError* error = nullptr)
{
    std::vector<CTxOut> spent;
    for (const auto& txin : tx.vin) spent.push_back(coins.at(txin.prevout).out);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
    return VerifyScript(tx.vin[in].scriptSig, spent[in].scriptPubKey, &tx.vin[in].scriptWitness, StandardScriptVerifyFlags(p2mr_active),
                        MutableTransactionSignatureChecker{&tx, in, spent[in].nValue, txdata, MissingDataBehavior::FAIL}, error);
}

bool IsLeaf(const std::vector<unsigned char>& script, opcodetype opcode)
{
    return script.size() == 34 && script[0] == 32 && script[33] == opcode;
}

std::string ErrorOf(const std::map<int, bilingual_str>& errors, int in)
{
    const auto it{errors.find(in)};
    return it == errors.end() ? "" : it->second.original;
}

//! Sign every input of a transaction that spends `count` outputs of the descriptor.
struct Signed {
    Outputs outputs;
    CMutableTransaction tx;
    std::map<COutPoint, Coin> coins;
    std::map<int, bilingual_str> errors;
    bool complete;
};

Signed SignSpend(int count, const SignOptions& options)
{
    Signed result{.outputs = MakeOutputs(count), .tx = CMutableTransaction{}, .coins = {}, .errors = {}, .complete = false};
    std::tie(result.tx, result.coins) = MakeSpend(result.outputs.scripts);
    result.complete = SignTransaction(result.tx, &result.outputs.keys, result.coins, options, result.errors);
    return result;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_sign_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(schnorr_leaf)
{
    // The Schnorr leaf is the default.
    BOOST_CHECK(SignOptions{}.p2mr_leaf == P2MRLeaf::SCHNORR);
    for (const SignOptions& options : {SCHNORR, SignOptions{.p2mr_active = true}}) {
        auto s{SignSpend(2, options)};
        BOOST_CHECK(s.complete);
        BOOST_CHECK(s.errors.empty());
        for (unsigned int i{0}; i < 2; ++i) {
            const auto& stack{s.tx.vin[i].scriptWitness.stack};
            BOOST_CHECK(s.tx.vin[i].scriptSig.empty());
            BOOST_REQUIRE_EQUAL(stack.size(), 3U);
            BOOST_CHECK_EQUAL(stack[0].size(), 64U);
            BOOST_CHECK(IsLeaf(stack[1], OP_CHECKSIG));
            BOOST_CHECK_EQUAL(stack[2].size(), 33U);
            BOOST_CHECK_EQUAL(GetSerializeSize(stack), SCHNORR_WITNESS_SIZE);
            BOOST_CHECK(Verifies(s.tx, s.coins, i));
            // Valid by the P2MR rules only.
            BOOST_CHECK(!Verifies(s.tx, s.coins, i, /*p2mr_active=*/false));
        }
        // A signature is for its input.
        std::swap(s.tx.vin[0].scriptWitness, s.tx.vin[1].scriptWitness);
        BOOST_CHECK(!Verifies(s.tx, s.coins, 0));
        BOOST_CHECK(!Verifies(s.tx, s.coins, 1));
    }
}

BOOST_AUTO_TEST_CASE(slhdsa_leaf)
{
    auto s{SignSpend(2, SLHDSA)};
    BOOST_CHECK(s.complete);
    BOOST_CHECK(s.errors.empty());
    for (unsigned int i{0}; i < 2; ++i) {
        const auto& stack{s.tx.vin[i].scriptWitness.stack};
        BOOST_CHECK(s.tx.vin[i].scriptSig.empty());
        BOOST_REQUIRE_EQUAL(stack.size(), 3U);
        BOOST_CHECK_EQUAL(stack[0].size(), SLHDSA_SIGNATURE_SIZE);
        BOOST_CHECK(IsLeaf(stack[1], OP_CHECKSLHDSA));
        BOOST_CHECK_EQUAL(stack[2].size(), 33U);
        BOOST_CHECK_EQUAL(GetSerializeSize(stack), SLHDSA_WITNESS_SIZE);
        BOOST_CHECK(Verifies(s.tx, s.coins, i));
        BOOST_CHECK(!Verifies(s.tx, s.coins, i, /*p2mr_active=*/false));
    }
    std::swap(s.tx.vin[0].scriptWitness, s.tx.vin[1].scriptWitness);
    BOOST_CHECK(!Verifies(s.tx, s.coins, 0));
    BOOST_CHECK(!Verifies(s.tx, s.coins, 1));
    std::swap(s.tx.vin[0].scriptWitness, s.tx.vin[1].scriptWitness);

    // The signature is over the amount, the outputs and the other input.
    BOOST_CHECK(Verifies(s.tx, s.coins, 0));
    {
        auto coins{s.coins};
        coins.at(s.tx.vin[0].prevout).out.nValue += 1;
        BOOST_CHECK(!Verifies(s.tx, coins, 0));
    }
    {
        auto tx{s.tx};
        tx.vout[0].nValue += 1;
        BOOST_CHECK(!Verifies(tx, s.coins, 0));
    }
    {
        auto tx{s.tx};
        tx.vin[1].nSequence -= 1;
        BOOST_CHECK(!Verifies(tx, s.coins, 0));
    }
}

BOOST_AUTO_TEST_CASE(hash_types)
{
    for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
        const size_t sig_size{leaf == P2MRLeaf::SCHNORR ? 64U : SLHDSA_SIGNATURE_SIZE};
        for (const int hash_type : {int{SIGHASH_ALL}, SIGHASH_NONE | SIGHASH_ANYONECANPAY, int{SIGHASH_SINGLE}}) {
            auto s{SignSpend(1, {.sighash_type = hash_type, .p2mr_active = true, .p2mr_leaf = leaf})};
            BOOST_CHECK(s.complete);
            const auto& stack{s.tx.vin[0].scriptWitness.stack};
            BOOST_REQUIRE_EQUAL(stack.size(), 3U);
            // The hash type follows the signature, unless it is the default.
            BOOST_CHECK_EQUAL(stack[0].size(), sig_size + 1);
            BOOST_CHECK_EQUAL(stack[0].back(), hash_type);
            BOOST_CHECK(Verifies(s.tx, s.coins, 0));
            // SIGHASH_NONE does not sign the outputs, the other types do.
            auto tx{s.tx};
            tx.vout[0].nValue += 1;
            BOOST_CHECK_EQUAL(Verifies(tx, s.coins, 0), hash_type == (SIGHASH_NONE | SIGHASH_ANYONECANPAY));
        }
    }

    // SIGHASH_SINGLE signs only an input that has an output at its position.
    for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
        auto s{SignSpend(2, {.sighash_type = SIGHASH_SINGLE, .p2mr_active = true, .p2mr_leaf = leaf})};
        BOOST_CHECK(!s.complete);
        BOOST_CHECK(Verifies(s.tx, s.coins, 0));
        BOOST_CHECK(s.tx.vin[1].scriptWitness.IsNull());
        BOOST_CHECK_EQUAL(ErrorOf(s.errors, 0), "");
        BOOST_CHECK_EQUAL(ErrorOf(s.errors, 1), ERR_WITNESS_EMPTY);
    }
}

BOOST_AUTO_TEST_CASE(only_the_chosen_leaf)
{
    // The fee was estimated for the leaf named in the options. Without the key of that leaf the
    // input is not signed through the other one.
    const auto outputs{MakeOutputs(1)};
    FlatSigningProvider without_schnorr{outputs.keys}, without_slhdsa{outputs.keys};
    BOOST_CHECK(!without_schnorr.keys.empty() && !without_slhdsa.slh_keys.empty());
    without_schnorr.keys.clear();
    without_slhdsa.slh_keys.clear();

    struct Case {
        const FlatSigningProvider& keys;
        const SignOptions& missing;
        const SignOptions& present;
    };
    for (const Case& c : {Case{without_schnorr, SCHNORR, SLHDSA}, Case{without_slhdsa, SLHDSA, SCHNORR}}) {
        auto [tx, coins]{MakeSpend(outputs.scripts)};
        std::map<int, bilingual_str> errors;
        BOOST_CHECK(!SignTransaction(tx, &c.keys, coins, c.missing, errors));
        BOOST_CHECK_EQUAL(ErrorOf(errors, 0), ERR_WITNESS_EMPTY);
        BOOST_CHECK(tx.vin[0].scriptWitness.IsNull() && tx.vin[0].scriptSig.empty());

        errors.clear();
        BOOST_CHECK(SignTransaction(tx, &c.keys, coins, c.present, errors));
        BOOST_CHECK(errors.empty());
        BOOST_CHECK(Verifies(tx, coins, 0));
    }
}

BOOST_AUTO_TEST_CASE(unknown_tree)
{
    const auto outputs{MakeOutputs(2)};
    for (const SignOptions& options : {SCHNORR, SLHDSA}) {
        // The keys without any tree.
        FlatSigningProvider no_tree{outputs.keys};
        no_tree.mr_trees.clear();
        // The keys with the tree of the other output only.
        FlatSigningProvider other_tree{outputs.keys};
        const uint256 root0{WitnessV2P2MR{uint256{std::span{outputs.scripts[0]}.subspan(2)}}.GetMerkleRoot()};
        BOOST_REQUIRE_EQUAL(other_tree.mr_trees.erase(root0), 1U);
        // The tree of the other output under the Merkle root of this one.
        FlatSigningProvider wrong_tree{other_tree};
        wrong_tree.mr_trees[root0] = wrong_tree.mr_trees.begin()->second;
        // The right tree with control blocks that do not lead to the Merkle root.
        FlatSigningProvider bad_control{outputs.keys};
        for (auto& [leaf, control] : bad_control.mr_trees.at(root0).scripts) control.back() ^= 1;

        for (const FlatSigningProvider* keys : {&no_tree, &other_tree, &wrong_tree, &bad_control}) {
            auto [tx, coins]{MakeSpend({outputs.scripts[0]})};
            std::map<int, bilingual_str> errors;
            BOOST_CHECK(!SignTransaction(tx, keys, coins, options, errors));
            BOOST_CHECK_EQUAL(ErrorOf(errors, 0), ERR_WITNESS_EMPTY);
            BOOST_CHECK(tx.vin[0].scriptWitness.IsNull() && tx.vin[0].scriptSig.empty());
        }
    }
}

BOOST_AUTO_TEST_CASE(deployment_not_active)
{
    // Without p2mr_active the output is a witness program of an unknown version, as in
    // Bitcoin Core 32.1: not signed, and a witness that is there is removed.
    for (const SignOptions& options : {SignOptions{}, SignOptions{.p2mr_leaf = P2MRLeaf::SLHDSA}, SignOptions{.sighash_type = SIGHASH_ALL}}) {
        auto s{SignSpend(1, options)};
        BOOST_CHECK(!s.complete);
        BOOST_CHECK_EQUAL(ErrorOf(s.errors, 0), ERR_UPGRADABLE);
        BOOST_CHECK(s.tx.vin[0].scriptWitness.IsNull() && s.tx.vin[0].scriptSig.empty());
    }
    for (const SignOptions& options : {SCHNORR, SLHDSA}) {
        auto s{SignSpend(1, options)};
        BOOST_REQUIRE(s.complete);
        std::map<int, bilingual_str> errors;
        BOOST_CHECK(!SignTransaction(s.tx, &s.outputs.keys, s.coins, {}, errors));
        BOOST_CHECK_EQUAL(ErrorOf(errors, 0), ERR_UPGRADABLE);
        BOOST_CHECK(s.tx.vin[0].scriptWitness.IsNull());
    }
}

BOOST_AUTO_TEST_CASE(valid_witness_is_kept)
{
    // An input that is valid is not signed again, whatever leaf the options name: the size of
    // the transaction does not change behind the back of who set its fee.
    for (const auto& [first, second] : {std::pair{SLHDSA, SCHNORR}, std::pair{SCHNORR, SLHDSA}}) {
        auto s{SignSpend(2, first)};
        BOOST_REQUIRE(s.complete);
        const auto signed_tx{s.tx};
        for (const SigningProvider* keys : {static_cast<const SigningProvider*>(&s.outputs.keys), &DUMMY_SIGNING_PROVIDER}) {
            std::map<int, bilingual_str> errors{{0, Untranslated("old")}, {1, Untranslated("old")}};
            BOOST_CHECK(SignTransaction(s.tx, keys, s.coins, second, errors));
            BOOST_CHECK(errors.empty());
            BOOST_CHECK(CTransaction{s.tx}.GetWitnessHash() == CTransaction{signed_tx}.GetWitnessHash());
        }
    }
}

BOOST_AUTO_TEST_CASE(invalid_witness)
{
    for (const SignOptions& options : {SCHNORR, SLHDSA}) {
        auto s{SignSpend(1, options)};
        BOOST_REQUIRE(s.complete);
        s.tx.vin[0].scriptWitness.stack[0][10] ^= 1;
        const auto broken{s.tx};
        BOOST_CHECK(!Verifies(s.tx, s.coins, 0));

        // Without the keys it stays as it is, and the error says what is wrong with it.
        std::map<int, bilingual_str> errors;
        BOOST_CHECK(!SignTransaction(s.tx, &DUMMY_SIGNING_PROVIDER, s.coins, options, errors));
        BOOST_CHECK_EQUAL(ErrorOf(errors, 0), ScriptErrorString(options.p2mr_leaf == P2MRLeaf::SCHNORR ? SCRIPT_ERR_SCHNORR_SIG : SCRIPT_ERR_SLHDSA_SIG));
        BOOST_CHECK(CTransaction{s.tx}.GetWitnessHash() == CTransaction{broken}.GetWitnessHash());

        // With the keys it is signed again.
        BOOST_CHECK(SignTransaction(s.tx, &s.outputs.keys, s.coins, options, errors));
        BOOST_CHECK(errors.empty());
        BOOST_CHECK(Verifies(s.tx, s.coins, 0));
    }
}

BOOST_AUTO_TEST_CASE(missing_amount_or_spent_output)
{
    for (const SignOptions& options : {SCHNORR, SLHDSA}) {
        // An amount that is not known: nothing is signed.
        const auto outputs{MakeOutputs(2)};
        {
            auto [tx, coins]{MakeSpend({outputs.scripts[0]})};
            coins.at(tx.vin[0].prevout).out.nValue = MAX_MONEY;
            std::map<int, bilingual_str> errors;
            BOOST_CHECK(!SignTransaction(tx, &outputs.keys, coins, options, errors));
            BOOST_CHECK(tx.vin[0].scriptWitness.IsNull());
            BOOST_CHECK_EQUAL(ErrorOf(errors, 0), ERR_WITNESS_EMPTY);
        }
        // The output that the other input spends is not known: the signature message cannot be made.
        {
            auto [tx, coins]{MakeSpend(outputs.scripts)};
            coins.erase(tx.vin[1].prevout);
            std::map<int, bilingual_str> errors;
            BOOST_CHECK(!SignTransaction(tx, &outputs.keys, coins, options, errors));
            BOOST_CHECK(tx.vin[0].scriptWitness.IsNull());
            BOOST_CHECK_EQUAL(ErrorOf(errors, 0), ERR_WITNESS_EMPTY);
            BOOST_CHECK_EQUAL(ErrorOf(errors, 1), "Input not found or already spent");
        }
    }
}

BOOST_AUTO_TEST_CASE(smallest_witness_of_the_chosen_kind)
{
    // mr({pk(A),{pk(B),slh(S)}}): leaf A has a control block of 33 bytes, B and S one of 65.
    // The key of B is the smaller one, so that its leaf is the first in the order of the scripts.
    CKey a{GenerateRandomKey()}, b{GenerateRandomKey()};
    if (XOnlyPubKey{a.GetPubKey()} < XOnlyPubKey{b.GetPubKey()}) std::swap(a, b);
    const SLHDSAKey slh{SLHDSAKey::FromBIP32Child(GenerateRandomKey())};
    const XOnlyPubKey xonly_a{a.GetPubKey()}, xonly_b{b.GetPubKey()};
    const std::string descriptor{"mr({pk(" + HexStr(xonly_a) + "),{pk(" + HexStr(xonly_b) + "),slh(" + HexStr(slh.GetPubKey().Bytes()) + ")}})"};
    auto outputs{MakeOutputs(descriptor, {}, 1)};
    BOOST_CHECK(outputs.keys.keys.empty() && outputs.keys.slh_keys.empty());
    outputs.keys.slh_keys.emplace(slh.GetPubKey(), slh);

    const auto sign{[&](const SignOptions& options) {
        auto [tx, coins]{MakeSpend(outputs.scripts)};
        std::map<int, bilingual_str> errors;
        const bool complete{SignTransaction(tx, &outputs.keys, coins, options, errors)};
        BOOST_CHECK_EQUAL(complete, Verifies(tx, coins, 0));
        BOOST_CHECK_EQUAL(complete, errors.empty());
        return tx.vin[0].scriptWitness.stack;
    }};

    BOOST_CHECK(sign(SCHNORR).empty());
    // Only the key of B.
    outputs.keys.keys.emplace(b.GetPubKey().GetID(), b);
    auto stack{sign(SCHNORR)};
    BOOST_REQUIRE_EQUAL(stack.size(), 3U);
    BOOST_CHECK(std::ranges::equal(std::span{stack[1]}.subspan(1, 32), xonly_b));
    BOOST_CHECK_EQUAL(stack[2].size(), 65U);
    BOOST_CHECK_EQUAL(GetSerializeSize(stack), SCHNORR_WITNESS_SIZE + 32);
    // The keys of A and B: the smaller witness.
    outputs.keys.keys.emplace(a.GetPubKey().GetID(), a);
    stack = sign(SCHNORR);
    BOOST_REQUIRE_EQUAL(stack.size(), 3U);
    BOOST_CHECK(std::ranges::equal(std::span{stack[1]}.subspan(1, 32), xonly_a));
    BOOST_CHECK_EQUAL(GetSerializeSize(stack), SCHNORR_WITNESS_SIZE);
    // The SLH-DSA leaf with its longer control block.
    stack = sign(SLHDSA);
    BOOST_REQUIRE_EQUAL(stack.size(), 3U);
    BOOST_CHECK(IsLeaf(stack[1], OP_CHECKSLHDSA));
    BOOST_CHECK_EQUAL(stack[2].size(), 65U);
    BOOST_CHECK_EQUAL(GetSerializeSize(stack), SLHDSA_WITNESS_SIZE + 32);
}

BOOST_AUTO_TEST_CASE(same_bytes_as_both_keys)
{
    // The 32 bytes of a Schnorr key as the SLH-DSA key of the other leaf: the Schnorr key signs
    // for OP_CHECKSIG only.
    const CKey key{GenerateRandomKey()};
    const std::string hex{HexStr(XOnlyPubKey{key.GetPubKey()})};
    auto outputs{MakeOutputs("mr({pk(" + hex + "),slh(" + hex + ")})", {}, 1)};
    outputs.keys.keys.emplace(key.GetPubKey().GetID(), key);
    auto [tx, coins]{MakeSpend(outputs.scripts)};
    std::map<int, bilingual_str> errors;
    BOOST_CHECK(!SignTransaction(tx, &outputs.keys, coins, SLHDSA, errors));
    BOOST_CHECK(tx.vin[0].scriptWitness.IsNull());
    BOOST_CHECK(SignTransaction(tx, &outputs.keys, coins, SCHNORR, errors));
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 3U);
    BOOST_CHECK(IsLeaf(tx.vin[0].scriptWitness.stack[1], OP_CHECKSIG));
    BOOST_CHECK(Verifies(tx, coins, 0));
}

BOOST_AUTO_TEST_CASE(not_an_output_when_nested)
{
    // A witness v2 program in P2SH or P2WSH is not a P2MR output. It is handled as in
    // Bitcoin Core 32.1, whether the P2MR rules are active or not, and nothing is signed.
    const auto outputs{MakeOutputs(1)};
    const CScript& p2mr{outputs.scripts[0]};
    for (const CScript& wrapped : {GetScriptForDestination(ScriptHash{p2mr}), GetScriptForDestination(WitnessV0ScriptHash{p2mr})}) {
        FlatSigningProvider keys{outputs.keys};
        keys.scripts.emplace(CScriptID{p2mr}, p2mr);
        keys.scripts.emplace(CScriptID{RIPEMD160(uint256{WitnessV0ScriptHash{p2mr}})}, p2mr);

        std::vector<CMutableTransaction> results;
        std::vector<std::string> messages;
        // With nothing in the input, and with a witness in it.
        for (const bool with_witness : {false, true}) {
            results.clear();
            messages.clear();
            for (const SignOptions& options : {SignOptions{}, SCHNORR, SLHDSA}) {
                auto [tx, coins]{MakeSpend({wrapped})};
                if (with_witness) tx.vin[0].scriptWitness.stack = {{1, 2, 3}, {4}};
                std::map<int, bilingual_str> errors;
                BOOST_CHECK(!SignTransaction(tx, &keys, coins, options, errors));
                results.push_back(tx);
                messages.push_back(ErrorOf(errors, 0));
                for (const auto& elem : tx.vin[0].scriptWitness.stack) BOOST_CHECK(elem.size() < 64 || elem == std::vector<unsigned char>(p2mr.begin(), p2mr.end()));
            }
            BOOST_CHECK(CTransaction{results[0]}.GetWitnessHash() == CTransaction{results[1]}.GetWitnessHash());
            BOOST_CHECK(CTransaction{results[0]}.GetWitnessHash() == CTransaction{results[2]}.GetWitnessHash());
            BOOST_CHECK(!messages[0].empty());
            BOOST_CHECK_EQUAL(messages[0], messages[1]);
            BOOST_CHECK_EQUAL(messages[0], messages[2]);
        }
    }
}

BOOST_AUTO_TEST_CASE(dummy_signatures)
{
    // What the wallet estimates the size of an input with. The public data is enough.
    const auto outputs{MakeOutputs(1)};
    FlatSigningProvider public_only;
    public_only.mr_trees = outputs.keys.mr_trees;

    // The creators of Bitcoin Core 32.1 do not know P2MR outputs.
    for (const BaseSignatureCreator* creator : {&DUMMY_SIGNATURE_CREATOR, &DUMMY_MAXIMUM_SIGNATURE_CREATOR}) {
        SignatureData sigdata;
        BOOST_CHECK(!ProduceSignature(outputs.keys, *creator, outputs.scripts[0], sigdata));
        BOOST_CHECK(sigdata.scriptWitness.IsNull() && sigdata.scriptSig.empty() && !sigdata.witness);
        BOOST_CHECK(!creator->P2MRLeafToSign());
    }
    for (const bool max_sig : {false, true}) {
        for (const auto& [leaf, size] : {std::pair{P2MRLeaf::SCHNORR, SCHNORR_WITNESS_SIZE}, std::pair{P2MRLeaf::SLHDSA, SLHDSA_WITNESS_SIZE}}) {
            const BaseSignatureCreator& creator{DummySignatureCreatorP2MR(leaf, max_sig)};
            BOOST_CHECK(creator.P2MRLeafToSign() == leaf);
            SignatureData sigdata;
            BOOST_CHECK(ProduceSignature(public_only, creator, outputs.scripts[0], sigdata));
            BOOST_CHECK(sigdata.complete && sigdata.witness && sigdata.scriptSig.empty());
            BOOST_CHECK_EQUAL(GetSerializeSize(sigdata.scriptWitness.stack), size);
            // Without the tree there is nothing to estimate from.
            SignatureData unknown;
            BOOST_CHECK(!ProduceSignature(DUMMY_SIGNING_PROVIDER, creator, outputs.scripts[0], unknown));
            BOOST_CHECK(unknown.scriptWitness.IsNull());
        }
    }
    // Other outputs are signed for as by the creators of Bitcoin Core 32.1.
    const CKey key{GenerateRandomKey()};
    FlatSigningProvider keys;
    keys.pubkeys.emplace(key.GetPubKey().GetID(), key.GetPubKey());
    for (const CScript& script : {GetScriptForDestination(WitnessV0KeyHash{key.GetPubKey()}), GetScriptForDestination(PKHash{key.GetPubKey()})}) {
        for (const bool max_sig : {false, true}) {
            SignatureData expected;
            BOOST_CHECK(ProduceSignature(keys, max_sig ? DUMMY_MAXIMUM_SIGNATURE_CREATOR : DUMMY_SIGNATURE_CREATOR, script, expected));
            for (const P2MRLeaf leaf : {P2MRLeaf::SCHNORR, P2MRLeaf::SLHDSA}) {
                SignatureData sigdata;
                BOOST_CHECK(ProduceSignature(keys, DummySignatureCreatorP2MR(leaf, max_sig), script, sigdata));
                BOOST_CHECK(sigdata.scriptSig == expected.scriptSig);
                BOOST_CHECK(sigdata.scriptWitness.stack == expected.scriptWitness.stack);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(signature_data)
{
    const auto outputs{MakeOutputs(1)};
    const CScript& script{outputs.scripts[0]};
    const uint256 root{std::span{script}.subspan(2)};
    auto [tx, coins]{MakeSpend(outputs.scripts)};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);
    const auto creator{[&](const SignOptions& options) { return MutableTransactionSignatureCreator{tx, 0, AMOUNT, &txdata, options}; }};

    const std::vector<uint32_t> schnorr_path{360 | 0x80000000, 0x80000000, 0x80000000, 0, 0};
    const std::vector<uint32_t> slhdsa_path{360 | 0x80000000, 0x80000000, 1 | 0x80000000, 0x80000000, 0x80000000};

    SignatureData with_schnorr, with_slhdsa;
    BOOST_CHECK(ProduceSignature(outputs.keys, creator(SCHNORR), script, with_schnorr));
    BOOST_CHECK(ProduceSignature(outputs.keys, creator(SLHDSA), script, with_slhdsa));
    for (const SignatureData* sigdata : {&with_schnorr, &with_slhdsa}) {
        BOOST_CHECK(sigdata->complete && sigdata->witness);
        // The tree, and where the key of every leaf comes from, whichever leaf was signed.
        BOOST_CHECK(sigdata->p2mr_spenddata.merkle_root == root);
        BOOST_CHECK_EQUAL(sigdata->p2mr_spenddata.scripts.size(), 2U);
        BOOST_REQUIRE_EQUAL(sigdata->taproot_misc_pubkeys.size(), 1U);
        BOOST_REQUIRE_EQUAL(sigdata->slhdsa_misc_pubkeys.size(), 1U);
        const auto& [schnorr_leaves, schnorr_origin]{sigdata->taproot_misc_pubkeys.begin()->second};
        const auto& [slhdsa_leaves, slhdsa_origin]{sigdata->slhdsa_misc_pubkeys.begin()->second};
        BOOST_CHECK_EQUAL(HexStr(schnorr_origin.fingerprint), "3442193e");
        BOOST_CHECK(schnorr_origin.path == schnorr_path);
        BOOST_CHECK_EQUAL(HexStr(slhdsa_origin.fingerprint), "3442193e");
        BOOST_CHECK(slhdsa_origin.path == slhdsa_path);
        BOOST_REQUIRE_EQUAL(schnorr_leaves.size(), 1U);
        BOOST_REQUIRE_EQUAL(slhdsa_leaves.size(), 1U);
        for (const auto& [leaf, control] : sigdata->p2mr_spenddata.scripts) {
            const uint256 leaf_hash{ComputeTapleafHash(leaf.second, leaf.first)};
            BOOST_CHECK(leaf_hash == *(IsLeaf(leaf.first, OP_CHECKSIG) ? schnorr_leaves : slhdsa_leaves).begin());
        }
    }
    // One signature, for the leaf of the options, under its key and leaf.
    BOOST_REQUIRE_EQUAL(with_schnorr.taproot_script_sigs.size(), 1U);
    BOOST_CHECK(with_schnorr.slhdsa_sigs.empty());
    BOOST_CHECK(with_schnorr.taproot_script_sigs.begin()->first == std::pair(with_schnorr.taproot_misc_pubkeys.begin()->first, *with_schnorr.taproot_misc_pubkeys.begin()->second.first.begin()));
    BOOST_CHECK(with_schnorr.taproot_script_sigs.begin()->second == with_schnorr.scriptWitness.stack[0]);
    BOOST_REQUIRE_EQUAL(with_slhdsa.slhdsa_sigs.size(), 1U);
    BOOST_CHECK(with_slhdsa.taproot_script_sigs.empty());
    BOOST_CHECK(with_slhdsa.slhdsa_sigs.begin()->first == std::pair(with_slhdsa.slhdsa_misc_pubkeys.begin()->first, *with_slhdsa.slhdsa_misc_pubkeys.begin()->second.first.begin()));
    BOOST_CHECK(with_slhdsa.slhdsa_sigs.begin()->second == with_slhdsa.scriptWitness.stack[0]);

    // The tree and a signature are enough to build the witness, without any key: of the leaf
    // of the options only.
    for (const auto& [signed_data, options, other] : {std::tuple{&with_schnorr, SCHNORR, SLHDSA}, std::tuple{&with_slhdsa, SLHDSA, SCHNORR}}) {
        SignatureData carried;
        carried.p2mr_spenddata = signed_data->p2mr_spenddata;
        carried.taproot_script_sigs = signed_data->taproot_script_sigs;
        carried.slhdsa_sigs = signed_data->slhdsa_sigs;
        // The Merkle root need not come with the tree: it is in the output.
        carried.p2mr_spenddata.merkle_root.SetNull();
        SignatureData for_other{carried};
        BOOST_CHECK(ProduceSignature(DUMMY_SIGNING_PROVIDER, creator(options), script, carried));
        BOOST_CHECK(carried.scriptWitness.stack == signed_data->scriptWitness.stack);
        BOOST_CHECK(carried.p2mr_spenddata.merkle_root == root);
        BOOST_CHECK(!ProduceSignature(DUMMY_SIGNING_PROVIDER, creator(other), script, for_other));
        BOOST_CHECK(for_other.scriptWitness.IsNull());
        // A signature that is not valid does not make the input complete.
        SignatureData broken;
        broken.p2mr_spenddata = signed_data->p2mr_spenddata;
        broken.taproot_script_sigs = signed_data->taproot_script_sigs;
        broken.slhdsa_sigs = signed_data->slhdsa_sigs;
        for (auto& [key, sig] : broken.taproot_script_sigs) sig[5] ^= 1;
        for (auto& [key, sig] : broken.slhdsa_sigs) sig[5] ^= 1;
        BOOST_CHECK(!ProduceSignature(DUMMY_SIGNING_PROVIDER, creator(options), script, broken));
        BOOST_CHECK(!broken.complete);
    }

    // Without the P2MR rules nothing is collected.
    SignatureData inactive;
    BOOST_CHECK(!ProduceSignature(outputs.keys, creator({}), script, inactive));
    BOOST_CHECK(inactive.p2mr_spenddata.scripts.empty() && inactive.taproot_misc_pubkeys.empty() && inactive.slhdsa_misc_pubkeys.empty());
    BOOST_CHECK(inactive.taproot_script_sigs.empty() && inactive.slhdsa_sigs.empty() && !inactive.witness);
}

BOOST_AUTO_TEST_CASE(tree_from_elsewhere_is_not_signed_for)
{
    // A tree that came with the transaction and that the signing provider does not know: there
    // are keys for its leaves, but nobody here chose to lock coins with that tree.
    const auto outputs{MakeOutputs(1)};
    const CScript& script{outputs.scripts[0]};
    const uint256 root{std::span{script}.subspan(2)};
    auto [tx, coins]{MakeSpend(outputs.scripts)};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);

    FlatSigningProvider keys_only{outputs.keys};
    keys_only.mr_trees.clear();
    for (const SignOptions& options : {SCHNORR, SLHDSA}) {
        SignatureData sigdata;
        sigdata.p2mr_spenddata = outputs.keys.mr_trees.at(root);
        BOOST_CHECK(!ProduceSignature(keys_only, MutableTransactionSignatureCreator{tx, 0, AMOUNT, &txdata, options}, script, sigdata));
        BOOST_CHECK(sigdata.taproot_script_sigs.empty() && sigdata.slhdsa_sigs.empty());
        BOOST_CHECK(sigdata.scriptWitness.IsNull());

        // A provider that knows part of the tree signs for that part only.
        FlatSigningProvider one_leaf{outputs.keys};
        auto& known{one_leaf.mr_trees.at(root).scripts};
        std::erase_if(known, [&](const auto& leaf) { return IsLeaf(leaf.first.first, options.p2mr_leaf == P2MRLeaf::SCHNORR ? OP_CHECKSIG : OP_CHECKSLHDSA); });
        BOOST_REQUIRE_EQUAL(known.size(), 1U);
        SignatureData partial;
        partial.p2mr_spenddata = outputs.keys.mr_trees.at(root);
        BOOST_CHECK(!ProduceSignature(one_leaf, MutableTransactionSignatureCreator{tx, 0, AMOUNT, &txdata, options}, script, partial));
        BOOST_CHECK(partial.taproot_script_sigs.empty() && partial.slhdsa_sigs.empty());
    }
}

BOOST_AUTO_TEST_CASE(leaves_that_are_not_signed_for)
{
    // The signing provider has the keys and says that these are leaves of the tree. No signature
    // is made for a leaf that is not in the tree of the output, or that is not one of the two
    // scripts that are signed for.
    const auto outputs{MakeOutputs(2)};
    const CScript& script{outputs.scripts[0]};
    const uint256 root{std::span{script}.subspan(2)};
    const P2MRSpendData tree{outputs.keys.mr_trees.at(root)};
    BOOST_REQUIRE_EQUAL(tree.scripts.size(), 2U);

    const auto not_signed{[&](const CScript& spk, const P2MRSpendData& known, const std::string& what, bool leaves_of_the_tree = false) {
        auto [tx, coins]{MakeSpend({spk})};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);
        FlatSigningProvider keys{outputs.keys};
        keys.mr_trees.clear();
        keys.mr_trees[uint256{std::span{spk}.subspan(2)}] = known;
        for (const SignOptions& options : {SCHNORR, SLHDSA}) {
            SignatureData sigdata;
            BOOST_CHECK_MESSAGE(!ProduceSignature(keys, MutableTransactionSignatureCreator{tx, 0, AMOUNT, &txdata, options}, spk, sigdata), what);
            BOOST_CHECK_MESSAGE(sigdata.taproot_script_sigs.empty() && sigdata.slhdsa_sigs.empty(), what);
            BOOST_CHECK_MESSAGE(sigdata.taproot_misc_pubkeys.empty() && sigdata.slhdsa_misc_pubkeys.empty(), what);
            BOOST_CHECK_MESSAGE(sigdata.scriptWitness.IsNull() && !sigdata.complete, what);
            // What is not in the tree is not taken from the provider either, and then the data
            // names no Merkle root.
            BOOST_CHECK_MESSAGE(sigdata.p2mr_spenddata.scripts.size() == (leaves_of_the_tree ? 2U : 0U), what);
            BOOST_CHECK_MESSAGE(sigdata.p2mr_spenddata.merkle_root.IsNull() == !leaves_of_the_tree, what);
        }
    }};
    const auto with_controls{[&](const auto& change) {
        P2MRSpendData changed{tree};
        for (auto& [leaf, control] : changed.scripts) change(control);
        return changed;
    }};

    // Control blocks that do not lead to the Merkle root, of sizes that no control block has,
    // and with a control byte that is not the one of the leaf version.
    not_signed(script, with_controls([](auto& control) { control.back() ^= 1; }), "path");
    not_signed(script, with_controls([](auto& control) { control[1] ^= 1; }), "path");
    for (const size_t size : {size_t{0}, size_t{1}, size_t{2}, size_t{32}, size_t{34}, size_t{65}, size_t{P2MR_CONTROL_MAX_SIZE + 1}, size_t{P2MR_CONTROL_MAX_SIZE + 32}}) {
        not_signed(script, with_controls([&](auto& control) { control.resize(size, 0x55); }), "control block of " + util::ToString(size) + " bytes");
    }
    for (const unsigned char byte : {0xc0, 0xc3, 0x01}) {
        not_signed(script, with_controls([&](auto& control) { control[0] = byte; }), "control byte");
    }
    // The tree of another output, under its own Merkle root and under the one of this output.
    P2MRSpendData other{outputs.keys.mr_trees.at(uint256{std::span{outputs.scripts[1]}.subspan(2)})};
    not_signed(script, other, "tree of another output");
    other.merkle_root = root;
    not_signed(script, other, "tree of another output under this Merkle root");

    // A tree whose leaf hashes were made with an odd leaf version: the interpreter takes the
    // version from the control byte without its lowest bit, so nothing in it can be spent.
    {
        const uint256 first{ComputeTapleafHash(0xc1, tree.scripts.begin()->first.first)}, second{ComputeTapleafHash(0xc1, std::next(tree.scripts.begin())->first.first)};
        P2MRSpendData odd;
        odd.merkle_root = ComputeTapbranchHash(first, second);
        const auto control{[](const uint256& sibling) { std::vector<unsigned char> c(1 + uint256::size(), 0xc1); std::copy(sibling.begin(), sibling.end(), c.begin() + 1); return c; }};
        odd.scripts.emplace(std::pair{tree.scripts.begin()->first.first, 0xc1}, control(second));
        odd.scripts.emplace(std::pair{std::next(tree.scripts.begin())->first.first, 0xc1}, control(first));
        not_signed(GetScriptForDestination(WitnessV2P2MR{odd.merkle_root}), odd, "odd leaf version");
    }

    // The two scripts under another leaf version, in a tree of their own.
    std::vector<std::vector<unsigned char>> leaves;
    for (const auto& [leaf, control] : tree.scripts) leaves.push_back(leaf.first);
    for (const int leaf_version : {0xc2, 0x50, 0xfe}) {
        const auto versioned{*Assert(BuildP2MRTree({{1, leaves[0], leaf_version}, {1, leaves[1], leaf_version}}))};
        not_signed(GetScriptForDestination(WitnessV2P2MR{versioned.merkle_root}), versioned, "leaf version", /*leaves_of_the_tree=*/true);
    }
    // A leaf version that is not one, in a tree that would have that leaf if it were.
    for (const int leaf_version : {0xc1, 0x1c0}) {
        auto odd{*Assert(BuildP2MRTree({{1, leaves[0], 0xc0}, {1, leaves[1], 0xc0}}))};
        P2MRSpendData renamed;
        renamed.merkle_root = odd.merkle_root;
        for (auto& [leaf, control] : odd.scripts) renamed.scripts.emplace(std::pair{leaf.first, leaf_version}, control);
        not_signed(GetScriptForDestination(WitnessV2P2MR{odd.merkle_root}), renamed, "leaf version that is not one");
    }
    // Scripts that are almost the two scripts.
    const auto changed_scripts{[&](const auto& change) {
        auto first{leaves[0]}, second{leaves[1]};
        change(first);
        change(second);
        const auto changed{*Assert(BuildP2MRTree({{1, first, TAPROOT_LEAF_TAPSCRIPT}, {1, second, TAPROOT_LEAF_TAPSCRIPT}}))};
        not_signed(GetScriptForDestination(WitnessV2P2MR{changed.merkle_root}), changed, "script " + HexStr(first), /*leaves_of_the_tree=*/true);
    }};
    changed_scripts([](auto& leaf) { leaf.push_back(OP_NOP); });
    changed_scripts([](auto& leaf) { leaf.insert(leaf.begin(), OP_NOP); });
    changed_scripts([](auto& leaf) { leaf.back() = OP_CHECKSIGVERIFY; });
    changed_scripts([](auto& leaf) { leaf.back() = OP_CHECKSIGADD; });
    changed_scripts([](auto& leaf) { leaf.pop_back(); });
    changed_scripts([](auto& leaf) { leaf[0] = OP_PUSHDATA1; });
    changed_scripts([](auto& leaf) { leaf[0] = 0x21; leaf.insert(leaf.begin() + 1, 0x02); });

    // And the tree as it is, to show that the above is the reason.
    {
        auto [tx, coins]{MakeSpend({script})};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);
        SignatureData sigdata;
        BOOST_CHECK(ProduceSignature(outputs.keys, MutableTransactionSignatureCreator{tx, 0, AMOUNT, &txdata, SLHDSA}, script, sigdata));
    }
}

BOOST_AUTO_TEST_CASE(leaves_that_came_with_the_data)
{
    // Leaves and signatures that came with the signature data, as from a PSBT that somebody else
    // made. What is not in the tree of the output is dropped, whatever the signatures are.
    const auto outputs{MakeOutputs(1)};
    const CScript& script{outputs.scripts[0]};
    const uint256 root{std::span{script}.subspan(2)};
    const P2MRSpendData tree{outputs.keys.mr_trees.at(root)};
    auto [tx, coins]{MakeSpend({script})};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);

    for (const SignOptions& options : {SCHNORR, SLHDSA}) {
        const MutableTransactionSignatureCreator creator{tx, 0, AMOUNT, &txdata, options};
        SignatureData good;
        BOOST_REQUIRE(ProduceSignature(outputs.keys, creator, script, good));

        const std::vector<std::function<void(std::vector<unsigned char>&)>> changes{
            [](auto& control) { control.clear(); },
            [](auto& control) { control.resize(1); },
            [](auto& control) { control.resize(2); },
            [](auto& control) { control.resize(32); },
            [](auto& control) { control.resize(P2MR_CONTROL_MAX_SIZE + 32, 0x55); },
            [](auto& control) { control[0] = 0xc0; },
            [](auto& control) { control[7] ^= 1; },
        };
        for (const auto& change : changes) {
            // Without a provider that knows better: nothing is left, and nothing is signed.
            SignatureData carried;
            carried.p2mr_spenddata.scripts = tree.scripts;
            carried.taproot_script_sigs = good.taproot_script_sigs;
            carried.slhdsa_sigs = good.slhdsa_sigs;
            for (auto& [leaf, control] : carried.p2mr_spenddata.scripts) change(control);
            SignatureData with_provider{carried};
            BOOST_CHECK(!ProduceSignature(DUMMY_SIGNING_PROVIDER, creator, script, carried));
            BOOST_CHECK(carried.p2mr_spenddata.scripts.empty() && carried.p2mr_spenddata.merkle_root.IsNull());
            BOOST_CHECK(carried.scriptWitness.IsNull() && !carried.complete);

            // With a provider that knows the tree, its control blocks are the ones used: a
            // control block that came with the data does not stand in the way, however short.
            with_provider.taproot_script_sigs.clear();
            with_provider.slhdsa_sigs.clear();
            BOOST_CHECK(ProduceSignature(outputs.keys, creator, script, with_provider));
            BOOST_CHECK(with_provider.p2mr_spenddata.scripts == tree.scripts);
            BOOST_CHECK(with_provider.scriptWitness.stack == good.scriptWitness.stack);
        }
    }
}

BOOST_AUTO_TEST_CASE(data_for_another_output)
{
    // Signature data that names another Merkle root, as a PSBT from somebody else may: the tree
    // of the output is what the provider knows, so the input is signed, and the data names the
    // Merkle root of the output afterwards. Nobody can stop a signer with that field.
    const auto outputs{MakeOutputs(2)};
    const CScript& script{outputs.scripts[0]};
    const uint256 root{std::span{script}.subspan(2)};
    auto [tx, coins]{MakeSpend({script})};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);
    for (const SignOptions& options : {SCHNORR, SLHDSA}) {
        const MutableTransactionSignatureCreator creator{tx, 0, AMOUNT, &txdata, options};
        SignatureData plain;
        BOOST_REQUIRE(ProduceSignature(outputs.keys, creator, script, plain));

        SignatureData sigdata;
        sigdata.p2mr_spenddata.merkle_root = uint256{std::span{outputs.scripts[1]}.subspan(2)};
        BOOST_CHECK(ProduceSignature(outputs.keys, creator, script, sigdata));
        BOOST_CHECK(sigdata.complete && sigdata.scriptWitness.stack == plain.scriptWitness.stack);
        BOOST_CHECK(sigdata.p2mr_spenddata.merkle_root == root);
        BOOST_CHECK(sigdata.p2mr_spenddata.scripts == outputs.keys.mr_trees.at(root).scripts);

        // Who does not know the tree signs nothing and leaves the data as it came.
        SignatureData unknown;
        unknown.p2mr_spenddata.merkle_root = uint256{std::span{outputs.scripts[1]}.subspan(2)};
        BOOST_CHECK(!ProduceSignature(DUMMY_SIGNING_PROVIDER, creator, script, unknown));
        BOOST_CHECK(unknown.taproot_script_sigs.empty() && unknown.slhdsa_sigs.empty() && unknown.p2mr_spenddata.scripts.empty());
        BOOST_CHECK(unknown.p2mr_spenddata.merkle_root != root);
        BOOST_CHECK(unknown.scriptWitness.IsNull() && !unknown.complete);
    }
}

BOOST_AUTO_TEST_CASE(tree_of_one_leaf)
{
    // BIP 360 lets a tree be one leaf, and the consensus rules do not run the script of such a
    // leaf, so any 64 bytes would pass for its signature. The signer uses no leaf of such a
    // tree: it does not call an input complete that nobody signed and that the mempool refuses.
    const auto outputs{MakeOutputs(1)};
    const XOnlyPubKey key{outputs.keys.pubkeys.begin()->second};
    const CScript leaf{CScript{} << ToByteVector(key) << OP_CHECKSIG};
    const std::vector<unsigned char> leaf_bytes{leaf.begin(), leaf.end()};
    const uint256 leaf_hash{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_bytes)};
    const CScript script{GetScriptForDestination(WitnessV2P2MR{leaf_hash})};
    auto [tx, coins]{MakeSpend({script})};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{tx, 0, AMOUNT, &txdata, SCHNORR};

    P2MRSpendData tree;
    tree.merkle_root = leaf_hash;
    tree.scripts.emplace(std::make_pair(leaf_bytes, int{TAPROOT_LEAF_TAPSCRIPT}), std::vector<unsigned char>{TAPROOT_LEAF_TAPSCRIPT | 1});

    // With bytes in the place of a signature, as a PSBT may bring them.
    SignatureData carried;
    carried.p2mr_spenddata = tree;
    carried.taproot_script_sigs.emplace(std::make_pair(key, leaf_hash), std::vector<unsigned char>(64, 0x07));
    BOOST_CHECK(!ProduceSignature(DUMMY_SIGNING_PROVIDER, creator, script, carried));
    BOOST_CHECK(carried.scriptWitness.IsNull() && !carried.complete);

    // With a provider that knows the tree and has the key.
    FlatSigningProvider keys{outputs.keys};
    keys.mr_trees[leaf_hash] = tree;
    SignatureData own;
    BOOST_CHECK(!ProduceSignature(keys, creator, script, own));
    BOOST_CHECK(own.scriptWitness.IsNull() && !own.complete && own.taproot_script_sigs.empty());
}

BOOST_AUTO_TEST_CASE(spend_data_merge)
{
    using Leaf = std::pair<std::vector<unsigned char>, int>;
    const Leaf a{{OP_TRUE}, 0xc0}, b{{OP_TRUE}, 0xc2}, c{{OP_FALSE}, 0xc0};
    P2MRSpendData data;
    data.scripts = {{a, std::vector<unsigned char>(65, 1)}, {b, std::vector<unsigned char>(33, 2)}};
    P2MRSpendData other;
    other.merkle_root = uint256::ONE;
    other.scripts = {{a, std::vector<unsigned char>(33, 3)}, {b, std::vector<unsigned char>(65, 4)}, {c, std::vector<unsigned char>(1, 5)}};

    // New leaves are added, and of two control blocks for a leaf the shorter one is kept.
    data.Merge(other);
    BOOST_CHECK(data.merkle_root == uint256::ONE);
    BOOST_CHECK_EQUAL(data.scripts.size(), 3U);
    BOOST_CHECK(data.scripts.at(a) == std::vector<unsigned char>(33, 3));
    BOOST_CHECK(data.scripts.at(b) == std::vector<unsigned char>(33, 2));
    BOOST_CHECK(data.scripts.at(c) == std::vector<unsigned char>(1, 5));
    // A Merkle root that is there is kept.
    other.merkle_root = uint256::ZERO;
    data.Merge(other);
    BOOST_CHECK(data.merkle_root == uint256::ONE);
    other.merkle_root = uint256{2};
    other.scripts.clear();
    data.Merge(other);
    BOOST_CHECK(data.merkle_root == uint256::ONE);
    BOOST_CHECK_EQUAL(data.scripts.size(), 3U);
}

BOOST_AUTO_TEST_CASE(creator_needs_everything_spent)
{
    const auto outputs{MakeOutputs(1)};
    auto [tx, coins]{MakeSpend(outputs.scripts)};
    const SLHDSAPubKey pubkey{outputs.keys.slh_keys.begin()->first};
    const uint256 leaf_hash{uint256::ONE};
    std::vector<unsigned char> sig;

    // No precomputed data, or none with the spent outputs.
    BOOST_CHECK(!MutableTransactionSignatureCreator(tx, 0, AMOUNT, SLHDSA).CreateSLHDSASig(outputs.keys, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    PrecomputedTransactionData not_ready;
    not_ready.Init(tx, {}, /*force=*/true);
    BOOST_CHECK(!MutableTransactionSignatureCreator(tx, 0, AMOUNT, &not_ready, SLHDSA).CreateSLHDSASig(outputs.keys, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    BOOST_CHECK(sig.empty());

    PrecomputedTransactionData txdata;
    txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{tx, 0, AMOUNT, &txdata, SLHDSA};
    // No key for the public key, or the key of another one.
    BOOST_CHECK(!creator.CreateSLHDSASig(DUMMY_SIGNING_PROVIDER, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    FlatSigningProvider wrong_key;
    wrong_key.slh_keys.emplace(pubkey, SLHDSAKey::FromBIP32Child(GenerateRandomKey()));
    BOOST_CHECK(!creator.CreateSLHDSASig(wrong_key, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    BOOST_CHECK(sig.empty());
    BOOST_CHECK(creator.CreateSLHDSASig(outputs.keys, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    BOOST_CHECK_EQUAL(sig.size(), SLHDSA_SIGNATURE_SIZE);

    // The signature is for the leaf, and is not one that OP_CHECKSIG would check: the message
    // has the key version of OP_CHECKSLHDSA.
    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = leaf_hash;
    uint256 message, schnorr_message;
    BOOST_REQUIRE(SignatureHashSchnorr(message, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL, SLHDSA_KEY_VERSION));
    BOOST_REQUIRE(SignatureHashSchnorr(schnorr_message, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL));
    BOOST_CHECK(message != schnorr_message);
    BOOST_CHECK(slhdsa::Verify(message, sig, pubkey.Bytes()));
    BOOST_CHECK(!slhdsa::Verify(schnorr_message, sig, pubkey.Bytes()));
}

BOOST_AUTO_TEST_SUITE_END()
