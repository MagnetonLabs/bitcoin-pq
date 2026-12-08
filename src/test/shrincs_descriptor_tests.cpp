// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <coins.h>
#include <common/types.h>
#include <psbt.h>
#include <streams.h>
#include <policy/policy.h>
#include <pqkey.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <shrincskey.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <util/bip32.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace {
//! Master key of BIP 32 test vector 1 (seed 000102030405060708090a0b0c0d0e0f), fingerprint 3442193e.
const std::string XPRV{"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"};
//! m/360h/1h/3h/0h, the node of the receiving SHRINCS keys.
const std::string NODE_PATH{"/360h/1h/3h/0h"};

CExtKey Derive(std::vector<uint32_t> path)
{
    CExtKey key{DecodeExtKey(XPRV)};
    for (const uint32_t step : path) BOOST_REQUIRE(key.Derive(key, step));
    return key;
}
constexpr uint32_t H{0x80000000U};
//! pk() with m/360h/1h/0h, the node above the keys of the pk() leaves (coin type 1h, as on regtest).
std::string PK() { return "pk([3442193e/360h/1h/0h]" + EncodeExtKey(Derive({360 | H, 1 | H, 0 | H})) + "/0/*)"; }
std::string PRIVATE() { return "mr({" + PK() + ",shrincs(" + XPRV + NODE_PATH + "/*h)})"; }

std::unique_ptr<Descriptor> ParseOne(const std::string& desc, FlatSigningProvider& keys)
{
    std::string error;
    auto parsed{Parse(desc, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, desc + ": " + error);
    return std::move(parsed[0]);
}

std::string ParseError(const std::string& desc)
{
    FlatSigningProvider keys;
    std::string error;
    BOOST_CHECK_MESSAGE(Parse(desc, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true).empty(), desc + " was parsed");
    return error;
}

CExtKey Node() { return Derive({360 | H, 1 | H, 3 | H, 0 | H}); }

//! The SHRINCS key that the wallet makes from hardened child i of the node.
ShrincsKey KeyAt(uint32_t i)
{
    CExtKey child;
    BOOST_REQUIRE(Node().Derive(child, i | 0x80000000U));
    return ShrincsKey::FromBIP32Child(child.key);
}

//! The leaf script <48-byte key> OP_CHECKSHRINCS.
CScript LeafOf(const ShrincsPubKey& pubkey)
{
    return CScript{} << std::vector<unsigned char>(pubkey.Bytes().begin(), pubkey.Bytes().end()) << OP_CHECKSHRINCS;
}

//! The leaves of the tree of the output that pos of the descriptor expands to.
std::vector<CScript> LeavesAt(const Descriptor& desc, int pos, const SigningProvider& provider, FlatSigningProvider& out, DescriptorCache* write_cache = nullptr, const DescriptorCache* read_cache = nullptr)
{
    std::vector<CScript> scripts;
    if (read_cache) {
        BOOST_REQUIRE(desc.ExpandFromCache(pos, *read_cache, scripts, out));
    } else {
        BOOST_REQUIRE(desc.Expand(pos, provider, scripts, out, write_cache));
    }
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    BOOST_REQUIRE_EQUAL(out.mr_trees.size(), 1U);
    std::vector<CScript> leaves;
    for (const auto& [leaf, control] : out.mr_trees.begin()->second.scripts) leaves.emplace_back(leaf.first.begin(), leaf.first.end());
    return leaves;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincs_descriptor_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(private_ranged_keys)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(PRIVATE(), keys)};
    BOOST_CHECK(desc->IsRange());
    BOOST_CHECK(desc->GetOutputType() == OutputType::P2MR);
    for (const int pos : {0, 1, 7}) {
        FlatSigningProvider out;
        const auto leaves{LeavesAt(*desc, pos, keys, out)};
        const ShrincsPubKey pubkey{KeyAt(pos).GetPubKey()};
        BOOST_CHECK(std::ranges::find(leaves, LeafOf(pubkey)) != leaves.end());
        // Where the key comes from: the node and the hardened child.
        KeyOriginInfo info;
        BOOST_REQUIRE(out.GetShrincsKeyOrigin(pubkey, info));
        BOOST_CHECK_EQUAL(HexStr(info.fingerprint), "3442193e");
        BOOST_CHECK_EQUAL(FormatHDKeypath(info.path), strprintf("/360h/1h/3h/0h/%dh", pos));
        // The private key, from the node's private key.
        FlatSigningProvider priv;
        desc->ExpandPrivate(pos, keys, priv);
        ShrincsKey key;
        BOOST_REQUIRE(priv.GetShrincsKey(pubkey, key));
        BOOST_CHECK(key.GetPubKey() == pubkey);
    }
}

BOOST_AUTO_TEST_CASE(public_form_shows_no_extended_public_key)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(PRIVATE(), keys)};
    const CExtKey node{Node()};
    const std::string expected{"shrincs([3442193e/360h/1h/3h/0h]" + HexStr(node.key.GetPubKey().GetID()) + ":" + HexStr(node.chaincode) + "/*h)"};
    const std::string pub{desc->ToString()};
    BOOST_CHECK_MESSAGE(pub.find(expected) != std::string::npos, pub);
    BOOST_CHECK(pub.find("xpub") == std::string::npos || pub.find("xpub") < pub.find("shrincs("));

    // The public form expands from a cache only: without the node's private key the keys cannot be made.
    DescriptorCache cache;
    FlatSigningProvider out;
    const auto leaves{LeavesAt(*desc, 3, keys, out, &cache)};
    FlatSigningProvider no_keys;
    const auto public_desc{ParseOne(pub.substr(0, pub.find('#')), no_keys)};
    std::vector<CScript> scripts;
    FlatSigningProvider out2;
    BOOST_CHECK(!public_desc->Expand(3, no_keys, scripts, out2));
    FlatSigningProvider out3;
    BOOST_CHECK(LeavesAt(*public_desc, 3, no_keys, out3, nullptr, &cache) == leaves);
    BOOST_CHECK_EQUAL(cache.GetCachedShrincsPubKeys().at(1).size(), 1U);

    // The private form gives the node as an extended private key, as slh() does.
    std::string priv;
    BOOST_REQUIRE(desc->ToPrivateString(keys, priv));
    BOOST_CHECK(priv.find("shrincs([3442193e/360h/1h/3h/0h]xprv") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(fixed_key)
{
    const ShrincsPubKey pubkey{KeyAt(0).GetPubKey()};
    const std::string x_only{"a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"};
    const std::string str{"mr({pk(" + x_only + "),shrincs(" + HexStr(pubkey.Bytes()) + ")})"};
    FlatSigningProvider keys;
    const auto desc{ParseOne(str, keys)};
    BOOST_CHECK(!desc->IsRange());
    BOOST_CHECK_EQUAL(desc->ToString().substr(0, str.size()), str);
    FlatSigningProvider out;
    const auto leaves{LeavesAt(*desc, 0, keys, out)};
    BOOST_CHECK(std::ranges::find(leaves, LeafOf(pubkey)) != leaves.end());

    // The same descriptor, inferred from the script and the tree.
    std::vector<CScript> scripts;
    FlatSigningProvider out2;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, out2));
    const auto inferred{InferDescriptor(scripts[0], out2)};
    BOOST_CHECK(inferred->ToString().find(",shrincs(" + HexStr(pubkey.Bytes()) + ")})") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(not_parsable)
{
    // Never an extended public key (it leads a quantum computer to the private keys).
    CExtPubKey node_pub{Node().Neuter()};
    BOOST_CHECK_EQUAL(ParseError("mr({" + PK() + ",shrincs(" + EncodeExtPubKey(node_pub) + "/*h)})"), "shrincs(): an extended public key is not allowed");
    BOOST_CHECK_EQUAL(ParseError("mr({" + PK() + ",shrincs(" + XPRV + NODE_PATH + "/*)})"), "shrincs(): the key path must end with a hardened step");
    BOOST_CHECK_EQUAL(ParseError("mr({" + PK() + ",shrincs(" + std::string(94, 'a') + ")})"), "shrincs(): '" + std::string(94, 'a') + "' is not a valid key");
    // A key of pk() on the path of the node: refused, as for slh().
    BOOST_CHECK_EQUAL(ParseError("mr({pk(" + XPRV + NODE_PATH + "/0),shrincs(" + XPRV + NODE_PATH + "/*h)})"), "mr(): the key in pk() must not be above, at or below the node of the shrincs() keys");
    BOOST_CHECK_EQUAL(ParseError("mr({pk(" + XPRV + "/360h/1h/0),shrincs(" + XPRV + NODE_PATH + "/*h)})"), "mr(): the key in pk() must not be above, at or below the node of the shrincs() keys");
    // Outside mr() there is no shrincs().
    BOOST_CHECK(!ParseError("shrincs(" + HexStr(KeyAt(0).GetPubKey().Bytes()) + ")").empty());
}

BOOST_AUTO_TEST_CASE(satisfaction_size_by_one_time_key)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(PRIVATE(), keys)};
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, out));
    // A wallet estimates from the descriptor inferred from its signing provider.
    const auto inferred{InferDescriptor(scripts[0], out)};
    const ShrincsPubKey pubkey{KeyAt(0).GetPubKey()};
    for (const std::optional<uint64_t> index : {std::optional<uint64_t>{0}, std::optional<uint64_t>{1}, std::optional<uint64_t>{9}, std::optional<uint64_t>{255}, std::optional<uint64_t>{}}) {
        size_t calls{0};
        const auto weight{inferred->P2MRShrincsSatisfactionWeight([&](const ShrincsPubKey& key) {
            BOOST_CHECK(key == pubkey);
            ++calls;
            return ShrincsSignatureSize(index);
        })};
        BOOST_REQUIRE(weight);
        BOOST_CHECK_EQUAL(calls, 1U);
        // The signature element as sig_size gives it (here without a hash type byte), the leaf
        // script of 50 bytes and a control block of 33 bytes, each with its length.
        const int64_t sig{static_cast<int64_t>(ShrincsSignatureSize(index))};
        BOOST_CHECK_EQUAL(*weight, GetSizeOfCompactSize(sig) + sig + 1 + 50 + 1 + 33);
    }
    BOOST_CHECK_EQUAL(*inferred->P2MRShrincsSatisfactionWeight([](const ShrincsPubKey&) { return ShrincsSignatureSize(0); }), 3 + 548 + 51 + 34);
    // With a hash type byte.
    BOOST_CHECK_EQUAL(*inferred->P2MRShrincsSatisfactionWeight([](const ShrincsPubKey&) { return ShrincsSignatureSize(0) + 1; }), 3 + 549 + 51 + 34);
    // The largest is the stateless signature.
    BOOST_CHECK_EQUAL(*inferred->MaxP2MRSatisfactionWeight(common::P2MRLeaf::SHRINCS), 3 + 5778 + 51 + 34);
    // The Schnorr leaf is sized without the SHRINCS leaf, and the other way round.
    BOOST_CHECK_EQUAL(*inferred->MaxP2MRSatisfactionWeight(common::P2MRLeaf::SCHNORR), 1 + 65 + 1 + 34 + 1 + 33);
    BOOST_CHECK(!inferred->MaxP2MRSatisfactionWeight(common::P2MRLeaf::SLHDSA));
    // A ranged descriptor that is not expanded has no fixed key to ask about.
    BOOST_CHECK(!desc->P2MRShrincsSatisfactionWeight([](const ShrincsPubKey&) { return size_t{0}; }));
}

BOOST_AUTO_TEST_CASE(signs_through_the_leaf_that_is_asked_for)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(PRIVATE(), keys)};
    FlatSigningProvider provider;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, provider));
    desc->ExpandPrivate(0, keys, provider);
    const CTxOut utxo{COIN, scripts[0]};
    const ShrincsPubKey pubkey{KeyAt(0).GetPubKey()};

    for (const auto leaf : {P2MRLeaf::SHRINCS, P2MRLeaf::SCHNORR}) {
        CMutableTransaction tx;
        tx.version = 2;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        tx.vout.emplace_back(COIN - 10000, CScript{} << OP_RETURN);
        const std::map<COutPoint, Coin> coins{{tx.vin[0].prevout, Coin{utxo, 1, false}}};
        std::map<int, bilingual_str> errors;
        BOOST_REQUIRE(SignTransaction(tx, &provider, coins, SignOptions{.p2mr_active = true, .p2mr_leaf = leaf, .shrincs_active = true}, errors));
        const auto& witness{tx.vin[0].scriptWitness.stack};
        BOOST_REQUIRE_EQUAL(witness.size(), 3U);
        if (leaf == P2MRLeaf::SHRINCS) {
            // Without a keeper of the key's state, the signer uses the stateless path only.
            BOOST_CHECK_EQUAL(witness[0].size(), shrincs::STATELESS_SIGNATURE_SIZE);
            BOOST_CHECK(CScript(witness[1].begin(), witness[1].end()) == LeafOf(pubkey));
            BOOST_CHECK(!ShrincsOneTimeIndex(witness[0]));
        } else {
            BOOST_CHECK_EQUAL(witness[0].size(), 64U);
            BOOST_CHECK_EQUAL(witness[1].size(), 34U);
        }
        // Valid under the rules of the leaf, and not standard without the rule of OP_CHECKSHRINCS.
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {utxo}, /*force=*/true);
        const MutableTransactionSignatureChecker checker{&tx, 0, utxo.nValue, txdata, MissingDataBehavior::FAIL};
        BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, utxo.scriptPubKey, &tx.vin[0].scriptWitness, SignerScriptVerifyFlags(leaf), checker));
        BOOST_CHECK_EQUAL(VerifyScript(tx.vin[0].scriptSig, utxo.scriptPubKey, &tx.vin[0].scriptWitness, StandardScriptVerifyFlags(/*p2mr_active=*/true), checker), leaf == P2MRLeaf::SCHNORR);
        // An input that is valid is not signed again.
        const auto before{tx.vin[0].scriptWitness.stack};
        BOOST_REQUIRE(SignTransaction(tx, &provider, coins, SignOptions{.p2mr_active = true, .p2mr_leaf = leaf, .shrincs_active = true}, errors));
        BOOST_CHECK(tx.vin[0].scriptWitness.stack == before);
    }
}

BOOST_AUTO_TEST_CASE(signs_with_the_one_time_key_the_keeper_gives)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(PRIVATE(), keys)};
    FlatSigningProvider provider;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, provider));
    desc->ExpandPrivate(0, keys, provider);
    const CTxOut utxo{COIN, scripts[0]};
    const ShrincsPubKey pubkey{KeyAt(0).GetPubKey()};

    //! Gives the one-time keys 0, 1, ... in turn, and counts what it is told.
    struct Keeper : ShrincsStateKeeper {
        uint64_t next{0};
        bool refuse{false};
        int made{0};
        std::vector<std::optional<uint64_t>> limits;
        bool Reserve(const ShrincsPubKey&, const uint256&, std::optional<uint64_t> limit, std::optional<uint64_t>& index) override
        {
            limits.push_back(limit);
            if (refuse) return false;
            index = next++;
            return true;
        }
        void SignatureMade() override { ++made; }
    } keeper;

    // Two inputs of the same key: one-time keys 0 and 1, in the order of the inputs.
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 1});
    tx.vout.emplace_back(COIN - 10000, CScript{} << OP_RETURN);
    const std::map<COutPoint, Coin> coins{{tx.vin[0].prevout, Coin{utxo, 1, false}}, {tx.vin[1].prevout, Coin{utxo, 1, false}}};
    std::map<int, bilingual_str> errors;
    const SignOptions options{.p2mr_active = true, .p2mr_leaf = P2MRLeaf::SHRINCS, .shrincs_keeper = &keeper, .shrincs_limits = {{pubkey, 7}}, .shrincs_active = true};
    BOOST_REQUIRE(SignTransaction(tx, &provider, coins, options, errors));
    BOOST_CHECK_EQUAL(keeper.next, 2U);
    BOOST_CHECK_EQUAL(keeper.made, 2);
    BOOST_CHECK(keeper.limits == (std::vector<std::optional<uint64_t>>{7, 7}));
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {utxo, utxo}, /*force=*/true);
    for (unsigned int n : {0U, 1U}) {
        const auto& witness{tx.vin[n].scriptWitness.stack};
        BOOST_REQUIRE_EQUAL(witness.size(), 3U);
        BOOST_CHECK_EQUAL(witness[0].size(), ShrincsSignatureSize(n));
        BOOST_CHECK(ShrincsOneTimeIndex(witness[0]) == n);
        const MutableTransactionSignatureChecker checker{&tx, n, utxo.nValue, txdata, MissingDataBehavior::FAIL};
        BOOST_CHECK(VerifyScript(tx.vin[n].scriptSig, utxo.scriptPubKey, &tx.vin[n].scriptWitness, SignerScriptVerifyFlags(P2MRLeaf::SHRINCS), checker));
    }
    // Signed inputs are not signed again: no one-time key is asked for.
    BOOST_REQUIRE(SignTransaction(tx, &provider, coins, options, errors));
    BOOST_CHECK_EQUAL(keeper.next, 2U);

    // A keeper that refuses: no signature at all.
    CMutableTransaction refused{tx};
    refused.vout[0].nValue -= 1;
    refused.vin[0].scriptWitness.SetNull();
    refused.vin[1].scriptWitness.SetNull();
    keeper.refuse = true;
    BOOST_CHECK(!SignTransaction(refused, &provider, coins, options, errors));
    BOOST_CHECK(refused.vin[0].scriptWitness.IsNull());
    BOOST_CHECK(refused.vin[1].scriptWitness.IsNull());
    BOOST_CHECK_EQUAL(keeper.made, 2);
}

BOOST_AUTO_TEST_CASE(one_time_key_only_for_default_and_all)
{
    // A message of any other hash type leaves out fields of the unsigned transaction (the other
    // inputs, or outputs) that the keeper counts its one-time keys by: such a signature is made
    // statelessly, without asking the keeper, and is valid.
    FlatSigningProvider keys;
    const auto desc{ParseOne(PRIVATE(), keys)};
    FlatSigningProvider provider;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, provider));
    desc->ExpandPrivate(0, keys, provider);
    const CTxOut utxo{COIN, scripts[0]};
    const ShrincsPubKey pubkey{KeyAt(0).GetPubKey()};

    struct Keeper : ShrincsStateKeeper {
        uint64_t next{0};
        bool Reserve(const ShrincsPubKey&, const uint256&, std::optional<uint64_t>, std::optional<uint64_t>& index) override
        {
            index = next++;
            return true;
        }
    };
    CMutableTransaction unsigned_tx;
    unsigned_tx.version = 2;
    unsigned_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    unsigned_tx.vout.emplace_back(COIN - 10000, CScript{} << OP_RETURN);
    const std::map<COutPoint, Coin> coins{{unsigned_tx.vin[0].prevout, Coin{utxo, 1, false}}};
    for (const int sighash : std::vector<int>{SIGHASH_DEFAULT, SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}) {
        BOOST_TEST_MESSAGE("hash type " << sighash);
        const bool stateful{sighash == SIGHASH_DEFAULT || sighash == SIGHASH_ALL};
        Keeper keeper;
        CMutableTransaction tx{unsigned_tx};
        std::map<int, bilingual_str> errors;
        BOOST_REQUIRE(SignTransaction(tx, &provider, coins, SignOptions{.sighash_type = sighash, .p2mr_active = true, .p2mr_leaf = P2MRLeaf::SHRINCS, .shrincs_keeper = &keeper, .shrincs_limits = {}, .shrincs_active = true}, errors));
        BOOST_CHECK_EQUAL(keeper.next, stateful ? 1U : 0U);
        const auto& witness{tx.vin[0].scriptWitness.stack};
        BOOST_REQUIRE_EQUAL(witness.size(), 3U);
        BOOST_CHECK_EQUAL(witness[0].size(), ShrincsSignatureSize(stateful ? std::optional<uint64_t>{0} : std::nullopt) + (sighash != SIGHASH_DEFAULT));
        BOOST_CHECK(ShrincsOneTimeIndex(witness[0]) == (stateful ? std::optional<uint64_t>{0} : std::nullopt));
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {utxo}, /*force=*/true);
        const MutableTransactionSignatureChecker checker{&tx, 0, utxo.nValue, txdata, MissingDataBehavior::FAIL};
        BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, utxo.scriptPubKey, &tx.vin[0].scriptWitness, SignerScriptVerifyFlags(P2MRLeaf::SHRINCS), checker));
        // A limit (a fee set for a one-time key) cannot be met by the stateless path.
        if (!stateful) {
            CMutableTransaction limited{unsigned_tx};
            BOOST_CHECK(!SignTransaction(limited, &provider, coins, SignOptions{.sighash_type = sighash, .p2mr_active = true, .p2mr_leaf = P2MRLeaf::SHRINCS, .shrincs_keeper = &keeper, .shrincs_limits = {{pubkey, 7}}, .shrincs_active = true}, errors));
            BOOST_CHECK(limited.vin[0].scriptWitness.IsNull());
            BOOST_CHECK_EQUAL(keeper.next, 0U);
        }
    }
}

BOOST_AUTO_TEST_CASE(a_valid_witness_is_kept_whatever_leaf_the_signer_prefers)
{
    // The tree {Schnorr, {SHRINCS, SLH-DSA}}, with the private keys of all three leaves.
    FlatSigningProvider keys;
    const auto desc{ParseOne("mr({" + PK() + ",{shrincs(" + XPRV + NODE_PATH + "/*h),slh(" + XPRV + "/360h/1h/1h/0h/*h)}})", keys)};
    FlatSigningProvider provider;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, provider));
    desc->ExpandPrivate(0, keys, provider);
    const CTxOut utxo{COIN, scripts[0]};

    CMutableTransaction unsigned_tx;
    unsigned_tx.version = 2;
    unsigned_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    unsigned_tx.vout.emplace_back(COIN - 10000, CScript{} << OP_RETURN);
    const std::map<COutPoint, Coin> coins{{unsigned_tx.vin[0].prevout, Coin{utxo, 1, false}}};
    const SignOptions schnorr{.p2mr_active = true, .p2mr_leaf = P2MRLeaf::SCHNORR, .shrincs_active = true};

    for (const auto leaf : {P2MRLeaf::SHRINCS, P2MRLeaf::SLHDSA}) {
        CMutableTransaction tx{unsigned_tx};
        std::map<int, bilingual_str> errors;
        BOOST_REQUIRE(SignTransaction(tx, &provider, coins, SignOptions{.p2mr_active = true, .p2mr_leaf = leaf, .shrincs_active = true}, errors));
        const auto witness{tx.vin[0].scriptWitness.stack};
        BOOST_REQUIRE_EQUAL(witness.size(), 3U);
        BOOST_CHECK_EQUAL(witness[0].size(), leaf == P2MRLeaf::SHRINCS ? shrincs::STATELESS_SIGNATURE_SIZE : SLHDSA_SIGNATURE_SIZE);
        // A signer that prefers the Schnorr leaf and has its key keeps the valid witness.
        BOOST_REQUIRE(SignTransaction(tx, &provider, coins, schnorr, errors));
        BOOST_CHECK(tx.vin[0].scriptWitness.stack == witness);
        if (leaf != P2MRLeaf::SHRINCS) continue;
        // Where the rule of OP_CHECKSHRINCS does not apply, the SHRINCS witness is not valid (the
        // opcode is OP_SUCCESS129, which the standard flags refuse), and the signer signs the input
        // again through its own leaf.
        SignOptions off{schnorr};
        off.shrincs_active = false;
        BOOST_REQUIRE(SignTransaction(tx, &provider, coins, off, errors));
        BOOST_CHECK_EQUAL(tx.vin[0].scriptWitness.stack.at(0).size(), 64U);
    }

    // An input whose signature cannot be checked because the output that another input spends is
    // not known says so, for a SHRINCS signature as for the other two kinds.
    CMutableTransaction two{unsigned_tx};
    two.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 1});
    const std::map<COutPoint, Coin> both{{two.vin[0].prevout, Coin{utxo, 1, false}}, {two.vin[1].prevout, Coin{utxo, 1, false}}};
    std::map<int, bilingual_str> errors;
    BOOST_REQUIRE(SignTransaction(two, &provider, both, SignOptions{.p2mr_active = true, .p2mr_leaf = P2MRLeaf::SHRINCS, .shrincs_active = true}, errors));
    BOOST_REQUIRE(!SignTransaction(two, &provider, {*coins.begin()}, schnorr, errors));
    BOOST_CHECK_EQUAL(errors.at(0).original, "Unable to check the signature: an output spent by another input is not known");
    BOOST_CHECK_EQUAL(errors.at(1).original, "Input not found or already spent");
}

BOOST_AUTO_TEST_CASE(psbt_carries_a_shrincs_signature_to_the_finalizer)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(PRIVATE(), keys)};
    FlatSigningProvider provider;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, provider));
    desc->ExpandPrivate(0, keys, provider);
    const CTxOut utxo{COIN, scripts[0]};
    const ShrincsPubKey pubkey{KeyAt(0).GetPubKey()};

    struct Keeper : ShrincsStateKeeper {
        uint64_t next{0};
        bool Reserve(const ShrincsPubKey&, const uint256&, std::optional<uint64_t>, std::optional<uint64_t>& index) override
        {
            index = next++;
            return true;
        }
    } keeper;

    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vout.emplace_back(COIN - 10000, CScript{} << OP_RETURN);
    PartiallySignedTransaction psbt{tx};
    psbt.inputs[0].witness_utxo = utxo;
    const auto sign{[&](const SigningProvider& signer, PartiallySignedTransaction& p, bool finalize) {
        const auto txdata{PrecomputePSBTData(p)};
        BOOST_REQUIRE(txdata);
        return SignPSBTInput(signer, p, 0, &*txdata, {.finalize = finalize, .p2mr_active = true, .p2mr_leaf = P2MRLeaf::SHRINCS, .shrincs_keeper = &keeper, .shrincs_active = true});
    }};

    // Signed without finalizing: the signature and the key's origin are in "bitcoin-pq" fields.
    // (The input is complete; it is not finalized.)
    BOOST_CHECK(sign(provider, psbt, /*finalize=*/false).has_value());
    BOOST_CHECK_EQUAL(keeper.next, 1U);
    BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull());
    const PSBTP2MRInputFields fields{psbt.inputs[0].GetP2MRFields()};
    BOOST_REQUIRE_EQUAL(fields.shrincs_sigs.size(), 1U);
    const auto& [sig_key, sig] = *fields.shrincs_sigs.begin();
    BOOST_CHECK(sig_key.first == pubkey);
    BOOST_CHECK_EQUAL(sig.size(), ShrincsSignatureSize(0));
    BOOST_CHECK(ShrincsOneTimeIndex(sig) == 0U);
    BOOST_REQUIRE_EQUAL(fields.shrincs_derivations.size(), 1U);
    BOOST_CHECK(fields.shrincs_derivations.begin()->first == pubkey);
    BOOST_CHECK(fields.shrincs_derivations.begin()->second.first == std::set<uint256>{sig_key.second});
    // The key origin field, byte for byte: one leaf hash, the fingerprint 3442193e and the path
    // m/360h/1h/3h/0h/0h, each element 4 bytes little-endian (as PSBT_IN_TAP_BIP32_DERIVATION).
    const std::string origin_hex{"01" + HexStr(sig_key.second) + "3442193e" + "68010080" "01000080" "03000080" "00000080" "00000080"};
    const auto origin_field{std::ranges::find_if(psbt.inputs[0].m_proprietary, [](const PSBTProprietary& field) { return field.subtype == PSBT_IN_PQ_SHRINCS_DERIVATION; })};
    BOOST_REQUIRE(origin_field != psbt.inputs[0].m_proprietary.end());
    BOOST_CHECK_EQUAL(HexStr(origin_field->key), "fc0a626974636f696e2d7071" "05" + HexStr(pubkey.Bytes()));
    BOOST_CHECK_EQUAL(HexStr(origin_field->value), origin_hex);
    // A field written elsewhere, from its bytes alone, for another key: decoded to the same origin.
    {
        PSBTInput literal{psbt.inputs[0]};
        literal.m_proprietary.clear();
        const auto key{ParseHex("fc0a626974636f696e2d7071" "05" + std::string(96, '4'))};
        literal.m_proprietary.insert(PSBTProprietary{.subtype = PSBT_IN_PQ_SHRINCS_DERIVATION, .identifier = ParseHex("626974636f696e2d7071"), .key = key, .value = ParseHex(origin_hex)});
        const auto decoded{literal.GetP2MRFields().shrincs_derivations};
        BOOST_REQUIRE_EQUAL(decoded.size(), 1U);
        BOOST_CHECK(decoded.begin()->first == ShrincsPubKey{std::span{key}.last<ShrincsPubKey::SIZE>()});
        BOOST_CHECK(decoded.begin()->second.first == std::set<uint256>{sig_key.second});
        const KeyOriginInfo& origin{decoded.begin()->second.second};
        BOOST_CHECK_EQUAL(HexStr(origin.fingerprint), "3442193e");
        BOOST_CHECK(origin.path == (std::vector<uint32_t>{360 | H, 1 | H, 3 | H, 0 | H, 0 | H}));
    }

    // Through serialization, signed again: the signature in the PSBT is used, no one-time key.
    DataStream stream;
    stream << psbt;
    const auto decoded{DecodeRawPSBT(MakeByteSpan(stream))};
    BOOST_REQUIRE(decoded.has_value());
    PartiallySignedTransaction read{*decoded};
    BOOST_CHECK(sign(provider, read, /*finalize=*/false).has_value());
    BOOST_CHECK(read.inputs[0].final_script_witness.IsNull());
    BOOST_CHECK_EQUAL(keeper.next, 1U);
    BOOST_CHECK(read.inputs[0].GetP2MRFields().shrincs_sigs == fields.shrincs_sigs);

    // A finalizer without any key completes the input through the SHRINCS leaf, where the chain
    // says that the rule of OP_CHECKSHRINCS applies to the next block, and only there.
    PartiallySignedTransaction finalized{read};
    BOOST_CHECK(!FinalizePSBT(finalized));
    BOOST_CHECK(!FinalizePSBT(finalized, /*p2mr_active=*/true, /*shrincs_active=*/false));
    BOOST_CHECK(finalized.inputs[0].final_script_witness.IsNull());
    BOOST_REQUIRE(FinalizePSBT(finalized, /*p2mr_active=*/true, /*shrincs_active=*/true));
    const auto& witness{finalized.inputs[0].final_script_witness.stack};
    BOOST_REQUIRE_EQUAL(witness.size(), 3U);
    BOOST_CHECK(witness[0] == sig);
    BOOST_CHECK(CScript(witness[1].begin(), witness[1].end()) == LeafOf(pubkey));
    const auto txdata{PrecomputePSBTData(finalized)};
    BOOST_REQUIRE(txdata);
    BOOST_CHECK(PSBTInputSignedAndVerified(finalized, 0, &*txdata, /*p2mr_active=*/true, /*pq_sunset=*/false, /*shrincs_active=*/true));
    BOOST_CHECK_EQUAL(keeper.next, 1U);
    // The final witness is not valid where the rule does not apply: the opcode is OP_SUCCESS129.
    BOOST_CHECK(!PSBTInputSignedAndVerified(finalized, 0, &*txdata, /*p2mr_active=*/true, /*pq_sunset=*/false, /*shrincs_active=*/false));
    BOOST_CHECK(!FinalizePSBT(finalized, /*p2mr_active=*/true, /*shrincs_active=*/false));

    //! The PSBT with the value of the signature field changed.
    const auto with_sig{[&](const auto& change) {
        PartiallySignedTransaction changed{read};
        std::set<PSBTProprietary> fields;
        for (PSBTProprietary field : changed.inputs[0].m_proprietary) {
            if (field.value == sig) change(field.value);
            fields.insert(std::move(field));
        }
        changed.inputs[0].m_proprietary = std::move(fields);
        return changed;
    }};

    // A signature with a hash type byte that is not the input's is refused.
    PartiallySignedTransaction wrong_type{with_sig([](std::vector<unsigned char>& value) { value.push_back(SIGHASH_ALL); })};
    BOOST_CHECK(wrong_type.inputs[0].GetP2MRFields().shrincs_sigs.begin()->second.size() == sig.size() + 1);
    const auto wrong_txdata{PrecomputePSBTData(wrong_type)};
    BOOST_REQUIRE(wrong_txdata);
    const auto wrong{SignPSBTInput(DUMMY_SIGNING_PROVIDER, wrong_type, 0, &*wrong_txdata, {.finalize = true, .p2mr_active = true, .shrincs_active = true})};
    BOOST_CHECK(!wrong.has_value() && wrong.error() == PSBTError::SIGHASH_MISMATCH);
    // Where the rule does not apply the field is not read: the input is just not complete.
    const auto not_read{SignPSBTInput(DUMMY_SIGNING_PROVIDER, wrong_type, 0, &*wrong_txdata, {.finalize = true, .p2mr_active = true})};
    BOOST_CHECK(!not_read.has_value() && not_read.error() == PSBTError::INCOMPLETE);

    // A field whose signature does not have a size of a SHRINCS signature is not read.
    const PartiallySignedTransaction torn{with_sig([](std::vector<unsigned char>& value) { value.pop_back(); })};
    BOOST_CHECK(torn.inputs[0].GetP2MRFields().shrincs_sigs.empty());
}

BOOST_AUTO_TEST_CASE(finalizer_takes_a_signature_of_any_permitted_kind)
{
    // The tree {Schnorr, {SHRINCS, SLH-DSA}}, with the private keys of all three leaves.
    FlatSigningProvider keys;
    const auto desc{ParseOne("mr({" + PK() + ",{shrincs(" + XPRV + NODE_PATH + "/*h),slh(" + XPRV + "/360h/1h/1h/0h/*h)}})", keys)};
    FlatSigningProvider provider;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, provider));
    desc->ExpandPrivate(0, keys, provider);

    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vout.emplace_back(COIN - 10000, CScript{} << OP_RETURN);
    PartiallySignedTransaction unsigned_psbt{tx};
    unsigned_psbt.inputs[0].witness_utxo = CTxOut{COIN, scripts[0]};

    const auto sign{[](const SigningProvider& signer, PartiallySignedTransaction& p, const common::PSBTFillOptions& options) {
        const auto txdata{PrecomputePSBTData(p)};
        BOOST_REQUIRE(txdata);
        return SignPSBTInput(signer, p, 0, &*txdata, options);
    }};
    //! The PSBT with a signature of one kind in its fields, not finalized.
    const auto signed_by{[&](P2MRLeaf leaf) {
        PartiallySignedTransaction p{unsigned_psbt};
        BOOST_REQUIRE(sign(provider, p, {.finalize = false, .p2mr_active = true, .p2mr_leaf = leaf, .shrincs_active = true}).has_value());
        BOOST_REQUIRE(p.inputs[0].final_script_witness.IsNull());
        return p;
    }};
    const PartiallySignedTransaction schnorr{signed_by(P2MRLeaf::SCHNORR)}, slhdsa{signed_by(P2MRLeaf::SLHDSA)}, shrincs_sig{signed_by(P2MRLeaf::SHRINCS)};
    PartiallySignedTransaction both{slhdsa};
    BOOST_REQUIRE(both.Merge(shrincs_sig));

    //! Finalizes p with a signer without keys; the size of the signature in the witness, or 0.
    const auto finalize{[&](PartiallySignedTransaction p, P2MRLeaf preferred, bool pq_sunset, bool shrincs_active = true) -> size_t {
        if (!sign(DUMMY_SIGNING_PROVIDER, p, {.finalize = true, .p2mr_active = true, .p2mr_leaf = preferred, .pq_sunset = pq_sunset, .shrincs_active = shrincs_active}).has_value()) return 0;
        const auto txdata{PrecomputePSBTData(p)};
        BOOST_REQUIRE(txdata);
        BOOST_CHECK(PSBTInputSignedAndVerified(p, 0, &*txdata, /*p2mr_active=*/true, pq_sunset, shrincs_active));
        return p.inputs[0].final_script_witness.stack.at(0).size();
    }};

    // A finalizer set to the SHRINCS leaf completes the input with the SLH-DSA signature that is
    // there, in Phase B of pqsunset too.
    for (const bool pq_sunset : {false, true}) {
        BOOST_CHECK_EQUAL(finalize(slhdsa, P2MRLeaf::SHRINCS, pq_sunset), SLHDSA_SIGNATURE_SIZE);
        BOOST_CHECK_EQUAL(finalize(shrincs_sig, P2MRLeaf::SCHNORR, pq_sunset), shrincs::STATELESS_SIGNATURE_SIZE);
        // A Schnorr signature alone completes it outside Phase B only.
        BOOST_CHECK_EQUAL(finalize(schnorr, P2MRLeaf::SHRINCS, pq_sunset), pq_sunset ? 0U : 64U);
        BOOST_CHECK_EQUAL(finalize(schnorr, P2MRLeaf::SLHDSA, pq_sunset), pq_sunset ? 0U : 64U);
    }
    // With an SLH-DSA and a SHRINCS signature, a finalizer set to neither takes the smaller witness;
    // one set to either takes that one.
    BOOST_CHECK_EQUAL(finalize(both, P2MRLeaf::SCHNORR, /*pq_sunset=*/false), shrincs::STATELESS_SIGNATURE_SIZE);
    BOOST_CHECK_EQUAL(finalize(both, P2MRLeaf::SHRINCS, /*pq_sunset=*/true), shrincs::STATELESS_SIGNATURE_SIZE);
    BOOST_CHECK_EQUAL(finalize(both, P2MRLeaf::SLHDSA, /*pq_sunset=*/false), SLHDSA_SIGNATURE_SIZE);
    PartiallySignedTransaction keyless{both};
    BOOST_REQUIRE(FinalizePSBT(keyless, /*p2mr_active=*/true, /*shrincs_active=*/true));
    BOOST_CHECK_EQUAL(keyless.inputs[0].final_script_witness.stack.at(0).size(), shrincs::STATELESS_SIGNATURE_SIZE);
    // Where the rule of OP_CHECKSHRINCS does not apply, the SHRINCS signature is not taken.
    BOOST_CHECK_EQUAL(finalize(both, P2MRLeaf::SCHNORR, /*pq_sunset=*/false, /*shrincs_active=*/false), SLHDSA_SIGNATURE_SIZE);
    BOOST_CHECK_EQUAL(finalize(shrincs_sig, P2MRLeaf::SCHNORR, /*pq_sunset=*/false, /*shrincs_active=*/false), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
