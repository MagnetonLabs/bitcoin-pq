// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <crypto/fndsa.h>
#include <key.h>
#include <policy/policy.h>
#include <pqkey.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <memory>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {
//! A Schnorr leaf and a Falcon-512 leaf from BIP 32 test vector 1, as in p2mr_fndsa_descriptor_tests.
const std::string XPRV{"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"};
const std::string ACCOUNT_XPRV{"xprv9yVHuDUH3kuy54UMsBLzePydpRKkcUf7xvwWSoisxEBUmF59Ag6Zb1cMztDYtdwgsrZYoszgjuHMi7iDciEtXVVsuH6zFNudPCSQdxTXTVv"};
const std::string PK{"pk([3442193e/360h/0h/0h]" + ACCOUNT_XPRV + "/0/*)"};
const std::string DESCRIPTOR{"mr({" + PK + ",fndsa(" + XPRV + "/360h/0h/4h/0h/*h)})"};
//! The same with an SLH-DSA leaf in place of the Falcon-512 leaf.
const std::string SLH_DESCRIPTOR{"mr({" + PK + ",slh(" + XPRV + "/360h/0h/1h/0h/*h)})"};
//! All three kinds.
const std::string THREE_DESCRIPTOR{"mr({" + PK + ",{slh(" + XPRV + "/360h/0h/1h/0h/*h),fndsa(" + XPRV + "/360h/0h/4h/0h/*h)}})"};

constexpr size_t SCHNORR_WITNESS_SIZE{135}; //!< count, 64-byte signature, 34-byte script, 33-byte control block
//! count (1), signature (3 + 666), script (3 + 901), control block (1 + 33)
constexpr size_t FNDSA_WITNESS_SIZE{1 + 3 + 666 + 3 + 901 + 1 + 33};
const std::string ERR_WITNESS_EMPTY{"Witness program was passed an empty witness"};

const SignOptions SCHNORR{.p2mr_active = true, .p2mr_leaf = P2MRLeaf::SCHNORR};
const SignOptions SLHDSA{.p2mr_active = true, .p2mr_leaf = P2MRLeaf::SLHDSA};
const SignOptions FNDSA{.p2mr_active = true, .p2mr_leaf = P2MRLeaf::FNDSA};

constexpr CAmount AMOUNT{50'000};

struct Outputs {
    FlatSigningProvider keys;
    std::vector<CScript> scripts;
};

Outputs MakeOutputs(int count, const std::string& descriptor = DESCRIPTOR)
{
    Outputs outputs;
    FlatSigningProvider parse_keys;
    std::string error;
    auto parsed{Parse(descriptor, parse_keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
    for (int i{0}; i < count; ++i) {
        std::vector<CScript> scripts;
        FlatSigningProvider out;
        BOOST_REQUIRE(parsed[0]->Expand(i, parse_keys, scripts, out));
        parsed[0]->ExpandPrivate(i, parse_keys, out);
        outputs.scripts.push_back(scripts.at(0));
        outputs.keys.Merge(std::move(out));
    }
    return outputs;
}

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

//! Whether an input is valid by the rules of the mempool: with the P2MR rules, and with OP_CHECKFNDSA
//! defined (pqfndsa active) or not.
bool Verifies(const CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, unsigned int in, bool fndsa_active = true, ScriptError* error = nullptr)
{
    std::vector<CTxOut> spent;
    for (const auto& txin : tx.vin) spent.push_back(coins.at(txin.prevout).out);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
    const script_verify_flags flags{StandardScriptVerifyFlags(/*p2mr_active=*/true) | (fndsa_active ? SCRIPT_VERIFY_FNDSA : script_verify_flags{})};
    return VerifyScript(tx.vin[in].scriptSig, spent[in].scriptPubKey, &tx.vin[in].scriptWitness, flags,
                        MutableTransactionSignatureChecker{&tx, in, spent[in].nValue, txdata, MissingDataBehavior::FAIL}, error);
}

bool IsFNDSALeaf(const std::vector<unsigned char>& script)
{
    return script.size() == 901 && script[0] == OP_PUSHDATA2 && script[1] == 0x81 && script[2] == 0x03 && script.back() == OP_CHECKFNDSA;
}

std::string ErrorOf(const std::map<int, bilingual_str>& errors, int in)
{
    const auto it{errors.find(in)};
    return it == errors.end() ? "" : it->second.original;
}

struct Signed {
    Outputs outputs;
    CMutableTransaction tx;
    std::map<COutPoint, Coin> coins;
    std::map<int, bilingual_str> errors;
    bool complete;
};

Signed SignSpend(int count, const SignOptions& options, const std::string& descriptor = DESCRIPTOR)
{
    Signed result{.outputs = MakeOutputs(count, descriptor), .tx = CMutableTransaction{}, .coins = {}, .errors = {}, .complete = false};
    std::tie(result.tx, result.coins) = MakeSpend(result.outputs.scripts);
    result.complete = SignTransaction(result.tx, &result.outputs.keys, result.coins, options, result.errors);
    return result;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_fndsa_sign_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(fndsa_leaf)
{
    auto s{SignSpend(2, FNDSA)};
    BOOST_CHECK(s.complete);
    BOOST_CHECK(s.errors.empty());
    for (unsigned int i{0}; i < 2; ++i) {
        const auto& stack{s.tx.vin[i].scriptWitness.stack};
        BOOST_CHECK(s.tx.vin[i].scriptSig.empty());
        BOOST_REQUIRE_EQUAL(stack.size(), 3U);
        BOOST_CHECK_EQUAL(stack[0].size(), FNDSA_SIGNATURE_SIZE);
        BOOST_CHECK(IsFNDSALeaf(stack[1]));
        BOOST_CHECK_EQUAL(stack[2].size(), 33U);
        BOOST_CHECK_EQUAL(GetSerializeSize(stack), FNDSA_WITNESS_SIZE);
        BOOST_CHECK(Verifies(s.tx, s.coins, i));
    }
    // The signature is checked for real: altered, or for the other input, it fails.
    {
        auto tx{s.tx};
        tx.vin[0].scriptWitness.stack[0][100] ^= 1;
        ScriptError error;
        BOOST_CHECK(!Verifies(tx, s.coins, 0, /*fndsa_active=*/true, &error));
        BOOST_CHECK_EQUAL(error, SCRIPT_ERR_FNDSA_SIG);
        // Without the rule, OP_CHECKFNDSA is OP_SUCCESS, which the standard flags discourage.
        BOOST_CHECK(!Verifies(tx, s.coins, 0, /*fndsa_active=*/false, &error));
        BOOST_CHECK_EQUAL(error, SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
    }
    std::swap(s.tx.vin[0].scriptWitness, s.tx.vin[1].scriptWitness);
    BOOST_CHECK(!Verifies(s.tx, s.coins, 0));
    BOOST_CHECK(!Verifies(s.tx, s.coins, 1));
    std::swap(s.tx.vin[0].scriptWitness, s.tx.vin[1].scriptWitness);
    {
        auto tx{s.tx};
        tx.vout[0].nValue += 1;
        BOOST_CHECK(!Verifies(tx, s.coins, 0));
    }

    // Not deterministic: the nonce and the sampler seed are drawn for each signature, so signing
    // the same transaction again gives another signature, which verifies as well.
    auto again{SignSpend(2, FNDSA)};
    BOOST_CHECK(again.complete);
    BOOST_CHECK(again.tx.vin[0].scriptWitness.stack[0] != s.tx.vin[0].scriptWitness.stack[0]);
    BOOST_CHECK(again.tx.vin[0].scriptWitness.stack[1] == s.tx.vin[0].scriptWitness.stack[1]);
    BOOST_CHECK(Verifies(again.tx, again.coins, 0));
}

BOOST_AUTO_TEST_CASE(hash_types)
{
    for (const int hash_type : {int{SIGHASH_ALL}, SIGHASH_NONE | SIGHASH_ANYONECANPAY}) {
        auto s{SignSpend(1, {.sighash_type = hash_type, .p2mr_active = true, .p2mr_leaf = P2MRLeaf::FNDSA})};
        BOOST_CHECK(s.complete);
        const auto& stack{s.tx.vin[0].scriptWitness.stack};
        BOOST_REQUIRE_EQUAL(stack.size(), 3U);
        BOOST_CHECK_EQUAL(stack[0].size(), FNDSA_SIGNATURE_SIZE + 1);
        BOOST_CHECK_EQUAL(stack[0].back(), hash_type);
        BOOST_CHECK(Verifies(s.tx, s.coins, 0));
    }
}

BOOST_AUTO_TEST_CASE(only_the_chosen_leaf)
{
    // Through the Schnorr leaf of the same tree when the options say so.
    auto schnorr{SignSpend(1, SCHNORR)};
    BOOST_CHECK(schnorr.complete);
    BOOST_CHECK_EQUAL(GetSerializeSize(schnorr.tx.vin[0].scriptWitness.stack), SCHNORR_WITNESS_SIZE);

    // Without the Falcon-512 key the input is not signed through the Schnorr leaf in its place.
    const auto outputs{MakeOutputs(1)};
    FlatSigningProvider without_fndsa{outputs.keys};
    BOOST_REQUIRE(!without_fndsa.fndsa_keys.empty());
    without_fndsa.fndsa_keys.clear();
    auto [tx, coins]{MakeSpend(outputs.scripts)};
    std::map<int, bilingual_str> errors;
    BOOST_CHECK(!SignTransaction(tx, &without_fndsa, coins, FNDSA, errors));
    BOOST_CHECK_EQUAL(ErrorOf(errors, 0), ERR_WITNESS_EMPTY);
    BOOST_CHECK(tx.vin[0].scriptWitness.IsNull());

    // A tree without a Falcon-512 leaf is not signed through another leaf.
    auto slh_tree{SignSpend(1, FNDSA, SLH_DESCRIPTOR)};
    BOOST_CHECK(!slh_tree.complete);
    BOOST_CHECK(slh_tree.tx.vin[0].scriptWitness.IsNull());

    // A tree with all three kinds is signed through the leaf of the options.
    for (const auto& [options, sig_size] : {std::pair{SCHNORR, size_t{64}}, std::pair{SLHDSA, SLHDSA_SIGNATURE_SIZE}, std::pair{FNDSA, FNDSA_SIGNATURE_SIZE}}) {
        auto three{SignSpend(1, options, THREE_DESCRIPTOR)};
        BOOST_CHECK(three.complete);
        BOOST_REQUIRE_EQUAL(three.tx.vin[0].scriptWitness.stack.size(), 3U);
        BOOST_CHECK_EQUAL(three.tx.vin[0].scriptWitness.stack[0].size(), sig_size);
        BOOST_CHECK(Verifies(three.tx, three.coins, 0));
    }

    // Without the P2MR rules nothing is signed.
    auto inactive{SignSpend(1, {.p2mr_active = false, .p2mr_leaf = P2MRLeaf::FNDSA})};
    BOOST_CHECK(!inactive.complete);
    BOOST_CHECK(inactive.tx.vin[0].scriptWitness.IsNull());
}

BOOST_AUTO_TEST_CASE(dummy_signatures)
{
    // What the wallet estimates the size of an input with: 666 zero bytes for the signature.
    const auto outputs{MakeOutputs(1)};
    FlatSigningProvider public_only;
    public_only.mr_trees = outputs.keys.mr_trees;
    for (const bool max_sig : {false, true}) {
        const BaseSignatureCreator& creator{DummySignatureCreatorP2MR(P2MRLeaf::FNDSA, max_sig)};
        BOOST_CHECK(creator.P2MRLeafToSign() == P2MRLeaf::FNDSA);
        SignatureData sigdata;
        BOOST_CHECK(ProduceSignature(public_only, creator, outputs.scripts[0], sigdata));
        BOOST_CHECK(sigdata.complete && sigdata.witness && sigdata.scriptSig.empty());
        BOOST_REQUIRE_EQUAL(sigdata.scriptWitness.stack.size(), 3U);
        BOOST_CHECK(sigdata.scriptWitness.stack[0] == std::vector<unsigned char>(FNDSA_SIGNATURE_SIZE, 0));
        BOOST_CHECK_EQUAL(GetSerializeSize(sigdata.scriptWitness.stack), FNDSA_WITNESS_SIZE);
        SignatureData unknown;
        BOOST_CHECK(!ProduceSignature(DUMMY_SIGNING_PROVIDER, creator, outputs.scripts[0], unknown));
    }
}

BOOST_AUTO_TEST_CASE(signature_data)
{
    const auto outputs{MakeOutputs(1)};
    const CScript& script{outputs.scripts[0]};
    auto [tx, coins]{MakeSpend(outputs.scripts)};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);
    const auto creator{[&](const SignOptions& options) { return MutableTransactionSignatureCreator{tx, 0, AMOUNT, &txdata, options}; }};
    const std::vector<uint32_t> fndsa_path{360 | 0x80000000, 0x80000000, 4 | 0x80000000, 0x80000000, 0x80000000};

    SignatureData with_fndsa, with_schnorr;
    BOOST_CHECK(ProduceSignature(outputs.keys, creator(FNDSA), script, with_fndsa));
    BOOST_CHECK(ProduceSignature(outputs.keys, creator(SCHNORR), script, with_schnorr));
    for (const SignatureData* sigdata : {&with_fndsa, &with_schnorr}) {
        // Where the key of every leaf comes from, whichever leaf was signed.
        BOOST_REQUIRE_EQUAL(sigdata->fndsa_misc_pubkeys.size(), 1U);
        BOOST_REQUIRE_EQUAL(sigdata->taproot_misc_pubkeys.size(), 1U);
        const auto& [leaves, origin]{sigdata->fndsa_misc_pubkeys.begin()->second};
        BOOST_CHECK_EQUAL(HexStr(origin.fingerprint), "3442193e");
        BOOST_CHECK(origin.path == fndsa_path);
        BOOST_REQUIRE_EQUAL(leaves.size(), 1U);
        for (const auto& [leaf, control] : sigdata->p2mr_spenddata.scripts) {
            if (IsFNDSALeaf(leaf.first)) BOOST_CHECK(*leaves.begin() == ComputeTapleafHash(leaf.second, leaf.first));
        }
    }
    BOOST_REQUIRE_EQUAL(with_fndsa.fndsa_sigs.size(), 1U);
    BOOST_CHECK(with_fndsa.taproot_script_sigs.empty() && with_fndsa.slhdsa_sigs.empty());
    BOOST_CHECK(with_fndsa.fndsa_sigs.begin()->first == std::pair(with_fndsa.fndsa_misc_pubkeys.begin()->first, *with_fndsa.fndsa_misc_pubkeys.begin()->second.first.begin()));
    BOOST_CHECK(with_fndsa.fndsa_sigs.begin()->second == with_fndsa.scriptWitness.stack[0]);
    BOOST_CHECK(with_schnorr.fndsa_sigs.empty());

    // The tree and the signature are enough to build the witness, without any key.
    SignatureData carried;
    carried.p2mr_spenddata = with_fndsa.p2mr_spenddata;
    carried.fndsa_sigs = with_fndsa.fndsa_sigs;
    SignatureData for_schnorr{carried};
    BOOST_CHECK(ProduceSignature(DUMMY_SIGNING_PROVIDER, creator(FNDSA), script, carried));
    BOOST_CHECK(carried.scriptWitness.stack == with_fndsa.scriptWitness.stack);
    BOOST_CHECK(!ProduceSignature(DUMMY_SIGNING_PROVIDER, creator(SCHNORR), script, for_schnorr));
    // A signature that is not valid does not make the input complete: it is checked with
    // OP_CHECKFNDSA defined.
    SignatureData broken;
    broken.p2mr_spenddata = with_fndsa.p2mr_spenddata;
    broken.fndsa_sigs = with_fndsa.fndsa_sigs;
    for (auto& [key, sig] : broken.fndsa_sigs) sig[5] ^= 1;
    BOOST_CHECK(!ProduceSignature(DUMMY_SIGNING_PROVIDER, creator(FNDSA), script, broken));
    BOOST_CHECK(!broken.complete);
}

BOOST_AUTO_TEST_CASE(creator_needs_everything_spent)
{
    const auto outputs{MakeOutputs(1)};
    auto [tx, coins]{MakeSpend(outputs.scripts)};
    const FNDSAPubKey pubkey{outputs.keys.fndsa_keys.begin()->first};
    const uint256 leaf_hash{uint256::ONE};
    std::vector<unsigned char> sig;

    BOOST_CHECK(!MutableTransactionSignatureCreator(tx, 0, AMOUNT, FNDSA).CreateFNDSASig(outputs.keys, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    PrecomputedTransactionData not_ready;
    not_ready.Init(tx, {}, /*force=*/true);
    BOOST_CHECK(!MutableTransactionSignatureCreator(tx, 0, AMOUNT, &not_ready, FNDSA).CreateFNDSASig(outputs.keys, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    BOOST_CHECK(sig.empty());

    PrecomputedTransactionData txdata;
    txdata.Init(tx, {coins.at(tx.vin[0].prevout).out}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{tx, 0, AMOUNT, &txdata, FNDSA};
    BOOST_CHECK(!creator.CreateFNDSASig(DUMMY_SIGNING_PROVIDER, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    FlatSigningProvider wrong_key;
    wrong_key.fndsa_keys.emplace(pubkey, FNDSAKey::FromBIP32Child(GenerateRandomKey()));
    BOOST_CHECK(!creator.CreateFNDSASig(wrong_key, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    BOOST_CHECK(sig.empty());
    BOOST_CHECK(creator.CreateFNDSASig(outputs.keys, sig, pubkey, leaf_hash, SigVersion::TAPSCRIPT));
    BOOST_CHECK_EQUAL(sig.size(), FNDSA_SIGNATURE_SIZE);

    // The message has the key version of OP_CHECKFNDSA (5): not the one of OP_CHECKSIG or of
    // OP_CHECKSLHDSA.
    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = leaf_hash;
    uint256 message, slhdsa_message;
    BOOST_REQUIRE(SignatureHashSchnorr(message, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL, FNDSA_KEY_VERSION));
    BOOST_REQUIRE(SignatureHashSchnorr(slhdsa_message, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL, SLHDSA_KEY_VERSION));
    BOOST_CHECK(fndsa::Verify(message, sig, pubkey.Bytes()));
    BOOST_CHECK(!fndsa::Verify(slhdsa_message, sig, pubkey.Bytes()));
}

BOOST_AUTO_TEST_SUITE_END()
