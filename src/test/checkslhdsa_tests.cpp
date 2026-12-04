// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <crypto/slhdsa.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/signingprovider.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;

//! Consensus flags of a block in which the post-quantum rules are active.
const script_verify_flags PQ_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_SLHDSA};
//! The same without the SLH-DSA rules: OP_CHECKSLHDSA is OP_SUCCESS127.
const script_verify_flags P2MR_ONLY_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};
//! Consensus flags of a block in which the post-quantum rules are not active.
const script_verify_flags PRE_PQ_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};

struct SpendResult {
    bool ok;
    ScriptError err;
};

struct SLHDSAKey {
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk;

    explicit SLHDSAKey(uint8_t seed)
    {
        const std::array<uint8_t, slhdsa::N> sk_seed{seed, 1}, sk_prf{seed, 2}, pk_seed{seed, 3};
        slhdsa::KeyGenInternal(sk_seed, sk_prf, pk_seed, sk, pk);
    }

    valtype PubKey() const { return {pk.begin(), pk.end()}; }
};

const SLHDSAKey& Key()
{
    static const SLHDSAKey key{1};
    return key;
}

valtype ToBytes(const CScript& script) { return {script.begin(), script.end()}; }

CScript operator+(const CScript& a, const CScript& b)
{
    CScript result{a};
    result.insert(result.end(), b.begin(), b.end());
    return result;
}

//! `<pubkey> OP_CHECKSLHDSA`
valtype CheckSLHDSAScript(const valtype& pubkey) { return ToBytes(CScript() << pubkey << OP_CHECKSLHDSA); }

SpendResult Verify(const CMutableTransaction& tx, const CTxOut& prevout, script_verify_flags flags, const BaseSignatureChecker* checker = nullptr)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{prevout}, /*force=*/true);
    const MutableTransactionSignatureChecker tx_checker{&tx, 0, prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    ScriptError err;
    const bool ok{VerifyScript(tx.vin[0].scriptSig, prevout.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker ? *checker : tx_checker, &err)};
    return {ok, err};
}

//! A transaction with one input, which spends a P2MR output through a leaf at depth one.
struct P2MRSpend {
    valtype script;
    uint256 sibling{uint256::ONE};
    uint256 leaf_hash;
    CTxOut prevout;
    CMutableTransaction tx;

    explicit P2MRSpend(const valtype& script_in) : script{script_in}, leaf_hash{ComputeTapleafHash(0xc0, script)}
    {
        const uint256 merkle_root{ComputeTapbranchHash(leaf_hash, sibling)};
        prevout = CTxOut{CAmount{100'000}, CScript() << OP_2 << ToByteVector(merkle_root)};
        tx.version = 2;
        tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 3);
        tx.vout.emplace_back(CAmount{99'000}, CScript() << OP_TRUE);
    }

    valtype Control() const
    {
        valtype control{0xc1};
        control.insert(control.end(), sibling.begin(), sibling.end());
        return control;
    }

    uint256 SigHash(uint8_t hash_type, uint8_t key_version) const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{prevout}, /*force=*/true);
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_tapleaf_hash = leaf_hash;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = 0xffffffff;
        execdata.m_codeseparator_pos_init = true;
        uint256 sighash;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, hash_type, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::ASSERT_FAIL, key_version));
        return sighash;
    }

    //! An SLH-DSA signature for the input, followed by the hash type unless that is SIGHASH_DEFAULT.
    valtype Sign(const SLHDSAKey& key, uint8_t hash_type = SIGHASH_DEFAULT, uint8_t key_version = SLHDSA_KEY_VERSION) const
    {
        std::array<uint8_t, slhdsa::SIGNATURE_SIZE> signature;
        BOOST_REQUIRE(slhdsa::Sign(SigHash(hash_type, key_version), key.sk, /*ctx=*/{}, /*addrnd=*/{}, signature));
        valtype sig{signature.begin(), signature.end()};
        if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
        return sig;
    }

    //! Verify the input with the given initial stack.
    SpendResult Spend(std::vector<valtype> stack, script_verify_flags flags, const BaseSignatureChecker* checker = nullptr)
    {
        stack.push_back(script);
        stack.push_back(Control());
        tx.vin[0].scriptWitness.stack = std::move(stack);
        return Verify(tx, prevout, flags, checker);
    }

    //! Check that a spend is invalid with the SLH-DSA rules, and valid without them (soft fork).
    void CheckInvalid(const std::vector<valtype>& stack, ScriptError expected, const std::string& what)
    {
        const auto with{Spend(stack, PQ_FLAGS)};
        BOOST_CHECK_MESSAGE(!with.ok && with.err == expected, what << ": " << ScriptErrorString(with.err));
        BOOST_CHECK_MESSAGE(Spend(stack, P2MR_ONLY_FLAGS).ok, what);
        BOOST_CHECK_MESSAGE(Spend(stack, PRE_PQ_FLAGS).ok, what);
    }

    //! Check that a spend is valid with the SLH-DSA rules, and therefore without them.
    void CheckValid(const std::vector<valtype>& stack, const std::string& what)
    {
        const auto with{Spend(stack, PQ_FLAGS)};
        BOOST_CHECK_MESSAGE(with.ok, what << ": " << ScriptErrorString(with.err));
        BOOST_CHECK_MESSAGE(Spend(stack, P2MR_ONLY_FLAGS).ok, what);
        BOOST_CHECK_MESSAGE(Spend(stack, PRE_PQ_FLAGS).ok, what);
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(checkslhdsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(valid_signatures)
{
    BOOST_CHECK_EQUAL(OP_CHECKSLHDSA, 0x7f);
    BOOST_CHECK_EQUAL(SLHDSA_SIGNATURE_SIZE, slhdsa::SIGNATURE_SIZE);
    BOOST_CHECK_EQUAL(SLHDSA_PUBKEY_SIZE, slhdsa::PUBLIC_KEY_SIZE);

    P2MRSpend spend{CheckSLHDSAScript(Key().PubKey())};
    spend.CheckValid({spend.Sign(Key())}, "SIGHASH_DEFAULT");
    for (const int hash_type : std::vector<int>{SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}) {
        const valtype sig{spend.Sign(Key(), hash_type)};
        BOOST_CHECK_EQUAL(sig.size(), slhdsa::SIGNATURE_SIZE + 1);
        spend.CheckValid({sig}, "hash type " + std::to_string(hash_type));
    }

    // The signature commits to the transaction.
    const valtype sig{spend.Sign(Key())};
    spend.tx.vout[0].nValue -= 1;
    spend.CheckInvalid({sig}, SCRIPT_ERR_SLHDSA_SIG, "signature for another transaction");
    // With SIGHASH_NONE it does not commit to the outputs.
    const valtype sig_none{spend.Sign(Key(), SIGHASH_NONE)};
    spend.tx.vout[0].nValue -= 1;
    spend.CheckValid({sig_none}, "SIGHASH_NONE, other output");
}

BOOST_AUTO_TEST_CASE(invalid_signatures)
{
    P2MRSpend spend{CheckSLHDSAScript(Key().PubKey())};
    const valtype sig{spend.Sign(Key())};
    spend.CheckValid({sig}, "valid");

    // One changed bit in each part of the signature: R, the FORS signature, the hypertree signature.
    for (const size_t pos : {size_t{0}, size_t{15}, size_t{16}, size_t{2927}, size_t{2928}, slhdsa::SIGNATURE_SIZE - 1}) {
        valtype bad{sig};
        bad[pos] ^= 0x01;
        spend.CheckInvalid({bad}, SCRIPT_ERR_SLHDSA_SIG, "bit flipped at " + std::to_string(pos));
    }

    spend.CheckInvalid({spend.Sign(SLHDSAKey{2})}, SCRIPT_ERR_SLHDSA_SIG, "signature by another key");
    spend.CheckInvalid({valtype(slhdsa::SIGNATURE_SIZE, 0)}, SCRIPT_ERR_SLHDSA_SIG, "zero signature");

    // The message of a BIP 342 signature (key version 0) is not the message of OP_CHECKSLHDSA.
    spend.CheckInvalid({spend.Sign(Key(), SIGHASH_DEFAULT, /*key_version=*/0)}, SCRIPT_ERR_SLHDSA_SIG, "key version 0");
    spend.CheckInvalid({spend.Sign(Key(), SIGHASH_DEFAULT, /*key_version=*/1)}, SCRIPT_ERR_SLHDSA_SIG, "key version 1");

    // Hash types.
    valtype explicit_default{sig};
    explicit_default.push_back(SIGHASH_DEFAULT);
    spend.CheckInvalid({explicit_default}, SCRIPT_ERR_SLHDSA_SIG_HASHTYPE, "explicit SIGHASH_DEFAULT");
    for (const uint8_t hash_type : {0x04, 0x80, 0x84, 0xff}) {
        valtype bad{sig};
        bad.push_back(hash_type);
        spend.CheckInvalid({bad}, SCRIPT_ERR_SLHDSA_SIG_HASHTYPE, "hash type " + std::to_string(hash_type));
    }
    // SIGHASH_SINGLE without a corresponding output.
    {
        P2MRSpend no_output{CheckSLHDSAScript(Key().PubKey())};
        no_output.tx.vout.clear();
        valtype bad(slhdsa::SIGNATURE_SIZE, 1);
        bad.push_back(SIGHASH_SINGLE);
        no_output.CheckInvalid({bad}, SCRIPT_ERR_SLHDSA_SIG_HASHTYPE, "SIGHASH_SINGLE without output");
    }

    // Signatures of other sizes, up to the stack element limit.
    for (const size_t size : {1, 64, 65, 520}) {
        spend.CheckInvalid({valtype(size, 1)}, SCRIPT_ERR_SLHDSA_SIG_SIZE, "size " + std::to_string(size));
    }

    // An empty signature is a failed check that does not end the script.
    spend.CheckInvalid({valtype{}}, SCRIPT_ERR_EVAL_FALSE, "empty signature");
    P2MRSpend negated{ToBytes(CScript() << Key().PubKey() << OP_CHECKSLHDSA << OP_NOT)};
    negated.CheckValid({valtype{}}, "empty signature, negated");
    negated.CheckInvalid({negated.Sign(Key())}, SCRIPT_ERR_EVAL_FALSE, "valid signature, negated");
    valtype bad{negated.Sign(Key())};
    bad[100] ^= 1;
    negated.CheckInvalid({bad}, SCRIPT_ERR_SLHDSA_SIG, "invalid signature, negated");

    // No signature at all.
    spend.CheckInvalid({}, SCRIPT_ERR_INVALID_STACK_OPERATION, "missing signature");
}

BOOST_AUTO_TEST_CASE(public_key_types)
{
    const SpendResult discouraged{false, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE};

    // An empty public key is always invalid.
    P2MRSpend empty{ToBytes(CScript() << OP_0 << OP_CHECKSLHDSA)};
    empty.CheckInvalid({valtype{1}}, SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY, "empty public key");
    empty.CheckInvalid({valtype{}}, SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY, "empty public key and signature");

    // Public keys of other sizes are of types that are not defined yet: any signature that is not empty passes.
    for (const size_t size : {1, 31, 33, 48, 64}) {
        P2MRSpend unknown{CheckSLHDSAScript(valtype(size, 2))};
        unknown.CheckValid({valtype{1}}, "public key size " + std::to_string(size));
        unknown.CheckValid({valtype(slhdsa::SIGNATURE_SIZE, 1)}, "public key size " + std::to_string(size));
        unknown.CheckInvalid({valtype{}}, SCRIPT_ERR_EVAL_FALSE, "empty signature");
        const auto policy{unknown.Spend({valtype{1}}, PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE)};
        BOOST_CHECK(policy.ok == discouraged.ok && policy.err == discouraged.err);
    }
}

BOOST_AUTO_TEST_CASE(hybrid_leaf)
{
    // A leaf that requires a Schnorr signature and an SLH-DSA signature.
    const CKey schnorr_key{GenerateRandomKey()};
    const XOnlyPubKey schnorr_pubkey{schnorr_key.GetPubKey()};
    P2MRSpend spend{ToBytes(CScript() << ToByteVector(schnorr_pubkey) << OP_CHECKSIGVERIFY << Key().PubKey() << OP_CHECKSLHDSA)};

    valtype schnorr_sig(64);
    BOOST_REQUIRE(schnorr_key.SignSchnorr(spend.SigHash(SIGHASH_DEFAULT, /*key_version=*/0), schnorr_sig, /*merkle_root=*/nullptr, /*aux=*/uint256::ZERO));
    const valtype slhdsa_sig{spend.Sign(Key())};

    spend.CheckValid({slhdsa_sig, schnorr_sig}, "both signatures");

    valtype bad_schnorr{schnorr_sig};
    bad_schnorr[0] ^= 1;
    spend.CheckInvalid({slhdsa_sig, bad_schnorr}, SCRIPT_ERR_SCHNORR_SIG, "invalid Schnorr signature");
    valtype bad_slhdsa{slhdsa_sig};
    bad_slhdsa[0] ^= 1;
    spend.CheckInvalid({bad_slhdsa, schnorr_sig}, SCRIPT_ERR_SLHDSA_SIG, "invalid SLH-DSA signature");
    spend.CheckInvalid({valtype{}, schnorr_sig}, SCRIPT_ERR_EVAL_FALSE, "no SLH-DSA signature");
    spend.CheckInvalid({slhdsa_sig, valtype{}}, SCRIPT_ERR_CHECKSIGVERIFY, "no Schnorr signature");

    // An SLH-DSA signature is not accepted by OP_CHECKSIG, and a Schnorr signature not by OP_CHECKSLHDSA.
    spend.CheckInvalid({schnorr_sig, slhdsa_sig}, SCRIPT_ERR_SCHNORR_SIG_SIZE, "signatures swapped");
}

BOOST_AUTO_TEST_CASE(only_defined_in_p2mr)
{
    const valtype script{CheckSLHDSAScript(Key().PubKey())};
    const valtype garbage(slhdsa::SIGNATURE_SIZE, 3);

    // In a Taproot leaf the opcode stays OP_SUCCESS127, whatever the flags.
    {
        TaprootBuilder builder;
        builder.Add(0, script, 0xc0);
        builder.Finalize(XOnlyPubKey::NUMS_H);
        const CTxOut prevout{CAmount{100'000}, GetScriptForDestination(builder.GetOutput())};
        const auto spend_data{builder.GetSpendData()};
        const valtype control{*spend_data.scripts.at({script, 0xc0}).begin()};
        CMutableTransaction tx;
        tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 3);
        tx.vout.emplace_back(CAmount{99'000}, CScript() << OP_TRUE);
        for (const auto& stack : std::vector<std::vector<valtype>>{{}, {valtype{}}, {garbage}, {valtype(5000, 1), valtype(600, 2)}}) {
            tx.vin[0].scriptWitness.stack = stack;
            tx.vin[0].scriptWitness.stack.push_back(script);
            tx.vin[0].scriptWitness.stack.push_back(control);
            for (const auto& flags : {PRE_PQ_FLAGS, P2MR_ONLY_FLAGS, PQ_FLAGS}) {
                BOOST_CHECK(Verify(tx, prevout, flags).ok);
                const auto policy{Verify(tx, prevout, flags | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS)};
                BOOST_CHECK(!policy.ok && policy.err == SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
            }
        }
    }

    // In a P2WSH script it stays the disabled OP_SUBSTR, executed or not.
    for (const valtype& witness_script : {script, ToBytes(CScript() << OP_1 << OP_0 << OP_IF << OP_CHECKSLHDSA << OP_ENDIF)}) {
        const CTxOut prevout{CAmount{100'000}, GetScriptForDestination(WitnessV0ScriptHash(CScript{witness_script.begin(), witness_script.end()}))};
        CMutableTransaction tx;
        tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 3);
        tx.vout.emplace_back(CAmount{99'000}, CScript() << OP_TRUE);
        tx.vin[0].scriptWitness.stack = {witness_script};
        for (const auto& flags : {PRE_PQ_FLAGS, P2MR_ONLY_FLAGS, PQ_FLAGS}) {
            const auto res{Verify(tx, prevout, flags)};
            BOOST_CHECK(!res.ok && res.err == SCRIPT_ERR_DISABLED_OPCODE);
        }
    }

    // The same in a script that is not in a witness.
    {
        const CTxOut prevout{CAmount{100'000}, CScript() << OP_1 << OP_0 << OP_IF << OP_CHECKSLHDSA << OP_ENDIF};
        CMutableTransaction tx;
        tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 3);
        tx.vout.emplace_back(CAmount{99'000}, CScript() << OP_TRUE);
        for (const auto& flags : {PRE_PQ_FLAGS, P2MR_ONLY_FLAGS, PQ_FLAGS}) {
            const auto res{Verify(tx, prevout, flags)};
            BOOST_CHECK(!res.ok && res.err == SCRIPT_ERR_DISABLED_OPCODE);
        }
    }

    // In a P2MR leaf that is not executed in the end (unknown leaf version), nothing changes either.
    {
        const uint256 sibling{uint256::ONE};
        const CTxOut prevout{CAmount{100'000}, CScript() << OP_2 << ToByteVector(ComputeTapbranchHash(ComputeTapleafHash(0xc2, script), sibling))};
        valtype control{0xc3};
        control.insert(control.end(), sibling.begin(), sibling.end());
        CMutableTransaction tx;
        tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 3);
        tx.vout.emplace_back(CAmount{99'000}, CScript() << OP_TRUE);
        tx.vin[0].scriptWitness.stack = {garbage, script, control};
        for (const auto& flags : {PRE_PQ_FLAGS, P2MR_ONLY_FLAGS, PQ_FLAGS}) BOOST_CHECK(Verify(tx, prevout, flags).ok);
    }
}

BOOST_AUTO_TEST_CASE(large_stack_elements)
{
    const valtype pubkey{Key().PubKey()};
    const valtype large(slhdsa::SIGNATURE_SIZE, 1);

    // A leaf without OP_CHECKSLHDSA keeps the limit of 520 bytes for every stack element.
    {
        P2MRSpend spend{ToBytes(CScript() << OP_DROP << OP_1)};
        for (const auto& flags : {P2MR_ONLY_FLAGS, PQ_FLAGS}) {
            BOOST_CHECK(spend.Spend({valtype(520, 1)}, flags).ok);
            for (const size_t size : {size_t{521}, slhdsa::SIGNATURE_SIZE, slhdsa::SIGNATURE_SIZE + 1}) {
                const auto res{spend.Spend({valtype(size, 1)}, flags)};
                BOOST_CHECK(!res.ok && res.err == SCRIPT_ERR_PUSH_SIZE);
            }
        }
    }

    // A leaf with OP_CHECKSLHDSA, executed or not, accepts elements of exactly the two signature sizes.
    {
        P2MRSpend spend{ToBytes(CScript() << OP_DROP << OP_0 << OP_IF << OP_CHECKSLHDSA << OP_ENDIF << OP_1)};
        spend.CheckValid({valtype(520, 1)}, "520 bytes");
        spend.CheckValid({large}, "signature size");
        spend.CheckValid({valtype(slhdsa::SIGNATURE_SIZE + 1, 1)}, "signature size with hash type");
        for (const size_t size : {size_t{521}, slhdsa::SIGNATURE_SIZE - 1, slhdsa::SIGNATURE_SIZE + 2, size_t{10'000}, size_t{100'000}}) {
            spend.CheckInvalid({valtype(size, 1)}, SCRIPT_ERR_PUSH_SIZE, "size " + std::to_string(size));
        }
    }

    // The opcode byte inside pushed data does not count.
    {
        P2MRSpend spend{ToBytes(CScript() << OP_DROP << valtype{OP_CHECKSLHDSA, OP_CHECKSLHDSA} << OP_DROP << OP_1)};
        const auto res{spend.Spend({large}, PQ_FLAGS)};
        BOOST_CHECK(!res.ok && res.err == SCRIPT_ERR_PUSH_SIZE);
        BOOST_CHECK(spend.Spend({valtype(520, 1)}, PQ_FLAGS).ok);
    }

    // A large element cannot be copied or hashed. `tail` marks the leaf as one with OP_CHECKSLHDSA.
    const CScript tail{CScript() << OP_0 << OP_IF << OP_CHECKSLHDSA << OP_ENDIF};
    const auto leaf = [&](const CScript& body) { return ToBytes(body + tail + (CScript() << OP_1)); };
    struct Case {
        std::string name;
        CScript copy;    //!< applied to a stack of two elements, the large one on top or as required
        CScript cleanup; //!< removes what is left when the elements are small
        std::vector<valtype> stack;
    };
    const valtype small{1};
    const std::vector<Case> copies{
        {"OP_DUP", CScript() << OP_DUP, CScript() << OP_2DROP, {large}},
        {"OP_2DUP", CScript() << OP_2DUP, CScript() << OP_2DROP << OP_2DROP, {large, small}},
        {"OP_2DUP", CScript() << OP_2DUP, CScript() << OP_2DROP << OP_2DROP, {small, large}},
        {"OP_3DUP", CScript() << OP_3DUP, CScript() << OP_2DROP << OP_2DROP << OP_2DROP, {large, small, small}},
        {"OP_3DUP", CScript() << OP_3DUP, CScript() << OP_2DROP << OP_2DROP << OP_2DROP, {small, large, small}},
        {"OP_3DUP", CScript() << OP_3DUP, CScript() << OP_2DROP << OP_2DROP << OP_2DROP, {small, small, large}},
        {"OP_OVER", CScript() << OP_OVER, CScript() << OP_2DROP << OP_DROP, {large, small}},
        {"OP_2OVER", CScript() << OP_2OVER, CScript() << OP_2DROP << OP_2DROP << OP_2DROP, {large, small, small, small}},
        {"OP_2OVER", CScript() << OP_2OVER, CScript() << OP_2DROP << OP_2DROP << OP_2DROP, {small, large, small, small}},
        {"OP_PICK", CScript() << OP_1 << OP_PICK, CScript() << OP_2DROP << OP_DROP, {large, small}},
        {"OP_TUCK", CScript() << OP_TUCK, CScript() << OP_2DROP << OP_DROP, {small, large}},
        {"OP_IFDUP", CScript() << OP_IFDUP, CScript() << OP_2DROP, {large}},
        {"OP_RIPEMD160", CScript() << OP_RIPEMD160, CScript() << OP_DROP, {large}},
        {"OP_SHA1", CScript() << OP_SHA1, CScript() << OP_DROP, {large}},
        {"OP_SHA256", CScript() << OP_SHA256, CScript() << OP_DROP, {large}},
        {"OP_HASH160", CScript() << OP_HASH160, CScript() << OP_DROP, {large}},
        {"OP_HASH256", CScript() << OP_HASH256, CScript() << OP_DROP, {large}},
    };
    for (const auto& test : copies) {
        P2MRSpend spend{leaf(test.copy + test.cleanup)};
        spend.CheckInvalid(test.stack, SCRIPT_ERR_PUSH_SIZE, test.name);
        // The same script is valid when no element is large.
        std::vector<valtype> small_stack(test.stack.size(), small);
        spend.CheckValid(small_stack, test.name + " with small elements");
        // And a large element that is not the one copied does not matter.
        if (test.name == "OP_OVER" || test.name == "OP_PICK") {
            spend.CheckValid({small, large}, test.name + " copying the small element");
        }
    }

    // Moving, measuring, comparing and dropping a large element is allowed.
    const std::vector<std::pair<std::string, CScript>> moves{
        {"OP_SWAP", CScript() << OP_SWAP << OP_2DROP},
        {"OP_ROT", CScript() << OP_0 << OP_ROT << OP_ROT << OP_2DROP << OP_DROP},
        {"OP_ROLL", CScript() << OP_1 << OP_ROLL << OP_2DROP},
        {"OP_NIP", CScript() << OP_NIP << OP_DROP},
        {"OP_TOALTSTACK", CScript() << OP_TOALTSTACK << OP_TOALTSTACK << OP_FROMALTSTACK << OP_FROMALTSTACK << OP_2DROP},
        {"OP_SIZE", CScript() << OP_SIZE << static_cast<int64_t>(slhdsa::SIGNATURE_SIZE) << OP_EQUALVERIFY << OP_2DROP},
        {"OP_EQUAL", CScript() << OP_EQUAL << OP_VERIFY},
        {"OP_DEPTH", CScript() << OP_DEPTH << OP_2 << OP_EQUALVERIFY << OP_2DROP},
    };
    for (const auto& [name, body] : moves) {
        P2MRSpend spend{leaf(body)};
        spend.CheckValid({large, large}, name);
    }
}

BOOST_AUTO_TEST_CASE(validation_weight)
{
    // Every check with a signature that is not empty costs the size of the signature, and at least 50.
    const valtype script{CheckSLHDSAScript(valtype(33, 2))}; // public key of an unknown type: no verification
    const CScript cscript{script.begin(), script.end()};
    const auto run = [&](size_t sig_size, int64_t budget) {
        ScriptExecutionData execdata;
        execdata.m_slhdsa_active = true;
        execdata.m_validation_weight_left_init = true;
        execdata.m_validation_weight_left = budget;
        std::vector<valtype> stack{valtype(sig_size, 1)};
        ScriptError err;
        const bool ok{EvalScript(stack, cscript, PQ_FLAGS, BaseSignatureChecker{}, SigVersion::TAPSCRIPT, execdata, &err)};
        return std::tuple{ok, err, execdata.m_validation_weight_left};
    };
    for (const auto& [sig_size, cost] : std::vector<std::pair<size_t, int64_t>>{{1, 50}, {49, 50}, {50, 50}, {51, 51}, {520, 520}, {slhdsa::SIGNATURE_SIZE, 7856}, {slhdsa::SIGNATURE_SIZE + 1, 7857}}) {
        auto [ok, err, left]{run(sig_size, cost)};
        BOOST_CHECK_MESSAGE(ok && left == 0, sig_size);
        std::tie(ok, err, left) = run(sig_size, cost - 1);
        BOOST_CHECK_MESSAGE(!ok && err == SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT, sig_size);
    }
    // An empty signature costs nothing.
    auto [ok, err, left]{run(0, 0)};
    BOOST_CHECK(ok && left == 0);

    // Without the SLH-DSA rules the opcode is not available to EvalScript at all.
    ScriptExecutionData execdata;
    execdata.m_validation_weight_left_init = true;
    execdata.m_validation_weight_left = 10'000;
    std::vector<valtype> stack{valtype{1}};
    BOOST_CHECK(!EvalScript(stack, cscript, PQ_FLAGS, BaseSignatureChecker{}, SigVersion::TAPSCRIPT, execdata, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISABLED_OPCODE);

    // In a spend, the budget is the size of the witness plus 50, as for any other leaf: a script with
    // more checks than its witness pays for fails.
    for (const int checks : {1, 2, 3, 10}) {
        CScript many;
        for (int i{0}; i < checks; ++i) many << valtype(33, 2) << OP_CHECKSLHDSA << OP_VERIFY;
        many << OP_1;
        P2MRSpend spend{ToBytes(many)};
        const std::vector<valtype> stack(checks, valtype{1});
        std::vector<valtype> witness{stack};
        witness.push_back(spend.script);
        witness.push_back(spend.Control());
        const int64_t budget{static_cast<int64_t>(::GetSerializeSize(witness)) + 50};
        if (50 * checks <= budget) {
            spend.CheckValid(stack, std::to_string(checks) + " checks");
        } else {
            spend.CheckInvalid(stack, SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT, std::to_string(checks) + " checks");
        }
    }
}

BOOST_AUTO_TEST_CASE(signature_cache)
{
    P2MRSpend spend{CheckSLHDSAScript(Key().PubKey())};
    const valtype sig{spend.Sign(Key())};
    const uint256 sighash{spend.SigHash(SIGHASH_DEFAULT, SLHDSA_KEY_VERSION)};

    SignatureCache cache{1 << 20};
    uint256 entry;
    cache.ComputeEntrySLHDSA(entry, sighash, sig, Key().pk);
    // The entry differs from the one of a Schnorr signature over the same data.
    uint256 schnorr_entry;
    cache.ComputeEntrySchnorr(schnorr_entry, sighash, sig, XOnlyPubKey{Key().pk});
    BOOST_CHECK(entry != schnorr_entry);

    const CTransaction tx{spend.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spend.prevout}, /*force=*/true);
    const auto verify = [&](const valtype& signature, bool store) {
        spend.tx.vin[0].scriptWitness.stack = {signature, spend.script, spend.Control()};
        const CTransaction signed_tx{spend.tx};
        const CachingTransactionSignatureChecker checker{&signed_tx, 0, spend.prevout.nValue, store, cache, txdata};
        return VerifyScript(signed_tx.vin[0].scriptSig, spend.prevout.scriptPubKey, &signed_tx.vin[0].scriptWitness, PQ_FLAGS, checker);
    };

    // Not stored unless asked to.
    BOOST_CHECK(verify(sig, /*store=*/false));
    BOOST_CHECK(!cache.Get(entry, /*erase=*/false));
    BOOST_CHECK(verify(sig, /*store=*/true));
    BOOST_CHECK(cache.Get(entry, /*erase=*/false));
    BOOST_CHECK(verify(sig, /*store=*/true));

    // An invalid signature is not stored, and the stored one does not make it valid.
    valtype bad{sig};
    bad[5000] ^= 1;
    BOOST_CHECK(!verify(bad, /*store=*/true));
    uint256 bad_entry;
    cache.ComputeEntrySLHDSA(bad_entry, sighash, bad, Key().pk);
    BOOST_CHECK(!cache.Get(bad_entry, /*erase=*/false));

    // The valid signature still verifies, from the cache or not.
    BOOST_CHECK(verify(sig, /*store=*/false));
}

BOOST_AUTO_TEST_CASE(witness_standardness)
{
    // A signature is a standard stack element of a P2MR leaf; other elements keep the limit of 80 bytes.
    P2MRSpend spend{CheckSLHDSAScript(Key().PubKey())};
    CCoinsViewCache coins{&CoinsViewEmpty::Get()};
    coins.AddCoin(spend.tx.vin[0].prevout, Coin{spend.prevout, 1, false}, /*possible_overwrite=*/false);
    const auto standard = [&](const valtype& element) {
        spend.tx.vin[0].scriptWitness.stack = {element, spend.script, spend.Control()};
        return IsWitnessStandard(CTransaction{spend.tx}, coins);
    };
    BOOST_CHECK(standard(valtype(80, 1)));
    BOOST_CHECK(!standard(valtype(81, 1)));
    BOOST_CHECK(!standard(valtype(slhdsa::SIGNATURE_SIZE - 1, 1)));
    BOOST_CHECK(standard(valtype(slhdsa::SIGNATURE_SIZE, 1)));
    BOOST_CHECK(standard(valtype(slhdsa::SIGNATURE_SIZE + 1, 1)));
    BOOST_CHECK(!standard(valtype(slhdsa::SIGNATURE_SIZE + 2, 1)));
}

BOOST_AUTO_TEST_SUITE_END()
