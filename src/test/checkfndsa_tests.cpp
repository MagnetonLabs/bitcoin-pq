// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/fndsa_512_script.json.h>

#include <chainparams.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/params.h>
#include <crypto/fndsa.h>
#include <hash.h>
#include <kernel/chainparams.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/signingprovider.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;

//! Consensus flags of a block in which the post-quantum rules and the Falcon-512 rules are active.
const script_verify_flags FNDSA_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_SLHDSA | SCRIPT_VERIFY_FNDSA};
//! The same without the Falcon-512 rules: OP_CHECKFNDSA is OP_SUCCESS131.
const script_verify_flags PQ_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_SLHDSA};
//! Consensus flags of a block in which no post-quantum rule is active.
const script_verify_flags PRE_PQ_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};

struct SpendResult {
    bool ok;
    ScriptError err;
};

/** A signature made by the test framework's Python signer for a spend of P2MRSpend (there is no
 *  C++ signer), with the leaf script and the signature hash it was made for. */
struct Vector {
    valtype script;
    uint8_t hash_type;
    uint8_t key_version;
    uint256 sighash;
    valtype sig;
};

const std::map<std::string, Vector>& Vectors()
{
    static const std::map<std::string, Vector> vectors{[] {
        UniValue doc;
        Assert(doc.read(json_tests::fndsa_512_script));
        std::map<std::string, Vector> ret;
        for (const UniValue& v : doc["vectors"].getValues()) {
            const valtype sighash{ParseHex(v["sighash"].get_str())};
            ret.emplace(v["name"].get_str(), Vector{ParseHex(v["script"].get_str()), static_cast<uint8_t>(v["hash_type"].getInt<int>()),
                                                    static_cast<uint8_t>(v["key_version"].getInt<int>()), uint256{std::span{sighash}}, ParseHex(v["sig"].get_str())});
        }
        return ret;
    }()};
    return vectors;
}

valtype PubKey()
{
    UniValue doc;
    Assert(doc.read(json_tests::fndsa_512_script));
    return ParseHex(doc["public_key"].get_str());
}

valtype ToBytes(const CScript& script) { return {script.begin(), script.end()}; }

CScript operator+(const CScript& a, const CScript& b)
{
    CScript result{a};
    result.insert(result.end(), b.begin(), b.end());
    return result;
}

//! `<pubkey> OP_CHECKFNDSA`
valtype CheckFNDSAScript(const valtype& pubkey) { return ToBytes(CScript() << pubkey << OP_CHECKFNDSA); }

SpendResult Verify(const CMutableTransaction& tx, const CTxOut& prevout, script_verify_flags flags)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{prevout}, /*force=*/true);
    const MutableTransactionSignatureChecker checker{&tx, 0, prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    ScriptError err;
    const bool ok{VerifyScript(tx.vin[0].scriptSig, prevout.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err)};
    return {ok, err};
}

//! A transaction with one input, which spends a P2MR output through a leaf at depth one. The
//! transaction is the one write_script_vectors() in test/functional/test_framework/fndsa.py signs.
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

    //! The pre-made signature `name`, after checking that it was made for this leaf and this transaction.
    valtype Sig(const std::string& name) const
    {
        const Vector& v{Vectors().at(name)};
        BOOST_REQUIRE_MESSAGE(v.script == script, name << ": other leaf");
        BOOST_REQUIRE_MESSAGE(v.sighash == SigHash(v.hash_type, v.key_version), name << ": other transaction");
        return v.sig;
    }

    SpendResult Spend(std::vector<valtype> stack, script_verify_flags flags)
    {
        stack.push_back(script);
        stack.push_back(Control());
        tx.vin[0].scriptWitness.stack = std::move(stack);
        return Verify(tx, prevout, flags);
    }

    //! Check that a spend is invalid with the Falcon-512 rules, and valid without them (soft fork).
    void CheckInvalid(const std::vector<valtype>& stack, ScriptError expected, const std::string& what)
    {
        const auto with{Spend(stack, FNDSA_FLAGS)};
        BOOST_CHECK_MESSAGE(!with.ok && with.err == expected, what << ": " << ScriptErrorString(with.err));
        BOOST_CHECK_MESSAGE(Spend(stack, PQ_FLAGS).ok, what);
        BOOST_CHECK_MESSAGE(Spend(stack, PRE_PQ_FLAGS).ok, what);
    }

    //! Check that a spend is valid with the Falcon-512 rules, and therefore without them.
    void CheckValid(const std::vector<valtype>& stack, const std::string& what)
    {
        const auto with{Spend(stack, FNDSA_FLAGS)};
        BOOST_CHECK_MESSAGE(with.ok, what << ": " << ScriptErrorString(with.err));
        BOOST_CHECK_MESSAGE(Spend(stack, PQ_FLAGS).ok, what);
        BOOST_CHECK_MESSAGE(Spend(stack, PRE_PQ_FLAGS).ok, what);
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(checkfndsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(constants)
{
    BOOST_CHECK_EQUAL(OP_CHECKFNDSA, 0x83);
    BOOST_CHECK(IsOpSuccess(OP_CHECKFNDSA));
    BOOST_CHECK_EQUAL(FNDSA_PUBKEY_SIZE, 897U);
    BOOST_CHECK_EQUAL(FNDSA_SIGNATURE_SIZE, 666U);
    BOOST_CHECK_EQUAL(FNDSA_KEY_VERSION, 5);
    // 0 is BIP 342, 1 is left to BIP 118, 2 is OP_CHECKSLHDSA; 3 and 4 are taken on the sibling branches.
    BOOST_CHECK(FNDSA_KEY_VERSION != SLHDSA_KEY_VERSION);
    BOOST_CHECK_EQUAL(PubKey().size(), fndsa::PUBLIC_KEY_SIZE);
    // The leaf is a 3-byte push opcode (OP_PUSHDATA2 and the length), the key, and the opcode.
    BOOST_CHECK_EQUAL(CheckFNDSAScript(PubKey()).size(), 3 + 897 + 1U);
}

BOOST_AUTO_TEST_CASE(valid_signatures)
{
    P2MRSpend spend{CheckFNDSAScript(PubKey())};
    spend.CheckValid({spend.Sig("default")}, "SIGHASH_DEFAULT");
    for (const int hash_type : {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}) { // ALL, NONE, SINGLE, each with ANYONECANPAY
        const valtype sig{spend.Sig("hash_type_" + util::ToString(hash_type))};
        BOOST_CHECK_EQUAL(sig.size(), fndsa::SIGNATURE_SIZE + 1);
        BOOST_CHECK_EQUAL(sig.back(), hash_type);
        spend.CheckValid({sig}, "hash type " + util::ToString(hash_type));
    }
    // The signature commits to the transaction.
    const valtype sig{spend.Sig("default")};
    spend.tx.vout[0].nValue -= 1;
    spend.CheckInvalid({sig}, SCRIPT_ERR_FNDSA_SIG, "signature for another transaction");
}

BOOST_AUTO_TEST_CASE(invalid_signatures)
{
    P2MRSpend spend{CheckFNDSAScript(PubKey())};
    const valtype sig{spend.Sig("default")};
    spend.CheckValid({sig}, "valid");

    // One changed bit in the header, the nonce, the compressed s2 and the padding.
    for (const size_t pos : {size_t{0}, size_t{1}, size_t{40}, size_t{41}, size_t{300}, size_t{600}, fndsa::SIGNATURE_SIZE - 1}) {
        valtype bad{sig};
        bad[pos] ^= 0x01;
        spend.CheckInvalid({bad}, SCRIPT_ERR_FNDSA_SIG, "bit flipped at " + util::ToString(pos));
    }
    spend.CheckInvalid({spend.Sig("other_key")}, SCRIPT_ERR_FNDSA_SIG, "signature by another key");
    spend.CheckInvalid({valtype(fndsa::SIGNATURE_SIZE, 0)}, SCRIPT_ERR_FNDSA_SIG, "zero signature");
    {
        valtype unpadded_header{sig};
        unpadded_header[0] = 0x29;
        spend.CheckInvalid({unpadded_header}, SCRIPT_ERR_FNDSA_SIG, "NIST API header 0x29");
    }

    // The messages of BIP 342 (key version 0) and of the other signature opcodes are not the message
    // of OP_CHECKFNDSA.
    for (const uint8_t key_version : {uint8_t{0}, uint8_t{1}, SLHDSA_KEY_VERSION, uint8_t{3}, uint8_t{4}}) {
        spend.CheckInvalid({spend.Sig("key_version_" + util::ToString(int{key_version}))}, SCRIPT_ERR_FNDSA_SIG, "key version " + util::ToString(int{key_version}));
    }

    // Hash types.
    valtype explicit_default{sig};
    explicit_default.push_back(SIGHASH_DEFAULT);
    spend.CheckInvalid({explicit_default}, SCRIPT_ERR_FNDSA_SIG_HASHTYPE, "explicit SIGHASH_DEFAULT");
    for (const uint8_t hash_type : {0x04, 0x80, 0x84, 0xff}) {
        valtype bad{sig};
        bad.push_back(hash_type);
        spend.CheckInvalid({bad}, SCRIPT_ERR_FNDSA_SIG_HASHTYPE, "hash type " + util::ToString(int{hash_type}));
    }
    {
        // A valid hash type appended to a signature made for SIGHASH_DEFAULT.
        valtype bad{sig};
        bad.push_back(SIGHASH_ALL);
        spend.CheckInvalid({bad}, SCRIPT_ERR_FNDSA_SIG, "SIGHASH_ALL appended to a SIGHASH_DEFAULT signature");
    }
    {
        P2MRSpend no_output{CheckFNDSAScript(PubKey())};
        no_output.tx.vout.clear();
        valtype bad(fndsa::SIGNATURE_SIZE + 1, 1);
        bad.back() = SIGHASH_SINGLE;
        no_output.CheckInvalid({bad}, SCRIPT_ERR_FNDSA_SIG_HASHTYPE, "SIGHASH_SINGLE without output");
    }

    // Signatures of other sizes, up to the stack element limit.
    for (const size_t size : {1, 64, 65, 520}) {
        spend.CheckInvalid({valtype(size, 1)}, SCRIPT_ERR_FNDSA_SIG_SIZE, "size " + util::ToString(size));
    }
    // A signature of a size above 520 bytes other than the two allowed ones is refused before
    // execution, among them the unpadded form of the official signature (its own length).
    for (const size_t size : {size_t{521}, size_t{650}, fndsa::SIGNATURE_SIZE - 1, fndsa::SIGNATURE_SIZE + 2, SLHDSA_SIGNATURE_SIZE}) {
        spend.CheckInvalid({valtype(size, 1)}, SCRIPT_ERR_PUSH_SIZE, "size " + util::ToString(size));
    }

    // An empty signature is a failed check that does not end the script.
    spend.CheckInvalid({valtype{}}, SCRIPT_ERR_EVAL_FALSE, "empty signature");
    P2MRSpend negated{ToBytes(CScript() << PubKey() << OP_CHECKFNDSA << OP_NOT)};
    negated.CheckValid({valtype{}}, "empty signature, negated");
    negated.CheckInvalid({negated.Sig("negated")}, SCRIPT_ERR_EVAL_FALSE, "valid signature, negated");
    valtype bad{negated.Sig("negated")};
    bad[100] ^= 1;
    negated.CheckInvalid({bad}, SCRIPT_ERR_FNDSA_SIG, "invalid signature, negated");

    spend.CheckInvalid({}, SCRIPT_ERR_INVALID_STACK_OPERATION, "missing signature");
}

BOOST_AUTO_TEST_CASE(public_key_push)
{
    const valtype pubkey{PubKey()};
    const valtype sig_dummy(fndsa::SIGNATURE_SIZE, 1);

    // A push of exactly the size of a public key is allowed only directly before OP_CHECKFNDSA.
    // Elsewhere, executed or not, it exceeds the limit of 520 bytes as before.
    const std::vector<std::pair<std::string, CScript>> elsewhere{
        {"followed by OP_DROP", CScript() << pubkey << OP_DROP << OP_1 << OP_0 << OP_IF << OP_CHECKFNDSA << OP_ENDIF},
        {"followed by OP_NOP, then OP_CHECKFNDSA", CScript() << pubkey << OP_NOP << OP_CHECKFNDSA},
        {"in a branch that is not executed", CScript() << OP_0 << OP_IF << pubkey << OP_DROP << OP_ENDIF << OP_1 << OP_0 << OP_IF << OP_CHECKFNDSA << OP_ENDIF},
        {"followed by OP_CHECKSLHDSA", CScript() << pubkey << OP_CHECKSLHDSA << OP_0 << OP_IF << OP_CHECKFNDSA << OP_ENDIF},
        {"followed by OP_CHECKSIG", CScript() << pubkey << OP_CHECKSIG << OP_0 << OP_IF << OP_CHECKFNDSA << OP_ENDIF},
        {"last in the script", CScript() << OP_1 << OP_0 << OP_IF << OP_CHECKFNDSA << OP_ENDIF << pubkey},
    };
    for (const auto& [name, script] : elsewhere) {
        P2MRSpend spend{ToBytes(script)};
        spend.CheckInvalid({valtype{1}}, SCRIPT_ERR_PUSH_SIZE, name);
    }
    // One byte more or less than a public key, before OP_CHECKFNDSA.
    for (const size_t size : {size_t{521}, fndsa::PUBLIC_KEY_SIZE - 1, fndsa::PUBLIC_KEY_SIZE + 1}) {
        P2MRSpend spend{CheckFNDSAScript(valtype(size, 2))};
        spend.CheckInvalid({sig_dummy}, SCRIPT_ERR_PUSH_SIZE, "push of " + util::ToString(size) + " bytes");
    }
    // Any push encoding of the right size is accepted before OP_CHECKFNDSA, executed or not.
    {
        valtype pushdata4{ToBytes(CScript() << OP_PUSHDATA4)};
        for (int i{0}; i < 4; ++i) pushdata4.push_back(static_cast<uint8_t>(fndsa::PUBLIC_KEY_SIZE >> (8 * i)));
        pushdata4.insert(pushdata4.end(), pubkey.begin(), pubkey.end());
        pushdata4.push_back(OP_CHECKFNDSA);
        P2MRSpend spend{pushdata4};
        spend.CheckValid({spend.Sig("pushdata4")}, "OP_PUSHDATA4");
        P2MRSpend unexecuted{ToBytes(CScript() << OP_0 << OP_IF << pubkey << OP_CHECKFNDSA << OP_ENDIF << OP_1)};
        unexecuted.CheckValid({}, "in a branch that is not executed");
    }
    // Without the Falcon-512 rules the opcode is OP_SUCCESS131 and the push is never examined.
    P2MRSpend spend{ToBytes(CScript() << pubkey << OP_DROP << OP_CHECKFNDSA)};
    BOOST_CHECK(spend.Spend({}, PQ_FLAGS).ok);
}

BOOST_AUTO_TEST_CASE(public_key_types)
{
    P2MRSpend empty{ToBytes(CScript() << OP_0 << OP_CHECKFNDSA)};
    empty.CheckInvalid({valtype{1}}, SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY, "empty public key");
    for (const size_t size : {1, 32, 33, 520}) {
        P2MRSpend unknown{CheckFNDSAScript(valtype(size, 2))};
        unknown.CheckValid({valtype{1}}, "public key size " + util::ToString(size));
        unknown.CheckInvalid({valtype{}}, SCRIPT_ERR_EVAL_FALSE, "empty signature");
        const auto policy{unknown.Spend({valtype{1}}, FNDSA_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE)};
        BOOST_CHECK(!policy.ok && policy.err == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
    }
    // A public key of the right size with a header other than 0x09, or a coefficient of q, is a
    // Falcon-512 key that no signature verifies under: the check fails.
    P2MRSpend spend{CheckFNDSAScript(PubKey())};
    const valtype sig{spend.Sig("default")};
    valtype other_header{PubKey()};
    other_header[0] = 0x0a;
    P2MRSpend bad_header{CheckFNDSAScript(other_header)};
    bad_header.CheckInvalid({sig}, SCRIPT_ERR_FNDSA_SIG, "public key header 0x0a");
    valtype coefficient_q{PubKey()};
    // The first coefficient is the 14 bits after the header: q = 12289 = 0b11000000000001.
    coefficient_q[1] = 0xc0;
    coefficient_q[2] = (coefficient_q[2] & 0x03) | 0x04;
    P2MRSpend bad_coefficient{CheckFNDSAScript(coefficient_q)};
    bad_coefficient.CheckInvalid({sig}, SCRIPT_ERR_FNDSA_SIG, "public key coefficient q");
}

BOOST_AUTO_TEST_CASE(large_elements)
{
    // The witness may hold elements of exactly the signature sizes when the leaf has the opcode.
    P2MRSpend spend{ToBytes(CScript() << OP_DROP << OP_0 << OP_IF << OP_CHECKFNDSA << OP_ENDIF << OP_1)};
    spend.CheckValid({valtype(fndsa::SIGNATURE_SIZE, 1)}, "signature size");
    spend.CheckValid({valtype(fndsa::SIGNATURE_SIZE + 1, 1)}, "signature size with hash type");
    spend.CheckInvalid({valtype(fndsa::PUBLIC_KEY_SIZE, 1)}, SCRIPT_ERR_PUSH_SIZE, "a public key in the witness");
    {
        P2MRSpend no_opcode{ToBytes(CScript() << OP_DROP << OP_1)};
        const auto res{no_opcode.Spend({valtype(fndsa::SIGNATURE_SIZE, 1)}, FNDSA_FLAGS)};
        BOOST_CHECK(!res.ok && res.err == SCRIPT_ERR_PUSH_SIZE);
    }

    // A large element cannot be copied or hashed; it can be moved, measured and compared.
    const CScript tail{CScript() << OP_0 << OP_IF << OP_CHECKFNDSA << OP_ENDIF};
    const valtype large(fndsa::SIGNATURE_SIZE, 1);
    for (const auto& [name, body] : std::vector<std::pair<std::string, CScript>>{
             {"OP_DUP", CScript() << OP_DUP << OP_2DROP},
             {"OP_SHA256", CScript() << OP_SHA256 << OP_DROP},
             {"OP_HASH160", CScript() << OP_HASH160 << OP_DROP},
             {"OP_OVER", CScript() << OP_1 << OP_OVER << OP_2DROP << OP_DROP},
             {"OP_IFDUP", CScript() << OP_IFDUP << OP_2DROP}}) {
        P2MRSpend copy{ToBytes(body + tail + (CScript() << OP_1))};
        copy.CheckInvalid({large}, SCRIPT_ERR_PUSH_SIZE, name);
    }
    // The rule does not depend on OP_CHECKSLHDSA being defined too, although every block and mempool
    // that applies the Falcon-512 rules also applies the SLH-DSA rules.
    {
        P2MRSpend copy{ToBytes((CScript() << OP_DUP << OP_2DROP) + tail + (CScript() << OP_1))};
        const script_verify_flags fndsa_only{(FNDSA_FLAGS & ~SCRIPT_VERIFY_SLHDSA)};
        const auto res{copy.Spend({large}, fndsa_only)};
        BOOST_CHECK(!res.ok && res.err == SCRIPT_ERR_PUSH_SIZE);
        BOOST_CHECK(copy.Spend({valtype(520, 1)}, fndsa_only).ok);
    }
    for (const auto& [name, body] : std::vector<std::pair<std::string, CScript>>{
             {"OP_SIZE", CScript() << OP_SIZE << OP_NIP << CScriptNum(fndsa::SIGNATURE_SIZE) << OP_EQUAL},
             {"altstack", CScript() << OP_TOALTSTACK << OP_FROMALTSTACK << OP_DROP << OP_1}}) {
        P2MRSpend move{ToBytes(body + tail)};
        move.CheckValid({large}, name);
    }
}

BOOST_AUTO_TEST_CASE(validation_weight)
{
    // A check costs as much validation weight as its signature has bytes.
    P2MRSpend spend{CheckFNDSAScript(PubKey())};
    const valtype sig{spend.Sig("default")};
    spend.tx.vin[0].scriptWitness.stack = {sig, spend.script, spend.Control()};
    const int64_t budget{static_cast<int64_t>(::GetSerializeSize(spend.tx.vin[0].scriptWitness.stack)) + VALIDATION_WEIGHT_OFFSET};
    BOOST_CHECK(budget >= static_cast<int64_t>(fndsa::SIGNATURE_SIZE));
    // Unknown public keys of 1 byte let a script make many checks with small signatures: each costs 50.
    CScript many;
    for (int i{0}; i < 10; ++i) many << valtype(1, 2) << OP_CHECKFNDSA << OP_VERIFY;
    many << OP_1;
    P2MRSpend cheap{ToBytes(many)};
    cheap.CheckInvalid(std::vector<valtype>(10, valtype{1}), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT, "ten checks with one-byte keys");
    // A check costs the size of its signature, not 50: three checks of one 520-byte signature, copied,
    // with unknown public keys cost 1,560 units, more than the witness of about 600 bytes pays for.
    // Two such checks cost 1,040 and pass only if the witness is padded to pay for them.
    const valtype sig520(520, 1);
    P2MRSpend three{ToBytes(CScript() << OP_DUP << valtype(1, 2) << OP_CHECKFNDSA << OP_VERIFY << OP_DUP << valtype(1, 2) << OP_CHECKFNDSA << OP_VERIFY << valtype(1, 2) << OP_CHECKFNDSA)};
    three.CheckInvalid({sig520}, SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT, "three checks of a 520-byte signature");
    P2MRSpend two_small{ToBytes(CScript() << OP_DROP << OP_DUP << valtype(1, 2) << OP_CHECKFNDSA << OP_VERIFY << valtype(1, 2) << OP_CHECKFNDSA)};
    two_small.CheckInvalid({sig520, valtype(1, 0)}, SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT, "two checks, unpadded");
    two_small.CheckValid({sig520, valtype(520, 0)}, "two checks, padded");
    // Two checks of real signatures with one key: each costs 666, and the witness pays for both.
    P2MRSpend two{ToBytes(CScript() << PubKey() << OP_CHECKFNDSA << OP_VERIFY << PubKey() << OP_CHECKFNDSA)};
    const valtype sig2{two.Sig("two_checks")};
    two.CheckValid({sig2, sig2}, "two checks");
}

BOOST_AUTO_TEST_CASE(sigcache)
{
    P2MRSpend spend{CheckFNDSAScript(PubKey())};
    const valtype sig{spend.Sig("default")};
    const valtype pubkey{PubKey()};
    SignatureCache cache{1 << 20};
    const uint256 sighash{spend.SigHash(SIGHASH_DEFAULT, FNDSA_KEY_VERSION)};
    uint256 entry, slhdsa_entry;
    cache.ComputeEntryFNDSA(entry, sighash, sig, pubkey);
    cache.ComputeEntrySLHDSA(slhdsa_entry, sighash, sig, pubkey);
    BOOST_CHECK(entry != slhdsa_entry);

    const auto verify = [&](const valtype& signature, bool store) {
        spend.tx.vin[0].scriptWitness.stack = {signature, spend.script, spend.Control()};
        const CTransaction signed_tx{spend.tx};
        PrecomputedTransactionData txdata;
        txdata.Init(signed_tx, std::vector<CTxOut>{spend.prevout}, /*force=*/true);
        const CachingTransactionSignatureChecker checker{&signed_tx, 0, spend.prevout.nValue, store, cache, txdata};
        return VerifyScript(signed_tx.vin[0].scriptSig, spend.prevout.scriptPubKey, &signed_tx.vin[0].scriptWitness, FNDSA_FLAGS, checker);
    };
    BOOST_CHECK(verify(sig, /*store=*/false));
    BOOST_CHECK(!cache.Get(entry, /*erase=*/false));
    BOOST_CHECK(verify(sig, /*store=*/true));
    BOOST_CHECK(cache.Get(entry, /*erase=*/false));
    valtype bad{sig};
    bad[300] ^= 1;
    BOOST_CHECK(!verify(bad, /*store=*/true));
    BOOST_CHECK(verify(sig, /*store=*/false));
}

BOOST_AUTO_TEST_CASE(witness_standardness)
{
    P2MRSpend spend{CheckFNDSAScript(PubKey())};
    CCoinsViewCache coins{&CoinsViewEmpty::Get()};
    coins.AddCoin(spend.tx.vin[0].prevout, Coin{spend.prevout, 1, false}, /*possible_overwrite=*/false);
    const auto standard = [&](const valtype& element, bool fndsa_active) {
        spend.tx.vin[0].scriptWitness.stack = {element, spend.script, spend.Control()};
        return IsWitnessStandard(CTransaction{spend.tx}, coins, fndsa_active);
    };
    for (const bool active : {false, true}) {
        BOOST_CHECK(standard(valtype(80, 1), active));
        BOOST_CHECK(!standard(valtype(81, 1), active));
        BOOST_CHECK(!standard(valtype(fndsa::SIGNATURE_SIZE - 1, 1), active));
        BOOST_CHECK_EQUAL(standard(valtype(fndsa::SIGNATURE_SIZE, 1), active), active);
        BOOST_CHECK_EQUAL(standard(valtype(fndsa::SIGNATURE_SIZE + 1, 1), active), active);
        BOOST_CHECK(!standard(valtype(fndsa::SIGNATURE_SIZE + 2, 1), active));
        BOOST_CHECK(!standard(valtype(fndsa::PUBLIC_KEY_SIZE, 1), active));
    }
}

BOOST_AUTO_TEST_CASE(not_in_taproot_or_legacy)
{
    // In a Taproot leaf, 0x83 stays OP_SUCCESS131 while SCRIPT_VERIFY_FNDSA is set: a spend with an
    // invalid signature is valid.
    const valtype script{CheckFNDSAScript(PubKey())};
    const XOnlyPubKey internal{XOnlyPubKey::NUMS_H};
    TaprootBuilder builder;
    builder.Add(/*depth=*/0, script, TAPROOT_LEAF_TAPSCRIPT);
    builder.Finalize(internal);
    const auto spend_data{builder.GetSpendData()};
    const auto& control{*spend_data.scripts.at({script, TAPROOT_LEAF_TAPSCRIPT}).begin()};
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 3);
    tx.vout.emplace_back(CAmount{99'000}, CScript() << OP_TRUE);
    const CTxOut prevout{CAmount{100'000}, GetScriptForDestination(builder.GetOutput())};
    tx.vin[0].scriptWitness.stack = {valtype(fndsa::SIGNATURE_SIZE, 1), script, control};
    for (const auto flags : {FNDSA_FLAGS, PQ_FLAGS, PRE_PQ_FLAGS}) {
        const auto res{Verify(tx, prevout, flags)};
        BOOST_CHECK_MESSAGE(res.ok, ScriptErrorString(res.err));
    }
    // In legacy and witness version 0 scripts it is OP_INVERT, disabled, with or without the flag.
    for (const auto sigversion : {SigVersion::BASE, SigVersion::WITNESS_V0}) {
        for (const auto flags : {FNDSA_FLAGS, PRE_PQ_FLAGS}) {
            std::vector<valtype> stack{valtype{1}};
            ScriptError err;
            BOOST_CHECK(!EvalScript(stack, CScript() << OP_CHECKFNDSA, flags, BaseSignatureChecker{}, sigversion, &err));
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISABLED_OPCODE);
        }
    }
}

BOOST_AUTO_TEST_CASE(deployment)
{
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST}) {
        const auto params{CreateChainParams(ArgsManager{}, chain)};
        const auto& deployment{params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_FNDSA]};
        BOOST_CHECK_EQUAL(deployment.bit, 0); // BIP 323 leaves bits 0 to 4; pq and pqsunset use 3 and 4
        BOOST_CHECK_EQUAL(deployment.nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK_EQUAL(deployment.nTimeout, Consensus::BIP9Deployment::NO_TIMEOUT);
        if (chain == ChainType::REGTEST) continue;

        for (const std::string value : {"pqfndsa:0:9223372036854775807", "pqfndsa:-1:9223372036854775807"}) {
            ArgsManager args;
            args.ForceSetArg("-vbparams", value);
            BOOST_CHECK_EXCEPTION(CreateChainParams(args, chain), std::runtime_error, HasReason{"The pqfndsa deployment can only be changed on regtest."});
        }
        // The same for a caller that builds the parameters without the argument parser.
        CChainParams::DeploymentOptions on;
        on.version_bits_parameters[Consensus::DEPLOYMENT_PQ_FNDSA] = {.start_time = Consensus::BIP9Deployment::ALWAYS_ACTIVE, .timeout = Consensus::BIP9Deployment::NO_TIMEOUT, .min_activation_height = 0};
        const auto create{[&]() -> std::unique_ptr<const CChainParams> {
            switch (chain) {
            case ChainType::MAIN: return CChainParams::Main(CChainParams::MainNetOptions{.dep_opts = on});
            case ChainType::TESTNET: return CChainParams::TestNet(CChainParams::TestNetOptions{.dep_opts = on});
            case ChainType::TESTNET4: return CChainParams::TestNet4(CChainParams::TestNetOptions{.dep_opts = on});
            case ChainType::SIGNET: return CChainParams::SigNet(CChainParams::SigNetOptions{.dep_opts = on});
            case ChainType::REGTEST: break;
            }
            BOOST_FAIL("unexpected chain type");
            return nullptr;
        }};
        BOOST_CHECK_EXCEPTION(create(), std::runtime_error, HasReason{"The pqfndsa deployment can only be changed on regtest."});
    }
    ArgsManager args;
    args.ForceSetArg("-vbparams", "pqfndsa:-1:9223372036854775807");
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::REGTEST)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_FNDSA].nStartTime,
                      Consensus::BIP9Deployment::ALWAYS_ACTIVE);
}

BOOST_AUTO_TEST_SUITE_END()
