// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/params.h>
#include <crypto/shrincs.h>
#include <crypto/slhdsa.h>
#include <deploymentinfo.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <kernel/chainparams.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/signingprovider.h>
#include <sync.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/string.h>
#include <validation.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <numeric>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;

//! Consensus flags of a block in which the post-quantum rules are active, without OP_CHECKSHRINCS:
//! the opcode is OP_SUCCESS129.
const script_verify_flags PQ_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_SLHDSA};
//! The same with OP_CHECKSHRINCS.
const script_verify_flags SHRINCS_FLAGS{PQ_FLAGS | SCRIPT_VERIFY_SHRINCS};
//! Consensus flags of a block in which the post-quantum rules are not active.
const script_verify_flags PRE_PQ_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};

constexpr auto ALL_CHAINS{std::to_array({ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::PQSIGNET, ChainType::REGTEST})};
constexpr auto NOT_REGTEST{std::to_array({ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::PQSIGNET})};

struct SpendResult {
    bool ok;
    ScriptError err;
};

//! A key pair with the tree of depth 255: 256 one-time keys.
struct SHRINCSTestKey {
    std::array<uint8_t, shrincs::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, shrincs::PUBLIC_KEY_SIZE> pk;

    explicit SHRINCSTestKey(uint8_t tag)
    {
        std::array<uint8_t, shrincs::SEED_SIZE> seed;
        std::iota(seed.begin(), seed.end(), tag);
        BOOST_REQUIRE(shrincs::KeyGen(seed, shrincs::DEFAULT_STRUCTURE, sk, pk));
    }

    valtype PubKey() const { return {pk.begin(), pk.end()}; }
};

const SHRINCSTestKey& Key()
{
    static const SHRINCSTestKey key{1};
    return key;
}

//! The counter of a stateful signature, or nothing for a stateless one.
using Counter = std::optional<uint64_t>;
const Counter STATELESS{};
//! The first one-time key (548 bytes), the tenth (693), the deepest two (4,619), and the stateless path (5,777).
const std::vector<Counter> PATHS{Counter{0}, Counter{9}, Counter{254}, Counter{255}, STATELESS};

std::string Name(Counter counter) { return counter ? "counter " + util::ToString(*counter) : "stateless"; }

valtype ToBytes(const CScript& script) { return {script.begin(), script.end()}; }

//! `<pubkey> OP_CHECKSHRINCS`
valtype CheckSHRINCSScript(const valtype& pubkey) { return ToBytes(CScript() << pubkey << OP_CHECKSHRINCS); }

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
        valtype control(1 + sibling.size());
        control[0] = 0xc1;
        std::copy(sibling.begin(), sibling.end(), control.begin() + 1);
        return control;
    }

    //! The signature message for the leaf.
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

    //! A SHRINCS signature for the input, followed by the hash type unless that is SIGHASH_DEFAULT.
    valtype Sign(const SHRINCSTestKey& key, Counter counter, uint8_t hash_type = SIGHASH_DEFAULT, uint8_t key_version = SHRINCS_KEY_VERSION) const
    {
        valtype sig;
        BOOST_REQUIRE(shrincs::SignWithCounter(SigHash(hash_type, key_version), key.sk, /*ctx=*/{}, counter, /*addrnd=*/{}, sig));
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

    //! Check that a spend is invalid with OP_CHECKSHRINCS, and valid without it (soft fork): with
    //! the rules of today, where the opcode is OP_SUCCESS129, and before P2MR.
    void CheckInvalid(const std::vector<valtype>& stack, ScriptError expected, const std::string& what)
    {
        const auto with{Spend(stack, SHRINCS_FLAGS)};
        BOOST_CHECK_MESSAGE(!with.ok && with.err == expected, what << ": " << ScriptErrorString(with.err));
        BOOST_CHECK_MESSAGE(Spend(stack, PQ_FLAGS).ok, what);
        BOOST_CHECK_MESSAGE(Spend(stack, PRE_PQ_FLAGS).ok, what);
    }

    //! Check that a spend is valid with OP_CHECKSHRINCS, and therefore without it.
    void CheckValid(const std::vector<valtype>& stack, const std::string& what)
    {
        const auto with{Spend(stack, SHRINCS_FLAGS)};
        BOOST_CHECK_MESSAGE(with.ok, what << ": " << ScriptErrorString(with.err));
        BOOST_CHECK_MESSAGE(Spend(stack, PQ_FLAGS).ok, what);
        BOOST_CHECK_MESSAGE(Spend(stack, PRE_PQ_FLAGS).ok, what);
    }
};

//! Regtest parameters for the given command line arguments.
std::unique_ptr<const CChainParams> RegTest(const std::vector<std::string>& args_in)
{
    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    std::vector<const char*> argv{"bitcoind"};
    for (const auto& arg : args_in) argv.push_back(arg.c_str());
    std::string error;
    BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
    return CreateChainParams(args, ChainType::REGTEST);
}

struct RegTestNodeSetup : public TestingSetup {
    RegTestNodeSetup() : TestingSetup{ChainType::REGTEST} {}
};
struct SHRINCSOffNodeSetup : public TestingSetup {
    SHRINCSOffNodeSetup() : TestingSetup{ChainType::REGTEST, {.extra_args = {"-vbparams=pqshrincs:-2:9223372036854775807"}}} {}
};
struct WithoutPQNodeSetup : public TestingSetup {
    WithoutPQNodeSetup() : TestingSetup{ChainType::REGTEST, {.extra_args = {"-vbparams=pq:-2:9223372036854775807"}}} {}
};
struct SHRINCSWithoutPQNodeSetup : public TestingSetup {
    SHRINCSWithoutPQNodeSetup() : TestingSetup{ChainType::REGTEST, {.extra_args = {"-vbparams=pqshrincs:-1:9223372036854775807", "-vbparams=pq:-2:9223372036854775807"}}} {}
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(checkshrincs_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(constants)
{
    // The opcode, the key version and the sizes are consensus rules.
    BOOST_CHECK_EQUAL(OP_CHECKSHRINCS, 0x81);
    BOOST_CHECK_EQUAL(OP_CHECKSHRINCS, OP_RIGHT);
    BOOST_CHECK(IsOpSuccess(OP_CHECKSHRINCS));
    BOOST_CHECK_EQUAL(SHRINCS_KEY_VERSION, 4);
    BOOST_CHECK(SHRINCS_KEY_VERSION != SLHDSA_KEY_VERSION);
    BOOST_CHECK_EQUAL(SHRINCS_PUBKEY_SIZE, 48U);
    BOOST_CHECK_EQUAL(CheckSHRINCSScript(Key().PubKey()).size(), 50U);

    // The sizes of a signature on the stack: 255 stateful ones and the stateless one, each without
    // and with a hash type byte. All are larger than any other stack element may be.
    std::set<size_t> sizes;
    for (size_t size{0}; size <= 20'000; ++size) {
        if (IsSHRINCSElementSize(size)) sizes.insert(size);
    }
    BOOST_CHECK_EQUAL(sizes.size(), 512U);
    BOOST_CHECK_EQUAL(*sizes.begin(), 548U);
    BOOST_CHECK_EQUAL(*sizes.rbegin(), 5778U);
    for (unsigned depth{1}; depth <= 255; ++depth) {
        BOOST_CHECK(sizes.contains(shrincs::StatefulSignatureSize(depth)));
        BOOST_CHECK(sizes.contains(shrincs::StatefulSignatureSize(depth) + 1));
    }
    for (const size_t size : {548U, 549U, 564U, 565U, 660U, 661U, 677U, 678U, 4619U, 4620U, 5777U, 5778U}) BOOST_CHECK(sizes.contains(size));
    for (const size_t size : {0U, 520U, 547U, 550U, 563U, 566U, 676U, 4621U, 5776U, 5779U, 7856U, 7857U}) BOOST_CHECK(!sizes.contains(size));
}

BOOST_AUTO_TEST_CASE(valid_signatures)
{
    P2MRSpend spend{CheckSHRINCSScript(Key().PubKey())};
    for (const Counter& counter : PATHS) {
        const valtype sig{spend.Sign(Key(), counter)};
        BOOST_CHECK(shrincs::IsSignatureSize(sig.size()));
        spend.CheckValid({sig}, Name(counter) + ", SIGHASH_DEFAULT");
    }
    for (const Counter& counter : {Counter{0}, STATELESS}) {
        for (const int hash_type : std::vector<int>{SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}) {
            const valtype sig{spend.Sign(Key(), counter, hash_type)};
            BOOST_CHECK(shrincs::IsSignatureSize(sig.size() - 1));
            spend.CheckValid({sig}, Name(counter) + ", hash type " + util::ToString(hash_type));
        }
    }

    // The signature commits to the transaction.
    const valtype sig{spend.Sign(Key(), 0)}, sig_stateless{spend.Sign(Key(), STATELESS)};
    spend.tx.vout[0].nValue -= 1;
    spend.CheckInvalid({sig}, SCRIPT_ERR_SHRINCS_SIG, "stateful signature for another transaction");
    spend.CheckInvalid({sig_stateless}, SCRIPT_ERR_SHRINCS_SIG, "stateless signature for another transaction");
    // With SIGHASH_NONE it does not commit to the outputs.
    const valtype sig_none{spend.Sign(Key(), 1, SIGHASH_NONE)};
    spend.tx.vout[0].nValue -= 1;
    spend.CheckValid({sig_none}, "SIGHASH_NONE, other output");
}

BOOST_AUTO_TEST_CASE(invalid_signatures)
{
    P2MRSpend spend{CheckSHRINCSScript(Key().PubKey())};
    const SHRINCSTestKey other_key{2};

    for (const Counter& counter : {Counter{0}, Counter{9}, STATELESS}) {
        const valtype sig{spend.Sign(Key(), counter)};
        const std::string name{Name(counter)};
        spend.CheckValid({sig}, name);

        // One changed bit: in the randomizer, the index or the first hash value, and at the end.
        for (const size_t pos : {size_t{1}, size_t{16}, size_t{17}, size_t{18}, size_t{20}, size_t{300}, sig.size() - 1}) {
            valtype bad{sig};
            bad[pos] ^= 0x01;
            spend.CheckInvalid({bad}, SCRIPT_ERR_SHRINCS_SIG, name + ", bit flipped at " + util::ToString(pos));
        }
        spend.CheckInvalid({spend.Sign(other_key, counter)}, SCRIPT_ERR_SHRINCS_SIG, name + ", signature by another key");

        // The message of a BIP 342 signature (key version 0), of BIP 118 (1), of OP_CHECKSLHDSA (2)
        // or of any other key version is not the message of OP_CHECKSHRINCS.
        for (const uint8_t key_version : {0, 1, 2, 3, 5}) {
            spend.CheckInvalid({spend.Sign(Key(), counter, SIGHASH_DEFAULT, key_version)}, SCRIPT_ERR_SHRINCS_SIG, name + ", key version " + util::ToString(key_version));
        }

        // Hash types.
        valtype explicit_default{sig};
        explicit_default.push_back(SIGHASH_DEFAULT);
        spend.CheckInvalid({explicit_default}, SCRIPT_ERR_SHRINCS_SIG_HASHTYPE, name + ", explicit SIGHASH_DEFAULT");
        for (const uint8_t hash_type : {0x04, 0x80, 0x84, 0xff}) {
            valtype bad{sig};
            bad.push_back(hash_type);
            spend.CheckInvalid({bad}, SCRIPT_ERR_SHRINCS_SIG_HASHTYPE, name + ", hash type " + util::ToString(hash_type));
        }
        {
            // SIGHASH_SINGLE without a corresponding output.
            P2MRSpend no_output{CheckSHRINCSScript(Key().PubKey())};
            no_output.tx.vout.clear();
            valtype bad{sig};
            bad.push_back(SIGHASH_SINGLE);
            no_output.CheckInvalid({bad}, SCRIPT_ERR_SHRINCS_SIG_HASHTYPE, name + ", SIGHASH_SINGLE without output");
        }

        // The first byte says which size the signature has. With another first byte the size is
        // wrong, and with the size that the other first byte asks for the signature is.
        for (const int delta : {-1, 1}) {
            valtype moved{sig};
            // The byte wraps around on purpose: 255 + 1 is 0 and 0 - 1 is 255.
            moved[0] = static_cast<uint8_t>(moved[0] + delta);
            spend.CheckInvalid({moved}, SCRIPT_ERR_SHRINCS_SIG_SIZE, name + ", first byte changed");
            moved.resize(shrincs::SignatureSizeFor(moved[0]));
            spend.CheckInvalid({moved}, SCRIPT_ERR_SHRINCS_SIG, name + ", first byte changed and resized");
        }
        // Two more bytes, or one less, is not the size of any signature: such an element is not
        // allowed on the stack at all.
        valtype longer{sig}, shorter{sig};
        longer.resize(sig.size() + 2);
        shorter.pop_back();
        spend.CheckInvalid({longer}, SCRIPT_ERR_PUSH_SIZE, name + ", two bytes longer");
        spend.CheckInvalid({shorter}, SCRIPT_ERR_PUSH_SIZE, name + ", one byte shorter");
    }

    // A signature of one path presented as the other.
    const valtype stateful{spend.Sign(Key(), 0)}, stateless{spend.Sign(Key(), STATELESS)};
    valtype as_stateless{stateful}, as_stateful{stateless};
    as_stateless[0] = shrincs::STATELESS_INDICATOR;
    spend.CheckInvalid({as_stateless}, SCRIPT_ERR_SHRINCS_SIG_SIZE, "stateful signature with the first byte of a stateless one");
    as_stateless.resize(shrincs::STATELESS_SIGNATURE_SIZE);
    spend.CheckInvalid({as_stateless}, SCRIPT_ERR_SHRINCS_SIG, "stateful signature as a stateless one of the right size");
    as_stateful[0] = stateful[0];
    spend.CheckInvalid({as_stateful}, SCRIPT_ERR_SHRINCS_SIG_SIZE, "stateless signature with the first byte of a stateful one");
    as_stateful.resize(stateful.size());
    spend.CheckInvalid({as_stateful}, SCRIPT_ERR_SHRINCS_SIG, "stateless signature as a stateful one of the right size");

    // Signatures of sizes up to the stack element limit, whatever their first byte.
    for (const size_t size : {1, 2, 64, 65, 520}) {
        for (const uint8_t first : {0x00, 0x01, 0xfe, 0xff}) {
            spend.CheckInvalid({valtype(size, first)}, SCRIPT_ERR_SHRINCS_SIG_SIZE, "size " + util::ToString(size));
        }
    }
    // Signatures of the size of another depth than the first byte names, and of zeros.
    spend.CheckInvalid({valtype(564, 254)}, SCRIPT_ERR_SHRINCS_SIG_SIZE, "size of depth 2 with the first byte of depth 1");
    spend.CheckInvalid({valtype(5777, 254)}, SCRIPT_ERR_SHRINCS_SIG_SIZE, "size of a stateless signature with the first byte of depth 1");
    spend.CheckInvalid({valtype(548, 255)}, SCRIPT_ERR_SHRINCS_SIG_SIZE, "size of depth 1 with the first byte of a stateless signature");
    spend.CheckInvalid({valtype(4619, 0)}, SCRIPT_ERR_SHRINCS_SIG, "zero signature of depth 255");
    spend.CheckInvalid({valtype(5777, 255)}, SCRIPT_ERR_SHRINCS_SIG, "stateless signature of 0xff bytes");
    // An SLH-DSA signature is not a stack element of this script.
    spend.CheckInvalid({valtype(slhdsa::SIGNATURE_SIZE, 1)}, SCRIPT_ERR_PUSH_SIZE, "size of an SLH-DSA signature");

    // An empty signature is a failed check that does not end the script.
    spend.CheckInvalid({valtype{}}, SCRIPT_ERR_EVAL_FALSE, "empty signature");
    P2MRSpend negated{ToBytes(CScript() << Key().PubKey() << OP_CHECKSHRINCS << OP_NOT)};
    negated.CheckValid({valtype{}}, "empty signature, negated");
    negated.CheckInvalid({negated.Sign(Key(), 0)}, SCRIPT_ERR_EVAL_FALSE, "valid signature, negated");
    valtype bad{negated.Sign(Key(), 0)};
    bad[100] ^= 1;
    negated.CheckInvalid({bad}, SCRIPT_ERR_SHRINCS_SIG, "invalid signature, negated");

    // No signature at all.
    spend.CheckInvalid({}, SCRIPT_ERR_INVALID_STACK_OPERATION, "missing signature");
}

BOOST_AUTO_TEST_CASE(one_time_key_used_twice)
{
    // The script interpreter keeps no record of one-time keys: two transactions signed with the
    // same one-time key are both valid. Preventing that is the signer's task alone.
    P2MRSpend first{CheckSHRINCSScript(Key().PubKey())}, second{CheckSHRINCSScript(Key().PubKey())};
    second.tx.vout[0].nValue -= 1;
    const valtype sig_first{first.Sign(Key(), 5)}, sig_second{second.Sign(Key(), 5)};
    BOOST_CHECK(sig_first != sig_second);
    BOOST_CHECK(std::equal(sig_first.begin() + 17, sig_first.begin() + 18, sig_second.begin() + 17)); // same index
    BOOST_CHECK_EQUAL(sig_first[0], sig_second[0]);                                                  // same height
    first.CheckValid({sig_first}, "first use");
    second.CheckValid({sig_second}, "second use");
}

BOOST_AUTO_TEST_CASE(public_key_types)
{
    const SpendResult discouraged{false, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE};

    // An empty public key is always invalid.
    P2MRSpend empty{ToBytes(CScript() << OP_0 << OP_CHECKSHRINCS)};
    empty.CheckInvalid({valtype{1}}, SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY, "empty public key");
    empty.CheckInvalid({valtype{}}, SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY, "empty public key and signature");

    // Public keys of other sizes are of types that are not defined yet: any signature that is not empty passes.
    for (const size_t size : {1, 32, 33, 47, 49, 64}) {
        P2MRSpend unknown{CheckSHRINCSScript(valtype(size, 2))};
        unknown.CheckValid({valtype{1}}, "public key size " + util::ToString(size));
        unknown.CheckValid({valtype(shrincs::STATEFUL_SIGNATURE_SIZE_MIN, 1)}, "public key size " + util::ToString(size));
        unknown.CheckInvalid({valtype{}}, SCRIPT_ERR_EVAL_FALSE, "empty signature");
        const auto policy{unknown.Spend({valtype{1}}, SHRINCS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE)};
        BOOST_CHECK(policy.ok == discouraged.ok && policy.err == discouraged.err);
    }
    // The public key of OP_CHECKSLHDSA is not one of OP_CHECKSHRINCS, and the reverse.
    P2MRSpend slhdsa_leaf{ToBytes(CScript() << Key().PubKey() << OP_CHECKSLHDSA)};
    const auto policy{slhdsa_leaf.Spend({valtype{1}}, SHRINCS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE)};
    BOOST_CHECK(policy.ok == discouraged.ok && policy.err == discouraged.err);
}

BOOST_AUTO_TEST_CASE(only_defined_in_p2mr_with_the_flag)
{
    const valtype script{CheckSHRINCSScript(Key().PubKey())};
    const valtype garbage(shrincs::STATEFUL_SIGNATURE_SIZE_MIN, 3);
    const std::vector<std::vector<valtype>> stacks{{}, {valtype{}}, {garbage}, {valtype(5000, 1), valtype(600, 2)}};

    // Without the flag the opcode is OP_SUCCESS129 in a P2MR leaf: every witness is valid, and
    // policy discourages the spend.
    for (const auto& stack : stacks) {
        P2MRSpend spend{script};
        for (const auto& flags : {PQ_FLAGS, PRE_PQ_FLAGS | SCRIPT_VERIFY_P2MR}) {
            BOOST_CHECK(spend.Spend(stack, flags).ok);
            const auto policy{spend.Spend(stack, flags | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS)};
            BOOST_CHECK(!policy.ok && policy.err == SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
        }
        // The flag has no effect without the P2MR rules: the output is of an unknown witness version.
        BOOST_CHECK(spend.Spend(stack, PRE_PQ_FLAGS | SCRIPT_VERIFY_SHRINCS).ok);
    }
    // With the flag a valid spend is not discouraged as OP_SUCCESS.
    {
        P2MRSpend spend{script};
        const auto policy{spend.Spend({spend.Sign(Key(), 0)}, SHRINCS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS)};
        BOOST_CHECK_MESSAGE(policy.ok, ScriptErrorString(policy.err));
    }

    // In a Taproot leaf the opcode stays OP_SUCCESS129, whatever the flags.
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
        for (const auto& stack : stacks) {
            tx.vin[0].scriptWitness.stack = stack;
            tx.vin[0].scriptWitness.stack.push_back(script);
            tx.vin[0].scriptWitness.stack.push_back(control);
            for (const auto& flags : {PRE_PQ_FLAGS, PQ_FLAGS, SHRINCS_FLAGS}) {
                BOOST_CHECK(Verify(tx, prevout, flags).ok);
                const auto policy{Verify(tx, prevout, flags | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS)};
                BOOST_CHECK(!policy.ok && policy.err == SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
            }
        }
    }

    // In a P2WSH script it stays the disabled OP_RIGHT, executed or not.
    for (const valtype& witness_script : {script, ToBytes(CScript() << OP_1 << OP_0 << OP_IF << OP_CHECKSHRINCS << OP_ENDIF)}) {
        const CScript cscript{witness_script.begin(), witness_script.end()};
        const CTxOut prevout{CAmount{100'000}, GetScriptForDestination(WitnessV0ScriptHash{cscript})};
        CMutableTransaction tx;
        tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 3);
        tx.vout.emplace_back(CAmount{99'000}, CScript() << OP_TRUE);
        tx.vin[0].scriptWitness.stack = {valtype{1}, witness_script};
        for (const auto& flags : {PRE_PQ_FLAGS, PQ_FLAGS, SHRINCS_FLAGS}) {
            const auto result{Verify(tx, prevout, flags)};
            BOOST_CHECK(!result.ok && result.err == SCRIPT_ERR_DISABLED_OPCODE);
        }
    }

    // EvalScript: in a script in which the opcode is not defined it is the disabled OP_RIGHT.
    for (const auto sigversion : {SigVersion::BASE, SigVersion::WITNESS_V0, SigVersion::TAPSCRIPT}) {
        ScriptExecutionData execdata;
        execdata.m_validation_weight_left_init = true;
        execdata.m_validation_weight_left = 10'000;
        std::vector<valtype> stack{valtype{1}};
        ScriptError err;
        BOOST_CHECK(!EvalScript(stack, CScript{script.begin(), script.end()}, SHRINCS_FLAGS, BaseSignatureChecker{}, sigversion, execdata, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISABLED_OPCODE);
    }
}

BOOST_AUTO_TEST_CASE(opcode_scan)
{
    const valtype sig_sized(shrincs::STATEFUL_SIGNATURE_SIZE_MIN, 1);

    // Another OP_SUCCESS in the script still makes every witness valid.
    P2MRSpend with_success{ToBytes(CScript() << Key().PubKey() << OP_CHECKSHRINCS << OP_CAT)};
    BOOST_CHECK(with_success.Spend({sig_sized, valtype(5000, 1)}, SHRINCS_FLAGS).ok);
    // So does OP_CHECKSLHDSA while its rules are not active, and it does not while they are.
    P2MRSpend with_slhdsa{ToBytes(CScript() << OP_DROP << OP_1 << OP_0 << OP_IF << OP_CHECKSHRINCS << OP_CHECKSLHDSA << OP_ENDIF)};
    BOOST_CHECK(with_slhdsa.Spend({valtype(600, 1)}, PRE_PQ_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_SHRINCS).ok);
    with_slhdsa.CheckInvalid({valtype(600, 1)}, SCRIPT_ERR_PUSH_SIZE, "600 bytes is not the size of a signature of either opcode");
    with_slhdsa.CheckValid({sig_sized}, "the size of a SHRINCS signature");
    with_slhdsa.CheckValid({valtype(slhdsa::SIGNATURE_SIZE, 1)}, "the size of an SLH-DSA signature");

    // The byte 0x81 inside a push is not the opcode: the script admits no large element.
    P2MRSpend in_push{ToBytes(CScript() << valtype{0x81, 0x81} << OP_2DROP << OP_1)};
    BOOST_CHECK(in_push.Spend({valtype(520, 1)}, SHRINCS_FLAGS).ok);
    const auto large{in_push.Spend({sig_sized}, SHRINCS_FLAGS)};
    BOOST_CHECK(!large.ok && large.err == SCRIPT_ERR_PUSH_SIZE);
    // A script that cannot be parsed is invalid with and without the flag.
    P2MRSpend truncated{valtype{0x81, 0x4c}};
    for (const auto& flags : {PQ_FLAGS, SHRINCS_FLAGS}) {
        const auto result{truncated.Spend({}, flags)};
        BOOST_CHECK_EQUAL(result.ok, flags == PQ_FLAGS);
        if (!result.ok) BOOST_CHECK_EQUAL(result.err, SCRIPT_ERR_BAD_OPCODE);
    }
}

BOOST_AUTO_TEST_CASE(stack_element_sizes)
{
    // A script with OP_CHECKSHRINCS, executed or not, may have initial stack elements of the 512
    // sizes of its signatures. Every other size above 520 bytes stays invalid.
    P2MRSpend with_opcode{ToBytes(CScript() << OP_DROP << OP_1 << OP_0 << OP_IF << Key().PubKey() << OP_CHECKSHRINCS << OP_ENDIF)};
    P2MRSpend without_opcode{ToBytes(CScript() << OP_DROP << OP_1)};
    size_t admitted{0};
    for (size_t size{519}; size <= 5800; ++size) {
        const std::vector<valtype> stack{valtype(size, 1)};
        if (size <= MAX_SCRIPT_ELEMENT_SIZE || IsSHRINCSElementSize(size)) {
            admitted += size > MAX_SCRIPT_ELEMENT_SIZE;
            with_opcode.CheckValid(stack, util::ToString(size));
        } else {
            with_opcode.CheckInvalid(stack, SCRIPT_ERR_PUSH_SIZE, util::ToString(size));
        }
        for (const auto& flags : {PQ_FLAGS, SHRINCS_FLAGS}) {
            const auto result{without_opcode.Spend(stack, flags)};
            BOOST_CHECK_EQUAL(result.ok, size <= MAX_SCRIPT_ELEMENT_SIZE);
            if (!result.ok) BOOST_CHECK_EQUAL(result.err, SCRIPT_ERR_PUSH_SIZE);
        }
    }
    BOOST_CHECK_EQUAL(admitted, 512U);
    for (const size_t size : {slhdsa::SIGNATURE_SIZE, slhdsa::SIGNATURE_SIZE + 1, size_t{10'000}}) {
        with_opcode.CheckInvalid({valtype(size, 1)}, SCRIPT_ERR_PUSH_SIZE, util::ToString(size));
    }

    // Such an element can be moved and dropped. It cannot be copied or hashed.
    const CScript tail{CScript() << OP_0 << OP_IF << OP_CHECKSHRINCS << OP_ENDIF << OP_1};
    const auto leaf{[&](const CScript& ops) {
        CScript script{ops};
        script.insert(script.end(), tail.begin(), tail.end());
        return P2MRSpend{ToBytes(script)};
    }};
    for (const size_t size : {shrincs::STATEFUL_SIGNATURE_SIZE_MIN, shrincs::STATEFUL_SIGNATURE_SIZE_MIN + 1, shrincs::STATELESS_SIGNATURE_SIZE + 1}) {
        const valtype large(size, 1);
        leaf(CScript() << OP_TOALTSTACK << OP_FROMALTSTACK << OP_DROP).CheckValid({large}, "alt stack");
        leaf(CScript() << OP_SWAP << OP_2DROP).CheckValid({large, valtype{1}}, "OP_SWAP");
        leaf(CScript() << OP_SIZE << OP_2DROP).CheckValid({large}, "OP_SIZE");
        leaf(CScript() << OP_DUP << OP_2DROP).CheckInvalid({large}, SCRIPT_ERR_PUSH_SIZE, "OP_DUP");
        leaf(CScript() << OP_OVER << OP_2DROP << OP_DROP).CheckInvalid({large, valtype{1}}, SCRIPT_ERR_PUSH_SIZE, "OP_OVER");
        leaf(CScript() << OP_SHA256 << OP_DROP).CheckInvalid({large}, SCRIPT_ERR_PUSH_SIZE, "OP_SHA256");
        leaf(CScript() << OP_HASH160 << OP_DROP).CheckInvalid({large}, SCRIPT_ERR_PUSH_SIZE, "OP_HASH160");
        leaf(CScript() << OP_TUCK << OP_2DROP << OP_DROP).CheckInvalid({valtype{1}, large}, SCRIPT_ERR_PUSH_SIZE, "OP_TUCK");
    }
}

BOOST_AUTO_TEST_CASE(validation_weight)
{
    // Every check with a signature that is not empty costs the size of the signature, and at least 50.
    const valtype script{CheckSHRINCSScript(valtype(33, 2))}; // public key of an unknown type: no verification
    const CScript cscript{script.begin(), script.end()};
    const auto run = [&](size_t sig_size, int64_t budget) {
        ScriptExecutionData execdata;
        execdata.m_shrincs_active = true;
        execdata.m_validation_weight_left_init = true;
        execdata.m_validation_weight_left = budget;
        std::vector<valtype> stack{valtype(sig_size, 1)};
        ScriptError err;
        const bool ok{EvalScript(stack, cscript, SHRINCS_FLAGS, BaseSignatureChecker{}, SigVersion::TAPSCRIPT, execdata, &err)};
        return std::tuple{ok, err, execdata.m_validation_weight_left};
    };
    for (const auto& [sig_size, cost] : std::vector<std::pair<size_t, int64_t>>{{1, 50}, {49, 50}, {50, 50}, {51, 51}, {520, 520}, {548, 548}, {549, 549}, {4619, 4619}, {5777, 5777}, {5778, 5778}}) {
        auto [ok, err, left]{run(sig_size, cost)};
        BOOST_CHECK_MESSAGE(ok && left == 0, sig_size);
        std::tie(ok, err, left) = run(sig_size, cost - 1);
        BOOST_CHECK_MESSAGE(!ok && err == SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT, sig_size);
    }
    // An empty signature costs nothing.
    auto [ok, err, left]{run(0, 0)};
    BOOST_CHECK(ok && left == 0);

    // The charge comes before the verification: a valid signature without the budget for it fails.
    {
        P2MRSpend spend{CheckSHRINCSScript(Key().PubKey())};
        const valtype sig{spend.Sign(Key(), 0)};
        PrecomputedTransactionData txdata;
        txdata.Init(spend.tx, std::vector<CTxOut>{spend.prevout}, /*force=*/true);
        const MutableTransactionSignatureChecker checker{&spend.tx, 0, spend.prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        for (const int64_t budget : {547, 548, 10'000}) {
            ScriptExecutionData execdata;
            execdata.m_shrincs_active = true;
            execdata.m_validation_weight_left_init = true;
            execdata.m_validation_weight_left = budget;
            execdata.m_annex_init = true;
            execdata.m_annex_present = false;
            execdata.m_tapleaf_hash = spend.leaf_hash;
            execdata.m_tapleaf_hash_init = true;
            execdata.m_codeseparator_pos = 0xffffffff;
            execdata.m_codeseparator_pos_init = true;
            std::vector<valtype> stack{sig};
            ScriptError script_err;
            const bool script_ok{EvalScript(stack, CScript{spend.script.begin(), spend.script.end()}, SHRINCS_FLAGS, checker, SigVersion::TAPSCRIPT, execdata, &script_err)};
            BOOST_CHECK_EQUAL(script_ok, budget >= 548);
            if (script_ok) {
                BOOST_CHECK_EQUAL(execdata.m_validation_weight_left, budget - 548);
            } else {
                BOOST_CHECK_EQUAL(script_err, SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
            }
        }
    }

    // In a spend, the budget is the size of the witness plus 50, as for any other leaf: a script with
    // more checks than its witness pays for fails.
    size_t over_budget{0};
    for (const int checks : {1, 2, 3, 10}) {
        CScript many;
        for (int i{0}; i < checks; ++i) many << valtype(33, 2) << OP_CHECKSHRINCS << OP_VERIFY;
        many << OP_1;
        P2MRSpend spend{ToBytes(many)};
        const std::vector<valtype> stack(checks, valtype{1});
        std::vector<valtype> witness{stack};
        witness.push_back(spend.script);
        witness.push_back(spend.Control());
        const int64_t budget{static_cast<int64_t>(::GetSerializeSize(witness)) + 50};
        if (50 * checks <= budget) {
            spend.CheckValid(stack, util::ToString(checks) + " checks");
        } else {
            ++over_budget;
            spend.CheckInvalid(stack, SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT, util::ToString(checks) + " checks");
        }
    }
    BOOST_CHECK(over_budget > 0);
}

BOOST_AUTO_TEST_CASE(signature_cache)
{
    P2MRSpend spend{CheckSHRINCSScript(Key().PubKey())};
    const valtype sig{spend.Sign(Key(), 0)};
    const uint256 sighash{spend.SigHash(SIGHASH_DEFAULT, SHRINCS_KEY_VERSION)};

    SignatureCache cache{1 << 20};
    uint256 entry;
    cache.ComputeEntrySHRINCS(entry, sighash, sig, Key().pk);
    {
        // The kinds of entry differ when they hash the same bytes.
        std::array<unsigned char, 32> key32;
        key32.fill(7);
        uint256 shrincs_same, slhdsa_same, schnorr_same;
        cache.ComputeEntrySHRINCS(shrincs_same, sighash, sig, key32);
        cache.ComputeEntrySLHDSA(slhdsa_same, sighash, sig, key32);
        cache.ComputeEntrySchnorr(schnorr_same, sighash, sig, XOnlyPubKey{key32});
        BOOST_CHECK(shrincs_same != slhdsa_same);
        BOOST_CHECK(shrincs_same != schnorr_same);
    }

    const CTransaction tx{spend.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spend.prevout}, /*force=*/true);
    const auto verify = [&](const valtype& signature, bool store) {
        spend.tx.vin[0].scriptWitness.stack = {signature, spend.script, spend.Control()};
        const CTransaction signed_tx{spend.tx};
        const CachingTransactionSignatureChecker checker{&signed_tx, 0, spend.prevout.nValue, store, cache, txdata};
        return VerifyScript(signed_tx.vin[0].scriptSig, spend.prevout.scriptPubKey, &signed_tx.vin[0].scriptWitness, SHRINCS_FLAGS, checker);
    };

    // Not stored unless asked to.
    BOOST_CHECK(verify(sig, /*store=*/false));
    BOOST_CHECK(!cache.Get(entry, /*erase=*/false));
    BOOST_CHECK(verify(sig, /*store=*/true));
    BOOST_CHECK(cache.Get(entry, /*erase=*/false));
    BOOST_CHECK(verify(sig, /*store=*/true));

    // An invalid signature is not stored, and the stored one does not make it valid.
    valtype bad{sig};
    bad[500] ^= 1;
    BOOST_CHECK(!verify(bad, /*store=*/true));
    uint256 bad_entry;
    cache.ComputeEntrySHRINCS(bad_entry, sighash, bad, Key().pk);
    BOOST_CHECK(!cache.Get(bad_entry, /*erase=*/false));
    BOOST_CHECK(verify(sig, /*store=*/false));

    // The leaf takes the public key from the witness, so the signature message does not commit to it
    // and only the cache entry tells two keys apart.
    P2MRSpend open{ToBytes(CScript() << OP_CHECKSHRINCS)};
    const valtype open_sig{open.Sign(Key(), 1)};
    const auto verify_open = [&](const valtype& signature, const valtype& pubkey) {
        open.tx.vin[0].scriptWitness.stack = {signature, pubkey, open.script, open.Control()};
        const CTransaction signed_tx{open.tx};
        PrecomputedTransactionData open_txdata;
        open_txdata.Init(signed_tx, std::vector<CTxOut>{open.prevout}, /*force=*/true);
        const CachingTransactionSignatureChecker checker{&signed_tx, 0, open.prevout.nValue, /*store=*/true, cache, open_txdata};
        return VerifyScript(signed_tx.vin[0].scriptSig, open.prevout.scriptPubKey, &signed_tx.vin[0].scriptWitness, SHRINCS_FLAGS, checker);
    };
    BOOST_CHECK(verify_open(open_sig, Key().PubKey())); // now in the cache
    BOOST_CHECK_MESSAGE(!verify_open(open_sig, SHRINCSTestKey{2}.PubKey()), "cached signature accepted for another public key");
    open.tx.vout[0].nValue -= 1;
    BOOST_CHECK_MESSAGE(!verify_open(open_sig, Key().PubKey()), "cached signature accepted for another transaction");
}

BOOST_AUTO_TEST_CASE(witness_standardness)
{
    // While OP_CHECKSHRINCS is defined, an element of the size of a signature is a standard stack
    // element of a P2MR leaf. Other elements keep the limit of 80 bytes, and without the opcode all do.
    P2MRSpend spend{CheckSHRINCSScript(Key().PubKey())};
    CCoinsViewCache coins{&CoinsViewEmpty::Get()};
    coins.AddCoin(spend.tx.vin[0].prevout, Coin{spend.prevout, 1, false}, /*possible_overwrite=*/false);
    const auto standard = [&](size_t size, bool shrincs_active) {
        spend.tx.vin[0].scriptWitness.stack = {valtype(size, 1), spend.script, spend.Control()};
        return IsWitnessStandard(CTransaction{spend.tx}, coins, shrincs_active);
    };
    for (size_t size{0}; size <= 6000; ++size) {
        BOOST_CHECK_EQUAL(standard(size, /*shrincs_active=*/true), size <= 80 || IsSHRINCSElementSize(size));
        BOOST_CHECK_EQUAL(standard(size, /*shrincs_active=*/false), size <= 80);
    }
    // The sizes of an SLH-DSA signature are standard as before.
    for (const bool shrincs_active : {false, true}) {
        BOOST_CHECK(standard(slhdsa::SIGNATURE_SIZE, shrincs_active));
        BOOST_CHECK(standard(slhdsa::SIGNATURE_SIZE + 1, shrincs_active));
        BOOST_CHECK(!standard(slhdsa::SIGNATURE_SIZE + 2, shrincs_active));
    }
    // The default is the behaviour without the opcode.
    spend.tx.vin[0].scriptWitness.stack = {valtype(548, 1), spend.script, spend.Control()};
    BOOST_CHECK(!IsWitnessStandard(CTransaction{spend.tx}, coins));
}

BOOST_AUTO_TEST_CASE(deployment_defaults)
{
    BOOST_CHECK_EQUAL(std::string{VersionBitsDeploymentInfo[Consensus::DEPLOYMENT_PQ_SHRINCS].name}, "pqshrincs");
    for (const auto chain : ALL_CHAINS) {
        const auto params{CreateChainParams(ArgsManager{}, chain)};
        const auto& consensus{params->GetConsensus()};
        const auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_PQ_SHRINCS]};
        BOOST_CHECK_EQUAL(deployment.bit, 1);
        BOOST_CHECK(deployment.bit < VERSIONBITS_NUM_BITS);
        // Always active on regtest and pqsignet, where pq is always active too; never active on the
        // four other networks.
        const bool active{chain == ChainType::REGTEST || chain == ChainType::PQSIGNET};
        BOOST_CHECK_EQUAL(deployment.nStartTime, active ? Consensus::BIP9Deployment::ALWAYS_ACTIVE : Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK_EQUAL(DeploymentEnabled(consensus, Consensus::DEPLOYMENT_PQ_SHRINCS), active);
        BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime == Consensus::BIP9Deployment::ALWAYS_ACTIVE, active);
        // No other deployment of the network uses the bit.
        for (int pos{0}; pos < Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++pos) {
            if (pos != Consensus::DEPLOYMENT_PQ_SHRINCS) BOOST_CHECK(consensus.vDeployments[pos].bit != deployment.bit);
        }
    }
}

BOOST_AUTO_TEST_CASE(deployment_only_changeable_on_regtest)
{
    for (const auto chain : NOT_REGTEST) {
        for (const std::string value : {"pqshrincs:0:9223372036854775807", "pqshrincs:-1:9223372036854775807", "pqshrincs:-2:9223372036854775807"}) {
            ArgsManager args;
            args.ForceSetArg("-vbparams", value);
            BOOST_CHECK_EXCEPTION(CreateChainParams(args, chain), std::runtime_error, HasReason{"The pqshrincs deployment can only be changed on regtest."});
        }
        // The same holds for a caller that builds the parameters without the argument parser.
        CChainParams::DeploymentOptions shrincs_on;
        shrincs_on.version_bits_parameters[Consensus::DEPLOYMENT_PQ_SHRINCS] = {.start_time = Consensus::BIP9Deployment::ALWAYS_ACTIVE, .timeout = Consensus::BIP9Deployment::NO_TIMEOUT, .min_activation_height = 0};
        const auto create{[&]() -> std::unique_ptr<const CChainParams> {
            switch (chain) {
            case ChainType::MAIN: return CChainParams::Main(CChainParams::MainNetOptions{.dep_opts = shrincs_on});
            case ChainType::TESTNET: return CChainParams::TestNet(CChainParams::TestNetOptions{.dep_opts = shrincs_on});
            case ChainType::TESTNET4: return CChainParams::TestNet4(CChainParams::TestNetOptions{.dep_opts = shrincs_on});
            case ChainType::SIGNET: return CChainParams::SigNet(CChainParams::SigNetOptions{.dep_opts = shrincs_on});
            case ChainType::PQSIGNET: return CChainParams::PQSigNet(CChainParams::SigNetOptions{.dep_opts = shrincs_on});
            case ChainType::REGTEST: break;
            }
            BOOST_FAIL("unexpected chain type");
            return nullptr;
        }};
        BOOST_CHECK_EXCEPTION(create(), std::runtime_error, HasReason{"The pqshrincs deployment can only be changed on regtest."});
    }
    const auto regtest{RegTest({"-vbparams=pqshrincs:-2:9223372036854775807"})};
    BOOST_CHECK_EQUAL(regtest->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_SHRINCS].nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
    // The other post-quantum deployments are as they were.
    BOOST_CHECK_EQUAL(regtest->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime, Consensus::BIP9Deployment::ALWAYS_ACTIVE);
    BOOST_CHECK_EQUAL(regtest->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_SUNSET].nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
}

BOOST_AUTO_TEST_CASE(deployment_follows_pq)
{
    // On regtest pqshrincs is always active only while pq is always active. Otherwise it is never
    // active, unless -vbparams=pqshrincs:... is given too: getdeploymentinfo and getblocktemplate
    // then never call pqshrincs active while its rules wait for pq.
    const auto start_time = [](const CChainParams& params) { return params.GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_SHRINCS].nStartTime; };
    constexpr int64_t ALWAYS{Consensus::BIP9Deployment::ALWAYS_ACTIVE}, NEVER{Consensus::BIP9Deployment::NEVER_ACTIVE};

    // The default, and pq always active by -vbparams: unchanged.
    BOOST_CHECK_EQUAL(start_time(*RegTest({})), ALWAYS);
    BOOST_CHECK_EQUAL(start_time(*RegTest({"-vbparams=pq:-1:9223372036854775807"})), ALWAYS);

    // pq off, scheduled, or scheduled to fail: pqshrincs never active.
    for (const std::string pq : {"-vbparams=pq:-2:9223372036854775807", "-vbparams=pq:0:9223372036854775807", "-vbparams=pq:0:1"}) {
        const auto params{RegTest({pq})};
        BOOST_CHECK_MESSAGE(start_time(*params) == NEVER, pq);
        BOOST_CHECK_MESSAGE(!DeploymentEnabled(params->GetConsensus(), Consensus::DEPLOYMENT_PQ_SHRINCS), pq);
    }

    // -vbparams=pqshrincs:... is kept as given: switched on with pq off, or scheduled with pq.
    BOOST_CHECK_EQUAL(start_time(*RegTest({"-vbparams=pq:-2:9223372036854775807", "-vbparams=pqshrincs:-1:9223372036854775807"})), ALWAYS);
    BOOST_CHECK_EQUAL(start_time(*RegTest({"-vbparams=pq:0:9223372036854775807", "-vbparams=pqshrincs:-1:9223372036854775807"})), ALWAYS);
    BOOST_CHECK_EQUAL(start_time(*RegTest({"-vbparams=pq:0:9223372036854775807", "-vbparams=pqshrincs:0:9223372036854775807"})), 0);
}

BOOST_FIXTURE_TEST_CASE(block_flags_on_main, TestingSetup)
{
    LOCK(cs_main);
    const ChainstateManager& chainman{*m_node.chainman};
    BOOST_CHECK(chainman.GetParams().GetChainType() == ChainType::MAIN);
    const script_verify_flags flags{GetBlockScriptFlags(*chainman.ActiveChain().Tip(), chainman)};
    BOOST_CHECK((flags & SCRIPT_VERIFY_P2MR) == 0);
    BOOST_CHECK((flags & SCRIPT_VERIFY_SHRINCS) == 0);
}

BOOST_FIXTURE_TEST_CASE(block_flags_by_default, RegTestNodeSetup)
{
    // On regtest the rule applies from block 1 without an option.
    LOCK(cs_main);
    const ChainstateManager& chainman{*m_node.chainman};
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Height(), 0);
    const script_verify_flags flags{GetBlockScriptFlags(*chainman.ActiveChain().Tip(), chainman)};
    BOOST_CHECK((flags & SCRIPT_VERIFY_P2MR) != 0);
    BOOST_CHECK((flags & SCRIPT_VERIFY_SHRINCS) != 0);
}

BOOST_FIXTURE_TEST_CASE(block_flags_with_deployment_off, SHRINCSOffNodeSetup)
{
    LOCK(cs_main);
    const ChainstateManager& chainman{*m_node.chainman};
    const script_verify_flags flags{GetBlockScriptFlags(*chainman.ActiveChain().Tip(), chainman)};
    BOOST_CHECK((flags & SCRIPT_VERIFY_P2MR) != 0);
    BOOST_CHECK((flags & SCRIPT_VERIFY_SHRINCS) == 0);
}

BOOST_FIXTURE_TEST_CASE(block_flags_need_pq, WithoutPQNodeSetup)
{
    // With pq off, pqshrincs is off too, and nothing is enforced.
    LOCK(cs_main);
    const ChainstateManager& chainman{*m_node.chainman};
    BOOST_CHECK(!DeploymentEnabled(chainman, Consensus::DEPLOYMENT_PQ_SHRINCS));
    const script_verify_flags flags{GetBlockScriptFlags(*chainman.ActiveChain().Tip(), chainman)};
    BOOST_CHECK((flags & SCRIPT_VERIFY_P2MR) == 0);
    BOOST_CHECK((flags & SCRIPT_VERIFY_SHRINCS) == 0);
}

BOOST_FIXTURE_TEST_CASE(block_flags_need_pq_when_switched_on, SHRINCSWithoutPQNodeSetup)
{
    // The rule applies only while the pq deployment is active too: with pq off and pqshrincs switched
    // on, nothing is enforced.
    LOCK(cs_main);
    const ChainstateManager& chainman{*m_node.chainman};
    const script_verify_flags flags{GetBlockScriptFlags(*chainman.ActiveChain().Tip(), chainman)};
    BOOST_CHECK((flags & SCRIPT_VERIFY_P2MR) == 0);
    BOOST_CHECK((flags & SCRIPT_VERIFY_SHRINCS) == 0);
}

BOOST_AUTO_TEST_SUITE_END()
