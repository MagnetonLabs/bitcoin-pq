// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;

//! Opcodes that matter for a leaf with OP_CHECKSLHDSA: the opcode itself, everything that moves,
//! copies or reads stack elements, the signature opcodes and control flow.
constexpr opcodetype OPCODES[]{
    OP_CHECKSLHDSA, OP_CHECKSLHDSA, OP_CHECKSLHDSA, OP_0, OP_1, OP_2, OP_3, OP_5, OP_1NEGATE,
    OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF, OP_VERIFY, OP_RETURN, OP_TOALTSTACK, OP_FROMALTSTACK,
    OP_2DROP, OP_2DUP, OP_3DUP, OP_2OVER, OP_2ROT, OP_2SWAP, OP_IFDUP, OP_DEPTH, OP_DROP, OP_DUP,
    OP_NIP, OP_OVER, OP_PICK, OP_ROLL, OP_ROT, OP_SWAP, OP_TUCK, OP_SIZE, OP_EQUAL, OP_EQUALVERIFY,
    OP_1ADD, OP_NOT, OP_0NOTEQUAL, OP_ADD, OP_BOOLAND, OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160,
    OP_HASH256, OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD, OP_CHECKMULTISIG,
    OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY, OP_RESERVED, OP_CAT, OP_NOP,
};

//! Sizes of stack elements and pushes: around every limit the rules have.
constexpr size_t SIZES[]{0, 1, 1, 2, 32, 32, 33, 64, 65, 80, 520, 521, SLHDSA_SIGNATURE_SIZE - 1, SLHDSA_SIGNATURE_SIZE, SLHDSA_SIGNATURE_SIZE, SLHDSA_SIGNATURE_SIZE + 1, SLHDSA_SIGNATURE_SIZE + 2};

valtype ConsumeElement(FuzzedDataProvider& provider, size_t max_size)
{
    size_t size{provider.PickValueInArray(SIZES)};
    if (size > max_size) size = max_size;
    valtype element(size, provider.ConsumeIntegral<uint8_t>());
    // The last byte decides whether the element is true, and is the hash type of a signature.
    if (!element.empty()) element.back() = provider.ConsumeIntegral<uint8_t>();
    return element;
}

CScript ConsumeLeafScript(FuzzedDataProvider& provider)
{
    CScript script;
    const int ops{provider.ConsumeIntegralInRange<int>(0, 24)};
    for (int i{0}; i < ops; ++i) {
        switch (provider.ConsumeIntegralInRange<int>(0, 9)) {
        case 0:
            script << ConsumeElement(provider, MAX_SCRIPT_ELEMENT_SIZE);
            break;
        case 1:
            // Any byte, including ones that make the rest of the script a push or cannot be parsed.
            script.push_back(provider.ConsumeIntegral<uint8_t>());
            break;
        default:
            script << provider.PickValueInArray(OPCODES);
        }
    }
    return script;
}

std::vector<valtype> ConsumeStack(FuzzedDataProvider& provider)
{
    std::vector<valtype> stack(provider.ConsumeIntegralInRange<size_t>(0, 8));
    for (auto& element : stack) element = ConsumeElement(provider, SLHDSA_SIGNATURE_SIZE + 2);
    return stack;
}

//! The number of elements above MAX_SCRIPT_ELEMENT_SIZE, and their total size.
std::pair<size_t, size_t> LargeElements(const std::vector<valtype>& stack)
{
    size_t count{0}, bytes{0};
    for (const auto& element : stack) {
        if (element.size() <= MAX_SCRIPT_ELEMENT_SIZE) continue;
        ++count;
        bytes += element.size();
    }
    return {count, bytes};
}

//! Whether a made-up signature check passes: a function of the signature alone, so that the same
//! check gives the same result under every set of flags.
bool MadeUpResult(std::span<const unsigned char> sig) { return !sig.empty() && (sig.front() & 1) == 0; }

//! A checker for scripts that are run without a transaction.
class MadeUpChecker : public BaseSignatureChecker
{
public:
    bool CheckSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* serror = nullptr) const override
    {
        if (MadeUpResult(sig)) return true;
        if (serror) *serror = SCRIPT_ERR_SCHNORR_SIG;
        return false;
    }
    bool CheckSLHDSASignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* serror = nullptr) const override
    {
        if (MadeUpResult(sig)) return true;
        if (serror) *serror = SCRIPT_ERR_SLHDSA_SIG;
        return false;
    }
    bool CheckLockTime(const CScriptNum& nLockTime) const override { return true; }
    bool CheckSequence(const CScriptNum& nSequence) const override { return true; }
};

//! A checker that computes every signature message, and replaces only the verification itself.
class MadeUpTransactionChecker : public MutableTransactionSignatureChecker
{
protected:
    bool VerifySchnorrSignature(std::span<const unsigned char> sig, const XOnlyPubKey& pubkey, const uint256& sighash) const override { return MadeUpResult(sig); }
    bool VerifySLHDSASignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, const uint256& sighash) const override { return MadeUpResult(sig); }

public:
    using MutableTransactionSignatureChecker::MutableTransactionSignatureChecker;
};
} // namespace

/** Run scripts as P2MR leaves with OP_CHECKSLHDSA are run, on stacks that hold elements of the size
 *  of a signature. A script cannot make a second large element: after any number of its opcodes
 *  the stack has no more large elements, and no more bytes in them, than it had at the start. */
FUZZ_TARGET(checkslhdsa_eval)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const CScript script{ConsumeLeafScript(provider)};
    std::vector<valtype> initial_stack{ConsumeStack(provider)};
    // The initial stack of a leaf has no elements of other sizes above the limit.
    for (auto& element : initial_stack) {
        if (element.size() > MAX_SCRIPT_ELEMENT_SIZE && element.size() != SLHDSA_SIGNATURE_SIZE && element.size() != SLHDSA_SIGNATURE_SIZE + 1) element.resize(SLHDSA_SIGNATURE_SIZE);
    }
    const auto [count_before, bytes_before]{LargeElements(initial_stack)};
    const int64_t budget{provider.ConsumeIntegralInRange<int64_t>(0, 100'000)};
    script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_SLHDSA};
    if (provider.ConsumeBool()) flags |= SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
    if (provider.ConsumeBool()) flags |= SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE | SCRIPT_VERIFY_MINIMALDATA | SCRIPT_VERIFY_MINIMALIF;

    // Every prefix of the script that ends between two opcodes, and the whole script.
    std::vector<size_t> ends;
    {
        CScript::const_iterator pc{script.begin()};
        opcodetype opcode;
        while (pc < script.end() && script.GetOp(pc, opcode)) ends.push_back(pc - script.begin());
        if (ends.empty() || ends.back() != script.size()) ends.push_back(script.size());
    }
    for (const size_t end : ends) {
        const CScript prefix{script.begin(), script.begin() + end};
        std::vector<valtype> stack{initial_stack};
        ScriptExecutionData execdata;
        execdata.m_slhdsa_active = true;
        execdata.m_validation_weight_left_init = true;
        execdata.m_validation_weight_left = budget;
        ScriptError serror;
        (void)EvalScript(stack, prefix, flags, MadeUpChecker{}, SigVersion::TAPSCRIPT, execdata, &serror);
        const auto [count_after, bytes_after]{LargeElements(stack)};
        assert(count_after <= count_before);
        assert(bytes_after <= bytes_before);
        for (const auto& element : stack) assert(element.size() <= SLHDSA_SIGNATURE_SIZE + 1);
    }
}

/** Spend a P2MR output whose Merkle root commits to the leaf in the witness, with and without the
 *  post-quantum rules. The rules are a soft fork: they never make a spend valid. */
FUZZ_TARGET(p2mr_spend)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    CScript leaf_script{ConsumeLeafScript(provider)};
    std::vector<valtype> witness{ConsumeStack(provider)};
    // Only a spend that is valid with the rules can break the soft fork, and few random scripts leave
    // exactly one true element. In half of the inputs, end the script by dropping what the witness
    // put on the stack.
    if (provider.ConsumeBool()) {
        for (size_t i{0}; i < witness.size(); ++i) leaf_script << OP_DROP;
        leaf_script << OP_1;
    }

    // The control block: mostly a valid one for a known or an unknown leaf version.
    valtype control{provider.PickValueInArray<uint8_t>({0xc1, 0xc1, 0xc1, 0xc1, 0xc3, 0xc0, 0x51})};
    if (provider.ConsumeBool()) control[0] = provider.ConsumeIntegral<uint8_t>();
    const int depth{provider.ConsumeIntegralInRange<int>(0, 3)};
    for (int i{0}; i < depth; ++i) {
        const uint256 node{ConsumeUInt256(provider)};
        control.insert(control.end(), node.begin(), node.end());
    }
    const uint256 leaf_hash{ComputeTapleafHash(control[0] & TAPROOT_LEAF_MASK, leaf_script)};
    uint256 merkle_root{ComputeP2MRMerkleRoot(control, leaf_hash)};
    // Rarely, an output that does not commit to the leaf, or a control block of a wrong size.
    if (provider.ConsumeIntegralInRange<int>(0, 15) == 15) merkle_root = ConsumeUInt256(provider);
    if (provider.ConsumeIntegralInRange<int>(0, 15) == 15) control.push_back(provider.ConsumeIntegral<uint8_t>());

    witness.emplace_back(leaf_script.begin(), leaf_script.end());
    witness.push_back(control);
    if (provider.ConsumeBool()) witness.push_back(valtype{ANNEX_TAG, provider.ConsumeIntegral<uint8_t>()});

    const CTxOut prevout{CAmount{100'000}, CScript() << OP_2 << ToByteVector(merkle_root)};
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(Txid::FromUint256(uint256::ONE), provider.ConsumeIntegral<uint32_t>());
    tx.vin[0].nSequence = provider.ConsumeIntegral<uint32_t>();
    if (provider.ConsumeBool()) tx.vout.emplace_back(CAmount{99'000}, CScript() << OP_TRUE);
    tx.vin[0].scriptWitness.stack = witness;
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{prevout}, /*force=*/true);
    const MadeUpTransactionChecker checker{&tx, 0, prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};

    script_verify_flags base{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
    if (provider.ConsumeBool()) base |= SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_NULLDUMMY;
    const auto verify = [&](script_verify_flags flags) {
        ScriptError serror;
        const bool ok{VerifyScript(tx.vin[0].scriptSig, prevout.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &serror)};
        assert(ok == (serror == SCRIPT_ERR_OK));
        return ok;
    };
    const bool valid_before{verify(base)};
    const bool valid_p2mr{verify(base | SCRIPT_VERIFY_P2MR)};
    const bool valid_pq{verify(base | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_SLHDSA)};
    // Each set of rules is a soft fork of the one before it.
    assert(!valid_pq || valid_p2mr);
    assert(!valid_p2mr || valid_before);
    // Without the rules the output is a witness program of an undefined version: any witness spends it,
    // unless the program is false as a stack element (all zero bytes, or negative zero).
    const std::vector<unsigned char> program{ToByteVector(merkle_root)};
    const bool program_is_true{std::any_of(program.begin(), program.end() - 1, [](unsigned char byte) { return byte != 0; }) || (program.back() != 0 && program.back() != 0x80)};
    assert(valid_before == program_is_true);
    // SCRIPT_VERIFY_SLHDSA does nothing without SCRIPT_VERIFY_P2MR.
    assert(verify(base | SCRIPT_VERIFY_SLHDSA) == valid_before);
}
