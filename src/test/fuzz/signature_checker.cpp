// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/shrincs.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/script.h>

#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <vector>

namespace {
class FuzzedSignatureChecker : public BaseSignatureChecker
{
    FuzzedDataProvider& m_fuzzed_data_provider;

public:
    explicit FuzzedSignatureChecker(FuzzedDataProvider& fuzzed_data_provider) : m_fuzzed_data_provider(fuzzed_data_provider)
    {
    }

    bool CheckECDSASignature(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override
    {
        return m_fuzzed_data_provider.ConsumeBool();
    }

    bool CheckSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* serror = nullptr) const override
    {
        return m_fuzzed_data_provider.ConsumeBool();
    }

    bool CheckSLHDSASignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* serror = nullptr) const override
    {
        return m_fuzzed_data_provider.ConsumeBool();
    }

    bool CheckSHRINCSSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* serror = nullptr) const override
    {
        return m_fuzzed_data_provider.ConsumeBool();
    }

    bool CheckLockTime(const CScriptNum& nLockTime) const override
    {
        return m_fuzzed_data_provider.ConsumeBool();
    }

    bool CheckSequence(const CScriptNum& nSequence) const override
    {
        return m_fuzzed_data_provider.ConsumeBool();
    }

    virtual ~FuzzedSignatureChecker() = default;
};
} // namespace

FUZZ_TARGET(signature_checker)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    const auto flags = script_verify_flags::from_int(fuzzed_data_provider.ConsumeIntegral<script_verify_flags::value_type>());
    const SigVersion sig_version = fuzzed_data_provider.PickValueInArray({SigVersion::BASE, SigVersion::WITNESS_V0});
    const auto script_1{ConsumeScript(fuzzed_data_provider)};
    const auto script_2{ConsumeScript(fuzzed_data_provider)};
    std::vector<std::vector<unsigned char>> stack;
    (void)EvalScript(stack, script_1, flags, FuzzedSignatureChecker(fuzzed_data_provider), sig_version, nullptr);
    {
        // The same script as a P2MR leaf, in which OP_CHECKSLHDSA and OP_CHECKSHRINCS are defined
        // while their flags are set, as VerifyScript sets the execution data for one.
        ScriptExecutionData execdata;
        execdata.m_validation_weight_left = fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(0, 4'000'000);
        execdata.m_validation_weight_left_init = true;
        execdata.m_slhdsa_active = (flags & SCRIPT_VERIFY_SLHDSA) != 0;
        execdata.m_shrincs_active = (flags & SCRIPT_VERIFY_SHRINCS) != 0;
        // The initial stack, as a witness gives it: an element can be as large as a SHRINCS or an
        // SLH-DSA signature (with or without a hash type byte), which a script cannot push.
        std::vector<std::vector<unsigned char>> leaf_stack;
        const size_t elements{fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 3)};
        for (size_t n{0}; n < elements; ++n) {
            const size_t size{fuzzed_data_provider.ConsumeBool() ?
                fuzzed_data_provider.PickValueInArray<size_t>({0, 64, 65, shrincs::STATEFUL_SIGNATURE_SIZE_MIN, shrincs::STATEFUL_SIGNATURE_SIZE_MAX + 1,
                                                               shrincs::STATELESS_SIGNATURE_SIZE, shrincs::STATELESS_SIGNATURE_SIZE + 1, SLHDSA_SIGNATURE_SIZE, SLHDSA_SIGNATURE_SIZE + 1}) :
                fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, SLHDSA_SIGNATURE_SIZE + 1)};
            std::vector<unsigned char> element{fuzzed_data_provider.ConsumeBytes<unsigned char>(size)};
            element.resize(size);
            leaf_stack.push_back(std::move(element));
        }
        (void)EvalScript(leaf_stack, script_1, flags, FuzzedSignatureChecker(fuzzed_data_provider), SigVersion::TAPSCRIPT, execdata, nullptr);
    }
    if (!IsValidFlagCombination(flags)) {
        return;
    }
    (void)VerifyScript(script_1, script_2, nullptr, flags, FuzzedSignatureChecker(fuzzed_data_provider), nullptr);
}
