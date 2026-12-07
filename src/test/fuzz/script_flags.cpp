// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/fuzz/fuzz.h>
#include <test/util/script.h>

#include <algorithm>
#include <cassert>
#include <ios>
#include <utility>
#include <vector>

static SpanReader& operator>>(SpanReader& ds, script_verify_flags& f)
{
    script_verify_flags::value_type n{0};
    ds >> n;
    f = script_verify_flags::from_int(n);
    assert(n == f.as_int());
    return ds;
}

FUZZ_TARGET(script_flags)
{
    if (buffer.size() > 100'000) return;
    SpanReader ds{buffer};
    try {
        const CTransaction tx(deserialize, TX_WITH_WITNESS, ds);

        script_verify_flags verify_flags;
        ds >> verify_flags;

        assert(verify_flags == script_verify_flags::from_int(verify_flags.as_int()));

        if (!IsValidFlagCombination(verify_flags)) return;

        script_verify_flags fuzzed_flags;
        ds >> fuzzed_flags;

        std::vector<CTxOut> spent_outputs;
        for (unsigned i = 0; i < tx.vin.size(); ++i) {
            CTxOut prevout;
            ds >> prevout;
            if (!MoneyRange(prevout.nValue)) {
                // prevouts should be consensus-valid
                prevout.nValue = 1;
            }
            spent_outputs.push_back(prevout);
        }
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::move(spent_outputs));

        for (unsigned i = 0; i < tx.vin.size(); ++i) {
            const CTxOut& prevout = txdata.m_spent_outputs.at(i);
            const TransactionSignatureChecker checker{&tx, i, prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};

            ScriptError serror;
            const bool ret = VerifyScript(tx.vin.at(i).scriptSig, prevout.scriptPubKey, &tx.vin.at(i).scriptWitness, verify_flags, checker, &serror);
            assert(ret == (serror == SCRIPT_ERR_OK));

            // Verify that removing flags from a passing test or adding flags to a failing test does not change the result
            const script_verify_flags first_flags{verify_flags};
            if (ret) {
                verify_flags &= ~fuzzed_flags;
            } else {
                verify_flags |= fuzzed_flags;
            }
            if (!IsValidFlagCombination(verify_flags)) return;

            ScriptError serror_fuzzed;
            const bool ret_fuzzed = VerifyScript(tx.vin.at(i).scriptSig, prevout.scriptPubKey, &tx.vin.at(i).scriptWitness, verify_flags, checker, &serror_fuzzed);
            assert(ret_fuzzed == (serror_fuzzed == SCRIPT_ERR_OK));

            if (ret_fuzzed != ret) {
                // There is one exception. The flags that discourage an upgrade reject what is not
                // defined yet; the flag that defines it can make the same spend valid. SCRIPT_VERIFY_P2MR
                // does that for a witness program, SCRIPT_VERIFY_SLHDSA and SCRIPT_VERIFY_SHRINCS for an
                // opcode each. In the node the opcode flags are set only together with
                // SCRIPT_VERIFY_P2MR, and only when their deployments are active.
                const ScriptError failure{ret ? serror_fuzzed : serror};
                const auto changed = [&](script_verify_flags flag) { return bool(first_flags & flag) != bool(verify_flags & flag); };
                // All apply only to a native P2MR output, the opcode flags only to a leaf script that
                // contains their opcode (the element before the control block, once an annex is removed).
                const bool p2mr_spend{prevout.scriptPubKey.IsPayToMerkleRoot() && tx.vin.at(i).scriptSig.empty()};
                const auto leaf_has_opcode = [&](opcodetype opcode) {
                    auto stack{tx.vin.at(i).scriptWitness.stack};
                    if (stack.size() >= 2 && !stack.back().empty() && stack.back()[0] == ANNEX_TAG) stack.pop_back();
                    if (stack.size() < 2) return false;
                    const auto& leaf_script{stack[stack.size() - 2]};
                    return std::find(leaf_script.begin(), leaf_script.end(), opcode) != leaf_script.end();
                };
                const auto opcode_defined = [&](script_verify_flags flag, opcodetype opcode) {
                    return p2mr_spend && failure == SCRIPT_ERR_DISCOURAGE_OP_SUCCESS && changed(flag) && leaf_has_opcode(opcode);
                };
                const bool program_defined{p2mr_spend && failure == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM && changed(SCRIPT_VERIFY_P2MR)};
                assert(program_defined || opcode_defined(SCRIPT_VERIFY_SLHDSA, OP_CHECKSLHDSA) || opcode_defined(SCRIPT_VERIFY_SHRINCS, OP_CHECKSHRINCS));
            }
        }
    } catch (const std::ios_base::failure&) {
        return;
    }
}
