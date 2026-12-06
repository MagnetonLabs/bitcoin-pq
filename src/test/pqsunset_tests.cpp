// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/tx_check.h>
#include <crypto/sha256.h>
#include <deploymentstatus.h>
#include <interfaces/chain.h>
#include <kernel/chainparams.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <sync.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <ostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr auto ALL_CHAINS{std::to_array({ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST})};
constexpr auto NOT_REGTEST{std::to_array({ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET})};

//! A chain of block indexes at heights 0 to size - 1, without blocks. Every block is 600 seconds
//! after its parent and signals every version bit.
class MockChain
{
    std::unique_ptr<CBlockIndex[]> m_blocks;
    int m_size;

public:
    explicit MockChain(int size) : m_blocks{std::make_unique<CBlockIndex[]>(size)}, m_size{size}
    {
        for (int height{0}; height < size; ++height) {
            CBlockIndex& block{m_blocks[height]};
            block.nHeight = height;
            block.nTime = 1'296'688'602 + 600 * height;
            block.nVersion = VERSIONBITS_TOP_BITS | 0x1fffffff;
            block.pprev = height == 0 ? nullptr : &m_blocks[height - 1];
            block.BuildSkip();
        }
    }

    //! The parent of the block at this height: nullptr for the genesis block.
    const CBlockIndex* Prev(int height) const
    {
        BOOST_REQUIRE(height >= 0 && height <= m_size);
        return height == 0 ? nullptr : &m_blocks[height - 1];
    }
};

//! Regtest parameters for the given command line arguments. An argument may be given more than
//! once, as on the command line (-vbparams).
std::unique_ptr<const CChainParams> RegTest(const std::vector<std::string>& args_in)
{
    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    std::vector<const char*> argv{"bitcoind"};
    for (const auto& arg : args_in) {
        BOOST_REQUIRE(arg.find('=') != std::string::npos);
        argv.push_back(arg.c_str());
    }
    std::string error;
    BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
    return CreateChainParams(args, ChainType::REGTEST);
}

//! The phase of the block at each height from 0 to size - 1.
std::vector<PQSunsetPhase> Phases(const CChainParams& params, int size)
{
    const MockChain chain{size};
    VersionBitsCache cache;
    std::vector<PQSunsetPhase> phases;
    for (int height{0}; height < size; ++height) {
        phases.push_back(GetPQSunsetPhase(chain.Prev(height), params.GetConsensus(), cache));
    }
    return phases;
}

//! The phases expected when block `first_a` is the first of Phase A and `first_b` the first of Phase B.
std::vector<PQSunsetPhase> Expected(int size, int first_a, int first_b)
{
    std::vector<PQSunsetPhase> phases;
    for (int height{0}; height < size; ++height) {
        phases.push_back(height >= first_b ? PQSunsetPhase::B : height >= first_a ? PQSunsetPhase::A : PQSunsetPhase::NONE);
    }
    return phases;
}

using valtype = std::vector<unsigned char>;

//! The script checks of the mempool while the post-quantum rules are active.
const script_verify_flags PQ_STANDARD_FLAGS{StandardScriptVerifyFlags(/*p2mr_active=*/true)};
//! Only the script rules of a block in which the post-quantum rules are active.
const script_verify_flags PQ_CONSENSUS_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_SLHDSA};

//! The descriptor of p2mr_sign_tests: a Schnorr leaf and an SLH-DSA leaf.
const std::string P2MR_DESCRIPTOR{"mr({pk([3442193e/360h/0h/0h]xprv9yVHuDUH3kuy54UMsBLzePydpRKkcUf7xvwWSoisxEBUmF59Ag6Zb1cMztDYtdwgsrZYoszgjuHMi7iDciEtXVVsuH6zFNudPCSQdxTXTVv/0/*),"
                                  "slh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/360h/0h/1h/0h/*h)})"};

//! A transaction with one input, which spends an output with the given script.
struct Spend {
    CMutableTransaction tx;
    CTxOut prevout;

    explicit Spend(const CScript& script_pubkey) : prevout{CAmount{50'000}, script_pubkey}
    {
        tx.version = 2;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        tx.vout.emplace_back(CAmount{49'000}, CScript() << OP_2 << valtype(32, 0x01));
    }
};

struct SpendResult {
    bool ok;
    ScriptError err;
};

SpendResult Verify(const Spend& spend, script_verify_flags flags)
{
    PrecomputedTransactionData txdata;
    txdata.Init(spend.tx, std::vector<CTxOut>{spend.prevout}, /*force=*/true);
    const MutableTransactionSignatureChecker checker{&spend.tx, 0, spend.prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    ScriptError err;
    const bool ok{VerifyScript(spend.tx.vin[0].scriptSig, spend.prevout.scriptPubKey, &spend.tx.vin[0].scriptWitness, flags, checker, &err)};
    return {ok, err};
}

//! A spend of the first output of a descriptor, signed by the wallet's signing code.
Spend SignedSpend(const std::string& descriptor, const SignOptions& options = {.p2mr_active = true})
{
    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse(descriptor, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, descriptor + ": " + error);
    std::vector<CScript> scripts;
    FlatSigningProvider provider;
    BOOST_REQUIRE(parsed[0]->Expand(0, keys, scripts, provider));
    parsed[0]->ExpandPrivate(0, keys, provider);
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    Spend spend{scripts[0]};
    const std::map<COutPoint, Coin> coins{{spend.tx.vin[0].prevout, Coin{spend.prevout, /*nHeightIn=*/1, /*fCoinBaseIn=*/false}}};
    std::map<int, bilingual_str> errors;
    BOOST_REQUIRE_MESSAGE(SignTransaction(spend.tx, &provider, coins, options, errors), descriptor);
    return spend;
}

//! A P2SH spend of a base script, with a SIGHASH_ALL signature by the key after `before` in the scriptSig.
Spend P2SHSpend(const CScript& redeem_script, const CKey& key, CScript before = CScript())
{
    Spend spend{GetScriptForDestination(ScriptHash{redeem_script})};
    const uint256 sighash{SignatureHash(redeem_script, spend.tx, 0, SIGHASH_ALL, spend.prevout.nValue, SigVersion::BASE)};
    valtype sig;
    BOOST_REQUIRE(key.Sign(sighash, sig));
    sig.push_back(SIGHASH_ALL);
    spend.tx.vin[0].scriptSig = before << sig << ToByteVector(redeem_script);
    return spend;
}

//! A P2WSH spend of a witness script with the given initial stack.
Spend WitnessScriptSpend(const CScript& script, const std::vector<valtype>& stack)
{
    Spend spend{GetScriptForDestination(WitnessV0ScriptHash{script})};
    spend.tx.vin[0].scriptWitness.stack = stack;
    spend.tx.vin[0].scriptWitness.stack.emplace_back(script.begin(), script.end());
    return spend;
}

//! A Taproot script path spend of a tapscript with the given initial stack.
Spend TapscriptSpend(const CScript& script, const std::vector<valtype>& stack)
{
    TaprootBuilder builder;
    builder.Add(/*depth=*/0, script, TAPROOT_LEAF_TAPSCRIPT);
    builder.Finalize(XOnlyPubKey{GenerateRandomKey().GetPubKey()});
    Spend spend{GetScriptForDestination(builder.GetOutput())};
    const auto spend_data{builder.GetSpendData()};
    const auto& controls{spend_data.scripts.at({valtype{script.begin(), script.end()}, TAPROOT_LEAF_TAPSCRIPT})};
    spend.tx.vin[0].scriptWitness.stack = stack;
    spend.tx.vin[0].scriptWitness.stack.emplace_back(script.begin(), script.end());
    spend.tx.vin[0].scriptWitness.stack.push_back(*controls.begin());
    return spend;
}

//! Check that a spend is valid without SCRIPT_VERIFY_PQ_SUNSET and fails with SCRIPT_ERR_SIG_SUNSET with it.
void CheckSunsetFails(const std::string& name, const Spend& spend, script_verify_flags flags = PQ_STANDARD_FLAGS)
{
    const auto without{Verify(spend, flags)};
    BOOST_CHECK_MESSAGE(without.ok, name + ": " + ScriptErrorString(without.err));
    const auto with{Verify(spend, flags | SCRIPT_VERIFY_PQ_SUNSET)};
    BOOST_CHECK_MESSAGE(!with.ok, name);
    BOOST_CHECK_MESSAGE(with.err == SCRIPT_ERR_SIG_SUNSET, name + ": " + ScriptErrorString(with.err));
}

//! Check that a spend is valid with and without SCRIPT_VERIFY_PQ_SUNSET.
void CheckSunsetValid(const std::string& name, const Spend& spend, script_verify_flags flags = PQ_STANDARD_FLAGS)
{
    for (const script_verify_flags f : {flags, flags | SCRIPT_VERIFY_PQ_SUNSET}) {
        const auto result{Verify(spend, f)};
        BOOST_CHECK_MESSAGE(result.ok, name + ": " + ScriptErrorString(result.err));
    }
}

} // namespace

static std::ostream& operator<<(std::ostream& os, PQSunsetPhase phase)
{
    switch (phase) {
    case PQSunsetPhase::NONE: return os << "NONE";
    case PQSunsetPhase::A: return os << "A";
    case PQSunsetPhase::B: return os << "B";
    }
    return os << "invalid";
}

BOOST_FIXTURE_TEST_SUITE(pqsunset_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(pqsunset_only_changeable_on_regtest)
{
    for (const auto chain : NOT_REGTEST) {
        for (const std::string value : {"pqsunset:0:9223372036854775807", "pqsunset:-1:9223372036854775807", "pqsunset:-2:9223372036854775807"}) {
            ArgsManager args;
            args.ForceSetArg("-vbparams", value);
            BOOST_CHECK_EXCEPTION(CreateChainParams(args, chain), std::runtime_error, HasReason{"The pqsunset deployment can only be changed on regtest."});
        }
        // The same holds for a caller that builds the parameters without the argument parser.
        CChainParams::DeploymentOptions sunset_on;
        sunset_on.version_bits_parameters[Consensus::DEPLOYMENT_PQ_SUNSET] = {.start_time = Consensus::BIP9Deployment::ALWAYS_ACTIVE, .timeout = Consensus::BIP9Deployment::NO_TIMEOUT, .min_activation_height = 0};
        const auto create{[&]() -> std::unique_ptr<const CChainParams> {
            switch (chain) {
            case ChainType::MAIN: return CChainParams::Main(CChainParams::MainNetOptions{.dep_opts = sunset_on});
            case ChainType::TESTNET: return CChainParams::TestNet(CChainParams::TestNetOptions{.dep_opts = sunset_on});
            case ChainType::TESTNET4: return CChainParams::TestNet4(CChainParams::TestNetOptions{.dep_opts = sunset_on});
            case ChainType::SIGNET: return CChainParams::SigNet(CChainParams::SigNetOptions{.dep_opts = sunset_on});
            case ChainType::PQSIGNET:
            case ChainType::REGTEST: break;
            }
            BOOST_FAIL("unexpected chain type");
            return nullptr;
        }};
        BOOST_CHECK_EXCEPTION(create(), std::runtime_error, HasReason{"The pqsunset deployment can only be changed on regtest."});
        // The pq deployment keeps its own message.
        ArgsManager args;
        args.ForceSetArg("-vbparams", "pq:0:9223372036854775807");
        BOOST_CHECK_EXCEPTION(CreateChainParams(args, chain), std::runtime_error, HasReason{"The pq deployment can only be changed on regtest."});
    }
    BOOST_CHECK_EQUAL(RegTest({"-vbparams=pqsunset:-1:9223372036854775807"})->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_SUNSET].nStartTime,
                      Consensus::BIP9Deployment::ALWAYS_ACTIVE);
}

BOOST_AUTO_TEST_CASE(pqsunset_never_active_by_default)
{
    const MockChain mock{1001};
    for (const auto chain : ALL_CHAINS) {
        const auto params{CreateChainParams(ArgsManager{}, chain)};
        const auto& consensus{params->GetConsensus()};
        const auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_PQ_SUNSET]};
        BOOST_CHECK_EQUAL(deployment.bit, 4);
        BOOST_CHECK_EQUAL(deployment.nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK(!DeploymentEnabled(consensus, Consensus::DEPLOYMENT_PQ_SUNSET));
        BOOST_CHECK_EQUAL(consensus.pq_sunset_phase_a_delay, 160'000);
        BOOST_CHECK_EQUAL(consensus.pq_sunset_phase_b_delay, 105'120);
        VersionBitsCache cache;
        for (const int height : {0, 1000}) {
            BOOST_CHECK(!DeploymentActiveAfter(mock.Prev(height), consensus, Consensus::DEPLOYMENT_PQ_SUNSET, cache));
            BOOST_CHECK_EQUAL(GetPQSunsetPhase(mock.Prev(height), consensus, cache), PQSunsetPhase::NONE);
        }
    }
    const auto regtest_params{CreateChainParams(ArgsManager{}, ChainType::REGTEST)};
    const auto& regtest{regtest_params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_SUNSET]};
    BOOST_CHECK_EQUAL(regtest.threshold, 108);
    BOOST_CHECK_EQUAL(regtest.period, 144);
}

BOOST_AUTO_TEST_CASE(pqsunset_phase_heights)
{
    // Always active: the deployment is active from block 0, so the phases start at the delays.
    const auto params{RegTest({"-vbparams=pqsunset:-1:9223372036854775807", "-pqsunsetphasea=10", "-pqsunsetphaseb=5"})};
    BOOST_CHECK_EQUAL(params->GetConsensus().pq_sunset_phase_a_delay, 10);
    BOOST_CHECK_EQUAL(params->GetConsensus().pq_sunset_phase_b_delay, 5);
    const auto phases{Phases(*params, 40)};
    const auto expected{Expected(40, 10, 15)};
    BOOST_CHECK_EQUAL_COLLECTIONS(phases.begin(), phases.end(), expected.begin(), expected.end());

    // Delays of 0: the genesis block is outside every phase, and Phase B starts at block 1.
    const auto phases_zero{Phases(*RegTest({"-vbparams=pqsunset:-1:9223372036854775807", "-pqsunsetphasea=0", "-pqsunsetphaseb=0"}), 3)};
    const auto expected_zero{Expected(3, 1, 1)};
    BOOST_CHECK_EQUAL_COLLECTIONS(phases_zero.begin(), phases_zero.end(), expected_zero.begin(), expected_zero.end());
}

BOOST_AUTO_TEST_CASE(pqsunset_genesis_outside_phases)
{
    // The genesis block is in no phase, so a node checks it the same way when it starts and when it
    // reindexes. With a Phase A delay of 0, block 1 is the first block of Phase A.
    const auto params{RegTest({"-vbparams=pqsunset:-1:9223372036854775807", "-pqsunsetphasea=0", "-pqsunsetphaseb=5"})};
    VersionBitsCache cache;
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(nullptr, params->GetConsensus(), cache), PQSunsetPhase::NONE);
    const auto phases{Phases(*params, 10)};
    const auto expected{Expected(10, 1, 5)};
    BOOST_CHECK_EQUAL_COLLECTIONS(phases.begin(), phases.end(), expected.begin(), expected.end());
}

BOOST_AUTO_TEST_CASE(pqsunset_phase_at_largest_height)
{
    // The height of the block after the largest one an int holds does not overflow: that block is
    // in Phase B, not before Phase A.
    const auto params{RegTest({"-vbparams=pqsunset:-1:9223372036854775807", "-pqsunsetphasea=0", "-pqsunsetphaseb=0"})};
    CBlockIndex parent;
    parent.nHeight = std::numeric_limits<int>::max();
    VersionBitsCache cache;
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(&parent, params->GetConsensus(), cache), PQSunsetPhase::B);
}

BOOST_AUTO_TEST_CASE(pqsunset_kernel_options_refuse_negative_delays)
{
    // A C++ caller of CChainParams::RegTest sets the delays without the checks of the command line.
    for (const bool phase_a : {true, false}) {
        CChainParams::RegTestOptions options;
        (phase_a ? options.pq_sunset_phase_a_delay : options.pq_sunset_phase_b_delay) = -1;
        BOOST_CHECK_EXCEPTION(CChainParams::RegTest(options), std::runtime_error,
                              HasReason{"The pqsunset phase delays must not be negative."});
    }
    CChainParams::RegTestOptions options;
    options.pq_sunset_phase_a_delay = 0;
    options.pq_sunset_phase_b_delay = 0;
    const auto params{CChainParams::RegTest(options)};
    BOOST_CHECK_EQUAL(params->GetConsensus().pq_sunset_phase_a_delay, 0);
    BOOST_CHECK_EQUAL(params->GetConsensus().pq_sunset_phase_b_delay, 0);
}

BOOST_AUTO_TEST_CASE(pqsunset_needs_pq)
{
    // With pq off, the sunset rules never apply (E5).
    const auto params{RegTest({"-vbparams=pqsunset:-1:9223372036854775807", "-vbparams=pq:-2:9223372036854775807", "-pqsunsetphasea=10", "-pqsunsetphaseb=5"})};
    BOOST_CHECK(params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE);
    BOOST_CHECK(params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_SUNSET].nStartTime == Consensus::BIP9Deployment::ALWAYS_ACTIVE);
    const auto phases{Phases(*params, 40)};
    const auto expected{Expected(40, 40, 40)};
    BOOST_CHECK_EQUAL_COLLECTIONS(phases.begin(), phases.end(), expected.begin(), expected.end());
}

BOOST_AUTO_TEST_CASE(pqsunset_waits_for_pq)
{
    // pqsunset is always active, so Phase A would start at block 10 and Phase B at block 15. pq is
    // signalled and active from block 432 (E5): before that no phase applies, and from block 432
    // on the phase follows from the heights of pqsunset alone (E4), which is Phase B.
    const auto params{RegTest({"-vbparams=pqsunset:-1:9223372036854775807", "-vbparams=pq:0:9223372036854775807", "-pqsunsetphasea=10", "-pqsunsetphaseb=5"})};
    const auto& consensus{params->GetConsensus()};
    BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime, 0);
    BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQ_SUNSET].nStartTime, Consensus::BIP9Deployment::ALWAYS_ACTIVE);
    const MockChain mock{1001};
    VersionBitsCache cache;
    BOOST_CHECK(!DeploymentActiveAfter(mock.Prev(431), consensus, Consensus::DEPLOYMENT_PQ, cache));
    BOOST_CHECK(DeploymentActiveAfter(mock.Prev(432), consensus, Consensus::DEPLOYMENT_PQ, cache));
    const auto phases{Phases(*params, 1001)};
    const auto expected{Expected(1001, 432, 432)};
    BOOST_CHECK_EQUAL_COLLECTIONS(phases.begin(), phases.end(), expected.begin(), expected.end());
}

BOOST_AUTO_TEST_CASE(pqsunset_default_delays)
{
    const auto params{RegTest({"-vbparams=pqsunset:-1:9223372036854775807"})};
    const auto& consensus{params->GetConsensus()};
    const MockChain mock{265'122};
    VersionBitsCache cache;
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(mock.Prev(0), consensus, cache), PQSunsetPhase::NONE);
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(mock.Prev(159'999), consensus, cache), PQSunsetPhase::NONE);
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(mock.Prev(160'000), consensus, cache), PQSunsetPhase::A);
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(mock.Prev(265'119), consensus, cache), PQSunsetPhase::A);
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(mock.Prev(265'120), consensus, cache), PQSunsetPhase::B);
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(mock.Prev(265'121), consensus, cache), PQSunsetPhase::B);
}

BOOST_AUTO_TEST_CASE(pqsunset_counts_from_activation)
{
    // Signalled activation: blocks 0-143 are defined, 144-287 started, 288-431 locked in, and
    // the deployment is active from block 432.
    const MockChain mock{1001};
    const auto check{[&](const std::vector<std::string>& phase_args, int first_a, int first_b) {
        std::vector<std::string> args{"-vbparams=pqsunset:0:9223372036854775807"};
        args.insert(args.end(), phase_args.begin(), phase_args.end());
        const auto params{RegTest(args)};
        VersionBitsCache cache;
        BOOST_CHECK(!DeploymentActiveAfter(mock.Prev(431), params->GetConsensus(), Consensus::DEPLOYMENT_PQ_SUNSET, cache));
        BOOST_CHECK(DeploymentActiveAfter(mock.Prev(432), params->GetConsensus(), Consensus::DEPLOYMENT_PQ_SUNSET, cache));
        const auto phases{Phases(*params, 1001)};
        const auto expected{Expected(1001, first_a, first_b)};
        BOOST_CHECK_EQUAL_COLLECTIONS(phases.begin(), phases.end(), expected.begin(), expected.end());
    }};
    check({"-pqsunsetphasea=10", "-pqsunsetphaseb=5"}, 442, 447);
    check({"-pqsunsetphasea=0", "-pqsunsetphaseb=5"}, 432, 437);
    check({"-pqsunsetphasea=0", "-pqsunsetphaseb=0"}, 432, 432);
    check({"-pqsunsetphasea=200", "-pqsunsetphaseb=300"}, 632, 932);
}

BOOST_AUTO_TEST_CASE(pqsunset_phase_options)
{
    for (const std::string option : {"-pqsunsetphasea", "-pqsunsetphaseb"}) {
        for (const std::string value : {"-1", "2147483648", "", "x", "1.5"}) {
            BOOST_CHECK_EXCEPTION(RegTest({option + "=" + value}), std::runtime_error,
                                  HasReason{"Invalid value (" + value + ") for " + option + "=<blocks>."});
        }
        // The extreme values do not overflow the phase heights.
        const auto params{RegTest({"-vbparams=pqsunset:-1:9223372036854775807", option + "=2147483647"})};
        const auto& consensus{params->GetConsensus()};
        BOOST_CHECK_EQUAL(option == "-pqsunsetphasea" ? consensus.pq_sunset_phase_a_delay : consensus.pq_sunset_phase_b_delay, 2147483647);
        const MockChain mock{2};
        VersionBitsCache cache;
        BOOST_CHECK_EQUAL(GetPQSunsetPhase(mock.Prev(1), consensus, cache), PQSunsetPhase::NONE);
        for (const auto chain : NOT_REGTEST) {
            ArgsManager args;
            args.ForceSetArg(option, "10");
            BOOST_CHECK_EXCEPTION(CreateChainParams(args, chain), std::runtime_error, HasReason{"The pqsunset deployment can only be changed on regtest."});
        }
    }
    const auto both_max{RegTest({"-vbparams=pqsunset:-1:9223372036854775807", "-pqsunsetphasea=2147483647", "-pqsunsetphaseb=2147483647"})};
    const MockChain mock{2};
    VersionBitsCache cache;
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(mock.Prev(1), both_max->GetConsensus(), cache), PQSunsetPhase::NONE);
}

BOOST_AUTO_TEST_CASE(pqsunset_output)
{
    const auto bytes{[](size_t size, uint8_t value) { return std::vector<uint8_t>(size, value); }};
    const auto program{[&](opcodetype version, size_t size) { return CScript() << version << bytes(size, 0x01); }};
    const auto pubkey{bytes(33, 0x02)};
    //! A script of this many OP_TRUE.
    const auto ops{[&](size_t size) { const auto script_bytes{bytes(size, OP_TRUE)}; return CScript(script_bytes.begin(), script_bytes.end()); }};

    // Phase A allows witness programs of version 2 or higher, of any valid length, and scripts that
    // are provably unspendable (E2).
    for (const CScript& script : {
             program(OP_2, 32),
             program(OP_2, 20),
             program(OP_2, 2),
             program(OP_2, 40),
             program(OP_3, 32),
             program(OP_16, 32),
             CScript() << OP_RETURN,
             CScript() << OP_RETURN << bytes(80, 0x01),
             ops(10'001),
         }) {
        BOOST_CHECK_MESSAGE(IsPQSunsetOutput(script), HexStr(script));
    }

    for (const CScript& script : {
             CScript() << pubkey << OP_CHECKSIG,                                                  // P2PK
             CScript() << OP_DUP << OP_HASH160 << bytes(20, 0x01) << OP_EQUALVERIFY << OP_CHECKSIG, // P2PKH
             CScript() << OP_HASH160 << bytes(20, 0x01) << OP_EQUAL,                              // P2SH
             CScript() << OP_1 << pubkey << pubkey << OP_2 << OP_CHECKMULTISIG,                   // bare multisig
             program(OP_0, 20),                                                                   // P2WPKH
             program(OP_0, 32),                                                                   // P2WSH
             program(OP_1, 32),                                                                   // P2TR
             CScript() << OP_1 << std::vector<uint8_t>{0x4e, 0x73},                               // pay-to-anchor
             program(OP_2, 41),                                                                   // too long for a witness program
             CScript(),
             CScript() << OP_TRUE,
             ops(10'000),                                                                         // the largest size that is not unspendable
         }) {
        BOOST_CHECK_MESSAGE(!IsPQSunsetOutput(script), HexStr(script));
    }
}

//! The node's own chainstate manager answers with its parameters.
struct PQSunsetNodeSetup : public TestingSetup {
    PQSunsetNodeSetup()
        : TestingSetup{ChainType::REGTEST, {.extra_args = {"-vbparams=pqsunset:-1:9223372036854775807", "-pqsunsetphasea=1", "-pqsunsetphaseb=1"}}} {}
};

BOOST_FIXTURE_TEST_CASE(pqsunset_phase_of_chainman, PQSunsetNodeSetup)
{
    LOCK(cs_main);
    const ChainstateManager& chainman{*m_node.chainman};
    const CBlockIndex* genesis{chainman.ActiveChain().Genesis()};
    BOOST_REQUIRE(genesis);
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(nullptr, chainman), PQSunsetPhase::NONE);
    BOOST_CHECK_EQUAL(GetPQSunsetPhase(genesis, chainman), PQSunsetPhase::A);
}

//! Where pqsunset can never be active, the node gives the wallet the phase without taking cs_main:
//! a thread that holds cs_main does not hold up the answer.
BOOST_FIXTURE_TEST_CASE(pqsunset_phase_without_cs_main, TestingSetup)
{
    BOOST_REQUIRE(!DeploymentEnabled(*m_node.chainman, Consensus::DEPLOYMENT_PQ_SUNSET));
    std::future<int> answer;
    {
        LOCK(cs_main);
        answer = std::async(std::launch::async, [&] { return m_node.chain->pqSunsetPhase(); });
        BOOST_CHECK(answer.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    }
    BOOST_CHECK_EQUAL(answer.get(), static_cast<int>(PQSunsetPhase::NONE));
}

BOOST_AUTO_TEST_CASE(pqsunset_flag_fails_signatures)
{
    BOOST_CHECK_EQUAL(ScriptErrorString(SCRIPT_ERR_SIG_SUNSET), "ECDSA and Schnorr signatures are no longer accepted");
    BOOST_CHECK(ScriptFlagNamesToEnum().at("PQ_SUNSET") == SCRIPT_VERIFY_PQ_SUNSET);

    const CKey a{GenerateRandomKey()}, b{GenerateRandomKey()}, c{GenerateRandomKey()};
    const std::string A{EncodeSecret(a)}, B{EncodeSecret(b)}, C{EncodeSecret(c)};
    //! Public keys only, so that the signer cannot sign with them.
    const std::string PB{HexStr(b.GetPubKey())}, PC{HexStr(c.GetPubKey())};
    const std::string XA{HexStr(XOnlyPubKey{a.GetPubKey()})};
    //! A Taproot internal key without its private key, so that only the script path can be signed.
    const std::string NUMS{HexStr(XOnlyPubKey{GenerateRandomKey().GetPubKey()})};

    // Base scripts (bare and P2SH).
    CheckSunsetFails("P2PK", SignedSpend("pk(" + A + ")"));
    CheckSunsetFails("P2PKH", SignedSpend("pkh(" + A + ")"));
    CheckSunsetFails("bare 1-of-2 OP_CHECKMULTISIG", SignedSpend("multi(1," + A + "," + PB + ")"));
    CheckSunsetFails("P2SH 2-of-3 OP_CHECKMULTISIG", SignedSpend("sh(multi(2," + A + "," + B + "," + PC + "))"));
    CheckSunsetFails("P2SH OP_CHECKSIGVERIFY", P2SHSpend(CScript() << ToByteVector(a.GetPubKey()) << OP_CHECKSIGVERIFY << OP_1, a));
    CheckSunsetFails("P2SH 1-of-2 OP_CHECKMULTISIGVERIFY",
                     P2SHSpend(CScript() << OP_1 << ToByteVector(a.GetPubKey()) << ToByteVector(b.GetPubKey()) << OP_2 << OP_CHECKMULTISIGVERIFY << OP_1, a, CScript() << OP_0));

    // Witness v0 scripts.
    CheckSunsetFails("P2WPKH", SignedSpend("wpkh(" + A + ")"));
    CheckSunsetFails("P2WSH 1-of-2 OP_CHECKMULTISIG", SignedSpend("wsh(multi(1," + A + "," + PB + "))"));
    // The VERIFY scripts end in OP_1, so the opcode under test checks the only signature.
    CheckSunsetFails("P2WSH OP_CHECKSIGVERIFY", SignedSpend("wsh(and_v(v:pk(" + A + "),1))"));
    CheckSunsetFails("P2WSH OP_CHECKMULTISIGVERIFY", SignedSpend("wsh(and_v(v:multi(1," + A + "," + PB + "),1))"));

    // Taproot: the key path, and tapscript.
    CheckSunsetFails("P2TR key path", SignedSpend("tr(" + A + ")"));
    CheckSunsetFails("P2TR script path OP_CHECKSIG", SignedSpend("tr(" + NUMS + ",pk(" + A + "))"));
    CheckSunsetFails("P2TR script path OP_CHECKSIGVERIFY", SignedSpend("tr(" + NUMS + ",and_v(v:pk(" + A + "),1))"));
    // `<XA> OP_CHECKSIG <B> OP_CHECKSIGADD 1 OP_NUMEQUAL` with an empty signature for XA, which is
    // allowed, and a signature for B, which OP_CHECKSIGADD checks.
    const Spend checksigadd{SignedSpend("tr(" + NUMS + ",multi_a(1," + XA + "," + B + "))")};
    BOOST_REQUIRE_EQUAL(checksigadd.tx.vin[0].scriptWitness.stack.size(), 4U);
    BOOST_CHECK(checksigadd.tx.vin[0].scriptWitness.stack[1].empty());
    CheckSunsetFails("P2TR script path 1-of-2 OP_CHECKSIGADD", checksigadd);

    // Tapscript in a P2MR leaf.
    const Spend p2mr_schnorr{SignedSpend(P2MR_DESCRIPTOR, {.p2mr_active = true, .p2mr_leaf = P2MRLeaf::SCHNORR})};
    BOOST_CHECK_EQUAL(p2mr_schnorr.tx.vin[0].scriptWitness.stack.at(0).size(), 64U);
    CheckSunsetFails("P2MR Schnorr leaf", p2mr_schnorr);
}

BOOST_AUTO_TEST_CASE(pqsunset_flag_keeps_other_spends)
{
    const CPubKey key{GenerateRandomKey().GetPubKey()};
    const valtype xkey{ToByteVector(XOnlyPubKey{key})};

    // OP_CHECKSLHDSA is not affected.
    const Spend p2mr_slhdsa{SignedSpend(P2MR_DESCRIPTOR, {.p2mr_active = true, .p2mr_leaf = P2MRLeaf::SLHDSA})};
    BOOST_CHECK_EQUAL(p2mr_slhdsa.tx.vin[0].scriptWitness.stack.at(0).size(), SLHDSA_SIGNATURE_SIZE);
    CheckSunsetValid("P2MR SLH-DSA leaf", p2mr_slhdsa);

    // No signature opcode.
    const valtype preimage{0x01, 0x02, 0x03};
    uint256 hash;
    CSHA256().Write(preimage.data(), preimage.size()).Finalize(hash.begin());
    CheckSunsetValid("P2WSH OP_SHA256 <h> OP_EQUAL", WitnessScriptSpend(CScript() << OP_SHA256 << ToByteVector(hash) << OP_EQUAL, {preimage}));

    // An empty signature is a failed check, as without the flag.
    Spend bare_empty{CScript() << ToByteVector(key) << OP_CHECKSIG << OP_NOT};
    bare_empty.tx.vin[0].scriptSig = CScript() << OP_0;
    CheckSunsetValid("bare <empty> <key> OP_CHECKSIG OP_NOT", bare_empty);
    CheckSunsetValid("P2WSH <empty> <key> OP_CHECKSIG OP_NOT", WitnessScriptSpend(CScript() << ToByteVector(key) << OP_CHECKSIG << OP_NOT, {{}}));
    CheckSunsetValid("Tapscript <empty> <key> OP_CHECKSIG OP_NOT", TapscriptSpend(CScript() << xkey << OP_CHECKSIG << OP_NOT, {{}}));
    CheckSunsetValid("Tapscript <empty> <key> OP_CHECKSIGADD OP_0 OP_NUMEQUAL", TapscriptSpend(CScript() << OP_0 << xkey << OP_CHECKSIGADD << OP_0 << OP_NUMEQUAL, {{}}));
    // 0-of-n consumes no signature argument; the extra element it consumes is not a signature.
    CheckSunsetValid("P2WSH 0-of-1 OP_CHECKMULTISIG", WitnessScriptSpend(CScript() << OP_0 << ToByteVector(key) << OP_1 << OP_CHECKMULTISIG, {{}}));
    Spend bare_zero_of_one{CScript() << OP_0 << ToByteVector(key) << OP_1 << OP_CHECKMULTISIG};
    bare_zero_of_one.tx.vin[0].scriptSig = CScript() << OP_0;
    CheckSunsetValid("bare 0-of-1 OP_CHECKMULTISIG", bare_zero_of_one);
}

BOOST_AUTO_TEST_CASE(pqsunset_flag_comes_before_key_and_signature_checks)
{
    const valtype not_a_key(33, 0x05);
    const valtype not_a_sig{0x01};

    // A non-empty signature fails the script even where the check would fail and the script continue,
    // whatever the public key. Without NULLFAIL, DERSIG and STRICTENC each of these is valid.
    const script_verify_flags lax{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS};
    CheckSunsetFails("P2WSH OP_CHECKSIG with an invalid key", WitnessScriptSpend(CScript() << not_a_key << OP_CHECKSIG << OP_NOT, {not_a_sig}), lax);
    CheckSunsetFails("P2WSH OP_CHECKMULTISIG with an invalid key",
                     WitnessScriptSpend(CScript() << OP_1 << not_a_key << OP_1 << OP_CHECKMULTISIG << OP_NOT, {{}, not_a_sig}), lax);
    // Any signature argument of OP_CHECKMULTISIG counts, also one that the opcode would not reach:
    // the first, empty, signature fails and leaves fewer keys than signatures.
    CheckSunsetFails("P2WSH 2-of-2 OP_CHECKMULTISIG with a second non-empty signature",
                     WitnessScriptSpend(CScript() << OP_2 << not_a_key << not_a_key << OP_2 << OP_CHECKMULTISIG << OP_NOT, {{}, not_a_sig, {}}), lax);

    // An unknown public key type in tapscript succeeds without a check, and is only discouraged.
    const Spend unknown_key{TapscriptSpend(CScript() << not_a_key << OP_CHECKSIG, {not_a_sig})};
    CheckSunsetFails("Tapscript OP_CHECKSIG with an unknown public key type", unknown_key, PQ_CONSENSUS_FLAGS);
    const Spend unknown_key_add{TapscriptSpend(CScript() << OP_0 << not_a_key << OP_CHECKSIGADD, {not_a_sig})};
    CheckSunsetFails("Tapscript OP_CHECKSIGADD with an unknown public key type", unknown_key_add, PQ_CONSENSUS_FLAGS);

    // With the encoding rules of the mempool these spends fail without the flag, for the key or the
    // signature, and with the flag for the signature being there.
    const std::vector<std::pair<Spend, ScriptError>> spends{
        {WitnessScriptSpend(CScript() << not_a_key << OP_CHECKSIG << OP_NOT, {not_a_sig}), SCRIPT_ERR_SIG_DER},
        {WitnessScriptSpend(CScript() << OP_1 << not_a_key << OP_1 << OP_CHECKMULTISIG << OP_NOT, {{}, not_a_sig}), SCRIPT_ERR_SIG_DER},
        {unknown_key, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE},
    };
    for (const auto& [spend, error] : spends) {
        const auto without{Verify(spend, PQ_STANDARD_FLAGS)};
        BOOST_CHECK(!without.ok);
        BOOST_CHECK_EQUAL(ScriptErrorString(without.err), ScriptErrorString(error));
        const auto with{Verify(spend, PQ_STANDARD_FLAGS | SCRIPT_VERIFY_PQ_SUNSET)};
        BOOST_CHECK(!with.ok);
        BOOST_CHECK_EQUAL(ScriptErrorString(with.err), ScriptErrorString(SCRIPT_ERR_SIG_SUNSET));
    }

    // Every Taproot key path spend fails, also one with an invalid signature.
    Spend key_path{GetScriptForDestination(WitnessV1Taproot{XOnlyPubKey{GenerateRandomKey().GetPubKey()}})};
    key_path.tx.vin[0].scriptWitness.stack = {valtype(64, 0x01)};
    const auto with{Verify(key_path, PQ_CONSENSUS_FLAGS | SCRIPT_VERIFY_PQ_SUNSET)};
    BOOST_CHECK(!with.ok);
    BOOST_CHECK_EQUAL(ScriptErrorString(with.err), ScriptErrorString(SCRIPT_ERR_SIG_SUNSET));
}

BOOST_AUTO_TEST_SUITE_END()
