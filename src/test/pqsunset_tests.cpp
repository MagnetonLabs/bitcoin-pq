// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <consensus/params.h>
#include <consensus/tx_check.h>
#include <deploymentstatus.h>
#include <kernel/chainparams.h>
#include <script/script.h>
#include <sync.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <validation.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <memory>
#include <ostream>
#include <stdexcept>
#include <string>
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

    // Delays of 0: Phase B from the genesis block.
    const auto phases_zero{Phases(*RegTest({"-vbparams=pqsunset:-1:9223372036854775807", "-pqsunsetphasea=0", "-pqsunsetphaseb=0"}), 3)};
    const auto expected_zero{Expected(3, 0, 0)};
    BOOST_CHECK_EQUAL_COLLECTIONS(phases_zero.begin(), phases_zero.end(), expected_zero.begin(), expected_zero.end());
}

BOOST_AUTO_TEST_CASE(pqsunset_needs_pq)
{
    // With pq off, the sunset rules never apply (E5).
    const auto params{RegTest({"-vbparams=pqsunset:-1:9223372036854775807", "-vbparams=pq:-2:9223372036854775807", "-pqsunsetphasea=10", "-pqsunsetphaseb=5"})};
    BOOST_CHECK(params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE);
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

BOOST_AUTO_TEST_SUITE_END()
