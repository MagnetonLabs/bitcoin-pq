// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <deploymentstatus.h>
#include <kernel/chainparams.h>
#include <kernel/messagestartchars.h>
#include <key.h>
#include <node/utxo_snapshot.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <signet.h>
#include <streams.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <ios>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

//! The challenge of the public pqsignet network: OP_1 <key 1> <key 2> OP_2 OP_CHECKMULTISIG.
const std::string PQSIGNET_CHALLENGE{"512102579770a70cf684e72bf32d7ba571d82bf049b47af58fec6e79dec0f5d22cdda12103839a255e1529474140392c77fac444dc997043b11ce7b99115607c703d7ce75552ae"};
//! The first four bytes of the double SHA-256 of that challenge, with its length byte.
constexpr MessageStartChars PQSIGNET_MESSAGE_START{0x12, 0xc7, 0xa0, 0x18};
const uint256 PQSIGNET_GENESIS{"000002cdde96f6f31755c916c475f267d3ded6a8d6fab24099e1d2a9f941d58a"};

constexpr auto OTHER_CHAINS{std::to_array({ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET})};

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
            block.nTime = 1'796'515'200 + 600 * height;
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

//! Parameters of `chain` for the given command line arguments.
std::unique_ptr<const CChainParams> ParamsFor(ChainType chain, const std::vector<std::string>& args_in)
{
    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    std::vector<const char*> argv{"bitcoind"};
    for (const auto& arg : args_in) argv.push_back(arg.c_str());
    std::string error;
    BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
    return CreateChainParams(args, chain);
}

struct ConfigArgsManager : public ArgsManager {
    using ArgsManager::ReadConfigString;
};

//! A block with a coinbase that holds a witness commitment, and one more transaction.
CBlock UnsignedBlock()
{
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{}, CScript{} << 1 << OP_0);
    std::vector<uint8_t> commitment{0xaa, 0x21, 0xa9, 0xed};
    commitment.resize(commitment.size() + 32, 0x5a);
    coinbase.vout.emplace_back(0, CScript{} << OP_RETURN << commitment);
    CMutableTransaction other;
    other.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    other.vout.emplace_back(1, CScript{} << OP_TRUE);

    CBlock block;
    block.nVersion = VERSIONBITS_TOP_BITS;
    block.nTime = 1'796'515'800;
    block.nBits = 0x1e0377ae;
    block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));
    block.vtx.push_back(MakeTransactionRef(std::move(other)));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

//! Give `block` the signet solution of BIP 325 for `challenge`, a bare 1-of-n OP_CHECKMULTISIG,
//! signed by `key`. As contrib/signet/miner does, the commitment first gets the signet header
//! without data, which is what the signature commits to, then the header followed by the solution.
void SignBlock(CBlock& block, const CScript& challenge, const CKey& key)
{
    static constexpr std::array<uint8_t, 4> SIGNET_HEADER{0xec, 0xc7, 0xda, 0xa2};
    CMutableTransaction coinbase{*block.vtx.at(0)};
    const CScript commitment{coinbase.vout.at(0).scriptPubKey};

    coinbase.vout.at(0).scriptPubKey = CScript{commitment} << std::vector<uint8_t>{SIGNET_HEADER.begin(), SIGNET_HEADER.end()};
    block.vtx.at(0) = MakeTransactionRef(coinbase);
    const std::optional<SignetTxs> txs{SignetTxs::Create(block, challenge)};
    BOOST_REQUIRE(txs);

    const uint256 sighash{SignatureHash(challenge, txs->m_to_sign, 0, SIGHASH_ALL, txs->m_to_spend.vout[0].nValue, SigVersion::BASE)};
    std::vector<uint8_t> signature;
    BOOST_REQUIRE(key.Sign(sighash, signature));
    signature.push_back(SIGHASH_ALL);
    const CScript script_sig{CScript{} << OP_0 << signature};

    std::vector<uint8_t> section{SIGNET_HEADER.begin(), SIGNET_HEADER.end()};
    VectorWriter{section, section.size()} << script_sig << std::vector<std::vector<uint8_t>>{};
    coinbase.vout.at(0).scriptPubKey = CScript{commitment} << section;
    block.vtx.at(0) = MakeTransactionRef(coinbase);
    block.hashMerkleRoot = BlockMerkleRoot(block);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqsignet_tests, BasicTestingSetup)

//! (a) The name of the network, how it is chosen and its config file section.
BOOST_AUTO_TEST_CASE(pqsignet_name)
{
    BOOST_REQUIRE(ChainTypeFromString("pqsignet") == ChainType::PQSIGNET);
    BOOST_CHECK_EQUAL(ChainTypeToString(ChainType::PQSIGNET), "pqsignet");
    BOOST_CHECK_EQUAL(ChainTypeToString(*ChainTypeFromString("pqsignet")), "pqsignet");

    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    std::string error;
    const std::array chain_argv{"bitcoind", "-chain=pqsignet"};
    BOOST_REQUIRE(args.ParseParameters(chain_argv.size(), chain_argv.data(), error));
    BOOST_CHECK(args.GetChainType() == ChainType::PQSIGNET);

    // There is no -pqsignet flag.
    ArgsManager no_flag;
    SetupChainParamsBaseOptions(no_flag);
    const std::array flag_argv{"bitcoind", "-pqsignet"};
    BOOST_CHECK(!no_flag.ParseParameters(flag_argv.size(), flag_argv.data(), error));
    BOOST_CHECK_EQUAL(error, "Invalid parameter -pqsignet");

    // The config file section is [pqsignet]; [signet] does not apply to it. -dbcache is set in
    // [signet] only, and is seen by signet but not by pqsignet.
    const std::string conf{"[signet]\nport=1\ndbcache=5\n[pqsignet]\nport=2\n"};
    for (const std::string network : {"pqsignet", "signet"}) {
        ConfigArgsManager config;
        config.AddArg("-port", "", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::OPTIONS);
        config.AddArg("-dbcache", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        BOOST_REQUIRE(config.ReadConfigString(conf));
        BOOST_CHECK(config.GetUnrecognizedSections().empty());
        config.SelectConfigNetwork(network);
        BOOST_CHECK_EQUAL(config.GetArg("-port", ""), network == "pqsignet" ? "2" : "1");
        BOOST_CHECK_EQUAL(config.GetArg("-dbcache", "none"), network == "pqsignet" ? "none" : "5");
    }
}

//! (b) The default parameters.
BOOST_AUTO_TEST_CASE(pqsignet_default_params)
{
    const auto params{CreateChainParams(ArgsManager{}, ChainType::PQSIGNET)};
    const auto signet{CreateChainParams(ArgsManager{}, ChainType::SIGNET)};
    const auto& consensus{params->GetConsensus()};
    const auto& signet_consensus{signet->GetConsensus()};

    BOOST_CHECK(params->GetChainType() == ChainType::PQSIGNET);
    BOOST_CHECK_EQUAL(params->GetChainTypeString(), "pqsignet");
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, PQSIGNET_GENESIS);
    BOOST_CHECK_EQUAL(params->GenesisBlock().GetHash(), PQSIGNET_GENESIS);
    BOOST_CHECK_EQUAL(params->GenesisBlock().nTime, 1796515200U);
    BOOST_CHECK_EQUAL(params->GenesisBlock().nNonce, 11012615U);
    BOOST_CHECK(consensus.hashGenesisBlock != signet_consensus.hashGenesisBlock);
    BOOST_CHECK(consensus.signet_blocks);
    BOOST_CHECK_EQUAL(HexStr(consensus.signet_challenge), PQSIGNET_CHALLENGE);
    BOOST_CHECK(params->MessageStart() == PQSIGNET_MESSAGE_START);
    BOOST_CHECK(params->MessageStart() != signet->MessageStart());
    BOOST_CHECK(GetNetworkForMagic(PQSIGNET_MESSAGE_START) == ChainType::PQSIGNET);
    BOOST_CHECK(GetNetworkForMagic(signet->MessageStart()) == ChainType::SIGNET);
    BOOST_CHECK_EQUAL(params->GetDefaultPort(), 39333);
    const auto base{CreateBaseChainParams(ChainType::PQSIGNET)};
    BOOST_CHECK_EQUAL(base->DataDir(), "pqsignet");
    BOOST_CHECK_EQUAL(base->RPCPort(), 39332);

    // Every consensus number but the deployments pq and pqsunset is signet's (F4).
    BOOST_CHECK_EQUAL(consensus.nSubsidyHalvingInterval, signet_consensus.nSubsidyHalvingInterval);
    BOOST_CHECK_EQUAL(consensus.BIP34Height, signet_consensus.BIP34Height);
    BOOST_CHECK_EQUAL(consensus.BIP65Height, signet_consensus.BIP65Height);
    BOOST_CHECK_EQUAL(consensus.BIP66Height, signet_consensus.BIP66Height);
    BOOST_CHECK_EQUAL(consensus.CSVHeight, signet_consensus.CSVHeight);
    BOOST_CHECK_EQUAL(consensus.SegwitHeight, signet_consensus.SegwitHeight);
    BOOST_CHECK_EQUAL(consensus.powLimit, signet_consensus.powLimit);
    BOOST_CHECK_EQUAL(consensus.nPowTargetSpacing, 600);
    BOOST_CHECK_EQUAL(consensus.nPowTargetSpacing, signet_consensus.nPowTargetSpacing);
    BOOST_CHECK_EQUAL(consensus.nPowTargetTimespan, signet_consensus.nPowTargetTimespan);
    BOOST_CHECK_EQUAL(consensus.fPowAllowMinDifficultyBlocks, signet_consensus.fPowAllowMinDifficultyBlocks);
    BOOST_CHECK_EQUAL(consensus.fPowNoRetargeting, signet_consensus.fPowNoRetargeting);
    BOOST_CHECK_EQUAL(consensus.enforce_BIP94, signet_consensus.enforce_BIP94);
    BOOST_CHECK_EQUAL(consensus.pq_sunset_phase_a_delay, signet_consensus.pq_sunset_phase_a_delay);
    BOOST_CHECK_EQUAL(consensus.pq_sunset_phase_b_delay, signet_consensus.pq_sunset_phase_b_delay);
    BOOST_CHECK_EQUAL(params->GenesisBlock().nBits, signet->GenesisBlock().nBits);

    // Addresses and keys as on every test network (F5); coin type 1 follows from IsTestChain().
    BOOST_CHECK_EQUAL(params->Bech32HRP(), "tb");
    BOOST_CHECK(params->IsTestChain());
    for (const auto type : {CChainParams::PUBKEY_ADDRESS, CChainParams::SCRIPT_ADDRESS, CChainParams::SECRET_KEY, CChainParams::EXT_PUBLIC_KEY, CChainParams::EXT_SECRET_KEY}) {
        BOOST_CHECK(params->Base58Prefix(type) == signet->Base58Prefix(type));
    }

    // What the default signet has and pqsignet does not.
    BOOST_CHECK(params->FixedSeeds().empty());
    BOOST_CHECK(params->DNSSeeds() == std::vector<std::string>{"seed.pqsignet.magneton.io."});
    BOOST_CHECK(params->GetAvailableSnapshotHeights().empty());
    BOOST_CHECK(consensus.nMinimumChainWork == uint256{});
    BOOST_CHECK(consensus.defaultAssumeValid == uint256{});
    BOOST_CHECK_EQUAL(params->TxData().nTime, 0);
    BOOST_CHECK_EQUAL(params->TxData().tx_count, 0U);
    BOOST_CHECK_EQUAL(params->TxData().dTxRate, 0);
    BOOST_CHECK_EQUAL(params->AssumedBlockchainSize(), 1U);
    BOOST_CHECK_EQUAL(params->AssumedChainStateSize(), 1U);
    BOOST_CHECK_EQUAL(params->HeadersSync().commitment_period, signet->HeadersSync().commitment_period);
    BOOST_CHECK_EQUAL(params->HeadersSync().redownload_buffer_size, signet->HeadersSync().redownload_buffer_size);
    BOOST_CHECK(!params->DefaultConsistencyChecks());
    BOOST_CHECK(!params->IsMockableChain());
}

//! (c) pq and pqshrincs are active from block 1, pqsunset is not.
BOOST_AUTO_TEST_CASE(pqsignet_deployments)
{
    const MockChain mock{1001};
    const auto params{CreateChainParams(ArgsManager{}, ChainType::PQSIGNET)};
    const auto& consensus{params->GetConsensus()};
    BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime, Consensus::BIP9Deployment::ALWAYS_ACTIVE);
    BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQ_SUNSET].nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
    BOOST_CHECK(DeploymentEnabled(consensus, Consensus::DEPLOYMENT_PQ));
    BOOST_CHECK(!DeploymentEnabled(consensus, Consensus::DEPLOYMENT_PQ_SUNSET));
    BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQ_SHRINCS].bit, 1);
    BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_PQ_SHRINCS].nStartTime, Consensus::BIP9Deployment::ALWAYS_ACTIVE);
    BOOST_CHECK(DeploymentEnabled(consensus, Consensus::DEPLOYMENT_PQ_SHRINCS));
    VersionBitsCache cache;
    for (const int height : {1, 1000}) {
        BOOST_CHECK(DeploymentActiveAfter(mock.Prev(height), consensus, Consensus::DEPLOYMENT_PQ, cache));
        BOOST_CHECK(!DeploymentActiveAfter(mock.Prev(height), consensus, Consensus::DEPLOYMENT_PQ_SUNSET, cache));
        BOOST_CHECK(DeploymentActiveAfter(mock.Prev(height), consensus, Consensus::DEPLOYMENT_PQ_SHRINCS, cache));
        BOOST_CHECK(GetPQSunsetPhase(mock.Prev(height), consensus, cache) == PQSunsetPhase::NONE);
    }
}

//! (d) The pq, pqsunset and pqshrincs deployments stay never active on the four other public networks.
BOOST_AUTO_TEST_CASE(pqsignet_other_networks_unchanged)
{
    // Every block signals every bit, so a deployment that could start would be active after two periods.
    const MockChain mock{2 * 2016 + 2};
    for (const auto chain : OTHER_CHAINS) {
        const auto params{CreateChainParams(ArgsManager{}, chain)};
        const auto& consensus{params->GetConsensus()};
        BOOST_CHECK(!consensus.signet_blocks || chain == ChainType::SIGNET);
        BOOST_CHECK(!DeploymentEnabled(consensus, Consensus::DEPLOYMENT_PQ));
        BOOST_CHECK(!DeploymentEnabled(consensus, Consensus::DEPLOYMENT_PQ_SHRINCS));
        VersionBitsCache cache;
        for (const int height : {0, 1, 2 * 2016 + 1}) {
            BOOST_CHECK(!DeploymentActiveAfter(mock.Prev(height), consensus, Consensus::DEPLOYMENT_PQ, cache));
            BOOST_CHECK(!DeploymentActiveAfter(mock.Prev(height), consensus, Consensus::DEPLOYMENT_PQ_SUNSET, cache));
            BOOST_CHECK(!DeploymentActiveAfter(mock.Prev(height), consensus, Consensus::DEPLOYMENT_PQ_SHRINCS, cache));
        }
        BOOST_CHECK(GetNetworkForMagic(params->MessageStart()) == chain);
    }
}

//! (e) The deployments pq, pqsunset and pqshrincs cannot be changed on pqsignet.
BOOST_AUTO_TEST_CASE(pqsignet_deployments_not_changeable)
{
    BOOST_CHECK_EXCEPTION(ParamsFor(ChainType::PQSIGNET, {"-vbparams=pq:0:1"}), std::runtime_error, HasReason{"The pq deployment can only be changed on regtest."});
    BOOST_CHECK_EXCEPTION(ParamsFor(ChainType::PQSIGNET, {"-vbparams=pqsunset:0:1"}), std::runtime_error, HasReason{"The pqsunset deployment can only be changed on regtest."});
    BOOST_CHECK_EXCEPTION(ParamsFor(ChainType::PQSIGNET, {"-vbparams=pqshrincs:0:1"}), std::runtime_error, HasReason{"The pqshrincs deployment can only be changed on regtest."});
    BOOST_CHECK_EXCEPTION(ParamsFor(ChainType::PQSIGNET, {"-pqsunsetphasea=10"}), std::runtime_error, HasReason{"The pqsunset deployment can only be changed on regtest."});
    BOOST_CHECK_EXCEPTION(ParamsFor(ChainType::PQSIGNET, {"-pqsunsetphaseb=10"}), std::runtime_error, HasReason{"The pqsunset deployment can only be changed on regtest."});

    // The same holds for a caller that builds the parameters without the argument parser.
    for (const auto& [deployment, reason] : {std::pair{Consensus::DEPLOYMENT_PQ, "The pq deployment can only be changed on regtest."},
                                             std::pair{Consensus::DEPLOYMENT_PQ_SUNSET, "The pqsunset deployment can only be changed on regtest."},
                                             std::pair{Consensus::DEPLOYMENT_PQ_SHRINCS, "The pqshrincs deployment can only be changed on regtest."}}) {
        CChainParams::SigNetOptions options;
        options.dep_opts.version_bits_parameters[deployment] = {.start_time = Consensus::BIP9Deployment::NEVER_ACTIVE, .timeout = Consensus::BIP9Deployment::NO_TIMEOUT, .min_activation_height = 0};
        BOOST_CHECK_EXCEPTION(CChainParams::PQSigNet(options), std::runtime_error, HasReason{reason});
    }
}

//! (f) Another challenge makes another network, with pq and pqshrincs still active (F3a).
BOOST_AUTO_TEST_CASE(pqsignet_other_challenge)
{
    const MockChain mock{2};
    const auto params{ParamsFor(ChainType::PQSIGNET, {"-signetchallenge=51", "-signetseednode=127.0.0.1:12345"})};
    const auto& consensus{params->GetConsensus()};
    BOOST_CHECK(consensus.signet_challenge == std::vector<uint8_t>{OP_TRUE});
    BOOST_CHECK(params->MessageStart() != PQSIGNET_MESSAGE_START);
    BOOST_CHECK(!GetNetworkForMagic(params->MessageStart()));
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, PQSIGNET_GENESIS);
    BOOST_CHECK(params->DNSSeeds() == std::vector<std::string>{"127.0.0.1:12345"});
    BOOST_CHECK_EQUAL(params->GetDefaultPort(), 39333);
    VersionBitsCache cache;
    BOOST_CHECK(DeploymentActiveAfter(mock.Prev(1), consensus, Consensus::DEPLOYMENT_PQ, cache));
    BOOST_CHECK(!DeploymentActiveAfter(mock.Prev(1), consensus, Consensus::DEPLOYMENT_PQ_SUNSET, cache));
    BOOST_CHECK(DeploymentActiveAfter(mock.Prev(1), consensus, Consensus::DEPLOYMENT_PQ_SHRINCS, cache));

    // Without a seed node, a network with another challenge has no seeds.
    BOOST_CHECK(ParamsFor(ChainType::PQSIGNET, {"-signetchallenge=51"})->DNSSeeds().empty());
}

//! The two signet options change nothing on main, as in v32.1.
BOOST_AUTO_TEST_CASE(pqsignet_options_ignored_on_main)
{
    const auto main_default{CChainParams::Main()};
    const auto main_params{ParamsFor(ChainType::MAIN, {"-signetchallenge=51", "-signetseednode=127.0.0.1:12345"})};
    BOOST_CHECK(!main_params->GetConsensus().signet_blocks);
    BOOST_CHECK(main_params->GetConsensus().signet_challenge.empty());
    BOOST_CHECK(main_params->MessageStart() == main_default->MessageStart());
    BOOST_CHECK_EQUAL(main_params->GetConsensus().hashGenesisBlock, main_default->GetConsensus().hashGenesisBlock);
    BOOST_CHECK(main_params->DNSSeeds() == main_default->DNSSeeds());
    BOOST_CHECK_EQUAL(main_params->GetDefaultPort(), main_default->GetDefaultPort());
}

//! A snapshot made for pqsignet is named as such when loaded on another network; one made for a
//! network with another challenge is still unrecognized.
BOOST_AUTO_TEST_CASE(pqsignet_snapshot_network)
{
    const auto read_on_main{[](const MessageStartChars& snapshot_magic) {
        DataStream stream{};
        stream << node::SnapshotMetadata{snapshot_magic, uint256::ONE, 1};
        node::SnapshotMetadata metadata{CChainParams::Main()->MessageStart()};
        stream >> metadata;
    }};
    BOOST_CHECK_EXCEPTION(read_on_main(PQSIGNET_MESSAGE_START), std::ios_base::failure,
                          HasReason{"The network of the snapshot (pqsignet) does not match the network of this node (main)."});
    const auto other_challenge{ParamsFor(ChainType::PQSIGNET, {"-signetchallenge=51"})};
    BOOST_CHECK_EXCEPTION(read_on_main(other_challenge->MessageStart()), std::ios_base::failure,
                          HasReason{"This snapshot has been created for an unrecognized network. This could be a custom signet, a new testnet or possibly caused by data corruption."});
}

//! (g) A block is valid when signed by either key of a 1-of-2 challenge, and only then.
BOOST_AUTO_TEST_CASE(pqsignet_block_signature)
{
    const CKey key1{GenerateRandomKey()};
    const CKey key2{GenerateRandomKey()};
    const CKey key3{GenerateRandomKey()};
    const CScript challenge{CScript{} << OP_1 << ToByteVector(key1.GetPubKey()) << ToByteVector(key2.GetPubKey()) << OP_2 << OP_CHECKMULTISIG};
    CChainParams::SigNetOptions options;
    options.challenge.emplace(challenge.begin(), challenge.end());
    const auto params{CChainParams::PQSigNet(options)};
    const auto& consensus{params->GetConsensus()};

    const CBlock unsigned_block{UnsignedBlock()};
    BOOST_CHECK(!CheckSignetBlockSolution(unsigned_block, consensus));

    for (const CKey* key : {&key1, &key2}) {
        CBlock block{unsigned_block};
        SignBlock(block, challenge, *key);
        BOOST_CHECK(CheckSignetBlockSolution(block, consensus));
        // The solution commits to the block: another time makes it invalid.
        block.nTime += 1;
        BOOST_CHECK(!CheckSignetBlockSolution(block, consensus));
    }

    CBlock third{unsigned_block};
    SignBlock(third, challenge, key3);
    BOOST_CHECK(!CheckSignetBlockSolution(third, consensus));

    // A block signed for the test challenge is not valid on the public pqsignet network.
    CBlock signed_block{unsigned_block};
    SignBlock(signed_block, challenge, key2);
    BOOST_CHECK(!CheckSignetBlockSolution(signed_block, CChainParams::PQSigNet()->GetConsensus()));
}

BOOST_AUTO_TEST_SUITE_END()
