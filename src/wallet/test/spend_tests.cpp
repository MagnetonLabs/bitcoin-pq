// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/tx_check.h>
#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <key.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <script/solver.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/walletdb.h>

#include <array>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(spend_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(max_signed_input_size_uses_external_outpoint)
{
    const CKey key{GenerateRandomKey()};
    FillableSigningProvider provider;
    BOOST_REQUIRE(provider.AddKey(key));

    const CTxOut txout{COIN, GetScriptForDestination(PKHash{key.GetPubKey()})};
    const COutPoint outpoint{Txid{}, 0};
    CCoinControl coin_control;
    coin_control.Select(outpoint).SetTxOut(txout);

    const int low_r{CalculateMaximumSignedInputSize(txout, COutPoint{}, &provider, /*can_grind_r=*/true, &coin_control)};
    const int high_r{CalculateMaximumSignedInputSize(txout, outpoint, &provider, /*can_grind_r=*/true, &coin_control)};
    BOOST_CHECK_EQUAL(high_r, low_r + 1);
}

BOOST_FIXTURE_TEST_CASE(SubtractFee, TestChain100Setup)
{
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);

    // Check that a subtract-from-recipient transaction slightly less than the
    // coinbase input amount does not create a change output (because it would
    // be uneconomical to add and spend the output), and make sure it pays the
    // leftover input amount which would have been change to the recipient
    // instead of the miner.
    auto check_tx = [&wallet](CAmount leftover_input_amount) {
        CRecipient recipient{PubKeyDestination({}), 50 * COIN - leftover_input_amount, /*subtract_fee=*/true};
        CCoinControl coin_control;
        coin_control.m_feerate.emplace(10000);
        coin_control.fOverrideFeeRate = true;
        // We need to use a change type with high cost of change so that the leftover amount will be dropped to fee instead of added as a change output
        coin_control.m_change_type = OutputType::LEGACY;
        auto res = CreateTransaction(*wallet, {recipient}, /*change_pos=*/std::nullopt, coin_control);
        BOOST_CHECK(res);
        const auto& txr = *res;
        BOOST_CHECK_EQUAL(txr.tx->vout.size(), 1);
        BOOST_CHECK_EQUAL(txr.tx->vout[0].nValue, recipient.nAmount + leftover_input_amount - txr.fee);
        BOOST_CHECK_GT(txr.fee, 0);
        return txr.fee;
    };

    // Send full input amount to recipient, check that only nonzero fee is
    // subtracted (to_reduce == fee).
    const CAmount fee{check_tx(0)};

    // Send slightly less than full input amount to recipient, check leftover
    // input amount is paid to recipient not the miner (to_reduce == fee - 123)
    BOOST_CHECK_EQUAL(fee, check_tx(123));

    // Send full input minus fee amount to recipient, check leftover input
    // amount is paid to recipient not the miner (to_reduce == 0)
    BOOST_CHECK_EQUAL(fee, check_tx(fee));

    // Send full input minus more than the fee amount to recipient, check
    // leftover input amount is paid to recipient not the miner (to_reduce ==
    // -123). This overpays the recipient instead of overpaying the miner more
    // than double the necessary fee.
    BOOST_CHECK_EQUAL(fee, check_tx(fee + 123));
}

BOOST_FIXTURE_TEST_CASE(wallet_duplicated_preset_inputs_test, TestChain100Setup)
{
    // Verify that the wallet's Coin Selection process does not include pre-selected inputs twice in a transaction.

    // Add 4 spendable UTXO, 50 BTC each, to the wallet (total balance 200 BTC)
    for (int i = 0; i < 4; i++) CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);

    LOCK(wallet->cs_wallet);
    auto available_coins = AvailableCoins(*wallet);
    std::vector<COutput> coins = available_coins.All();
    // Preselect the first 3 UTXO (150 BTC total)
    std::set<COutPoint> preset_inputs = {coins[0].outpoint, coins[1].outpoint, coins[2].outpoint};

    // Try to create a tx that spends more than what preset inputs + wallet selected inputs are covering for.
    // The wallet can cover up to 200 BTC, and the tx target is 299 BTC.
    std::vector<CRecipient> recipients{{*Assert(wallet->GetNewDestination(OutputType::BECH32, "dummy")),
                                           /*nAmount=*/299 * COIN, /*fSubtractFeeFromAmount=*/true}};
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = true;
    for (const auto& outpoint : preset_inputs) {
        coin_control.Select(outpoint);
    }

    // Attempt to send 299 BTC from a wallet that only has 200 BTC. The wallet should exclude
    // the preset inputs from the pool of available coins, realize that there is not enough
    // money to fund the 299 BTC payment, and fail with "Insufficient funds".
    //
    // Even with SFFO, the wallet can only afford to send 200 BTC.
    // If the wallet does not properly exclude preset inputs from the pool of available coins
    // prior to coin selection, it may create a transaction that does not fund the full payment
    // amount or, through SFFO, incorrectly reduce the recipient's amount by the difference
    // between the original target and the wrongly counted inputs (in this case 99 BTC)
    // so that the recipient's amount is no longer equal to the user's selected target of 299 BTC.

    // First case, use 'subtract_fee_from_outputs=true'
    BOOST_CHECK(!CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control));

    // Second case, don't use 'subtract_fee_from_outputs'.
    recipients[0].fSubtractFeeFromAmount = false;
    BOOST_CHECK(!CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control));
}

/** The chain of a node, except that it answers the phase of pqsunset itself: `first` for the
 *  first `flip_after` questions, `then` after them. It counts the questions. */
class PhaseChain : public interfaces::Chain
{
public:
    explicit PhaseChain(interfaces::Chain& chain) : m_chain{chain} {}
    interfaces::Chain& m_chain;
    PQSunsetPhase first{PQSunsetPhase::NONE};
    PQSunsetPhase then{PQSunsetPhase::NONE};
    int flip_after{0};
    int questions{0};
    //! Whether an answer was not `first`.
    bool flipped{false};

    PQSunsetPhase Answer()
    {
        flipped |= questions >= flip_after;
        return questions++ < flip_after ? first : then;
    }

    int pqSunsetPhase() override { return static_cast<int>(Answer()); }
    bool isP2MRActive() override { return true; }
    interfaces::NextBlockPQRules nextBlockPQRules() override { return {.p2mr_active = true, .sunset_phase = static_cast<int>(Answer())}; }

    std::optional<int> getHeight() override { return m_chain.getHeight(); }
    uint256 getBlockHash(int height) override { return m_chain.getBlockHash(height); }
    bool haveBlockOnDisk(int height) override { return m_chain.haveBlockOnDisk(height); }
    std::optional<int> findLocatorFork(const CBlockLocator& locator) override { return m_chain.findLocatorFork(locator); }
    bool hasBlockFilterIndex(BlockFilterType filter_type) override { return m_chain.hasBlockFilterIndex(filter_type); }
    std::optional<bool> blockFilterMatchesAny(BlockFilterType filter_type, const uint256& block_hash, const GCSFilter::ElementSet& filter_set) override { return m_chain.blockFilterMatchesAny(filter_type, block_hash, filter_set); }
    bool findBlock(const uint256& hash, const interfaces::FoundBlock& block) override { return m_chain.findBlock(hash, block); }
    bool findFirstBlockWithTimeAndHeight(int64_t min_time, int min_height, const interfaces::FoundBlock& block) override { return m_chain.findFirstBlockWithTimeAndHeight(min_time, min_height, block); }
    bool findAncestorByHeight(const uint256& block_hash, int ancestor_height, const interfaces::FoundBlock& ancestor_out) override { return m_chain.findAncestorByHeight(block_hash, ancestor_height, ancestor_out); }
    bool findAncestorByHash(const uint256& block_hash, const uint256& ancestor_hash, const interfaces::FoundBlock& ancestor_out) override { return m_chain.findAncestorByHash(block_hash, ancestor_hash, ancestor_out); }
    bool findCommonAncestor(const uint256& block_hash1, const uint256& block_hash2, const interfaces::FoundBlock& ancestor_out, const interfaces::FoundBlock& block1_out, const interfaces::FoundBlock& block2_out) override { return m_chain.findCommonAncestor(block_hash1, block_hash2, ancestor_out, block1_out, block2_out); }
    void findCoins(std::map<COutPoint, Coin>& coins) override { m_chain.findCoins(coins); }
    double guessVerificationProgress(const uint256& block_hash) override { return m_chain.guessVerificationProgress(block_hash); }
    bool hasBlocks(const uint256& block_hash, int min_height, std::optional<int> max_height) override { return m_chain.hasBlocks(block_hash, min_height, max_height); }
    RBFTransactionState isRBFOptIn(const CTransaction& tx) override { return m_chain.isRBFOptIn(tx); }
    bool isInMempool(const Txid& txid) override { return m_chain.isInMempool(txid); }
    bool hasDescendantsInMempool(const Txid& txid) override { return m_chain.hasDescendantsInMempool(txid); }
    bool broadcastTransaction(const CTransactionRef& tx, const CAmount& max_tx_fee, node::TxBroadcast broadcast_method, std::string& err_string) override { return m_chain.broadcastTransaction(tx, max_tx_fee, broadcast_method, err_string); }
    void getTransactionAncestry(const Txid& txid, size_t& ancestors, size_t& cluster_count, size_t* ancestorsize, CAmount* ancestorfees) override { m_chain.getTransactionAncestry(txid, ancestors, cluster_count, ancestorsize, ancestorfees); }
    std::map<COutPoint, CAmount> calculateIndividualBumpFees(const std::vector<COutPoint>& outpoints, const CFeeRate& target_feerate) override { return m_chain.calculateIndividualBumpFees(outpoints, target_feerate); }
    std::optional<CAmount> calculateCombinedBumpFee(const std::vector<COutPoint>& outpoints, const CFeeRate& target_feerate) override { return m_chain.calculateCombinedBumpFee(outpoints, target_feerate); }
    void getPackageLimits(unsigned int& limit_ancestor_count, unsigned int& limit_descendant_count) override { m_chain.getPackageLimits(limit_ancestor_count, limit_descendant_count); }
    util::Result<void> checkChainLimits(const CTransactionRef& tx) override { return m_chain.checkChainLimits(tx); }
    util::Expected<FeeRateEstimation, FeeRateEstimationError> getFeeRateEstimate(int num_blocks, bool conservative) const override { return m_chain.getFeeRateEstimate(num_blocks, conservative); }
    unsigned int maximumFeeEstimationTargetBlocks() const override { return m_chain.maximumFeeEstimationTargetBlocks(); }
    CFeeRate mempoolMinFee() override { return m_chain.mempoolMinFee(); }
    CFeeRate relayMinFee() override { return m_chain.relayMinFee(); }
    CFeeRate relayIncrementalFee() override { return m_chain.relayIncrementalFee(); }
    CFeeRate relayDustFee() override { return m_chain.relayDustFee(); }
    bool havePruned() override { return m_chain.havePruned(); }
    std::optional<int> getPruneHeight() override { return m_chain.getPruneHeight(); }
    bool isReadyToBroadcast() override { return m_chain.isReadyToBroadcast(); }
    bool isInitialBlockDownload() override { return m_chain.isInitialBlockDownload(); }
    bool shutdownRequested() override { return m_chain.shutdownRequested(); }
    void initMessage(const std::string& message) override { m_chain.initMessage(message); }
    void initWarning(const bilingual_str& message) override { m_chain.initWarning(message); }
    void initError(const bilingual_str& message) override { m_chain.initError(message); }
    void showProgress(const std::string& title, int progress, bool resume_possible) override { m_chain.showProgress(title, progress, resume_possible); }
    std::unique_ptr<interfaces::Handler> handleNotifications(std::shared_ptr<Notifications> notifications) override { return m_chain.handleNotifications(std::move(notifications)); }
    void waitForNotificationsIfTipChanged(const uint256& old_tip) override { m_chain.waitForNotificationsIfTipChanged(old_tip); }
    void waitForNotifications() override { m_chain.waitForNotifications(); }
    std::unique_ptr<interfaces::Handler> handleRpc(const CRPCCommand& command) override { return m_chain.handleRpc(command); }
    bool rpcEnableDeprecated(const std::string& method) override { return m_chain.rpcEnableDeprecated(method); }
    common::SettingsValue getSetting(const std::string& arg) override { return m_chain.getSetting(arg); }
    std::vector<common::SettingsValue> getSettingsList(const std::string& arg) override { return m_chain.getSettingsList(arg); }
    common::SettingsValue getRwSetting(const std::string& name) override { return m_chain.getRwSetting(name); }
    bool updateRwSetting(const std::string& name, const interfaces::SettingsUpdate& update_function) override { return m_chain.updateRwSetting(name, update_function); }
    bool overwriteRwSetting(const std::string& name, common::SettingsValue value, interfaces::SettingsAction action) override { return m_chain.overwriteRwSetting(name, std::move(value), action); }
    bool deleteRwSettings(const std::string& name, interfaces::SettingsAction action) override { return m_chain.deleteRwSettings(name, action); }
    void requestMempoolTransactions(Notifications& notifications) override { m_chain.requestMempoolTransactions(notifications); }
    bool hasAssumedValidChain() override { return m_chain.hasAssumedValidChain(); }
    node::NodeContext* context() override { return m_chain.context(); }
};

/** A wallet with P2MR descriptors and one confirmed P2MR coin of 1 BTC, on the chain of `chain`. */
struct PQSunsetPhaseSetup : public TestChain100Setup {
    PhaseChain chain{*m_node.chain};
    CWallet wallet{&chain, "", CreateMockableWalletDatabase()};
    COutPoint p2mr_coin;

    PQSunsetPhaseSetup()
    {
        CExtKey master;
        master.SetSeed(std::array<std::byte, 32>{});
        CTxDestination dest;
        {
            LOCK(wallet.cs_wallet);
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.m_keypool_size = 2;
            // No second attempt with avoid_partial_spends: one transaction per call.
            wallet.m_max_aps_fee = -1;
            WalletBatch batch{wallet.GetDatabase()};
            for (const bool internal : {false, true}) {
                wallet.SetupDescriptorScriptPubKeyMan(batch, master, OutputType::P2MR, internal);
            }
            wallet.SetupDescriptorScriptPubKeyMan(batch, master, OutputType::BECH32, /*internal=*/true);
            dest = *Assert(wallet.GetNewDestination(OutputType::P2MR, ""));
        }
        const CMutableTransaction funding{CreateValidMempoolTransaction(m_coinbase_txns[0], /*input_vout=*/0, /*input_height=*/1, coinbaseKey,
                                                                        GetScriptForDestination(dest), COIN, /*submit=*/false)};
        p2mr_coin = COutPoint{funding.GetHash(), 0};
        const CBlock block{CreateAndProcessBlock({funding}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
        WITH_LOCK(wallet.cs_wallet, wallet.SetLastBlockProcessed(101, block.GetHash()));
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        BOOST_REQUIRE(wallet.ScanForWalletTransactions(block.GetHash(), /*start_height=*/101, /*max_height=*/{}, reserver, /*save_progress=*/false).status == CWallet::ScanResult::SUCCESS);
        chain.questions = 0;
    }

    /** Pay 0.1 BTC to a P2MR output at 10 sat/vB. */
    util::Result<CreatedTransactionResult> Pay(const CCoinControl& coin_control_in = {})
    {
        CCoinControl coin_control{coin_control_in};
        coin_control.m_feerate = CFeeRate{10000};
        coin_control.fOverrideFeeRate = true;
        const CRecipient recipient{WitnessV2P2MR{uint256::ONE}, COIN / 10, /*subtract_fee=*/false};
        return CreateTransaction(wallet, {recipient}, /*change_pos=*/std::nullopt, coin_control);
    }
};

//! The size of the signature of the input that spends the P2MR coin.
static size_t P2MRSignatureSize(const CTransaction& tx, const COutPoint& coin)
{
    for (const CTxIn& txin : tx.vin) {
        if (txin.prevout == coin) return txin.scriptWitness.stack.at(0).size();
    }
    return 0;
}

//! The wallet reads the phase of pqsunset once for a transaction: if a block changes the phase
//! while it makes one, the transaction follows one phase. Its fee is set for the leaf it is
//! signed through, and its change is of a type that the phase allows.
BOOST_FIXTURE_TEST_CASE(pqsunset_phase_read_once_per_transaction, PQSunsetPhaseSetup)
{
    wallet.m_default_change_type = OutputType::BECH32;
    const CFeeRate feerate{10000};
    using P = PQSunsetPhase;
    for (const auto& [first, then] : {std::pair{P::NONE, P::A}, std::pair{P::A, P::B}, std::pair{P::B, P::A}}) {
        chain.first = first;
        chain.then = then;
        for (chain.flip_after = 0;; ++chain.flip_after) {
            chain.questions = 0;
            chain.flipped = false;
            const auto res{Pay()};
            BOOST_TEST_INFO_SCOPE("phases " << int(first) << " then " << int(then) << ", flip after " << chain.flip_after << " questions");
            BOOST_CHECK_EQUAL(chain.questions, 1);
            if (res) {
                const CTransaction& tx{*res->tx};
                const int64_t vsize{GetVirtualTransactionSize(tx)};
                BOOST_CHECK_GE(res->fee, feerate.GetFee(vsize));
                BOOST_CHECK_LE(res->fee, feerate.GetFee(vsize * 101 / 100 + 1));
                // The leaf follows the phase: a 7,856-byte SLH-DSA signature in Phase B, a 64-byte
                // Schnorr signature otherwise. With one reading, the phase is `then` if the first
                // question was already answered with it.
                const P phase{chain.flip_after == 0 ? then : first};
                BOOST_CHECK_EQUAL(P2MRSignatureSize(tx, p2mr_coin), phase == P::B ? 7856U : 64U);
                // Every output, the change included, is allowed in each phase that the wallet was
                // told about.
                const bool told_sunset{(chain.flip_after > 0 && first != P::NONE) || (chain.flipped && then != P::NONE)};
                for (const CTxOut& txout : tx.vout) {
                    BOOST_CHECK(!told_sunset || IsPQSunsetOutput(txout.scriptPubKey));
                }
            }
            // No question after the last one changes the answer.
            if (!chain.flipped) break;
        }
    }
}

//! A transaction follows the rules that its caller read, and the wallet does not ask the chain
//! again: here the chain says one phase and the rules in the coin control another.
BOOST_FIXTURE_TEST_CASE(pqsunset_phase_from_coin_control, PQSunsetPhaseSetup)
{
    const CFeeRate feerate{10000};
    using P = PQSunsetPhase;
    for (const auto& [tip, rules] : {std::pair{P::A, P::B}, std::pair{P::B, P::A}}) {
        BOOST_TEST_INFO_SCOPE("chain " << int(tip) << ", rules " << int(rules));
        chain.first = chain.then = tip;
        chain.questions = 0;
        CCoinControl coin_control;
        coin_control.m_pq_rules = PQRules{.p2mr_active = true, .sunset_phase = rules};
        const auto res{Pay(coin_control)};
        BOOST_REQUIRE(res);
        BOOST_CHECK_EQUAL(chain.questions, 0);
        const CTransaction& tx{*res->tx};
        const int64_t vsize{GetVirtualTransactionSize(tx)};
        if (rules == P::B) {
            BOOST_CHECK_EQUAL(P2MRSignatureSize(tx, p2mr_coin), 7856U);
            BOOST_CHECK_GE(res->fee, feerate.GetFee(vsize));
        } else {
            BOOST_CHECK_EQUAL(P2MRSignatureSize(tx, p2mr_coin), 64U);
            BOOST_CHECK_LE(res->fee, feerate.GetFee(vsize + 1));
        }
    }
}

//! A signed P2MR input that is larger than the size its fee was set for is an error: here the
//! input is sized for the Schnorr leaf and signed through the SLH-DSA leaf.
BOOST_FIXTURE_TEST_CASE(pqsunset_signed_size_backstop, PQSunsetPhaseSetup)
{
    CCoinControl coin_control;
    coin_control.m_pq_rules = PQRules{.p2mr_active = true, .sunset_phase = PQSunsetPhase::B};
    coin_control.Select(p2mr_coin).SetInputWeight(300);
    const auto res{Pay(coin_control)};
    BOOST_REQUIRE(!res);
    BOOST_CHECK(util::ErrorString(res).original.find("Signed P2MR input is larger than its fee was set for") != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
