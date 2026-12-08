// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <coins.h>
#include <common/types.h>
#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <tinyformat.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <script/solver.h>
#include <shrincskey.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#include <wallet/walletutil.h>
#include <wallet/test/util.h>

#include <boost/test/unit_test.hpp>

namespace wallet {
namespace {
/** A descriptor that passes every call on to another one, and notes how many SLH-DSA private keys
 *  each expansion of private keys gave: what a script pubkey manager hands to the signer. */
class RecordingDescriptor final : public Descriptor
{
    const std::unique_ptr<Descriptor> m_desc;

public:
    //! For each expansion of private keys, the number of SLH-DSA private keys in its result.
    mutable std::vector<size_t> m_slh_keys;
    //! For each expansion of private keys, the number of SHRINCS private keys in its result.
    mutable std::vector<size_t> m_shrincs_keys;

    explicit RecordingDescriptor(std::unique_ptr<Descriptor> desc) : m_desc(std::move(desc)) {}

    bool IsRange() const override { return m_desc->IsRange(); }
    bool IsSolvable() const override { return m_desc->IsSolvable(); }
    std::string ToString(bool compat_format) const override { return m_desc->ToString(compat_format); }
    std::string ToCanonicalString() const override { return m_desc->ToCanonicalString(); }
    bool IsSingleType() const override { return m_desc->IsSingleType(); }
    bool HavePrivateKeys(const SigningProvider& provider) const override { return m_desc->HavePrivateKeys(provider); }
    bool ToPrivateString(const SigningProvider& provider, std::string& out) const override { return m_desc->ToPrivateString(provider, out); }
    bool ToNormalizedString(const SigningProvider& provider, std::string& out, const DescriptorCache* cache = nullptr) const override { return m_desc->ToNormalizedString(provider, out, cache); }
    bool CanSelfExpand() const override { return m_desc->CanSelfExpand(); }
    bool Expand(int pos, const SigningProvider& provider, std::vector<CScript>& output_scripts, FlatSigningProvider& out, DescriptorCache* write_cache = nullptr) const override { return m_desc->Expand(pos, provider, output_scripts, out, write_cache); }
    bool ExpandFromCache(int pos, const DescriptorCache& read_cache, std::vector<CScript>& output_scripts, FlatSigningProvider& out) const override { return m_desc->ExpandFromCache(pos, read_cache, output_scripts, out); }
    void ExpandPrivate(int pos, const SigningProvider& provider, FlatSigningProvider& out) const override
    {
        m_desc->ExpandPrivate(pos, provider, out);
        Record(out);
    }
    void ExpandPrivateWithoutSLHDSA(int pos, const SigningProvider& provider, FlatSigningProvider& out) const override
    {
        m_desc->ExpandPrivateWithoutSLHDSA(pos, provider, out);
        Record(out);
    }
    void ExpandPrivateWithoutHashBasedKeys(int pos, const SigningProvider& provider, FlatSigningProvider& out) const override
    {
        m_desc->ExpandPrivateWithoutHashBasedKeys(pos, provider, out);
        Record(out);
    }
    void Record(const FlatSigningProvider& out) const
    {
        m_slh_keys.push_back(out.slh_keys.size());
        m_shrincs_keys.push_back(out.shrincs_keys.size());
    }
    std::optional<OutputType> GetOutputType() const override { return m_desc->GetOutputType(); }
    std::optional<int64_t> ScriptSize() const override { return m_desc->ScriptSize(); }
    std::optional<int64_t> MaxSatisfactionWeight(bool use_max_sig) const override { return m_desc->MaxSatisfactionWeight(use_max_sig); }
    std::optional<int64_t> MaxSatisfactionElems() const override { return m_desc->MaxSatisfactionElems(); }
    std::optional<int64_t> MaxP2MRSatisfactionWeight(common::P2MRLeaf leaf) const override { return m_desc->MaxP2MRSatisfactionWeight(leaf); }
    bool HaveP2MRLeafPrivateKeys(common::P2MRLeaf leaf, const SigningProvider& provider) const override { return m_desc->HaveP2MRLeafPrivateKeys(leaf, provider); }
    std::optional<int64_t> P2MRShrincsSatisfactionWeight(const std::function<size_t(const ShrincsPubKey&)>& sig_size) const override { return m_desc->P2MRShrincsSatisfactionWeight(sig_size); }
    void GetPubKeys(std::set<CPubKey>& pubkeys, std::set<CExtPubKey>& ext_pubs) const override { m_desc->GetPubKeys(pubkeys, ext_pubs); }
    bool HasScripts() const override { return m_desc->HasScripts(); }
    std::vector<std::string> Warnings() const override { return m_desc->Warnings(); }
    uint32_t GetMaxKeyExpr() const override { return m_desc->GetMaxKeyExpr(); }
    size_t GetKeyCount() const override { return m_desc->GetKeyCount(); }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(scriptpubkeyman_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(DescriptorScriptPubKeyManTests)
{
    std::unique_ptr<interfaces::Chain>& chain = m_node.chain;

    CWallet keystore(chain.get(), "", CreateMockableWalletDatabase());
    auto key_scriptpath = GenerateRandomKey();

    // Verify that a SigningProvider for a pubkey is only returned if its corresponding private key is available
    auto key_internal = GenerateRandomKey();
    std::string desc_str = "tr(" + EncodeSecret(key_internal) + ",pk(" + HexStr(key_scriptpath.GetPubKey()) + "))";
    auto spk_man1 = CreateDescriptor(keystore, desc_str, true);
    BOOST_CHECK(spk_man1 != nullptr);
    auto signprov_keypath_spendable = spk_man1->GetSigningProvider(key_internal.GetPubKey());
    BOOST_CHECK(signprov_keypath_spendable != nullptr);

    desc_str = "tr(" + HexStr(XOnlyPubKey::NUMS_H) + ",pk(" + HexStr(key_scriptpath.GetPubKey()) + "))";
    auto spk_man2 = CreateDescriptor(keystore, desc_str, true);
    BOOST_CHECK(spk_man2 != nullptr);
    auto signprov_keypath_nums_h = spk_man2->GetSigningProvider(XOnlyPubKey::NUMS_H.GetEvenCorrespondingCPubKey());
    BOOST_CHECK(signprov_keypath_nums_h == nullptr);
}

BOOST_AUTO_TEST_CASE(desc_spkm_topup_fail)
{
    // Attempting to construct a DescriptorSPKM that cannot be topped up (hardened derivation without private keys)
    // should throw even though it is valid and can be parsed
    CExtKey extkey;
    extkey.SetSeed(std::array<std::byte, 32>{});
    CWallet keystore(m_node.chain.get(), "", CreateMockableWalletDatabase());
    BOOST_CHECK_EXCEPTION(
        CreateDescriptor(keystore, "wpkh(" + EncodeExtPubKey(extkey.Neuter()) + "/*h)", /*success=*/true),
        std::runtime_error, HasReason("Could not top up scriptPubKeys"));
}

BOOST_AUTO_TEST_CASE(p2mr_wallet_descriptor)
{
    // The keys of a wallet's P2MR addresses: Schnorr keys below m/360h/coin'/0h, SLH-DSA keys
    // made from the hardened children of the node m/360h/coin'/1h/c', where c is 1 for change.
    constexpr uint32_t H{0x80000000U};
    CExtKey master;
    master.SetSeed(std::array<std::byte, 32>{});
    const CKeyID master_id{master.key.GetPubKey().GetID()};
    const std::string fingerprint{HexStr(std::span{master_id.begin(), 4})};
    const auto derive{[&](std::initializer_list<uint32_t> path) {
        CExtKey key{master};
        for (const uint32_t step : path) BOOST_REQUIRE(key.Derive(key, step));
        return key;
    }};

    std::set<std::string> descriptors;
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET4, ChainType::REGTEST}) {
        SelectParams(chain);
        const uint32_t coin{chain == ChainType::MAIN ? 0U : 1U};
        for (const bool internal : {false, true}) {
            const CExtKey account{derive({360 | H, coin | H, 0 | H})};
            const CExtKey node{derive({360 | H, coin | H, 1 | H, (internal ? 1 : 0) | H})};

            std::vector<CKey> keys;
            const WalletDescriptor desc{GenerateP2MRWalletDescriptor(master, internal, keys)};
            const std::string text{desc.descriptor->ToString()};
            BOOST_CHECK_EQUAL(text.substr(0, text.find('#')),
                              strprintf("mr({pk([%s/360h/%uh/0h]%s/%u/*),slh([%s/360h/%uh/1h/%uh]%s:%s/*h)})",
                                        fingerprint, coin, EncodeExtPubKey(account.Neuter()), internal,
                                        fingerprint, coin, internal, HexStr(node.key.GetPubKey().GetID()), HexStr(node.chaincode)));
            descriptors.insert(text);
            BOOST_CHECK(desc.descriptor->GetOutputType() == OutputType::P2MR);
            BOOST_CHECK(desc.descriptor->IsRange());

            // The wallet keeps two private keys with it, and the master key is not one of them.
            BOOST_REQUIRE_EQUAL(keys.size(), 2U);
            BOOST_CHECK(keys[0] == account.key);
            BOOST_CHECK(keys[1] == node.key);

            // Nothing in it is a key of the node or of a key above the node.
            for (const CExtKey& above : {master, derive({360 | H}), derive({360 | H, coin | H}), derive({360 | H, coin | H, 1 | H}), node}) {
                BOOST_CHECK(text.find(EncodeExtPubKey(above.Neuter())) == std::string::npos);
                BOOST_CHECK(text.find(HexStr(above.key.GetPubKey())) == std::string::npos);
                BOOST_CHECK(text.find(HexStr(XOnlyPubKey{above.key.GetPubKey()})) == std::string::npos);
            }

            // The private key of the node makes the addresses, and the two keys sign for them.
            FlatSigningProvider provider, out;
            std::vector<CScript> scripts;
            BOOST_CHECK(!desc.descriptor->Expand(0, provider, scripts, out));
            provider.keys[node.key.GetPubKey().GetID()] = node.key;
            BOOST_REQUIRE(desc.descriptor->Expand(0, provider, scripts, out));
            BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
            BOOST_CHECK(scripts[0].IsPayToMerkleRoot());
            desc.descriptor->ExpandPrivate(0, provider, out);
            BOOST_CHECK_EQUAL(out.keys.size(), 0U);
            BOOST_CHECK_EQUAL(out.slh_keys.size(), 1U);
            provider.keys[account.key.GetPubKey().GetID()] = account.key;
            desc.descriptor->ExpandPrivate(0, provider, out);
            BOOST_CHECK_EQUAL(out.keys.size(), 1U);
        }
    }
    // Change has its own descriptor, and so has a chain that is not for tests. (The extended
    // keys are written differently there too.)
    BOOST_CHECK_EQUAL(descriptors.size(), 4U);
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(p2mr_wallet_descriptor_with_shrincs_leaf)
{
    // The tree of three leaves: the Schnorr key at depth 1, the SHRINCS key (made from the hardened
    // children of the node m/360h/coin'/3h/c') and the SLH-DSA key at depth 2.
    constexpr uint32_t H{0x80000000U};
    CExtKey master;
    master.SetSeed(std::array<std::byte, 32>{});
    const CKeyID master_id{master.key.GetPubKey().GetID()};
    const std::string fingerprint{HexStr(std::span{master_id.begin(), 4})};
    const auto derive{[&](std::initializer_list<uint32_t> path) {
        CExtKey key{master};
        for (const uint32_t step : path) BOOST_REQUIRE(key.Derive(key, step));
        return key;
    }};
    const auto node_text{[](const CExtKey& node) { return strprintf("%s:%s", HexStr(node.key.GetPubKey().GetID()), HexStr(node.chaincode)); }};

    SelectParams(ChainType::REGTEST);
    for (const bool internal : {false, true}) {
        const CExtKey account{derive({360 | H, 1 | H, 0 | H})};
        const CExtKey slh_node{derive({360 | H, 1 | H, 1 | H, (internal ? 1 : 0) | H})};
        const CExtKey shrincs_node{derive({360 | H, 1 | H, 3 | H, (internal ? 1 : 0) | H})};

        std::vector<CKey> keys;
        const WalletDescriptor desc{GenerateP2MRWalletDescriptor(master, internal, keys, /*shrincs=*/true)};
        const std::string text{desc.descriptor->ToString()};
        BOOST_CHECK_EQUAL(text.substr(0, text.find('#')),
                          strprintf("mr({pk([%s/360h/1h/0h]%s/%u/*),{shrincs([%s/360h/1h/3h/%uh]%s/*h),slh([%s/360h/1h/1h/%uh]%s/*h)}})",
                                    fingerprint, EncodeExtPubKey(account.Neuter()), internal,
                                    fingerprint, internal, node_text(shrincs_node),
                                    fingerprint, internal, node_text(slh_node)));
        BOOST_CHECK(desc.descriptor->GetOutputType() == OutputType::P2MR);

        // The wallet keeps the key of the account and of each node, not the master key.
        BOOST_REQUIRE_EQUAL(keys.size(), 3U);
        BOOST_CHECK(keys[0] == account.key);
        BOOST_CHECK(keys[1] == slh_node.key);
        BOOST_CHECK(keys[2] == shrincs_node.key);

        // Nothing in it is a key of the SHRINCS node or of a key above it.
        for (const CExtKey& above : {master, derive({360 | H}), derive({360 | H, 1 | H}), derive({360 | H, 1 | H, 3 | H}), shrincs_node}) {
            BOOST_CHECK(text.find(EncodeExtPubKey(above.Neuter())) == std::string::npos);
            BOOST_CHECK(text.find(HexStr(above.key.GetPubKey())) == std::string::npos);
        }

        // The addresses need the private keys of both nodes; then the SHRINCS key is the one that
        // the hardened child of its node makes.
        FlatSigningProvider provider, out;
        std::vector<CScript> scripts;
        provider.keys[slh_node.key.GetPubKey().GetID()] = slh_node.key;
        BOOST_CHECK(!desc.descriptor->Expand(0, provider, scripts, out));
        provider.keys[shrincs_node.key.GetPubKey().GetID()] = shrincs_node.key;
        BOOST_REQUIRE(desc.descriptor->Expand(0, provider, scripts, out));
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        BOOST_CHECK(scripts[0].IsPayToMerkleRoot());
        desc.descriptor->ExpandPrivate(0, provider, out);
        BOOST_REQUIRE_EQUAL(out.shrincs_keys.size(), 1U);
        CExtKey child;
        BOOST_REQUIRE(shrincs_node.Derive(child, 0 | H));
        BOOST_CHECK(out.shrincs_keys.begin()->first == ShrincsKey::FromBIP32Child(child.key).GetPubKey());

        // Without the SHRINCS leaf it is the tree of two leaves, as before.
        std::vector<CKey> two_leaf_keys;
        BOOST_CHECK(GenerateP2MRWalletDescriptor(master, internal, two_leaf_keys, /*shrincs=*/false).descriptor->ToString().find("shrincs(") == std::string::npos);
        BOOST_CHECK_EQUAL(two_leaf_keys.size(), 2U);
    }
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(p2mr_descriptor_manager_keeps_no_master_key)
{
    constexpr uint32_t H{0x80000000U};
    CExtKey master;
    master.SetSeed(std::array<std::byte, 32>{});
    CExtKey account{master}, node{master};
    for (const uint32_t step : {360 | H, 0 | H, 0 | H}) BOOST_REQUIRE(account.Derive(account, step));
    for (const uint32_t step : {360 | H, 0 | H, 1 | H, 1 | H}) BOOST_REQUIRE(node.Derive(node, step));

    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet.m_keypool_size = 2;
    LOCK(wallet.cs_wallet);
    WalletBatch batch{wallet.GetDatabase()};
    DescriptorScriptPubKeyMan& p2mr{wallet.SetupDescriptorScriptPubKeyMan(batch, master, OutputType::P2MR, /*internal=*/true)};
    DescriptorScriptPubKeyMan& taproot{wallet.SetupDescriptorScriptPubKeyMan(batch, master, OutputType::BECH32M, /*internal=*/true)};
    BOOST_CHECK(wallet.GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/true) == &p2mr);
    BOOST_CHECK(wallet.GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/false) == nullptr);
    BOOST_CHECK(wallet.GetScriptPubKeyMan(OutputType::BECH32M, /*internal=*/true) == &taproot);

    const CKeyID master_id{master.key.GetPubKey().GetID()};
    {
        LOCK(p2mr.cs_desc_man);
        BOOST_CHECK(p2mr.HasPrivKey(account.key.GetPubKey().GetID()));
        BOOST_CHECK(p2mr.HasPrivKey(node.key.GetPubKey().GetID()));
        BOOST_CHECK(!p2mr.HasPrivKey(master_id));
        BOOST_CHECK_EQUAL(p2mr.GetWalletDescriptor().GetEnd(), 2);
    }
    LOCK(taproot.cs_desc_man);
    BOOST_CHECK(taproot.HasPrivKey(master_id));
}

BOOST_AUTO_TEST_CASE(verify_p2mr_spendable)
{
    CExtKey master;
    master.SetSeed(std::array<std::byte, 32>{});
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet.m_keypool_size = 2;
    LOCK(wallet.cs_wallet);

    const auto error_for{[&](const CTxDestination& dest) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet) {
        const auto result{wallet.VerifyP2MRSpendable(dest)};
        return result ? std::string{} : util::ErrorString(result).original;
    }};
    //! The address of the first output script of a descriptor that is added to the wallet.
    const auto address_of{[&](const std::string& descriptor) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet) {
        FlatSigningProvider keys;
        std::string error;
        auto parsed{Parse(descriptor, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
        BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
        const bool ranged{parsed.at(0)->IsRange()};
        WalletDescriptor w_desc{std::move(parsed.at(0)), /*creation_time=*/0, /*range_start=*/0, /*range_end=*/ranged ? 1 : 0, /*next_index=*/0};
        auto added{wallet.AddWalletDescriptor(w_desc, keys, /*label=*/"", /*internal=*/false)};
        BOOST_REQUIRE(added);
        const auto scripts{added->get().GetScriptPubKeys()};
        BOOST_REQUIRE(!scripts.empty());
        CTxDestination dest;
        BOOST_REQUIRE(ExtractDestination(*scripts.begin(), dest));
        return dest;
    }};

    // The wallet's own addresses, for receiving and for change: both leaves sign.
    WalletBatch batch{wallet.GetDatabase()};
    for (const bool internal : {false, true}) {
        DescriptorScriptPubKeyMan& spkm{wallet.SetupDescriptorScriptPubKeyMan(batch, master, OutputType::P2MR, internal)};
        for (int i{0}; i < 2; ++i) {
            const auto dest{spkm.GetNewDestination(OutputType::P2MR)};
            BOOST_REQUIRE(dest);
            BOOST_CHECK(std::holds_alternative<WitnessV2P2MR>(*dest));
            BOOST_CHECK_EQUAL(error_for(*dest), "");
        }
    }

    // Not a P2MR address, though the wallet has the key.
    DescriptorScriptPubKeyMan& taproot{wallet.SetupDescriptorScriptPubKeyMan(batch, master, OutputType::BECH32M, /*internal=*/false)};
    const CTxDestination other{*Assert(taproot.GetNewDestination(OutputType::BECH32M))};
    BOOST_CHECK_EQUAL(error_for(other), strprintf("%s is not a P2MR address", EncodeDestination(other)));

    // A P2MR address that is not the wallet's.
    const CTxDestination foreign{WitnessV2P2MR{uint256::ONE}};
    BOOST_CHECK_EQUAL(error_for(foreign), strprintf("The wallet cannot spend from %s through the Schnorr leaf", EncodeDestination(foreign)));

    // Addresses with one leaf that the wallet has the key of. Neither is one to move coins to.
    const std::string slh_public{"1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"};
    const CTxDestination schnorr_only{address_of("mr({pk(" + EncodeSecret(GenerateRandomKey()) + "),slh(" + slh_public + ")})")};
    BOOST_CHECK_EQUAL(error_for(schnorr_only), strprintf("The wallet cannot spend from %s through the SLH-DSA leaf", EncodeDestination(schnorr_only)));

    CExtKey other_master;
    other_master.SetSeed(std::array<std::byte, 32>{std::byte{1}});
    const XOnlyPubKey xonly{GenerateRandomKey().GetPubKey()};
    const CTxDestination slhdsa_only{address_of("mr({pk(" + HexStr(xonly) + "),slh(" + EncodeExtKey(other_master) + "/*h)})")};
    BOOST_CHECK_EQUAL(error_for(slhdsa_only), strprintf("The wallet cannot spend from %s through the Schnorr leaf", EncodeDestination(slhdsa_only)));

    // With both keys it is.
    const CTxDestination both{address_of("mr({pk(" + EncodeSecret(GenerateRandomKey()) + "),slh(" + EncodeExtKey(other_master) + "/7h/*h)})")};
    BOOST_CHECK_EQUAL(error_for(both), "");
}

BOOST_AUTO_TEST_CASE(p2mr_signing_makes_slhdsa_key_for_its_leaf_only)
{
    // Making an SLH-DSA private key takes 9 ms and puts the key in memory. Who signs through the
    // Schnorr leaf has no use for it.
    CExtKey master;
    master.SetSeed(std::array<std::byte, 32>{});
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet.m_keypool_size = 1;
    LOCK(wallet.cs_wallet);

    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse("mr({pk(" + EncodeSecret(GenerateRandomKey()) + "),slh(" + EncodeExtKey(master) + "/7h/*h)})", keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
    auto recording{std::make_shared<RecordingDescriptor>(std::move(parsed.at(0)))};
    WalletDescriptor w_desc{recording, /*creation_time=*/0, /*range_start=*/0, /*range_end=*/1, /*next_index=*/0};
    auto added{wallet.AddWalletDescriptor(w_desc, keys, /*label=*/"", /*internal=*/false)};
    BOOST_REQUIRE(added);
    const DescriptorScriptPubKeyMan& spkm{added->get()};
    const auto scripts{spkm.GetScriptPubKeys()};
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    const CScript script{*scripts.begin()};
    BOOST_REQUIRE(script.IsPayToMerkleRoot());
    // Making the addresses asks for no private key of a leaf.
    BOOST_CHECK(recording->m_slh_keys.empty());

    // The spend of an output that does not exist, to an output that cannot be spent.
    const CTxOut utxo{COIN, script};
    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    spend.vout.emplace_back(CAmount{0}, CScript{} << OP_RETURN);
    const std::map<COutPoint, Coin> coins{{spend.vin[0].prevout, Coin{utxo, /*nHeightIn=*/1, /*fCoinBaseIn=*/false}}};

    //! Whether the witness spends the output through a leaf with this opcode, by the rules.
    const auto valid_through{[&](const CMutableTransaction& tx, opcodetype opcode) {
        const auto& witness{tx.vin[0].scriptWitness.stack};
        if (witness.size() != 3 || witness[1].empty() || witness[1].back() != opcode) return false;
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {utxo}, /*force=*/true);
        return VerifyScript(tx.vin[0].scriptSig, script, &tx.vin[0].scriptWitness, StandardScriptVerifyFlags(/*p2mr_active=*/true), MutableTransactionSignatureChecker(&tx, 0, utxo.nValue, txdata, MissingDataBehavior::FAIL));
    }};

    struct Kind { common::P2MRLeaf leaf; opcodetype opcode; size_t slh_keys; };
    for (const Kind& kind : {Kind{common::P2MRLeaf::SCHNORR, OP_CHECKSIG, 0}, Kind{common::P2MRLeaf::SLHDSA, OP_CHECKSLHDSA, 1}}) {
        const std::vector<size_t> expected{kind.slh_keys};

        // A transaction.
        recording->m_slh_keys.clear();
        CMutableTransaction tx{spend};
        std::map<int, bilingual_str> input_errors;
        BOOST_CHECK(spkm.SignTransaction(tx, coins, SignOptions{.p2mr_active = true, .p2mr_leaf = kind.leaf}, input_errors));
        BOOST_CHECK(valid_through(tx, kind.opcode));
        BOOST_CHECK_EQUAL_COLLECTIONS(recording->m_slh_keys.begin(), recording->m_slh_keys.end(), expected.begin(), expected.end());

        // A PSBT.
        recording->m_slh_keys.clear();
        PartiallySignedTransaction psbt{spend};
        psbt.inputs.at(0).witness_utxo = utxo;
        const auto txdata{PrecomputePSBTData(psbt)};
        BOOST_REQUIRE(txdata);
        int n_signed{0};
        BOOST_CHECK(!spkm.FillPSBT(psbt, *txdata, common::PSBTFillOptions{.p2mr_active = true, .p2mr_leaf = kind.leaf}, &n_signed));
        BOOST_CHECK_EQUAL(n_signed, 1);
        CMutableTransaction psbt_tx{spend};
        psbt_tx.vin[0].scriptWitness = psbt.inputs.at(0).final_script_witness;
        BOOST_CHECK(valid_through(psbt_tx, kind.opcode));
        BOOST_CHECK_EQUAL_COLLECTIONS(recording->m_slh_keys.begin(), recording->m_slh_keys.end(), expected.begin(), expected.end());
    }
}

BOOST_AUTO_TEST_CASE(p2mr_signing_makes_shrincs_key_for_its_leaf_only)
{
    // Making a SHRINCS private key is as slow as making an SLH-DSA one, and puts the key in memory.
    // Who signs through the Schnorr leaf of a three-leaf tree has no use for it, nor for the
    // SLH-DSA key.
    CExtKey master;
    master.SetSeed(std::array<std::byte, 32>{});
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet.m_keypool_size = 1;
    LOCK(wallet.cs_wallet);

    FlatSigningProvider keys;
    std::string error;
    const std::string xprv{EncodeExtKey(master)};
    auto parsed{Parse("mr({pk(" + EncodeSecret(GenerateRandomKey()) + "),{shrincs(" + xprv + "/3h/*h),slh(" + xprv + "/7h/*h)}})", keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
    auto recording{std::make_shared<RecordingDescriptor>(std::move(parsed.at(0)))};
    WalletDescriptor w_desc{recording, /*creation_time=*/0, /*range_start=*/0, /*range_end=*/1, /*next_index=*/0};
    auto added{wallet.AddWalletDescriptor(w_desc, keys, /*label=*/"", /*internal=*/false)};
    BOOST_REQUIRE(added);
    const DescriptorScriptPubKeyMan& spkm{added->get()};
    const CScript script{*spkm.GetScriptPubKeys().begin()};
    const CTxOut utxo{COIN, script};
    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    spend.vout.emplace_back(CAmount{0}, CScript{} << OP_RETURN);
    const std::map<COutPoint, Coin> coins{{spend.vin[0].prevout, Coin{utxo, /*nHeightIn=*/1, /*fCoinBaseIn=*/false}}};

    struct Kind { common::P2MRLeaf leaf; opcodetype opcode; size_t slh_keys; size_t shrincs_keys; };
    for (const Kind& kind : {Kind{common::P2MRLeaf::SCHNORR, OP_CHECKSIG, 0, 0}, Kind{common::P2MRLeaf::SHRINCS, OP_CHECKSHRINCS, 0, 1}, Kind{common::P2MRLeaf::SLHDSA, OP_CHECKSLHDSA, 1, 1}}) {
        const std::vector<size_t> slh_expected{kind.slh_keys}, shrincs_expected{kind.shrincs_keys};
        // A transaction.
        recording->m_slh_keys.clear();
        recording->m_shrincs_keys.clear();
        CMutableTransaction tx{spend};
        std::map<int, bilingual_str> input_errors;
        BOOST_CHECK(spkm.SignTransaction(tx, coins, SignOptions{.p2mr_active = true, .p2mr_leaf = kind.leaf}, input_errors));
        BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 3U);
        BOOST_CHECK_EQUAL(tx.vin[0].scriptWitness.stack[1].back(), kind.opcode);
        BOOST_CHECK_EQUAL_COLLECTIONS(recording->m_slh_keys.begin(), recording->m_slh_keys.end(), slh_expected.begin(), slh_expected.end());
        BOOST_CHECK_EQUAL_COLLECTIONS(recording->m_shrincs_keys.begin(), recording->m_shrincs_keys.end(), shrincs_expected.begin(), shrincs_expected.end());

        // A PSBT.
        recording->m_slh_keys.clear();
        recording->m_shrincs_keys.clear();
        PartiallySignedTransaction psbt{spend};
        psbt.inputs.at(0).witness_utxo = utxo;
        const auto txdata{PrecomputePSBTData(psbt)};
        BOOST_REQUIRE(txdata);
        int n_signed{0};
        BOOST_CHECK(!spkm.FillPSBT(psbt, *txdata, common::PSBTFillOptions{.p2mr_active = true, .p2mr_leaf = kind.leaf}, &n_signed));
        BOOST_CHECK_EQUAL(n_signed, 1);
        BOOST_CHECK_EQUAL_COLLECTIONS(recording->m_slh_keys.begin(), recording->m_slh_keys.end(), slh_expected.begin(), slh_expected.end());
        BOOST_CHECK_EQUAL_COLLECTIONS(recording->m_shrincs_keys.begin(), recording->m_shrincs_keys.end(), shrincs_expected.begin(), shrincs_expected.end());
    }
}

BOOST_AUTO_TEST_CASE(p2mr_shrincs_asked_signs_through_any_slhdsa_leaf_it_holds)
{
    // A tree with the public key only of its SHRINCS leaf and two SLH-DSA leaves, of which the
    // wallet holds the private key of one. Asked for the SHRINCS leaf, it sizes and signs through
    // the SLH-DSA leaf whose key it holds, as the signer does with one leaf it can satisfy.
    CExtKey master;
    master.SetSeed(std::array<std::byte, 32>{});
    CExtKey shrincs_child;
    BOOST_REQUIRE(master.Derive(shrincs_child, 9 | 0x80000000U));
    const ShrincsPubKey shrincs_pubkey{ShrincsKey::FromBIP32Child(shrincs_child.key).GetPubKey()};
    const std::string slh_public{"1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"};
    const XOnlyPubKey xonly{GenerateRandomKey().GetPubKey()};

    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet.m_keypool_size = 1;
    LOCK(wallet.cs_wallet);

    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse("mr({pk(" + HexStr(xonly) + "),{shrincs(" + HexStr(shrincs_pubkey.Bytes()) + "),{slh(" + EncodeExtKey(master) + "/7h/*h),slh(" + slh_public + ")}}})",
                      keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
    auto recording{std::make_shared<RecordingDescriptor>(std::move(parsed.at(0)))};
    WalletDescriptor w_desc{recording, /*creation_time=*/0, /*range_start=*/0, /*range_end=*/1, /*next_index=*/0};
    auto added{wallet.AddWalletDescriptor(w_desc, keys, /*label=*/"", /*internal=*/false)};
    BOOST_REQUIRE(added);
    const DescriptorScriptPubKeyMan& spkm{added->get()};
    const auto scripts{spkm.GetScriptPubKeys()};
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    const CScript script{*scripts.begin()};

    BOOST_CHECK(spkm.SignsThroughSLHDSA(common::P2MRLeaf::SHRINCS));
    BOOST_CHECK(wallet.P2MRSpendLeafFor(script, common::P2MRLeaf::SHRINCS) == common::P2MRLeaf::SLHDSA);

    const CTxOut utxo{COIN, script};
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vout.emplace_back(CAmount{0}, CScript{} << OP_RETURN);
    const std::map<COutPoint, Coin> coins{{tx.vin[0].prevout, Coin{utxo, /*nHeightIn=*/1, /*fCoinBaseIn=*/false}}};
    recording->m_slh_keys.clear();
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(spkm.SignTransaction(tx, coins, SignOptions{.p2mr_active = true, .p2mr_leaf = common::P2MRLeaf::SHRINCS}, input_errors));
    // The private key of the one SLH-DSA leaf it holds went to the signer.
    const std::vector<size_t> expected{1};
    BOOST_CHECK_EQUAL_COLLECTIONS(recording->m_slh_keys.begin(), recording->m_slh_keys.end(), expected.begin(), expected.end());
    const auto& witness{tx.vin[0].scriptWitness.stack};
    BOOST_REQUIRE_EQUAL(witness.size(), 3U);
    BOOST_CHECK_EQUAL(witness[1].back(), OP_CHECKSLHDSA);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {utxo}, /*force=*/true);
    BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, script, &tx.vin[0].scriptWitness, StandardScriptVerifyFlags(/*p2mr_active=*/true), MutableTransactionSignatureChecker(&tx, 0, utxo.nValue, txdata, MissingDataBehavior::FAIL)));

    // It was sized for at least what it is: outpoint, sequence, empty script and the witness.
    const int64_t weight{(32 + 4 + 4 + 1) * WITNESS_SCALE_FACTOR + static_cast<int64_t>(::GetSerializeSize(tx.vin[0].scriptWitness.stack))};
    BOOST_CHECK_GE(CalculateMaximumSignedInputSize(utxo, &wallet, /*coin_control=*/nullptr, common::P2MRLeaf::SHRINCS), GetVirtualTransactionSize(weight, 0, 0));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
