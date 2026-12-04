// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <script/descriptor.h>
#include <script/signingprovider.h>
#include <tinyformat.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <script/solver.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>
#include <wallet/walletutil.h>
#include <wallet/test/util.h>

#include <boost/test/unit_test.hpp>

namespace wallet {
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

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
