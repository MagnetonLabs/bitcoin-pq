// Copyright (c) 2017-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/walletutil.h>

#include <chainparams.h>
#include <common/args.h>
#include <key_io.h>
#include <tinyformat.h>
#include <util/chaintype.h>
#include <util/log.h>
#include <util/strencodings.h>

namespace wallet {
fs::path GetWalletDir()
{
    fs::path path;

    if (gArgs.IsArgSet("-walletdir")) {
        path = gArgs.GetPathArg("-walletdir");
        if (!fs::is_directory(path)) {
            // If the path specified doesn't exist, we return the deliberately
            // invalid empty string.
            path = "";
        }
    } else {
        path = gArgs.GetDataDirNet();
        // If a wallets directory exists, use that, otherwise default to GetDataDir
        if (fs::is_directory(path / "wallets")) {
            path /= "wallets";
        }
    }

    return path;
}

WalletDescriptor GenerateWalletDescriptor(const CExtPubKey& master_key, const OutputType& addr_type, bool internal)
{
    int64_t creation_time = GetTime();

    std::string xpub = EncodeExtPubKey(master_key);

    // Build descriptor string
    std::string desc_prefix;
    std::string desc_suffix = "/*)";
    switch (addr_type) {
    case OutputType::LEGACY: {
        desc_prefix = "pkh(" + xpub + "/44h";
        break;
    }
    case OutputType::P2SH_SEGWIT: {
        desc_prefix = "sh(wpkh(" + xpub + "/49h";
        desc_suffix += ")";
        break;
    }
    case OutputType::BECH32: {
        desc_prefix = "wpkh(" + xpub + "/84h";
        break;
    }
    case OutputType::BECH32M: {
        desc_prefix = "tr(" + xpub + "/86h";
        break;
    }
    case OutputType::P2MR: {
        // The descriptor of P2MR addresses cannot be made from a public key:
        // see GenerateP2MRWalletDescriptor()
        assert(false);
    }
    case OutputType::UNKNOWN: {
        // We should never have a DescriptorScriptPubKeyMan for an UNKNOWN OutputType,
        // so if we get to this point something is wrong
        assert(false);
    }
    } // no default case, so the compiler can warn about missing cases
    assert(!desc_prefix.empty());

    // Mainnet derives at 0', testnet and regtest derive at 1'
    if (Params().IsTestChain()) {
        desc_prefix += "/1h";
    } else {
        desc_prefix += "/0h";
    }

    std::string internal_path = internal ? "/1" : "/0";
    std::string desc_str = desc_prefix + "/0h" + internal_path + desc_suffix;

    // Make the descriptor
    FlatSigningProvider keys;
    std::string error;
    std::vector<std::unique_ptr<Descriptor>> desc = Parse(desc_str, keys, error, false);
    WalletDescriptor w_desc(std::move(desc.at(0)), creation_time, 0, 0, 0);
    return w_desc;
}

WalletDescriptor GenerateP2MRWalletDescriptor(const CExtKey& master_key, bool internal, std::vector<CKey>& keys, bool shrincs)
{
    int64_t creation_time = GetTime();

    constexpr uint32_t HARDENED{0x80000000U};
    // Mainnet derives at 0', testnet and regtest derive at 1'
    const uint32_t coin{Params().IsTestChain() ? 1U : 0U};
    const uint32_t change{internal ? 1U : 0U};

    const auto derive{[&](std::initializer_list<uint32_t> path) {
        CExtKey key{master_key};
        for (const uint32_t step : path) {
            if (!key.Derive(key, step | HARDENED)) {
                throw std::runtime_error("GenerateP2MRWalletDescriptor: cannot derive a key");
            }
        }
        return key;
    }};
    const CExtKey schnorr_account{derive({360U, coin, 0U})};
    const CExtKey slh_node{derive({360U, coin, 1U, change})};
    keys = {schnorr_account.key, slh_node.key};

    const CKeyID master_id{master_key.key.GetPubKey().GetID()};
    const std::string origin{strprintf("%s/360h/%uh", HexStr(std::span{master_id.begin(), 4}), coin)};
    // A node is written as the identifier of its public key, with the chain code. Neither gives
    // a key.
    const auto node_text{[](const CExtKey& node) { return strprintf("%s:%s", HexStr(node.key.GetPubKey().GetID()), HexStr(node.chaincode)); }};
    const std::string pk_leaf{strprintf("pk([%s/0h]%s/%u/*)", origin, EncodeExtPubKey(schnorr_account.Neuter()), change)};
    const std::string slh_leaf{strprintf("slh([%s/1h/%uh]%s/*h)", origin, change, node_text(slh_node))};
    std::string desc_str;
    if (shrincs) {
        const CExtKey shrincs_node{derive({360U, coin, 3U, change})};
        keys.push_back(shrincs_node.key);
        const std::string shrincs_leaf{strprintf("shrincs([%s/3h/%uh]%s/*h)", origin, change, node_text(shrincs_node))};
        desc_str = strprintf("mr({%s,{%s,%s}})", pk_leaf, shrincs_leaf, slh_leaf);
    } else {
        desc_str = strprintf("mr({%s,%s})", pk_leaf, slh_leaf);
    }

    FlatSigningProvider provider;
    std::string error;
    std::vector<std::unique_ptr<Descriptor>> desc = Parse(desc_str, provider, error, false, /*allow_p2mr=*/true);
    if (desc.size() != 1) {
        throw std::runtime_error(std::string(__func__) + ": " + error);
    }
    WalletDescriptor w_desc(std::move(desc.at(0)), creation_time, 0, 0, 0);
    return w_desc;
}

bool ShrincsCanBeActive()
{
    return Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_SHRINCS].nStartTime != Consensus::BIP9Deployment::NEVER_ACTIVE;
}

bool ShrincsNeverOnThisNetwork()
{
    return !ShrincsCanBeActive() && Params().GetChainType() != ChainType::REGTEST;
}

void WalletDescriptor::UpdateFrom(const WalletDescriptor& other)
{
    if (!IsCanonicallyEquivalent(other)) {
        return;
    }
    range_start = other.range_start;
    next_index = other.next_index;
    range_end = other.range_end;
    creation_time = other.creation_time;
    cache = other.cache;
}

uint256 WalletDescriptor::GetCanonicalHash() const
{
    if (!m_canonical_hash) {
        m_canonical_hash.emplace();
        std::string canonical = descriptor->ToCanonicalString();
        CSHA256().Write((unsigned char*)canonical.data(), canonical.size()).Finalize(m_canonical_hash->begin());
    }
    return *m_canonical_hash;
}

bool WalletDescriptor::IsCanonicallyEquivalent(const WalletDescriptor& other) const
{
    return GetCanonicalHash() == other.GetCanonicalHash();
}

} // namespace wallet
