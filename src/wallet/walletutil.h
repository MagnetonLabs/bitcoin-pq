// Copyright (c) 2017-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_WALLETUTIL_H
#define BITCOIN_WALLET_WALLETUTIL_H

#include <script/descriptor.h>
#include <util/fs.h>

#include <vector>

namespace wallet {

enum WalletFlags : uint64_t {
    // wallet flags in the upper section (> 1 << 31) will lead to not opening the wallet if flag is unknown
    // unknown wallet flags in the lower section <= (1 << 31) will be tolerated

    // will categorize coins as clean (not reused) and dirty (reused), and handle
    // them with privacy considerations in mind
    WALLET_FLAG_AVOID_REUSE = (1ULL << 0),

    // Indicates that the metadata has already been upgraded to contain key origins
    WALLET_FLAG_KEY_ORIGIN_METADATA = (1ULL << 1),

    // Indicates that the descriptor cache has been upgraded to cache last hardened xpubs
    WALLET_FLAG_LAST_HARDENED_XPUB_CACHED = (1ULL << 2),

    // will enforce the rule that the wallet can't contain any private keys (only watch-only/pubkeys)
    WALLET_FLAG_DISABLE_PRIVATE_KEYS = (1ULL << 32),

    //! Flag set when a wallet contains no HD seed and no private keys, scripts,
    //! addresses, and other watch only things, and is therefore "blank."
    //!
    //! The main function this flag serves is to distinguish a blank wallet from
    //! a newly created wallet when the wallet database is loaded, to avoid
    //! initialization that should only happen on first run.
    //!
    //! A secondary function of this flag, which applies to descriptor wallets
    //! only, is to serve as an ongoing indication that descriptors in the
    //! wallet should be created manually, and that the wallet should not
    //! generate automatically generate new descriptors if it is later
    //! encrypted. To support this behavior, descriptor wallets unlike legacy
    //! wallets do not automatically unset the BLANK flag when things are
    //! imported.
    //!
    //! This flag is also a mandatory flag to prevent previous versions of
    //! bitcoin from opening the wallet, thinking it was newly created, and
    //! then improperly reinitializing it.
    WALLET_FLAG_BLANK_WALLET = (1ULL << 33),

    //! Indicate that this wallet supports DescriptorScriptPubKeyMan
    WALLET_FLAG_DESCRIPTORS = (1ULL << 34),

    //! Indicates that the wallet needs an external signer
    WALLET_FLAG_EXTERNAL_SIGNER = (1ULL << 35),
};

//! Get the path of the wallet directory.
fs::path GetWalletDir();

/** Descriptor with some wallet metadata */
class WalletDescriptor
{
private:
    int32_t range_start = 0; // First item in range; start of range, inclusive, i.e. [range_start, range_end). This never changes.
    int32_t next_index = 0; // Position of the next item to generate
    int32_t range_end = 0; // Item after the last; end of range, exclusive, i.e. [range_start, range_end). This will increment with each TopUp()

    mutable std::optional<uint256> m_canonical_hash; // Hash of the canonical string, used as a shortcut for comparing canonical strings

    uint256 GetCanonicalHash() const;

public:
    const std::shared_ptr<const Descriptor> descriptor;
    uint64_t creation_time = 0;
    DescriptorCache cache;

    int32_t GetStart() const { return range_start; }
    int32_t GetNext() const { return next_index; }
    int32_t GetEnd() const { return range_end; }

    //! Increments the next_index of the descriptor.
    void IncNext()
    {
        next_index++;
    }

    //! Increments the next_index of the descriptor.
    void DecNext()
    {
        next_index--;
    }

    //! Sets the range_end of the descriptor.
    void SetEnd(int32_t end)
    {
        if (!descriptor->IsRange()) {
            CHECK_NONFATAL(end == 1);
        }
        range_end = end;
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        std::string descriptor_str = descriptor->ToString();
        s << descriptor_str << creation_time << next_index << range_start << range_end;
    }

    template <typename Stream>
    static WalletDescriptor FromStream(deserialize_type, Stream& s)
    {
        std::string descriptor_str;
        uint64_t creation_time;
        int32_t next_index, range_start, range_end;
        s >> descriptor_str >> creation_time >> next_index >> range_start >> range_end;

        std::string error;
        FlatSigningProvider keys;
        // A descriptor of the wallet's own is read whatever the rules of the chain are: mr() too.
        auto descs = Parse(descriptor_str, keys, error, true, /*allow_p2mr=*/true);
        if (descs.empty()) {
            throw std::ios_base::failure("Invalid descriptor: " + error);
        }
        if (descs.size() > 1) {
            throw std::ios_base::failure("Can't load a multipath descriptor from databases");
        }
        return WalletDescriptor(std::move(descs.at(0)), creation_time, range_start, range_end, next_index);
    }

    WalletDescriptor() = delete;
    WalletDescriptor(std::shared_ptr<Descriptor> descriptor, uint64_t creation_time, int32_t range_start, int32_t range_end, int32_t next_index)
    : range_start(descriptor->IsRange() ? range_start : 0),
      next_index(next_index),
      range_end(descriptor->IsRange() ? range_end : 1),
      descriptor(descriptor),
      creation_time(creation_time)
    {}

    /** Replaces all metadata (range, start, end, creation time), and cache from another WalletDescriptor if it has the same canonical descriptor string.
     *  The descriptor itself is not replaced to preserve existing serialization to maintain compatibility with previous software versions that expect
     *  specific serialization.
     */
    void UpdateFrom(const WalletDescriptor& other);

    // Compare by using the canonical string to make the hardened indicators consistent for comparison
    bool IsCanonicallyEquivalent(const WalletDescriptor& other) const;
};

WalletDescriptor GenerateWalletDescriptor(const CExtPubKey& master_key, const OutputType& output_type, bool internal);

/** The descriptor of a wallet's P2MR addresses (BIP 360). Without `shrincs`, an address is a
 *  tree of two leaves: a Schnorr key with OP_CHECKSIG, and an SLH-DSA key with OP_CHECKSLHDSA.
 *  With `shrincs`, a tree of three leaves, mr({pk(K),{shrincs(S),slh(H)}}): the Schnorr leaf at
 *  depth 1, and a SHRINCS key with OP_CHECKSHRINCS and the SLH-DSA leaf at depth 2.
 *
 *  The Schnorr keys are m/360h/coin'/0h/c/i, where c is 1 for change and 0 otherwise. The
 *  SLH-DSA keys are made from the hardened children i of the node m/360h/coin'/1h/c'.
 *
 *  The descriptor does not contain the master public key, as the other descriptors of a wallet
 *  do: a quantum computer gets the master private key from it, and with that every SLH-DSA key.
 *  It has the extended public key of m/360h/coin'/0h, which the SLH-DSA keys are not below, and
 *  it names the node by the identifier of its public key. So the master private key is needed
 *  to make it. `keys` is set to the private keys that the wallet keeps with the descriptor in
 *  place of the master private key: that of m/360h/coin'/0h and that of each node. The
 *  SHRINCS keys are made from the hardened children i of the node m/360h/coin'/3h/c', named and
 *  kept in the same way as the SLH-DSA node. See doc/pq/spec.md. */
WalletDescriptor GenerateP2MRWalletDescriptor(const CExtKey& master_key, bool internal, std::vector<CKey>& keys, bool shrincs = false);

/** Whether the pqshrincs deployment can be active on this chain at all: false where it is set to
 *  never activate (main, testnet3, testnet4 and signet, and regtest where it is never active:
 *  with -vbparams=pqshrincs:-2:..., or with pq not always active and no -vbparams=pqshrincs:...).
 *  Where it cannot, the wallet writes nothing about SHRINCS keys. */
bool ShrincsCanBeActive();

/** Whether the pqshrincs deployment can never be active on this network, whatever the options:
 *  main, testnet3, testnet4 and signet, whose chain parameters make it never active, and on which
 *  -vbparams cannot change it (it can on regtest only). There the wallet never opens a SHRINCS
 *  state file nor writes a SHRINCS record, whatever is on the disk. */
bool ShrincsNeverOnThisNetwork();
} // namespace wallet

#endif // BITCOIN_WALLET_WALLETUTIL_H
