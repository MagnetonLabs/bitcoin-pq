// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_SIGN_H
#define BITCOIN_SCRIPT_SIGN_H

#include <attributes.h>
#include <common/types.h>
#include <consensus/amount.h>
#include <pqkey.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/keyorigin.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <shrincskey.h>
#include <uint256.h>

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

class COutPoint;
class CTxIn;
class CTxOut;
class Coin;

struct bilingual_str;
struct CMutableTransaction;
struct SignatureData;

using common::P2MRLeaf;

/**
 * Keeps the state of a signer's SHRINCS keys: which one-time key each stateful signature uses.
 * Without one, a signer makes stateless SHRINCS signatures only. A signer asks it only for a
 * signature of hash type SIGHASH_DEFAULT or SIGHASH_ALL; one of any other hash type is stateless.
 */
class ShrincsStateKeeper
{
public:
    virtual ~ShrincsStateKeeper() = default;
    /**
     * The one-time key for a signature of `sighash` by `pubkey`, recorded as used, on the disk,
     * before this returns; `index` is nothing for the stateless path. With a `limit`, a one-time
     * key past it, and the stateless path, are refused. Returns false if no signature may be made.
     * A one-time key that cannot be recorded gives the stateless path (refused under a limit).
     */
    virtual bool Reserve(const ShrincsPubKey& pubkey, const uint256& sighash, std::optional<uint64_t> limit, std::optional<uint64_t>& index) = 0;
    //! Reserve() for the input that spends `prevout`.
    virtual bool ReserveForInput(const COutPoint& prevout, const ShrincsPubKey& pubkey, const uint256& sighash, std::optional<uint64_t> limit, std::optional<uint64_t>& index)
    {
        return Reserve(pubkey, sighash, limit, index);
    }
    //! Called once a signature exists, before it leaves the signer.
    virtual void SignatureMade() {}
};

struct SignOptions {
    int sighash_type{SIGHASH_DEFAULT};
    //! Whether the P2MR rules apply to the next block. If so, inputs that spend a P2MR output are
    //! signed and are checked against those rules. If not, such an output is a witness program
    //! of an unknown version.
    bool p2mr_active{false};
    //! The kind of leaf that P2MR outputs are spent through. An input is never signed through a
    //! leaf of the other kind: the two differ by 7,794 bytes of witness, and whoever set the fee
    //! of the transaction counted on this one.
    P2MRLeaf p2mr_leaf{P2MRLeaf::SCHNORR};
    //! The state of SHRINCS keys, for stateful signatures. Not owned.
    ShrincsStateKeeper* shrincs_keeper{nullptr};
    //! The last one-time key a signature of a SHRINCS key may use (its fee was set for it).
    std::map<ShrincsPubKey, uint64_t> shrincs_limits{};
    //! Whether the rule of OP_CHECKSHRINCS applies to the next block (pqshrincs, while the P2MR
    //! rules do), as the chain says. A witness that an input already has is checked with it.
    bool shrincs_active{false};
};

/** The flags that a witness an input already has is checked against: the standard ones, with the
 *  P2MR rules if they apply to the next block, and with the rule of OP_CHECKSHRINCS if that
 *  applies too. Both come from the chain, never from the witness or the leaf that it spends. */
script_verify_flags ExistingWitnessScriptVerifyFlags(bool p2mr_active, bool shrincs_active, bool pq_sunset = false);

/** The flags a signer checks an input against: the standard ones, with the P2MR rules if it signs
 *  inputs that spend P2MR outputs (through a leaf of the given kind), and with the rule of
 *  OP_CHECKSHRINCS if that leaf is the SHRINCS leaf. A signer chooses that leaf only where the
 *  rule is active: without it the opcode is OP_SUCCESS129, which the standard flags refuse. */
script_verify_flags SignerScriptVerifyFlags(std::optional<P2MRLeaf> leaf);

/** The kind of leaf that an input spending a P2MR output is signed and sized through, when
 *  `chosen` is the kind asked for: the SLH-DSA leaf in place of the SHRINCS leaf of a tree that has
 *  no SHRINCS leaf, and of one whose SHRINCS private key the signer does not hold while it holds
 *  the private key of its SLH-DSA leaf (`slhdsa_key_only`). A signer that holds neither (a
 *  watch-only wallet) sizes for the SHRINCS leaf, for whoever holds its key. The choice is made per
 *  input: one transaction may spend coins of both kinds of tree. */
constexpr P2MRLeaf P2MRLeafForTree(P2MRLeaf chosen, bool tree_has_shrincs_leaf, bool slhdsa_key_only = false)
{
    return chosen == P2MRLeaf::SHRINCS && (!tree_has_shrincs_leaf || slhdsa_key_only) ? P2MRLeaf::SLHDSA : chosen;
}

/** Interface for signature creators. */
class BaseSignatureCreator {
public:
    virtual ~BaseSignatureCreator() = default;
    virtual const BaseSignatureChecker& Checker() const =0;

    /** Create a singular (non-script) signature. */
    virtual bool CreateSig(const SigningProvider& provider, std::vector<unsigned char>& vchSig, const CKeyID& keyid, const CScript& scriptCode, SigVersion sigversion) const =0;
    virtual bool CreateSchnorrSig(const SigningProvider& provider, std::vector<unsigned char>& sig, const XOnlyPubKey& pubkey, const uint256* leaf_hash, const uint256* merkle_root, SigVersion sigversion) const =0;
    virtual std::vector<uint8_t> CreateMuSig2Nonce(const SigningProvider& provider, const CPubKey& aggregate_pubkey, const CPubKey& script_pubkey, const CPubKey& part_pubkey, const uint256* leaf_hash, const uint256* merkle_root, SigVersion sigversion, const SignatureData& sigdata) const =0;
    virtual bool CreateMuSig2PartialSig(const SigningProvider& provider, uint256& partial_sig, const CPubKey& aggregate_pubkey, const CPubKey& script_pubkey, const CPubKey& part_pubkey, const uint256* leaf_hash, const std::vector<std::pair<uint256, bool>>& tweaks, SigVersion sigversion, const SignatureData& sigdata) const =0;
    virtual bool CreateMuSig2AggregateSig(const std::vector<CPubKey>& participants, std::vector<uint8_t>& sig, const CPubKey& aggregate_pubkey, const CPubKey& script_pubkey, const uint256* leaf_hash, const std::vector<std::pair<uint256, bool>>& tweaks, SigVersion sigversion, const SignatureData& sigdata) const =0;
    /** Create a signature for OP_CHECKSLHDSA in the leaf with the given hash of a P2MR (BIP 360) script tree. */
    virtual bool CreateSLHDSASig(const SigningProvider& provider, std::vector<unsigned char>& sig, const SLHDSAPubKey& pubkey, const uint256& leaf_hash, SigVersion sigversion) const =0;
    /** Create a signature for OP_CHECKSHRINCS in the leaf with the given hash of a P2MR (BIP 360)
     *  script tree. A stateful signature uses up one of the key's one-time keys. */
    virtual bool CreateShrincsSig(const SigningProvider& provider, std::vector<unsigned char>& sig, const ShrincsPubKey& pubkey, const uint256& leaf_hash, SigVersion sigversion) const { return false; }
    /** The kind of leaf through which inputs that spend a P2MR output are signed. Without a
     *  value they are not signed: such an output is a witness program of an unknown version. */
    virtual std::optional<P2MRLeaf> P2MRLeafToSign() const { return std::nullopt; }
};

/** A signature creator for transactions. */
class MutableTransactionSignatureCreator : public BaseSignatureCreator
{
    const CMutableTransaction& m_txto;
    unsigned int nIn;
    SignOptions m_options;
    CAmount amount;
    const MutableTransactionSignatureChecker checker;
    const PrecomputedTransactionData* m_txdata;

    std::optional<uint256> ComputeSchnorrSignatureHash(const uint256* leaf_hash, SigVersion sigversion, uint8_t key_version = 0) const;

public:
    MutableTransactionSignatureCreator(const CMutableTransaction& tx LIFETIMEBOUND, unsigned int input_idx, const CAmount& amount, const SignOptions& options);
    MutableTransactionSignatureCreator(const CMutableTransaction& tx LIFETIMEBOUND, unsigned int input_idx, const CAmount& amount, const PrecomputedTransactionData* txdata, const SignOptions& options);
    const BaseSignatureChecker& Checker() const override { return checker; }
    bool CreateSig(const SigningProvider& provider, std::vector<unsigned char>& vchSig, const CKeyID& keyid, const CScript& scriptCode, SigVersion sigversion) const override;
    bool CreateSchnorrSig(const SigningProvider& provider, std::vector<unsigned char>& sig, const XOnlyPubKey& pubkey, const uint256* leaf_hash, const uint256* merkle_root, SigVersion sigversion) const override;
    std::vector<uint8_t> CreateMuSig2Nonce(const SigningProvider& provider, const CPubKey& aggregate_pubkey, const CPubKey& script_pubkey, const CPubKey& part_pubkey, const uint256* leaf_hash, const uint256* merkle_root, SigVersion sigversion, const SignatureData& sigdata) const override;
    bool CreateMuSig2PartialSig(const SigningProvider& provider, uint256& partial_sig, const CPubKey& aggregate_pubkey, const CPubKey& script_pubkey, const CPubKey& part_pubkey, const uint256* leaf_hash, const std::vector<std::pair<uint256, bool>>& tweaks, SigVersion sigversion, const SignatureData& sigdata) const override;
    bool CreateMuSig2AggregateSig(const std::vector<CPubKey>& participants, std::vector<uint8_t>& sig, const CPubKey& aggregate_pubkey, const CPubKey& script_pubkey, const uint256* leaf_hash, const std::vector<std::pair<uint256, bool>>& tweaks, SigVersion sigversion, const SignatureData& sigdata) const override;
    bool CreateSLHDSASig(const SigningProvider& provider, std::vector<unsigned char>& sig, const SLHDSAPubKey& pubkey, const uint256& leaf_hash, SigVersion sigversion) const override;
    bool CreateShrincsSig(const SigningProvider& provider, std::vector<unsigned char>& sig, const ShrincsPubKey& pubkey, const uint256& leaf_hash, SigVersion sigversion) const override;
    std::optional<P2MRLeaf> P2MRLeafToSign() const override;
};

/** A signature checker that accepts all signatures */
extern const BaseSignatureChecker& DUMMY_CHECKER;
/** A signature creator that just produces 71-byte empty signatures. */
extern const BaseSignatureCreator& DUMMY_SIGNATURE_CREATOR;
/** A signature creator that just produces 72-byte empty signatures. */
extern const BaseSignatureCreator& DUMMY_MAXIMUM_SIGNATURE_CREATOR;
/** A creator like one of the two above (the second with max_sig) that also signs for P2MR
 *  (BIP 360) outputs, through the given kind of leaf: with 64 zero bytes for a Schnorr
 *  signature, 7,856 for an SLH-DSA signature and 5,777 (the largest, a stateless signature) for
 *  a SHRINCS signature. */
const BaseSignatureCreator& DummySignatureCreatorP2MR(P2MRLeaf leaf, bool max_sig);

typedef std::pair<CPubKey, std::vector<unsigned char>> SigPair;

// This struct contains information from a transaction input and also contains signatures for that input.
// The information contained here can be used to create a signature and is also filled by ProduceSignature
// in order to construct final scriptSigs and scriptWitnesses.
struct SignatureData {
    bool complete = false; ///< Stores whether the scriptSig and scriptWitness are complete
    bool witness = false; ///< Stores whether the input this SigData corresponds to is a witness input
    CScript scriptSig; ///< The scriptSig of an input. Contains complete signatures or the traditional partial signatures format
    CScript redeem_script; ///< The redeemScript (if any) for the input
    CScript witness_script; ///< The witnessScript (if any) for the input. witnessScripts are used in P2WSH outputs.
    CScriptWitness scriptWitness; ///< The scriptWitness of an input. Contains complete signatures or the traditional partial signatures format. scriptWitness is part of a transaction input per BIP 144.
    TaprootSpendData tr_spenddata; ///< Taproot spending data.
    std::optional<TaprootBuilder> tr_builder; ///< Taproot tree used to build tr_spenddata.
    std::map<CKeyID, SigPair> signatures; ///< BIP 174 style partial signatures for the input. May contain all signatures necessary for producing a final scriptSig or scriptWitness.
    std::map<CKeyID, std::pair<CPubKey, KeyOriginInfo>> misc_pubkeys;
    std::vector<unsigned char> taproot_key_path_sig; /// Schnorr signature for key path spending
    std::map<std::pair<XOnlyPubKey, uint256>, std::vector<unsigned char>> taproot_script_sigs; ///< (Partial) schnorr signatures, indexed by XOnlyPubKey and leaf_hash.
    std::map<XOnlyPubKey, std::pair<std::set<uint256>, KeyOriginInfo>> taproot_misc_pubkeys; ///< Miscellaneous Taproot pubkeys involved in this input along with their leaf script hashes and key origin data. Also includes the Taproot internal and output keys (may have no leaf script hashes).
    std::map<CKeyID, XOnlyPubKey> tap_pubkeys; ///< Misc Taproot pubkeys involved in this input, by hash. (Equivalent of misc_pubkeys but for Taproot.)
    P2MRSpendData p2mr_spenddata; ///< Script tree of the P2MR (BIP 360) output that the input spends: the leaves that are known.
    std::map<std::pair<SLHDSAPubKey, uint256>, std::vector<unsigned char>> slhdsa_sigs; ///< SLH-DSA signatures, indexed by SLHDSAPubKey and leaf_hash. Schnorr signatures for a P2MR leaf are in taproot_script_sigs.
    std::map<SLHDSAPubKey, std::pair<std::set<uint256>, KeyOriginInfo>> slhdsa_misc_pubkeys; ///< SLH-DSA public keys involved in this input along with their leaf script hashes and key origin data. (Those of the Schnorr keys of a P2MR leaf are in taproot_misc_pubkeys.)
    std::map<std::pair<ShrincsPubKey, uint256>, std::vector<unsigned char>> shrincs_sigs; ///< SHRINCS signatures, indexed by ShrincsPubKey and leaf_hash.
    std::map<ShrincsPubKey, std::pair<std::set<uint256>, KeyOriginInfo>> shrincs_misc_pubkeys; ///< SHRINCS public keys involved in this input along with their leaf script hashes and key origin data.
    std::vector<CKeyID> missing_pubkeys; ///< KeyIDs of pubkeys which could not be found
    std::vector<CKeyID> missing_sigs; ///< KeyIDs of pubkeys for signatures which could not be found
    uint160 missing_redeem_script; ///< ScriptID of the missing redeemScript (if any)
    uint256 missing_witness_script; ///< SHA256 of the missing witnessScript (if any)
    std::map<std::vector<uint8_t>, std::vector<uint8_t>> sha256_preimages; ///< Mapping from a SHA256 hash to its preimage provided to solve a Script
    std::map<std::vector<uint8_t>, std::vector<uint8_t>> hash256_preimages; ///< Mapping from a HASH256 hash to its preimage provided to solve a Script
    std::map<std::vector<uint8_t>, std::vector<uint8_t>> ripemd160_preimages; ///< Mapping from a RIPEMD160 hash to its preimage provided to solve a Script
    std::map<std::vector<uint8_t>, std::vector<uint8_t>> hash160_preimages; ///< Mapping from a HASH160 hash to its preimage provided to solve a Script
    //! Map MuSig2 aggregate pubkeys to its participants
    std::map<CPubKey, std::vector<CPubKey>> musig2_pubkeys;
    //! Mapping from pair of MuSig2 aggregate pubkey, and tapleaf hash to map of MuSig2 participant pubkeys to MuSig2 public nonce
    std::map<std::pair<CPubKey, uint256>, std::map<CPubKey, std::vector<uint8_t>>> musig2_pubnonces;
    //! Mapping from pair of MuSig2 aggregate pubkey, and tapleaf hash to map of MuSig2 participant pubkeys to MuSig2 partial signature
    std::map<std::pair<CPubKey, uint256>, std::map<CPubKey, uint256>> musig2_partial_sigs;

    SignatureData() = default;
    explicit SignatureData(const CScript& script) : scriptSig(script) {}
    void MergeSignatureData(SignatureData sigdata);
};

/** Produce a script signature using a generic signature creator. */
bool ProduceSignature(const SigningProvider& provider, const BaseSignatureCreator& creator, const CScript& scriptPubKey, SignatureData& sigdata);

/** Extract signature data from a transaction input, and insert it. */
SignatureData DataFromTransaction(const CMutableTransaction& tx, unsigned int nIn, const CTxOut& txout);
void UpdateInput(CTxIn& input, const SignatureData& data);

/** Check whether a scriptPubKey is known to be segwit. */
bool IsSegWitOutput(const SigningProvider& provider, const CScript& script);

/** Sign the CMutableTransaction */
bool SignTransaction(CMutableTransaction& mtx, const SigningProvider* provider, const std::map<COutPoint, Coin>& coins, const SignOptions& options, std::map<int, bilingual_str>& input_errors);

#endif // BITCOIN_SCRIPT_SIGN_H
