// Copyright (c) 2010-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! @file common/types.h is a home for simple enum and struct type definitions
//! that can be used internally by functions in the libbitcoin_common library,
//! but also used externally by node, wallet, and GUI code.
//!
//! This file is intended to define only simple types that do not have external
//! dependencies. More complicated types should be defined in dedicated header
//! files.

#ifndef BITCOIN_COMMON_TYPES_H
#define BITCOIN_COMMON_TYPES_H

#include <optional>

class ShrincsStateKeeper;

namespace common {
/** The kind of leaf of a P2MR (BIP 360) script tree that an input is signed through. */
enum class P2MRLeaf {
    SCHNORR, //!< <x-only public key> OP_CHECKSIG
    SLHDSA,  //!< <SLH-DSA public key> OP_CHECKSLHDSA
    SHRINCS, //!< <SHRINCS public key> OP_CHECKSHRINCS
};

enum class PSBTError {
    MISSING_INPUTS,
    SIGHASH_MISMATCH,
    EXTERNAL_SIGNER_NOT_FOUND,
    EXTERNAL_SIGNER_FAILED,
    UNSUPPORTED,
    INCOMPLETE,
    INVALID_TX,
};
/**
 * Instructions for how a PSBT should be signed or filled with information.
 */
struct PSBTFillOptions {
    /**
     * Whether to sign or not.
     */
    bool sign{true};

    /**
     * The sighash type to use when signing (if PSBT does not specify).
     */
    std::optional<int> sighash_type{std::nullopt};

    /**
     * Whether to create the final scriptSig or scriptWitness if possible.
     */
    bool finalize{true};

    /**
     * Whether to fill in bip32 derivation information if available.
     */
    bool bip32_derivs{true};

    /**
     * Whether the P2MR rules apply to the next block. If so, an input that spends a P2MR output
     * and has a final witness is checked against those rules.
     */
    bool p2mr_active{false};

    /**
     * The kind of leaf to sign an input that spends a P2MR output through. No signature is made
     * for a leaf of the other kind.
     */
    P2MRLeaf p2mr_leaf{P2MRLeaf::SCHNORR};

    /**
     * Whether the next block is in Phase B of pqsunset. If so, an input that spends a P2MR output
     * is never completed through the Schnorr leaf, also not with a signature already in the PSBT.
     */
    bool pq_sunset{false};

    /**
     * The state of SHRINCS keys, for stateful signatures; without it, SHRINCS signatures are
     * stateless. Not owned.
     */
    ShrincsStateKeeper* shrincs_keeper{nullptr};

    /**
     * Whether the rule of OP_CHECKSHRINCS applies to the next block (pqshrincs, while the P2MR
     * rules do), as the chain says. Without it a SHRINCS signature field is not used, and a final
     * witness through a leaf with that opcode is not valid (the opcode is OP_SUCCESS129).
     */
    bool shrincs_active{false};
};

} // namespace common

#endif // BITCOIN_COMMON_TYPES_H
