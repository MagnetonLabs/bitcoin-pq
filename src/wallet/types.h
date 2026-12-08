// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! @file wallet/types.h is a home for public enum and struct type definitions
//! that are used by internally by wallet code, but also used externally by node
//! or GUI code.
//!
//! This file is intended to define only simple types that do not have external
//! dependencies. More complicated public wallet types like CCoinControl should
//! be defined in dedicated header files.

#ifndef BITCOIN_WALLET_TYPES_H
#define BITCOIN_WALLET_TYPES_H

#include <consensus/amount.h>
#include <consensus/params.h>
#include <policy/feerate.h>
#include <primitives/transaction.h>
#include <util/fees.h>
#include <util/translation.h>

#include <optional>
#include <utility>
#include <vector>

namespace wallet {
struct MinimumFeeRateResult {
    CFeeRate fee_rate;
    FeeReason fee_reason;
    std::optional<int> returned_target;

    MinimumFeeRateResult(CFeeRate fee_rate, FeeReason fee_reason, std::optional<int> returned_target)
        : fee_rate{fee_rate}, fee_reason{fee_reason}, returned_target{std::move(returned_target)} {}
};

/** The rules for the next block that decide which outputs the wallet may make and how it spends
 *  P2MR outputs. A wallet operation reads them once (CWallet::GetPQRules) and makes and signs its
 *  transaction under them, so that a block that changes them in between cannot give it the rules
 *  of two blocks. */
struct PQRules {
    //! Whether the P2MR rules (the "pq" deployment) apply.
    bool p2mr_active{false};
    //! The phase of the sunset rules (the "pqsunset" deployment).
    PQSunsetPhase sunset_phase{PQSunsetPhase::NONE};
    //! Whether OP_CHECKSHRINCS applies in P2MR leaves (the "pqshrincs" deployment).
    bool shrincs_active{false};
};

/**
 * Address purpose field that has been been stored with wallet sending and
 * receiving addresses since BIP70 payment protocol support was added in
 * https://github.com/bitcoin/bitcoin/pull/2539. This field is not currently
 * used for any logic inside the wallet, but it is still shown in RPC and GUI
 * interfaces and saved for new addresses. It is basically redundant with an
 * address's IsMine() result.
 */
enum class AddressPurpose {
    RECEIVE,
    SEND,
    REFUND, //!< Never set in current code may be present in older wallet databases
};

struct CreatedTransactionResult
{
    CTransactionRef tx;
    CAmount fee;
    FeeReason fee_reason;
    std::optional<unsigned int> change_pos;
    //! The size that the fee was set for: the signed transaction must not be larger.
    int64_t fee_vsize{-1};
    //! The weight of each input as it was sized for that fee, in the order of the inputs of tx.
    std::vector<int64_t> fee_input_weights;

    CreatedTransactionResult(CTransactionRef _tx, CAmount _fee, std::optional<unsigned int> _change_pos, FeeReason _fee_reason)
        : tx(_tx), fee(_fee), fee_reason(_fee_reason), change_pos(_change_pos) {}
};

//! Machine-readable wallet error codes.
//!
//! @note Add new codes only when callers need to handle the condition
//! differently. For errors that should only be displayed to the user, use
//! WalletErrorCode::GenericError and provide the user-facing details in WalletError::message.
enum class WalletErrorCode {
    //! Generic wallet error. Callers may present the accompanying message to
    //! the user.
    GenericError,

    //! The wallet is locked and the operation requires access to private keys.
    //! Callers may ask the user to unlock the wallet and retry the operation.
    UnlockNeeded,
};

//! Wallet-layer error with both programmatic and user-facing information.
//!
//! Wallet methods should return a specific WalletErrorCode only when callers
//! can handle that condition differently. Otherwise, use WalletErrorCode::GenericError
//! and describe the failure in `message`.
struct WalletError {
    //! Machine-readable error code for callers that need programmatic handling.
    WalletErrorCode code;
    //! User-facing translated error message
    bilingual_str message;
};

} // namespace wallet

#endif // BITCOIN_WALLET_TYPES_H
