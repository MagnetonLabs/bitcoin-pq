// Copyright (c) 2017-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_TX_CHECK_H
#define BITCOIN_CONSENSUS_TX_CHECK_H

/**
 * Context-independent transaction checking code that can be called outside the
 * bitcoin server and doesn't depend on chain or mempool state. Transaction
 * verification code that does call server functions or depend on server state
 * belongs in tx_verify.h/cpp instead.
 */

class CScript;
class CTransaction;
class TxValidationState;

bool CheckTransaction(const CTransaction& tx, TxValidationState& state);

/** Whether Phase A of the sunset rules (BIP 361, doc/pq/spec.md Part 4) allows an output with this
 *  script: a witness program of version 2 or higher, or a script that is provably unspendable. */
bool IsPQSunsetOutput(const CScript& script_pub_key);

#endif // BITCOIN_CONSENSUS_TX_CHECK_H
