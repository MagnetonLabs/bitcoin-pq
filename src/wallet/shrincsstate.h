// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_SHRINCSSTATE_H
#define BITCOIN_WALLET_SHRINCSSTATE_H

#include <primitives/transaction_identifier.h>
#include <script/sign.h>
#include <shrincskey.h>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/result.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace wallet {

/** The points of a signature at which -testshrincscrash stops the process (regtest only). */
enum class ShrincsCrashPoint : uint8_t {
    BEFORE_WRITE,   //!< The wallet has decided to sign; the state file is not touched yet.
    BEFORE_RENAME,  //!< The new state is in the temporary file, flushed; the state file is the old one.
    BEFORE_DATABASE, //!< The new state file is in place and flushed; the database has the old generation.
    BEFORE_SIGN,    //!< The new state file and the database's generation are on the disk; no signature exists yet.
    BEFORE_RELEASE, //!< The signature exists in memory; it has not left the signer.
    STATELESS_SWITCH, //!< A switch to stateless-only that is not a signature: one of its two writes (state file, database) is done, the other is not.
    RESTORE,        //!< restorewallet: the marked copy of the backup has the wallet's name; the copy under its own name is not removed yet.
};

/** "<point>:<n>": stop at the n-th time (n >= 1) a signature reaches the point. Points:
 *  before_write, before_rename, before_database, before_sign, before_release, stateless_switch
 *  for the n-th switch to stateless-only, and restore for the n-th restorewallet of the process. */
std::optional<std::pair<ShrincsCrashPoint, int>> ParseShrincsCrash(std::string_view arg);

/**
 * The signing state of a wallet's SHRINCS keys: for each key that has signed, the next one-time key
 * to use, and whether the wallet may sign statefully at all.
 *
 * It lives in a file of its own beside the wallet's database, not in the database, and the copy in
 * memory is the one that counts while the wallet is loaded. Every change is written to a temporary
 * file, flushed to the disk (F_FULLFSYNC on macOS), renamed over the state file, and the directory
 * is flushed, before the change takes effect. A file that is torn, unreadable, missing, or of
 * another wallet instance makes the wallet stateless-only, for good.
 *
 * A one-time key is used only after the state that records it as used is on the disk: Reserve()
 * writes first, and only then gives the index to the signer.
 *
 * Every write raises the file's generation by 1. Before a signature, the wallet database records
 * the generation too, after the state file is on the disk. A state file whose generation is below
 * the database's has gone back in time on its own: the wallet loads it stateless-only.
 */
class ShrincsState final : public ShrincsStateKeeper
{
public:
    enum class Mode : uint8_t {
        STATEFUL = 0,
        STATELESS_ONLY = 1,
    };

    //! The largest state file that is read; no larger one is written. No real state comes near it.
    static constexpr uint64_t MAX_FILE_SIZE{64 << 20};
    //! A stateful write never reaches this generation; a stateless-only state stays at it.
    static constexpr uint64_t MAX_GENERATION{std::numeric_limits<uint64_t>::max()};

    //! The state file of the wallet whose database file is `database_file`.
    static fs::path FileFor(const fs::path& database_file);
    /** Whether anything is at `path`, also a link that leads nowhere (which fs::exists() follows).
     *  A name that cannot be checked counts as taken. */
    static bool Present(const fs::path& path);

    /** A new state for a new wallet instance, written to `file`, at generation 1. With `record`,
     *  the generation record of the wallet database (SetGenerationRecord()), generation 1 is
     *  recorded once the file is on the disk. Fails if a file is there already, or the file cannot
     *  be written, or the generation cannot be recorded (the file is then removed, or, if it cannot
     *  be, made stateless-only). */
    static util::Result<std::unique_ptr<ShrincsState>> Create(const fs::path& file, const uint256& instance_id, std::function<bool(uint64_t)> record = {});

    /**
     * The state in `file`, of the wallet instance whose database holds `instance_id` (nothing if
     * the database holds none) and generation `database_generation` (0 if it holds none).
     * Stateless-only, and written so, if the file is missing, cannot be read, fails its checksum,
     * has another instance id, or has a generation below the database's; and for `distrust` (the
     * reason why a SHRINCS record of the database could not be read, or the database's
     * stateless-only mark), unless the file is stateless-only already. A missing file gives the
     * reason `distrust` if there is one. Fails only if a stateless-only state that it has to write
     * cannot be written.
     */
    static util::Result<std::unique_ptr<ShrincsState>> Load(const fs::path& file, const std::optional<uint256>& instance_id, uint64_t database_generation = 0, const std::optional<std::string>& distrust = std::nullopt);

    /** Write a stateless-only state to `file` for a wallet that has not been loaded yet (one that
     *  restorewallet has just copied). */
    static bool WriteStatelessOnly(const fs::path& file, const std::string& reason);

    Mode GetMode() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::string StatelessReason() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** The writes of a one-time key that failed in this process (each input it was for was signed
     *  statelessly, or refused under a limit), and whether the last such write failed. */
    uint64_t WriteFailures() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool LastWriteFailed() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    const uint256& InstanceId() const { return m_instance_id; }
    //! The generation of the last write.
    uint64_t Generation() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** How every write records its generation in the wallet database, after the state file is on
     *  the disk (and, in Reserve(), before a one-time key is given out); false if the record could
     *  not be committed, which fails the write. Without it, nothing is recorded. */
    void SetGenerationRecord(std::function<bool(uint64_t)> record) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    const fs::path& File() const { return m_file; }

    //! The one-time key the next signature of `pubkey` will use; nothing for the stateless path.
    std::optional<uint64_t> NextIndex(const ShrincsPubKey& pubkey) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! The next index of every key that has signed.
    std::map<ShrincsPubKey, uint64_t> NextIndexes() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Make the state stateless-only for good, and write it. The memory copy is stateless-only even
     *  if the write fails. Returns false while neither the database record nor the state file says
     *  stateless-only: a later call, the next Reserve(), SignatureSeen() and the destructor try
     *  the writes again, until both are done. */
    bool SetStatelessOnly(const std::string& reason) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** A stateful signature of `pubkey` with one-time key `index` was seen on the chain or in the
     *  mempool. If this state would still give that one-time key (or a later one) out, another copy
     *  of the wallet has signed: stateless-only. Returns true if that happened now. */
    bool SignatureSeen(const ShrincsPubKey& pubkey, uint64_t index) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * This state signs for `pubkeys` in this process. If another stateful state of this process
     * has the same instance id or signs for one of the same keys, both become stateless-only, for
     * good: two copies of one key signing statefully in one process would give out the same
     * one-time keys. Reserve() makes the same check for the key it signs with.
     *
     * The process never forgets a key it has seen here: per key, whether it is stopped, the path of
     * the state file that last held it statefully, and the next one-time key after the highest
     * that a state of the process gave out for it (kept when a holder is destroyed). This state
     * also becomes stateless-only if one of `pubkeys` is stopped, was held from another path, or
     * has a later next one-time key than this state has for it; the key is then stopped, and so is
     * every loaded holder of it. A stateless-only state stops each of `pubkeys` and every loaded
     * holder of them, and holds none.
     */
    void Claim(const std::vector<ShrincsPubKey>& pubkeys) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Forget every key Claim() has seen, and remember at most `max_keys` from now on (the default
     *  without one). For tests, which use the same keys in many states of one process; no state
     *  may be alive. */
    static void ForgetKeysForTesting(std::optional<size_t> max_keys = std::nullopt);
    bool Reserve(const ShrincsPubKey& pubkey, const uint256& sighash, std::optional<uint64_t> limit, std::optional<uint64_t>& index) override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Reserve() for a signature of the input of the unsigned transaction `coin.first` that spends
     *  the wallet's coin `coin.second`: a key that has signed another message of that input
     *  statefully in this process signs statelessly. */
    bool Reserve(const ShrincsPubKey& pubkey, const uint256& sighash, const std::optional<std::pair<Txid, COutPoint>>& coin, std::optional<uint64_t> limit, std::optional<uint64_t>& index) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void SignatureMade() override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Stop the process at a point of a later signature (-testshrincscrash).
    void SetCrashPoint(ShrincsCrashPoint point, int n) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    ShrincsState(const ShrincsState&) = delete;
    ShrincsState& operator=(const ShrincsState&) = delete;
    ~ShrincsState();

private:
    ShrincsState(fs::path file, const uint256& instance_id, uint64_t generation, Mode mode, std::string reason, std::map<ShrincsPubKey, uint64_t> next, std::function<bool(uint64_t)> record = {})
        : m_file{std::move(file)}, m_instance_id{instance_id}, m_generation{generation}, m_record_generation{std::move(record)}, m_mode{mode}, m_stateless_only{mode != Mode::STATEFUL}, m_reason{std::move(reason)}, m_next{std::move(next)} {}

    //! Write the state for a one-time key: the file, then the generation record.
    bool WriteLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Record the generation in the wallet database; true without a record.
    bool RecordGenerationLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /** Write a switch to stateless-only that is not on the disk yet (m_stateless_pending): the
     *  database record, then the file. False if neither of the two could be written. */
    bool PersistStatelessOnlyLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void MaybeCrash(ShrincsCrashPoint point) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /** Make the state stateless-only in memory, its write pending (PersistStatelessOnlyLocked()).
     *  True if it was stateful. */
    bool SwitchStatelessOnly(std::string_view reason) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Lock order: the registry's mutex of shrincsstate.cpp (process-wide), then one state's
     * m_mutex. Claim() and the destructor of a state that has claimed take the registry's mutex,
     * so neither is called while any state's m_mutex is held; the generation record runs under
     * m_mutex and must not call them either.
     * Not seen by the lock-order check: Claim(), Reserve(), SetStatelessOnly() and SignatureSeen()
     * must not be called while a transaction of a wallet database is open (WalletBatch::TxnBegin).
     * The generation record writes through a batch of its own, and a write waits until an open
     * transaction of that database ends; Claim() also writes to the database of another wallet
     * whose state it turns stateless-only. It makes such states stateless-only in memory under the
     * registry's mutex, and writes them after it has released it. Under the registry's mutex it
     * does not wait for the m_mutex of a state that is stateless-only already (m_stateless_only),
     * which may be held over such a write; it does wait for a stateful state that is writing a
     * one-time key (Reserve()), which must be done before that state turns stateless-only.
     */
    mutable Mutex m_mutex;
    //! Whether Claim() entered this state in the registry; set under the registry's mutex.
    std::atomic<bool> m_registered{false};
    const fs::path m_file;
    const uint256 m_instance_id;
    uint64_t m_generation GUARDED_BY(m_mutex);
    std::function<bool(uint64_t)> m_record_generation GUARDED_BY(m_mutex);
    Mode m_mode GUARDED_BY(m_mutex){Mode::STATEFUL};
    //! Whether m_mode is stateless-only, readable without m_mutex: set under m_mutex together with
    //! m_mode, and never cleared.
    std::atomic<bool> m_stateless_only{false};
    std::string m_reason GUARDED_BY(m_mutex);
    //! The switch to stateless-only is not yet in both the database record and the state file.
    bool m_stateless_pending GUARDED_BY(m_mutex){false};
    uint64_t m_write_failures GUARDED_BY(m_mutex){0};
    bool m_last_write_failed GUARDED_BY(m_mutex){false};
    std::map<ShrincsPubKey, uint64_t> m_next GUARDED_BY(m_mutex);
    //! The one-time key each (key, message) was signed with in this process: signing the same
    //! message again with the same one-time key gives the same signature, and uses no other key.
    std::map<std::pair<ShrincsPubKey, uint256>, uint64_t> m_signed GUARDED_BY(m_mutex);
    //! The inputs (unsigned transaction and the coin it spends) that each key has signed
    //! statefully in this process (as m_signed, not kept across a restart).
    std::set<std::tuple<ShrincsPubKey, Txid, COutPoint>> m_signed_coin GUARDED_BY(m_mutex);
    std::optional<ShrincsCrashPoint> m_crash_point GUARDED_BY(m_mutex);
    int m_crash_countdown GUARDED_BY(m_mutex){0};
};

/**
 * The keeper of the SHRINCS signatures of one unsigned transaction `txid` (its scriptSigs and
 * witnesses left out): a one-time key only for an input that spends a coin in `own` (the coins
 * that the transaction spends and that the wallet could select as safe, each with its SHRINCS keys:
 * CWallet::ShrincsKeysOfOwnInputs), and by one of that coin's keys, at most once per key and input
 * (ShrincsState::Reserve()). Any other signature is stateless: an input that spends an output the
 * wallet does not know, as a PSBT of another party may hold, or an output of an unconfirmed
 * payment of another party, uses no one-time key, also with a key of the wallet.
 */
class ShrincsTxKeeper final : public ShrincsStateKeeper
{
public:
    ShrincsTxKeeper(ShrincsState& state, const Txid& txid, std::map<COutPoint, std::set<ShrincsPubKey>> own)
        : m_state{state}, m_txid{txid}, m_own{std::move(own)} {}
    //! Without the input: stateless.
    bool Reserve(const ShrincsPubKey& pubkey, const uint256& sighash, std::optional<uint64_t> limit, std::optional<uint64_t>& index) override;
    bool ReserveForInput(const COutPoint& prevout, const ShrincsPubKey& pubkey, const uint256& sighash, std::optional<uint64_t> limit, std::optional<uint64_t>& index) override;
    void SignatureMade() override { m_state.SignatureMade(); }

private:
    ShrincsState& m_state;
    const Txid m_txid;
    const std::map<COutPoint, std::set<ShrincsPubKey>> m_own;
    //! A write of a one-time key failed in this call: the later inputs are signed statelessly.
    bool m_write_failed{false};
};

} // namespace wallet

#endif // BITCOIN_WALLET_SHRINCSSTATE_H
