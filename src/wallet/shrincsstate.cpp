// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h> // IWYU pragma: keep

#include <wallet/shrincsstate.h>

#include <hash.h>
#include <logging.h>
#include <serialize.h>
#include <streams.h>
#include <tinyformat.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/syserror.h>
#include <util/translation.h>

#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <system_error>
#include <utility>
#include <set>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#ifdef WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

namespace wallet {
namespace {
//! "SHRS", then a version byte. Version 2 added the generation.
constexpr uint32_t FILE_MAGIC{0x53524853};
constexpr uint8_t FILE_VERSION{2};
//! No real state comes near this size: 48 + 8 bytes per key.
constexpr uint64_t MAX_FILE_SIZE{ShrincsState::MAX_FILE_SIZE};

struct FileContents {
    uint256 instance_id;
    uint64_t generation{0};
    ShrincsState::Mode mode{ShrincsState::Mode::STATEFUL};
    std::string reason{};
    std::map<ShrincsPubKey, uint64_t> next{};
};

std::vector<unsigned char> Serialize(const FileContents& contents)
{
    DataStream stream;
    stream << FILE_MAGIC << FILE_VERSION << contents.instance_id << contents.generation << static_cast<uint8_t>(contents.mode) << contents.reason;
    WriteCompactSize(stream, contents.next.size());
    for (const auto& [pubkey, next] : contents.next) stream << pubkey << next;
    HashWriter hasher;
    hasher.write(std::as_bytes(std::span{stream}));
    const uint256 checksum{hasher.GetSHA256()};
    stream << checksum;
    const auto bytes{std::as_bytes(std::span{stream})};
    return {reinterpret_cast<const unsigned char*>(bytes.data()), reinterpret_cast<const unsigned char*>(bytes.data()) + bytes.size()};
}

//! The size of the file that Serialize() makes of a state with `keys` keys and reason `reason`.
uint64_t FileSize(size_t keys, const std::string& reason)
{
    return 4 + 1 + 32 + 8 + 1 + GetSizeOfCompactSize(reason.size()) + reason.size() + GetSizeOfCompactSize(keys) + uint64_t{keys} * (ShrincsPubKey::SIZE + 8) + 32;
}

//! Whether anything is at `path`, also a link that leads nowhere (which fs::exists() follows).
bool Present(const fs::path& path)
{
    std::error_code ec;
    return fs::symlink_status(path, ec).type() != fs::file_type::not_found;
}

/** `file` opened for reading if it is a regular file. Anything else at that name (a link, a FIFO,
 *  a directory, a device) is not opened: the open of a FIFO waits for a writer, and a link may
 *  lead to a file of another wallet. */
FILE* OpenRegular(const fs::path& file)
{
    std::error_code ec;
    if (fs::symlink_status(file, ec).type() != fs::file_type::regular) return nullptr;
#ifdef WIN32
    return fsbridge::fopen(file, "rb");
#else
    // The name may be replaced between the check and the open: the open neither follows a link nor
    // waits, and what it opened is checked again.
    const int fd{open(file.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)};
    if (fd == -1) return nullptr;
    struct stat st;
    FILE* f{fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? fdopen(fd, "rb") : nullptr};
    if (!f) close(fd);
    return f;
#endif
}

/** `path` made as a new file and opened for writing. Fails if anything is at that name, also a
 *  link (which is not followed) or a FIFO. (Not fopen() mode "x", which the C runtime of the
 *  MinGW build does not have; see IsDirWritable().) */
FILE* CreateNew(const fs::path& path)
{
#ifdef WIN32
    const int fd{_wopen(path.wstring().c_str(), _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY | _O_NOINHERIT, _S_IREAD | _S_IWRITE)};
    if (fd == -1) return nullptr;
    FILE* f{_fdopen(fd, "wb")};
    if (!f) _close(fd);
#else
    const int fd{open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666)};
    if (fd == -1) return nullptr;
    FILE* f{fdopen(fd, "wb")};
    if (!f) close(fd);
#endif
    return f;
}

//! The contents of a file, or nothing if it is missing, cannot be read, is not a regular file, or
//! is not a whole state.
std::optional<FileContents> Read(const fs::path& file)
{
    FILE* f{OpenRegular(file)};
    if (!f) return std::nullopt;
    std::vector<unsigned char> bytes;
    unsigned char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        bytes.insert(bytes.end(), buf, buf + n);
        if (bytes.size() > MAX_FILE_SIZE) break;
    }
    const bool error{ferror(f) != 0};
    fclose(f);
    if (error || bytes.size() > MAX_FILE_SIZE || bytes.size() < uint256::size()) return std::nullopt;

    const std::span<const unsigned char> body{std::span{bytes}.first(bytes.size() - uint256::size())};
    HashWriter hasher;
    hasher.write(std::as_bytes(body));
    const uint256 checksum{hasher.GetSHA256()};
    if (!std::ranges::equal(checksum, std::span{bytes}.last(uint256::size()))) return std::nullopt;

    try {
        DataStream stream{body};
        uint32_t magic;
        uint8_t version, mode;
        FileContents contents;
        stream >> magic >> version >> contents.instance_id >> contents.generation >> mode >> contents.reason;
        if (magic != FILE_MAGIC || version != FILE_VERSION || mode > static_cast<uint8_t>(ShrincsState::Mode::STATELESS_ONLY)) return std::nullopt;
        contents.mode = static_cast<ShrincsState::Mode>(mode);
        const uint64_t count{ReadCompactSize(stream)};
        for (uint64_t i{0}; i < count; ++i) {
            ShrincsPubKey pubkey;
            uint64_t next;
            stream >> pubkey >> next;
            if (next > SHRINCS_ONE_TIME_KEYS || !contents.next.emplace(pubkey, next).second) return std::nullopt;
        }
        if (!stream.empty()) return std::nullopt;
        return contents;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

/** Flush an open file to the disk. Unlike FileCommit(), every flush that did not happen is a
 *  failure, also on a file system that cannot flush (EINVAL from fdatasync()/fsync(), an error from
 *  F_FULLFSYNC): the state is then not known to be on the disk, and no one-time key is given out. */
bool StrictFileCommit(FILE* file)
{
#ifdef WIN32
    // FlushFileBuffers(): every failure is one already.
    return FileCommit(file);
#else
    if (fflush(file) != 0) return false;
#if defined(__APPLE__) && defined(F_FULLFSYNC)
    // On macOS fsync() leaves the data in the drive's cache; F_FULLFSYNC asks the drive to write it out.
    return fcntl(fileno(file), F_FULLFSYNC, 0) != -1;
#elif HAVE_FDATASYNC
    return fdatasync(fileno(file)) == 0;
#else
    return fsync(fileno(file)) == 0;
#endif
#endif
}

//! Flush a directory, so that a rename in it is on the disk; as strict as StrictFileCommit().
bool DirectoryFullCommit(const fs::path& dir)
{
#ifndef WIN32
    const int fd{open(dir.utf8string().c_str(), O_RDONLY)};
    if (fd < 0) return false;
#if defined(__APPLE__) && defined(F_FULLFSYNC)
    const int ret{fcntl(fd, F_FULLFSYNC, 0)};
#else
    const int ret{fsync(fd)};
#endif
    close(fd);
    return ret != -1;
#else
    return true;
#endif
}

fs::path TempFile(const fs::path& file)
{
    fs::path tmp{file};
    tmp += ".new";
    return tmp;
}

//! The first half of writing `contents` to `file` as one step: the temporary file, flushed.
bool WriteTemp(const fs::path& file, const FileContents& contents)
{
    const std::vector<unsigned char> bytes{Serialize(contents)};
    const fs::path tmp{TempFile(file)};
    // A file that Read() would refuse is not written: the state would be lost at the next load.
    if (bytes.size() > MAX_FILE_SIZE) {
        LogError("SHRINCS state: the state would take %u bytes, more than the %u that are read back", bytes.size(), MAX_FILE_SIZE);
        return false;
    }
    // The temporary file is this wallet's by its name: whatever is there is a leftover, and goes
    // first (a link is removed, not what it leads to). The file is then made new, so that the
    // write never goes through a link that someone put at that name into another file, of this
    // wallet or another, and never waits on a FIFO. Something that cannot be removed (a directory
    // with files in it) makes the create fail, and is left: it is not this write's.
    std::error_code ec;
    fs::remove(tmp, ec);
    FILE* f{CreateNew(tmp)};
    if (!f) {
        LogError("SHRINCS state: cannot create %s: %s", fs::PathToString(tmp), SysErrorString(errno));
        return false;
    }
    const bool written{fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size() && StrictFileCommit(f)};
    const int error{errno};
    if (fclose(f) != 0 || !written) {
        LogError("SHRINCS state: cannot write %s: %s", fs::PathToString(tmp), SysErrorString(written ? errno : error));
        // This call made the file: it removes it.
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

//! The second half: the temporary file renamed over `file`, and the directory flushed.
bool CommitTemp(const fs::path& file)
{
    if (!RenameOver(TempFile(file), file)) {
        LogError("SHRINCS state: cannot rename %s to %s: %s", fs::PathToString(TempFile(file)), fs::PathToString(file), SysErrorString(errno));
        return false;
    }
    if (!DirectoryFullCommit(file.parent_path())) {
        LogError("SHRINCS state: cannot flush the directory %s", fs::PathToString(file.parent_path()));
        return false;
    }
    return true;
}

const char* PointName(ShrincsCrashPoint point)
{
    switch (point) {
    case ShrincsCrashPoint::BEFORE_WRITE: return "before_write";
    case ShrincsCrashPoint::BEFORE_RENAME: return "before_rename";
    case ShrincsCrashPoint::BEFORE_DATABASE: return "before_database";
    case ShrincsCrashPoint::BEFORE_SIGN: return "before_sign";
    case ShrincsCrashPoint::BEFORE_RELEASE: return "before_release";
    case ShrincsCrashPoint::STATELESS_SWITCH: return "stateless_switch";
    case ShrincsCrashPoint::RESTORE: return "restore";
    }
    assert(false);
}
} // namespace

std::optional<std::pair<ShrincsCrashPoint, int>> ParseShrincsCrash(std::string_view arg)
{
    const std::vector<std::string> parts{util::SplitString(arg, ':')};
    if (parts.size() != 2) return std::nullopt;
    const auto n{ToIntegral<int>(parts[1])};
    if (!n || *n < 1) return std::nullopt;
    for (const auto point : {ShrincsCrashPoint::BEFORE_WRITE, ShrincsCrashPoint::BEFORE_RENAME, ShrincsCrashPoint::BEFORE_DATABASE, ShrincsCrashPoint::BEFORE_SIGN, ShrincsCrashPoint::BEFORE_RELEASE, ShrincsCrashPoint::STATELESS_SWITCH, ShrincsCrashPoint::RESTORE}) {
        if (parts[0] == PointName(point)) return std::make_pair(point, *n);
    }
    return std::nullopt;
}

namespace {
//! What the process remembers of a SHRINCS key it has seen, for as long as it runs.
struct SeenKey {
    //! The state file that last held the key statefully (a hash of its path).
    uint256 file;
    //! The next one-time key after the highest that a state of the process gave out for it (at
    //! most SHRINCS_ONE_TIME_KEYS).
    uint16_t next{0};
    //! A state that held the key was switched to stateless-only in this process, or was loaded so.
    bool stopped{false};
};

/**
 * The most SHRINCS keys the process remembers. A key it cannot remember counts as stopped: its
 * holder turns stateless-only. Each key takes about 128 bytes (the 48-byte key, a 32-byte hash of
 * the path and 3 bytes, in a node of the map). In practice the keys are those of the wallets loaded
 * in the process (each has its keypool of SHRINCS keys, 2,000 for two descriptors at the default
 * keypool of 1,000): about 500 such wallets fill it, at about 128 MiB. Only a caller that loads
 * and unloads new wallets again and again gets there; it costs that caller stateful signing for
 * the wallets it loads after that, never a one-time key signing twice.
 */
constexpr size_t MAX_REMEMBERED_KEYS{1 << 20};
static_assert(SHRINCS_ONE_TIME_KEYS <= std::numeric_limits<uint16_t>::max());

/**
 * The stateful states of this process, with their instance ids and the SHRINCS keys each one signs
 * for, and every SHRINCS key that a state of the process has claimed, for the life of the process.
 * Lock order: the registry's mutex, then a state's m_mutex; the registry's mutex is never taken
 * while a state's m_mutex is held (see ShrincsState::m_mutex).
 */
struct Registry {
    Mutex mutex;
    std::map<ShrincsState*, uint256> instances GUARDED_BY(mutex);
    std::map<ShrincsPubKey, std::set<ShrincsState*>> signers GUARDED_BY(mutex);
    //! Never forgotten while the process runs: a copy of a wallet loaded after the holders of its
    //! keys were unloaded is checked against what they did.
    std::map<ShrincsPubKey, SeenKey> seen GUARDED_BY(mutex);
    size_t max_seen GUARDED_BY(mutex){MAX_REMEMBERED_KEYS};
    //! The states that a Claim() is writing after it released the mutex, each with the number of
    //! such Claim() calls: a state is not destroyed while it is here.
    std::map<const ShrincsState*, int> pinned GUARDED_BY(mutex);
    std::condition_variable unpinned;
};

Registry& GetRegistry()
{
    // Never freed: a state may outlive the static objects at exit.
    static Registry* const registry{new Registry};
    return *registry;
}

constexpr std::string_view SAME_PROCESS_REASON{"another wallet loaded in this process signs statefully for the same wallet instance or the same SHRINCS keys"};
constexpr std::string_view STATELESS_COPY_REASON{"another wallet loaded in this process holds the same SHRINCS keys and signs with the stateless path only"};
constexpr std::string_view STOPPED_REASON{"another wallet of this process with the same SHRINCS keys signs, or signed, with the stateless path only"};
constexpr std::string_view OTHER_FILE_REASON{"the same SHRINCS keys signed statefully in this process from a state file at another path (a copy, or this wallet moved)"};
constexpr std::string_view BEHIND_REASON{"this process gave out later one-time keys of the same SHRINCS keys than this state file has (a copy, or this file put back)"};
constexpr std::string_view FULL_REASON{"this process remembers no further SHRINCS keys"};

uint256 FileId(const fs::path& file)
{
    // The same directory reached through a link, or spelled another way, is the same file; a copy
    // reached through a link is still the copy. A directory that cannot be resolved keeps the path
    // as written, so that at worst the state stops.
    std::error_code ec;
    fs::path resolved{fs::weakly_canonical(file.parent_path(), ec)};
    if (ec || resolved.empty()) {
        resolved = file;
    } else {
        resolved /= file.filename();
    }
    return (HashWriter{} << fs::PathToString(resolved)).GetSHA256();
}

//! Runs a function when the scope ends, also when an exception leaves it.
template <typename F>
class ScopeExit
{
    F m_f;

public:
    explicit ScopeExit(F f) : m_f{std::move(f)} {}
    ~ScopeExit() { m_f(); }
    ScopeExit(const ScopeExit&) = delete;
    ScopeExit& operator=(const ScopeExit&) = delete;
};
} // namespace

void ShrincsState::ForgetKeysForTesting(std::optional<size_t> max_keys)
{
    Registry& registry{GetRegistry()};
    LOCK(registry.mutex);
    registry.seen.clear();
    registry.max_seen = max_keys.value_or(MAX_REMEMBERED_KEYS);
}

ShrincsState::~ShrincsState()
{
    // A switch to stateless-only that is not on the disk yet: a last try at the unload. (A state
    // loaded only to be read never has one.)
    bool stateful;
    std::map<ShrincsPubKey, uint64_t> next;
    {
        LOCK(m_mutex);
        PersistStatelessOnlyLocked();
        stateful = m_mode == Mode::STATEFUL;
        next = m_next;
    }
    // A state that never entered the registry is in none of its maps. Such a state (one loaded only
    // to be read) may be destroyed while another state's m_mutex is held.
    if (!m_registered) return;
    Registry& registry{GetRegistry()};
    WAIT_LOCK(registry.mutex, lock);
    // A Claim() of another state that turned this one stateless-only may still be writing it.
    registry.unpinned.wait(lock, [&]() EXCLUSIVE_LOCKS_REQUIRED(registry.mutex) { return !registry.pinned.contains(this); });
    registry.instances.erase(this);
    for (auto it{registry.signers.begin()}; it != registry.signers.end();) {
        if (it->second.erase(this)) {
            // The process keeps what this holder did with the key: the one-time keys it gave out,
            // and whether it was stopped.
            if (const auto seen{registry.seen.find(it->first)}; seen != registry.seen.end()) {
                if (const auto n{next.find(it->first)}; n != next.end()) seen->second.next = static_cast<uint16_t>(std::max<uint64_t>(seen->second.next, n->second));
                if (!stateful) seen->second.stopped = true;
            }
        }
        it = it->second.empty() ? registry.signers.erase(it) : std::next(it);
    }
}

// The analysis cannot tell that the other states' m_mutex is not held here: a state takes the
// registry's mutex only while it holds none of the states' mutexes.
void ShrincsState::Claim(const std::vector<ShrincsPubKey>& pubkeys) NO_THREAD_SAFETY_ANALYSIS
{
    AssertLockNotHeld(m_mutex);
    Registry& registry{GetRegistry()};
    std::vector<ShrincsState*> switched;
    bool conflict{false};
    {
    LOCK(registry.mutex);
    // A state that is stateless-only already is not waited for: another Claim() may be writing
    // it. Its next indexes are not needed, as every key it reports stops.
    const bool stateful{!m_stateless_only && GetMode() == Mode::STATEFUL};
    const std::map<ShrincsPubKey, uint64_t> next{stateful ? NextIndexes() : std::map<ShrincsPubKey, uint64_t>{}};
    const uint256 file{FileId(m_file)};
    std::set<ShrincsState*> others;
    if (stateful) {
        for (const auto& [state, id] : registry.instances) {
            if (state != this && id == m_instance_id) others.insert(state);
        }
        registry.instances.emplace(this, m_instance_id);
        m_registered = true;
    }
    // Why this state stops, if it does: the first cause found. A stateless-only state stops every
    // key it reports (it, or the wallet it was copied from, may have used their one-time keys);
    // it does not hold them.
    std::optional<std::string_view> reason;
    if (!others.empty()) reason = SAME_PROCESS_REASON;
    for (const ShrincsPubKey& pubkey : pubkeys) {
        const auto n{next.find(pubkey)};
        const uint64_t key_next{n == next.end() ? 0 : n->second};
        std::optional<std::string_view> stop;
        if (const auto holders{registry.signers.find(pubkey)}; holders != registry.signers.end()) {
            // Which of the two is the copy cannot be told, and a second copy in this process means
            // the directory or the keys were copied: a third copy may exist elsewhere. Both stop,
            // in memory first, here: from this point neither gives out a one-time key. Another
            // holder that is stateless-only already (as after an earlier conflict) is a conflict
            // too: it may have used the one-time keys that this state would give.
            for (ShrincsState* state : holders->second) {
                if (state == this) continue;
                others.insert(state);
                stop = stateful ? SAME_PROCESS_REASON : STATELESS_COPY_REASON;
            }
        }
        auto seen{registry.seen.find(pubkey)};
        if (seen == registry.seen.end()) {
            if (registry.seen.size() < registry.max_seen) {
                seen = registry.seen.emplace(pubkey, SeenKey{.file = file, .next = static_cast<uint16_t>(key_next), .stopped = false}).first;
            } else if (!stop) {
                stop = FULL_REASON;
            }
        } else if (!stop) {
            // A holder of the key that is gone (its wallet unloaded): this state is the same file
            // at or past the one-time keys that holder gave out, or it stops.
            if (seen->second.stopped) {
                stop = STOPPED_REASON;
            } else if (seen->second.file != file) {
                stop = OTHER_FILE_REASON;
            } else if (key_next < seen->second.next) {
                stop = BEHIND_REASON;
            }
        }
        if (!stateful && !stop) stop = STATELESS_COPY_REASON;
        if (stop && !reason) reason = stop;
        if (!stop && seen != registry.seen.end()) seen->second.next = static_cast<uint16_t>(std::max<uint64_t>(seen->second.next, key_next));
        if (stateful) registry.signers[pubkey].insert(this);
    }
    conflict = reason.has_value();
    if (conflict) {
        // Every key of a state that stops is stopped for the life of the process.
        for (const ShrincsPubKey& pubkey : pubkeys) {
            if (const auto seen{registry.seen.find(pubkey)}; seen != registry.seen.end()) seen->second.stopped = true;
        }
    }
    for (ShrincsState* state : others) {
        // Stateless-only already (pinned by another Claim() that may be writing it, or writing a
        // switch of its own): nothing to switch, and its m_mutex is not waited for here.
        if (state->m_stateless_only) continue;
        if (!state->SwitchStatelessOnly(stateful ? SAME_PROCESS_REASON : STATELESS_COPY_REASON)) continue;
        ++registry.pinned[state];
        switched.push_back(state);
    }
    if (conflict && stateful) SwitchStatelessOnly(*reason);
    }
    // The pins go when this call ends, also if a write throws: a pinned state waits for them in
    // its destructor.
    const ScopeExit unpin{[&] {
        if (switched.empty()) return;
        {
            LOCK(registry.mutex);
            for (ShrincsState* state : switched) {
                if (--registry.pinned[state] == 0) registry.pinned.erase(state);
            }
        }
        registry.unpinned.notify_all();
    }};
    // Then the writes, without the registry's mutex: each records the switch in a wallet
    // database, which can wait for that database, and no other state of the process waits for
    // it. A state pinned here is not destroyed meanwhile.
    for (ShrincsState* state : switched) {
        LOCK(state->m_mutex);
        state->PersistStatelessOnlyLocked();
    }
    if (conflict) {
        LOCK(m_mutex);
        PersistStatelessOnlyLocked();
    }
}

bool ShrincsState::SwitchStatelessOnly(std::string_view reason)
{
    LOCK(m_mutex);
    if (m_mode != Mode::STATEFUL) return false;
    LogWarning("SHRINCS: %s; this wallet signs with the stateless path only, for good", reason);
    m_mode = Mode::STATELESS_ONLY;
    m_stateless_only = true;
    m_reason = std::string{reason};
    m_stateless_pending = true;
    return true;
}

fs::path ShrincsState::FileFor(const fs::path& database_file)
{
    fs::path file{database_file};
    file += ".shrincs";
    return file;
}

util::Result<std::unique_ptr<ShrincsState>> ShrincsState::Create(const fs::path& file, const uint256& instance_id, std::function<bool(uint64_t)> record)
{
    if (Present(file)) {
        return util::Error{Untranslated(strprintf("The SHRINCS state file %s exists already", fs::PathToString(file)))};
    }
    const FileContents contents{.instance_id = instance_id, .generation = 1};
    if (!WriteTemp(file, contents) || !CommitTemp(file)) {
        return util::Error{Untranslated(strprintf("Cannot write the SHRINCS state file %s", fs::PathToString(file)))};
    }
    // Like every later write, the creation is recorded after the file is on the disk. A file that
    // is left without its record is ahead of the database, and has given out no one-time key.
    if (record && !record(contents.generation)) {
        // The file this call wrote goes, so that nothing loads stateful from it; if it cannot be
        // removed, it is made stateless-only.
        std::error_code ec;
        if (!fs::remove(file, ec) || ec) WriteStatelessOnly(file, "the generation of the new SHRINCS state file could not be recorded");
        return util::Error{Untranslated("Cannot record the generation of the new SHRINCS state file in the wallet database")};
    }
    return std::unique_ptr<ShrincsState>{new ShrincsState(file, instance_id, contents.generation, Mode::STATEFUL, "", {}, std::move(record))};
}

util::Result<std::unique_ptr<ShrincsState>> ShrincsState::Load(const fs::path& file, const std::optional<uint256>& instance_id, uint64_t database_generation, const std::optional<std::string>& distrust)
{
    const uint256 id{instance_id.value_or(uint256{})};
    // A link that leads nowhere is something at that name too; it cannot be read.
    const bool exists{Present(file)};
    const std::optional<FileContents> contents{exists ? Read(file) : std::nullopt};
    std::string reason;
    if (!exists) {
        // A wallet whose database is marked (one restored from a backup) gives the mark's reason.
        reason = distrust.value_or("the SHRINCS state file is missing");
    } else if (!contents) {
        reason = "the SHRINCS state file cannot be read";
    } else if (contents->mode == Mode::STATELESS_ONLY) {
        return std::unique_ptr<ShrincsState>{new ShrincsState(file, id, contents->generation, Mode::STATELESS_ONLY, contents->reason, contents->next)};
    } else if (distrust) {
        reason = *distrust;
    } else if (!instance_id) {
        reason = "the wallet database has no SHRINCS instance id, but a SHRINCS state file is there";
    } else if (contents->instance_id != *instance_id) {
        reason = "the SHRINCS state file is of another wallet instance";
    } else if (contents->generation >= MAX_GENERATION - 1) {
        // No stateful write can follow the largest generation, nor the one before it (that write
        // would reach the largest).
        reason = "the SHRINCS state file has the largest generation";
    } else if (contents->generation < database_generation) {
        // The database recorded a later state before a signature: this file is an older copy,
        // and may give out one-time keys that have signed.
        reason = strprintf("the SHRINCS state file is older than the wallet database (generation %u, the database has %u)", contents->generation, database_generation);
    } else {
        // A file ahead of the database is allowed: the process stopped between the two writes,
        // or the database alone went back. The file is the authority.
        return std::unique_ptr<ShrincsState>{new ShrincsState(file, id, contents->generation, Mode::STATEFUL, "", contents->next)};
    }
    // Stateless-only, and written so: the state that was there is not trusted again.
    LogWarning("SHRINCS: %s; this wallet signs with the stateless path only, for good", reason);
    // The largest generation is terminal: it is not passed, and a stateless-only state stays at it.
    const uint64_t newest{std::max(contents ? contents->generation : 0, database_generation)};
    const uint64_t generation{newest == MAX_GENERATION ? MAX_GENERATION : newest + 1};
    const FileContents stateless{.instance_id = id, .generation = generation, .mode = Mode::STATELESS_ONLY, .reason = reason};
    if (!WriteTemp(file, stateless) || !CommitTemp(file)) {
        return util::Error{Untranslated(strprintf("Cannot write the SHRINCS state file %s", fs::PathToString(file)))};
    }
    return std::unique_ptr<ShrincsState>{new ShrincsState(file, id, generation, Mode::STATELESS_ONLY, reason, {})};
}

bool ShrincsState::WriteStatelessOnly(const fs::path& file, const std::string& reason)
{
    FileContents contents;
    contents.generation = 1;
    contents.mode = Mode::STATELESS_ONLY;
    contents.reason = reason;
    return WriteTemp(file, contents) && CommitTemp(file);
}

ShrincsState::Mode ShrincsState::GetMode() const
{
    LOCK(m_mutex);
    return m_mode;
}

uint64_t ShrincsState::Generation() const
{
    LOCK(m_mutex);
    return m_generation;
}

void ShrincsState::SetGenerationRecord(std::function<bool(uint64_t)> record)
{
    LOCK(m_mutex);
    m_record_generation = std::move(record);
}

std::string ShrincsState::StatelessReason() const
{
    LOCK(m_mutex);
    return m_reason;
}

uint64_t ShrincsState::WriteFailures() const
{
    LOCK(m_mutex);
    return m_write_failures;
}

bool ShrincsState::LastWriteFailed() const
{
    LOCK(m_mutex);
    return m_last_write_failed;
}

std::optional<uint64_t> ShrincsState::NextIndex(const ShrincsPubKey& pubkey) const
{
    LOCK(m_mutex);
    if (m_mode != Mode::STATEFUL) return std::nullopt;
    const auto it{m_next.find(pubkey)};
    const uint64_t next{it == m_next.end() ? 0 : it->second};
    if (next >= SHRINCS_ONE_TIME_KEYS) return std::nullopt;
    return next;
}

std::map<ShrincsPubKey, uint64_t> ShrincsState::NextIndexes() const
{
    LOCK(m_mutex);
    return m_next;
}

bool ShrincsState::SetStatelessOnly(const std::string& reason)
{
    LOCK(m_mutex);
    if (m_mode != Mode::STATELESS_ONLY) {
        LogWarning("SHRINCS: %s; this wallet signs with the stateless path only, for good", reason);
        m_mode = Mode::STATELESS_ONLY;
        m_stateless_only = true;
        m_reason = reason;
        m_stateless_pending = true;
    }
    return PersistStatelessOnlyLocked();
}

bool ShrincsState::PersistStatelessOnlyLocked()
{
    AssertLockHeld(m_mutex);
    if (!m_stateless_pending) return true;
    // A switch to stateless-only: the database first. A stop between the two writes then leaves
    // the database ahead of the state file, and that file, or any older one put back alone, loads
    // stateless-only. The file is written also if the record failed. Either write alone makes a
    // reload stateless-only; both are tried again until both are done.
    // At the largest generation, which is terminal, the switch is written at it again.
    if (m_generation < MAX_GENERATION) ++m_generation;
    FileContents contents{.instance_id = m_instance_id, .generation = m_generation, .mode = m_mode, .reason = m_reason, .next = m_next};
    // A stateless-only state signs with no next index; where they and the reason would pass the
    // size that is read back, they are left out of the file.
    if (FileSize(contents.next.size(), contents.reason) > MAX_FILE_SIZE) contents.next.clear();
    // Without a generation record (one that cannot be read), only the file can say it.
    const bool has_record{bool(m_record_generation)};
    const bool recorded{has_record && RecordGenerationLocked()};
    MaybeCrash(ShrincsCrashPoint::STATELESS_SWITCH);
    const bool written{WriteTemp(m_file, contents) && CommitTemp(m_file)};
    m_stateless_pending = !written || (has_record && !recorded);
    if (!recorded && !written) {
        LogError("SHRINCS state: neither the wallet database nor the state file records that this wallet is stateless-only; it signs statelessly, and the write is tried again at the next signature, at the next signature seen and at the unload");
        return false;
    }
    return true;
}

bool ShrincsState::SignatureSeen(const ShrincsPubKey& pubkey, uint64_t index)
{
    std::string reason;
    {
        LOCK(m_mutex);
        if (m_mode != Mode::STATEFUL) {
            PersistStatelessOnlyLocked();
            return false;
        }
        const auto it{m_next.find(pubkey)};
        const uint64_t next{it == m_next.end() ? 0 : it->second};
        if (index < next) return false;
        reason = strprintf("a signature with one-time key %u of the SHRINCS key %s is on the chain or in the mempool, and this wallet did not make it (its next one-time key is %u)", index, HexStr(pubkey.Bytes()).substr(0, 16), next);
    }
    SetStatelessOnly(reason);
    return true;
}

bool ShrincsState::Reserve(const ShrincsPubKey& pubkey, const uint256& sighash, std::optional<uint64_t> limit, std::optional<uint64_t>& index)
{
    return Reserve(pubkey, sighash, std::nullopt, limit, index);
}

bool ShrincsState::Reserve(const ShrincsPubKey& pubkey, const uint256& sighash, const std::optional<std::pair<Txid, COutPoint>>& coin, std::optional<uint64_t> limit, std::optional<uint64_t>& index)
{
    // A key that the wallet derived after it was loaded is checked here, before its first use.
    Claim({pubkey});
    LOCK(m_mutex);
    index.reset();
    // A stateless-only state signs statelessly, also a message that it signed before with a
    // one-time key. The stateless path is larger than any one-time key that a limit can name.
    if (m_mode != Mode::STATEFUL) {
        PersistStatelessOnlyLocked();
        return !limit;
    }
    // The same message again: the same one-time key gives the same signature (signing is
    // deterministic for a key, a one-time key and a message).
    if (const auto it{m_signed.find({pubkey, sighash})}; it != m_signed.end()) {
        if (limit && it->second > *limit) return false;
        index = it->second;
        return true;
    }
    // A key signs statefully at most once per input of an unsigned transaction (the coin it
    // spends): a further message of the same input (another amount or scriptPubKey of an input
    // that the message commits to) is signed statelessly, so that one transaction sent again and
    // again uses no more keys.
    if (coin && m_signed_coin.contains({pubkey, coin->first, coin->second})) return !limit;
    const auto it{m_next.find(pubkey)};
    const uint64_t next{it == m_next.end() ? 0 : it->second};
    if (next >= SHRINCS_ONE_TIME_KEYS) return !limit;
    // No stateful write can follow: the generation would reach the largest, or a key new to the
    // file would take it past the size that is read back. The wallet turns stateless-only, for
    // good, and signs statelessly; it never refuses for good.
    const char* terminal{m_generation >= MAX_GENERATION - 1 ? "the SHRINCS state generation cannot rise further" :
                         it == m_next.end() && FileSize(m_next.size() + 1, m_reason) > MAX_FILE_SIZE ? "the SHRINCS state file has room for no further key" : nullptr};
    if (terminal) {
        LogWarning("SHRINCS: %s; this wallet signs with the stateless path only, for good", terminal);
        m_mode = Mode::STATELESS_ONLY;
        m_stateless_only = true;
        m_reason = terminal;
        m_stateless_pending = true;
        PersistStatelessOnlyLocked();
        return !limit;
    }
    if (limit && next > *limit) return false;

    MaybeCrash(ShrincsCrashPoint::BEFORE_WRITE);
    // The one-time key counts as used from here on, also if the write fails: the file may hold
    // the new state or the old one, and either is safe while no signature with this key exists.
    // (In this process only: a reload before a later write can read the old file and give the
    // key again, which is safe for the same reason.)
    m_next[pubkey] = next + 1;
    if (!WriteLocked()) {
        // The one-time key cannot be written: the input is signed statelessly in this call, as no
        // one-time key is used and nothing has to be on the disk (unless a limit asks for a
        // one-time key). The wallet stays stateful; the next signature tries the write again.
        ++m_write_failures;
        m_last_write_failed = true;
        LogWarning("SHRINCS: the state file %s cannot be written (the error is logged above); this input is signed with the stateless path", fs::PathToString(m_file));
        return !limit;
    }
    m_last_write_failed = false;
    MaybeCrash(ShrincsCrashPoint::BEFORE_SIGN);
    m_signed.emplace(std::make_pair(pubkey, sighash), next);
    if (coin) m_signed_coin.emplace(pubkey, coin->first, coin->second);
    index = next;
    return true;
}

bool ShrincsTxKeeper::Reserve(const ShrincsPubKey& pubkey, const uint256& sighash, std::optional<uint64_t> limit, std::optional<uint64_t>& index)
{
    // The input is not known: the stateless path, which is larger than any one-time key that a
    // limit can name.
    index.reset();
    return !limit;
}

bool ShrincsTxKeeper::ReserveForInput(const COutPoint& prevout, const ShrincsPubKey& pubkey, const uint256& sighash, std::optional<uint64_t> limit, std::optional<uint64_t>& index)
{
    index.reset();
    // An input that spends no coin in `own`, or not by one of that coin's keys: the stateless path.
    const auto coin{m_own.find(prevout)};
    if (coin == m_own.end() || !coin->second.contains(pubkey)) return !limit;
    // After a write that failed in this call, the later inputs are signed statelessly without
    // another try: one failure, logged once, and one one-time key counted per call.
    if (m_write_failed) return !limit;
    const uint64_t failures{m_state.WriteFailures()};
    const bool reserved{m_state.Reserve(pubkey, sighash, std::make_pair(m_txid, prevout), limit, index)};
    if (m_state.WriteFailures() != failures) m_write_failed = true;
    return reserved;
}

void ShrincsState::SignatureMade()
{
    LOCK(m_mutex);
    MaybeCrash(ShrincsCrashPoint::BEFORE_RELEASE);
}

void ShrincsState::SetCrashPoint(ShrincsCrashPoint point, int n)
{
    LOCK(m_mutex);
    m_crash_point = point;
    m_crash_countdown = n;
}

bool ShrincsState::RecordGenerationLocked()
{
    AssertLockHeld(m_mutex);
    if (!m_record_generation) return true;
    bool recorded{false};
    try {
        recorded = m_record_generation(m_generation);
    } catch (const std::exception& e) {
        // A database that throws (one that cannot prepare its statements) has not recorded it: a
        // failed write, tried again like any other.
        LogError("SHRINCS state: the wallet database failed while recording generation %u: %s", m_generation, e.what());
    }
    if (!recorded) {
        LogError("SHRINCS state: cannot record generation %u in the wallet database", m_generation);
        return false;
    }
    return true;
}

bool ShrincsState::WriteLocked()
{
    AssertLockHeld(m_mutex);
    // A stateful write never reaches the largest generation, which is left to stateless-only.
    if (m_generation >= MAX_GENERATION - 1) {
        LogError("SHRINCS state: the generation cannot rise further; no one-time key is given");
        return false;
    }
    // The generation counts as used also if the write fails, like the one-time key.
    ++m_generation;
    const FileContents contents{.instance_id = m_instance_id, .generation = m_generation, .mode = m_mode, .reason = m_reason, .next = m_next};
    if (!WriteTemp(m_file, contents)) return false;
    MaybeCrash(ShrincsCrashPoint::BEFORE_RENAME);
    if (!CommitTemp(m_file)) return false;
    MaybeCrash(ShrincsCrashPoint::BEFORE_DATABASE);
    // Before a signature the database learns the generation only after the file is on the disk,
    // so it is never ahead of a file this process wrote for a one-time key; a failed record means
    // no signature. Every write is recorded, so that no older file passes the check at load.
    return RecordGenerationLocked();
}

void ShrincsState::MaybeCrash(ShrincsCrashPoint point)
{
    AssertLockHeld(m_mutex);
    if (m_crash_point != point || --m_crash_countdown > 0) return;
    LogError("Simulating a crash at the SHRINCS signing point %s. Goodbye.", PointName(point));
    std::_Exit(EXIT_SUCCESS);
}

} // namespace wallet
