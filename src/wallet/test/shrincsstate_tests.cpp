// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/shrincsstate.h>

#include <wallet/db.h>
#include <wallet/sqlite.h>
#include <wallet/context.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>

#include <chainparams.h>
#include <coins.h>
#include <hash.h>
#include <interfaces/chain.h>
#include <interfaces/wallet.h>
#include <key.h>
#include <key_io.h>
#include <random.h>
#include <script/descriptor.h>
#include <streams.h>
#include <test/util/logging.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/fs.h>
#include <util/time.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <climits>
#include <cstdio>
#include <fstream>
#include <functional>
#include <future>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <thread>
#include <vector>

#ifndef WIN32
#include <sys/stat.h>
#endif

namespace wallet {
namespace {
ShrincsPubKey Key(uint8_t fill)
{
    std::array<uint8_t, ShrincsPubKey::SIZE> bytes;
    bytes.fill(fill);
    return ShrincsPubKey{bytes};
}

uint256 Message(uint32_t n)
{
    uint256 hash;
    std::copy_n(reinterpret_cast<const uint8_t*>(&n), sizeof(n), hash.begin());
    hash.data()[31] = 0x5a;
    return hash;
}

std::vector<char> ReadAll(const fs::path& file)
{
    std::ifstream in{file.std_path(), std::ios::binary};
    return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

void WriteAll(const fs::path& file, const std::vector<char>& bytes)
{
    std::ofstream out{file.std_path(), std::ios::binary | std::ios::trunc};
    out.write(bytes.data(), bytes.size());
}

//! A state file as ShrincsState writes it (version 2), with any contents: `keys` keys that have
//! signed once each, and a reason that makes the file `size` bytes long if `size` is given.
void WriteStateFile(const fs::path& file, const uint256& instance_id, uint64_t generation, ShrincsState::Mode mode, const std::string& reason, uint32_t keys = 0, std::optional<uint64_t> size = std::nullopt)
{
    const auto serialize{[&](const std::string& r) {
        DataStream stream;
        stream << uint32_t{0x53524853} << uint8_t{2} << instance_id << generation << static_cast<uint8_t>(mode) << r;
        WriteCompactSize(stream, keys);
        for (uint32_t i{0}; i < keys; ++i) {
            std::array<uint8_t, ShrincsPubKey::SIZE> bytes{};
            std::copy_n(reinterpret_cast<const uint8_t*>(&i), sizeof(i), bytes.begin());
            bytes.back() = 0xee;
            stream << ShrincsPubKey{bytes} << uint64_t{1};
        }
        HashWriter hasher;
        hasher.write(std::as_bytes(std::span{stream}));
        stream << hasher.GetSHA256();
        return stream;
    }};
    DataStream stream{serialize(reason)};
    if (size) {
        // A reason of 65536 bytes or more has a length of 5 bytes in place of 1.
        const uint64_t base{stream.size() - reason.size() + 4};
        BOOST_REQUIRE(*size >= base + 65536);
        stream = serialize(std::string(*size - base, 'x'));
        BOOST_REQUIRE_EQUAL(stream.size(), *size);
    }
    std::ofstream out{file.std_path(), std::ios::binary | std::ios::trunc};
    out.write(reinterpret_cast<const char*>(stream.data()), stream.size());
}

//! Reserve a one-time key, which must be given.
uint64_t ReserveIndex(ShrincsState& state, const ShrincsPubKey& key, uint32_t message)
{
    std::optional<uint64_t> index;
    BOOST_REQUIRE(state.Reserve(key, Message(message), std::nullopt, index));
    BOOST_REQUIRE(index.has_value());
    return *index;
}

//! Run `call`; a call that has not returned after 30 seconds (an open that waits for the other
//! end of a FIFO) fails the test, which cannot go on while the call holds the state.
void ExpectReturns(const std::function<void()>& call)
{
    std::promise<void> done;
    std::future<void> returned{done.get_future()};
    std::thread thread{[&] { call(); done.set_value(); }};
    if (returned.wait_for(std::chrono::seconds{30}) != std::future_status::ready) {
        std::fputs("The call did not return within 30 seconds\n", stderr);
        std::abort();
    }
    thread.join();
}

struct ShrincsStateSetup : public BasicTestingSetup {
    fs::path dir{m_path_root / "shrincs"};
    fs::path file{ShrincsState::FileFor(dir / "wallet.dat")};
    uint256 id{m_rng.rand256()};
    // The process remembers every SHRINCS key it has seen; the cases of this suite reuse keys.
    ShrincsStateSetup()
    {
        fs::create_directories(dir);
        ShrincsState::ForgetKeysForTesting();
    }

    std::unique_ptr<ShrincsState> Fresh()
    {
        auto state{ShrincsState::Create(file, id)};
        BOOST_REQUIRE(state);
        return std::move(*state);
    }
    std::unique_ptr<ShrincsState> Reload(const std::optional<uint256>& instance_id)
    {
        auto state{ShrincsState::Load(file, instance_id)};
        BOOST_REQUIRE(state);
        return std::move(*state);
    }
    fs::path Temp() const
    {
        fs::path tmp{file};
        tmp += ".new";
        return tmp;
    }
    //! Something at the temporary name that a write cannot remove, so that the write fails: a
    //! directory with a file in it.
    void BlockTemp() const
    {
        fs::create_directories(Temp());
        WriteAll(Temp() / "x", {'x'});
    }
    void UnblockTemp() const
    {
        fs::remove(Temp() / "x");
        fs::remove(Temp());
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincsstate_tests, ShrincsStateSetup)

BOOST_AUTO_TEST_CASE(file_beside_the_database)
{
    BOOST_CHECK(ShrincsState::FileFor(dir / "wallet.dat") == dir / "wallet.dat.shrincs");
}

BOOST_AUTO_TEST_CASE(reserve_writes_before_it_returns)
{
    auto state{Fresh()};
    BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATEFUL);
    BOOST_CHECK(state->NextIndex(Key(1)) == 0U);
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 1), 0U);
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 2), 1U);
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(2), 3), 0U);
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 4), 2U);

    // What is on the disk is what was given out: a process that stopped now would go on from here.
    const auto loaded{Reload(id)};
    BOOST_CHECK(loaded->GetMode() == ShrincsState::Mode::STATEFUL);
    BOOST_CHECK(loaded->NextIndex(Key(1)) == 3U);
    BOOST_CHECK(loaded->NextIndex(Key(2)) == 1U);
    BOOST_CHECK(loaded->NextIndex(Key(3)) == 0U);
    BOOST_CHECK_EQUAL(loaded->NextIndexes().size(), 2U);

    // A new state is not made over an old one.
    BOOST_CHECK(!ShrincsState::Create(file, id));
}

BOOST_AUTO_TEST_CASE(same_message_same_one_time_key)
{
    auto state{Fresh()};
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 7), 0U);
    // The same message again: the same one-time key, so the same signature; no other key is used.
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 7), 0U);
    BOOST_CHECK(state->NextIndex(Key(1)) == 1U);
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 8), 1U);
    // Another key, the same message: its own one-time key.
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(2), 7), 0U);
}

BOOST_AUTO_TEST_CASE(same_message_same_signature)
{
    // Signing is deterministic for a key, a one-time key and a message: the same message signed
    // again with the memo's one-time key gives the same bytes, so no second message is signed.
    const ShrincsKey key{ShrincsKey::FromBIP32Child(GenerateRandomKey())};
    BOOST_REQUIRE(key.IsValid());
    auto state{Fresh()};
    const uint64_t first{ReserveIndex(*state, key.GetPubKey(), 7)};
    const uint64_t again{ReserveIndex(*state, key.GetPubKey(), 7)};
    BOOST_CHECK_EQUAL(first, again);
    std::vector<unsigned char> sig1, sig2;
    BOOST_REQUIRE(key.SignWithIndex(Message(7), first, sig1));
    BOOST_REQUIRE(key.SignWithIndex(Message(7), again, sig2));
    BOOST_CHECK(sig1 == sig2);
    BOOST_CHECK(ShrincsOneTimeIndex(sig1) == first);
}

BOOST_AUTO_TEST_CASE(one_key_per_unsigned_transaction)
{
    // 260 messages of one input of one unsigned transaction (each another amount or scriptPubKey
    // of an input that the message commits to): one one-time key, then the stateless path. The
    // first message again gets its key again; another transaction gets the next key; a keeper of
    // the transaction gives a key only to an input that spends a coin of the wallet, by its key.
    auto state{Fresh()};
    const Txid tx{Txid::FromUint256(Message(1000))};
    const COutPoint coin{Txid::FromUint256(Message(2000)), 0};
    std::optional<uint64_t> index;
    BOOST_REQUIRE(state->Reserve(Key(1), Message(0), std::make_pair(tx, coin), std::nullopt, index));
    BOOST_CHECK(index == 0U);
    int stateless{0};
    for (uint32_t n{1}; n < 260; ++n) {
        BOOST_REQUIRE(state->Reserve(Key(1), Message(n), std::make_pair(tx, coin), std::nullopt, index));
        stateless += !index;
    }
    BOOST_CHECK_EQUAL(stateless, 259);
    // A limit cannot be met by the stateless path.
    BOOST_CHECK(!state->Reserve(Key(1), Message(260), std::make_pair(tx, coin), uint64_t{10}, index));
    BOOST_CHECK(state->Reserve(Key(1), Message(0), std::make_pair(tx, coin), std::nullopt, index) && index == 0U);
    BOOST_CHECK(state->Reserve(Key(1), Message(261), std::make_pair(Txid::FromUint256(Message(1001)), coin), std::nullopt, index) && index == 1U);
    BOOST_CHECK(state->NextIndex(Key(1)) == 2U);
    const COutPoint first{Txid::FromUint256(Message(2001)), 0}, second{Txid::FromUint256(Message(2001)), 1}, unknown{Txid::FromUint256(Message(2002)), 0};
    ShrincsTxKeeper keeper{*state, Txid::FromUint256(Message(1002)), {{first, {Key(2)}}, {second, {Key(2)}}}};
    // Another key than the coin's, an input the wallet does not know, or no input: stateless.
    BOOST_CHECK(keeper.ReserveForInput(first, Key(1), Message(262), std::nullopt, index) && !index);
    BOOST_CHECK(keeper.ReserveForInput(unknown, Key(2), Message(263), std::nullopt, index) && !index);
    BOOST_CHECK(keeper.Reserve(Key(2), Message(264), std::nullopt, index) && !index);
    // Two coins of a key in the transaction: one one-time key each, then the stateless path.
    BOOST_CHECK(keeper.ReserveForInput(first, Key(2), Message(265), std::nullopt, index) && index == 0U);
    BOOST_CHECK(keeper.ReserveForInput(first, Key(2), Message(266), std::nullopt, index) && !index);
    BOOST_CHECK(keeper.ReserveForInput(second, Key(2), Message(267), std::nullopt, index) && index == 1U);
    BOOST_CHECK(keeper.ReserveForInput(second, Key(2), Message(268), std::nullopt, index) && !index);
    BOOST_CHECK(state->NextIndex(Key(1)) == 2U);
}

BOOST_AUTO_TEST_CASE(stateless_only_before_the_memo)
{
    // Once stateless-only, every signature is stateless, also of a message signed before.
    auto state{Fresh()};
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 7), 0U);
    BOOST_CHECK(state->SetStatelessOnly("imported"));
    std::optional<uint64_t> index{0};
    BOOST_CHECK(state->Reserve(Key(1), Message(7), std::nullopt, index));
    BOOST_CHECK(!index);
    // A limit refuses the stateless path, as for any other message.
    BOOST_CHECK(!state->Reserve(Key(1), Message(7), uint64_t{10}, index));
    BOOST_CHECK(!index);
}

BOOST_AUTO_TEST_CASE(last_one_time_key)
{
    auto state{Fresh()};
    for (uint64_t i{0}; i < SHRINCS_ONE_TIME_KEYS - 1; ++i) {
        BOOST_REQUIRE_EQUAL(ReserveIndex(*state, Key(1), i), i);
    }
    BOOST_CHECK(state->NextIndex(Key(1)) == SHRINCS_ONE_TIME_KEYS - 1);
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 1000), SHRINCS_ONE_TIME_KEYS - 1);
    // The exhaustion is on the disk before the last one-time key signs.
    BOOST_CHECK(!state->NextIndex(Key(1)));
    BOOST_CHECK(!Reload(id)->NextIndex(Key(1)));
    BOOST_CHECK_EQUAL(Reload(id)->NextIndexes().at(Key(1)), SHRINCS_ONE_TIME_KEYS);

    // From then on, the stateless path, unless a limit asks for a one-time key.
    std::optional<uint64_t> index{0};
    BOOST_CHECK(state->Reserve(Key(1), Message(1001), std::nullopt, index));
    BOOST_CHECK(!index);
    BOOST_CHECK(!state->Reserve(Key(1), Message(1002), uint64_t{300}, index));
    // Other keys are not affected.
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(2), 1), 0U);
}

BOOST_AUTO_TEST_CASE(limit_refuses_without_using_a_key)
{
    auto state{Fresh()};
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 1), 0U);
    std::optional<uint64_t> index;
    BOOST_CHECK(!state->Reserve(Key(1), Message(2), uint64_t{0}, index));
    BOOST_CHECK(state->NextIndex(Key(1)) == 1U);
    BOOST_CHECK(state->Reserve(Key(1), Message(2), uint64_t{1}, index));
    BOOST_CHECK(index == 1U);
    BOOST_CHECK(state->Reserve(Key(1), Message(3), uint64_t{5}, index));
    BOOST_CHECK(index == 2U);
}

BOOST_AUTO_TEST_CASE(torn_write)
{
    {
        auto state{Fresh()};
        for (uint32_t i{0}; i < 5; ++i) ReserveIndex(*state, Key(uint8_t(i)), i);
    }
    const std::vector<char> good{ReadAll(file)};
    BOOST_REQUIRE(!good.empty());
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATEFUL);

    // Every shorter file, as a write cut off at any byte would leave it.
    for (size_t size{0}; size < good.size(); ++size) {
        WriteAll(file, {good.begin(), good.begin() + size});
        const auto state{Reload(id)};
        BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
        BOOST_CHECK(!state->NextIndex(Key(0)));
    }
    // Every byte changed.
    for (size_t pos{0}; pos < good.size(); ++pos) {
        std::vector<char> bad{good};
        bad[pos] ^= 0x01;
        WriteAll(file, bad);
        BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    }
    // A longer file.
    std::vector<char> longer{good};
    longer.push_back(0);
    WriteAll(file, longer);
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);

    // The good file was replaced by a stateless-only one: that is for good.
    BOOST_CHECK(ReadAll(file) != good);
    const auto state{Reload(id)};
    BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(!state->StatelessReason().empty());
    std::optional<uint64_t> index{0};
    BOOST_CHECK(state->Reserve(Key(0), Message(9), std::nullopt, index));
    BOOST_CHECK(!index);
}

BOOST_AUTO_TEST_CASE(wrong_instance_id)
{
    {
        auto state{Fresh()};
        ReserveIndex(*state, Key(1), 1);
    }
    const uint256 other{m_rng.rand256()};
    const auto state{Reload(other)};
    BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(!state->NextIndex(Key(1)));
    BOOST_CHECK(!state->NextIndex(Key(2)));
    // Also for the first instance now: the file is stateless-only.
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
}

BOOST_AUTO_TEST_CASE(missing_file)
{
    // The database knows of SHRINCS keys, the state file is not there.
    BOOST_REQUIRE(!fs::exists(file));
    const auto state{Reload(id)};
    BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(fs::exists(file));
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
}

BOOST_AUTO_TEST_CASE(file_without_instance_in_database)
{
    {
        auto state{Fresh()};
        ReserveIndex(*state, Key(1), 1);
    }
    // A state file, but the database has no instance id (a database from before the first key).
    BOOST_CHECK(Reload(std::nullopt)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
}

BOOST_AUTO_TEST_CASE(restored_wallet)
{
    BOOST_REQUIRE(ShrincsState::WriteStatelessOnly(file, "restored"));
    const auto state{Reload(id)};
    BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK_EQUAL(state->StatelessReason(), "restored");
    BOOST_CHECK(Reload(std::nullopt)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
}

BOOST_AUTO_TEST_CASE(stateless_only_is_for_good)
{
    auto state{Fresh()};
    ReserveIndex(*state, Key(1), 1);
    BOOST_CHECK(state->SetStatelessOnly("imported"));
    std::optional<uint64_t> index{0};
    BOOST_CHECK(state->Reserve(Key(1), Message(2), std::nullopt, index));
    BOOST_CHECK(!index);
    BOOST_CHECK(!state->Reserve(Key(1), Message(3), uint64_t{10}, index));
    const auto loaded{Reload(id)};
    BOOST_CHECK(loaded->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK_EQUAL(loaded->StatelessReason(), "imported");
}

BOOST_AUTO_TEST_CASE(signature_seen_on_chain)
{
    auto state{Fresh()};
    ReserveIndex(*state, Key(1), 1);
    ReserveIndex(*state, Key(1), 2);
    // This wallet's own signatures: below the next index.
    BOOST_CHECK(!state->SignatureSeen(Key(1), 0));
    BOOST_CHECK(!state->SignatureSeen(Key(1), 1));
    BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATEFUL);
    // One this state would still give out: another copy signed.
    BOOST_CHECK(state->SignatureSeen(Key(1), 2));
    BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(!state->SignatureSeen(Key(1), 5));

    // A key this state has never signed with.
    fs::remove(file);
    auto other{Fresh()};
    BOOST_CHECK(other->SignatureSeen(Key(9), 0));
    BOOST_CHECK(other->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
}

BOOST_AUTO_TEST_CASE(third_copy_after_a_conflict)
{
    // A stateful state signs; a copy of its file taken before that (C) is kept aside; a copy taken
    // after it (B) is loaded in the same process: both stop. C, loaded then, must stop too: else it
    // gives one-time key 0 again, which A has used.
    const fs::path dir_b{m_path_root / "shrincs_b"}, dir_c{m_path_root / "shrincs_c"};
    fs::create_directories(dir_b);
    fs::create_directories(dir_c);
    const fs::path file_b{ShrincsState::FileFor(dir_b / "wallet.dat")}, file_c{ShrincsState::FileFor(dir_c / "wallet.dat")};
    auto a{Fresh()};
    fs::copy_file(file, file_c, fs::copy_options::none);
    BOOST_CHECK_EQUAL(ReserveIndex(*a, Key(1), 1), 0U);
    fs::copy_file(file, file_b, fs::copy_options::none);
    auto b{std::move(ShrincsState::Load(file_b, id).value())};
    std::optional<uint64_t> index;
    BOOST_CHECK(b->Reserve(Key(1), Message(2), std::nullopt, index) && !index);
    BOOST_CHECK(a->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(b->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    auto c{std::move(ShrincsState::Load(file_c, id).value())};
    BOOST_CHECK(c->Reserve(Key(1), Message(3), std::nullopt, index) && !index);
    BOOST_CHECK(c->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    // Also a copy whose instance id is not known here, holding only the same key.
    const fs::path dir_d{m_path_root / "shrincs_d"};
    fs::create_directories(dir_d);
    auto d{std::move(ShrincsState::Create(ShrincsState::FileFor(dir_d / "wallet.dat"), m_rng.rand256()).value())};
    BOOST_CHECK(d->Reserve(Key(1), Message(4), std::nullopt, index) && !index);
    BOOST_CHECK(d->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
}

BOOST_AUTO_TEST_CASE(claim_writes_without_the_registry)
{
    // A claim that turns another state stateless-only writes that state's generation record (a
    // database write that can wait) without holding the registry: an unrelated state of the
    // process can claim its own keys meanwhile.
    const auto make{[&](const std::string& name, std::function<bool(uint64_t)> record = {}) {
        fs::create_directories(dir / fs::u8path(name));
        auto state{ShrincsState::Create(ShrincsState::FileFor(dir / fs::u8path(name) / "wallet.dat"), m_rng.rand256(), std::move(record))};
        BOOST_REQUIRE(state);
        return std::move(*state);
    }};
    auto unrelated{make("unrelated")};
    std::future<void> other_claim;
    bool claimed_meanwhile{false};
    bool recording{false};
    auto b{make("b", [&](uint64_t) {
        if (!recording) return true;
        other_claim = std::async(std::launch::async, [&] { unrelated->Claim({Key(9)}); });
        claimed_meanwhile = other_claim.wait_for(std::chrono::seconds{5}) == std::future_status::ready;
        return true;
    })};
    b->Claim({Key(1)});
    auto a{make("a")};
    recording = true;
    a->Claim({Key(1)});
    recording = false;
    other_claim.wait();
    BOOST_CHECK(claimed_meanwhile);
    BOOST_CHECK(a->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(b->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(unrelated->GetMode() == ShrincsState::Mode::STATEFUL);
}

BOOST_AUTO_TEST_CASE(overlapping_claim_does_not_hold_up_an_unrelated_one)
{
    // While a claim writes the record of a state it turned stateless-only, a third copy of the same
    // key claims it too: that claim does not wait for the write, so an unrelated state of the
    // process claims its own keys meanwhile.
    const auto Stateful{[](const ShrincsState& state) { return state.GetMode() == ShrincsState::Mode::STATEFUL; }};
    const auto make{[&](const std::string& name, std::function<bool(uint64_t)> record = {}) {
        fs::create_directories(dir / fs::u8path(name));
        auto state{ShrincsState::Create(ShrincsState::FileFor(dir / fs::u8path(name) / "wallet.dat"), m_rng.rand256(), std::move(record))};
        BOOST_REQUIRE(state);
        return std::move(*state);
    }};
    auto unrelated{make("unrelated")};
    auto c{make("c")};
    std::future<void> third_claim, other_claim;
    bool claimed_meanwhile{false};
    bool recording{false};
    auto b{make("b", [&](uint64_t) {
        if (!recording) return true;
        third_claim = std::async(std::launch::async, [&] { c->Claim({Key(1)}); });
        // Give the third claim the time to reach the state being written.
        std::this_thread::sleep_for(std::chrono::seconds{1});
        other_claim = std::async(std::launch::async, [&] { unrelated->Claim({Key(9)}); });
        claimed_meanwhile = other_claim.wait_for(std::chrono::seconds{5}) == std::future_status::ready;
        return true;
    })};
    b->Claim({Key(1)});
    auto a{make("a")};
    recording = true;
    a->Claim({Key(1)});
    recording = false;
    third_claim.wait();
    other_claim.wait();
    BOOST_CHECK(claimed_meanwhile);
    BOOST_CHECK(!Stateful(*a) && !Stateful(*b) && !Stateful(*c));
    BOOST_CHECK(Stateful(*unrelated));
}

BOOST_AUTO_TEST_CASE(throwing_record_is_a_failed_write)
{
    // A generation record that throws (a database that cannot prepare its statements) counts as a
    // record that failed: the switch stays pending and is tried again, and nothing waits for ever.
    const auto Stateful{[](const ShrincsState& state) { return state.GetMode() == ShrincsState::Mode::STATEFUL; }};
    const ShrincsPubKey key{Key(2)};
    fs::create_directories(dir / "b");
    int throws{0};
    std::optional<uint64_t> recorded;
    auto b{std::move(ShrincsState::Create(ShrincsState::FileFor(dir / "b" / "wallet.dat"), m_rng.rand256(), [&](uint64_t generation) {
        if (throws > 0) {
            --throws;
            throw std::runtime_error{"cannot prepare"};
        }
        recorded = generation;
        return true;
    }).value())};
    b->Claim({key});
    auto a{Fresh()};
    throws = 1;
    recorded.reset();
    BOOST_CHECK_NO_THROW(a->Claim({key}));
    BOOST_CHECK(!Stateful(*a) && !Stateful(*b));
    BOOST_CHECK(!recorded);
    // The unload tries the record again, and returns.
    const uint64_t generation{b->Generation()};
    ExpectReturns([&] { b.reset(); });
    BOOST_CHECK(recorded == generation + 1);

    // A one-time key whose record throws: a failed write, signed statelessly.
    fs::create_directories(dir / "c");
    auto c{std::move(ShrincsState::Create(ShrincsState::FileFor(dir / "c" / "wallet.dat"), m_rng.rand256(), [&](uint64_t) {
        if (throws > 0) {
            --throws;
            throw std::runtime_error{"cannot prepare"};
        }
        return true;
    }).value())};
    throws = 1;
    std::optional<uint64_t> index;
    BOOST_CHECK_NO_THROW(BOOST_CHECK(c->Reserve(Key(3), Message(1), std::nullopt, index) && !index));
    BOOST_CHECK_EQUAL(c->WriteFailures(), 1U);
    BOOST_CHECK(Stateful(*c));
}

BOOST_AUTO_TEST_CASE(two_signers_in_one_process)
{
    const auto make{[&](const std::string& name, const uint256& instance_id) {
        fs::create_directories(dir / fs::u8path(name));
        auto state{ShrincsState::Create(ShrincsState::FileFor(dir / fs::u8path(name) / "wallet.dat"), instance_id)};
        BOOST_REQUIRE(state);
        return std::move(*state);
    }};
    const auto stateful{[](const ShrincsState& state) { return state.GetMode() == ShrincsState::Mode::STATEFUL; }};

    // The same instance (a directory copied to a second name): both stop, and stay stopped.
    auto a{make("a", id)};
    auto b{make("b", id)};
    a->Claim({});
    BOOST_CHECK(stateful(*a) && stateful(*b));
    b->Claim({});
    BOOST_CHECK(!stateful(*a) && !stateful(*b));
    BOOST_CHECK(ShrincsState::Load(ShrincsState::FileFor(dir / "a" / "wallet.dat"), id).value()->GetMode() == ShrincsState::Mode::STATELESS_ONLY);

    // The same key in two instances, found when the second one signs with it.
    auto c{make("c", m_rng.rand256())};
    auto d{make("d", m_rng.rand256())};
    c->Claim({Key(1)});
    d->Claim({Key(2)});
    BOOST_CHECK(stateful(*c) && stateful(*d));
    std::optional<uint64_t> index;
    BOOST_CHECK(d->Reserve(Key(1), Message(1), std::nullopt, index));
    BOOST_CHECK(!index);
    BOOST_CHECK(!stateful(*c) && !stateful(*d));

    // A state that held a key statefully and is stateless-only now (it may have used one-time keys
    // of it before): a later state with that key stops too. One that was never stateful here
    // holds no key in the registry.
    auto e{make("e", m_rng.rand256())};
    auto f{make("f", m_rng.rand256())};
    e->Claim({Key(3)});
    BOOST_CHECK(e->SetStatelessOnly("imported"));
    f->Claim({Key(3)});
    BOOST_CHECK(!stateful(*f));

    // A state that is gone (its wallet unloaded) holds nothing any more: the same file loaded
    // again stays stateful. (Another file with its keys would not: Claim().)
    auto g{make("g", m_rng.rand256())};
    const uint256 g_id{g->InstanceId()};
    const fs::path g_file{ShrincsState::FileFor(dir / "g" / "wallet.dat")};
    g->Claim({Key(4)});
    g.reset();
    auto h{std::move(ShrincsState::Load(g_file, g_id).value())};
    h->Claim({Key(4)});
    BOOST_CHECK(stateful(*h));
    // The same, with the later state loaded before the earlier one is gone, so that it cannot take
    // the earlier one's address: a state that stayed in the registry would be found.
    const uint256 i_id{m_rng.rand256()};
    auto i1{make("i1", i_id)};
    auto i2{std::move(ShrincsState::Load(ShrincsState::FileFor(dir / "i1" / "wallet.dat"), i_id).value())};
    i1->Claim({Key(5)});
    i1.reset();
    i2->Claim({Key(5)});
    BOOST_CHECK(stateful(*i2));
}

namespace {
//! A copy of the state file `from` in a directory `name` of its own: the state file of a copy of
//! the wallet's directory.
fs::path CopyStateFile(const fs::path& root, const fs::path& from, const std::string& name)
{
    fs::create_directories(root / fs::u8path(name));
    const fs::path to{ShrincsState::FileFor(root / fs::u8path(name) / "wallet.dat")};
    fs::copy_file(from, to, fs::copy_options::overwrite_existing);
    return to;
}

std::unique_ptr<ShrincsState> LoadAndClaim(const fs::path& file, const uint256& id, const ShrincsPubKey& key)
{
    auto state{std::move(ShrincsState::Load(file, id).value())};
    state->Claim({key});
    return state;
}

bool IsStateful(const ShrincsState& state) { return state.GetMode() == ShrincsState::Mode::STATEFUL; }

//! The one-time key `state` gives for a new message of `key`: STATELESS for the stateless path.
constexpr int64_t STATELESS{-1};
int64_t Sign(ShrincsState& state, const ShrincsPubKey& key, uint32_t message)
{
    std::optional<uint64_t> index;
    BOOST_REQUIRE(state.Reserve(key, Message(message), std::nullopt, index));
    return index ? int64_t(*index) : STATELESS;
}
} // namespace

BOOST_AUTO_TEST_CASE(copies_after_their_holders_unloaded)
{
    // A signs with one-time key 0 (the signature is handed out, nowhere on the chain). Copies of
    // its directory: C2 and C3 taken before that signature, B after it. A and B loaded together
    // both stop. The process keeps the key stopped after both are unloaded.
    const ShrincsPubKey key{Key(0x41)};
    auto a{Fresh()};
    a->Claim({key});
    const fs::path file_c2{CopyStateFile(m_path_root, file, "c2")}, file_c3{CopyStateFile(m_path_root, file, "c3")};
    BOOST_CHECK_EQUAL(Sign(*a, key, 1), 0);
    const fs::path file_b{CopyStateFile(m_path_root, file, "b")};
    auto b{LoadAndClaim(file_b, id, key)};
    BOOST_CHECK(!IsStateful(*a) && !IsStateful(*b));
    a.reset();
    b.reset();

    // (i) C2 loaded after A and B are unloaded: one-time key 0 must not sign a second message.
    auto c2{LoadAndClaim(file_c2, id, key)};
    BOOST_CHECK_EQUAL(Sign(*c2, key, 2), STATELESS);
    BOOST_CHECK(!IsStateful(*c2));
    c2.reset();
    // The stop is on the disk: a reload, and a process that never saw A, load C2 stateless-only.
    BOOST_CHECK(!IsStateful(*ShrincsState::Load(file_c2, id).value()));

    // (ii) A loaded again, stateless-only from its own file, and C3 beside it.
    a = LoadAndClaim(file, id, key);
    BOOST_CHECK(!IsStateful(*a));
    auto c3{LoadAndClaim(file_c3, id, key)};
    BOOST_CHECK_EQUAL(Sign(*c3, key, 3), STATELESS);
    BOOST_CHECK(!IsStateful(*c3));
    BOOST_CHECK(!IsStateful(*ShrincsState::Load(file_c3, id).value()));
}

BOOST_AUTO_TEST_CASE(stateless_only_copy_stops_a_loaded_holder)
{
    // The order of (ii) reversed: the copy from before is loaded first and holds the key
    // statefully; A, which used one-time key 0 and is stateless-only, is loaded beside it.
    const ShrincsPubKey key{Key(0x42)};
    auto a{Fresh()};
    a->Claim({key});
    const fs::path file_c{CopyStateFile(m_path_root, file, "c")};
    BOOST_CHECK_EQUAL(Sign(*a, key, 1), 0);
    BOOST_CHECK(a->SetStatelessOnly("imported"));
    a.reset();
    // A new process, which never saw A.
    ShrincsState::ForgetKeysForTesting();
    auto c{std::move(ShrincsState::Load(file_c, id).value())};
    c->Claim({key});
    BOOST_CHECK(IsStateful(*c));
    a = LoadAndClaim(file, id, key);
    BOOST_CHECK(!IsStateful(*c));
    BOOST_CHECK_EQUAL(Sign(*c, key, 2), STATELESS);
    BOOST_CHECK(!IsStateful(*ShrincsState::Load(file_c, id).value()));
}

BOOST_AUTO_TEST_CASE(same_file_loaded_again_stays_stateful)
{
    // The same wallet unloaded and loaded again from the same path, nothing else loaded: it stays
    // stateful and goes on at its next one-time key.
    const ShrincsPubKey key{Key(0x43)};
    auto a{Fresh()};
    a->Claim({key});
    BOOST_CHECK_EQUAL(Sign(*a, key, 1), 0);
    BOOST_CHECK_EQUAL(Sign(*a, key, 2), 1);
    a.reset();
    a = LoadAndClaim(file, id, key);
    BOOST_CHECK(IsStateful(*a));
    BOOST_CHECK_EQUAL(Sign(*a, key, 3), 2);
    a.reset();
    a = LoadAndClaim(file, id, key);
    BOOST_CHECK_EQUAL(Sign(*a, key, 4), 3);
    BOOST_CHECK(IsStateful(*a));
}

BOOST_AUTO_TEST_CASE(rolled_back_file_loaded_again_stops)
{
    // The state file put back to an earlier one-time key (with a database that does not tell, as
    // when the whole directory is put back) and loaded again in the same process: stateless-only.
    const ShrincsPubKey key{Key(0x44)};
    auto a{Fresh()};
    a->Claim({key});
    BOOST_CHECK_EQUAL(Sign(*a, key, 1), 0);
    const std::vector<char> earlier{ReadAll(file)};
    BOOST_CHECK_EQUAL(Sign(*a, key, 2), 1);
    a.reset();
    WriteAll(file, earlier);
    a = LoadAndClaim(file, id, key);
    BOOST_CHECK_EQUAL(Sign(*a, key, 3), STATELESS);
    BOOST_CHECK(!IsStateful(*a));
    a.reset();
    BOOST_CHECK(!IsStateful(*ShrincsState::Load(file, id).value()));
}

BOOST_AUTO_TEST_CASE(moved_file_loaded_again_stops)
{
    // The wallet moved to another directory and loaded again in the same process: the process
    // cannot tell it from a copy, and it turns stateless-only.
    const ShrincsPubKey key{Key(0x45)};
    auto a{Fresh()};
    a->Claim({key});
    BOOST_CHECK_EQUAL(Sign(*a, key, 1), 0);
    a.reset();
    fs::create_directories(m_path_root / "moved");
    const fs::path moved{ShrincsState::FileFor(m_path_root / "moved" / "wallet.dat")};
    fs::rename(file, moved);
    a = LoadAndClaim(moved, id, key);
    BOOST_CHECK_EQUAL(Sign(*a, key, 2), STATELESS);
    BOOST_CHECK(!IsStateful(*a));
    a.reset();
    BOOST_CHECK(!IsStateful(*ShrincsState::Load(moved, id).value()));
}

BOOST_AUTO_TEST_CASE(same_directory_through_a_link_stays_stateful)
{
    // The same directory loaded by its name, unloaded, and loaded through a link to it: the same
    // file, so it stays stateful. A copy reached through a link is still another file.
    const ShrincsPubKey key{Key(0x46)};
    auto a{Fresh()};
    a->Claim({key});
    BOOST_CHECK_EQUAL(Sign(*a, key, 1), 0);
    a.reset();
    const fs::path link{m_path_root / "link"};
    fs::create_directory_symlink(dir, link);
    a = LoadAndClaim(ShrincsState::FileFor(link / "wallet.dat"), id, key);
    BOOST_CHECK(IsStateful(*a));
    BOOST_CHECK_EQUAL(Sign(*a, key, 2), 1);
    a.reset();
    // A copy at the same next one-time key, through a link of its own.
    const fs::path copy{CopyStateFile(m_path_root, file, "copy")};
    const fs::path copy_link{m_path_root / "copy_link"};
    fs::create_directory_symlink(copy.parent_path(), copy_link);
    auto b{LoadAndClaim(ShrincsState::FileFor(copy_link / "wallet.dat"), id, key)};
    BOOST_CHECK(!IsStateful(*b));
    BOOST_CHECK_EQUAL(Sign(*b, key, 3), STATELESS);
}

BOOST_AUTO_TEST_CASE(key_the_process_cannot_remember_is_stopped)
{
    // A process that remembers as many keys as it can treats a further key as stopped: the state
    // that claims it signs statelessly from then on.
    ShrincsState::ForgetKeysForTesting(2);
    auto a{Fresh()};
    a->Claim({Key(0x51), Key(0x52)});
    BOOST_CHECK(IsStateful(*a));
    BOOST_CHECK_EQUAL(Sign(*a, Key(0x51), 1), 0);
    BOOST_CHECK_EQUAL(Sign(*a, Key(0x53), 2), STATELESS);
    BOOST_CHECK(!IsStateful(*a));
    BOOST_CHECK_EQUAL(a->StatelessReason(), "this process remembers no further SHRINCS keys");
    a.reset();
    BOOST_CHECK(!IsStateful(*Reload(id)));
}

BOOST_AUTO_TEST_CASE(write_failure_gives_no_key)
{
    auto state{Fresh()};
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 1), 0U);
    // The directory holds the state file only: without it, the next write fails.
    fs::remove(file);
    fs::remove(dir);
    // The input is signed statelessly in the same call: no one-time key is used, so nothing has to
    // be on the disk. A limit, which asks for a one-time key, is refused.
    std::optional<uint64_t> index;
    BOOST_CHECK(state->Reserve(Key(1), Message(2), std::nullopt, index));
    BOOST_CHECK(!index);
    BOOST_CHECK(state->LastWriteFailed());
    BOOST_CHECK(!state->Reserve(Key(1), Message(4), uint64_t{SHRINCS_ONE_TIME_KEYS}, index));
    BOOST_CHECK(!index);
    BOOST_CHECK_EQUAL(state->WriteFailures(), 2U);
    // The one-time keys that were not written are not given out later either.
    fs::create_directories(dir);
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 3), 3U);
    BOOST_CHECK(!state->LastWriteFailed());
    BOOST_CHECK(Reload(id)->NextIndex(Key(1)) == 4U);
}

BOOST_AUTO_TEST_CASE(failed_write_then_reload)
{
    // A write that fails before its rename counts the one-time key as used in this process only:
    // a reload before a later write reads the file of before, which gives that key again. No
    // signature was made with it.
    auto state{Fresh()};
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 1), 0U);
    BlockTemp();
    std::optional<uint64_t> index;
    BOOST_CHECK(state->Reserve(Key(1), Message(2), std::nullopt, index));
    BOOST_CHECK(!index);
    BOOST_CHECK(state->NextIndex(Key(1)) == 2U);
    UnblockTemp();
    BOOST_CHECK(Reload(id)->NextIndex(Key(1)) == 1U);
    // After a later write that succeeds, the reload has it as used too.
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 3), 2U);
    BOOST_CHECK(Reload(id)->NextIndex(Key(1)) == 3U);
}

BOOST_AUTO_TEST_CASE(file_size_bound)
{
    // A stateful file of n keys is 84 + 56 n bytes long (the count takes 5 bytes); the reader takes
    // at most MAX_FILE_SIZE. No write makes a file larger, so the file stays readable.
    constexpr uint64_t KEY{ShrincsPubKey::SIZE + 8};
    constexpr uint32_t MOST_KEYS{(ShrincsState::MAX_FILE_SIZE - 84) / KEY};
    // One key more would not fit: no one-time key is given; the wallet turns stateless-only, for
    // good, and signs statelessly (a limit, which the stateless path cannot meet, refuses).
    WriteStateFile(file, id, 5, ShrincsState::Mode::STATEFUL, "", MOST_KEYS);
    const uintmax_t full{fs::file_size(file)};
    BOOST_REQUIRE_GT(full + KEY, ShrincsState::MAX_FILE_SIZE);
    {
        auto state{Reload(id)};
        BOOST_REQUIRE(state->GetMode() == ShrincsState::Mode::STATEFUL);
        std::optional<uint64_t> index;
        BOOST_CHECK(!state->Reserve(Key(1), Message(1), uint64_t{10}, index));
        BOOST_CHECK(state->Reserve(Key(1), Message(1), std::nullopt, index));
        BOOST_CHECK(!index);
        BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    }
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK_LE(fs::file_size(file), ShrincsState::MAX_FILE_SIZE);
    // One key fewer: the write that adds a key is done, and the file is read again. (Another key:
    // the process stopped Key(1) with the state above.)
    WriteStateFile(file, id, 5, ShrincsState::Mode::STATEFUL, "", MOST_KEYS - 1);
    {
        auto state{Reload(id)};
        BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(2), 1), 0U);
    }
    BOOST_CHECK_EQUAL(fs::file_size(file), full);
    BOOST_CHECK(Reload(id)->NextIndex(Key(2)) == 1U);
}

BOOST_AUTO_TEST_CASE(largest_generation_is_terminal)
{
    constexpr uint64_t MAX{std::numeric_limits<uint64_t>::max()};
    // The last generation a stateful write can reach is MAX - 1; the write after it gives no key.
    WriteStateFile(file, id, MAX - 2, ShrincsState::Mode::STATEFUL, "");
    {
        auto state{Reload(id)};
        BOOST_REQUIRE(state->GetMode() == ShrincsState::Mode::STATEFUL);
        BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 1), 0U);
        BOOST_CHECK_EQUAL(state->Generation(), MAX - 1);
        // The next signature: no stateful write can follow, so the wallet turns stateless-only,
        // written at MAX, and signs statelessly.
        std::optional<uint64_t> index;
        BOOST_CHECK(state->Reserve(Key(1), Message(2), std::nullopt, index));
        BOOST_CHECK(!index);
        BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
        BOOST_CHECK_EQUAL(state->Generation(), MAX);
        BOOST_CHECK(state->SetStatelessOnly("imported"));
        BOOST_CHECK_EQUAL(state->Generation(), MAX);
    }
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK_EQUAL(Reload(id)->Generation(), MAX);
    // A stateful file at MAX - 1 or MAX, or a database at MAX: stateless-only, written at MAX,
    // never wrapped.
    WriteStateFile(file, id, MAX - 1, ShrincsState::Mode::STATEFUL, "");
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK_EQUAL(Reload(id)->Generation(), MAX);
    WriteStateFile(file, id, MAX, ShrincsState::Mode::STATEFUL, "");
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK_EQUAL(Reload(id)->Generation(), MAX);
    WriteStateFile(file, id, 7, ShrincsState::Mode::STATEFUL, "");
    {
        auto loaded{ShrincsState::Load(file, id, MAX)};
        BOOST_REQUIRE(loaded);
        BOOST_CHECK((*loaded)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
        BOOST_CHECK_EQUAL((*loaded)->Generation(), MAX);
    }
}

BOOST_AUTO_TEST_CASE(failed_switch_at_largest_generation_does_not_wrap)
{
    // A switch to stateless-only at the last stateful generation whose file write fails, then its
    // retry: the generation reaches the largest and stays there; it never wraps to 0.
    constexpr uint64_t MAX{std::numeric_limits<uint64_t>::max()};
    WriteStateFile(file, id, MAX - 2, ShrincsState::Mode::STATEFUL, "");
    auto state{Reload(id)};
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 1), 0U);
    BOOST_REQUIRE_EQUAL(state->Generation(), MAX - 1);
    BlockTemp();
    state->SetStatelessOnly("imported");
    BOOST_CHECK_EQUAL(state->Generation(), MAX);
    UnblockTemp();
    BOOST_CHECK(state->SetStatelessOnly("imported"));
    BOOST_CHECK_EQUAL(state->Generation(), MAX);
    BOOST_CHECK(state->SetStatelessOnly("imported"));
    BOOST_CHECK_EQUAL(state->Generation(), MAX);
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK_EQUAL(Reload(id)->Generation(), MAX);
}

BOOST_AUTO_TEST_CASE(temporary_name_planted_as_a_link)
{
#ifndef WIN32
    // Someone who can write into the wallet's directory, and nowhere else, puts a link at the
    // temporary name: to another wallet's database, or to a device. The write removes the link
    // (not what it points to) and makes a new file of its own; the target is left as it was.
    auto state{Fresh()};
    const fs::path other{dir / "other_wallet.dat"};
    const std::vector<char> other_bytes{'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3'};
    WriteAll(other, other_bytes);
    fs::create_symlink(other, Temp());
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 1), 0U);
    BOOST_CHECK(ReadAll(other) == other_bytes);
    BOOST_CHECK(fs::symlink_status(file).type() == fs::file_type::regular);
    BOOST_CHECK(fs::symlink_status(Temp()).type() == fs::file_type::not_found);
    BOOST_CHECK(Reload(id)->NextIndex(Key(1)) == 1U);
    // A link to a device, which cannot be flushed, is removed the same way.
    fs::create_symlink(fs::u8path("/dev/null"), Temp());
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 2), 1U);
    BOOST_CHECK(fs::symlink_status(file).type() == fs::file_type::regular);
    BOOST_CHECK(Reload(id)->NextIndex(Key(1)) == 2U);
    // A dangling link too.
    fs::create_symlink(dir / "nothing_here", Temp());
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 3), 2U);
    BOOST_CHECK(!fs::exists(dir / "nothing_here"));
#endif
}

BOOST_AUTO_TEST_CASE(temporary_name_that_cannot_be_made_is_a_failed_write)
{
    // Something at the temporary name that the write cannot remove (a directory with a file in
    // it): the file is not made, the write fails, and what is there is not this write's to delete.
    auto state{Fresh()};
    fs::create_directories(Temp());
    WriteAll(Temp() / "kept", {'k'});
    std::optional<uint64_t> index;
    BOOST_CHECK(state->Reserve(Key(1), Message(1), std::nullopt, index));
    BOOST_CHECK(!index);
    BOOST_CHECK(ReadAll(Temp() / "kept") == std::vector<char>{'k'});
    BOOST_CHECK(Reload(id)->NextIndex(Key(1)) == 0U);
}

BOOST_AUTO_TEST_CASE(failed_write_once_per_call)
{
    // A write that fails in a signing call: that input and every later one of the call are signed
    // statelessly, and the call tries the write once (one failure, one log line, one key counted).
    auto state{Fresh()};
    const Txid txid{Txid::FromUint256(m_rng.rand256())};
    const COutPoint first{txid, 0};
    const COutPoint second{txid, 1};
    ShrincsTxKeeper keeper{*state, txid, {{first, {Key(1)}}, {second, {Key(1)}}}};
    BlockTemp();
    std::optional<uint64_t> index;
    {
        ASSERT_DEBUG_LOG("this input is signed with the stateless path");
        BOOST_CHECK(keeper.ReserveForInput(first, Key(1), Message(1), std::nullopt, index));
    }
    BOOST_CHECK(!index);
    BOOST_CHECK(keeper.ReserveForInput(second, Key(1), Message(1), std::nullopt, index));
    BOOST_CHECK(!index);
    BOOST_CHECK_EQUAL(state->WriteFailures(), 1U);
    BOOST_CHECK(state->NextIndex(Key(1)) == 1U);
    // The next call tries again, and takes the key after the one counted.
    UnblockTemp();
    ShrincsTxKeeper next_call{*state, Txid::FromUint256(m_rng.rand256()), {{first, {Key(1)}}}};
    BOOST_CHECK(next_call.ReserveForInput(first, Key(1), Message(2), std::nullopt, index));
    BOOST_CHECK(index == 1U);
    BOOST_CHECK(!state->LastWriteFailed());
}

BOOST_AUTO_TEST_CASE(fifo_at_the_temporary_name)
{
#ifndef WIN32
    // Opening a FIFO waits for its other end. One at the temporary name is removed like any
    // other leftover, and the write goes on with a new file.
    auto state{Fresh()};
    BOOST_REQUIRE_EQUAL(mkfifo(Temp().c_str(), 0600), 0);
    bool reserved{false};
    std::optional<uint64_t> index;
    ExpectReturns([&] { reserved = state->Reserve(Key(1), Message(1), std::nullopt, index); });
    BOOST_CHECK(reserved);
    BOOST_CHECK(index == 0U);
    BOOST_CHECK(fs::symlink_status(file).type() == fs::file_type::regular);
    BOOST_CHECK(Reload(id)->NextIndex(Key(1)) == 1U);
#endif
}

BOOST_AUTO_TEST_CASE(state_file_that_is_not_a_regular_file)
{
#ifndef WIN32
    // A state file that is not a regular file is not opened: it counts as one that cannot be
    // read, and the load returns, stateless-only, as for a damaged file.
    // A FIFO, whose open would wait for a writer:
    BOOST_REQUIRE_EQUAL(mkfifo(file.c_str(), 0600), 0);
    std::optional<util::Result<std::unique_ptr<ShrincsState>>> loaded;
    ExpectReturns([&] { loaded.emplace(ShrincsState::Load(file, id)); });
    BOOST_REQUIRE(loaded && *loaded);
    BOOST_CHECK((**loaded)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK_EQUAL((**loaded)->StatelessReason(), "the SHRINCS state file cannot be read");
    BOOST_CHECK(fs::symlink_status(file).type() == fs::file_type::regular);
    loaded.reset();
    fs::remove(file);

    // A link to a state file of this wallet that is valid: not followed. The link is replaced by
    // the stateless-only file; the file it pointed to is left as it was.
    const fs::path elsewhere{dir / "elsewhere.shrincs"};
    WriteStateFile(elsewhere, id, 1, ShrincsState::Mode::STATEFUL, "");
    const std::vector<char> elsewhere_bytes{ReadAll(elsewhere)};
    fs::create_symlink(elsewhere, file);
    auto linked{Reload(id)};
    BOOST_CHECK(linked->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK_EQUAL(linked->StatelessReason(), "the SHRINCS state file cannot be read");
    BOOST_CHECK(ReadAll(elsewhere) == elsewhere_bytes);
    BOOST_CHECK(fs::symlink_status(file).type() == fs::file_type::regular);
    linked.reset();
    fs::remove(file);

    // A dangling link: there is something at the name, which cannot be read.
    fs::create_symlink(dir / "nothing_here", file);
    BOOST_CHECK_EQUAL(Reload(id)->StatelessReason(), "the SHRINCS state file cannot be read");
    BOOST_CHECK(!fs::exists(dir / "nothing_here"));
    fs::remove(file);
#endif
    // A directory with a file in it: not opened; the stateless-only file cannot be put in its
    // place, so the load returns an error, and the directory is left as it was.
    fs::create_directories(file);
    WriteAll(file / "kept", {'k'});
    std::optional<util::Result<std::unique_ptr<ShrincsState>>> refused;
    ExpectReturns([&] { refused.emplace(ShrincsState::Load(file, id)); });
    BOOST_CHECK(refused && !*refused);
    BOOST_CHECK(ReadAll(file / "kept") == std::vector<char>{'k'});
}

BOOST_AUTO_TEST_CASE(generation_against_the_database)
{
    std::vector<uint64_t> recorded;
    bool record_ok{true};
    auto state{Fresh()};
    BOOST_CHECK_EQUAL(state->Generation(), 1U);
    state->SetGenerationRecord([&](uint64_t generation) {
        // The file holds the new generation before the database is asked to record it.
        BOOST_CHECK_EQUAL(Reload(id)->Generation(), generation);
        recorded.push_back(generation);
        return record_ok;
    });
    const std::vector<char> older{ReadAll(file)};
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 1), 0U);
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 2), 1U);
    BOOST_CHECK(recorded == std::vector<uint64_t>({2, 3}));
    // The same message again uses no key and writes nothing.
    BOOST_CHECK_EQUAL(ReserveIndex(*state, Key(1), 2), 1U);
    BOOST_CHECK_EQUAL(recorded.size(), 2U);

    // Equal to the database, or ahead of it (stopped between the writes, or the database went
    // back alone): stateful.
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATEFUL);
    {
        auto loaded{ShrincsState::Load(file, id, 3)};
        BOOST_REQUIRE(loaded);
        BOOST_CHECK((*loaded)->GetMode() == ShrincsState::Mode::STATEFUL);
        auto ahead{ShrincsState::Load(file, id, 2)};
        BOOST_REQUIRE(ahead);
        BOOST_CHECK((*ahead)->GetMode() == ShrincsState::Mode::STATEFUL);
    }

    // A record that cannot be committed: no one-time key is given (the input is signed
    // statelessly), and the key counts as used.
    record_ok = false;
    std::optional<uint64_t> index;
    BOOST_CHECK(state->Reserve(Key(1), Message(3), std::nullopt, index));
    BOOST_CHECK(!index);
    BOOST_CHECK_EQUAL(*state->NextIndex(Key(1)), 3U);

    // The file put back alone to its older copy: behind the database, stateless-only for good.
    const std::vector<char> current{ReadAll(file)};
    WriteAll(file, older);
    {
        auto loaded{ShrincsState::Load(file, id, 3)};
        BOOST_REQUIRE(loaded);
        BOOST_CHECK((*loaded)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
        BOOST_CHECK((*loaded)->StatelessReason().find("older than the wallet database") != std::string::npos);
        BOOST_CHECK_GT((*loaded)->Generation(), 3U);
    }
    BOOST_CHECK(ShrincsState::Load(file, id, 0).value()->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    WriteAll(file, current);
}

BOOST_AUTO_TEST_CASE(every_write_is_recorded)
{
    std::vector<uint64_t> recorded;
    bool record_ok{true};
    const auto record{[&](uint64_t generation) {
        // The new file is on the disk before the database is asked to record its generation.
        if (generation == 1) BOOST_CHECK_EQUAL(Reload(id)->Generation(), 1U);
        recorded.push_back(generation);
        return record_ok;
    }};
    // The creation is recorded.
    auto created{ShrincsState::Create(file, id, record)};
    BOOST_REQUIRE(created);
    auto state{std::move(*created)};
    BOOST_CHECK(recorded == std::vector<uint64_t>({1}));
    ReserveIndex(*state, Key(1), 1);
    const std::vector<char> before_switch{ReadAll(file)};
    // A switch to stateless-only that no signature follows is recorded too.
    BOOST_CHECK(state->SetStatelessOnly("imported"));
    BOOST_CHECK(recorded == std::vector<uint64_t>({1, 2, 3}));
    WriteAll(file, before_switch);
    BOOST_CHECK(ShrincsState::Load(file, id, recorded.back()).value()->GetMode() == ShrincsState::Mode::STATELESS_ONLY);

    // A switch whose record fails: stateless-only in memory and in the file, never stateful. The
    // file says so: the switch is on the disk.
    fs::remove(file);
    auto other{Fresh()};
    other->SetGenerationRecord([&](uint64_t) { return false; });
    BOOST_CHECK(other->SetStatelessOnly("imported"));
    BOOST_CHECK(other->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    std::optional<uint64_t> index{0};
    BOOST_CHECK(other->Reserve(Key(1), Message(2), std::nullopt, index));
    BOOST_CHECK(!index);
}

BOOST_AUTO_TEST_CASE(stateless_switch_recorded_before_the_file)
{
    // A stateful state at generation g, recorded g, and a copy of its file. (The record outlives
    // the state, whose destructor may write.)
    std::vector<uint64_t> recorded;
    auto state{Fresh()};
    state->SetGenerationRecord([&](uint64_t generation) {
        recorded.push_back(generation);
        return true;
    });
    ReserveIndex(*state, Key(1), 1);
    const uint64_t g{state->Generation()};
    BOOST_CHECK(recorded == std::vector<uint64_t>{g});
    const std::vector<char> copy{ReadAll(file)};
    // The switch to stateless-only cannot write its file (as if the process stopped before it did):
    // the database has its generation all the same, and that is enough for a reload.
    fs::remove(file);
    fs::remove(dir);
    BOOST_CHECK(state->SetStatelessOnly("imported"));
    BOOST_CHECK(recorded == std::vector<uint64_t>({g, g + 1}));
    // The file of before the switch, put back alone, is older than the database: stateless-only.
    fs::create_directories(dir);
    WriteAll(file, copy);
    auto loaded{ShrincsState::Load(file, id, g + 1)};
    BOOST_REQUIRE(loaded);
    BOOST_CHECK((*loaded)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    std::optional<uint64_t> index{0};
    BOOST_CHECK((*loaded)->Reserve(Key(1), Message(2), std::nullopt, index));
    BOOST_CHECK(!index);
}

BOOST_AUTO_TEST_CASE(failed_creation_record_leaves_no_file)
{
    // Generation 1 cannot be recorded: the creation fails, and the file it wrote is gone, so that
    // nothing loads stateful from it later.
    BOOST_CHECK(!ShrincsState::Create(file, id, [](uint64_t) { return false; }));
    BOOST_CHECK(!fs::exists(file));
    BOOST_CHECK(Reload(id)->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
}

BOOST_AUTO_TEST_CASE(failed_stateless_switch_without_record)
{
    // A state without a generation record (as one whose record cannot be read): a switch whose
    // file write fails is a failure, logged, and is written once the storage recovers.
    auto state{Fresh()};
    BlockTemp();
    {
        ASSERT_DEBUG_LOG("neither the wallet database nor the state file records");
        BOOST_CHECK(!state->SetStatelessOnly("imported"));
    }
    BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
    BOOST_CHECK(ShrincsState::Load(file, id).value()->GetMode() == ShrincsState::Mode::STATEFUL);
    UnblockTemp();
    BOOST_CHECK(state->SetStatelessOnly("imported"));
    BOOST_CHECK(ShrincsState::Load(file, id).value()->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
}

BOOST_AUTO_TEST_CASE(failed_stateless_switch_is_retried)
{
    uint64_t database_generation{0};
    bool record_ok{true};
    // A stateful state that has signed once; then a switch to stateless-only of which both writes
    // fail: the database record, and the state file (a directory is where its temporary file goes).
    // The old stateful file and the old database generation are what is on the disk.
    const auto failed_switch{[&]() {
        if (fs::exists(file)) fs::remove(file);
        record_ok = true;
        // Each run as in a process of its own: this process stopped the key in the run before.
        ShrincsState::ForgetKeysForTesting();
        auto state{Fresh()};
        state->SetGenerationRecord([&](uint64_t generation) {
            if (record_ok) database_generation = generation;
            return record_ok;
        });
        ReserveIndex(*state, Key(1), 1);
        record_ok = false;
        BlockTemp();
        BOOST_CHECK(!state->SetStatelessOnly("imported"));
        BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
        BOOST_CHECK(ShrincsState::Load(file, id, database_generation).value()->GetMode() == ShrincsState::Mode::STATEFUL);
        return state;
    }};
    const auto recover{[&]() {
        UnblockTemp();
        record_ok = true;
    }};
    const auto reloads_stateless{[&]() {
        return ShrincsState::Load(file, id, database_generation).value()->GetMode() == ShrincsState::Mode::STATELESS_ONLY;
    }};

    // A later call fails as long as the storage does, and writes the switch once it can.
    {
        auto state{failed_switch()};
        BOOST_CHECK(!state->SetStatelessOnly("imported"));
        BOOST_CHECK(state->GetMode() == ShrincsState::Mode::STATELESS_ONLY);
        recover();
        BOOST_CHECK(state->SetStatelessOnly("imported"));
        BOOST_CHECK(reloads_stateless());
        BOOST_CHECK_EQUAL(state->StatelessReason(), "imported");
    }
    // A signature seen on the chain retries it.
    {
        auto state{failed_switch()};
        recover();
        BOOST_CHECK(!state->SignatureSeen(Key(1), 5));
        BOOST_CHECK(reloads_stateless());
    }
    // So does the next signature, which is stateless.
    {
        auto state{failed_switch()};
        recover();
        std::optional<uint64_t> index{0};
        BOOST_CHECK(state->Reserve(Key(1), Message(2), std::nullopt, index));
        BOOST_CHECK(!index);
        BOOST_CHECK(reloads_stateless());
    }
    // And the unload.
    {
        auto state{failed_switch()};
        recover();
        state.reset();
        BOOST_CHECK(reloads_stateless());
    }
}

BOOST_AUTO_TEST_CASE(generation_record_time)
{
    // The time a signature adds: one committed write of the generation to a SQLite wallet database
    // with full sync (the default; -unsafesqlitesync turns it off).
    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str error;
    const std::unique_ptr<SQLiteDatabase> database{MakeSQLiteDatabase(m_path_root / "generation", options, status, error)};
    BOOST_REQUIRE(database);
    WalletBatch batch{*database};
    constexpr int RUNS{50};
    const auto start{SteadyClock::now()};
    for (int i{1}; i <= RUNS; ++i) BOOST_REQUIRE(batch.WriteShrincsGeneration(i));
    const auto per_write{Ticks<std::chrono::microseconds>(SteadyClock::now() - start) / RUNS};
    BOOST_TEST_MESSAGE("SHRINCS generation record (SQLite, full sync): " << per_write << " us");
    BOOST_CHECK_EQUAL(batch.ReadShrincsGeneration().value().value_or(0), uint64_t{RUNS});
}

BOOST_AUTO_TEST_CASE(crash_point_argument)
{
    BOOST_CHECK(ParseShrincsCrash("before_write:1") == std::make_pair(ShrincsCrashPoint::BEFORE_WRITE, 1));
    BOOST_CHECK(ParseShrincsCrash("before_rename:3") == std::make_pair(ShrincsCrashPoint::BEFORE_RENAME, 3));
    BOOST_CHECK(ParseShrincsCrash("before_database:4") == std::make_pair(ShrincsCrashPoint::BEFORE_DATABASE, 4));
    BOOST_CHECK(ParseShrincsCrash("before_sign:20") == std::make_pair(ShrincsCrashPoint::BEFORE_SIGN, 20));
    BOOST_CHECK(ParseShrincsCrash("before_release:2") == std::make_pair(ShrincsCrashPoint::BEFORE_RELEASE, 2));
    BOOST_CHECK(ParseShrincsCrash("stateless_switch:1") == std::make_pair(ShrincsCrashPoint::STATELESS_SWITCH, 1));
    BOOST_CHECK(ParseShrincsCrash("restore:1") == std::make_pair(ShrincsCrashPoint::RESTORE, 1));
    for (const char* bad : {"", "before_write", "before_write:0", "before_write:-1", "after:1", "before_write:x", "before_write:1:2"}) {
        BOOST_CHECK(!ParseShrincsCrash(bad));
    }
}

BOOST_AUTO_TEST_CASE(write_time)
{
    auto state{Fresh()};
    constexpr int RUNS{50};
    const auto start{SteadyClock::now()};
    for (int i{0}; i < RUNS; ++i) ReserveIndex(*state, Key(1), i);
    const auto per_write{Ticks<std::chrono::microseconds>(SteadyClock::now() - start) / RUNS};
    BOOST_TEST_MESSAGE("SHRINCS state write (tmp, full flush, rename, directory flush): " << per_write << " us");
    BOOST_CHECK(per_write > 0);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {
//! A regtest node on which pqshrincs can be active.
struct ShrincsWalletSetup : public TestingSetup {
    ShrincsWalletSetup() : TestingSetup{ChainType::REGTEST, {.extra_args = {"-vbparams=pqshrincs:-1:9223372036854775807"}}}
    {
        m_args.ForceSetArg("-unsafesqlitesync", "1");
        context.args = &m_args;
        context.chain = m_node.chain.get();
        ShrincsState::ForgetKeysForTesting();
    }

    WalletContext context;

    //! A new descriptor wallet in a SQLite database of its own, named `name`.
    std::shared_ptr<CWallet> CreateSQLiteWallet(const std::string& name)
    {
        DatabaseOptions options;
        options.require_create = true;
        options.create_flags = WALLET_FLAG_DESCRIPTORS;
        DatabaseStatus status;
        bilingual_str error;
        auto database{MakeWalletDatabase(name, options, status, error)};
        BOOST_REQUIRE_MESSAGE(database, error.original);
        auto wallet{TestCreateWallet(std::move(database), context, options.create_flags)};
        BOOST_REQUIRE(wallet);
        return wallet;
    }
    std::shared_ptr<CWallet> LoadSQLiteWallet(const std::string& name)
    {
        DatabaseOptions options;
        options.require_existing = true;
        DatabaseStatus status;
        bilingual_str error;
        auto database{MakeWalletDatabase(name, options, status, error)};
        BOOST_REQUIRE_MESSAGE(database, error.original);
        auto wallet{TestLoadWallet(std::move(database), context)};
        BOOST_REQUIRE(wallet);
        return wallet;
    }
    //! The SHRINCS key that CreateStatefulWallet() reserves with: each wallet its own, as the
    //! process stops a key that two wallets hold.
    uint8_t m_reserved_key{0x80};
    //! A new wallet that signs statefully, and has reserved one one-time key.
    std::shared_ptr<CWallet> CreateStatefulWallet(const std::string& name)
    {
        auto wallet{CreateSQLiteWallet(name)};
        {
            LOCK(wallet->cs_wallet);
            BOOST_REQUIRE(wallet->MakeShrincsStateful());
        }
        BOOST_REQUIRE(wallet->GetShrincsState());
        BOOST_CHECK_EQUAL(ReserveIndex(*wallet->GetShrincsState(), Key(m_reserved_key++), 1), 0U);
        return wallet;
    }
    static bool Stateful(const CWallet& wallet)
    {
        const ShrincsState* state{wallet.GetShrincsState()};
        return state && state->GetMode() == ShrincsState::Mode::STATEFUL;
    }
};

//! A wallet that never signs statefully says why, and refuses the opt-in with that reason.
void CheckMarked(CWallet& wallet, const std::string& reason)
{
    LOCK(wallet.cs_wallet);
    BOOST_CHECK_EQUAL(wallet.ShrincsStatelessOnlyReason().value_or(""), reason);
    const util::Result<void> res{wallet.MakeShrincsStateful()};
    BOOST_REQUIRE(!res);
    BOOST_CHECK_EQUAL(util::ErrorString(res).original, strprintf("shrincs_stateful is refused: %s. Another wallet may hold the same SHRINCS keys, and two stateful copies would sign two messages with one one-time key", reason));
    BOOST_CHECK(wallet.GetShrincsState() == nullptr);
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincsstate_tests_wallet, ShrincsWalletSetup)

BOOST_AUTO_TEST_CASE(migrated_wallet_never_signs_statefully)
{
    // A legacy wallet with an HD seed can be migrated again, or its backup can: each migrated
    // wallet makes the same SHRINCS keys from the seed.
    const auto loader{MakeWalletLoader(*m_node.chain, m_args)};
    auto legacy{std::make_shared<CWallet>(m_node.chain.get(), "legacy", CreateMockableWalletDatabase())};
    {
        LOCK(legacy->cs_wallet);
        LegacyDataSPKM* legacy_spkm{legacy->GetOrCreateLegacyDataSPKM()};
        WalletBatch batch{legacy->GetDatabase()};
        BOOST_REQUIRE(batch.WriteBestBlock(CBlockLocator{}));
        const CKey key{GenerateRandomKey()};
        BOOST_REQUIRE(legacy_spkm->LoadKey(key, key.GetPubKey()));
        BOOST_REQUIRE(batch.WriteKey(key.GetPubKey(), key.GetPrivKey(), CKeyMetadata{}));
    }
    auto res{MigrateLegacyToDescriptor(std::move(legacy), /*passphrase=*/"", *loader->context())};
    BOOST_REQUIRE(res);
    BOOST_REQUIRE(res->wallet);
    CheckMarked(*res->wallet, "the wallet was migrated from a legacy wallet");
}

BOOST_AUTO_TEST_CASE(first_mark_is_kept)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet.cs_wallet);
    BOOST_CHECK(!wallet.ShrincsStatelessOnlyReason());
    BOOST_REQUIRE(wallet.MarkShrincsStatelessOnly("first"));
    BOOST_REQUIRE(wallet.MarkShrincsStatelessOnly("second"));
    CheckMarked(wallet, "first");
}

BOOST_AUTO_TEST_CASE(failed_read_is_not_a_mark)
{
    // A read of the stateless-only record that fails once (the database cannot make a cursor) is
    // neither a mark that is there nor one that was written: the mark is written, and if it
    // cannot be, the call fails.
    {
        auto database{std::make_unique<FaultInjectingDatabase>()};
        FaultInjectingDatabase& db{*database};
        CWallet wallet(m_node.chain.get(), "", std::move(database));
        LOCK(wallet.cs_wallet);
        db.FailNextCursor();
        BOOST_REQUIRE(wallet.MarkShrincsStatelessOnly("a descriptor with private keys was imported"));
        BOOST_CHECK_EQUAL(WalletBatch{wallet.GetDatabase()}.ReadShrincsStatelessOnly().value().value_or(""), "a descriptor with private keys was imported");
        CheckMarked(wallet, "a descriptor with private keys was imported");
    }
    {
        auto database{std::make_unique<FaultInjectingDatabase>()};
        FaultInjectingDatabase& db{*database};
        CWallet wallet(m_node.chain.get(), "", std::move(database));
        LOCK(wallet.cs_wallet);
        db.FailNextCursor();
        db.FailNextWrite(DBKeys::SHRINCS_STATELESS_ONLY);
        BOOST_CHECK(!wallet.MarkShrincsStatelessOnly("a descriptor with private keys was imported"));
        BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadShrincsStatelessOnly().value() == std::nullopt);
    }
    // The same rule for the copy of a backup that a restore marks.
    {
        FaultInjectingDatabase db;
        WalletBatch batch{db};
        db.FailNextCursor();
        BOOST_REQUIRE(batch.MarkShrincsStatelessOnly("the wallet was restored from a backup"));
        BOOST_CHECK_EQUAL(batch.ReadShrincsStatelessOnly().value().value_or(""), "the wallet was restored from a backup");
        // A mark that is there is kept.
        BOOST_REQUIRE(batch.MarkShrincsStatelessOnly("second"));
        BOOST_CHECK_EQUAL(batch.ReadShrincsStatelessOnly().value().value_or(""), "the wallet was restored from a backup");
        // Also after a read of it that fails once: the record is read again.
        db.FailNextCursor();
        BOOST_REQUIRE(batch.MarkShrincsStatelessOnly("third"));
        BOOST_CHECK_EQUAL(batch.ReadShrincsStatelessOnly().value().value_or(""), "the wallet was restored from a backup");
        FaultInjectingDatabase fresh;
        WalletBatch fresh_batch{fresh};
        fresh.FailNextCursor();
        fresh.FailNextWrite(DBKeys::SHRINCS_STATELESS_ONLY);
        BOOST_CHECK(!fresh_batch.MarkShrincsStatelessOnly("the wallet was restored from a backup"));
    }
}

namespace {
//! A second copy of the wallet's keys, which signs with one-time key `index` whatever its state.
struct SecondCopy final : public ShrincsStateKeeper {
    uint64_t next;
    explicit SecondCopy(uint64_t index) : next{index} {}
    bool Reserve(const ShrincsPubKey&, const uint256&, std::optional<uint64_t>, std::optional<uint64_t>& index) override
    {
        index = next;
        return true;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(opt_in_records_generation_one)
{
    // The database has the generation of the new state file before the opt-in reports success.
    auto wallet{CreateSQLiteWallet("opt_in")};
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->MakeShrincsStateful());
    }
    BOOST_CHECK(Stateful(*wallet));
    BOOST_CHECK_EQUAL(wallet->GetShrincsState()->Generation(), 1U);
    BOOST_CHECK(WalletBatch{wallet->GetDatabase()}.ReadShrincsGeneration().value() == uint64_t{1});
    TestUnloadWallet(std::move(wallet));
}

BOOST_AUTO_TEST_CASE(signature_seen_only_for_own_coin)
{
    auto wallet{CreateSQLiteWallet("seen")};
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->MakeShrincsStateful());
    }
    // A coin of the wallet at a three-leaf address.
    CScript script;
    {
        CExtKey master;
        master.SetSeed(std::array<std::byte, 32>{});
        const std::string xprv{EncodeExtKey(master)};
        CExtKey account{master};
        for (const uint32_t step : {360U, 1U, 0U}) BOOST_REQUIRE(account.Derive(account, step | 0x80000000U));
        const std::string desc_str{"mr({pk(" + EncodeExtKey(account) + "/0/*),{shrincs(" + xprv + "/360h/1h/3h/0h/*h),slh(" + xprv + "/360h/1h/1h/0h/*h)}})"};
        FlatSigningProvider keys;
        std::string error;
        auto parsed{Parse(desc_str, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
        BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
        LOCK(wallet->cs_wallet);
        wallet->m_keypool_size = 1;
        WalletDescriptor w_desc{std::move(parsed[0]), /*creation_time=*/0, /*range_start=*/0, /*range_end=*/1, /*next_index=*/0};
        auto spkm{wallet->AddWalletDescriptor(w_desc, keys, "", /*internal=*/false)};
        BOOST_REQUIRE(spkm);
        const auto scripts{spkm->get().GetScriptPubKeys()};
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        script = *scripts.begin();
        BOOST_REQUIRE(script.IsPayToMerkleRoot());
    }
    CMutableTransaction fund;
    fund.vin.emplace_back(COutPoint{Txid::FromUint256(m_rng.rand256()), 0});
    fund.vout.emplace_back(COIN, script);
    const CTransactionRef fund_tx{MakeTransactionRef(fund)};
    wallet->transactionAddedToMempool(fund_tx);
    BOOST_REQUIRE(WITH_LOCK(wallet->cs_wallet, return wallet->GetWalletTx(fund_tx->GetHash())) != nullptr);

    // Its spend, signed through the SHRINCS leaf with one-time key 3 by a second copy.
    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint{fund_tx->GetHash(), 0});
    spend.vout.emplace_back(COIN / 2, CScript{} << OP_RETURN);
    {
        LOCK(wallet->cs_wallet);
        SecondCopy copy{3};
        const std::map<COutPoint, Coin> coins{{spend.vin[0].prevout, Coin{fund.vout[0], /*nHeightIn=*/1, /*fCoinBaseIn=*/false}}};
        const SignOptions options{.sighash_type = SIGHASH_DEFAULT, .p2mr_active = true, .p2mr_leaf = common::P2MRLeaf::SHRINCS, .shrincs_keeper = &copy, .shrincs_limits = {}};
        std::map<int, bilingual_str> input_errors;
        bool is_signed{false};
        for (ScriptPubKeyMan* spk_man : wallet->GetAllScriptPubKeyMans()) {
            if (spk_man->SignTransaction(spend, coins, options, input_errors)) {
                is_signed = true;
                break;
            }
        }
        BOOST_REQUIRE(is_signed);
    }
    const std::vector<std::vector<unsigned char>> witness{spend.vin[0].scriptWitness.stack};
    BOOST_REQUIRE_EQUAL(witness.size(), 3U);
    BOOST_REQUIRE(ShrincsOneTimeIndex(witness[0]) == 3U);
    const uint64_t generation{wallet->GetShrincsState()->Generation()};
    const auto unchanged{[&]() { return Stateful(*wallet) && wallet->GetShrincsState()->Generation() == generation; }};

    // The same witness in a transaction that spends a coin of someone else: not a sighting.
    CMutableTransaction unrelated{spend};
    unrelated.vin[0].prevout = COutPoint{Txid::FromUint256(m_rng.rand256()), 0};
    wallet->transactionAddedToMempool(MakeTransactionRef(unrelated));
    BOOST_CHECK(unchanged());
    // The wallet's coin, with a leaf script of the same key that is not a leaf of the coin's tree.
    CMutableTransaction other_leaf{spend};
    other_leaf.vin[0].scriptWitness.stack[2] = std::vector<unsigned char>{static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)};
    other_leaf.vin[0].scriptWitness.stack[2].resize(1 + 32, 0x11);
    wallet->transactionAddedToMempool(MakeTransactionRef(other_leaf));
    BOOST_CHECK(unchanged());
    // The same two, each beside an input that the wallet does not know: the signature cannot be
    // checked, and the checks of the leaf alone refuse them.
    const auto with_foreign_input{[&](CMutableTransaction tx) {
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(m_rng.rand256()), 0});
        return MakeTransactionRef(tx);
    }};
    wallet->transactionAddedToMempool(with_foreign_input(other_leaf));
    BOOST_CHECK(unchanged());
    CMutableTransaction other_version{spend};
    other_version.vin[0].scriptWitness.stack[2][0] = static_cast<unsigned char>(0xc2 | 1);
    wallet->transactionAddedToMempool(with_foreign_input(other_version));
    BOOST_CHECK(unchanged());
    // The wallet's coin and its leaf, with a signature that does not verify (every prevout is known).
    CMutableTransaction forged{spend};
    forged.vout[0].nValue = COIN / 3;
    wallet->transactionAddedToMempool(MakeTransactionRef(forged));
    BOOST_CHECK(unchanged());

    // The real spend by the second copy: stateless-only.
    wallet->transactionAddedToMempool(MakeTransactionRef(spend));
    BOOST_CHECK(!Stateful(*wallet));
    BOOST_CHECK(wallet->GetShrincsState()->StatelessReason().find("one-time key 3") != std::string::npos);
    TestUnloadWallet(std::move(wallet));
}

BOOST_AUTO_TEST_CASE(unreadable_record_without_shrincs_keys_writes_nothing)
{
    // A wallet without SHRINCS keys and without a state file, one of whose SHRINCS records cannot
    // be read (as when the database cannot open a cursor): nothing can sign through a SHRINCS leaf,
    // and nothing is written beside the database or into it. Each of the three records in turn.
    const std::vector<std::pair<std::string, std::string>> records{
        {DBKeys::SHRINCS_INSTANCE, "A SHRINCS record of this wallet cannot be read"},
        {DBKeys::SHRINCS_GENERATION, "A SHRINCS record of this wallet cannot be read"},
        {DBKeys::SHRINCS_STATELESS_ONLY, "shrincs_stateful is refused: the SHRINCS stateless-only record in the wallet database cannot be read"},
    };
    for (const auto& [key, refusal] : records) {
        BOOST_TEST_MESSAGE("damaged record: " << key);
        auto wallet{CreateSQLiteWallet("plain_" + key)};
        BOOST_REQUIRE(wallet->GetDatabase().MakeBatch()->Write(key, uint8_t{0xfd}));
        const fs::path file{ShrincsState::FileFor(fs::PathFromString(wallet->GetDatabase().Filename()))};
        TestUnloadWallet(std::move(wallet));
        wallet = LoadSQLiteWallet("plain_" + key);
        BOOST_CHECK(!fs::exists(file));
        BOOST_CHECK(wallet->GetShrincsState() == nullptr);
        // An opt-in is refused while the record cannot be read, which it would overwrite; the
        // error says what the user can do.
        {
            LOCK(wallet->cs_wallet);
            const auto res{wallet->MakeShrincsStateful()};
            BOOST_CHECK(!res);
            if (!res) BOOST_CHECK_MESSAGE(util::ErrorString(res).original.starts_with(refusal), util::ErrorString(res).original);
            if (!res && key != DBKeys::SHRINCS_STATELESS_ONLY) {
                BOOST_CHECK_EQUAL(util::ErrorString(res).original, "A SHRINCS record of this wallet cannot be read; this wallet signs with the stateless path only. Its coins can still be spent; to sign statefully, send them to a new wallet that opts in with shrincs_stateful");
            }
        }
        // Every record as it was: the damaged one byte for byte, the others still absent.
        {
            const auto batch{wallet->GetDatabase().MakeBatch()};
            uint8_t first{0};
            BOOST_CHECK(batch->Read(key, first));
            BOOST_CHECK_EQUAL(first, 0xfd);
        }
        {
            WalletBatch batch{wallet->GetDatabase()};
            if (key != DBKeys::SHRINCS_INSTANCE) BOOST_CHECK(batch.ReadShrincsInstance().value() == std::nullopt);
            if (key != DBKeys::SHRINCS_GENERATION) BOOST_CHECK(batch.ReadShrincsGeneration().value() == std::nullopt);
            if (key != DBKeys::SHRINCS_STATELESS_ONLY) BOOST_CHECK(batch.ReadShrincsStatelessOnly().value() == std::nullopt);
        }
        BOOST_CHECK(!fs::exists(file));
        BOOST_CHECK(wallet->GetShrincsState() == nullptr);
        TestUnloadWallet(std::move(wallet));
    }
}

BOOST_AUTO_TEST_CASE(restore_mark_is_in_the_copied_database)
{
    auto wallet{CreateSQLiteWallet("source")};
    const fs::path backup{m_args.GetDataDirNet() / "restore_backup.dat"};
    BOOST_REQUIRE(wallet->BackupWallet(fs::PathToString(backup)));
    TestUnloadWallet(std::move(wallet));

    // Restored, not loaded; whatever lies beside the database is removed (as another restore of the
    // same name that fails may do) before it is loaded: the mark is in the database itself.
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    const fs::path wallet_path{GetWalletDir() / "restored"};
    BOOST_CHECK(!RestoreWallet(context, backup, "restored", /*load_on_start=*/std::nullopt, status, error, warnings, /*load_after_restore=*/false));
    BOOST_REQUIRE_MESSAGE(error.empty(), error.original);
    std::vector<fs::path> files;
    for (const auto& entry : fs::directory_iterator(wallet_path)) files.push_back(entry.path().filename());
    // Nothing but the database: no temporary copy is left.
    BOOST_CHECK_EQUAL(files.size(), 1U);
    BOOST_CHECK(fs::exists(wallet_path / "wallet.dat"));
    fs::remove(ShrincsState::FileFor(wallet_path / "wallet.dat"));

    auto restored{LoadSQLiteWallet("restored")};
    BOOST_CHECK_EQUAL(restored->ShrincsStatelessOnlyReason().value_or(""), "the wallet was restored from a backup");
    {
        LOCK(restored->cs_wallet);
        BOOST_CHECK(!restored->MakeShrincsStateful());
    }
    BOOST_CHECK(!Stateful(*restored));
}

BOOST_AUTO_TEST_CASE(restore_refused_beside_a_state_file)
{
    // A wallet directory without a database that holds another wallet's stateful state file: the
    // restore is refused before it writes anything, and the file is left byte for byte.
    auto source{CreateSQLiteWallet("source")};
    const fs::path backup{m_args.GetDataDirNet() / "restore_backup.dat"};
    BOOST_REQUIRE(source->BackupWallet(fs::PathToString(backup)));
    TestUnloadWallet(std::move(source));
    auto other{CreateStatefulWallet("other")};
    const fs::path other_file{ShrincsState::FileFor(fs::PathFromString(other->GetDatabase().Filename()))};
    TestUnloadWallet(std::move(other));
    const fs::path wallet_path{GetWalletDir() / "restored"};
    fs::create_directories(wallet_path);
    const fs::path state_file{ShrincsState::FileFor(wallet_path / "wallet.dat")};
    fs::copy_file(other_file, state_file, fs::copy_options::none);
    const std::vector<char> before{ReadAll(state_file)};
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    BOOST_CHECK(!RestoreWallet(context, backup, "restored", /*load_on_start=*/std::nullopt, status, error, warnings));
    BOOST_CHECK(status == DatabaseStatus::FAILED_ALREADY_EXISTS);
    BOOST_CHECK_MESSAGE(error.original.find("SHRINCS state file") != std::string::npos && error.original.find(fs::PathToString(state_file)) != std::string::npos, error.original);
    BOOST_CHECK(ReadAll(state_file) == before);
    BOOST_CHECK(!fs::exists(wallet_path / "wallet.dat"));
    // Without that file the same restore succeeds.
    fs::remove(state_file);
    error = {};
    auto restored{RestoreWallet(context, backup, "restored", /*load_on_start=*/std::nullopt, status, error, warnings)};
    BOOST_REQUIRE_MESSAGE(restored, error.original);
    BOOST_CHECK_EQUAL(restored->ShrincsStatelessOnlyReason().value_or(""), "the wallet was restored from a backup");
    BOOST_REQUIRE(RemoveWallet(context, restored, /*load_on_start=*/std::nullopt));
    TestUnloadWallet(std::move(restored));
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(restore_refused_beside_a_dangling_link)
{
    // A symbolic link at the state file's name that leads nowhere counts as a state file there:
    // the restore is refused, and the link is left as it was. (The load of a backup with a SHRINCS
    // instance id would write a state file at that name.)
    auto source{CreateStatefulWallet("source")};
    const fs::path backup{m_args.GetDataDirNet() / "restore_backup.dat"};
    BOOST_REQUIRE(source->BackupWallet(fs::PathToString(backup)));
    TestUnloadWallet(std::move(source));
    const fs::path wallet_path{GetWalletDir() / "restored"};
    fs::create_directories(wallet_path);
    const fs::path state_file{ShrincsState::FileFor(wallet_path / "wallet.dat")};
    const fs::path target{wallet_path / "nothing_here"};
    fs::create_symlink(target, state_file);
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    BOOST_CHECK(!RestoreWallet(context, backup, "restored", /*load_on_start=*/std::nullopt, status, error, warnings));
    BOOST_CHECK(status == DatabaseStatus::FAILED_ALREADY_EXISTS);
    BOOST_CHECK_EQUAL(error.original, strprintf("Failed to restore wallet. A SHRINCS state file exists at '%s'; move it away first.", fs::PathToString(state_file)));
    BOOST_CHECK(fs::symlink_status(state_file).type() == fs::file_type::symlink);
    BOOST_CHECK(fs::read_symlink(state_file) == target);
    BOOST_CHECK(!fs::exists(target));
    BOOST_CHECK(!fs::exists(wallet_path / "wallet.dat"));
}
#endif

BOOST_AUTO_TEST_CASE(failed_restore_keeps_what_it_did_not_make)
{
    // A wallet directory without a database, holding a state file and a temporary state file that
    // this restore did not make; the backup is not a wallet, so the load fails.
    const fs::path backup{m_args.GetDataDirNet() / "not_a_wallet.dat"};
    WriteAll(backup, std::vector<char>(4096, 'x'));
    const fs::path wallet_path{GetWalletDir() / "restored"};
    fs::create_directories(wallet_path);
    const fs::path state_file{ShrincsState::FileFor(wallet_path / "wallet.dat")};
    fs::path tmp{state_file};
    tmp += ".new";
    const std::vector<char> theirs{'t', 'h', 'e', 'i', 'r', 's'};
    WriteAll(state_file, theirs);
    WriteAll(tmp, theirs);
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    std::shared_ptr<CWallet> restored;
    BOOST_CHECK_NO_THROW(restored = RestoreWallet(context, backup, "restored", /*load_on_start=*/std::nullopt, status, error, warnings));
    BOOST_CHECK(!restored);
    BOOST_CHECK_MESSAGE(error.original.find("Cannot remove") == std::string::npos, error.original);
    BOOST_CHECK(!fs::exists(wallet_path / "wallet.dat"));
    BOOST_CHECK(ReadAll(state_file) == theirs);
    BOOST_CHECK(ReadAll(tmp) == theirs);
}

BOOST_AUTO_TEST_CASE(failed_restore_sets_its_status)
{
    // A restore whose copy or mark fails sets a failure status, whatever the caller's variable
    // held before: the RPC maps it to its error code.
    auto source{CreateSQLiteWallet("source")};
    const fs::path backup{m_args.GetDataDirNet() / "restore_backup.dat"};
    BOOST_REQUIRE(source->BackupWallet(fs::PathToString(backup)));
    TestUnloadWallet(std::move(source));
    std::vector<bilingual_str> warnings;

    DatabaseStatus status{DatabaseStatus::SUCCESS};
    bilingual_str error;
#ifndef WIN32
    // The copy fails: the wallet's directory can be made, but the path of the copy in it is longer
    // than the system allows. (A directory that the process may not write to would not stop a
    // process that runs as root.) The directory's path is PATH_MAX - 15 bytes long, and the copy's
    // name adds 36.
    const std::string wallet_dir{fs::PathToString(GetWalletDir())};
    const size_t length{PATH_MAX - 15};
    BOOST_REQUIRE(wallet_dir.size() + 2 < length);
    std::string name;
    while (wallet_dir.size() + 1 + name.size() + 201 < length) name += std::string(200, 'a') + "/";
    name += std::string(length - wallet_dir.size() - 1 - name.size(), 'a');
    BOOST_CHECK(!RestoreWallet(context, backup, name, /*load_on_start=*/std::nullopt, status, error, warnings));
    BOOST_CHECK_MESSAGE(error.original.find("cannot copy the backup") != std::string::npos, error.original);
    BOOST_CHECK(status == DatabaseStatus::FAILED_CREATE);
    BOOST_CHECK(!fs::exists(GetWalletDir() / fs::u8path(name)));
#endif

    // The mark fails: a file with the header and the application id of a wallet database of the
    // network, which SQLite cannot open.
    std::vector<char> fake(4096, 0);
    const std::string magic{"SQLite format 3\000", 16};
    std::copy(magic.begin(), magic.end(), fake.begin());
    std::copy(Params().MessageStart().begin(), Params().MessageStart().end(), fake.begin() + 68);
    const fs::path fake_backup{m_args.GetDataDirNet() / "fake_backup.dat"};
    WriteAll(fake_backup, fake);
    status = DatabaseStatus::SUCCESS;
    error = {};
    BOOST_CHECK(!RestoreWallet(context, fake_backup, "fake", /*load_on_start=*/std::nullopt, status, error, warnings));
    BOOST_CHECK_MESSAGE(error.original.find("cannot record in the copy of the backup") != std::string::npos, error.original);
    BOOST_CHECK(status == DatabaseStatus::FAILED_CREATE);
    BOOST_CHECK(!fs::exists(GetWalletDir() / "fake"));
}

BOOST_AUTO_TEST_CASE(restore_decides_on_the_bytes_it_copies)
{
    // The backup path names a wallet database of the network and another file in turn while
    // restores of it run: every restored wallet.dat that is a wallet database of the network
    // carries the mark, whichever file each read saw.
    auto source{CreateSQLiteWallet("source")};
    const fs::path wallet_backup{m_args.GetDataDirNet() / "wallet_backup.dat"};
    BOOST_REQUIRE(source->BackupWallet(fs::PathToString(wallet_backup)));
    TestUnloadWallet(std::move(source));
    const fs::path other{m_args.GetDataDirNet() / "other.dat"};
    WriteAll(other, std::vector<char>(4096, 'x'));
    const fs::path backup{m_args.GetDataDirNet() / "changing.dat"};
    const fs::path next{m_args.GetDataDirNet() / "changing.next"};
    fs::create_symlink(wallet_backup, backup);
    std::atomic<bool> stop{false};
    std::thread changer{[&] {
        for (bool to_wallet{false}; !stop; to_wallet = !to_wallet) {
            std::error_code ec;
            fs::remove(next, ec);
            fs::create_symlink(to_wallet ? wallet_backup : other, next, ec);
            fs::rename(next, backup, ec);
        }
    }};
    int marked{0}, unmarked{0};
    for (int i{0}; i < 300; ++i) {
        const std::string name{strprintf("changing_%d", i)};
        DatabaseStatus status;
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        RestoreWallet(context, backup, name, /*load_on_start=*/std::nullopt, status, error, warnings, /*load_after_restore=*/false);
        const fs::path file{GetWalletDir() / fs::u8path(name) / "wallet.dat"};
        if (!IsSQLiteFile(file)) continue;
        DatabaseOptions options;
        options.require_existing = true;
        SQLiteDatabase database{file.parent_path(), file, options};
        if (WalletBatch{database}.ReadShrincsStatelessOnly().value_or(std::nullopt)) {
            ++marked;
        } else {
            ++unmarked;
        }
    }
    stop = true;
    changer.join();
    BOOST_TEST_MESSAGE("restored wallet databases: " << marked << " marked, " << unmarked << " not marked");
    BOOST_CHECK_EQUAL(unmarked, 0);
    BOOST_CHECK(marked > 0);
}

BOOST_AUTO_TEST_CASE(restore_classifies_the_copied_bytes)
{
    // What a restore decides on is the copy it made: a wallet database of the network is marked;
    // any other file (another network's wallet database, a file too short for a database, one
    // that ends inside the application id) gets the same bytes under wallet.dat, unmarked.
    auto source{CreateSQLiteWallet("source")};
    const fs::path wallet_backup{m_args.GetDataDirNet() / "wallet_backup.dat"};
    BOOST_REQUIRE(source->BackupWallet(fs::PathToString(wallet_backup)));
    TestUnloadWallet(std::move(source));
    const std::vector<char> wallet_bytes{ReadAll(wallet_backup)};
    std::vector<char> other_network{wallet_bytes};
    other_network[68] ^= 0x01;
    std::vector<std::pair<std::string, std::vector<char>>> others{
        {"other_network", other_network},
        {"short", std::vector<char>(70, 'x')},
        {"header_only", std::vector<char>(wallet_bytes.begin(), wallet_bytes.begin() + 100)},
        {"empty", {}},
    };
    for (const auto& [name, bytes] : others) {
        BOOST_TEST_MESSAGE("backup: " << name);
        const fs::path backup{m_args.GetDataDirNet() / fs::u8path(name + ".dat")};
        WriteAll(backup, bytes);
        DatabaseStatus status;
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        BOOST_CHECK(!RestoreWallet(context, backup, name, /*load_on_start=*/std::nullopt, status, error, warnings, /*load_after_restore=*/false));
        BOOST_CHECK_MESSAGE(error.empty(), error.original);
        BOOST_CHECK(ReadAll(GetWalletDir() / fs::u8path(name) / "wallet.dat") == bytes);
        std::vector<fs::path> files;
        for (const auto& entry : fs::directory_iterator(GetWalletDir() / fs::u8path(name))) files.push_back(entry.path().filename());
        BOOST_CHECK_EQUAL(files.size(), 1U);
    }
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    BOOST_CHECK(!RestoreWallet(context, wallet_backup, "wallet", /*load_on_start=*/std::nullopt, status, error, warnings, /*load_after_restore=*/false));
    BOOST_REQUIRE_MESSAGE(error.empty(), error.original);
    auto restored{LoadSQLiteWallet("wallet")};
    BOOST_CHECK_EQUAL(restored->ShrincsStatelessOnlyReason().value_or(""), "the wallet was restored from a backup");
    TestUnloadWallet(std::move(restored));
}

BOOST_AUTO_TEST_CASE(restore_keeps_a_file_at_the_name_it_draws)
{
    // A file already there under the name that a restore draws for its copy is not the
    // restore's: it is left byte for byte, and the restore draws another name.
    auto source{CreateSQLiteWallet("source")};
    const fs::path backup{m_args.GetDataDirNet() / "restore_backup.dat"};
    BOOST_REQUIRE(source->BackupWallet(fs::PathToString(backup)));
    TestUnloadWallet(std::move(source));
    const fs::path wallet_path{GetWalletDir() / "restored"};
    fs::create_directories(wallet_path);
    // The name that the restore draws first, from the same random state.
    SeedRandomStateForTest(SeedRand::ZEROS);
    const fs::path taken{wallet_path / fs::u8path(strprintf("wallet.dat.restore-%s", GetRandHash().GetHex().substr(0, 16)))};
    const std::vector<char> theirs{'t', 'h', 'e', 'i', 'r', 's'};
    WriteAll(taken, theirs);
    SeedRandomStateForTest(SeedRand::ZEROS);
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto restored{RestoreWallet(context, backup, "restored", /*load_on_start=*/std::nullopt, status, error, warnings)};
    BOOST_CHECK(ReadAll(taken) == theirs);
    BOOST_REQUIRE_MESSAGE(restored, error.original);
    BOOST_CHECK_EQUAL(restored->ShrincsStatelessOnlyReason().value_or(""), "the wallet was restored from a backup");
    // No copy of this restore is left beside it.
    int copies{0};
    for (const auto& entry : fs::directory_iterator(wallet_path)) copies += fs::PathToString(entry.path().filename()).starts_with("wallet.dat.restore-");
    BOOST_CHECK_EQUAL(copies, 1);
    BOOST_REQUIRE(RemoveWallet(context, restored, /*load_on_start=*/std::nullopt));
    TestUnloadWallet(std::move(restored));
}

BOOST_AUTO_TEST_CASE(unreadable_record_fails_closed)
{
    // Each of the three SHRINCS records of the database, present but damaged, beside a state file
    // that matches the database: the wallet loads stateless-only, for good, and says why.
    const std::vector<std::pair<std::string, std::string>> records{
        {DBKeys::SHRINCS_GENERATION, "the SHRINCS state generation in the wallet database cannot be read"},
        {DBKeys::SHRINCS_STATELESS_ONLY, "the SHRINCS stateless-only record in the wallet database cannot be read"},
        {DBKeys::SHRINCS_INSTANCE, "the SHRINCS instance id in the wallet database cannot be read"},
    };
    for (const auto& [key, reason] : records) {
        BOOST_TEST_MESSAGE("damaged record: " << key);
        auto wallet{CreateStatefulWallet(key)};
        const uint64_t generation{wallet->GetShrincsState()->Generation()};
        BOOST_REQUIRE_EQUAL(WalletBatch{wallet->GetDatabase()}.ReadShrincsGeneration().value().value_or(0), generation);
        // One byte: no uint64_t, uint256 or string can be decoded from it.
        BOOST_REQUIRE(wallet->GetDatabase().MakeBatch()->Write(key, uint8_t{0xfd}));
        TestUnloadWallet(std::move(wallet));

        wallet = LoadSQLiteWallet(key);
        BOOST_REQUIRE(wallet->GetShrincsState());
        BOOST_CHECK(!Stateful(*wallet));
        BOOST_CHECK_EQUAL(wallet->GetShrincsState()->StatelessReason(), reason);
        {
            LOCK(wallet->cs_wallet);
            BOOST_CHECK(wallet->ShrincsStatelessOnlyReason().has_value());
            BOOST_CHECK(!wallet->MakeShrincsStateful() || !Stateful(*wallet));
        }
        // The damaged record is left as it is: in particular, the generation is not overwritten
        // with the state file's.
        {
            const auto batch{wallet->GetDatabase().MakeBatch()};
            uint8_t first{0};
            BOOST_CHECK(batch->Read(key, first));
            BOOST_CHECK_EQUAL(first, 0xfd);
        }
        TestUnloadWallet(std::move(wallet));
        // For good.
        wallet = LoadSQLiteWallet(key);
        BOOST_CHECK(!Stateful(*wallet));
        TestUnloadWallet(std::move(wallet));
    }
}

BOOST_AUTO_TEST_SUITE_END()

namespace {
//! The types of the records of the wallet database `name` whose type starts with "shrincs".
std::vector<std::string> ShrincsRecordTypes(const std::string& name)
{
    DatabaseOptions options;
    options.require_existing = true;
    DatabaseStatus status;
    bilingual_str error;
    const std::unique_ptr<WalletDatabase> database{MakeWalletDatabase(name, options, status, error)};
    BOOST_REQUIRE_MESSAGE(database, error.original);
    std::vector<std::string> types;
    const std::unique_ptr<DatabaseBatch> batch{database->MakeBatch()};
    const std::unique_ptr<DatabaseCursor> cursor{batch->GetNewCursor()};
    BOOST_REQUIRE(cursor);
    DataStream key{};
    DataStream value{};
    DatabaseCursor::Status step{DatabaseCursor::Status::MORE};
    while ((step = cursor->Next(key, value)) == DatabaseCursor::Status::MORE) {
        std::string type;
        key >> type;
        if (type.starts_with("shrincs")) types.push_back(type);
    }
    BOOST_CHECK(step == DatabaseCursor::Status::DONE);
    return types;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincsstate_tests_main, TestingSetup)

BOOST_AUTO_TEST_CASE(nothing_written_where_shrincs_cannot_be_active)
{
    // On main (and testnet3, testnet4, signet) pqshrincs never activates: the wallet records
    // nothing, as v32.1 does.
    BOOST_CHECK(!ShrincsCanBeActive());
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet.cs_wallet);
    BOOST_REQUIRE(wallet.MarkShrincsStatelessOnly("restored"));
    BOOST_CHECK(!wallet.ShrincsStatelessOnlyReason());
}

BOOST_AUTO_TEST_CASE(stray_state_file_left_alone_where_shrincs_cannot_be_active)
{
    // A file named wallet.dat.shrincs beside a wallet that has no SHRINCS record, on a network
    // where pqshrincs can never be active: neither the load nor a restore opens it, writes it, or
    // writes a SHRINCS record into the wallet's database, as v32.1 does not.
    BOOST_CHECK(!ShrincsCanBeActive());
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    const auto create{[&](const std::string& name) {
        DatabaseOptions options;
        options.require_create = true;
        options.create_flags = WALLET_FLAG_DESCRIPTORS;
        DatabaseStatus status;
        bilingual_str error;
        auto database{MakeWalletDatabase(name, options, status, error)};
        BOOST_REQUIRE_MESSAGE(database, error.original);
        return TestCreateWallet(std::move(database), context, options.create_flags);
    }};
    const auto load{[&](const std::string& name) {
        DatabaseOptions options;
        options.require_existing = true;
        DatabaseStatus status;
        bilingual_str error;
        auto database{MakeWalletDatabase(name, options, status, error)};
        BOOST_REQUIRE_MESSAGE(database, error.original);
        std::shared_ptr<CWallet> wallet;
        ExpectReturns([&] { wallet = TestLoadWallet(std::move(database), context); });
        BOOST_REQUIRE(wallet);
        BOOST_CHECK(WITH_LOCK(wallet->cs_wallet, return wallet->GetShrincsState()) == nullptr);
        TestUnloadWallet(std::move(wallet));
    }};
    auto wallet{create("plain")};
    const fs::path backup{m_args.GetDataDirNet() / "plain_backup.dat"};
    BOOST_REQUIRE(wallet->BackupWallet(fs::PathToString(backup)));
    TestUnloadWallet(std::move(wallet));
    const fs::path stray{ShrincsState::FileFor(GetWalletDir() / "plain" / "wallet.dat")};

    // A regular file: a state file of some wallet, valid, stateful.
    WriteStateFile(stray, m_rng.rand256(), 7, ShrincsState::Mode::STATEFUL, "");
    const std::vector<char> stray_bytes{ReadAll(stray)};
    load("plain");
    BOOST_CHECK(ReadAll(stray) == stray_bytes);
    BOOST_CHECK(ShrincsRecordTypes("plain").empty());

#ifndef WIN32
    // A FIFO, whose open would wait for a writer: the load returns, and the FIFO is still there.
    fs::remove(stray);
    BOOST_REQUIRE_EQUAL(mkfifo(stray.c_str(), 0600), 0);
    load("plain");
    BOOST_CHECK(fs::symlink_status(stray).type() == fs::file_type::fifo);
    BOOST_CHECK(ShrincsRecordTypes("plain").empty());
#endif

    // restorewallet of an ordinary backup into a directory that holds a state file already. Where
    // pqshrincs cannot be active the restore does not refuse it, so the load is the only guard.
    const fs::path restored_dir{GetWalletDir() / "restored"};
    fs::create_directories(restored_dir);
    const fs::path restored_stray{ShrincsState::FileFor(restored_dir / "wallet.dat")};
    WriteStateFile(restored_stray, m_rng.rand256(), 3, ShrincsState::Mode::STATEFUL, "");
    const std::vector<char> restored_bytes{ReadAll(restored_stray)};
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto restored{RestoreWallet(context, backup, "restored", /*load_on_start=*/std::nullopt, status, error, warnings)};
    BOOST_REQUIRE_MESSAGE(restored, error.original);
    BOOST_CHECK(WITH_LOCK(restored->cs_wallet, return restored->GetShrincsState()) == nullptr);
    BOOST_REQUIRE(RemoveWallet(context, restored, /*load_on_start=*/std::nullopt));
    TestUnloadWallet(std::move(restored));
    BOOST_CHECK(ReadAll(restored_stray) == restored_bytes);
    BOOST_CHECK(ShrincsRecordTypes("restored").empty());
}

BOOST_AUTO_TEST_SUITE_END()

namespace {
struct ShrincsSignetSetup : public TestingSetup {
    ShrincsSignetSetup() : TestingSetup{ChainType::SIGNET} {}
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincsstate_tests_signet, ShrincsSignetSetup)

BOOST_AUTO_TEST_CASE(restore_writes_nothing_where_shrincs_cannot_be_active)
{
    // A wallet restored where pqshrincs never activates gets no state file and no database
    // record, as in v32.1.
    BOOST_CHECK(!ShrincsCanBeActive());
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet{TestCreateWallet(context)};
    BOOST_REQUIRE(wallet);
    const fs::path backup{m_args.GetDataDirNet() / "restore_backup.dat"};
    BOOST_REQUIRE(wallet->BackupWallet(fs::PathToString(backup)));
    TestUnloadWallet(std::move(wallet));

    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto restored{RestoreWallet(context, backup, "restored", /*load_on_start=*/std::nullopt, status, error, warnings)};
    BOOST_REQUIRE_MESSAGE(restored, error.original);
    BOOST_CHECK(!fs::exists(ShrincsState::FileFor(fs::PathFromString(restored->GetDatabase().Filename()))));
    {
        WalletBatch batch{restored->GetDatabase()};
        BOOST_CHECK(!batch.ReadShrincsStatelessOnly().value());
        BOOST_CHECK(!batch.ReadShrincsInstance().value());
        BOOST_CHECK(!batch.ReadShrincsGeneration().value());
    }
    BOOST_CHECK(WITH_LOCK(restored->cs_wallet, return restored->GetShrincsState()) == nullptr);
    BOOST_REQUIRE(RemoveWallet(context, restored, /*load_on_start=*/std::nullopt));
    TestUnloadWallet(std::move(restored));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
