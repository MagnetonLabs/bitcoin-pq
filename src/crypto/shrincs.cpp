// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/shrincs.h>

#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa_impl.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>

namespace shrincs {
namespace {

using slhdsa::impl::Adrs;
using slhdsa::impl::Chain;
using slhdsa::impl::Context;
using slhdsa::impl::HashPair;
using slhdsa::impl::Message;
using slhdsa::impl::Node;
using slhdsa::impl::TreeNode;

static_assert(N == slhdsa::impl::N);

// The stateless path: SLH-DSA with h = 45, d = 5, a = 13, k = 10.
using Stateless = slhdsa::impl::Scheme<45, 5, 13, 10>;
static_assert(Stateless::HP == 9 && Stateless::M == 24);
static_assert(1 + Stateless::SIGNATURE_SIZE == STATELESS_SIGNATURE_SIZE);

/** Address types of the stateful path. The stateless path uses those of FIPS 205 (0 to 6). */
enum StatefulAdrsType : uint8_t {
    SF_WOTS_C_HASH = 16,
    SF_WOTS_C_PK = 17,
    SF_FXMSS_TREE = 18,
    SF_WOTS_C_PRF = 21,
    SF_WOTS_C_GRIND = 22,
};

constexpr unsigned W{16};                              //!< Length of a WOTS+C chain (4 bits)
constexpr size_t WOTS_C_CHAINS_SIZE{WOTS_C_CHAINS * N}; //!< The chain values of a WOTS+C signature
constexpr size_t WOTS_C_SIG_SIZE{2 + WOTS_C_CHAINS_SIZE}; //!< With the counter in front
constexpr size_t LEAF_POSITION_SIZE{9};                //!< Height (1 byte) and index (8 bytes)
static_assert(WOTS_C_CHAINS * 4 == 8 * N);

/** The position of a node of the stateful tree. The root is at height FXMSS_HEIGHT and index 0. */
struct Position {
    uint64_t index;
    uint8_t height;

    unsigned Depth() const { return FXMSS_HEIGHT - height; }
    /** The address of this node with the given type and the three type-specific words zero. */
    Adrs Address(StatefulAdrsType type) const
    {
        Adrs adrs;
        adrs.SetLayer(height);
        adrs.SetTree(index);
        adrs.SetTypeAndClear(type);
        return adrs;
    }
    /** Height and index as they are hashed with a message. */
    std::array<uint8_t, LEAF_POSITION_SIZE> Bytes() const
    {
        std::array<uint8_t, LEAF_POSITION_SIZE> ret;
        ret[0] = height;
        WriteBE64(ret.data() + 1, index);
        return ret;
    }
};

/** Number of bytes of the index of a one-time key at the given depth in a signature. */
constexpr size_t IndexSize(unsigned depth) { return (std::min(depth, 64U) + 7) / 8; }

/** The tree structure of a secret key. */
struct Structure {
    bool balanced;
    uint8_t depth;
};

/** Read a tree structure. nullopt if the shape is unknown or a balanced tree is deeper than the draft allows. */
std::optional<Structure> ParseStructure(const uint8_t* bytes)
{
    if (bytes[0] != SHAPE_UNBALANCED && bytes[0] != SHAPE_BALANCED) return std::nullopt;
    const Structure ret{.balanced = bytes[0] == SHAPE_BALANCED, .depth = bytes[1]};
    if (ret.balanced && ret.depth > BALANCED_MAX_DEPTH) return std::nullopt;
    return ret;
}

/** Whether this signer computes the tree: every stateful operation on a balanced tree costs 2^depth one-time keys. */
bool CanBuild(const Structure& structure) { return !structure.balanced || structure.depth <= BALANCED_MAX_SIGNER_DEPTH; }

/**
 * shrincs_sf_leaf_select: the one-time key that a counter selects. nullopt if there is no counter
 * or no key is left; the signature is then a stateless one.
 */
std::optional<Position> SelectLeaf(const Structure& structure, std::optional<uint64_t> counter)
{
    if (!counter) return std::nullopt;
    // The only node of a tree of depth 0 is the root, and a signature made there has no
    // authentication path: no verifier accepts it.
    if (structure.depth == 0) return std::nullopt;
    if (!structure.balanced) {
        // The keys are the right children along the left edge of the tree, from the top down, and
        // at the bottom the left child as well.
        if (*counter == structure.depth) return Position{.index = 0, .height = static_cast<uint8_t>(FXMSS_HEIGHT - structure.depth)};
        if (*counter < structure.depth) return Position{.index = 1, .height = static_cast<uint8_t>(FXMSS_HEIGHT - 1 - *counter)};
        return std::nullopt;
    }
    if (structure.depth >= 64 || *counter < (uint64_t{1} << structure.depth)) {
        return Position{.index = *counter, .height = static_cast<uint8_t>(FXMSS_HEIGHT - structure.depth)};
    }
    return std::nullopt;
}

/**
 * The message as both paths hash it: 0 || len(ctx) || ctx || the root of the other path, followed
 * by the message itself. Signing with one path so commits to the key of the other.
 */
struct BoundPrefix {
    std::array<uint8_t, 2 + MAX_CONTEXT_SIZE + N> bytes;
    size_t size;

    BoundPrefix(std::span<const uint8_t> ctx, const uint8_t* other_root) : size{2 + ctx.size() + N}
    {
        assert(ctx.size() <= MAX_CONTEXT_SIZE);
        bytes[0] = 0;
        bytes[1] = static_cast<uint8_t>(ctx.size());
        std::copy(ctx.begin(), ctx.end(), bytes.begin() + 2);
        std::memcpy(bytes.data() + 2 + ctx.size(), other_root, N);
    }
    std::span<const uint8_t> Span() const { return {bytes.data(), size}; }
};

/** PRF_msg_sf: the randomizer of a stateful signature, Trunc_n(HMAC-SHA-256(sk_prf || 0xff * 48, pk_seed || leaf || M)). */
void PrfMsgSf(const uint8_t* sk_prf, const uint8_t* pk_seed, const Position& leaf, const Message& msg, uint8_t* out)
{
    uint8_t key[64];
    std::memcpy(key, sk_prf, N);
    std::memset(key + N, 0xff, sizeof(key) - N);
    const auto position{leaf.Bytes()};
    uint8_t full[CHMAC_SHA256::OUTPUT_SIZE];
    CHMAC_SHA256 hasher{key, sizeof(key)};
    hasher.Write(pk_seed, N).Write(position.data(), position.size()).Write(msg.prefix.data(), msg.prefix.size()).Write(msg.body.data(), msg.body.size()).Finalize(full);
    std::memcpy(out, full, N);
    memory_cleanse(key, sizeof(key));
    memory_cleanse(&hasher, sizeof(hasher));
    memory_cleanse(full, sizeof(full));
}

using MessageDigest = std::array<uint8_t, CSHA256::OUTPUT_SIZE>;

/** H_msg_sf: SHA-256(R || pk_seed || SHA-256(R || pk_seed || sf_root || leaf || M) || leaf). */
MessageDigest HMsgSf(const uint8_t* r, const uint8_t* pk_seed, const uint8_t* sf_root, const Position& leaf, const Message& msg)
{
    const auto position{leaf.Bytes()};
    uint8_t inner[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(r, N).Write(pk_seed, N).Write(sf_root, N).Write(position.data(), position.size()).Write(msg.prefix.data(), msg.prefix.size()).Write(msg.body.data(), msg.body.size()).Finalize(inner);
    MessageDigest digest;
    CSHA256().Write(r, N).Write(pk_seed, N).Write(inner, sizeof(inner)).Write(position.data(), position.size()).Finalize(digest.data());
    return digest;
}

using Digits = std::array<uint8_t, WOTS_C_CHAINS>;

/**
 * wots_c_map_digest: the 32 digits that a counter maps a message digest to, or nullopt if their
 * sum is not WOTS_C_CONSTANT_SUM.
 *
 * H_grind is SHA-256(pk_seed || 0 * 48 || ADRS[:10] || digest || 0 * 8 || counter), truncated.
 */
std::optional<Digits> MapDigest(const Context& ctx, const Position& leaf, const MessageDigest& digest, uint16_t counter)
{
    static constexpr uint8_t PADDING[8]{};
    const Adrs adrs{leaf.Address(SF_WOTS_C_GRIND)};
    uint8_t counter_bytes[2];
    WriteBE16(counter_bytes, counter);
    uint8_t hashed[CSHA256::OUTPUT_SIZE];
    CSHA256 hasher{ctx.seeded};
    hasher.Write(adrs.bytes, 10).Write(digest.data(), digest.size()).Write(PADDING, sizeof(PADDING)).Write(counter_bytes, sizeof(counter_bytes)).Finalize(hashed);

    Digits digits;
    unsigned sum{0};
    for (unsigned i{0}; i < N; ++i) {
        digits[2 * i] = hashed[i] >> 4;
        digits[2 * i + 1] = hashed[i] & 15;
        sum += digits[2 * i] + digits[2 * i + 1];
    }
    if (sum != WOTS_C_CONSTANT_SUM) return std::nullopt;
    return digits;
}

/** T_sf: compress the ends of the 32 chains into the WOTS+C public key. */
Node WotsCCompress(const Context& ctx, const Position& leaf, const uint8_t* chain_ends)
{
    Node pk;
    ctx.Hash(leaf.Address(SF_WOTS_C_PK), {chain_ends, WOTS_C_CHAINS_SIZE}, pk.data());
    return pk;
}

/** The address of the secret value at the start of the chains of a one-time key; the chain is set by the caller. */
Adrs WotsCPrfAdrs(const Position& leaf, const Structure& structure)
{
    Adrs adrs{leaf.Address(SF_WOTS_C_PRF)};
    adrs.bytes[10] = structure.balanced ? 1 : 0;
    adrs.bytes[11] = structure.depth;
    return adrs;
}

/** wots_c_pubkey_gen: the one-time public key at a position of the tree. */
Node WotsCPkGen(const Context& ctx, const Position& leaf, const Structure& structure)
{
    Adrs prf_adrs{WotsCPrfAdrs(leaf, structure)};
    Adrs hash_adrs{leaf.Address(SF_WOTS_C_HASH)};
    uint8_t tmp[WOTS_C_CHAINS_SIZE];
    for (unsigned i{0}; i < WOTS_C_CHAINS; ++i) {
        prf_adrs.SetChain(i);
        ctx.Prf(prf_adrs, tmp + i * N);
        hash_adrs.SetChain(i);
        Chain(ctx, hash_adrs, tmp + i * N, 0, W - 1);
    }
    return WotsCCompress(ctx, leaf, tmp);
}

/**
 * wots_c_sign: the counter and the 32 chain values for a message digest. Returns false if no
 * counter maps the digest to digits with the required sum (probability below 2^-1450).
 */
bool WotsCSign(const Context& ctx, const Position& leaf, const Structure& structure, const MessageDigest& digest, uint8_t* sig)
{
    std::optional<Digits> digits;
    uint32_t counter{0};
    for (; counter <= 0xffff; ++counter) {
        if ((digits = MapDigest(ctx, leaf, digest, static_cast<uint16_t>(counter)))) break;
    }
    if (!digits) return false;
    WriteBE16(sig, static_cast<uint16_t>(counter));

    Adrs prf_adrs{WotsCPrfAdrs(leaf, structure)};
    Adrs hash_adrs{leaf.Address(SF_WOTS_C_HASH)};
    for (unsigned i{0}; i < WOTS_C_CHAINS; ++i) {
        uint8_t* value{sig + 2 + i * N};
        prf_adrs.SetChain(i);
        ctx.Prf(prf_adrs, value);
        hash_adrs.SetChain(i);
        Chain(ctx, hash_adrs, value, 0, (*digits)[i]);
    }
    return true;
}

/** wots_c_pubkey_from_sig: the one-time public key a signature belongs to, or nullopt if its counter is not valid. */
std::optional<Node> WotsCPkFromSig(const Context& ctx, const Position& leaf, const uint8_t* sig, const MessageDigest& digest)
{
    const auto digits{MapDigest(ctx, leaf, digest, ReadBE16(sig))};
    if (!digits) return std::nullopt;
    Adrs hash_adrs{leaf.Address(SF_WOTS_C_HASH)};
    uint8_t tmp[WOTS_C_CHAINS_SIZE];
    std::memcpy(tmp, sig + 2, WOTS_C_CHAINS_SIZE);
    for (unsigned i{0}; i < WOTS_C_CHAINS; ++i) {
        hash_adrs.SetChain(i);
        Chain(ctx, hash_adrs, tmp + i * N, (*digits)[i], W - 1 - (*digits)[i]);
    }
    return WotsCCompress(ctx, leaf, tmp);
}

/** H for the stateful tree: the node at `parent` from its two children. */
Node FxmssParent(const Context& ctx, const Position& parent, const Node& left, const Node& right)
{
    return HashPair(ctx, parent.Address(SF_FXMSS_TREE), left.data(), right.data());
}

/**
 * fxmss_node: a node of the stateful tree, without recursion. node is the root, a one-time key, or
 * a sibling of an ancestor of a one-time key.
 */
Node FxmssNode(const Context& ctx, const Structure& structure, const Position& node)
{
    const unsigned leaf_height{FXMSS_HEIGHT - structure.depth};
    assert(node.height >= leaf_height);
    if (structure.balanced) {
        return TreeNode<BALANCED_MAX_SIGNER_DEPTH>(
            node.index, node.height - leaf_height,
            [&](uint64_t index) { return WotsCPkGen(ctx, {.index = index, .height = static_cast<uint8_t>(leaf_height)}, structure); },
            [&](unsigned height, uint64_t index, const Node& left, const Node& right) {
                return FxmssParent(ctx, {.index = index, .height = static_cast<uint8_t>(leaf_height + height)}, left, right);
            });
    }
    // An unbalanced tree has two nodes at each height: index 1 is a one-time key, and index 0 is the
    // root of everything below, which at the bottom is a one-time key too.
    assert(node.index <= 1);
    if (node.index == 1 || node.height == leaf_height) return WotsCPkGen(ctx, node, structure);
    Node ret{WotsCPkGen(ctx, {.index = 0, .height = static_cast<uint8_t>(leaf_height)}, structure)};
    for (unsigned height{leaf_height + 1}; height <= node.height; ++height) {
        const Node right{WotsCPkGen(ctx, {.index = 1, .height = static_cast<uint8_t>(height - 1)}, structure)};
        ret = FxmssParent(ctx, {.index = 0, .height = static_cast<uint8_t>(height)}, ret, right);
    }
    return ret;
}

/** The index of the ancestor of a node `levels` above it. */
constexpr uint64_t Ancestor(uint64_t index, unsigned levels) { return levels < 64 ? index >> levels : 0; }

/** fxmss_sign: a WOTS+C signature and the authentication path of its key. sig has WOTS_C_SIG_SIZE + depth * N bytes. */
bool FxmssSign(const Context& ctx, const Structure& structure, const Position& leaf, const MessageDigest& digest, uint8_t* sig)
{
    if (!WotsCSign(ctx, leaf, structure, digest, sig)) return false;
    for (unsigned level{0}; level < leaf.Depth(); ++level) {
        const Position sibling{.index = Ancestor(leaf.index, level) ^ 1, .height = static_cast<uint8_t>(leaf.height + level)};
        const Node node{FxmssNode(ctx, structure, sibling)};
        std::memcpy(sig + WOTS_C_SIG_SIZE + level * N, node.data(), N);
    }
    return true;
}

/** fxmss_pubkey_from_sig: the root that a signature leads to, or nullopt if its counter is not valid. */
std::optional<Node> FxmssPkFromSig(const Context& ctx, const Position& leaf, const uint8_t* sig, const MessageDigest& digest)
{
    auto node{WotsCPkFromSig(ctx, leaf, sig, digest)};
    if (!node) return std::nullopt;
    const uint8_t* auth{sig + WOTS_C_SIG_SIZE};
    for (unsigned level{0}; level < leaf.Depth(); ++level) {
        const uint64_t ancestor{Ancestor(leaf.index, level)};
        const Position parent{.index = ancestor >> 1, .height = static_cast<uint8_t>(leaf.height + level + 1)};
        Node sibling;
        std::memcpy(sibling.data(), auth + level * N, N);
        node = (ancestor & 1) == 0 ? FxmssParent(ctx, parent, *node, sibling) : FxmssParent(ctx, parent, sibling, *node);
    }
    return node;
}

/**
 * Overwrite the stack below the caller, where the functions it has called kept their variables
 * (see CleanseStackBelowCaller in slhdsa.cpp). Best effort: the size was not measured for this
 * scheme.
 */
SLHDSA_NOINLINE void CleanseStackBelowCaller()
{
    uint8_t stack[16384];
    memory_cleanse(stack, sizeof(stack));
}

/** The two roots of a key pair. */
SLHDSA_NOINLINE void PublicRoots(const uint8_t* sk_seed, const uint8_t* pk_seed, const Structure& structure, Node& sl_root, Node& sf_root)
{
    sl_root = Stateless::PublicRoot(sk_seed, pk_seed);
    const Context ctx{pk_seed, sk_seed};
    sf_root = FxmssNode(ctx, structure, {.index = 0, .height = FXMSS_HEIGHT});
}

/** The parts of a secret key. */
struct SecretKey {
    const uint8_t* sk_seed;
    const uint8_t* sk_prf;
    const uint8_t* pk_seed;
    const uint8_t* sl_root;
    const uint8_t* structure;
    const uint8_t* sf_root;

    explicit SecretKey(std::span<const uint8_t, SECRET_KEY_SIZE> sk)
        : sk_seed{sk.data()}, sk_prf{sk.data() + N}, pk_seed{sk.data() + 2 * N}, sl_root{sk.data() + 3 * N},
          structure{sk.data() + 4 * N}, sf_root{sk.data() + 4 * N + STRUCTURE_SIZE} {}
};

/** A stateless signature: the indicator byte and SLH-DSA on sf_root || msg. */
SLHDSA_NOINLINE std::vector<uint8_t> SignStateless(std::span<const uint8_t> msg, const SecretKey& key, std::span<const uint8_t> ctx, std::span<const uint8_t> addrnd)
{
    std::vector<uint8_t> sig(STATELESS_SIGNATURE_SIZE);
    sig[0] = STATELESS_INDICATOR;
    const BoundPrefix prefix{ctx, key.sf_root};
    Stateless::SignMessage({.prefix = prefix.Span(), .body = msg}, key.sk_seed, key.sk_prf, key.pk_seed, key.sl_root, addrnd,
                           std::span<uint8_t, Stateless::SIGNATURE_SIZE>{sig.data() + 1, Stateless::SIGNATURE_SIZE});
    return sig;
}

/** A stateful signature with the one-time key at `leaf`. Empty if WOTS+C found no counter. */
SLHDSA_NOINLINE std::vector<uint8_t> SignStateful(std::span<const uint8_t> msg, const SecretKey& key, std::span<const uint8_t> ctx, const Structure& structure, const Position& leaf)
{
    const unsigned depth{leaf.Depth()};
    std::vector<uint8_t> sig(StatefulSignatureSize(depth));
    uint8_t* r{sig.data() + 1};
    uint8_t* index{r + N};
    uint8_t* fxmss{index + IndexSize(depth)};

    const BoundPrefix prefix{ctx, key.sl_root};
    const Message bound{.prefix = prefix.Span(), .body = msg};
    sig[0] = leaf.height;
    PrfMsgSf(key.sk_prf, key.pk_seed, leaf, bound, r);
    // The index in as many bytes as an index at this depth can need, most significant first.
    const auto position{leaf.Bytes()};
    std::memcpy(index, position.data() + LEAF_POSITION_SIZE - IndexSize(depth), IndexSize(depth));

    const MessageDigest digest{HMsgSf(r, key.pk_seed, key.sf_root, leaf, bound)};
    const Context hash_ctx{key.pk_seed, key.sk_seed};
    if (!FxmssSign(hash_ctx, structure, leaf, digest, fxmss)) return {};
    return sig;
}

} // namespace

bool Verify(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk, std::span<const uint8_t> ctx)
{
    if (pk.size() != PUBLIC_KEY_SIZE || ctx.size() > MAX_CONTEXT_SIZE || sig.empty()) return false;
    const uint8_t* pk_seed{pk.data()};
    const uint8_t* sl_root{pk.data() + N};
    const uint8_t* sf_root{pk.data() + 2 * N};

    const uint8_t indicator{sig[0]};
    if (sig.size() != SignatureSizeFor(indicator)) return false;

    if (indicator == STATELESS_INDICATOR) {
        const BoundPrefix prefix{ctx, sf_root};
        return Stateless::VerifyMessage({.prefix = prefix.Span(), .body = msg}, sig.subspan(1), pk_seed, sl_root);
    }

    Position leaf{.index = 0, .height = indicator};
    const unsigned depth{leaf.Depth()};
    const uint8_t* r{sig.data() + 1};
    const uint8_t* index{r + N};
    const uint8_t* fxmss{index + IndexSize(depth)};
    for (size_t i{0}; i < IndexSize(depth); ++i) leaf.index = (leaf.index << 8) | index[i];
    // A tree has 2^depth positions at this depth. From depth 64 on every index that fits is one.
    if (depth < 64 && (leaf.index >> depth) != 0) return false;

    const BoundPrefix prefix{ctx, sl_root};
    const MessageDigest digest{HMsgSf(r, pk_seed, sf_root, leaf, {.prefix = prefix.Span(), .body = msg})};
    const Context hash_ctx{pk_seed};
    const auto root{FxmssPkFromSig(hash_ctx, leaf, fxmss, digest)};
    return root && std::memcmp(root->data(), sf_root, N) == 0;
}

bool KeyGen(std::span<const uint8_t, SEED_SIZE> seed, std::span<const uint8_t, STRUCTURE_SIZE> structure_bytes,
            std::span<uint8_t, SECRET_KEY_SIZE> sk, std::span<uint8_t, PUBLIC_KEY_SIZE> pk)
{
    const auto structure{ParseStructure(structure_bytes.data())};
    if (!structure || !CanBuild(*structure)) return false;
    const uint8_t* sk_seed{seed.data()};
    const uint8_t* pk_seed{seed.data() + 2 * N};

    Node sl_root, sf_root;
    PublicRoots(sk_seed, pk_seed, *structure, sl_root, sf_root);
    CleanseStackBelowCaller();

    // The seed and the keys may be the same memory: finish reading before writing.
    std::array<uint8_t, SECRET_KEY_SIZE> secret;
    std::copy(seed.begin(), seed.end(), secret.begin());
    std::copy(sl_root.begin(), sl_root.end(), secret.begin() + 3 * N);
    std::copy(structure_bytes.begin(), structure_bytes.end(), secret.begin() + 4 * N);
    std::copy(sf_root.begin(), sf_root.end(), secret.begin() + 4 * N + STRUCTURE_SIZE);

    std::copy(pk_seed, pk_seed + N, pk.begin());
    std::copy(sl_root.begin(), sl_root.end(), pk.begin() + N);
    std::copy(sf_root.begin(), sf_root.end(), pk.begin() + 2 * N);
    std::copy(secret.begin(), secret.end(), sk.begin());
    memory_cleanse(secret.data(), secret.size());
    return true;
}

bool SignWithCounter(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx,
                     std::optional<uint64_t> counter, std::span<const uint8_t> addrnd, std::vector<uint8_t>& sig)
{
    if (ctx.size() > MAX_CONTEXT_SIZE || (!addrnd.empty() && addrnd.size() != N)) return false;
    const SecretKey key{sk};
    const auto structure{ParseStructure(key.structure)};
    if (!structure) return false;

    // The signature is built in its own buffer, so that sig may hold the message or the key.
    std::vector<uint8_t> out;
    if (const auto leaf{SelectLeaf(*structure, counter)}) {
        if (!CanBuild(*structure)) return false;
        out = SignStateful(msg, key, ctx, *structure, *leaf);
    } else {
        out = SignStateless(msg, key, ctx, addrnd);
    }
    CleanseStackBelowCaller();
    if (out.empty()) return false;
    sig = std::move(out);
    return true;
}

bool Sign(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx, SignerState& state,
          std::span<const uint8_t> addrnd, std::vector<uint8_t>& sig)
{
    if (ctx.size() > MAX_CONTEXT_SIZE || (!addrnd.empty() && addrnd.size() != N)) return false;
    const auto structure{ParseStructure(SecretKey{sk}.structure)};
    if (!structure) return false;

    const std::optional<uint64_t> counter{state.m_counter};
    if (SelectLeaf(*structure, counter)) {
        if (!CanBuild(*structure)) return false;
        // Use up the one-time key before anything is computed with it. After the last one the
        // state is lost for good.
        state.m_counter = SelectLeaf(*structure, *counter + 1) ? std::optional<uint64_t>{*counter + 1} : std::nullopt;
    } else {
        state.m_counter = std::nullopt;
    }
    return SignWithCounter(msg, sk, ctx, counter, addrnd, sig);
}

} // namespace shrincs
