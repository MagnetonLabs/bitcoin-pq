// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/slhdsa.h>

#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <crypto/sha256.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <functional>

namespace slhdsa {
namespace {

// Parameters of SLH-DSA-SHA2-128s (FIPS 205, Table 2).
constexpr unsigned H{63};                    //!< Total height of the hypertree
constexpr unsigned D{7};                     //!< Number of XMSS layers
constexpr unsigned HP{H / D};                //!< Height of one XMSS tree (h')
constexpr unsigned A{12};                    //!< Height of one FORS tree
constexpr unsigned K{14};                    //!< Number of FORS trees
constexpr unsigned W{16};                    //!< Winternitz parameter (lg_w = 4)
constexpr unsigned WOTS_LEN1{2 * N};         //!< Base-w digits of a message
constexpr unsigned WOTS_LEN2{3};             //!< Base-w digits of the checksum
constexpr unsigned WOTS_LEN{WOTS_LEN1 + WOTS_LEN2};
constexpr size_t M{30};                      //!< Size of the message digest

constexpr size_t MD_SIZE{(K * A + 7) / 8};            //!< Part of the digest that selects FORS leaves
constexpr size_t IDX_TREE_SIZE{(H - HP + 7) / 8};     //!< Part of the digest that selects the XMSS tree
constexpr size_t IDX_LEAF_SIZE{(HP + 7) / 8};         //!< Part of the digest that selects the XMSS leaf
static_assert(MD_SIZE + IDX_TREE_SIZE + IDX_LEAF_SIZE == M);

constexpr size_t WOTS_SIG_SIZE{WOTS_LEN * N};
constexpr size_t XMSS_SIG_SIZE{WOTS_SIG_SIZE + HP * N};
constexpr size_t FORS_SIG_SIZE{K * (1 + A) * N};
constexpr size_t HT_SIG_SIZE{D * XMSS_SIG_SIZE};
static_assert(N + FORS_SIG_SIZE + HT_SIG_SIZE == SIGNATURE_SIZE);

using Node = std::array<uint8_t, N>;

/** Address types (FIPS 205, Table 1). */
enum AdrsType : uint8_t {
    WOTS_HASH = 0,
    WOTS_PK = 1,
    TREE = 2,
    FORS_TREE = 3,
    FORS_ROOTS = 4,
    WOTS_PRF = 5,
    FORS_PRF = 6,
};

/**
 * The compressed 22-byte address used by the SHA2 parameter sets (FIPS 205, Section 11.2):
 * layer (1 byte), tree (8 bytes), type (1 byte), and three 4-byte words that depend on the type.
 */
struct Adrs {
    static constexpr size_t SIZE{22};
    uint8_t bytes[SIZE]{};

    void SetLayer(uint32_t layer) { bytes[0] = static_cast<uint8_t>(layer); }
    void SetTree(uint64_t tree) { WriteBE64(bytes + 1, tree); }
    void SetTypeAndClear(AdrsType type)
    {
        bytes[9] = type;
        std::memset(bytes + 10, 0, 12);
    }
    void SetKeyPair(uint32_t keypair) { WriteBE32(bytes + 10, keypair); }
    uint32_t GetKeyPair() const { return ReadBE32(bytes + 10); }
    //! The chain address of a WOTS+ address and the tree height of a tree address share a word.
    void SetChain(uint32_t chain) { WriteBE32(bytes + 14, chain); }
    void SetTreeHeight(uint32_t height) { WriteBE32(bytes + 14, height); }
    //! The hash address of a WOTS+ address and the tree index of a tree address share a word.
    void SetHash(uint32_t hash) { WriteBE32(bytes + 18, hash); }
    void SetTreeIndex(uint32_t index) { WriteBE32(bytes + 18, index); }
};

/** The public seed, absorbed into a SHA-256 state, and the secret seed if there is one. */
struct Context {
    //! SHA-256 state after PK.seed || toByte(0, 64 - n): one full block shared by F, H, T_l and PRF.
    CSHA256 seeded;
    //! SK.seed, or nullptr when verifying.
    const uint8_t* sk_seed{nullptr};

    explicit Context(const uint8_t* pk_seed, const uint8_t* sk_seed_in = nullptr) : sk_seed{sk_seed_in}
    {
        static constexpr uint8_t PADDING[64 - N]{};
        seeded.Write(pk_seed, N).Write(PADDING, sizeof(PADDING));
    }

    /**
     * F, H and T_l (FIPS 205, Section 11.2.1): Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || in)).
     * out may alias in.
     */
    void Hash(const Adrs& adrs, std::span<const uint8_t> in, uint8_t* out) const
    {
        uint8_t full[CSHA256::OUTPUT_SIZE];
        CSHA256 hasher{seeded};
        hasher.Write(adrs.bytes, Adrs::SIZE).Write(in.data(), in.size()).Finalize(full);
        std::memcpy(out, full, N);
        // When signing or generating a key, the input or the output can be a secret: SK.seed
        // in PRF, a FORS secret value, or a value of a WOTS+ chain below the one a signature
        // reveals. The hasher keeps the input in its buffer. Verification has no secrets.
        if (sk_seed != nullptr) {
            memory_cleanse(&hasher, sizeof(hasher));
            memory_cleanse(full, sizeof(full));
        }
    }

    /** PRF (FIPS 205, Section 11.2.1): the same function, applied to SK.seed. */
    void Prf(const Adrs& adrs, uint8_t* out) const
    {
        assert(sk_seed != nullptr);
        Hash(adrs, {sk_seed, N}, out);
    }
};

/** A message as it is hashed: an optional domain separation prefix followed by the message itself. */
struct Message {
    std::span<const uint8_t> prefix;
    std::span<const uint8_t> body;
};

/** PRF_msg (FIPS 205, Section 11.2.1): Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M)). */
void PrfMsg(const uint8_t* sk_prf, const uint8_t* opt_rand, const Message& msg, uint8_t* out)
{
    uint8_t full[CHMAC_SHA256::OUTPUT_SIZE];
    CHMAC_SHA256 hasher{sk_prf, N};
    hasher.Write(opt_rand, N).Write(msg.prefix.data(), msg.prefix.size()).Write(msg.body.data(), msg.body.size()).Finalize(full);
    std::memcpy(out, full, N);
    // The state of the hasher is derived from SK.prf.
    memory_cleanse(&hasher, sizeof(hasher));
    memory_cleanse(full, sizeof(full));
}

/** The values a message digest selects (FIPS 205, Algorithm 19, lines 6 to 10). */
struct Digest {
    uint8_t md[MD_SIZE];
    uint64_t idx_tree;
    uint32_t idx_leaf;
};

/**
 * H_msg (FIPS 205, Section 11.2.1): MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m),
 * split into its three parts. m is at most one SHA-256 output, so MGF1 is a single hash with counter 0.
 */
Digest HMsg(const uint8_t* r, const uint8_t* pk_seed, const uint8_t* pk_root, const Message& msg)
{
    static_assert(M <= CSHA256::OUTPUT_SIZE);
    static constexpr uint8_t MGF1_COUNTER[4]{};
    uint8_t inner[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(r, N).Write(pk_seed, N).Write(pk_root, N).Write(msg.prefix.data(), msg.prefix.size()).Write(msg.body.data(), msg.body.size()).Finalize(inner);
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(r, N).Write(pk_seed, N).Write(inner, sizeof(inner)).Write(MGF1_COUNTER, sizeof(MGF1_COUNTER)).Finalize(digest);

    Digest ret;
    std::memcpy(ret.md, digest, MD_SIZE);
    static_assert(IDX_TREE_SIZE == 7 && IDX_LEAF_SIZE == 2);
    uint64_t idx_tree{0};
    for (size_t i{0}; i < IDX_TREE_SIZE; ++i) idx_tree = (idx_tree << 8) | digest[MD_SIZE + i];
    ret.idx_tree = idx_tree & ((uint64_t{1} << (H - HP)) - 1);
    ret.idx_leaf = ReadBE16(digest + MD_SIZE + IDX_TREE_SIZE) & ((uint32_t{1} << HP) - 1);
    return ret;
}

/** base_2b (FIPS 205, Algorithm 4) for b = a: the FORS leaf index in each of the k trees. */
std::array<uint32_t, K> ForsIndices(const uint8_t* md)
{
    std::array<uint32_t, K> indices;
    size_t in{0};
    unsigned bits{0};
    uint32_t total{0};
    for (unsigned out{0}; out < K; ++out) {
        while (bits < A) {
            total = (total << 8) | md[in++];
            bits += 8;
        }
        bits -= A;
        indices[out] = (total >> bits) & ((uint32_t{1} << A) - 1);
    }
    assert(in <= MD_SIZE);
    return indices;
}

/**
 * The base-w digits a WOTS+ signature signs: those of the message followed by those of the
 * checksum (FIPS 205, Algorithm 7, lines 1 to 7).
 */
std::array<uint8_t, WOTS_LEN> WotsDigits(const uint8_t* msg)
{
    static_assert(W == 16 && WOTS_LEN2 == 3);
    std::array<uint8_t, WOTS_LEN> digits;
    unsigned csum{0};
    for (unsigned i{0}; i < N; ++i) {
        digits[2 * i] = msg[i] >> 4;
        digits[2 * i + 1] = msg[i] & 15;
    }
    for (unsigned i{0}; i < WOTS_LEN1; ++i) csum += W - 1 - digits[i];
    // The checksum is below 2^12. Shifted left by 4 bits and written as 2 bytes, its base-w digits
    // are its three nibbles, most significant first.
    digits[WOTS_LEN1] = (csum >> 8) & 15;
    digits[WOTS_LEN1 + 1] = (csum >> 4) & 15;
    digits[WOTS_LEN1 + 2] = csum & 15;
    return digits;
}

/** chain (FIPS 205, Algorithm 5): apply F `steps` times, in place, starting at position `start`. */
void Chain(const Context& ctx, Adrs& adrs, uint8_t* x, unsigned start, unsigned steps)
{
    for (unsigned j{start}; j < start + steps; ++j) {
        adrs.SetHash(j);
        ctx.Hash(adrs, {x, N}, x);
    }
}

/** Compress the ends of the WOTS+ chains into the WOTS+ public key. adrs is the WOTS+ hash address. */
Node WotsCompress(const Context& ctx, const Adrs& adrs, const uint8_t* chain_ends)
{
    Adrs pk_adrs{adrs};
    pk_adrs.SetTypeAndClear(WOTS_PK);
    pk_adrs.SetKeyPair(adrs.GetKeyPair());
    Node pk;
    ctx.Hash(pk_adrs, {chain_ends, WOTS_SIG_SIZE}, pk.data());
    return pk;
}

/** wots_pkFromSig (FIPS 205, Algorithm 8). adrs has type WOTS_HASH and its key pair address set. */
Node WotsPkFromSig(const Context& ctx, Adrs& adrs, const uint8_t* sig, const uint8_t* msg)
{
    const auto digits{WotsDigits(msg)};
    uint8_t tmp[WOTS_SIG_SIZE];
    std::memcpy(tmp, sig, WOTS_SIG_SIZE);
    for (unsigned i{0}; i < WOTS_LEN; ++i) {
        adrs.SetChain(i);
        Chain(ctx, adrs, tmp + i * N, digits[i], W - 1 - digits[i]);
    }
    return WotsCompress(ctx, adrs, tmp);
}

/** The secret value at the start of WOTS+ chain i. adrs has type WOTS_HASH and its key pair address set. */
void WotsChainStart(const Context& ctx, const Adrs& adrs, unsigned i, uint8_t* out)
{
    Adrs sk_adrs{adrs};
    sk_adrs.SetTypeAndClear(WOTS_PRF);
    sk_adrs.SetKeyPair(adrs.GetKeyPair());
    sk_adrs.SetChain(i);
    ctx.Prf(sk_adrs, out);
}

/** wots_pkGen (FIPS 205, Algorithm 6). adrs has type WOTS_HASH and its key pair address set. */
Node WotsPkGen(const Context& ctx, Adrs& adrs)
{
    uint8_t tmp[WOTS_SIG_SIZE];
    for (unsigned i{0}; i < WOTS_LEN; ++i) {
        WotsChainStart(ctx, adrs, i, tmp + i * N);
        adrs.SetChain(i);
        Chain(ctx, adrs, tmp + i * N, 0, W - 1);
    }
    return WotsCompress(ctx, adrs, tmp);
}

/** wots_sign (FIPS 205, Algorithm 7). adrs has type WOTS_HASH and its key pair address set. */
void WotsSign(const Context& ctx, Adrs& adrs, const uint8_t* msg, uint8_t* sig)
{
    const auto digits{WotsDigits(msg)};
    for (unsigned i{0}; i < WOTS_LEN; ++i) {
        WotsChainStart(ctx, adrs, i, sig + i * N);
        adrs.SetChain(i);
        Chain(ctx, adrs, sig + i * N, 0, digits[i]);
    }
}

/**
 * Compute the node at height z and index i of a binary hash tree (xmss_node and fors_node,
 * FIPS 205, Algorithms 9 and 15), without recursion.
 *
 * leaf(index) returns the node at height 0. combine(height, index, left, right) returns the
 * parent, which is at that height and index, of two nodes.
 */
template <typename Leaf, typename Combine>
Node TreeNode(uint32_t i, unsigned z, Leaf leaf, Combine combine)
{
    static constexpr unsigned MAX_HEIGHT{std::max(A, HP)};
    assert(z <= MAX_HEIGHT);
    //! pending[height] is a left child at that height which waits for its sibling.
    std::array<Node, MAX_HEIGHT> pending;
    Node node;
    for (uint32_t offset{0}; offset < (uint32_t{1} << z); ++offset) {
        uint32_t index{(i << z) + offset};
        node = leaf(index);
        for (unsigned height{0}; height < z; ++height) {
            if ((index & 1) == 0) {
                pending[height] = node;
                break;
            }
            index >>= 1;
            node = combine(height + 1, index, pending[height], node);
        }
    }
    return node;
}

/** Hash two sibling nodes into their parent. adrs has its type, tree height and tree index set. */
Node HashPair(const Context& ctx, const Adrs& adrs, const uint8_t* left, const uint8_t* right)
{
    uint8_t pair[2 * N];
    std::memcpy(pair, left, N);
    std::memcpy(pair + N, right, N);
    Node parent;
    ctx.Hash(adrs, pair, parent.data());
    return parent;
}

/**
 * Walk from a node at height 0 to the root of its tree using an authentication path
 * (FIPS 205, Algorithm 11, lines 6 to 16, and Algorithm 17, lines 9 to 19).
 *
 * adrs has the type of the tree set. index is the index of the node at height 0.
 */
Node RootFromAuthPath(const Context& ctx, Adrs& adrs, Node node, uint32_t index, const uint8_t* auth, unsigned height)
{
    for (unsigned j{0}; j < height; ++j) {
        adrs.SetTreeHeight(j + 1);
        adrs.SetTreeIndex(index >> (j + 1));
        if (((index >> j) & 1) == 0) {
            node = HashPair(ctx, adrs, node.data(), auth + j * N);
        } else {
            node = HashPair(ctx, adrs, auth + j * N, node.data());
        }
    }
    return node;
}

/** xmss_node (FIPS 205, Algorithm 9). adrs has its layer and tree address set. */
Node XmssNode(const Context& ctx, Adrs& adrs, uint32_t i, unsigned z)
{
    return TreeNode(
        i, z,
        [&](uint32_t index) {
            adrs.SetTypeAndClear(WOTS_HASH);
            adrs.SetKeyPair(index);
            return WotsPkGen(ctx, adrs);
        },
        [&](unsigned height, uint32_t index, const Node& left, const Node& right) {
            adrs.SetTypeAndClear(TREE);
            adrs.SetTreeHeight(height);
            adrs.SetTreeIndex(index);
            return HashPair(ctx, adrs, left.data(), right.data());
        });
}

/** xmss_sign (FIPS 205, Algorithm 10). adrs has its layer and tree address set. */
void XmssSign(const Context& ctx, Adrs& adrs, const uint8_t* msg, uint32_t idx, uint8_t* sig)
{
    for (unsigned j{0}; j < HP; ++j) {
        const Node auth{XmssNode(ctx, adrs, (idx >> j) ^ 1, j)};
        std::memcpy(sig + WOTS_SIG_SIZE + j * N, auth.data(), N);
    }
    adrs.SetTypeAndClear(WOTS_HASH);
    adrs.SetKeyPair(idx);
    WotsSign(ctx, adrs, msg, sig);
}

/** xmss_pkFromSig (FIPS 205, Algorithm 11). adrs has its layer and tree address set. */
Node XmssPkFromSig(const Context& ctx, Adrs& adrs, uint32_t idx, const uint8_t* sig, const uint8_t* msg)
{
    adrs.SetTypeAndClear(WOTS_HASH);
    adrs.SetKeyPair(idx);
    const Node leaf{WotsPkFromSig(ctx, adrs, sig, msg)};
    adrs.SetTypeAndClear(TREE);
    return RootFromAuthPath(ctx, adrs, leaf, idx, sig + WOTS_SIG_SIZE, HP);
}

/** ht_sign (FIPS 205, Algorithm 12). */
void HtSign(const Context& ctx, const Node& msg, uint64_t idx_tree, uint32_t idx_leaf, uint8_t* sig)
{
    Adrs adrs;
    Node root{msg};
    for (unsigned j{0}; j < D; ++j) {
        adrs.SetLayer(j);
        adrs.SetTree(idx_tree);
        uint8_t* sig_xmss{sig + j * XMSS_SIG_SIZE};
        XmssSign(ctx, adrs, root.data(), idx_leaf, sig_xmss);
        if (j + 1 < D) root = XmssPkFromSig(ctx, adrs, idx_leaf, sig_xmss, root.data());
        idx_leaf = idx_tree & ((uint32_t{1} << HP) - 1);
        idx_tree >>= HP;
    }
}

/** ht_verify (FIPS 205, Algorithm 13). */
bool HtVerify(const Context& ctx, const Node& msg, const uint8_t* sig, uint64_t idx_tree, uint32_t idx_leaf, const uint8_t* pk_root)
{
    Adrs adrs;
    Node node{msg};
    for (unsigned j{0}; j < D; ++j) {
        adrs.SetLayer(j);
        adrs.SetTree(idx_tree);
        node = XmssPkFromSig(ctx, adrs, idx_leaf, sig + j * XMSS_SIG_SIZE, node.data());
        idx_leaf = idx_tree & ((uint32_t{1} << HP) - 1);
        idx_tree >>= HP;
    }
    return std::memcmp(node.data(), pk_root, N) == 0;
}

/** fors_skGen (FIPS 205, Algorithm 14). adrs has type FORS_TREE and its key pair address set. */
void ForsSkGen(const Context& ctx, const Adrs& adrs, uint32_t index, uint8_t* out)
{
    Adrs sk_adrs{adrs};
    sk_adrs.SetTypeAndClear(FORS_PRF);
    sk_adrs.SetKeyPair(adrs.GetKeyPair());
    sk_adrs.SetTreeIndex(index);
    ctx.Prf(sk_adrs, out);
}

/** fors_node (FIPS 205, Algorithm 15). adrs has type FORS_TREE and its key pair address set. */
Node ForsNode(const Context& ctx, Adrs& adrs, uint32_t i, unsigned z)
{
    return TreeNode(
        i, z,
        [&](uint32_t index) {
            uint8_t sk[N];
            ForsSkGen(ctx, adrs, index, sk);
            adrs.SetTreeHeight(0);
            adrs.SetTreeIndex(index);
            Node node;
            ctx.Hash(adrs, sk, node.data());
            memory_cleanse(sk, sizeof(sk));
            return node;
        },
        [&](unsigned height, uint32_t index, const Node& left, const Node& right) {
            adrs.SetTreeHeight(height);
            adrs.SetTreeIndex(index);
            return HashPair(ctx, adrs, left.data(), right.data());
        });
}

/** fors_sign (FIPS 205, Algorithm 16). adrs has type FORS_TREE and its key pair address set. */
void ForsSign(const Context& ctx, Adrs& adrs, const uint8_t* md, uint8_t* sig)
{
    const auto indices{ForsIndices(md)};
    for (unsigned i{0}; i < K; ++i) {
        uint8_t* sig_tree{sig + i * (1 + A) * N};
        ForsSkGen(ctx, adrs, (i << A) + indices[i], sig_tree);
        for (unsigned j{0}; j < A; ++j) {
            const uint32_t sibling{(indices[i] >> j) ^ 1};
            const Node auth{ForsNode(ctx, adrs, (i << (A - j)) + sibling, j)};
            std::memcpy(sig_tree + (1 + j) * N, auth.data(), N);
        }
    }
}

/** fors_pkFromSig (FIPS 205, Algorithm 17). adrs has type FORS_TREE and its key pair address set. */
Node ForsPkFromSig(const Context& ctx, Adrs& adrs, const uint8_t* sig, const uint8_t* md)
{
    const auto indices{ForsIndices(md)};
    uint8_t roots[K * N];
    for (unsigned i{0}; i < K; ++i) {
        const uint8_t* sig_tree{sig + i * (1 + A) * N};
        const uint32_t index{(i << A) + indices[i]};
        adrs.SetTreeHeight(0);
        adrs.SetTreeIndex(index);
        Node leaf;
        ctx.Hash(adrs, {sig_tree, N}, leaf.data());
        const Node root{RootFromAuthPath(ctx, adrs, leaf, index, sig_tree + N, A)};
        std::memcpy(roots + i * N, root.data(), N);
    }
    Adrs pk_adrs{adrs};
    pk_adrs.SetTypeAndClear(FORS_ROOTS);
    pk_adrs.SetKeyPair(adrs.GetKeyPair());
    Node pk;
    ctx.Hash(pk_adrs, roots, pk.data());
    return pk;
}

/** The address of the FORS key pair a message digest selects. */
Adrs ForsAdrs(const Digest& digest)
{
    Adrs adrs;
    adrs.SetTree(digest.idx_tree);
    adrs.SetTypeAndClear(FORS_TREE);
    adrs.SetKeyPair(digest.idx_leaf);
    return adrs;
}

/** slh_verify_internal (FIPS 205, Algorithm 20) for a message with an optional prefix. */
bool VerifyMessage(const Message& msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk)
{
    if (sig.size() != SIGNATURE_SIZE || pk.size() != PUBLIC_KEY_SIZE) return false;
    const uint8_t* pk_seed{pk.data()};
    const uint8_t* pk_root{pk.data() + N};
    const uint8_t* r{sig.data()};
    const uint8_t* sig_fors{sig.data() + N};
    const uint8_t* sig_ht{sig_fors + FORS_SIG_SIZE};

    const Context ctx{pk_seed};
    const Digest digest{HMsg(r, pk_seed, pk_root, msg)};
    Adrs adrs{ForsAdrs(digest)};
    const Node pk_fors{ForsPkFromSig(ctx, adrs, sig_fors, digest.md)};
    return HtVerify(ctx, pk_fors, sig_ht, digest.idx_tree, digest.idx_leaf, pk_root);
}

#if defined(_MSC_VER)
#define SLHDSA_NOINLINE __declspec(noinline)
#else
#define SLHDSA_NOINLINE __attribute__((noinline))
#endif

/**
 * Overwrite the stack below the caller, where the functions it has called kept their variables.
 *
 * Signing and key generation hash secret values. Context::Hash cleanses its own copies, but the
 * SHA-256 compression functions keep the message schedule of the block in their stack frame and
 * leave it there. Words of the schedule of a block whose input was SK.seed, or a value of a WOTS+
 * chain below the one a signature reveals, were found on the stack after signing in x86-64 builds.
 *
 * This is best effort. C++ does not say where a function keeps its variables, so nothing but a
 * measurement shows that the buffer here lies where those frames were. For that the function must
 * not be inlined. A scan of the stack after signing and after key generation found none of these
 * values in five builds, all on one Mac: x86-64 with the portable and with the SSE4 compression
 * function (both under Rosetta 2), arm64 with the portable and with the ARM SHA one, and arm64
 * without optimization. No other compiler or platform was measured. With another compiler, an
 * instrumented stack or another calling convention the frames may be somewhere else, and the
 * values then stay.
 */
SLHDSA_NOINLINE void CleanseStackBelowCaller()
{
    //! Signing was measured to use up to 2,872 bytes below its caller in optimized builds
    //! (x86-64 and arm64), and 5,356 bytes in one that is not optimized.
    uint8_t stack[16384];
    memory_cleanse(stack, sizeof(stack));
}

/** Whether two byte ranges have a byte in common. */
bool Overlap(std::span<const uint8_t> a, std::span<const uint8_t> b)
{
    if (a.empty() || b.empty()) return false;
    const std::less<const uint8_t*> before;
    return before(a.data(), b.data() + b.size()) && before(b.data(), a.data() + a.size());
}

/** slh_sign_internal (FIPS 205, Algorithm 19) for a message with an optional prefix. */
SLHDSA_NOINLINE bool SignMessage(const Message& msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> addrnd, std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    if (!addrnd.empty() && addrnd.size() != N) return false;
    // The signature is written while the message and the key are still read.
    if (Overlap(msg.body, sig) || Overlap(sk, sig)) return false;
    const uint8_t* sk_seed{sk.data()};
    const uint8_t* sk_prf{sk.data() + N};
    const uint8_t* pk_seed{sk.data() + 2 * N};
    const uint8_t* pk_root{sk.data() + 3 * N};
    uint8_t* r{sig.data()};
    uint8_t* sig_fors{sig.data() + N};
    uint8_t* sig_ht{sig_fors + FORS_SIG_SIZE};

    // The deterministic variant uses PK.seed in place of fresh randomness.
    PrfMsg(sk_prf, addrnd.empty() ? pk_seed : addrnd.data(), msg, r);

    const Context ctx{pk_seed, sk_seed};
    const Digest digest{HMsg(r, pk_seed, pk_root, msg)};
    Adrs adrs{ForsAdrs(digest)};
    ForsSign(ctx, adrs, digest.md, sig_fors);
    const Node pk_fors{ForsPkFromSig(ctx, adrs, sig_fors, digest.md)};
    HtSign(ctx, pk_fors, digest.idx_tree, digest.idx_leaf, sig_ht);
    return true;
}

/** slh_keygen_internal (FIPS 205, Algorithm 18): PK.root, the root of the top XMSS tree. */
SLHDSA_NOINLINE Node PublicRoot(const uint8_t* sk_seed, const uint8_t* pk_seed)
{
    const Context ctx{pk_seed, sk_seed};
    Adrs adrs;
    adrs.SetLayer(D - 1);
    return XmssNode(ctx, adrs, 0, HP);
}

/** The domain separation prefix of the pure variant: 0 || len(ctx) || ctx (FIPS 205, Algorithm 22, line 8). */
struct PurePrefix {
    std::array<uint8_t, 2 + MAX_CONTEXT_SIZE> bytes;
    size_t size;

    explicit PurePrefix(std::span<const uint8_t> ctx) : size{2 + ctx.size()}
    {
        assert(ctx.size() <= MAX_CONTEXT_SIZE);
        bytes[0] = 0;
        bytes[1] = static_cast<uint8_t>(ctx.size());
        std::copy(ctx.begin(), ctx.end(), bytes.begin() + 2);
    }
    std::span<const uint8_t> Span() const { return {bytes.data(), size}; }
};

} // namespace

bool VerifyInternal(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk)
{
    return VerifyMessage({.prefix = {}, .body = msg}, sig, pk);
}

bool Verify(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk, std::span<const uint8_t> ctx)
{
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const PurePrefix prefix{ctx};
    return VerifyMessage({.prefix = prefix.Span(), .body = msg}, sig, pk);
}

void KeyGenInternal(std::span<const uint8_t, N> sk_seed, std::span<const uint8_t, N> sk_prf, std::span<const uint8_t, N> pk_seed,
                    std::span<uint8_t, SECRET_KEY_SIZE> sk, std::span<uint8_t, PUBLIC_KEY_SIZE> pk)
{
    const Node pk_root{PublicRoot(sk_seed.data(), pk_seed.data())};
    CleanseStackBelowCaller();

    std::copy(pk_seed.begin(), pk_seed.end(), pk.begin());
    std::copy(pk_root.begin(), pk_root.end(), pk.begin() + N);
    std::copy(sk_seed.begin(), sk_seed.end(), sk.begin());
    std::copy(sk_prf.begin(), sk_prf.end(), sk.begin() + N);
    std::copy(pk.begin(), pk.end(), sk.begin() + 2 * N);
}

bool SignInternal(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> addrnd,
                  std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    const bool ret{SignMessage({.prefix = {}, .body = msg}, sk, addrnd, sig)};
    CleanseStackBelowCaller();
    return ret;
}

bool Sign(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx,
          std::span<const uint8_t> addrnd, std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const PurePrefix prefix{ctx};
    const bool ret{SignMessage({.prefix = prefix.Span(), .body = msg}, sk, addrnd, sig)};
    CleanseStackBelowCaller();
    return ret;
}

} // namespace slhdsa
