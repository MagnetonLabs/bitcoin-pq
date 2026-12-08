// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SHRINCS_H
#define BITCOIN_CRYPTO_SHRINCS_H

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

/**
 * SHRINCS, a hash-based signature scheme with two ways to sign under one public key: a stateful
 * one with small signatures (WOTS+C one-time keys in a Merkle tree, "FXMSS") and a stateless one
 * (SLH-DSA with the parameters n=16, h=45, d=5, h'=9, a=13, k=10, lg_w=4).
 *
 * This is the draft BIP "SHRINCS: A Compact Hash-Based Signature Scheme" as it stood on
 * 2026-12-05 (https://github.com/SHRINCS/shrincs-bip, commit 0dc3bf3). The functions are named
 * after the algorithms of that document. The draft is not final: a later revision can change every
 * byte of a signature.
 */
namespace shrincs {

/** Size in bytes of every hash value in the scheme. */
inline constexpr size_t N{16};
/** Size of the seed a key pair is generated from: sk_seed || sk_prf || pk_seed. */
inline constexpr size_t SEED_SIZE{3 * N};
/** Size of a public key: pk_seed || sl_root || sf_root. */
inline constexpr size_t PUBLIC_KEY_SIZE{3 * N};
/** Size of the description of the stateful tree: a shape byte and a depth byte. */
inline constexpr size_t STRUCTURE_SIZE{2};
/** Size of a secret key: sk_seed || sk_prf || pk_seed || sl_root || structure || sf_root. */
inline constexpr size_t SECRET_KEY_SIZE{4 * N + STRUCTURE_SIZE + N};
/** Largest context string accepted by Sign and Verify. */
inline constexpr size_t MAX_CONTEXT_SIZE{255};

/** Height of the root of the stateful tree, and the largest depth of a one-time key in it. */
inline constexpr unsigned FXMSS_HEIGHT{255};
/** First byte of a stateless signature. Any other first byte is the height of a one-time key. */
inline constexpr uint8_t STATELESS_INDICATOR{FXMSS_HEIGHT};
/** Number of WOTS+C chains, each of 4 bits. */
inline constexpr unsigned WOTS_C_CHAINS{32};
/** The sum that the 32 digits a WOTS+C signature signs must have. */
inline constexpr unsigned WOTS_C_CONSTANT_SUM{240};

/** Shapes of the stateful tree that the signer can build. Verification does not depend on them. */
inline constexpr uint8_t SHAPE_UNBALANCED{0};
inline constexpr uint8_t SHAPE_BALANCED{1};
/** Largest depth of a balanced tree in the draft. */
inline constexpr unsigned BALANCED_MAX_DEPTH{64};
/**
 * Largest depth of a balanced tree that this signer builds. Key generation and every stateful
 * signature compute 2^depth one-time keys.
 */
inline constexpr unsigned BALANCED_MAX_SIGNER_DEPTH{20};
/** The tree the draft recommends for most uses: unbalanced, of depth 255, for 256 signatures. */
inline constexpr std::array<uint8_t, STRUCTURE_SIZE> DEFAULT_STRUCTURE{SHAPE_UNBALANCED, FXMSS_HEIGHT};

/** Size of a stateless signature: the indicator byte and an SLH-DSA signature. */
inline constexpr size_t STATELESS_SIGNATURE_SIZE{1 + 5776};

/**
 * Size of a stateful signature made with a one-time key at the given depth (1 to 255): the height
 * of the key (1 byte), the randomizer (16), the index of the key (1 to 8), the WOTS+C counter (2),
 * 32 chain values and one node of the authentication path for each level.
 */
constexpr size_t StatefulSignatureSize(unsigned depth)
{
    return 1 + N + (std::min(depth, 64U) + 7) / 8 + 2 + WOTS_C_CHAINS * N + depth * N;
}
inline constexpr size_t STATEFUL_SIGNATURE_SIZE_MIN{StatefulSignatureSize(1)};
inline constexpr size_t STATEFUL_SIGNATURE_SIZE_MAX{StatefulSignatureSize(FXMSS_HEIGHT)};
inline constexpr size_t MAX_SIGNATURE_SIZE{STATELESS_SIGNATURE_SIZE};
static_assert(STATEFUL_SIGNATURE_SIZE_MIN == 548 && STATEFUL_SIGNATURE_SIZE_MAX == 4619 && STATEFUL_SIGNATURE_SIZE_MAX < STATELESS_SIGNATURE_SIZE);

/** The size that a signature with this first byte must have. */
constexpr size_t SignatureSizeFor(uint8_t indicator)
{
    return indicator == STATELESS_INDICATOR ? STATELESS_SIGNATURE_SIZE : StatefulSignatureSize(FXMSS_HEIGHT - indicator);
}

/**
 * Whether a signature can have this size: the 255 sizes of stateful signatures (548 to 4619) and
 * the size of a stateless one (5777).
 */
constexpr bool IsSignatureSize(size_t size)
{
    if (size == STATELESS_SIGNATURE_SIZE) return true;
    if (size < STATEFUL_SIGNATURE_SIZE_MIN || size > STATEFUL_SIGNATURE_SIZE_MAX) return false;
    // The part that depends on the depth is the index (1 to 8 bytes) and 16 bytes for each level.
    const unsigned depth{static_cast<unsigned>((size - (1 + N + 2 + WOTS_C_CHAINS * N)) / N)};
    return depth >= 1 && depth <= FXMSS_HEIGHT && StatefulSignatureSize(depth) == size;
}

/**
 * shrincs_verify: verify a stateful or a stateless signature.
 *
 * Returns false unless pk has PUBLIC_KEY_SIZE bytes, ctx has at most MAX_CONTEXT_SIZE bytes and sig
 * has exactly SignatureSizeFor(sig[0]) bytes.
 */
[[nodiscard]] bool Verify(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk, std::span<const uint8_t> ctx = {});

/**
 * shrincs_keygen: derive a key pair from a seed and the structure of the stateful tree.
 *
 * Returns false, without writing, if the shape is unknown or a balanced tree is deeper than
 * BALANCED_MAX_SIGNER_DEPTH.
 */
[[nodiscard]] bool KeyGen(std::span<const uint8_t, SEED_SIZE> seed, std::span<const uint8_t, STRUCTURE_SIZE> structure,
                          std::span<uint8_t, SECRET_KEY_SIZE> sk, std::span<uint8_t, PUBLIC_KEY_SIZE> pk);

/**
 * The state of the stateful path of one key pair on one signer.
 *
 * Every one-time key may sign once. Two signatures made with the same one-time key let anybody
 * who sees both forge further ones. The counter says how many one-time keys this signer has used;
 * it must be kept where it cannot be rolled back, and it is not part of a backup. A signer that
 * did not generate the key pair itself, or that cannot be sure its counter is current (a backup
 * was restored, the storage failed), has lost the state and signs through the stateless path only.
 *
 * The object can be neither copied nor moved: a copy, or a moved-from object that still holds the
 * counter, would be a second counter for the same key. The factories make it in place.
 */
class SignerState
{
    //! Number of stateful signatures made, or nullopt if the stateful path must not be used.
    std::optional<uint64_t> m_counter;
    explicit SignerState(std::optional<uint64_t> counter) : m_counter{counter} {}

public:
    /** The state of a key pair that this signer has just generated. */
    static SignerState Fresh() { return SignerState{0}; }
    /** The state after a restore from a backup, and whenever the counter is not known for sure. */
    static SignerState Lost() { return SignerState{std::nullopt}; }
    /** A counter read back from the storage this signer keeps it in. */
    static SignerState FromStorage(uint64_t counter) { return SignerState{counter}; }

    SignerState(const SignerState&) = delete;
    SignerState& operator=(const SignerState&) = delete;
    SignerState(SignerState&&) = delete;
    SignerState& operator=(SignerState&&) = delete;

    /** The counter to store, or nullopt if only the stateless path is left. */
    std::optional<uint64_t> Counter() const { return m_counter; }
    bool IsLost() const { return !m_counter; }

    friend bool Sign(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx, SignerState& state,
                     std::span<const uint8_t> addrnd, std::vector<uint8_t>& sig);
};

/**
 * Sign with the stateful path if the state allows it, and with the stateless path otherwise.
 *
 * The state is advanced before the signature is computed. The caller must store the new state
 * durably before it lets the signature out of its hands. After the last one-time key, and when
 * the state is lost, the signature is a stateless one.
 *
 * addrnd is used by the stateless path only: empty selects the deterministic variant, N bytes of
 * fresh randomness the hedged one. Returns false, leaving sig and the state as they were, if ctx
 * is longer than MAX_CONTEXT_SIZE, addrnd has another size, or the tree structure in sk is one
 * this signer does not build.
 */
[[nodiscard]] bool Sign(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx, SignerState& state,
                        std::span<const uint8_t> addrnd, std::vector<uint8_t>& sig);

/**
 * shrincs_sign: sign with the one-time key that the counter selects, or with the stateless path
 * if there is no counter or it is past the last one-time key.
 *
 * This function does nothing against the reuse of a counter. It is exposed for known-answer
 * tests; signers use Sign.
 */
[[nodiscard]] bool SignWithCounter(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx,
                                   std::optional<uint64_t> counter, std::span<const uint8_t> addrnd, std::vector<uint8_t>& sig);

} // namespace shrincs

#endif // BITCOIN_CRYPTO_SHRINCS_H
