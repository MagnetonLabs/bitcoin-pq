// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/fndsa_sign.h>

#include <crypto/falcon/inner.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>

#include <cassert>
#include <cstring>

namespace fndsa {
namespace {
constexpr unsigned LOGN{9};
static_assert(N == size_t{1} << LOGN);

/** Work area of KeyGen, as crypto_sign_keypair of the reference lays it out. It holds secrets, so
 *  it lives in locked memory that is cleansed when it is freed. */
struct KeyGenWork {
    union {
        uint8_t b[FALCON_KEYGEN_TEMP_9];
        uint64_t dummy_u64;
        fpr dummy_fpr;
    } tmp;
    int8_t f[N], g[N], F[N];
    uint16_t h[N];
    inner_shake256_context rng;
};

/** Work area of Sign, as crypto_sign of the reference lays it out (72 * 512 bytes of temporaries
 *  for sign_dyn), but with the hashed point and the signature kept apart so that a repeated
 *  sampling need not hash again. In locked memory, cleansed when freed. */
struct SignWork {
    union {
        uint8_t b[72 * N];
        uint64_t dummy_u64;
        fpr dummy_fpr;
    } tmp;
    int8_t f[N], g[N], F[N], G[N];
    uint16_t hm[N];
    int16_t sv[N];
    inner_shake256_context sc;
};

/** Decode the reference encoding of a secret key into f, g and F. */
bool DecodeSecretKey(std::span<const unsigned char, SECRET_KEY_SIZE> sk, int8_t* f, int8_t* g, int8_t* F)
{
    if (sk[0] != SECRET_KEY_HEADER) return false;
    size_t u{1};
    for (int8_t* poly : {f, g, F}) {
        const unsigned bits{poly == F ? Zf(max_FG_bits)[LOGN] : Zf(max_fg_bits)[LOGN]};
        const size_t v{Zf(trim_i8_decode)(poly, LOGN, bits, sk.data() + u, sk.size() - u)};
        if (v == 0) return false;
        u += v;
    }
    return u == sk.size();
}
} // namespace

void KeyGen(std::span<const unsigned char, KEYGEN_SEED_SIZE> seed, std::span<unsigned char, SECRET_KEY_SIZE> sk, std::span<unsigned char, PUBLIC_KEY_SIZE> pk)
{
    const auto w{make_secure_unique<KeyGenWork>()};
    inner_shake256_init(&w->rng);
    inner_shake256_inject(&w->rng, seed.data(), seed.size());
    inner_shake256_flip(&w->rng);
    Zf(keygen)(&w->rng, w->f, w->g, w->F, nullptr, w->h, LOGN, w->tmp.b);

    sk[0] = SECRET_KEY_HEADER;
    size_t u{1};
    for (const int8_t* poly : {w->f, w->g, w->F}) {
        const unsigned bits{poly == w->F ? Zf(max_FG_bits)[LOGN] : Zf(max_fg_bits)[LOGN]};
        const size_t v{Zf(trim_i8_encode)(sk.data() + u, sk.size() - u, poly, LOGN, bits)};
        assert(v != 0);
        u += v;
    }
    assert(u == sk.size());
    pk[0] = PUBLIC_KEY_HEADER;
    const size_t v{Zf(modq_encode)(pk.data() + 1, pk.size() - 1, w->h, LOGN)};
    assert(v == pk.size() - 1);
    memory_cleanse(&w->rng, sizeof(w->rng));
}

bool Sign(std::span<const unsigned char, SECRET_KEY_SIZE> sk, std::span<const unsigned char> msg,
          std::span<const unsigned char, NONCE_SIZE> nonce, std::span<const unsigned char, SIGN_SEED_SIZE> seed,
          std::span<unsigned char, SIGNATURE_SIZE> sig)
{
    return detail::SignPadded(sk, msg, nonce, seed, sig, COMPRESSED_SIZE, nullptr);
}

bool PublicKeyFromSecretKey(std::span<const unsigned char, SECRET_KEY_SIZE> sk, std::span<unsigned char, PUBLIC_KEY_SIZE> pk)
{
    const auto w{make_secure_unique<KeyGenWork>()};
    if (!DecodeSecretKey(sk, w->f, w->g, w->F)) return false;
    if (!Zf(compute_public)(w->h, w->f, w->g, LOGN, w->tmp.b)) return false;
    pk[0] = PUBLIC_KEY_HEADER;
    const size_t v{Zf(modq_encode)(pk.data() + 1, pk.size() - 1, w->h, LOGN)};
    assert(v == pk.size() - 1);
    return true;
}

namespace detail {
bool SignPadded(std::span<const unsigned char, SECRET_KEY_SIZE> sk, std::span<const unsigned char> msg,
                std::span<const unsigned char, NONCE_SIZE> nonce, std::span<const unsigned char, SIGN_SEED_SIZE> seed,
                std::span<unsigned char, SIGNATURE_SIZE> sig, size_t max_compressed, unsigned* attempts)
{
    assert(max_compressed <= COMPRESSED_SIZE);
    const auto w{make_secure_unique<SignWork>()};
    if (!DecodeSecretKey(sk, w->f, w->g, w->F)) return false;
    if (!Zf(complete_private)(w->G, w->f, w->g, w->F, LOGN, w->tmp.b)) return false;

    // The point: HashToPoint(nonce || msg).
    inner_shake256_init(&w->sc);
    inner_shake256_inject(&w->sc, nonce.data(), nonce.size());
    inner_shake256_inject(&w->sc, msg.data(), msg.size());
    inner_shake256_flip(&w->sc);
    Zf(hash_to_point_vartime)(&w->sc, w->hm, LOGN);

    // The sampler's randomness: SHAKE256(seed). Each sampling round takes the next 56 bytes.
    inner_shake256_init(&w->sc);
    inner_shake256_inject(&w->sc, seed.data(), seed.size());
    inner_shake256_flip(&w->sc);

    unsigned rounds{0};
    unsigned char* const compressed{sig.data() + 1 + NONCE_SIZE};
    size_t len;
    do {
        ++rounds;
        Zf(sign_dyn)(w->sv, &w->sc, w->f, w->g, w->F, w->G, w->hm, LOGN, w->tmp.b);
        len = Zf(comp_encode)(compressed, max_compressed, w->sv, LOGN);
    } while (len == 0);
    std::memset(compressed + len, 0, COMPRESSED_SIZE - len);
    sig[0] = SIGNATURE_HEADER;
    std::memcpy(sig.data() + 1, nonce.data(), NONCE_SIZE);
    memory_cleanse(&w->sc, sizeof(w->sc));
    if (attempts) *attempts = rounds;
    return true;
}
} // namespace detail

} // namespace fndsa
