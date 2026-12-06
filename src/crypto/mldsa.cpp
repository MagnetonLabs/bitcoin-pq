// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/mldsa.h>

#include <crypto/sha3.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>

namespace mldsa {
namespace {

// Parameters of ML-DSA-44 (FIPS 204, Table 1).
constexpr int32_t Q{8380417};          //!< Modulus
constexpr size_t N{256};               //!< Coefficients per polynomial
constexpr unsigned D{13};              //!< Bits dropped from t
constexpr unsigned TAU{39};            //!< Number of +-1 coefficients of c
constexpr size_t CTILDE_SIZE{32};      //!< lambda / 4 bytes, the commitment hash
constexpr int32_t GAMMA1{1 << 17};     //!< Coefficient range of y
constexpr int32_t GAMMA2{(Q - 1) / 88}; //!< Low-order rounding range
constexpr size_t K{4};                 //!< Rows of A
constexpr size_t L{4};                 //!< Columns of A
constexpr int32_t ETA{2};              //!< Private key range
constexpr int32_t BETA{TAU * ETA};     //!< tau * eta
constexpr size_t OMEGA{80};            //!< Maximum number of ones in the hint

constexpr unsigned T1_BITS{23 - D};    //!< bitlen(q - 1) - d
constexpr unsigned ETA_BITS{3};        //!< bitlen(2 * eta)
constexpr unsigned T0_BITS{D};         //!< bitlen(2^(d-1) - 1 + 2^(d-1))
constexpr unsigned Z_BITS{18};         //!< 1 + bitlen(gamma1 - 1)
constexpr unsigned W1_BITS{6};         //!< bitlen((q - 1) / (2 * gamma2) - 1)

constexpr size_t T1_POLY_SIZE{N * T1_BITS / 8};
constexpr size_t ETA_POLY_SIZE{N * ETA_BITS / 8};
constexpr size_t T0_POLY_SIZE{N * T0_BITS / 8};
constexpr size_t Z_POLY_SIZE{N * Z_BITS / 8};
constexpr size_t W1_POLY_SIZE{N * W1_BITS / 8};
static_assert(32 + K * T1_POLY_SIZE == PUBLIC_KEY_SIZE);
static_assert(32 + 32 + 64 + (K + L) * ETA_POLY_SIZE + K * T0_POLY_SIZE == SECRET_KEY_SIZE);
static_assert(CTILDE_SIZE + L * Z_POLY_SIZE + OMEGA + K == SIGNATURE_SIZE);

/** A polynomial of R_q. Coefficients are kept in [0, q). */
using Poly = std::array<int32_t, N>;
using PolyVecL = std::array<Poly, L>;
using PolyVecK = std::array<Poly, K>;

// Arithmetic modulo q on values in [0, q). None of it branches on the values.

int32_t AddQ(int32_t a, int32_t b)
{
    int32_t r{a + b - Q};
    return r + ((r >> 31) & Q);
}

int32_t SubQ(int32_t a, int32_t b)
{
    int32_t r{a - b};
    return r + ((r >> 31) & Q);
}

int32_t MulQ(int32_t a, int32_t b)
{
    return static_cast<int32_t>(static_cast<uint64_t>(a) * static_cast<uint64_t>(b) % Q);
}

/** The representative in [0, q) of an integer in (-q, q). */
int32_t FromSigned(int32_t a) { return a + ((a >> 31) & Q); }

/** a mod+- q: the representative in [-(q-1)/2, (q-1)/2] of a in [0, q). */
int32_t Centered(int32_t a) { return a - ((((Q - 1) / 2) - a) >> 31 & Q); }

/** The bit-reversal of an 8-bit value. */
constexpr unsigned BitRev8(unsigned k)
{
    unsigned r{0};
    for (unsigned i{0}; i < 8; ++i) r |= ((k >> i) & 1) << (7 - i);
    return r;
}

/** zetas[k] = 1753^BitRev8(k) mod q, the powers of the 512th root of unity used by the NTT (FIPS 204, Appendix B). */
constexpr std::array<int32_t, N> ZETAS = [] {
    std::array<int32_t, N> zetas{};
    for (unsigned k{0}; k < N; ++k) {
        uint64_t r{1}, base{1753};
        for (unsigned e{BitRev8(k)}; e; e >>= 1) {
            if (e & 1) r = r * base % Q;
            base = base * base % Q;
        }
        zetas[k] = static_cast<int32_t>(r);
    }
    return zetas;
}();
static_assert(ZETAS[0] == 1 && ZETAS[1] == 4808194);

/** NTT (FIPS 204, Algorithm 41), in place. */
void Ntt(Poly& w)
{
    unsigned m{0};
    for (size_t len{128}; len >= 1; len /= 2) {
        for (size_t start{0}; start < N; start += 2 * len) {
            const int32_t z{ZETAS[++m]};
            for (size_t j{start}; j < start + len; ++j) {
                const int32_t t{MulQ(z, w[j + len])};
                w[j + len] = SubQ(w[j], t);
                w[j] = AddQ(w[j], t);
            }
        }
    }
}

/** NTT^-1 (FIPS 204, Algorithm 42), in place. */
void InvNtt(Poly& w)
{
    unsigned m{N};
    for (size_t len{1}; len < N; len *= 2) {
        for (size_t start{0}; start < N; start += 2 * len) {
            const int32_t z{Q - ZETAS[--m]};
            for (size_t j{start}; j < start + len; ++j) {
                const int32_t t{w[j]};
                w[j] = AddQ(t, w[j + len]);
                w[j + len] = MulQ(z, SubQ(t, w[j + len]));
            }
        }
    }
    constexpr int32_t F{8347681}; // 256^-1 mod q
    for (auto& c : w) c = MulQ(F, c);
}

/** MultiplyNTT (FIPS 204, Algorithm 45). */
Poly MulNtt(const Poly& a, const Poly& b)
{
    Poly r;
    for (size_t i{0}; i < N; ++i) r[i] = MulQ(a[i], b[i]);
    return r;
}

void AddTo(Poly& a, const Poly& b)
{
    for (size_t i{0}; i < N; ++i) a[i] = AddQ(a[i], b[i]);
}

/** Whether ||a||_inf >= bound, with a in [0, q) read as a mod+- q. */
bool NormAtLeast(const Poly& a, int32_t bound)
{
    int32_t any{0};
    for (const int32_t c : a) {
        const int32_t centered{Centered(c)};
        const int32_t abs{centered - ((centered >> 31) & (2 * centered))};
        any |= (bound - 1 - abs) >> 31;
    }
    return any != 0;
}

// Bit packing (FIPS 204, Algorithms 16 to 19): coefficients of BITS bits, least significant bit first.

/** Write the 256 values f(c) of BITS bits each. */
template <unsigned BITS, typename F>
void Pack(uint8_t* out, const Poly& a, F f)
{
    uint64_t acc{0};
    unsigned bits{0};
    for (const int32_t c : a) {
        acc |= static_cast<uint64_t>(f(c)) << bits;
        bits += BITS;
        while (bits >= 8) {
            *out++ = static_cast<uint8_t>(acc);
            acc >>= 8;
            bits -= 8;
        }
    }
}

/** Read 256 values of BITS bits each, and store f(value). */
template <unsigned BITS, typename F>
void Unpack(const uint8_t* in, Poly& a, F f)
{
    uint64_t acc{0};
    unsigned bits{0};
    for (auto& c : a) {
        while (bits < BITS) {
            acc |= static_cast<uint64_t>(*in++) << bits;
            bits += 8;
        }
        c = f(static_cast<int32_t>(acc & ((uint64_t{1} << BITS) - 1)));
        acc >>= BITS;
        bits -= BITS;
    }
}

/** BitPack(w, a, b) of a polynomial with coefficients in [-a, b]: each coefficient is stored as b - w_i. */
template <unsigned BITS, int32_t B>
void BitPack(uint8_t* out, const Poly& w)
{
    Pack<BITS>(out, w, [](int32_t c) { return B - Centered(c); });
}

/** BitUnpack(v, a, b): the inverse of BitPack. Values above a + b are not checked here. */
template <unsigned BITS, int32_t B>
void BitUnpack(const uint8_t* in, Poly& w)
{
    Unpack<BITS>(in, w, [](int32_t v) { return FromSigned(B - v); });
}

// Hash functions H and G (FIPS 204, Section 3.7).

template <typename... Spans>
void H(std::span<uint8_t> out, const Spans&... in)
{
    SHAKE256 shake;
    (shake.Write(in), ...);
    shake.Squeeze(out);
}

/** CoeffFromThreeBytes and RejNTTPoly (FIPS 204, Algorithms 14 and 30): a uniform polynomial in NTT form. */
void RejNttPoly(Poly& a, std::span<const uint8_t, 34> rho)
{
    SHAKE128 g;
    g.Write(rho);
    std::array<uint8_t, SHAKE128::RATE> buf;
    size_t j{0};
    while (j < N) {
        // The rate is a multiple of 3, so reading whole blocks gives the same triples as reading 3 bytes at a time.
        g.Squeeze(buf);
        for (size_t pos{0}; pos + 3 <= buf.size() && j < N; pos += 3) {
            const int32_t z{buf[pos] | (buf[pos + 1] << 8) | ((buf[pos + 2] & 0x7f) << 16)};
            if (z < Q) a[j++] = z;
        }
    }
}

/** CoeffFromHalfByte and RejBoundedPoly (FIPS 204, Algorithms 15 and 31) for eta = 2. */
void RejBoundedPoly(Poly& a, std::span<const uint8_t, 66> rho)
{
    SHAKE256 h;
    h.Write(rho);
    std::array<uint8_t, SHAKE256::RATE> buf;
    size_t j{0};
    while (j < N) {
        h.Squeeze(buf);
        for (size_t pos{0}; pos < buf.size() && j < N; ++pos) {
            const int32_t z0{buf[pos] & 0x0f}, z1{buf[pos] >> 4};
            if (z0 < 15) a[j++] = FromSigned(2 - z0 % 5);
            if (z1 < 15 && j < N) a[j++] = FromSigned(2 - z1 % 5);
        }
    }
    memory_cleanse(buf.data(), buf.size());
}

/** One entry of A_hat (FIPS 204, Algorithm 32): A_hat[r][s] = RejNTTPoly(rho || s || r). */
void ExpandAEntry(Poly& a, std::span<const uint8_t, 32> rho, size_t r, size_t s)
{
    std::array<uint8_t, 34> seed;
    std::copy(rho.begin(), rho.end(), seed.begin());
    seed[32] = static_cast<uint8_t>(s);
    seed[33] = static_cast<uint8_t>(r);
    RejNttPoly(a, seed);
}

using Matrix = std::array<PolyVecL, K>;

/** ExpandA (FIPS 204, Algorithm 32). */
void ExpandA(Matrix& a, std::span<const uint8_t, 32> rho)
{
    for (size_t r{0}; r < K; ++r) {
        for (size_t s{0}; s < L; ++s) ExpandAEntry(a[r][s], rho, r, s);
    }
}

/** ExpandS (FIPS 204, Algorithm 33). */
void ExpandS(PolyVecL& s1, PolyVecK& s2, std::span<const uint8_t, 64> rho)
{
    std::array<uint8_t, 66> seed;
    std::copy(rho.begin(), rho.end(), seed.begin());
    for (size_t r{0}; r < L + K; ++r) {
        seed[64] = static_cast<uint8_t>(r);
        seed[65] = static_cast<uint8_t>(r >> 8);
        RejBoundedPoly(r < L ? s1[r] : s2[r - L], seed);
    }
    memory_cleanse(seed.data(), seed.size());
}

/** ExpandMask (FIPS 204, Algorithm 34). */
void ExpandMask(PolyVecL& y, std::span<const uint8_t, 64> rho, uint32_t kappa)
{
    std::array<uint8_t, 66> seed;
    std::copy(rho.begin(), rho.end(), seed.begin());
    std::array<uint8_t, Z_POLY_SIZE> v;
    for (size_t r{0}; r < L; ++r) {
        const uint32_t index{kappa + static_cast<uint32_t>(r)};
        seed[64] = static_cast<uint8_t>(index);
        seed[65] = static_cast<uint8_t>(index >> 8);
        H(v, seed);
        BitUnpack<Z_BITS, GAMMA1>(v.data(), y[r]);
    }
    memory_cleanse(seed.data(), seed.size());
    memory_cleanse(v.data(), v.size());
}

/** SampleInBall (FIPS 204, Algorithm 29): a polynomial with TAU coefficients +-1 and the others 0. */
void SampleInBall(Poly& c, std::span<const uint8_t, CTILDE_SIZE> rho)
{
    SHAKE256 h;
    h.Write(rho);
    std::array<uint8_t, 8> s;
    h.Squeeze(s);
    uint64_t signs{0};
    for (size_t i{0}; i < 8; ++i) signs |= uint64_t{s[i]} << (8 * i);
    c.fill(0);
    for (size_t i{N - TAU}; i < N; ++i) {
        uint8_t j;
        do {
            h.Squeeze({&j, 1});
        } while (j > i);
        c[i] = c[j];
        c[j] = (signs & 1) ? Q - 1 : 1;
        signs >>= 1;
    }
}

/** Power2Round (FIPS 204, Algorithm 35): r = r1 * 2^d + r0 with r0 in (-2^(d-1), 2^(d-1)]. Returns r0 in [0, q). */
int32_t Power2Round(int32_t r, int32_t& r1)
{
    int32_t r0{r & ((1 << D) - 1)};
    r0 -= ((1 << (D - 1)) - r0) >> 31 & (1 << D);
    r1 = (r - r0) >> D;
    return FromSigned(r0);
}

/** Decompose (FIPS 204, Algorithm 36): r = r1 * 2 * gamma2 + r0, with r0 returned as a signed value. */
int32_t Decompose(int32_t r, int32_t& r1)
{
    int32_t r0{r % (2 * GAMMA2)};
    r0 -= (GAMMA2 - r0) >> 31 & (2 * GAMMA2);
    if (r - r0 == Q - 1) {
        r1 = 0;
        return r0 - 1;
    }
    r1 = (r - r0) / (2 * GAMMA2);
    return r0;
}

/** HighBits (FIPS 204, Algorithm 37). */
int32_t HighBits(int32_t r)
{
    int32_t r1;
    Decompose(r, r1);
    return r1;
}

/** UseHint (FIPS 204, Algorithm 40). */
int32_t UseHint(bool h, int32_t r)
{
    constexpr int32_t M{(Q - 1) / (2 * GAMMA2)};
    int32_t r1;
    const int32_t r0{Decompose(r, r1)};
    if (!h) return r1;
    return r0 > 0 ? (r1 + 1) % M : (r1 - 1 + M) % M;
}

/** w1Encode (FIPS 204, Algorithm 28). */
void W1Encode(std::span<uint8_t, K * W1_POLY_SIZE> out, const PolyVecK& w1)
{
    for (size_t i{0}; i < K; ++i) Pack<W1_BITS>(out.data() + i * W1_POLY_SIZE, w1[i], [](int32_t c) { return c; });
}

/** pkDecode (FIPS 204, Algorithm 23): t1 from a public key. rho is the first 32 bytes. */
void DecodeT1(PolyVecK& t1, std::span<const uint8_t, PUBLIC_KEY_SIZE> pk)
{
    for (size_t i{0}; i < K; ++i) Unpack<T1_BITS>(pk.data() + 32 + i * T1_POLY_SIZE, t1[i], [](int32_t v) { return v; });
}

/** The parts of a secret key (FIPS 204, Algorithms 24 and 25). */
struct SecretKey {
    std::array<uint8_t, 32> rho;
    std::array<uint8_t, 32> key;
    std::array<uint8_t, 64> tr;
    PolyVecL s1;
    PolyVecK s2;
    PolyVecK t0;

    ~SecretKey() { memory_cleanse(this, sizeof(*this)); }

    void Encode(std::span<uint8_t, SECRET_KEY_SIZE> sk) const
    {
        uint8_t* out{sk.data()};
        out = std::copy(rho.begin(), rho.end(), out);
        out = std::copy(key.begin(), key.end(), out);
        out = std::copy(tr.begin(), tr.end(), out);
        for (const auto& p : s1) {
            BitPack<ETA_BITS, ETA>(out, p);
            out += ETA_POLY_SIZE;
        }
        for (const auto& p : s2) {
            BitPack<ETA_BITS, ETA>(out, p);
            out += ETA_POLY_SIZE;
        }
        for (const auto& p : t0) {
            BitPack<T0_BITS, 1 << (D - 1)>(out, p);
            out += T0_POLY_SIZE;
        }
    }

    void Decode(std::span<const uint8_t, SECRET_KEY_SIZE> sk)
    {
        const uint8_t* in{sk.data()};
        std::copy(in, in + 32, rho.begin());
        std::copy(in + 32, in + 64, key.begin());
        std::copy(in + 64, in + 128, tr.begin());
        in += 128;
        for (auto& p : s1) {
            BitUnpack<ETA_BITS, ETA>(in, p);
            in += ETA_POLY_SIZE;
        }
        for (auto& p : s2) {
            BitUnpack<ETA_BITS, ETA>(in, p);
            in += ETA_POLY_SIZE;
        }
        for (auto& p : t0) {
            BitUnpack<T0_BITS, 1 << (D - 1)>(in, p);
            in += T0_POLY_SIZE;
        }
    }
};

/**
 * sigDecode (FIPS 204, Algorithm 27) with HintBitUnpack (Algorithm 21). Returns false if the
 * hint is malformed: counts that decrease or exceed OMEGA, indices of one polynomial that do not
 * strictly increase, or a non-zero unused index. z is not range checked here; Verify does that.
 */
bool SigDecode(std::span<const uint8_t, SIGNATURE_SIZE> sig, PolyVecL& z, std::array<std::array<bool, N>, K>& h)
{
    const uint8_t* in{sig.data() + CTILDE_SIZE};
    for (auto& p : z) {
        BitUnpack<Z_BITS, GAMMA1>(in, p);
        in += Z_POLY_SIZE;
    }
    const uint8_t* y{in};
    size_t index{0};
    for (size_t i{0}; i < K; ++i) {
        h[i].fill(false);
        const size_t end{y[OMEGA + i]};
        if (end < index || end > OMEGA) return false;
        const size_t first{index};
        while (index < end) {
            if (index > first && y[index - 1] >= y[index]) return false;
            h[i][y[index]] = true;
            ++index;
        }
    }
    for (size_t i{index}; i < OMEGA; ++i) {
        if (y[i] != 0) return false;
    }
    return true;
}

/** ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6) into a decoded secret key and an encoded public key. */
void KeyGen(std::span<const uint8_t, SEED_SIZE> seed, SecretKey& sk, std::span<uint8_t, PUBLIC_KEY_SIZE> pk)
{
    std::array<uint8_t, 128> expanded;
    const uint8_t kl[2]{K, L};
    H(expanded, seed, std::span{kl});
    std::span<const uint8_t, 32> rho{expanded.data(), 32};
    std::span<const uint8_t, 64> rho_prime{expanded.data() + 32, 64};
    std::copy(rho.begin(), rho.end(), sk.rho.begin());
    std::copy(expanded.begin() + 96, expanded.end(), sk.key.begin());

    ExpandS(sk.s1, sk.s2, rho_prime);
    PolyVecL s1_hat{sk.s1};
    for (auto& p : s1_hat) Ntt(p);

    std::copy(rho.begin(), rho.end(), pk.begin());
    for (size_t i{0}; i < K; ++i) {
        // t = NTT^-1(A_hat * NTT(s1)) + s2, one row at a time.
        Poly t{}, a;
        for (size_t j{0}; j < L; ++j) {
            ExpandAEntry(a, rho, i, j);
            AddTo(t, MulNtt(a, s1_hat[j]));
        }
        InvNtt(t);
        AddTo(t, sk.s2[i]);
        Poly t1;
        for (size_t n{0}; n < N; ++n) sk.t0[i][n] = Power2Round(t[n], t1[n]);
        Pack<T1_BITS>(pk.data() + 32 + i * T1_POLY_SIZE, t1, [](int32_t c) { return c; });
        memory_cleanse(t.data(), sizeof(t));
    }
    H(sk.tr, pk);
    memory_cleanse(expanded.data(), expanded.size());
    memory_cleanse(s1_hat.data(), sizeof(s1_hat));
}

/** ML-DSA.Sign_internal (FIPS 204, Algorithm 7) from line 7 on, with mu given. */
bool SignWithMu(std::span<const uint8_t, MU_SIZE> mu, std::span<const uint8_t, SECRET_KEY_SIZE> sk_bytes, std::span<const uint8_t> rnd_in,
                std::span<uint8_t, SIGNATURE_SIZE> sig_out)
{
    if (!rnd_in.empty() && rnd_in.size() != RND_SIZE) return false;
    std::array<uint8_t, RND_SIZE> rnd{};
    std::copy(rnd_in.begin(), rnd_in.end(), rnd.begin());

    SecretKey sk;
    sk.Decode(sk_bytes);
    // Copied before anything is written, so the output may overlap the inputs.
    std::array<uint8_t, MU_SIZE> mu_copy;
    std::copy(mu.begin(), mu.end(), mu_copy.begin());

    PolyVecL s1_hat{sk.s1};
    PolyVecK s2_hat{sk.s2}, t0_hat{sk.t0};
    for (auto& p : s1_hat) Ntt(p);
    for (auto& p : s2_hat) Ntt(p);
    for (auto& p : t0_hat) Ntt(p);
    Matrix a_hat;
    ExpandA(a_hat, sk.rho);

    std::array<uint8_t, 64> rho_pp;
    H(rho_pp, sk.key, rnd, mu_copy);

    std::array<uint8_t, SIGNATURE_SIZE> sig{};
    std::array<uint8_t, CTILDE_SIZE> c_tilde;
    PolyVecL y, z;
    PolyVecK w, w1, r0v, ct0;
    std::array<std::array<bool, N>, K> h;
    Poly c_hat;
    for (uint32_t kappa{0};; kappa += L) {
        ExpandMask(y, rho_pp, kappa);
        PolyVecL y_hat{y};
        for (auto& p : y_hat) Ntt(p);
        for (size_t i{0}; i < K; ++i) {
            w[i].fill(0);
            for (size_t j{0}; j < L; ++j) AddTo(w[i], MulNtt(a_hat[i][j], y_hat[j]));
            InvNtt(w[i]);
            for (size_t n{0}; n < N; ++n) w1[i][n] = HighBits(w[i][n]);
        }
        std::array<uint8_t, K * W1_POLY_SIZE> w1_bytes;
        W1Encode(w1_bytes, w1);
        H(c_tilde, mu_copy, w1_bytes);
        SampleInBall(c_hat, c_tilde);
        Ntt(c_hat);

        bool reject{false};
        for (size_t j{0}; j < L; ++j) {
            Poly cs1{MulNtt(c_hat, s1_hat[j])};
            InvNtt(cs1);
            for (size_t n{0}; n < N; ++n) z[j][n] = AddQ(y[j][n], cs1[n]);
            reject |= NormAtLeast(z[j], GAMMA1 - BETA);
        }
        for (size_t i{0}; i < K; ++i) {
            Poly cs2{MulNtt(c_hat, s2_hat[i])};
            InvNtt(cs2);
            for (size_t n{0}; n < N; ++n) {
                // w - cs2 keeps the name r0v until the hint is made; its low bits are checked.
                r0v[i][n] = SubQ(w[i][n], cs2[n]);
                int32_t r1;
                const int32_t r0{Decompose(r0v[i][n], r1)};
                const int32_t abs{r0 < 0 ? -r0 : r0};
                reject |= abs >= GAMMA2 - BETA;
            }
        }
        if (reject) continue;

        size_t ones{0};
        for (size_t i{0}; i < K; ++i) {
            ct0[i] = MulNtt(c_hat, t0_hat[i]);
            InvNtt(ct0[i]);
            reject |= NormAtLeast(ct0[i], GAMMA2);
            for (size_t n{0}; n < N; ++n) {
                // MakeHint(-ct0, w - cs2 + ct0) (FIPS 204, Algorithm 39).
                const int32_t r{AddQ(r0v[i][n], ct0[i][n])};
                h[i][n] = HighBits(r) != HighBits(r0v[i][n]);
                ones += h[i][n];
            }
        }
        if (reject || ones > OMEGA) continue;
        break;
    }

    // sigEncode (FIPS 204, Algorithm 26) with HintBitPack (Algorithm 20).
    uint8_t* out{std::copy(c_tilde.begin(), c_tilde.end(), sig.data())};
    for (const auto& p : z) {
        BitPack<Z_BITS, GAMMA1>(out, p);
        out += Z_POLY_SIZE;
    }
    size_t index{0};
    for (size_t i{0}; i < K; ++i) {
        for (size_t n{0}; n < N; ++n) {
            if (h[i][n]) out[index++] = static_cast<uint8_t>(n);
        }
        out[OMEGA + i] = static_cast<uint8_t>(index);
    }
    std::copy(sig.begin(), sig.end(), sig_out.begin());

    memory_cleanse(rnd.data(), rnd.size());
    memory_cleanse(rho_pp.data(), rho_pp.size());
    memory_cleanse(s1_hat.data(), sizeof(s1_hat));
    memory_cleanse(s2_hat.data(), sizeof(s2_hat));
    memory_cleanse(t0_hat.data(), sizeof(t0_hat));
    memory_cleanse(y.data(), sizeof(y));
    memory_cleanse(w.data(), sizeof(w));
    memory_cleanse(r0v.data(), sizeof(r0v));
    memory_cleanse(ct0.data(), sizeof(ct0));
    return true;
}

/** mu = H(tr || M', 64), with M' = prefix || msg. */
std::array<uint8_t, MU_SIZE> ComputeMu(std::span<const uint8_t, 64> tr, std::span<const uint8_t> prefix, std::span<const uint8_t> msg)
{
    std::array<uint8_t, MU_SIZE> mu;
    H(mu, tr, prefix, msg);
    return mu;
}

/** ML-DSA.Verify_internal (FIPS 204, Algorithm 8) from line 7 on, with mu given and the sizes checked. */
bool VerifyWithMu(std::span<const uint8_t, MU_SIZE> mu, std::span<const uint8_t, SIGNATURE_SIZE> sig, std::span<const uint8_t, PUBLIC_KEY_SIZE> pk)
{
    PolyVecL z;
    std::array<std::array<bool, N>, K> h;
    if (!SigDecode(sig, z, h)) return false;
    // ||z||_inf < gamma1 - beta. Checked first: it needs no hashing.
    for (const auto& p : z) {
        if (NormAtLeast(p, GAMMA1 - BETA)) return false;
    }
    const std::span<const uint8_t, CTILDE_SIZE> c_tilde{sig.data(), CTILDE_SIZE};
    const std::span<const uint8_t, 32> rho{pk.data(), 32};

    PolyVecK t1;
    DecodeT1(t1, pk);
    Poly c_hat;
    SampleInBall(c_hat, c_tilde);
    Ntt(c_hat);
    for (auto& p : z) Ntt(p);

    PolyVecK w1;
    for (size_t i{0}; i < K; ++i) {
        // w'_approx = NTT^-1(A_hat * NTT(z) - NTT(c) * NTT(t1 * 2^d)), one row at a time.
        Poly acc{}, a;
        for (size_t j{0}; j < L; ++j) {
            ExpandAEntry(a, rho, i, j);
            AddTo(acc, MulNtt(a, z[j]));
        }
        Poly t1_hat;
        for (size_t n{0}; n < N; ++n) t1_hat[n] = t1[i][n] << D;
        Ntt(t1_hat);
        const Poly ct1{MulNtt(c_hat, t1_hat)};
        for (size_t n{0}; n < N; ++n) acc[n] = SubQ(acc[n], ct1[n]);
        InvNtt(acc);
        for (size_t n{0}; n < N; ++n) w1[i][n] = UseHint(h[i][n], acc[n]);
    }
    std::array<uint8_t, K * W1_POLY_SIZE> w1_bytes;
    W1Encode(w1_bytes, w1);
    std::array<uint8_t, CTILDE_SIZE> c_tilde_prime;
    H(c_tilde_prime, mu, w1_bytes);
    return std::equal(c_tilde.begin(), c_tilde.end(), c_tilde_prime.begin());
}

/** Verify_internal for M' = prefix || msg, with the sizes of sig and pk checked. */
bool VerifyMessage(std::span<const uint8_t> prefix, std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk)
{
    if (sig.size() != SIGNATURE_SIZE || pk.size() != PUBLIC_KEY_SIZE) return false;
    std::array<uint8_t, 64> tr;
    H(tr, pk);
    const auto mu{ComputeMu(tr, prefix, msg)};
    return VerifyWithMu(mu, sig.first<SIGNATURE_SIZE>(), pk.first<PUBLIC_KEY_SIZE>());
}

/** Sign_internal for M' = prefix || msg. */
bool SignMessage(std::span<const uint8_t> prefix, std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> rnd,
                 std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    if (!rnd.empty() && rnd.size() != RND_SIZE) return false;
    // tr is bytes 64 to 128 of the secret key (FIPS 204, Algorithm 24).
    const auto mu{ComputeMu(sk.subspan<64, 64>(), prefix, msg)};
    return SignWithMu(mu, sk, rnd, sig);
}

/** The domain separation prefix of the pure variant: 0 || |ctx| || ctx (FIPS 204, Algorithm 2, line 10). */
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

void KeyGenInternal(std::span<const uint8_t, SEED_SIZE> seed, std::span<uint8_t, SECRET_KEY_SIZE> sk, std::span<uint8_t, PUBLIC_KEY_SIZE> pk)
{
    SecretKey key;
    KeyGen(seed, key, pk);
    key.Encode(sk);
}

bool Sign(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> ctx,
          std::span<const uint8_t> rnd, std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const PurePrefix prefix{ctx};
    return SignMessage(prefix.Span(), msg, sk, rnd, sig);
}

bool SignInternal(std::span<const uint8_t> msg, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> rnd,
                  std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    return SignMessage({}, msg, sk, rnd, sig);
}

bool SignMu(std::span<const uint8_t, MU_SIZE> mu, std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> rnd,
            std::span<uint8_t, SIGNATURE_SIZE> sig)
{
    return SignWithMu(mu, sk, rnd, sig);
}

bool Verify(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk, std::span<const uint8_t> ctx)
{
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const PurePrefix prefix{ctx};
    return VerifyMessage(prefix.Span(), msg, sig, pk);
}

bool VerifyInternal(std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pk)
{
    return VerifyMessage({}, msg, sig, pk);
}

bool VerifyMu(std::span<const uint8_t, MU_SIZE> mu, std::span<const uint8_t> sig, std::span<const uint8_t> pk)
{
    if (sig.size() != SIGNATURE_SIZE || pk.size() != PUBLIC_KEY_SIZE) return false;
    return VerifyWithMu(mu, sig.first<SIGNATURE_SIZE>(), pk.first<PUBLIC_KEY_SIZE>());
}

} // namespace mldsa
