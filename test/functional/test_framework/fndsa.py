# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only implementation of Falcon-512: key generation, signing and verification.

Written from "Falcon: Fast-Fourier Lattice-based Compact Signatures over NTRU", specification
v1.2 of 2020-10-01 (round 3 of the NIST process). FIPS 206 (FN-DSA) is not published and may
differ. Docstrings cite the algorithm numbers of that specification. Signatures use the padded
compressed format (666 bytes, header 0x39) and public keys the 897-byte format (header 0x09).

Choices of this file that the specification leaves open, and which make outputs reproducible:
- Randomness comes from SHAKE256 of a seed (key generation) or of the key's seed and the message
  (signing), not from a system random source. So key generation is a function of a 32-byte seed,
  and signing is deterministic. Neither is the reference implementation's derivation, so keys and
  signatures differ from those of other implementations for the same seed.
- f and g are sampled as in equation (3.29): each coefficient is a sum of 8 SamplerZ(0, sigma*).
- Reduce (Algorithm 7) works on the top 53 bits of each coefficient, as Section 4.4.3 describes.
- Integer polynomial products use Kronecker substitution on Python integers; products modulo q
  reduce an exact product. There is no NTT in this file.

Verification here is independent of the C++ verifier in src/crypto/fndsa.cpp: it decodes bit lists
as Algorithm 18 is written, and multiplies polynomials without an NTT.

WARNING: This code is slow, uses floating point to sign, and is not constant time. Do not use it
for anything but tests."""

import cmath
import hashlib
import json
import math
import os
import unittest

# Falcon-512 parameters (Table 3.3).
N = 512
LOGN = 9
Q = 12289
SIGMA = 165.736617183
SIGMA_MIN = 1.277833697
SIGMA_MAX = 1.8205
BETA2 = 34034726  # floor(beta^2)
NONCE_SIZE = 40
SIG_SIZE = 666
PK_SIZE = 897
COMPRESSED_SIZE = SIG_SIZE - 1 - NONCE_SIZE  # 8 * 666 - 328 bits = 625 bytes
SIG_HEADER = 0x30 | LOGN  # 0cc1nnnn with cc = 01 (compressed)
PK_HEADER = LOGN  # 0000nnnn
# The reference implementation (codec.c) refuses compressed coefficients above 2047 in absolute
# value, as the uncompressed format's range does. Algorithm 18 has no such bound.
MAX_S2 = 2047
# Standard deviation of the samples summed into f and g (equation 3.29).
SIGMA_STAR = 1.17 * math.sqrt(Q / 8192)
assert (PK_SIZE, COMPRESSED_SIZE, SIG_HEADER) == (897, 625, 0x39)

# Table 3.1: RCDT[i] = 2^72 - cdt[i] for i = 0..17.
RCDT = [
    3024686241123004913666, 1564742784480091954050, 636254429462080897535,
    199560484645026482916, 47667343854657281903, 8595902006365044063,
    1163297957344668388, 117656387352093658, 8867391802663976,
    496969357462633, 20680885154299, 638331848991,
    14602316184, 247426747, 3104126,
    28824, 198, 1,
]

# Coefficients of the polynomial approximation of exp(-x) used by ApproxExp (Section 3.9.3).
C = [
    0x00000004741183A3, 0x00000036548CFC06, 0x0000024FDCBF140A, 0x0000171D939DE045,
    0x0000D00CF58F6F84, 0x000680681CF796E3, 0x002D82D8305B0FEA, 0x011111110E066FD0,
    0x0555555555070F00, 0x155555555581FF00, 0x400000000002B400, 0x7FFFFFFFFFFF4800,
    0x8000000000000000,
]


class Shake256Stream:
    """An endless byte stream: SHAKE256(seed || 8-byte counter) blocks, one after the other."""

    BLOCK = 4096

    def __init__(self, seed):
        self.seed = bytes(seed)
        self.counter = 0
        self.buf = b""

    def __call__(self, k):
        while len(self.buf) < k:
            self.buf += hashlib.shake_256(self.seed + self.counter.to_bytes(8, "little")).digest(self.BLOCK)
            self.counter += 1
        out, self.buf = self.buf[:k], self.buf[k:]
        return out


class FixedBytes:
    """Random bytes read from a fixed string, for the known-answer tests of SamplerZ."""

    def __init__(self, data):
        self.data = bytes(data)
        self.pos = 0

    def __call__(self, k):
        assert self.pos + k <= len(self.data), "ran out of random bytes"
        out = self.data[self.pos:self.pos + k]
        self.pos += k
        return out


# ---------------------------------------------------------------------------------------------
# Sampler over the integers (Section 3.9.3).

def base_sampler(randombytes):
    """BaseSampler (Algorithm 12). UniformBits(72) reads 9 bytes, big-endian as in Section 3.7;
    the vectors of Table 3.2 fix this order."""
    u = int.from_bytes(randombytes(9), "big")
    return sum(1 for r in RCDT if u < r)


def approx_exp(x, ccs):
    """ApproxExp (Algorithm 13): an integer approximation of 2^63 * ccs * exp(-x)."""
    y = C[0]
    z = int((1 << 63) * x)
    for u in range(1, 13):
        y = C[u] - ((z * y) >> 63)
    z = int((1 << 63) * ccs)
    return (z * y) >> 63


def ber_exp(x, ccs, randombytes):
    """BerExp (Algorithm 14): 1 with probability about ccs * exp(-x)."""
    s = int(x / math.log(2))
    r = x - s * math.log(2)
    s = min(s, 63)
    z = (2 * approx_exp(r, ccs) - 1) >> s
    i = 64
    while True:
        i -= 8
        w = randombytes(1)[0] - ((z >> i) & 0xFF)
        if not (w == 0 and i > 0):
            break
    return w < 0


def sampler_z(mu, sigma_prime, randombytes):
    """SamplerZ (Algorithm 15): an integer from about D_{Z, mu, sigma'}."""
    r = mu - math.floor(mu)
    ccs = SIGMA_MIN / sigma_prime
    while True:
        z0 = base_sampler(randombytes)
        b = randombytes(1)[0] & 1
        z = b + (2 * b - 1) * z0
        x = ((z - r) ** 2) / (2 * sigma_prime ** 2) - (z0 ** 2) / (2 * SIGMA_MAX ** 2)
        if ber_exp(x, ccs, randombytes):
            return z + math.floor(mu)


# ---------------------------------------------------------------------------------------------
# Exact arithmetic in Z[x]/(x^n + 1).

def poly_mul(a, b):
    """a * b in Z[x]/(x^n + 1), exact, by Kronecker substitution on Python integers."""
    n = len(a)
    assert len(b) == n
    bits = max(1, max(abs(x) for x in a).bit_length()) + max(1, max(abs(x) for x in b).bit_length()) + n.bit_length() + 2
    pa = sum(x << (bits * i) for i, x in enumerate(a))
    pb = sum(x << (bits * i) for i, x in enumerate(b))
    p = pa * pb
    mask, half = (1 << bits) - 1, 1 << (bits - 1)
    full = []
    for _ in range(2 * n - 1):
        d = p & mask
        if d >= half:
            d -= 1 << bits
        full.append(d)
        p = (p - d) >> bits
    assert p == 0
    full.append(0)
    return [full[i] - full[i + n] for i in range(n)]


def poly_mul_mod_q(a, b):
    return [x % Q for x in poly_mul([x % Q for x in a], [x % Q for x in b])]


def field_norm(f):
    """N(f) = f0^2 - x f1^2 (equation 3.25), in Z[x]/(x^(n/2) + 1)."""
    f0, f1 = f[0::2], f[1::2]
    a, b = poly_mul(f0, f0), poly_mul(f1, f1)
    xb = [-b[-1]] + b[:-1]
    return [x - y for x, y in zip(a, xb)]


def lift(a):
    """a(x^2): from Z[x]/(x^(n/2) + 1) to Z[x]/(x^n + 1)."""
    out = [0] * (2 * len(a))
    out[0::2] = a
    return out


def galois_conjugate(a):
    """a(-x)."""
    return [x if i % 2 == 0 else -x for i, x in enumerate(a)]


# ---------------------------------------------------------------------------------------------
# Evaluation at the roots of x^n + 1 modulo q, for invertibility and h = g / f (Section 3.5).

PSI = 49  # a primitive 1024-th root of unity modulo q
assert pow(PSI, N, Q) == Q - 1


_PSI_POWERS = [pow(PSI, k, Q) for k in range(2 * N)]


def ntt_mod_q(f):
    """(f(psi^(2i+1)))_i, by direct evaluation."""
    out = []
    for i in range(N):
        acc = 0
        for j, c in enumerate(f):
            acc += c * _PSI_POWERS[((2 * i + 1) * j) % (2 * N)]
        out.append(acc % Q)
    return out


def intt_mod_q(values):
    """Inverse of ntt_mod_q: f_j = n^-1 sum_i F_i psi^(-(2i+1)j)."""
    n_inv = pow(N, Q - 2, Q)
    out = []
    for j in range(N):
        acc = 0
        for i, v in enumerate(values):
            acc += v * _PSI_POWERS[(-(2 * i + 1) * j) % (2 * N)]
        out.append(acc * n_inv % Q)
    return out


# ---------------------------------------------------------------------------------------------
# FFT over C (Sections 3.5 and 3.6). Order of the roots: R_1 = [-1]; R_n lists, for each root w
# of R_(n/2), its square root with angle halved, then the opposite of that root. So
# R_n[2i]^2 = R_n[2i+1]^2 = R_(n/2)[i], and splitfft / mergefft pair indices 2i and 2i+1.

def _root_angles(n):
    if n == 1:
        return [math.pi]
    half = _root_angles(n // 2)
    out = []
    for theta in half:
        out += [theta / 2, theta / 2 + math.pi]
    return out


_ROOTS = {}


def roots(n):
    if n not in _ROOTS:
        _ROOTS[n] = [cmath.rect(1.0, theta) for theta in _root_angles(n)]
    return _ROOTS[n]


def split_fft(f_hat):
    """splitfft (Algorithm 1)."""
    n = len(f_hat)
    w = roots(n)
    f0 = [(f_hat[2 * i] + f_hat[2 * i + 1]) / 2 for i in range(n // 2)]
    f1 = [(f_hat[2 * i] - f_hat[2 * i + 1]) / (2 * w[2 * i]) for i in range(n // 2)]
    return f0, f1


def merge_fft(f0, f1):
    """mergefft (Algorithm 2)."""
    n = 2 * len(f0)
    w = roots(n)
    out = [0j] * n
    for i in range(n // 2):
        out[2 * i] = f0[i] + w[2 * i] * f1[i]
        out[2 * i + 1] = f0[i] - w[2 * i] * f1[i]
    return out


def fft(f):
    if len(f) == 1:
        return [complex(f[0])]
    return merge_fft(fft(f[0::2]), fft(f[1::2]))


def ifft(f_hat):
    """Real coefficients of the polynomial whose FFT is f_hat."""
    if len(f_hat) == 1:
        return [f_hat[0].real]
    f0, f1 = split_fft(f_hat)
    out = [0.0] * len(f_hat)
    out[0::2] = ifft(f0)
    out[1::2] = ifft(f1)
    return out


def adj(f_hat):
    """FFT of the adjoint f*: f*(zeta) is the conjugate of f(zeta) for a real f."""
    return [x.conjugate() for x in f_hat]


def add(a, b):
    return [x + y for x, y in zip(a, b)]


def sub(a, b):
    return [x - y for x, y in zip(a, b)]


def mul(a, b):
    return [x * y for x, y in zip(a, b)]


def div(a, b):
    return [x / y for x, y in zip(a, b)]


def sq_norm_fft(f_hat):
    """||f||^2 from the FFT: (1/n) sum |f(zeta)|^2 (equations 3.8 and 3.9)."""
    return sum(abs(x) ** 2 for x in f_hat) / len(f_hat)


# ---------------------------------------------------------------------------------------------
# Key generation (Section 3.8).

def xgcd(a, b):
    """(d, u, v) with u a + v b = d = gcd(a, b) >= 0."""
    r0, r1, s0, s1, t0, t1 = a, b, 1, 0, 0, 1
    while r1 != 0:
        quo = r0 // r1
        r0, r1 = r1, r0 - quo * r1
        s0, s1 = s1, s0 - quo * s1
        t0, t1 = t1, t0 - quo * t1
    if r0 < 0:
        r0, s0, t0 = -r0, -s0, -t0
    return r0, s0, t0


def reduce(f, g, F, G):
    """Reduce (Algorithm 7), on floating-point approximations of the top 53 bits (Section 4.4.3).
    Changes F and G in place. Returns False if the reduction does not converge."""
    def bits(polys):
        return max(max(abs(x) for x in p).bit_length() for p in polys)

    shift_fg = max(0, bits([f, g]) - 53)
    fa = fft([x >> shift_fg for x in f])
    ga = fft([x >> shift_fg for x in g])
    den = add(mul(fa, adj(fa)), mul(ga, adj(ga)))
    for _ in range(1000):
        shift_FG = max(0, bits([F, G]) - 53)
        if shift_FG < shift_fg:
            return True
        Fa = fft([x >> shift_FG for x in F])
        Ga = fft([x >> shift_FG for x in G])
        num = add(mul(Fa, adj(fa)), mul(Ga, adj(ga)))
        k = [round(x) for x in ifft(div(num, den))]
        if not any(k):
            return True
        shift = shift_FG - shift_fg
        kf, kg = poly_mul(f, k), poly_mul(g, k)
        for i in range(len(F)):
            F[i] -= kf[i] << shift
            G[i] -= kg[i] << shift
    return False


def ntru_solve(f, g):
    """NTRUSolve (Algorithm 6): (F, G) with f G - g F = q, or None."""
    if len(f) == 1:
        d, u, v = xgcd(f[0], g[0])  # u f + v g = d, so u f - (-v) g = d
        if d != 1:
            return None
        return [-v * Q], [u * Q]
    sol = ntru_solve(field_norm(f), field_norm(g))
    if sol is None:
        return None
    Fp, Gp = sol
    F = poly_mul(lift(Fp), galois_conjugate(g))
    G = poly_mul(lift(Gp), galois_conjugate(f))
    if not reduce(f, g, F, G):
        return None
    return F, G


def ntru_gen(randombytes):
    """NTRUGen (Algorithm 5)."""
    while True:
        f = [sum(sampler_z(0, SIGMA_STAR, randombytes) for _ in range(4096 // N)) for _ in range(N)]
        g = [sum(sampler_z(0, SIGMA_STAR, randombytes) for _ in range(4096 // N)) for _ in range(N)]
        if 0 in ntt_mod_q([x % Q for x in f]):
            continue
        f_hat, g_hat = fft(f), fft(g)
        den = add(mul(f_hat, adj(f_hat)), mul(g_hat, adj(g_hat)))
        gs1 = sum(x * x for x in f) + sum(x * x for x in g)
        gs2 = sq_norm_fft(div([Q * x for x in adj(f_hat)], den)) + sq_norm_fft(div([Q * x for x in adj(g_hat)], den))
        if max(gs1, gs2) > 1.17 ** 2 * Q:
            continue
        sol = ntru_solve(f, g)
        if sol is None:
            continue
        F, G = sol
        return f, g, F, G


def ldl(G00, G01, G10, G11):
    """LDL* (Algorithm 8): L10, D00, D11."""
    L10 = div(G10, G00)
    D11 = sub(G11, mul(mul(L10, adj(L10)), G00))
    return L10, G00, D11


def ffldl(G00, G01, G10, G11):
    """ffLDL* (Algorithm 9). A tree is [L10, left, right]; a leaf is a float."""
    L10, D00, D11 = ldl(G00, G01, G10, G11)
    if len(G00) == 2:
        return [L10, D00[0].real, D11[0].real]
    d00, d01 = split_fft(D00)
    d10, d11 = split_fft(D11)
    return [L10, ffldl(d00, d01, adj(d01), d00), ffldl(d10, d11, adj(d11), d10)]


def normalize_tree(tree):
    """Steps 6 and 7 of Keygen (Algorithm 4): leaf <- sigma / sqrt(leaf)."""
    L10, left, right = tree
    left = SIGMA / math.sqrt(left) if isinstance(left, float) else normalize_tree(left)
    right = SIGMA / math.sqrt(right) if isinstance(right, float) else normalize_tree(right)
    return [L10, left, right]


class SecretKey:
    """A Falcon-512 key pair (Algorithm 4), from f, g, F, G."""

    def __init__(self, f, g, F, G, seed=b""):
        assert [x - y for x, y in zip(poly_mul(f, G), poly_mul(g, F))] == [Q] + [0] * (N - 1), "f G - g F != q"
        self.f, self.g, self.F, self.G = f, g, F, G
        self.seed = bytes(seed)
        f_ntt = ntt_mod_q([x % Q for x in f])
        g_ntt = ntt_mod_q([x % Q for x in g])
        self.h = intt_mod_q([gi * pow(fi, Q - 2, Q) % Q for fi, gi in zip(f_ntt, g_ntt)])
        assert poly_mul_mod_q(self.h, f) == [x % Q for x in g]
        # B = [[g, -f], [G, -F]] in FFT form, and the Gram matrix B B*.
        self.b00, self.b01 = fft(g), fft([-x for x in f])
        self.b10, self.b11 = fft(G), fft([-x for x in F])
        G00 = add(mul(self.b00, adj(self.b00)), mul(self.b01, adj(self.b01)))
        G01 = add(mul(self.b00, adj(self.b10)), mul(self.b01, adj(self.b11)))
        G10 = add(mul(self.b10, adj(self.b00)), mul(self.b11, adj(self.b01)))
        G11 = add(mul(self.b10, adj(self.b10)), mul(self.b11, adj(self.b11)))
        self.tree = normalize_tree(ffldl(G00, G01, G10, G11))

    @classmethod
    def generate(cls, seed):
        """Key generation as a function of a seed (this file's choice; see the module docstring)."""
        f, g, F, G = ntru_gen(Shake256Stream(b"Falcon-512 test keygen" + bytes(seed)))
        return cls(f, g, F, G, seed)

    def public_key(self):
        return encode_public_key(self.h)

    def to_json(self):
        return {"seed": self.seed.hex(), "f": self.f, "g": self.g, "F": self.F, "G": self.G, "pk": self.public_key().hex()}

    @classmethod
    def from_json(cls, d):
        key = cls(d["f"], d["g"], d["F"], d["G"], bytes.fromhex(d["seed"]))
        assert key.public_key().hex() == d["pk"]
        return key

    def sign(self, msg, randombytes=None):
        """Sign (Algorithm 10), padded format. Without randombytes, deterministic from the seed
        and the message (this file's choice)."""
        if randombytes is None:
            randombytes = Shake256Stream(b"Falcon-512 test sign" + self.seed + hashlib.sha256(msg).digest())
        r = randombytes(NONCE_SIZE)
        c = hash_to_point(r + msg)
        c_hat = fft(c)
        t0 = [-x / Q for x in mul(c_hat, fft(self.F))]
        t1 = [x / Q for x in mul(c_hat, fft(self.f))]
        while True:
            z0, z1 = ff_sampling(t0, t1, self.tree, randombytes)
            d0, d1 = sub(t0, z0), sub(t1, z1)
            s1_hat = add(mul(d0, self.b00), mul(d1, self.b10))
            s2_hat = add(mul(d0, self.b01), mul(d1, self.b11))
            if sq_norm_fft(s1_hat) + sq_norm_fft(s2_hat) > BETA2:
                continue
            s2 = [round(x) for x in ifft(s2_hat)]
            s = compress(s2, 8 * COMPRESSED_SIZE)
            if s is None:
                continue
            sig = bytes([SIG_HEADER]) + r + s
            assert verify(self.public_key(), msg, sig)
            return sig


def ff_sampling(t0, t1, tree, randombytes):
    """ffSampling (Algorithm 11)."""
    if len(t0) == 1:
        sigma_prime = tree
        return [complex(sampler_z(t0[0].real, sigma_prime, randombytes))], [complex(sampler_z(t1[0].real, sigma_prime, randombytes))]
    ell, T0, T1 = tree
    z1 = merge_fft(*ff_sampling(*split_fft(t1), T1, randombytes))
    t0p = add(t0, mul(sub(t1, z1), ell))
    z0 = merge_fft(*ff_sampling(*split_fft(t0p), T0, randombytes))
    return z0, z1


# ---------------------------------------------------------------------------------------------
# Hashing, encodings and verification (Sections 3.7, 3.10 and 3.11).

def hash_to_point(data):
    """HashToPoint (Algorithm 3) of data = r || m."""
    k = (1 << 16) // Q
    length = 4 * N
    while True:
        stream = hashlib.shake_256(data).digest(length)
        c = []
        for j in range(0, length, 2):
            t = (stream[j] << 8) | stream[j + 1]
            if t < k * Q:
                c.append(t % Q)
                if len(c) == N:
                    return c
        length *= 2


def compress(s, slen):
    """Compress (Algorithm 17): bytes of slen / 8, or None. Also None for |s_i| > MAX_S2."""
    bits = []
    for x in s:
        if abs(x) > MAX_S2:
            return None
        bits.append(1 if x < 0 else 0)
        bits += [(abs(x) >> j) & 1 for j in range(6, -1, -1)]
        bits += [0] * (abs(x) >> 7) + [1]
    if len(bits) > slen:
        return None
    bits += [0] * (slen - len(bits))
    return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, slen, 8))


def decompress(data, slen):
    """Decompress (Algorithm 18) on a list of bits, plus the bound MAX_S2. Returns s or None."""
    bits = [(b >> (7 - j)) & 1 for b in data for j in range(8)]
    if len(bits) != slen:
        return None
    s = []
    pos = 0
    for _ in range(N):
        if pos + 9 > len(bits):
            return None
        low = sum(bits[pos + 1 + j] << (6 - j) for j in range(7))
        k = 0
        while bits[pos + 8 + k] == 0:
            k += 1
            if pos + 8 + k >= len(bits):
                return None
        value = low + (k << 7)
        if value == 0 and bits[pos] == 1:
            return None
        if value > MAX_S2:
            return None
        s.append(-value if bits[pos] == 1 else value)
        pos += 9 + k
    if any(bits[pos:]):
        return None
    return s


def encode_public_key(h):
    """Section 3.11.4: header 0x09 and 14 bits per coefficient."""
    acc = 0
    for x in h:
        acc = (acc << 14) | x
    return bytes([PK_HEADER]) + acc.to_bytes(N * 14 // 8, "big")


def decode_public_key(pk):
    if len(pk) != PK_SIZE or pk[0] != PK_HEADER:
        return None
    acc = int.from_bytes(pk[1:], "big")
    h = [(acc >> (14 * (N - 1 - i))) & 0x3FFF for i in range(N)]
    if any(x >= Q for x in h):
        return None
    return h


def verify(pk, msg, sig):
    """Verify (Algorithm 16) for the padded format only."""
    h = decode_public_key(pk)
    if h is None or len(sig) != SIG_SIZE or sig[0] != SIG_HEADER:
        return False
    s2 = decompress(sig[1 + NONCE_SIZE:], 8 * COMPRESSED_SIZE)
    if s2 is None:
        return False
    c = hash_to_point(sig[1:1 + NONCE_SIZE] + msg)
    prod = poly_mul_mod_q(s2, h)
    s1 = [(ci - pi) % Q for ci, pi in zip(c, prod)]
    s1 = [x - Q if x > Q // 2 else x for x in s1]
    return sum(x * x for x in s1) + sum(x * x for x in s2) <= BETA2


# ---------------------------------------------------------------------------------------------
# Fixed test keys and test data.

def _data_path(name):
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "..", "src", "test", "data", name)


def _load(name):
    with open(_data_path(name), encoding="utf8") as f:
        return json.load(f)


def compress_variant(s, minus_zero=None, extra_bit=None):
    """Compress (Algorithm 17) to 625 bytes, with two deliberate faults for tests: the coefficient
    at index minus_zero (which must be 0) gets sign bit 1, and the bit at position extra_bit after
    the last coefficient (0 is the first unused bit) is set."""
    bits = []
    for i, x in enumerate(s):
        bits.append(1 if x < 0 or i == minus_zero else 0)
        bits += [(abs(x) >> j) & 1 for j in range(6, -1, -1)]
        bits += [0] * (abs(x) >> 7) + [1]
    used = len(bits)
    bits += [0] * (8 * COMPRESSED_SIZE - used)
    if extra_bit is not None:
        bits[used + extra_bit] = 1
    return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, 8 * COMPRESSED_SIZE, 8)), used


TEST_KEY_SEEDS = [bytes([1]) * 32, bytes([2]) * 32]


def write_kat_vectors(rsp_path, path=None):
    """Write src/test/data/fndsa_512_kat.json from KAT/falcon512-KAT.rsp of the Falcon round 3 package
    (https://falcon-sign.info/falcon-round3.zip; the NIST round 3 package has the same file). Each sm
    of the file is split into the nonce and the nonce-less signature of the NIST API (header 0x29 and
    the compressed s2, unpadded); the test converts it to the padded format. Run in test/functional:
    python3 -c 'from test_framework.fndsa import write_kat_vectors; write_kat_vectors("<falcon512-KAT.rsp>")'"""
    with open(rsp_path, "rb") as f:
        raw = f.read()
    entries, cur = [], {}
    for line in raw.decode().splitlines():
        if " = " in line:
            k, v = line.split(" = ", 1)
            if k == "count" and cur:
                entries.append(cur)
                cur = {}
            cur[k] = v.strip()
    entries.append(cur)
    out = []
    for e in entries:
        mlen = int(e["mlen"])
        msg, sm, pk = bytes.fromhex(e["msg"]), bytes.fromhex(e["sm"]), bytes.fromhex(e["pk"])
        assert len(msg) == mlen and int(e["smlen"]) == len(sm)
        siglen = int.from_bytes(sm[0:2], "big")
        nonce = sm[2:2 + NONCE_SIZE]
        assert sm[2 + NONCE_SIZE:2 + NONCE_SIZE + mlen] == msg
        sig = sm[2 + NONCE_SIZE + mlen:]
        assert len(sig) == siglen and sig[0] == 0x29
        assert len(pk) == PK_SIZE and pk[0] == 0x09
        out.append({"count": int(e["count"]), "msg": msg.hex(), "pk": pk.hex(), "nonce": nonce.hex(), "sig": sig.hex()})
    doc = {
        "comment": "Falcon-512 known-answer tests of the Falcon round 3 submission (KAT/falcon512-KAT.rsp, "
                   "specification v1.2 of 2020-10-01). Each sm of the file is split into nonce (40 bytes) and "
                   "sig: the nonce-less signature of the NIST API, header byte 0x29 followed by the compressed s2, "
                   "unpadded. Fields seed, sk, mlen and smlen are left out.",
        "source": "https://falcon-sign.info/falcon-round3.zip and https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Falcon-Round3.zip",
        "rsp_sha256": hashlib.sha256(raw).hexdigest(),
        "vectors": out,
    }
    with open(path or _data_path("fndsa_512_kat.json"), "w", encoding="utf8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")


def write_kat_seed_vectors(rsp_path, path=None):
    """Write src/test/data/fndsa_512_kat_seeds.json from the same KAT/falcon512-KAT.rsp: for each
    count, the seed of the known-answer test generator and the SHA256 of the reference secret key
    (sk), for the tests of key generation and signing in src/test/fndsa_sign_tests.cpp. Run in
    test/functional:
    python3 -c 'from test_framework.fndsa import write_kat_seed_vectors; write_kat_seed_vectors("<falcon512-KAT.rsp>")'"""
    with open(rsp_path, "rb") as f:
        raw = f.read()
    out = []
    cur = {}
    for line in raw.decode().splitlines() + ["count = end"]:
        if " = " not in line:
            continue
        k, v = line.split(" = ", 1)
        if k == "count" and cur:
            seed, sk = bytes.fromhex(cur["seed"]), bytes.fromhex(cur["sk"])
            assert len(seed) == 48 and len(sk) == 1281 and sk[0] == 0x59
            out.append({"count": int(cur["count"]), "seed": seed.hex(), "sk_sha256": hashlib.sha256(sk).hexdigest()})
            cur = {}
        cur[k] = v.strip()
    doc = {
        "comment": "Seeds of the Falcon-512 known-answer tests of the Falcon round 3 submission (KAT/falcon512-KAT.rsp), "
                   "with the SHA256 of each secret key sk (header 0x59, then f, g and F). The generator seeds the "
                   "AES-256 CTR DRBG of the NIST known-answer test generator with seed; crypto_sign_keypair then "
                   "draws 48 bytes for key generation, and crypto_sign 40 bytes of nonce and 48 bytes of sampler seed.",
        "source": "https://falcon-sign.info/falcon-round3.zip and https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Falcon-Round3.zip",
        "rsp_sha256": hashlib.sha256(raw).hexdigest(),
        "vectors": out,
    }
    with open(path or _data_path("fndsa_512_kat_seeds.json"), "w", encoding="utf8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")


def write_python_vectors(path=None):
    """Write src/test/data/fndsa_512_python.json: two fixed test keys and signatures made with
    them, valid and altered, each with the verdict of verify() above. Run in test/functional:
    python3 -c 'from test_framework.fndsa import write_python_vectors; write_python_vectors()'"""
    keys = [SecretKey.generate(seed) for seed in TEST_KEY_SEEDS]
    cases = []

    def case(comment, key, msg, sig, expect):
        valid = verify(key.public_key(), msg, sig)
        assert valid == expect, comment
        cases.append({"comment": comment, "pk": key.public_key().hex(), "msg": msg.hex(), "sig": sig.hex(), "valid": valid})

    for k, key in enumerate(keys):
        other = keys[1 - k]
        for i in range(8):
            msg = hashlib.sha256(i.to_bytes(8, "little")).digest()
            sig = key.sign(msg)
            case(f"key {k}, message {i}: valid", key, msg, sig, True)
            if i > 0:
                continue
            s2 = decompress(sig[1 + NONCE_SIZE:], 8 * COMPRESSED_SIZE)
            head = sig[:1 + NONCE_SIZE]
            case(f"key {k}: other key", other, msg, sig, False)
            case(f"key {k}: other message", key, msg[::-1], sig, False)
            case(f"key {k}: header 0x29", key, msg, b"\x29" + sig[1:], False)
            case(f"key {k}: header 0x59", key, msg, b"\x59" + sig[1:], False)
            case(f"key {k}: 665 bytes", key, msg, sig[:-1], False)
            case(f"key {k}: 667 bytes", key, msg, sig + b"\0", False)
            for bit in [8, 9, 100, 327, 328, 329, 1000, 2000, 3000, 4000, 8 * SIG_SIZE - 1]:
                mutated = bytearray(sig)
                mutated[bit // 8] ^= 0x80 >> (bit % 8)
                case(f"key {k}: bit {bit} flipped", key, msg, bytes(mutated), False)
            same, used = compress_variant(s2)
            assert head + same == sig
            for extra in [0, 1, 7, 8 * COMPRESSED_SIZE - used - 1]:
                case(f"key {k}: unused bit {extra} set", key, msg, head + compress_variant(s2, extra_bit=extra)[0], False)
            zeros = [j for j, x in enumerate(s2) if x == 0]
            if zeros:
                case(f"key {k}: coefficient {zeros[0]} as minus zero", key, msg, head + compress_variant(s2, minus_zero=zeros[0])[0], False)
    doc = {
        "comment": "Made by write_python_vectors() in test/functional/test_framework/fndsa.py: two Falcon-512 test "
                   "keys generated from the seeds 0x01 * 32 and 0x02 * 32 by that file's key generation, and "
                   "signatures by its signer. valid is the verdict of its verify(); the C++ verifier must agree.",
        "keys": [key.to_json() for key in keys],
        "cases": cases,
    }
    with open(path or _data_path("fndsa_512_python.json"), "w", encoding="utf8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")


def write_bench_data(path, count=128):
    """Write the input of the FNDSAVerify benchmark: the public key of the first fixed test key,
    then count times a 32-byte message SHA256(8-byte little-endian i) and its 666-byte signature.
    Run in test/functional: python3 -c 'from test_framework.fndsa import write_bench_data;
    write_bench_data("../../src/bench/data/fndsa_512_verify.raw")'"""
    key = SecretKey.from_json(_load("fndsa_512_python.json")["keys"][0])
    out = key.public_key()
    for i in range(count):
        msg = hashlib.sha256(i.to_bytes(8, "little")).digest()
        out += msg + key.sign(msg)
    with open(path, "wb") as f:
        f.write(out)


def write_script_vectors(path=None):
    """Write src/test/data/fndsa_512_script.json: signatures for the spends of
    src/test/checkfndsa_tests.cpp, which has no signer. The transaction is the one of P2MRSpend
    there: version 2, lock time 0, one input spending output 3 of the transaction id 7 with
    sequence 0xffffffff, one output of 99,000 sat to OP_TRUE; the spent output holds 100,000 sat in
    a P2MR output whose tree is the leaf and the sibling hash 1. Each entry has the leaf script,
    the message (BIP 342 signature hash with the given hash type and key version) and the
    signature, with the hash type byte appended unless it is SIGHASH_DEFAULT. Run in
    test/functional: python3 -c 'from test_framework.fndsa import write_script_vectors; write_script_vectors()'"""
    from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut
    from test_framework.script import (CScript, FNDSA_KEY_VERSION, OP_2, OP_CHECKFNDSA, OP_NOT, OP_PUSHDATA4,
                                       OP_TRUE, OP_VERIFY, SLHDSA_KEY_VERSION, TaggedHash, TaprootSignatureHash)
    from test_framework.messages import ser_string
    keys = [SecretKey.from_json(d) for d in _load("fndsa_512_python.json")["keys"]]
    pk = keys[0].public_key()
    leaf = bytes(CScript([pk, OP_CHECKFNDSA]))
    pushdata4 = bytes([OP_PUSHDATA4]) + len(pk).to_bytes(4, "little") + pk + bytes([OP_CHECKFNDSA])
    scripts = {
        "leaf": leaf,
        "negated": bytes(CScript([pk, OP_CHECKFNDSA, OP_NOT])),
        "pushdata4": pushdata4,
        "two_checks": bytes(CScript([pk, OP_CHECKFNDSA, OP_VERIFY, pk, OP_CHECKFNDSA])),
    }

    def sighash(script, hash_type, key_version):
        leaf_hash = TaggedHash("TapLeaf", bytes([0xc0]) + ser_string(script))
        sibling = bytes([1]) + bytes(31)
        root = TaggedHash("TapBranch", min(leaf_hash, sibling) + max(leaf_hash, sibling))
        prevout = CTxOut(100_000, CScript([OP_2, root]))
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = 0
        tx.vin = [CTxIn(COutPoint(7, 3), b"", 0xffffffff)]
        tx.vout = [CTxOut(99_000, CScript([OP_TRUE]))]
        return TaprootSignatureHash(tx, [prevout], hash_type, 0, scriptpath=True, leaf_script=script, leaf_ver=0xc0,
                                    codeseparator_pos=0xffffffff, key_version=key_version)

    entries = []

    def add(name, script_name, key, hash_type, key_version):
        msg = sighash(scripts[script_name], hash_type, key_version)
        sig = key.sign(msg) + (bytes([hash_type]) if hash_type else b"")
        entries.append({"name": name, "script": scripts[script_name].hex(), "hash_type": hash_type,
                        "key_version": key_version, "sighash": msg.hex(), "sig": sig.hex()})

    add("default", "leaf", keys[0], 0, FNDSA_KEY_VERSION)
    for hash_type in (1, 2, 3, 0x81, 0x82, 0x83):
        add(f"hash_type_{hash_type}", "leaf", keys[0], hash_type, FNDSA_KEY_VERSION)
    for key_version in (0, 1, SLHDSA_KEY_VERSION, 3, 4):
        add(f"key_version_{key_version}", "leaf", keys[0], 0, key_version)
    add("other_key", "leaf", keys[1], 0, FNDSA_KEY_VERSION)
    for name in ("negated", "pushdata4", "two_checks"):
        add(name, name, keys[0], 0, FNDSA_KEY_VERSION)
    doc = {
        "comment": "Made by write_script_vectors() in test/functional/test_framework/fndsa.py with the first key of "
                   "fndsa_512_python.json (other_key: the second). See there for the transaction.",
        "public_key": pk.hex(),
        "vectors": entries,
    }
    with open(path or _data_path("fndsa_512_script.json"), "w", encoding="utf8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")


# Table 3.2: (mu, sigma', randombytes, z) for SamplerZ with sigma_min = 1.277833697.
SAMPLERZ_KAT = [
    (-91.90471153063714, 1.7037990414754918, "0fc5442ff043d66e91d1eacac64ea5450a22941edc6c", -92),
    (-8.322564895434937, 1.7037990414754918, "f4da0f8d8444d1a77265c2ef6f98bbbb4bee7db8d9b3", -8),
    (-19.096516109216804, 1.7035823083824078, "db47f6d7fb9b19f25c36d6b9334d477a8bc0be68145d", -20),
    (-11.335543982423326, 1.7035823083824078, "ae41b4f5209665c74d00dcc1a8168a7bb516b3190cb42c1ded26cd52aed770eca7dd334e0547bcc3c163ce0b", -12),
    (7.9386734193997555, 1.6984647769450156, "31054166c1012780c603ae9b833cec73f2f41ca5807cc89c92158834632f9b1555", 8),
    (-28.990850086867255, 1.6984647769450156, "737e9d68a50a06dbbc6477", -30),
    (-9.071257914091655, 1.6980782114808988, "a98ddd14bf0bf22061d632", -10),
    (-43.88754568839566, 1.6980782114808988, "3cbf6818a68f7ab9991514", -41),
    (-58.17435547946095, 1.7010983419195522, "6f8633f5bfa5d26848668e3d5ddd46958e97630410587c", -61),
    (-43.58664906684732, 1.7010983419195522, "272bc6c25f5c5ee53f83c43a361fbc7cc91dc783e20a", -46),
    (-34.70565203313315, 1.7009387219711465, "45443c59574c2c3b07e2e1d9071e6d133dbe32754b0a", -34),
    (-44.36009577368896, 1.7009387219711465, "6ac116ed60c258e2cbaeab728c4823e6da36e18d08da5d0cc104e21cc7fd1f5ca8d9dbb675266c928448059e", -44),
    (-21.783037079346236, 1.6958406126012802, "68163bc1e2cbf3e18e7426", -23),
    (-39.68827784633828, 1.6958406126012802, "d6a1b51d76222a705a0259", -40),
    (-18.488607061056847, 1.6955259305261838, "f0523bfaa8a394bf4ea5c10f842366fde286d6a30803", -22),
    (-48.39610939101591, 1.6955259305261838, "87bd87e63374cee62127fc6931104aab64f136a0485b", -50),
]


class TestFrameworkFNDSA(unittest.TestCase):
    def test_samplerz_kat(self):
        """Table 3.2 of the specification: each vector uses exactly its random bytes."""
        for mu, sigma_prime, rb, z in SAMPLERZ_KAT:
            src = FixedBytes(bytes.fromhex(rb))
            self.assertEqual(sampler_z(mu, sigma_prime, src), z)
            self.assertEqual(src.pos, len(src.data))

    def test_fft(self):
        a = [((i * 7919) % 201) - 100 for i in range(N)]
        b = [((i * 104729) % 31) - 15 for i in range(N)]
        self.assertEqual([round(x) for x in ifft(mul(fft(a), fft(b)))], poly_mul(a, b))
        f0, f1 = split_fft(fft(a))
        self.assertEqual([round(x) for x in ifft(f0)], a[0::2])
        self.assertEqual([round(x) for x in ifft(f1)], a[1::2])

    def test_compress(self):
        s = [((i * 7919) % 401) - 200 for i in range(N)]
        self.assertEqual(decompress(compress(s, 8 * COMPRESSED_SIZE), 8 * COMPRESSED_SIZE), s)
        self.assertIsNone(compress([MAX_S2 + 1] + [0] * (N - 1), 8 * COMPRESSED_SIZE))
        self.assertIsNone(compress([400] * N, 8 * COMPRESSED_SIZE))

    def test_official_kats(self):
        """The 100 official Falcon-512 signatures, moved into the padded format, verify."""
        vectors = _load("fndsa_512_kat.json")["vectors"]
        self.assertEqual(len(vectors), 100)
        for v in vectors:
            sig = bytes.fromhex(v["sig"])
            self.assertEqual(sig[0], 0x29)
            padded = (bytes([SIG_HEADER]) + bytes.fromhex(v["nonce"]) + sig[1:]).ljust(SIG_SIZE, b"\0")
            pk, msg = bytes.fromhex(v["pk"]), bytes.fromhex(v["msg"])
            self.assertTrue(verify(pk, msg, padded))
            self.assertFalse(verify(pk, msg + b"\0", padded))

    def test_python_vectors(self):
        """The cases that the C++ unit tests also check, with the same verdicts."""
        doc = _load("fndsa_512_python.json")
        keys = {k["pk"]: k for k in doc["keys"]}
        for t in doc["cases"]:
            self.assertIn(t["pk"], keys)
            self.assertEqual(verify(bytes.fromhex(t["pk"]), bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"])), t["valid"], t["comment"])

    def test_fixed_keys(self):
        """The fixed test keys satisfy the NTRU equation, and sign and verify."""
        for d in _load("fndsa_512_python.json")["keys"]:
            key = SecretKey.from_json(d)
            sig = key.sign(b"test")
            self.assertTrue(verify(key.public_key(), b"test", sig))
            self.assertFalse(verify(key.public_key(), b"tesu", sig))
