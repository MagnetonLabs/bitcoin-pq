# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only implementation of ML-DSA (FIPS 204, August 2024) for ML-DSA-44.

Written directly from the NIST FIPS 204 specification. Function names follow the
algorithms of the specification and every docstring cites the algorithm number.
Bit strings are lists of 0 and 1, as in the specification. SHAKE128 and SHAKE256
come from Python's hashlib. Only the ML-DSA-44 parameter set and the pure
(not pre-hash) variant are supported.

WARNING: This code is slow and not constant time. Do not use for anything but tests."""

import hashlib
import hmac
import json
import os
import unittest

# Parameter set ML-DSA-44 (FIPS 204, Table 1).
Q = 8380417
ZETA = 1753
D = 13
TAU = 39
LAMBDA = 128
GAMMA1 = 1 << 17
GAMMA2 = (Q - 1) // 88
K = 4
L = 4
ETA = 2
BETA = TAU * ETA
OMEGA = 80

PK_SIZE = 32 + 32 * K * ((Q - 1).bit_length() - D)
SK_SIZE = 32 + 32 + 64 + 32 * ((K + L) * (2 * ETA).bit_length() + D * K)
SIG_SIZE = LAMBDA // 4 + L * 32 * (1 + (GAMMA1 - 1).bit_length()) + OMEGA + K
assert (PK_SIZE, SK_SIZE, SIG_SIZE) == (1312, 2560, 2420)


class _XOF:
    """An incremental reader of SHAKE output (H.Init/Absorb/Squeeze or G.Init/Absorb/Squeeze, Section 3.7)."""

    def __init__(self, fn, data):
        self.fn = fn(data)
        self.pos = 0
        self.buf = b""

    def squeeze(self, n):
        while self.pos + n > len(self.buf):
            self.buf = self.fn.digest(max(2 * len(self.buf), 1024))
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out


def H(s, length):
    """H: SHAKE256 (Section 3.7)."""
    return hashlib.shake_256(s).digest(length)


def integer_to_bits(x, alpha):
    """IntegerToBits (Algorithm 9)."""
    y = []
    for _ in range(alpha):
        y.append(x % 2)
        x //= 2
    return y


def bits_to_integer(y, alpha):
    """BitsToInteger (Algorithm 10)."""
    x = 0
    for i in range(1, alpha + 1):
        x = 2 * x + y[alpha - i]
    return x


def integer_to_bytes(x, alpha):
    """IntegerToBytes (Algorithm 11)."""
    y = []
    for _ in range(alpha):
        y.append(x % 256)
        x //= 256
    return bytes(y)


def bits_to_bytes(y):
    """BitsToBytes (Algorithm 12)."""
    z = [0] * ((len(y) + 7) // 8)
    for i, bit in enumerate(y):
        z[i // 8] += bit << (i % 8)
    return bytes(z)


def bytes_to_bits(z):
    """BytesToBits (Algorithm 13)."""
    y = []
    for byte in z:
        for _ in range(8):
            y.append(byte % 2)
            byte //= 2
    return y


def coeff_from_three_bytes(b0, b1, b2):
    """CoeffFromThreeBytes (Algorithm 14)."""
    if b2 > 127:
        b2 -= 128
    z = (b2 << 16) + (b1 << 8) + b0
    return z if z < Q else None


def coeff_from_half_byte(b):
    """CoeffFromHalfByte (Algorithm 15) for eta = 2."""
    return 2 - (b % 5) if b < 15 else None


def simple_bit_pack(w, b):
    """SimpleBitPack (Algorithm 16)."""
    z = []
    for c in w:
        z += integer_to_bits(c, b.bit_length())
    return bits_to_bytes(z)


def bit_pack(w, a, b):
    """BitPack (Algorithm 17)."""
    z = []
    for c in w:
        z += integer_to_bits(b - c, (a + b).bit_length())
    return bits_to_bytes(z)


def simple_bit_unpack(v, b):
    """SimpleBitUnpack (Algorithm 18)."""
    c = b.bit_length()
    z = bytes_to_bits(v)
    return [bits_to_integer(z[i * c:(i + 1) * c], c) for i in range(256)]


def bit_unpack(v, a, b):
    """BitUnpack (Algorithm 19)."""
    c = (a + b).bit_length()
    z = bytes_to_bits(v)
    return [b - bits_to_integer(z[i * c:(i + 1) * c], c) for i in range(256)]


def hint_bit_pack(h):
    """HintBitPack (Algorithm 20)."""
    y = [0] * (OMEGA + K)
    index = 0
    for i in range(K):
        for j in range(256):
            if h[i][j] != 0:
                y[index] = j
                index += 1
        y[OMEGA + i] = index
    return bytes(y)


def hint_bit_unpack(y):
    """HintBitUnpack (Algorithm 21). Returns None for a malformed hint."""
    h = [[0] * 256 for _ in range(K)]
    index = 0
    for i in range(K):
        if y[OMEGA + i] < index or y[OMEGA + i] > OMEGA:
            return None
        first = index
        while index < y[OMEGA + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, OMEGA):
        if y[i] != 0:
            return None
    return h


T1_BITS = (Q - 1).bit_length() - D


def pk_encode(rho, t1):
    """pkEncode (Algorithm 22)."""
    pk = rho
    for i in range(K):
        pk += simple_bit_pack(t1[i], (1 << T1_BITS) - 1)
    return pk


def pk_decode(pk):
    """pkDecode (Algorithm 23)."""
    rho = pk[:32]
    size = 32 * T1_BITS
    t1 = [simple_bit_unpack(pk[32 + i * size:32 + (i + 1) * size], (1 << T1_BITS) - 1) for i in range(K)]
    return rho, t1


def sk_encode(rho, key, tr, s1, s2, t0):
    """skEncode (Algorithm 24)."""
    sk = rho + key + tr
    for i in range(L):
        sk += bit_pack(s1[i], ETA, ETA)
    for i in range(K):
        sk += bit_pack(s2[i], ETA, ETA)
    for i in range(K):
        sk += bit_pack(t0[i], (1 << (D - 1)) - 1, 1 << (D - 1))
    return sk


def sk_decode(sk):
    """skDecode (Algorithm 25)."""
    rho, key, tr = sk[:32], sk[32:64], sk[64:128]
    pos = 128
    eta_size = 32 * (2 * ETA).bit_length()
    s1, s2, t0 = [], [], []
    for _ in range(L):
        s1.append(bit_unpack(sk[pos:pos + eta_size], ETA, ETA))
        pos += eta_size
    for _ in range(K):
        s2.append(bit_unpack(sk[pos:pos + eta_size], ETA, ETA))
        pos += eta_size
    for _ in range(K):
        t0.append(bit_unpack(sk[pos:pos + 32 * D], (1 << (D - 1)) - 1, 1 << (D - 1)))
        pos += 32 * D
    return rho, key, tr, s1, s2, t0


Z_SIZE = 32 * (1 + (GAMMA1 - 1).bit_length())


def sig_encode(c_tilde, z, h):
    """sigEncode (Algorithm 26). z is given with coefficients in mod+- form."""
    sigma = c_tilde
    for i in range(L):
        sigma += bit_pack(z[i], GAMMA1 - 1, GAMMA1)
    return sigma + hint_bit_pack(h)


def sig_decode(sigma):
    """sigDecode (Algorithm 27)."""
    c_tilde = sigma[:LAMBDA // 4]
    pos = LAMBDA // 4
    z = []
    for _ in range(L):
        z.append(bit_unpack(sigma[pos:pos + Z_SIZE], GAMMA1 - 1, GAMMA1))
        pos += Z_SIZE
    return c_tilde, z, hint_bit_unpack(sigma[pos:])


def w1_encode(w1):
    """w1Encode (Algorithm 28)."""
    out = b""
    for i in range(K):
        out += simple_bit_pack(w1[i], (Q - 1) // (2 * GAMMA2) - 1)
    return out


def sample_in_ball(rho):
    """SampleInBall (Algorithm 29)."""
    c = [0] * 256
    ctx = _XOF(hashlib.shake_256, rho)
    h = bytes_to_bits(ctx.squeeze(8))
    for i in range(256 - TAU, 256):
        j = ctx.squeeze(1)[0]
        while j > i:
            j = ctx.squeeze(1)[0]
        c[i] = c[j]
        c[j] = (-1) ** h[i + TAU - 256]
    return c


def rej_ntt_poly(rho):
    """RejNTTPoly (Algorithm 30)."""
    a = []
    ctx = _XOF(hashlib.shake_128, rho)
    while len(a) < 256:
        s = ctx.squeeze(3)
        coeff = coeff_from_three_bytes(s[0], s[1], s[2])
        if coeff is not None:
            a.append(coeff)
    return a


def rej_bounded_poly(rho):
    """RejBoundedPoly (Algorithm 31)."""
    a = []
    ctx = _XOF(hashlib.shake_256, rho)
    while len(a) < 256:
        z = ctx.squeeze(1)[0]
        z0 = coeff_from_half_byte(z % 16)
        z1 = coeff_from_half_byte(z // 16)
        if z0 is not None:
            a.append(z0)
        if z1 is not None and len(a) < 256:
            a.append(z1)
    return a


def expand_a(rho):
    """ExpandA (Algorithm 32)."""
    return [[rej_ntt_poly(rho + integer_to_bytes(s, 1) + integer_to_bytes(r, 1)) for s in range(L)] for r in range(K)]


def expand_s(rho):
    """ExpandS (Algorithm 33)."""
    s1 = [rej_bounded_poly(rho + integer_to_bytes(r, 2)) for r in range(L)]
    s2 = [rej_bounded_poly(rho + integer_to_bytes(r + L, 2)) for r in range(K)]
    return s1, s2


def expand_mask(rho, mu):
    """ExpandMask (Algorithm 34)."""
    c = 1 + (GAMMA1 - 1).bit_length()
    y = []
    for r in range(L):
        v = H(rho + integer_to_bytes(mu + r, 2), 32 * c)
        y.append(bit_unpack(v, GAMMA1 - 1, GAMMA1))
    return y


def mod_pm(r, alpha):
    """r mod+- alpha: the representative in (-alpha/2, alpha/2] for even alpha, [-(alpha-1)/2, (alpha-1)/2] for odd."""
    r %= alpha
    return r - alpha if r > alpha // 2 else r


def power2round(r):
    """Power2Round (Algorithm 35)."""
    r_plus = r % Q
    r0 = mod_pm(r_plus, 1 << D)
    return (r_plus - r0) >> D, r0


def decompose(r):
    """Decompose (Algorithm 36)."""
    r_plus = r % Q
    r0 = mod_pm(r_plus, 2 * GAMMA2)
    if r_plus - r0 == Q - 1:
        return 0, r0 - 1
    return (r_plus - r0) // (2 * GAMMA2), r0


def high_bits(r):
    """HighBits (Algorithm 37)."""
    return decompose(r)[0]


def low_bits(r):
    """LowBits (Algorithm 38)."""
    return decompose(r)[1]


def make_hint(z, r):
    """MakeHint (Algorithm 39)."""
    return 1 if high_bits(r) != high_bits(r + z) else 0


def use_hint(h, r):
    """UseHint (Algorithm 40)."""
    m = (Q - 1) // (2 * GAMMA2)
    r1, r0 = decompose(r)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


def _brv(k):
    return int(format(k, "08b")[::-1], 2)


ZETAS = [pow(ZETA, _brv(k), Q) for k in range(256)]


def ntt(w):
    """NTT (Algorithm 41)."""
    w_hat = [c % Q for c in w]
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w_hat[j + length] % Q
                w_hat[j + length] = (w_hat[j] - t) % Q
                w_hat[j] = (w_hat[j] + t) % Q
            start += 2 * length
        length //= 2
    return w_hat


def ntt_inv(w_hat):
    """NTT^-1 (Algorithm 42)."""
    w = list(w_hat)
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = (t - w[j + length]) % Q
                w[j + length] = z * w[j + length] % Q
            start += 2 * length
        length *= 2
    f = 8347681
    return [f * c % Q for c in w]


def _add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def _sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def _mul_ntt(a, b):
    """MultiplyNTT (Algorithm 45)."""
    return [x * y % Q for x, y in zip(a, b)]


def _mat_vec_ntt(a_hat, v_hat):
    """MatrixVectorNTT (Algorithm 48)."""
    out = []
    for i in range(K):
        acc = [0] * 256
        for j in range(L):
            acc = _add(acc, _mul_ntt(a_hat[i][j], v_hat[j]))
        out.append(acc)
    return out


def _inf_norm(vec):
    return max(abs(mod_pm(c, Q)) for p in vec for c in p)


def keygen_internal(xi):
    """ML-DSA.KeyGen_internal (Algorithm 6). Returns (pk, sk)."""
    assert len(xi) == 32
    expanded = H(xi + integer_to_bytes(K, 1) + integer_to_bytes(L, 1), 128)
    rho, rho_prime, key = expanded[:32], expanded[32:96], expanded[96:]
    a_hat = expand_a(rho)
    s1, s2 = expand_s(rho_prime)
    t = [_add(ntt_inv(p), s2[i]) for i, p in enumerate(_mat_vec_ntt(a_hat, [ntt(p) for p in s1]))]
    t1 = [[power2round(c)[0] for c in p] for p in t]
    t0 = [[power2round(c)[1] for c in p] for p in t]
    pk = pk_encode(rho, t1)
    tr = H(pk, 64)
    sk = sk_encode(rho, key, tr, s1, s2, t0)
    return pk, sk


def sign_internal(sk, m_prime, rnd, mu=None, check_z=True):
    """ML-DSA.Sign_internal (Algorithm 7). mu may be given directly ("external mu").

    check_z=False skips the rejection on ||z|| (line 23) and exists only to build test vectors
    of signatures that are valid in every other respect."""
    rho, key, tr, s1, s2, t0 = sk_decode(sk)
    s1_hat = [ntt(p) for p in s1]
    s2_hat = [ntt(p) for p in s2]
    t0_hat = [ntt(p) for p in t0]
    a_hat = expand_a(rho)
    if mu is None:
        mu = H(tr + m_prime, 64)  # H(BytesToBits(tr) || M', 64) on bytes
    rho_pp = H(key + rnd + mu, 64)
    kappa = 0
    while True:
        y = expand_mask(rho_pp, kappa)
        w = [ntt_inv(p) for p in _mat_vec_ntt(a_hat, [ntt(p) for p in y])]
        w1 = [[high_bits(c) for c in p] for p in w]
        c_tilde = H(mu + w1_encode(w1), LAMBDA // 4)
        c_hat = ntt(sample_in_ball(c_tilde))
        cs1 = [ntt_inv(_mul_ntt(c_hat, p)) for p in s1_hat]
        cs2 = [ntt_inv(_mul_ntt(c_hat, p)) for p in s2_hat]
        z = [_add(y[i], cs1[i]) for i in range(L)]
        r0 = [[low_bits(c) for c in _sub(w[i], cs2[i])] for i in range(K)]
        kappa += L
        if (check_z and _inf_norm(z) >= GAMMA1 - BETA) or max(abs(c) for p in r0 for c in p) >= GAMMA2 - BETA:
            continue
        if _inf_norm(z) > GAMMA1 - 1:
            continue  # not encodable at all
        ct0 = [ntt_inv(_mul_ntt(c_hat, p)) for p in t0_hat]
        h = [[make_hint((-ct0[i][j]) % Q, (w[i][j] - cs2[i][j] + ct0[i][j]) % Q) for j in range(256)] for i in range(K)]
        if _inf_norm(ct0) >= GAMMA2 or sum(map(sum, h)) > OMEGA:
            continue
        return sig_encode(c_tilde, [[mod_pm(c, Q) for c in p] for p in z], h)


def verify_internal(pk, m_prime, sigma, mu=None, check_z=True):
    """ML-DSA.Verify_internal (Algorithm 8). mu may be given directly ("external mu").

    check_z=False skips the check of ||z|| (line 13) and exists only to show that a test vector
    fails on that check alone."""
    if len(pk) != PK_SIZE or len(sigma) != SIG_SIZE:
        return False
    rho, t1 = pk_decode(pk)
    c_tilde, z, h = sig_decode(sigma)
    if h is None:
        return False
    a_hat = expand_a(rho)
    tr = H(pk, 64)
    if mu is None:
        mu = H(tr + m_prime, 64)  # H(BytesToBits(tr) || M', 64) on bytes
    c_hat = ntt(sample_in_ball(c_tilde))
    az = _mat_vec_ntt(a_hat, [ntt(p) for p in z])
    ct1 = [_mul_ntt(c_hat, ntt([c << D for c in p])) for p in t1]
    w_approx = [ntt_inv(_sub(az[i], ct1[i])) for i in range(K)]
    w1 = [[use_hint(h[i][j], w_approx[i][j]) for j in range(256)] for i in range(K)]
    c_tilde_prime = H(mu + w1_encode(w1), LAMBDA // 4)
    z_ok = _inf_norm([[c % Q for c in p] for p in z]) < GAMMA1 - BETA
    return (z_ok or not check_z) and c_tilde == c_tilde_prime


def _formatted(m, ctx):
    """M' of the pure variant (Algorithm 2, line 10, and Algorithm 3, line 5)."""
    return integer_to_bytes(0, 1) + integer_to_bytes(len(ctx), 1) + ctx + m


def keygen(seed):
    """ML-DSA.KeyGen (Algorithm 1) with the 32 random bytes xi given. Returns (pk, sk)."""
    return keygen_internal(seed)


DERIVATION_TAG = b"bitcoin-pq ML-DSA-44"


def derive_from_bip32_child(secret):
    """Derive an ML-DSA-44 key pair from the 32-byte private key of a hardened BIP 32 child.

    The first 32 bytes of HMAC-SHA512(key=DERIVATION_TAG, data=secret) are the seed xi of
    ML-DSA.KeyGen_internal. Returns (pk, sk) as keygen_internal does."""
    if len(secret) != 32:
        raise ValueError("the child private key must be 32 bytes")
    seed = hmac.new(DERIVATION_TAG, bytes(secret), hashlib.sha512).digest()[:32]
    return keygen_internal(seed)


def sign(sk, m, ctx=b"", rnd=None):
    """ML-DSA.Sign (Algorithm 2). rnd=None is the deterministic variant (32 zero bytes)."""
    if len(ctx) > 255:
        raise ValueError("context too long")
    if rnd is None:
        rnd = bytes(32)
    if len(rnd) != 32:
        raise ValueError("rnd must have 32 bytes")
    return sign_internal(sk, _formatted(m, ctx), rnd)


def verify(pk, m, sigma, ctx=b""):
    """ML-DSA.Verify (Algorithm 3)."""
    if len(ctx) > 255:
        return False
    return verify_internal(pk, _formatted(m, ctx), sigma)


def _vectors(name):
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "..", "src", "test", "data", name)
    with open(path, encoding="utf8") as f:
        return json.load(f)


class TestFrameworkMLDSA(unittest.TestCase):
    """Checks this implementation against the NIST ACVP vectors in src/test/data, which the C++
    unit tests (src/test/mldsa_tests.cpp) also use."""

    def test_acvp_keygen(self):
        vectors = _vectors("mldsa_44_keygen.json")
        self.assertEqual(len(vectors), 25)
        for t in vectors:
            pk, sk = keygen_internal(bytes.fromhex(t["seed"]))
            self.assertEqual(pk.hex(), t["pk"], t["tcId"])
            self.assertEqual(sk.hex(), t["sk"], t["tcId"])

    def test_acvp_siggen(self):
        vectors = _vectors("mldsa_44_siggen.json")
        self.assertEqual(len(vectors), 40)
        for t in vectors:
            sk, rnd = bytes.fromhex(t["sk"]), bytes.fromhex(t["rnd"]) or bytes(32)
            if t["externalMu"]:
                sig = sign_internal(sk, None, rnd, mu=bytes.fromhex(t["mu"]))
            elif t["interface"] == "internal":
                sig = sign_internal(sk, bytes.fromhex(t["message"]), rnd)
            else:
                sig = sign(sk, bytes.fromhex(t["message"]), bytes.fromhex(t["context"]), rnd)
            self.assertEqual(sig.hex(), t["signature"], t["tcId"])

    def test_acvp_sigver(self):
        vectors = _vectors("mldsa_44_sigver.json")
        self.assertEqual(len(vectors), 45)
        for t in vectors:
            pk, sig = bytes.fromhex(t["pk"]), bytes.fromhex(t["signature"])
            if t["externalMu"]:
                result = verify_internal(pk, None, sig, mu=bytes.fromhex(t["mu"]))
            elif t["interface"] == "internal":
                result = verify_internal(pk, bytes.fromhex(t["message"]), sig)
            else:
                result = verify(pk, bytes.fromhex(t["message"]), sig, bytes.fromhex(t["context"]))
            self.assertEqual(result, t["testPassed"], f"{t['tcId']}: {t['reason']}")

    def test_edge_vectors(self):
        for t in _vectors("mldsa_44_edge.json"):
            pk, msg, sig = bytes.fromhex(t["pk"]), bytes.fromhex(t["message"]), bytes.fromhex(t["signature"])
            self.assertEqual(verify(pk, msg, sig), t["testPassed"], t["name"])
            if t.get("validWithoutZCheck"):
                self.assertTrue(verify_internal(pk, _formatted(msg, b""), sig, check_z=False), t["name"])

    def test_sign_verify(self):
        pk, sk = keygen(bytes(range(32)))
        sig = sign(sk, b"Bitcoin", b"ctx")
        self.assertEqual(len(sig), SIG_SIZE)
        self.assertTrue(verify(pk, b"Bitcoin", sig, b"ctx"))
        self.assertFalse(verify(pk, b"Bitcoin", sig))
        self.assertFalse(verify(pk, b"bitcoin", sig, b"ctx"))
        self.assertFalse(verify(pk, b"Bitcoin", sig[:-1], b"ctx"))
        self.assertFalse(verify(pk, b"Bitcoin", sig + b"\x00", b"ctx"))
        self.assertFalse(verify(pk[:-1], b"Bitcoin", sig, b"ctx"))
        self.assertFalse(verify(pk, b"Bitcoin", sig, bytes(256)))
        with self.assertRaises(ValueError):
            sign(sk, b"Bitcoin", bytes(256))
        # Deterministic signing is hedged signing with 32 zero bytes; other rnd values differ.
        self.assertEqual(sign(sk, b"Bitcoin", b"ctx", bytes(32)), sig)
        hedged = sign(sk, b"Bitcoin", b"ctx", b"\x01" * 32)
        self.assertNotEqual(hedged, sig)
        self.assertTrue(verify(pk, b"Bitcoin", hedged, b"ctx"))


if __name__ == '__main__':
    unittest.main()
