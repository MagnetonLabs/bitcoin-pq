# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only implementation of SLH-DSA (FIPS 205) for SLH-DSA-SHA2-128s.

Written directly from the NIST FIPS 205 specification. Function names follow
the algorithms of the specification and every docstring cites the algorithm
number. Only the SLH-DSA-SHA2-128s parameter set is supported.

WARNING: This code is slow (signing takes seconds) and not constant time.
Do not use for anything but tests."""

import hashlib
import hmac
import unittest

# Parameter set SLH-DSA-SHA2-128s (FIPS 205, Table 2).
N = 16        # security parameter, in bytes
H = 63        # total height of the hypertree
D = 7         # number of hypertree layers
HP = 9        # height of each XMSS tree (h')
A = 12        # height of each FORS tree
K = 14        # number of FORS trees
LG_W = 4      # number of bits encoded by each WOTS+ chain
M = 30        # length of the message digest, in bytes
W = 1 << LG_W


def gen_len2(n, lg_w):
    """Compute len2 (Algorithm 1)."""
    w = 1 << lg_w
    len1 = (8 * n + lg_w - 1) // lg_w
    max_checksum = len1 * (w - 1)
    len2 = 1
    capacity = w
    while capacity <= max_checksum:
        len2 += 1
        capacity *= w
    return len2


LEN1 = (8 * N + LG_W - 1) // LG_W   # 32
LEN2 = gen_len2(N, LG_W)            # 3
LEN = LEN1 + LEN2                   # 35

PK_SIZE = 2 * N
SK_SIZE = 4 * N
SIG_SIZE = (1 + K * (1 + A) + H + D * LEN) * N
assert (PK_SIZE, SK_SIZE, SIG_SIZE) == (32, 64, 7856)

# Byte lengths used to split the message digest (Algorithm 19, lines 7-9).
MD_BYTES = (K * A + 7) // 8                 # 21
TREE_BYTES = (H - H // D + 7) // 8          # 7
LEAF_BYTES = (H // D + 7) // 8              # 2
assert MD_BYTES + TREE_BYTES + LEAF_BYTES == M


def to_int(x, n):
    """Convert the first n bytes of x to an integer, big-endian (Algorithm 2)."""
    return int.from_bytes(x[:n], 'big')


def to_byte(x, n):
    """Convert integer x to an n-byte big-endian string (Algorithm 3)."""
    return (x % (1 << (8 * n))).to_bytes(n, 'big')


def base_2b(x, b, out_len):
    """Split byte string x into out_len integers of b bits each (Algorithm 4)."""
    pos = 0
    bits = 0
    total = 0
    baseb = []
    mask = (1 << b) - 1
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[pos]
            pos += 1
            bits += 8
        bits -= b
        baseb.append((total >> bits) & mask)
    return baseb


class ADRS:
    """32-byte hash function address (FIPS 205, section 4.2)."""
    WOTS_HASH = 0
    WOTS_PK = 1
    TREE = 2
    FORS_TREE = 3
    FORS_ROOTS = 4
    WOTS_PRF = 5
    FORS_PRF = 6

    def __init__(self, data=bytes(32)):
        self.a = bytearray(data)

    def copy(self):
        return ADRS(self.a)

    def set_layer_address(self, layer):
        self.a[0:4] = to_byte(layer, 4)

    def set_tree_address(self, tree):
        self.a[4:16] = to_byte(tree, 12)

    def set_type_and_clear(self, typ):
        self.a[16:20] = to_byte(typ, 4)
        self.a[20:32] = bytes(12)

    def set_key_pair_address(self, i):
        self.a[20:24] = to_byte(i, 4)

    def get_key_pair_address(self):
        return to_int(self.a[20:24], 4)

    def set_chain_address(self, i):
        self.a[24:28] = to_byte(i, 4)

    def set_tree_height(self, z):
        self.a[24:28] = to_byte(z, 4)

    def set_hash_address(self, i):
        self.a[28:32] = to_byte(i, 4)

    def set_tree_index(self, i):
        self.a[28:32] = to_byte(i, 4)

    def get_tree_index(self):
        return to_int(self.a[28:32], 4)

    def compressed(self):
        """22-byte compressed address ADRSc (FIPS 205, section 11.2):
        layer (1 byte) || tree address (8 bytes) || type (1 byte) || last 12 bytes."""
        return self.a[3:4] + self.a[8:16] + self.a[19:32]


# SHA2 instantiation of the tweakable hash functions for security category 1
# (FIPS 205, section 11.2.1). PRF, F, H and T_l all hash
# PK.seed || toByte(0, 64 - n) || ADRSc || ..., whose first 64 bytes are a
# whole SHA-256 block; the state after that block is cached per PK.seed.
_seed_cache = [None, None]


def _seeded_sha256(pk_seed):
    if _seed_cache[0] != pk_seed:
        _seed_cache[0] = bytes(pk_seed)
        _seed_cache[1] = hashlib.sha256(pk_seed + bytes(64 - N))
    return _seed_cache[1].copy()


def _tweak_hash(pk_seed, adrs, data):
    h = _seeded_sha256(pk_seed)
    h.update(adrs.compressed())
    h.update(data)
    return h.digest()[:N]


def mgf1_sha256(seed, length):
    """MGF1 with SHA-256 (RFC 8017, appendix B.2.1)."""
    out = b''
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + to_byte(counter, 4)).digest()
        counter += 1
    return out[:length]


def h_msg(r, pk_seed, pk_root, msg):
    """H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)."""
    inner = hashlib.sha256(r + pk_seed + pk_root + msg).digest()
    return mgf1_sha256(r + pk_seed + inner, M)


def prf(pk_seed, sk_seed, adrs):
    """PRF = Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || SK.seed))."""
    return _tweak_hash(pk_seed, adrs, sk_seed)


def prf_msg(sk_prf, opt_rand, msg):
    """PRF_msg = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M))."""
    return hmac.new(sk_prf, opt_rand + msg, hashlib.sha256).digest()[:N]


def f(pk_seed, adrs, m1):
    """F = Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M1))."""
    return _tweak_hash(pk_seed, adrs, m1)


def h(pk_seed, adrs, m2):
    """H = Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M2))."""
    return _tweak_hash(pk_seed, adrs, m2)


def t_l(pk_seed, adrs, ml):
    """T_l = Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M_l))."""
    return _tweak_hash(pk_seed, adrs, ml)


def chain(x, i, s, pk_seed, adrs):
    """Apply F s times to x, starting at chain position i (Algorithm 5)."""
    tmp = x
    for j in range(i, i + s):
        adrs.set_hash_address(j)
        tmp = f(pk_seed, adrs, tmp)
    return tmp


def wots_pkgen(sk_seed, pk_seed, adrs):
    """Generate a WOTS+ public key (Algorithm 6)."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(ADRS.WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    tmp = b''
    for i in range(LEN):
        sk_adrs.set_chain_address(i)
        sk = prf(pk_seed, sk_seed, sk_adrs)
        adrs.set_chain_address(i)
        tmp += chain(sk, 0, W - 1, pk_seed, adrs)
    wotspk_adrs = adrs.copy()
    wotspk_adrs.set_type_and_clear(ADRS.WOTS_PK)
    wotspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return t_l(pk_seed, wotspk_adrs, tmp)


def _wots_message(m):
    """Lines 1-7 of Algorithms 7 and 8: base-w message plus checksum."""
    msg = base_2b(m, LG_W, LEN1)
    csum = 0
    for i in range(LEN1):
        csum += W - 1 - msg[i]
    csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8
    msg += base_2b(to_byte(csum, (LEN2 * LG_W + 7) // 8), LG_W, LEN2)
    return msg


def wots_sign(m, sk_seed, pk_seed, adrs):
    """Generate a WOTS+ signature on an n-byte message (Algorithm 7)."""
    msg = _wots_message(m)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(ADRS.WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sig = b''
    for i in range(LEN):
        sk_adrs.set_chain_address(i)
        sk = prf(pk_seed, sk_seed, sk_adrs)
        adrs.set_chain_address(i)
        sig += chain(sk, 0, msg[i], pk_seed, adrs)
    return sig


def wots_pk_from_sig(sig, m, pk_seed, adrs):
    """Compute a WOTS+ public key from a message and its signature (Algorithm 8)."""
    msg = _wots_message(m)
    tmp = b''
    for i in range(LEN):
        adrs.set_chain_address(i)
        tmp += chain(sig[i * N:(i + 1) * N], msg[i], W - 1 - msg[i], pk_seed, adrs)
    wotspk_adrs = adrs.copy()
    wotspk_adrs.set_type_and_clear(ADRS.WOTS_PK)
    wotspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return t_l(pk_seed, wotspk_adrs, tmp)


def xmss_node(sk_seed, i, z, pk_seed, adrs):
    """Compute the root of a Merkle subtree of WOTS+ public keys (Algorithm 9)."""
    if z == 0:
        adrs.set_type_and_clear(ADRS.WOTS_HASH)
        adrs.set_key_pair_address(i)
        return wots_pkgen(sk_seed, pk_seed, adrs)
    lnode = xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    rnode = xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.set_type_and_clear(ADRS.TREE)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return h(pk_seed, adrs, lnode + rnode)


def xmss_sign(m, sk_seed, idx, pk_seed, adrs):
    """Generate an XMSS signature (Algorithm 10)."""
    auth = b''
    for j in range(HP):
        k = (idx >> j) ^ 1
        auth += xmss_node(sk_seed, k, j, pk_seed, adrs)
    adrs.set_type_and_clear(ADRS.WOTS_HASH)
    adrs.set_key_pair_address(idx)
    sig = wots_sign(m, sk_seed, pk_seed, adrs)
    return sig + auth


def xmss_pk_from_sig(idx, sig_xmss, m, pk_seed, adrs):
    """Compute an XMSS public key from an XMSS signature (Algorithm 11)."""
    adrs.set_type_and_clear(ADRS.WOTS_HASH)
    adrs.set_key_pair_address(idx)
    sig = sig_xmss[:LEN * N]
    auth = sig_xmss[LEN * N:]
    node = wots_pk_from_sig(sig, m, pk_seed, adrs)
    adrs.set_type_and_clear(ADRS.TREE)
    adrs.set_tree_index(idx)
    for k in range(HP):
        adrs.set_tree_height(k + 1)
        auth_k = auth[k * N:(k + 1) * N]
        if (idx >> k) % 2 == 0:
            adrs.set_tree_index(adrs.get_tree_index() // 2)
            node = h(pk_seed, adrs, node + auth_k)
        else:
            adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
            node = h(pk_seed, adrs, auth_k + node)
    return node


XMSS_SIG_SIZE = (LEN + HP) * N


def ht_sign(m, sk_seed, pk_seed, idx_tree, idx_leaf):
    """Generate a hypertree signature (Algorithm 12)."""
    adrs = ADRS()
    adrs.set_tree_address(idx_tree)
    sig_tmp = xmss_sign(m, sk_seed, idx_leaf, pk_seed, adrs)
    sig_ht = sig_tmp
    root = xmss_pk_from_sig(idx_leaf, sig_tmp, m, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree = idx_tree >> HP
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp = xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
        sig_ht += sig_tmp
        if j < D - 1:
            root = xmss_pk_from_sig(idx_leaf, sig_tmp, root, pk_seed, adrs)
    return sig_ht


def ht_verify(m, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root):
    """Verify a hypertree signature (Algorithm 13)."""
    adrs = ADRS()
    adrs.set_tree_address(idx_tree)
    sig_tmp = sig_ht[:XMSS_SIG_SIZE]
    node = xmss_pk_from_sig(idx_leaf, sig_tmp, m, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree = idx_tree >> HP
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp = sig_ht[j * XMSS_SIG_SIZE:(j + 1) * XMSS_SIG_SIZE]
        node = xmss_pk_from_sig(idx_leaf, sig_tmp, node, pk_seed, adrs)
    return node == pk_root


def fors_skgen(sk_seed, pk_seed, adrs, idx):
    """Generate a FORS private-key value (Algorithm 14)."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(ADRS.FORS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sk_adrs.set_tree_index(idx)
    return prf(pk_seed, sk_seed, sk_adrs)


def fors_node(sk_seed, i, z, pk_seed, adrs):
    """Compute the root of a Merkle subtree of FORS public values (Algorithm 15)."""
    if z == 0:
        sk = fors_skgen(sk_seed, pk_seed, adrs, i)
        adrs.set_tree_height(0)
        adrs.set_tree_index(i)
        return f(pk_seed, adrs, sk)
    lnode = fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    rnode = fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return h(pk_seed, adrs, lnode + rnode)


def fors_sign(md, sk_seed, pk_seed, adrs):
    """Generate a FORS signature (Algorithm 16)."""
    sig_fors = b''
    indices = base_2b(md, A, K)
    for i in range(K):
        sig_fors += fors_skgen(sk_seed, pk_seed, adrs, (i << A) + indices[i])
        for j in range(A):
            s = (indices[i] >> j) ^ 1
            sig_fors += fors_node(sk_seed, (i << (A - j)) + s, j, pk_seed, adrs)
    return sig_fors


def fors_pk_from_sig(sig_fors, md, pk_seed, adrs):
    """Compute a FORS public key from a FORS signature (Algorithm 17)."""
    indices = base_2b(md, A, K)
    root = b''
    for i in range(K):
        offset = i * (A + 1) * N
        sk = sig_fors[offset:offset + N]
        auth = sig_fors[offset + N:offset + (A + 1) * N]
        adrs.set_tree_height(0)
        adrs.set_tree_index((i << A) + indices[i])
        node = f(pk_seed, adrs, sk)
        for j in range(A):
            adrs.set_tree_height(j + 1)
            auth_j = auth[j * N:(j + 1) * N]
            if (indices[i] >> j) % 2 == 0:
                adrs.set_tree_index(adrs.get_tree_index() // 2)
                node = h(pk_seed, adrs, node + auth_j)
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                node = h(pk_seed, adrs, auth_j + node)
        root += node
    forspk_adrs = adrs.copy()
    forspk_adrs.set_type_and_clear(ADRS.FORS_ROOTS)
    forspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return t_l(pk_seed, forspk_adrs, root)


def keygen_internal(sk_seed, sk_prf, pk_seed):
    """Generate an SLH-DSA key pair from seeds (Algorithm 18).

    Returns (sk, pk) with sk = SK.seed || SK.prf || PK.seed || PK.root and
    pk = PK.seed || PK.root."""
    if len(sk_seed) != N or len(sk_prf) != N or len(pk_seed) != N:
        raise ValueError("seeds must be %d bytes" % N)
    sk_seed, sk_prf, pk_seed = bytes(sk_seed), bytes(sk_prf), bytes(pk_seed)
    adrs = ADRS()
    adrs.set_layer_address(D - 1)
    pk_root = xmss_node(sk_seed, 0, HP, pk_seed, adrs)
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


# Domain separation tag for keys that a wallet derives from a BIP 32 child key (doc/pq/spec.md).
DERIVATION_TAG = b"bitcoin-pq SLH-DSA-SHA2-128s"


def derive_from_bip32_child(secret):
    """Derive an SLH-DSA key pair from the 32-byte private key of a hardened BIP 32 child.

    The first 48 bytes of HMAC-SHA512(key=DERIVATION_TAG, data=secret) are SK.seed, SK.prf and
    PK.seed. Returns (sk, pk) as keygen_internal does."""
    if len(secret) != 32:
        raise ValueError("the child private key must be 32 bytes")
    seeds = hmac.new(DERIVATION_TAG, bytes(secret), hashlib.sha512).digest()
    return keygen_internal(seeds[:N], seeds[N:2 * N], seeds[2 * N:3 * N])


def _split_digest(digest):
    """Lines 7-12 of Algorithm 19 (and lines 10-15 of Algorithm 20)."""
    md = digest[:MD_BYTES]
    tmp_idx_tree = digest[MD_BYTES:MD_BYTES + TREE_BYTES]
    tmp_idx_leaf = digest[MD_BYTES + TREE_BYTES:MD_BYTES + TREE_BYTES + LEAF_BYTES]
    idx_tree = to_int(tmp_idx_tree, TREE_BYTES) % (1 << (H - H // D))
    idx_leaf = to_int(tmp_idx_leaf, LEAF_BYTES) % (1 << (H // D))
    return md, idx_tree, idx_leaf


def sign_internal(msg, sk, addrnd=None):
    """Generate an SLH-DSA signature (Algorithm 19).

    addrnd=None selects the deterministic variant (opt_rand = PK.seed)."""
    if len(sk) != SK_SIZE:
        raise ValueError("secret key must be %d bytes" % SK_SIZE)
    if addrnd is not None and len(addrnd) != N:
        raise ValueError("addrnd must be %d bytes" % N)
    sk = bytes(sk)
    msg = bytes(msg)
    sk_seed, sk_prf, pk_seed, pk_root = sk[:N], sk[N:2 * N], sk[2 * N:3 * N], sk[3 * N:]
    adrs = ADRS()
    opt_rand = pk_seed if addrnd is None else bytes(addrnd)
    r = prf_msg(sk_prf, opt_rand, msg)
    digest = h_msg(r, pk_seed, pk_root, msg)
    md, idx_tree, idx_leaf = _split_digest(digest)
    adrs.set_tree_address(idx_tree)
    adrs.set_type_and_clear(ADRS.FORS_TREE)
    adrs.set_key_pair_address(idx_leaf)
    sig_fors = fors_sign(md, sk_seed, pk_seed, adrs)
    pk_fors = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    sig_ht = ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)
    sig = r + sig_fors + sig_ht
    assert len(sig) == SIG_SIZE
    return sig


def verify_internal(msg, sig, pk):
    """Verify an SLH-DSA signature (Algorithm 20). Returns a bool."""
    if len(sig) != SIG_SIZE or len(pk) != PK_SIZE:
        return False
    sig = bytes(sig)
    msg = bytes(msg)
    pk_seed, pk_root = bytes(pk[:N]), bytes(pk[N:])
    adrs = ADRS()
    r = sig[:N]
    sig_fors = sig[N:(1 + K * (1 + A)) * N]
    sig_ht = sig[(1 + K * (1 + A)) * N:]
    digest = h_msg(r, pk_seed, pk_root, msg)
    md, idx_tree, idx_leaf = _split_digest(digest)
    adrs.set_tree_address(idx_tree)
    adrs.set_type_and_clear(ADRS.FORS_TREE)
    adrs.set_key_pair_address(idx_leaf)
    pk_fors = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    return ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)


def _pure_message(msg, ctx):
    """M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M (Algorithms 22 and 24)."""
    return to_byte(0, 1) + to_byte(len(ctx), 1) + bytes(ctx) + bytes(msg)


def sign(msg, sk, ctx=b"", addrnd=None):
    """Generate a pure SLH-DSA signature with context string ctx (Algorithm 22).

    addrnd=None selects the deterministic variant; otherwise addrnd is the
    n-byte additional randomness of the hedged variant."""
    if len(ctx) > 255:
        raise ValueError("context string longer than 255 bytes")
    return sign_internal(_pure_message(msg, ctx), sk, addrnd)


def verify(msg, sig, pk, ctx=b""):
    """Verify a pure SLH-DSA signature with context string ctx (Algorithm 24)."""
    if len(ctx) > 255:
        return False
    return verify_internal(_pure_message(msg, ctx), sig, pk)


class TestFrameworkSLHDSA(unittest.TestCase):
    # NIST ACVP SLH-DSA-keyGen-FIPS205, parameter set SLH-DSA-SHA2-128s, tcId 1.
    SK_SEED = bytes.fromhex("1010a04fbdbbe331ef54e52b4e58bcb0")
    SK_PRF = bytes.fromhex("0a7334ac5998af386cd155d989d6246c")
    PK_SEED = bytes.fromhex("50db57e8f03f02b7c670e4611f07c8cf")
    PK = bytes.fromhex("50db57e8f03f02b7c670e4611f07c8cf3c91e93cd3e8586312337465d64b2056")
    MSG = b"Bitcoin"
    CTX = b"slhdsa test"
    # SHA-256 of sign(MSG, sk, CTX) (deterministic) under the key above.
    SIG_SHA256 = "43cd55c43e6989bb720762a8b291176f6df9f87ee2ab0642987a32d2faa98b20"

    @classmethod
    def setUpClass(cls):
        cls.sk, cls.pk = keygen_internal(cls.SK_SEED, cls.SK_PRF, cls.PK_SEED)
        cls.sig = sign(cls.MSG, cls.sk, cls.CTX)

    def test_keygen_kat(self):
        self.assertEqual(self.pk, self.PK)
        self.assertEqual(self.sk, self.SK_SEED + self.SK_PRF + self.PK)

    def test_derive_from_bip32_child(self):
        # The same vectors as pqkey_tests/derivation_vectors in the C++ unit tests.
        for secret, pk in (
            ("01" * 32, "c2c2241235f7a5539bbb85b9ef97ca72609212f0978cfa0538f8632a2b8ae261"),
            ("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140", "906b9928fc6abe73bf21961f80985bfedfcbf4f0612465040c7e4ee71c9e0a1c"),
            (hashlib.sha256(b"pqkey/3").hexdigest(), "116db5f3755126ea2bb528e75d96195a72cb3a47c7b5e51aba02936255072033"),
        ):
            sk, derived = derive_from_bip32_child(bytes.fromhex(secret))
            self.assertEqual(derived.hex(), pk)
            self.assertEqual(sk[2 * N:], derived)
        # The seeds are the first 48 bytes of the HMAC, in the order SK.seed, SK.prf, PK.seed.
        seeds = hmac.new(b"bitcoin-pq SLH-DSA-SHA2-128s", bytes([1] * 32), hashlib.sha512).digest()
        self.assertEqual(derive_from_bip32_child(bytes([1] * 32))[0][:3 * N], seeds[:3 * N])
        with self.assertRaises(ValueError):
            derive_from_bip32_child(bytes(31))

    def test_sign_deterministic_digest(self):
        self.assertEqual(len(self.sig), SIG_SIZE)
        self.assertEqual(hashlib.sha256(self.sig).hexdigest(), self.SIG_SHA256)

    def test_sign_verify(self):
        self.assertTrue(verify(self.MSG, self.sig, self.pk, self.CTX))
        # The pure variant is the internal one applied to the encoded message.
        self.assertTrue(verify_internal(_pure_message(self.MSG, self.CTX), self.sig, self.pk))
        with self.assertRaises(ValueError):
            sign(self.MSG, self.sk, bytes(256))

    def test_verify_rejects(self):
        sig, pk, msg, ctx = self.sig, self.pk, self.MSG, self.CTX

        def flip(b, pos):
            return b[:pos // 8] + bytes([b[pos // 8] ^ (1 << (pos % 8))]) + b[pos // 8 + 1:]

        # Flipped bits in R, SIG_FORS and SIG_HT, in the message and in the public key.
        for pos in (0, 8 * N + 3, 8 * (N + K * (A + 1) * N) + 5, 8 * SIG_SIZE - 1):
            self.assertFalse(verify(msg, flip(sig, pos), pk, ctx))
        self.assertFalse(verify(flip(msg, 0), sig, pk, ctx))
        self.assertFalse(verify(msg, sig, flip(pk, 0), ctx))
        self.assertFalse(verify(msg, sig, flip(pk, 8 * PK_SIZE - 1), ctx))
        # Wrong context strings.
        self.assertFalse(verify(msg, sig, pk))
        self.assertFalse(verify(msg, sig, pk, ctx + b"\x00"))
        self.assertFalse(verify(msg, sig, pk, bytes(256)))
        # Truncated and extended signatures, wrong-length public keys.
        self.assertFalse(verify(msg, sig[:-1], pk, ctx))
        self.assertFalse(verify(msg, sig + b"\x00", pk, ctx))
        self.assertFalse(verify(msg, b"", pk, ctx))
        self.assertFalse(verify(msg, sig, pk[:-1], ctx))
        self.assertFalse(verify(msg, sig, pk + b"\x00", ctx))
        self.assertFalse(verify_internal(msg, sig, b""))


if __name__ == '__main__':
    unittest.main()
