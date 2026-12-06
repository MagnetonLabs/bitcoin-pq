# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only implementation of SHRINCS.

Written from the draft BIP "SHRINCS: A Compact Hash-Based Signature Scheme" as it
stood on 2026-12-05 (https://github.com/SHRINCS/shrincs-bip, commit 0dc3bf3).
Function names follow the algorithms of that document. The draft is not final.

A SHRINCS key pair has two ways to sign: a stateful one (WOTS+C one-time keys in
a Merkle tree, FXMSS) and a stateless one (SLH-DSA with h=45, d=5, a=13, k=10).

WARNING: This code is slow (a stateless signature takes seconds) and not constant
time. It keeps no state: shrincs_sign uses the counter it is given, and a counter
used twice breaks the key. Do not use for anything but tests."""

import functools
import hashlib
import hmac
import unittest

# Parameters (draft, "Parameters" and "Derived Constants").
N = 16                      # size of every hash value, in bytes
CHAIN_BITS = 4              # bits signed by one Winternitz chain, both WOTS variants
CHAIN_LEN = 1 << CHAIN_BITS
WOTS_TW_CHAIN_COUNT1 = 32   # message chains of WOTS-TW
WOTS_TW_CHAIN_COUNT2 = 3    # checksum chains of WOTS-TW
WOTS_TW_CHAIN_COUNT = WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2
WOTS_TW_CHECKSUM_MAX = WOTS_TW_CHAIN_COUNT1 * (CHAIN_LEN - 1)
WOTS_C_CHAIN_COUNT = 32     # chains of WOTS+C, which has no checksum chains
WOTS_C_CONSTANT_SUM = 240   # required sum of the 32 digits of a WOTS+C signature
SPHX_LAYER_COUNT = 5        # d
SPHX_XMSS_HEIGHT = 9        # h'
SPHX_FORS_HEIGHT = 13       # a
SPHX_FORS_COUNT = 10        # k
FXMSS_HEIGHT = 255          # height of the root of the stateful tree
FXMSS_INDEX_BITS = 64
BXMSS_MAX_DEPTH = 64
FXMSS_SHAPE_UNBALANCED = 0
FXMSS_SHAPE_BALANCED = 1

WOTS_TW_CHAINS_SIZE = WOTS_TW_CHAIN_COUNT * N
WOTS_C_CHAINS_SIZE = WOTS_C_CHAIN_COUNT * N
SPHX_XMSS_SIGNATURE_SIZE = WOTS_TW_CHAINS_SIZE + N * SPHX_XMSS_HEIGHT
HYPERTREE_SIGNATURE_SIZE = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE
FORS_DIGEST_SIZE = (SPHX_FORS_COUNT * SPHX_FORS_HEIGHT + 7) // 8
FORS_SIGNATURE_SIZE = N * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1)
SPHX_TREE_INDEX_BITS = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1)
SPHX_DIGEST_TREE_INDEX_SIZE = (SPHX_TREE_INDEX_BITS + 7) // 8
SPHX_DIGEST_LEAF_INDEX_SIZE = (SPHX_XMSS_HEIGHT + 7) // 8
SPHX_DIGEST_PREFIX_SIZE = FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE
SPHX_SIGNATURE_SIZE = N + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE

PK_SIZE = 48
SK_SIZE = 82
SEED_SIZE = 48
SHRINCS_SL_SIGNATURE_SIZE = 1 + SPHX_SIGNATURE_SIZE
FXMSS_SIGNATURE_SIZE_MIN = 2 + WOTS_C_CHAINS_SIZE + N
FXMSS_SIGNATURE_SIZE_MAX = 2 + WOTS_C_CHAINS_SIZE + N * FXMSS_HEIGHT
SHRINCS_SF_SIGNATURE_SIZE_MIN = 1 + N + 1 + FXMSS_SIGNATURE_SIZE_MIN
SHRINCS_SF_SIGNATURE_SIZE_MAX = 1 + N + 8 + FXMSS_SIGNATURE_SIZE_MAX
assert (SPHX_DIGEST_PREFIX_SIZE, SHRINCS_SL_SIGNATURE_SIZE) == (24, 5777)
assert (SHRINCS_SF_SIGNATURE_SIZE_MIN, SHRINCS_SF_SIGNATURE_SIZE_MAX) == (548, 4619)

# The tree the draft recommends for most uses: unbalanced, depth 255, 256 one-time keys.
DEFAULT_STRUCTURE = bytes([FXMSS_SHAPE_UNBALANCED, FXMSS_HEIGHT])

# Address types (draft, "ADRS Types").
SL_WOTS_TW_HASH = 0
SL_WOTS_TW_PK = 1
SL_XMSS_TREE = 2
SL_FORS_TREE = 3
SL_FORS_ROOTS = 4
SL_WOTS_TW_PRF = 5
SL_FORS_PRF = 6
SF_WOTS_C_HASH = 16
SF_WOTS_C_PK = 17
SF_FXMSS_TREE = 18
SF_WOTS_C_PRF = 21
SF_WOTS_C_GRIND = 22

_WORD = [i.to_bytes(4, 'big') for i in range(CHAIN_LEN)]


def leaf_index_size(leaf_depth):
    """Number of bytes of the leaf index in a stateful signature (shrincs_sign)."""
    return (min(leaf_depth, FXMSS_INDEX_BITS) + 7) // 8


def stateful_signature_size(leaf_depth):
    """Size of a stateful signature whose one-time key is at the given depth, 1 to 255."""
    return 1 + N + leaf_index_size(leaf_depth) + 2 + WOTS_C_CHAINS_SIZE + N * leaf_depth


# Every size a signature can have: 255 stateful sizes and the stateless one.
SIGNATURE_SIZES = [stateful_signature_size(d) for d in range(1, FXMSS_HEIGHT + 1)] + [SHRINCS_SL_SIGNATURE_SIZE]


def adrs(height, index, address_type, word1=0, word2=0, word3=0):
    """The 22-byte address: height or layer, index or tree address, type, three payload words."""
    return (bytes([height]) + index.to_bytes(8, 'big') + bytes([address_type])
            + word1.to_bytes(4, 'big') + word2.to_bytes(4, 'big') + word3.to_bytes(4, 'big'))


def seeded(pk_seed):
    """SHA-256 after pk_seed || zeros(48): the block that F, H, T_sl, T_sf, T_k, PRF and H_grind begin with."""
    return hashlib.sha256(pk_seed + bytes(64 - N))


def thash(mid, address, data):
    """F, H, T_sl, T_sf, T_k and PRF: sha256(pk_seed + zeros(48) + ADRS + data)[:16]."""
    h = mid.copy()
    h.update(address + data)
    return h.digest()[:N]


def h_grind(mid, address, digest, counter):
    """H_grind: only the first 10 bytes of the address are hashed."""
    h = mid.copy()
    h.update(address[:10] + digest + bytes(8) + counter.to_bytes(2, 'big'))
    return h.digest()[:N]


def prf_msg_sl(sk_prf, opt_rand, m):
    return hmac.new(sk_prf, opt_rand + m, hashlib.sha256).digest()[:N]


def prf_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, m):
    leaf = bytes([leaf_height]) + leaf_index.to_bytes(8, 'big')
    return hmac.new(sk_prf + b'\xff' * 48, pk_seed + leaf + m, hashlib.sha256).digest()[:N]


def h_msg_sl(r, pk_seed, sl_root, m):
    return hashlib.sha256(r + pk_seed + hashlib.sha256(r + pk_seed + sl_root + m).digest() + bytes(4)).digest()


def h_msg_sf(r, pk_seed, sf_root, leaf_height, leaf_index, m):
    leaf = bytes([leaf_height]) + leaf_index.to_bytes(8, 'big')
    return hashlib.sha256(r + pk_seed + hashlib.sha256(r + pk_seed + sf_root + leaf + m).digest() + leaf).digest()


def nibbles(data):
    """base_2b for 4 bits: the two digits of every byte, high digit first."""
    out = []
    for byte in data:
        out.append(byte >> 4)
        out.append(byte & 15)
    return out


def bits_to_indexes(data, bits, count):
    """base_2b: the first count groups of `bits` bits of data, as integers."""
    value = int.from_bytes(data, 'big')
    total = 8 * len(data)
    return [(value >> (total - bits * (i + 1))) & ((1 << bits) - 1) for i in range(count)]


def chain_iter(mid, prefix, node, start, stop):
    """wots_tw_chain_iter and wots_c_chain_iter. prefix is the address without its last word, the hash index."""
    for j in range(start, stop):
        h = mid.copy()
        h.update(prefix + _WORD[j] + node)
        node = h.digest()[:N]
    return node


# WOTS-TW (stateless path)

def wots_tw_message_to_indexes(message):
    indexes = nibbles(message)
    checksum = WOTS_TW_CHECKSUM_MAX - sum(indexes)
    return indexes + [(checksum >> 8) & 15, (checksum >> 4) & 15, checksum & 15]


def wots_tw_pubkey_gen(mid, sk_seed, layer, tree_address, keypair_index):
    tips = []
    for i in range(WOTS_TW_CHAIN_COUNT):
        sk = thash(mid, adrs(layer, tree_address, SL_WOTS_TW_PRF, keypair_index, i), sk_seed)
        tips.append(chain_iter(mid, adrs(layer, tree_address, SL_WOTS_TW_HASH, keypair_index, i)[:18], sk, 0, CHAIN_LEN - 1))
    return thash(mid, adrs(layer, tree_address, SL_WOTS_TW_PK, keypair_index), b''.join(tips))


def wots_tw_sign(mid, message, sk_seed, layer, tree_address, keypair_index):
    indexes = wots_tw_message_to_indexes(message)
    sig = []
    for i in range(WOTS_TW_CHAIN_COUNT):
        sk = thash(mid, adrs(layer, tree_address, SL_WOTS_TW_PRF, keypair_index, i), sk_seed)
        sig.append(chain_iter(mid, adrs(layer, tree_address, SL_WOTS_TW_HASH, keypair_index, i)[:18], sk, 0, indexes[i]))
    return b''.join(sig)


def wots_tw_pubkey_from_sig(mid, signature, message, layer, tree_address, keypair_index):
    indexes = wots_tw_message_to_indexes(message)
    tips = []
    for i in range(WOTS_TW_CHAIN_COUNT):
        prefix = adrs(layer, tree_address, SL_WOTS_TW_HASH, keypair_index, i)[:18]
        tips.append(chain_iter(mid, prefix, signature[i * N:(i + 1) * N], indexes[i], CHAIN_LEN - 1))
    return thash(mid, adrs(layer, tree_address, SL_WOTS_TW_PK, keypair_index), b''.join(tips))


# XMSS and the hypertree (stateless path)

def merkle_levels(leaves, parent):
    """All levels of a balanced tree, leaves first. parent(height, index, left + right) hashes two children."""
    levels = [leaves]
    height = 0
    while len(levels[-1]) > 1:
        height += 1
        below = levels[-1]
        levels.append([parent(height, i, below[2 * i] + below[2 * i + 1]) for i in range(len(below) // 2)])
    return levels


def xmss_levels(mid, sk_seed, layer, tree_address):
    """Every node of one XMSS tree (xmss_node for all positions)."""
    leaves = [wots_tw_pubkey_gen(mid, sk_seed, layer, tree_address, i) for i in range(1 << SPHX_XMSS_HEIGHT)]
    return merkle_levels(leaves, lambda height, index, pair: thash(mid, adrs(layer, tree_address, SL_XMSS_TREE, 0, height, index), pair))


def xmss_sign(mid, message, sk_seed, keypair_index, layer, tree_address):
    levels = xmss_levels(mid, sk_seed, layer, tree_address)
    sig = wots_tw_sign(mid, message, sk_seed, layer, tree_address, keypair_index)
    for j in range(SPHX_XMSS_HEIGHT):
        sig += levels[j][(keypair_index >> j) ^ 1]
    return sig


def xmss_pubkey_from_sig(mid, keypair_index, signature, message, layer, tree_address):
    node = wots_tw_pubkey_from_sig(mid, signature[:WOTS_TW_CHAINS_SIZE], message, layer, tree_address, keypair_index)
    auth = signature[WOTS_TW_CHAINS_SIZE:]
    for k in range(SPHX_XMSS_HEIGHT):
        sibling = auth[k * N:(k + 1) * N]
        pair = sibling + node if (keypair_index >> k) & 1 else node + sibling
        node = thash(mid, adrs(layer, tree_address, SL_XMSS_TREE, 0, k + 1, keypair_index >> (k + 1)), pair)
    return node


def hypertree_sign(mid, message, sk_seed, tree_index, leaf_index):
    sig = b''
    for j in range(SPHX_LAYER_COUNT):
        layer_sig = xmss_sign(mid, message, sk_seed, leaf_index, j, tree_index)
        message = xmss_pubkey_from_sig(mid, leaf_index, layer_sig, message, j, tree_index)
        leaf_index = tree_index % (1 << SPHX_XMSS_HEIGHT)
        tree_index >>= SPHX_XMSS_HEIGHT
        sig += layer_sig
    return sig


def hypertree_verify(mid, message, signature, tree_index, leaf_index, sl_root):
    for j in range(SPHX_LAYER_COUNT):
        layer_sig = signature[j * SPHX_XMSS_SIGNATURE_SIZE:(j + 1) * SPHX_XMSS_SIGNATURE_SIZE]
        message = xmss_pubkey_from_sig(mid, leaf_index, layer_sig, message, j, tree_index)
        leaf_index = tree_index % (1 << SPHX_XMSS_HEIGHT)
        tree_index >>= SPHX_XMSS_HEIGHT
    return message == sl_root


# FORS (stateless path)

def fors_sign(mid, message_digest, sk_seed, tree_address, keypair_index):
    sig = b''
    index_set = bits_to_indexes(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT)
    leaves_per_tree = 1 << SPHX_FORS_HEIGHT
    for i in range(SPHX_FORS_COUNT):
        first = i * leaves_per_tree
        secrets = [thash(mid, adrs(0, tree_address, SL_FORS_PRF, keypair_index, 0, first + n), sk_seed) for n in range(leaves_per_tree)]
        leaves = [thash(mid, adrs(0, tree_address, SL_FORS_TREE, keypair_index, 0, first + n), secrets[n]) for n in range(leaves_per_tree)]
        # Node indexes count across the whole forest: tree i starts at i * 2**(a - height).
        levels = merkle_levels(leaves, lambda height, index, pair, i=i: thash(
            mid, adrs(0, tree_address, SL_FORS_TREE, keypair_index, height, (i << (SPHX_FORS_HEIGHT - height)) + index), pair))
        sig += secrets[index_set[i]]
        for j in range(SPHX_FORS_HEIGHT):
            sig += levels[j][(index_set[i] >> j) ^ 1]
    return sig


def fors_pubkey_from_sig(mid, signature, message_digest, tree_address, keypair_index):
    index_set = bits_to_indexes(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT)
    roots = b''
    for i in range(SPHX_FORS_COUNT):
        offset = i * N * (SPHX_FORS_HEIGHT + 1)
        tree_index = (i << SPHX_FORS_HEIGHT) + index_set[i]
        node = thash(mid, adrs(0, tree_address, SL_FORS_TREE, keypair_index, 0, tree_index), signature[offset:offset + N])
        for j in range(SPHX_FORS_HEIGHT):
            sibling = signature[offset + N * (j + 1):offset + N * (j + 2)]
            pair = sibling + node if (tree_index >> j) & 1 else node + sibling
            node = thash(mid, adrs(0, tree_address, SL_FORS_TREE, keypair_index, j + 1, tree_index >> (j + 1)), pair)
        roots += node
    return thash(mid, adrs(0, tree_address, SL_FORS_ROOTS, keypair_index), roots)


# SLH-DSA with the parameters of the stateless path

def slh_dsa_digest_message(r, pk_seed, sl_root, message):
    digest = h_msg_sl(r, pk_seed, sl_root, message)
    tree_end = FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE
    tree_index = int.from_bytes(digest[FORS_DIGEST_SIZE:tree_end], 'big') % (1 << SPHX_TREE_INDEX_BITS)
    leaf_index = int.from_bytes(digest[tree_end:SPHX_DIGEST_PREFIX_SIZE], 'big') % (1 << SPHX_XMSS_HEIGHT)
    return digest[:FORS_DIGEST_SIZE], tree_index, leaf_index


def slh_dsa_sign(message, ctx, sk_seed, sk_prf, pk_seed, sl_root, opt_rand):
    contextualized = bytes([0, len(ctx)]) + ctx + message
    r = prf_msg_sl(sk_prf, pk_seed if opt_rand is None else opt_rand, contextualized)
    fors_digest, tree_index, leaf_index = slh_dsa_digest_message(r, pk_seed, sl_root, contextualized)
    mid = seeded(pk_seed)
    fors_signature = fors_sign(mid, fors_digest, sk_seed, tree_index, leaf_index)
    fors_pubkey = fors_pubkey_from_sig(mid, fors_signature, fors_digest, tree_index, leaf_index)
    return r + fors_signature + hypertree_sign(mid, fors_pubkey, sk_seed, tree_index, leaf_index)


def slh_dsa_verify(message, signature, ctx, pk_seed, sl_root):
    if len(signature) != SPHX_SIGNATURE_SIZE:
        return False
    contextualized = bytes([0, len(ctx)]) + ctx + message
    r = signature[:N]
    fors_signature = signature[N:N + FORS_SIGNATURE_SIZE]
    fors_digest, tree_index, leaf_index = slh_dsa_digest_message(r, pk_seed, sl_root, contextualized)
    mid = seeded(pk_seed)
    fors_pubkey = fors_pubkey_from_sig(mid, fors_signature, fors_digest, tree_index, leaf_index)
    return hypertree_verify(mid, fors_pubkey, signature[N + FORS_SIGNATURE_SIZE:], tree_index, leaf_index, sl_root)


# WOTS+C and FXMSS (stateful path)

def wots_c_map_digest(mid, message_digest, node_height, node_index, counter):
    """The 32 digits a counter gives, or None if they do not sum to WOTS_C_CONSTANT_SUM."""
    indexes = nibbles(h_grind(mid, adrs(node_height, node_index, SF_WOTS_C_GRIND), message_digest, counter))
    return indexes if sum(indexes) == WOTS_C_CONSTANT_SUM else None


def wots_c_secret(mid, sk_seed, node_height, node_index, tree_balanced, tree_depth, chain):
    return thash(mid, adrs(node_height, node_index, SF_WOTS_C_PRF, (int(tree_balanced) << 24) + (tree_depth << 16), chain), sk_seed)


@functools.lru_cache(maxsize=4096)
def wots_c_pubkey_gen(sk_seed, pk_seed, node_height, node_index, tree_balanced, tree_depth):
    """A one-time public key. Cached: every stateful signature of a key needs almost all of them."""
    mid = seeded(pk_seed)
    tips = []
    for i in range(WOTS_C_CHAIN_COUNT):
        sk = wots_c_secret(mid, sk_seed, node_height, node_index, tree_balanced, tree_depth, i)
        tips.append(chain_iter(mid, adrs(node_height, node_index, SF_WOTS_C_HASH, 0, i)[:18], sk, 0, CHAIN_LEN - 1))
    return thash(mid, adrs(node_height, node_index, SF_WOTS_C_PK), b''.join(tips))


def wots_c_sign(mid, message_digest, sk_seed, node_height, node_index, tree_balanced, tree_depth):
    for counter in range(1 << 16):
        indexes = wots_c_map_digest(mid, message_digest, node_height, node_index, counter)
        if indexes is not None:
            break
    else:
        raise RuntimeError("no WOTS+C counter found")  # probability below 2**-1450
    sig = counter.to_bytes(2, 'big')
    for i in range(WOTS_C_CHAIN_COUNT):
        sk = wots_c_secret(mid, sk_seed, node_height, node_index, tree_balanced, tree_depth, i)
        sig += chain_iter(mid, adrs(node_height, node_index, SF_WOTS_C_HASH, 0, i)[:18], sk, 0, indexes[i])
    return sig


def wots_c_pubkey_from_sig(mid, signature, message_digest, node_height, node_index):
    indexes = wots_c_map_digest(mid, message_digest, node_height, node_index, int.from_bytes(signature[:2], 'big'))
    if indexes is None:
        return None
    tips = []
    for i in range(WOTS_C_CHAIN_COUNT):
        prefix = adrs(node_height, node_index, SF_WOTS_C_HASH, 0, i)[:18]
        tips.append(chain_iter(mid, prefix, signature[2 + i * N:2 + (i + 1) * N], indexes[i], CHAIN_LEN - 1))
    return thash(mid, adrs(node_height, node_index, SF_WOTS_C_PK), b''.join(tips))


def fxmss_node(sk_seed, node_index, node_height, pk_seed, tree_balanced, tree_depth):
    node_depth = FXMSS_HEIGHT - node_height
    # One-time keys are at the bottom layer, and in an unbalanced tree at every right child of the left edge.
    if node_depth == tree_depth or (not tree_balanced and node_index == 1):
        return wots_c_pubkey_gen(sk_seed, pk_seed, node_height, node_index, tree_balanced, tree_depth)
    if tree_balanced:
        left = fxmss_node(sk_seed, 2 * node_index, node_height - 1, pk_seed, tree_balanced, tree_depth)
        right = fxmss_node(sk_seed, 2 * node_index + 1, node_height - 1, pk_seed, tree_balanced, tree_depth)
        return thash(seeded(pk_seed), adrs(node_height, node_index, SF_FXMSS_TREE), left + right)
    # The left edge of an unbalanced tree, from the bottom up (a loop: the tree can be 255 levels deep).
    assert node_index == 0
    mid = seeded(pk_seed)
    bottom = FXMSS_HEIGHT - tree_depth
    node = wots_c_pubkey_gen(sk_seed, pk_seed, bottom, 0, tree_balanced, tree_depth)
    for height in range(bottom + 1, node_height + 1):
        right = wots_c_pubkey_gen(sk_seed, pk_seed, height - 1, 1, tree_balanced, tree_depth)
        node = thash(mid, adrs(height, 0, SF_FXMSS_TREE), node + right)
    return node


def fxmss_sign(message_digest, sk_seed, leaf_index, leaf_height, pk_seed, tree_balanced, tree_depth):
    leaf_depth = FXMSS_HEIGHT - leaf_height
    assert leaf_depth == tree_depth or (not tree_balanced and leaf_index == 1)
    sig = wots_c_sign(seeded(pk_seed), message_digest, sk_seed, leaf_height, leaf_index, tree_balanced, tree_depth)
    for level in range(leaf_depth):
        sig += fxmss_node(sk_seed, (leaf_index >> level) ^ 1, leaf_height + level, pk_seed, tree_balanced, tree_depth)
    return sig


def fxmss_pubkey_from_sig(leaf_index, leaf_height, signature, message_digest, pk_seed):
    mid = seeded(pk_seed)
    leaf_depth = FXMSS_HEIGHT - leaf_height
    auth = signature[2 + WOTS_C_CHAINS_SIZE:]
    assert len(auth) == leaf_depth * N
    node = wots_c_pubkey_from_sig(mid, signature[:2 + WOTS_C_CHAINS_SIZE], message_digest, leaf_height, leaf_index)
    if node is None:
        return None
    for level in range(leaf_depth):
        ancestor = leaf_index >> level
        sibling = auth[level * N:(level + 1) * N]
        pair = node + sibling if ancestor % 2 == 0 else sibling + node
        node = thash(mid, adrs(leaf_height + level + 1, ancestor >> 1, SF_FXMSS_TREE), pair)
    return node


# SHRINCS

def parse_structure(sf_structure):
    """(balanced, depth), or None for a structure that shrincs_keygen and shrincs_sign refuse."""
    shape, depth = sf_structure
    if shape not in (FXMSS_SHAPE_UNBALANCED, FXMSS_SHAPE_BALANCED):
        return None
    if shape == FXMSS_SHAPE_BALANCED and depth > BXMSS_MAX_DEPTH:
        return None
    return shape == FXMSS_SHAPE_BALANCED, depth


def shrincs_keygen(seed, sf_structure=DEFAULT_STRUCTURE):
    """Returns (82-byte secret key, 48-byte public key), or None for an unsupported tree structure."""
    assert len(seed) == SEED_SIZE and len(sf_structure) == 2
    structure = parse_structure(sf_structure)
    if structure is None:
        return None
    sk_seed, sk_prf, pk_seed = seed[0:16], seed[16:32], seed[32:48]
    sl_root = xmss_levels(seeded(pk_seed), sk_seed, SPHX_LAYER_COUNT - 1, 0)[-1][0]
    sf_root = fxmss_node(sk_seed, 0, FXMSS_HEIGHT, pk_seed, *structure)
    return sk_seed + sk_prf + pk_seed + sl_root + sf_structure + sf_root, pk_seed + sl_root + sf_root


def shrincs_pubkey_from_seckey(seckey):
    return seckey[32:64] + seckey[66:82]


def shrincs_sf_leaf_select(sf_structure, state_ctr):
    """(index, height) of the one-time key for a counter, or None if the signature must be stateless."""
    if state_ctr is None:
        return None
    shape, depth = sf_structure
    if depth == 0:
        return None
    if shape == FXMSS_SHAPE_UNBALANCED:
        if state_ctr == depth:
            return 0, FXMSS_HEIGHT - depth
        if state_ctr < depth:
            return 1, FXMSS_HEIGHT - 1 - state_ctr
    elif depth >= FXMSS_INDEX_BITS or state_ctr < (1 << depth):
        return state_ctr, FXMSS_HEIGHT - depth
    return None


def shrincs_sign(message, ctx, seckey, state_ctr, opt_rand=None):
    """Sign with the one-time key that state_ctr selects, or statelessly if it is None or past the last key.

    Nothing here prevents the reuse of a counter. Returns None for an unsupported tree structure."""
    assert len(seckey) == SK_SIZE and len(ctx) <= 255
    sk_seed, sk_prf, pk_seed, sl_root = seckey[0:16], seckey[16:32], seckey[32:48], seckey[48:64]
    sf_structure, sf_root = seckey[64:66], seckey[66:82]
    structure = parse_structure(sf_structure)
    if structure is None:
        return None

    leaf_position = shrincs_sf_leaf_select(sf_structure, state_ctr)
    if leaf_position is None:
        # The signed message begins with sf_root: the stateless signature commits to the stateful key.
        return bytes([FXMSS_HEIGHT]) + slh_dsa_sign(sf_root + message, ctx, sk_seed, sk_prf, pk_seed, sl_root, opt_rand)

    leaf_index, leaf_height = leaf_position
    bound_message = bytes([0, len(ctx)]) + ctx + sl_root + message
    r = prf_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, bound_message)
    message_digest = h_msg_sf(r, pk_seed, sf_root, leaf_height, leaf_index, bound_message)
    fxmss_signature = fxmss_sign(message_digest, sk_seed, leaf_index, leaf_height, pk_seed, *structure)
    leaf_depth = FXMSS_HEIGHT - leaf_height
    return bytes([leaf_height]) + r + leaf_index.to_bytes(leaf_index_size(leaf_depth), 'big') + fxmss_signature


def shrincs_verify(message, signature, ctx, pubkey):
    if len(pubkey) != PK_SIZE or len(ctx) > 255 or len(signature) == 0:
        return False
    pk_seed, sl_root, sf_root = pubkey[0:16], pubkey[16:32], pubkey[32:48]
    indicator = signature[0]
    if indicator == FXMSS_HEIGHT:
        return slh_dsa_verify(sf_root + message, signature[1:], ctx, pk_seed, sl_root)

    if not SHRINCS_SF_SIGNATURE_SIZE_MIN <= len(signature) <= SHRINCS_SF_SIGNATURE_SIZE_MAX:
        return False
    leaf_height = indicator
    leaf_depth = FXMSS_HEIGHT - leaf_height
    index_size = leaf_index_size(leaf_depth)
    r = signature[1:17]
    leaf_index = int.from_bytes(signature[17:17 + index_size], 'big')
    if leaf_depth < FXMSS_INDEX_BITS and leaf_index >= (1 << leaf_depth):
        return False
    fxmss_signature = signature[17 + index_size:]
    if len(fxmss_signature) != 2 + WOTS_C_CHAINS_SIZE + leaf_depth * N:
        return False
    bound_message = bytes([0, len(ctx)]) + ctx + sl_root + message
    message_digest = h_msg_sf(r, pk_seed, sf_root, leaf_height, leaf_index, bound_message)
    return fxmss_pubkey_from_sig(leaf_index, leaf_height, fxmss_signature, message_digest, pk_seed) == sf_root


# Domain separation tag for keys that a wallet derives from a BIP 32 child key.
DERIVATION_TAG = b"bitcoin-pq SHRINCS"
# One-time keys of the tree a wallet's key has (DEFAULT_STRUCTURE): one at each depth 1 to 255, and a second at 255.
WALLET_ONE_TIME_KEYS = FXMSS_HEIGHT + 1


def derive_from_bip32_child(secret):
    """Derive a wallet's SHRINCS key pair from the 32-byte private key of a hardened BIP 32 child.

    The first 48 bytes of HMAC-SHA512(key=DERIVATION_TAG, data=secret) are the seed of
    shrincs_keygen, with the tree DEFAULT_STRUCTURE. Returns (secret key, public key)."""
    if len(secret) != 32:
        raise ValueError("the child private key must be 32 bytes")
    seed = hmac.new(DERIVATION_TAG, bytes(secret), hashlib.sha512).digest()[:SEED_SIZE]
    return shrincs_keygen(seed, DEFAULT_STRUCTURE)


def wallet_signature_size(index):
    """Size of the signature a wallet's key makes with one-time key index (None: stateless)."""
    if index is None or index >= WALLET_ONE_TIME_KEYS:
        return SHRINCS_SL_SIGNATURE_SIZE
    return stateful_signature_size(min(index + 1, FXMSS_HEIGHT))


def wallet_one_time_index(sig):
    """The one-time key a stateful signature of a wallet's key was made with, read from its bytes
    (a hash type byte may follow). None for a stateless signature or other bytes. Not verified."""
    if len(sig) == 0 or sig[0] == FXMSS_HEIGHT:
        return None
    depth = FXMSS_HEIGHT - sig[0]
    if len(sig) not in (stateful_signature_size(depth), stateful_signature_size(depth) + 1):
        return None
    size = leaf_index_size(depth)
    leaf_index = int.from_bytes(sig[1 + N:1 + N + size], 'big')
    if leaf_index == 1:
        return depth - 1
    if leaf_index == 0 and depth == FXMSS_HEIGHT:
        return FXMSS_HEIGHT
    return None


class Signer:
    """A signer for one key pair that keeps the counter of the stateful path.

    The counter exists only in the signer that generated the key pair. The backup of a signer is
    its seed and tree structure; a signer made from a backup has no counter it can trust, and
    signs through the stateless path only (state "LOST" in the draft)."""

    def __init__(self, seed, sf_structure, state_ctr):
        self.seed = seed
        self.sf_structure = sf_structure
        self.seckey, self.pubkey = shrincs_keygen(seed, sf_structure)
        self.state_ctr = state_ctr  # None: lost, or every one-time key is used

    @classmethod
    def generate(cls, seed, sf_structure=DEFAULT_STRUCTURE):
        """A new key pair on the device that will sign with it: the counter starts at 0."""
        return cls(seed, sf_structure, 0)

    def backup(self):
        """What a backup holds. The counter is not in it."""
        return self.seed, self.sf_structure

    @classmethod
    def restore(cls, backup):
        """A signer made from a backup. It does not know which one-time keys were used since."""
        return cls(backup[0], backup[1], None)

    def sign(self, message, ctx=b''):
        ctr = self.state_ctr
        if shrincs_sf_leaf_select(self.sf_structure, ctr) is None:
            ctr = None
        # The counter moves before the signature exists; after the last one-time key it is gone.
        self.state_ctr = None if ctr is None or shrincs_sf_leaf_select(self.sf_structure, ctr + 1) is None else ctr + 1
        return shrincs_sign(message, ctx, self.seckey, ctr)


class TestFrameworkSHRINCS(unittest.TestCase):
    # Vectors of the draft (gen_test_vectors.py at commit 0dc3bf3). Signatures are given by their SHA-256.
    KEYGEN_SEED = "9808b8a20a3985fe718939c9346d8965d46620508f040f53774de8070795a061759a6b5e090187b5ec68cd47e03b7339"
    UXMSS6_SK = ("9808b8a20a3985fe718939c9346d8965d46620508f040f53774de8070795a061759a6b5e090187b5ec68cd47e03b7339"
                 "b001fdf281e15e0cdf8f43c54ebc8a96000608aaad9493ab2c607c3c3addfa746b6b")
    BXMSS5_SK = ("659f1db58b8e2d879fc3915ba778c93b62262cbc144bf4707d0705780ba2e2e8fd88bc133af444b91aa77bcd01bd27dd"
                 "a8750154f486a3e00a563d51d96729ad0105d5dab9e1d2e67006791e40f0a8e5f1a9")
    # (secret key, counter, size, SHA-256 of the signature of b"hello" with an empty context)
    SIGNATURES = [
        (UXMSS6_SK, 0, 548, "b5d5dd5c36ad4c59b711b3d26a25bd4f66527e2e421c9e17259270d7135ee0af"),
        (UXMSS6_SK, 2, 580, "c16b7abbcd743bf780cb1b359a1725adc5a7eeec867e947f780a32f17df67862"),
        (BXMSS5_SK, 22, 612, "4b80d3d1c0ff89117e66991d83d07b51a24300d3ce1ad041b520ba6f3fd298f1"),
        (UXMSS6_SK, None, 5777, "662c2051f9ba88a95391d3b232f72ccab4179aaa99d6e0410b0e62d8629f65e7"),
    ]

    def test_sizes(self):
        self.assertEqual(len(set(SIGNATURE_SIZES)), 256)
        self.assertEqual([stateful_signature_size(d) for d in (1, 2, 3, 8, 9, 10, 64, 65, 255)], [548, 564, 580, 660, 677, 693, 1563, 1579, 4619])
        # A size with a hash type byte appended is never the size of another signature.
        self.assertFalse(set(SIGNATURE_SIZES) & {s + 1 for s in SIGNATURE_SIZES})

    def test_keygen(self):
        seckey, pubkey = shrincs_keygen(bytes.fromhex(self.KEYGEN_SEED), bytes([FXMSS_SHAPE_UNBALANCED, 6]))
        self.assertEqual(seckey.hex(), self.UXMSS6_SK)
        self.assertEqual(pubkey, shrincs_pubkey_from_seckey(seckey))
        self.assertIsNone(shrincs_keygen(bytes(48), bytes([2, 6])))
        self.assertIsNone(shrincs_keygen(bytes(48), bytes([FXMSS_SHAPE_BALANCED, 65])))

    def test_sign_and_verify(self):
        for seckey_hex, ctr, size, digest in self.SIGNATURES:
            seckey = bytes.fromhex(seckey_hex)
            pubkey = shrincs_pubkey_from_seckey(seckey)
            sig = shrincs_sign(b"hello", b"", seckey, ctr)
            self.assertEqual(len(sig), size)
            self.assertEqual(hashlib.sha256(sig).hexdigest(), digest)
            self.assertTrue(shrincs_verify(b"hello", sig, b"", pubkey))
            self.assertFalse(shrincs_verify(b"hellp", sig, b"", pubkey))
            self.assertFalse(shrincs_verify(b"hello", sig, b"x", pubkey))
            for changed in (sig[:-1], sig + b"\x00", sig[:40] + bytes([sig[40] ^ 1]) + sig[41:], bytes([sig[0] ^ 1]) + sig[1:]):
                self.assertFalse(shrincs_verify(b"hello", changed, b"", pubkey))

    def test_signer_state(self):
        signer = Signer.generate(bytes.fromhex(self.KEYGEN_SEED), bytes([FXMSS_SHAPE_UNBALANCED, 2]))
        restored = Signer.restore(signer.backup())
        self.assertEqual(restored.pubkey, signer.pubkey)
        self.assertIsNone(restored.state_ctr)
        # Three one-time keys: at depths 1, 2 and 2.
        self.assertEqual([len(signer.sign(b"m")) for _ in range(3)], [548, 564, 564])
        self.assertIsNone(signer.state_ctr)

    def test_derive_from_bip32_child(self):
        # The same vectors as src/test/shrincskey_tests.cpp.
        for secret, pk in [
            ("01" * 32, "f5c149344cdab852a3892586aca834ef18d4656e03aa48cfbb6fb513a731af2e526a0b44716781d7a43ab494d1f26495"),
            ("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140", "26a2cc1c7ba816c8c4787841019ef479234ce280e25f3317825283b468bef4180bdd7b2dab298980735d91bd98ed2169"),
            ("2b483c8355cdc225f3672038c93a23f0d4638ef7f1d9175e25f3d335443c132c", "cbc304bd7993281eed3cf92d900cb9720e8b936aa2c20dc50b1aaf875117810542f30d948aa02e4ba875f4e1aa2f233e"),
        ]:
            seckey, pubkey = derive_from_bip32_child(bytes.fromhex(secret))
            self.assertEqual(pubkey.hex(), pk)
            self.assertEqual(shrincs_pubkey_from_seckey(seckey), pubkey)
        with self.assertRaises(ValueError):
            derive_from_bip32_child(bytes(31))
        seckey, pubkey = derive_from_bip32_child(bytes([1] * 32))
        msg = bytes(range(32))
        for index in (0, 1, 7, 8, 254, 255, 256, None):
            sig = shrincs_sign(msg, b"", seckey, index if index is not None and index < WALLET_ONE_TIME_KEYS else None)
            self.assertEqual(len(sig), wallet_signature_size(index))
            expected = index if index is not None and index < WALLET_ONE_TIME_KEYS else None
            self.assertEqual(wallet_one_time_index(sig), expected)
            self.assertEqual(wallet_one_time_index(sig + b"\x01"), expected)
