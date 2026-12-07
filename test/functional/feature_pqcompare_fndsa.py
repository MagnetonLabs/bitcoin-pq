#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Measure P2MR spends through a Falcon-512 leaf (OP_CHECKFNDSA) on regtest.

Falcon-512 here is the round 3 specification (v1.2, 2020-10-01) with padded signatures of 666
bytes; FN-DSA (FIPS 206) is not published and may differ.

The pqfndsa deployment is an experiment: it is never active by default, regtest included. Node 0
has it turned on with -vbparams. Node 1 has it off, as by default: it checks that every spend node
0 accepts or rejects is valid in a block without the rule (soft fork). Node 2 has pqfndsa on but
the post-quantum deployment ("pq") off: the rule does not apply there. The nodes are not connected.

The spent output has two leaves at depth 1: A, `<x-only key> OP_CHECKSIG`, and B, `<897-byte
Falcon-512 public key> OP_CHECKFNDSA`. Each spend goes through leaf B with SIGHASH_DEFAULT (no hash
type byte), pays exactly 10 sat/vB, and is mined in a block. Keys and signatures come from the
Python implementation in the test framework, which shares no code with the node's verifier.

- payment: the first spend from a fresh key.
- stale_backup_recovery: the 32-byte seed of the key is backed up before the payment. A second
  signer, which generates its key again from that seed alone, spends another output locked to the
  same key. Falcon is stateless, so nothing has to be known about the payment; the test checks
  that the regenerated key is the same, and so are the public key and the weight.

When the environment variable PQCOMPARE_RESULTS names a file, the rows are written to its
"scenarios" list (rows of the same name are replaced, the rest is kept).
"""

import copy
import json
import os

from test_framework import fndsa
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import compute_xonly_pubkey
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ser_compact_size,
)
from test_framework.script import (
    CScript,
    FNDSA_KEY_VERSION,
    OP_CHECKFNDSA,
    OP_CHECKSIG,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_SHA256,
    SIGHASH_DEFAULT,
    SLHDSA_KEY_VERSION,
    TaprootSignatureHash,
    p2mr_construct,
    p2mr_control_block,
    sha256,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

FNDSA_ON = "-vbparams=pqfndsa:-1:9223372036854775807"
PQ_OFF = "-vbparams=pq:-2:9223372036854775807"
AMOUNT = 100_000
FEE_RATE = 10  # sat/vB
SEQUENCE = 0xfffffffd
ERR_SIG = "Invalid Falcon-512 signature"
BLOCK_SCRIPT_ERROR = "block-script-verify-flag-failed"
MEMPOOL_SCRIPT_ERROR = "mempool-script-verify-flag-failed"
MLDSA_KEY_VERSION = 3  # reserved for OP_CHECKMLDSA on another branch


class FNDSASigner:
    """A signer that holds nothing but what it derives from its 32-byte seed."""

    def __init__(self, seed):
        assert_equal(len(seed), 32)
        self.seed = bytes(seed)
        self._key = fndsa.SecretKey.generate(self.seed)
        self.public_key = self._key.public_key()

    def backup(self):
        return bytes(self.seed)

    def private_polynomials(self):
        return self._key.f, self._key.g, self._key.F, self._key.G

    def sign(self, msg):
        # Deterministic in the test framework (randomness from the seed and the message).
        return self._key.sign(msg)


def witness_size(items):
    """Serialized size of a witness stack: the number of items, then each item with its length."""
    return len(ser_compact_size(len(items))) + sum(len(ser_compact_size(n)) + n for n in items)


class PQCompareFNDSATest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.extra_args = [
            ["-acceptnonstdtxn=0", FNDSA_ON],
            ["-acceptnonstdtxn=0"],
            ["-acceptnonstdtxn=0", FNDSA_ON, PQ_OFF],
        ]

    def setup_network(self):
        # The nodes disagree on the validity of blocks, so they stay unconnected.
        self.setup_nodes()

    def tree(self, public_key):
        return p2mr_construct([
            ("schnorr", CScript([self.schnorr_xonly, OP_CHECKSIG])),
            ("fndsa", CScript([public_key, OP_CHECKFNDSA])),
        ])

    def fund(self, wallet, node, tree):
        res = wallet.send_to(from_node=node, scriptPubKey=tree.scriptPubKey, amount=AMOUNT)
        self.generate(wallet, 1, sync_fun=self.no_op)
        return COutPoint(int(res["txid"], 16), res["sent_vout"]), res["tx"].vout[res["sent_vout"]]

    def build_spend(self, utxo, tree, leaf_name, sign, extra_items=()):
        """The measured transaction: version 2, lock time 0, one input with sequence 0xfffffffd and an
        empty scriptSig, one P2MR output, paying exactly FEE_RATE sat/vB. Returns (tx, sighash, sig)."""
        outpoint, prevout = utxo
        leaf = tree.leaves[leaf_name]
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = 0
        tx.vin = [CTxIn(outpoint, b"", SEQUENCE)]
        tx.vout = [CTxOut(prevout.nValue, tree.scriptPubKey)]

        def sign_and_set():
            sighash = TaprootSignatureHash(tx, [prevout], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script,
                                           leaf_ver=leaf.version, codeseparator_pos=0xffffffff, key_version=FNDSA_KEY_VERSION)
            sig = sign(sighash)
            assert_equal(len(sig), fndsa.SIG_SIZE)  # no hash type byte
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = [sig, *extra_items, leaf.script, p2mr_control_block(leaf)]
            return sighash, sig

        sign_and_set()
        # Every size is fixed (padded signatures), so the vsize does not change with the output value.
        vsize = (tx.get_weight() + 3) // 4
        tx.vout[0].nValue = prevout.nValue - vsize * FEE_RATE
        sighash, sig = sign_and_set()
        assert_equal((tx.get_weight() + 3) // 4, vsize)
        return tx, sighash, sig

    def measure(self, node, name, tx, txid, blockhash, fee_sat):
        """A results row from the transaction as the node reports it in the block that was accepted."""
        info = node.getrawtransaction(txid, True, blockhash)
        assert_equal(info["confirmations"], 1)
        assert_equal(node.getbestblockhash(), blockhash)
        items = [len(item) for item in tx.wit.vtxinwit[0].scriptWitness.stack]
        stripped_size = len(tx.serialize_without_witness())
        # Marker and flag, then the witness of the only input.
        assert_equal(info["size"], stripped_size + 2 + witness_size(items))
        assert_equal(info["weight"], 3 * stripped_size + info["size"])
        assert_equal(info["vsize"], (info["weight"] + 3) // 4)
        assert_equal(fee_sat, info["vsize"] * FEE_RATE)
        row = {
            "name": name, "path": "fndsa_leaf", "integrated": True, "txid": txid,
            "block_height": node.getblock(blockhash)["height"],
            "size": info["size"], "stripped_size": stripped_size, "weight": info["weight"], "vsize": info["vsize"],
            "witness_items": items, "fee_sat_at_10_sat_vb": info["vsize"] * FEE_RATE,
        }
        self.log.info(f"{name}: {json.dumps(row)}")
        return row

    def mine_spend(self, node, wallet, tx):
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], True)
        txid = node.sendrawtransaction(tx.serialize().hex())
        assert_equal(txid, tx.txid_hex)
        blockhash = self.generate(wallet, 1, sync_fun=self.no_op)[0]
        assert txid in node.getblock(blockhash)["tx"]
        return txid, blockhash, res["fees"]["base"]

    def submit_block(self, node, txs):
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), ntime=node.getblockheader(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return block, node.submitblock(block.serialize().hex())

    def run_test(self):
        node, node_off, node_nopq = self.nodes
        wallet, wallet_off, wallet_nopq = [MiniWallet(n) for n in self.nodes]
        self.schnorr_xonly = compute_xonly_pubkey(bytes([0x11] * 32))[0]

        assert_equal(node.getdeploymentinfo()["deployments"]["pqfndsa"]["active"], True)
        assert "FNDSA" in node.getdeploymentinfo()["script_flags"]
        self.log.info("The deployment is off by default and not listed")
        assert "pqfndsa" not in node_off.getdeploymentinfo()["deployments"]
        assert "FNDSA" not in node_off.getdeploymentinfo()["script_flags"]
        assert "FNDSA" not in node_nopq.getdeploymentinfo()["script_flags"]

        signer = FNDSASigner(bytes(range(32)))
        backup = signer.backup()
        polynomials = signer.private_polynomials()
        tree = self.tree(signer.public_key)
        leaf = tree.leaves["fndsa"]
        assert_equal(len(leaf.script), 3 + fndsa.PK_SIZE + 1)
        assert_equal(len(p2mr_control_block(leaf)), 33)
        assert_equal(len(tree.scriptPubKey), 34)
        utxo_payment = self.fund(wallet, node, tree)
        utxo_recovery = self.fund(wallet, node, tree)

        self.log.info("Scenario 1, payment: the first spend from a fresh key, mined")
        tx1, sighash1, sig1 = self.build_spend(utxo_payment, tree, "fndsa", signer.sign)
        assert fndsa.verify(signer.public_key, sighash1, sig1)
        for key_version in (SLHDSA_KEY_VERSION, MLDSA_KEY_VERSION):
            self.log.info(f"- a signature for the message of key version {key_version} is refused")
            bad, _, _ = self.build_spend(utxo_payment, tree, "fndsa", lambda m, s=signer, kv=key_version: s.sign(
                TaprootSignatureHash(tx1, [utxo_payment[1]], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script,
                                     leaf_ver=leaf.version, codeseparator_pos=0xffffffff, key_version=kv)))
            assert_raises_rpc_error(-26, f"{MEMPOOL_SCRIPT_ERROR} ({ERR_SIG})", node.sendrawtransaction, bad.serialize().hex())
        txid1, block1, fee1 = self.mine_spend(node, wallet, tx1)
        row1 = self.measure(node, "payment", tx1, txid1, block1, round(fee1 * 100_000_000))

        self.log.info("Scenario 2, recovery from a stale backup: a signer that regenerates the key from the seed alone spends another output")
        del signer
        restored = FNDSASigner(copy.deepcopy(backup))
        assert_equal(restored.private_polynomials(), polynomials)
        assert_equal(restored.public_key, self.tree_public_key(tree))
        tx2, _, _ = self.build_spend(utxo_recovery, tree, "fndsa", restored.sign)
        txid2, block2, fee2 = self.mine_spend(node, wallet, tx2)
        row2 = self.measure(node, "stale_backup_recovery", tx2, txid2, block2, round(fee2 * 100_000_000))
        for field in ("size", "stripped_size", "weight", "vsize", "witness_items", "fee_sat_at_10_sat_vb"):
            assert_equal(row2[field], row1[field])

        self.log.info("An invalid signature makes a block invalid where the rule applies")
        utxo_bad = self.fund(wallet, node, tree)
        tx_bad, _, sig_bad = self.build_spend(utxo_bad, tree, "fndsa", restored.sign)
        # A changed nonce byte: the encoding stays valid, the signature does not.
        tx_bad.wit.vtxinwit[0].scriptWitness.stack[0] = sig_bad[:1] + bytes([sig_bad[1] ^ 1]) + sig_bad[2:]
        assert_raises_rpc_error(-26, f"{MEMPOOL_SCRIPT_ERROR} ({ERR_SIG})", node.sendrawtransaction, tx_bad.serialize().hex())
        tip = node.getbestblockhash()
        _, res = self.submit_block(node, [tx_bad])
        assert_equal(res, f"{BLOCK_SCRIPT_ERROR} ({ERR_SIG})")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Soft fork: without the deployment (default, node 1), the same spends are valid in a block")
        for which in ("valid", "invalid"):
            utxo = self.fund(wallet_off, node_off, tree)
            tx, _, sig = self.build_spend(utxo, tree, "fndsa", restored.sign)
            if which == "invalid":
                tx.wit.vtxinwit[0].scriptWitness.stack[0] = sig[:1] + bytes([sig[1] ^ 1]) + sig[2:]
            # The mempool of a node without the rule refuses the witness item of 666 bytes (policy);
            # a block accepts the spend, in which the opcode is OP_SUCCESS131.
            assert_raises_rpc_error(-26, "bad-witness-nonstandard", node_off.sendrawtransaction, tx.serialize().hex())
            block, res = self.submit_block(node_off, [tx])
            assert_equal(res, None)
            assert_equal(node_off.getbestblockhash(), block.hash_hex)
        self.log.info("With pqfndsa on but pq off (node 2), the rule does not apply either")
        utxo = self.fund(wallet_nopq, node_nopq, tree)
        tx, _, sig = self.build_spend(utxo, tree, "fndsa", restored.sign)
        tx.wit.vtxinwit[0].scriptWitness.stack[0] = sig[:1] + bytes([sig[1] ^ 1]) + sig[2:]
        block, res = self.submit_block(node_nopq, [tx])
        assert_equal(res, None)
        assert_equal(node_nopq.getbestblockhash(), block.hash_hex)

        self.log.info("Computed, not mined: the alternative leaf that commits to a hash of the public key")
        # `OP_DUP OP_SHA256 <32-byte hash> OP_EQUALVERIFY OP_CHECKFNDSA`, the key in the witness. The
        # rules built here do not allow it (a large element cannot be hashed): the row is computed from
        # a transaction with real signature bytes, which the node only decodes.
        alt_tree = p2mr_construct([
            ("schnorr", CScript([self.schnorr_xonly, OP_CHECKSIG])),
            ("fndsa", CScript([OP_DUP, OP_SHA256, sha256(restored.public_key), OP_EQUALVERIFY, OP_CHECKFNDSA])),
        ])
        alt_utxo = (COutPoint(int(txid2, 16), 0), CTxOut(AMOUNT, alt_tree.scriptPubKey))
        alt_tx, _, _ = self.build_spend(alt_utxo, alt_tree, "fndsa", restored.sign, extra_items=(restored.public_key,))
        decoded = node.decoderawtransaction(alt_tx.serialize().hex())
        items = [len(item) for item in alt_tx.wit.vtxinwit[0].scriptWitness.stack]
        stripped_size = len(alt_tx.serialize_without_witness())
        assert_equal(decoded["weight"], 3 * stripped_size + decoded["size"])
        row_alt = {
            "name": "payment_hashed_key_leaf", "path": "fndsa_leaf_with_key_hash", "integrated": False, "computed": True,
            "size": decoded["size"], "stripped_size": stripped_size, "weight": decoded["weight"], "vsize": decoded["vsize"],
            "witness_items": items, "fee_sat_at_10_sat_vb": decoded["vsize"] * FEE_RATE,
        }
        self.log.info(f"payment_hashed_key_leaf (computed): {json.dumps(row_alt)}")

        path = os.environ.get("PQCOMPARE_RESULTS")
        if path:
            results = {}
            if os.path.exists(path):
                with open(path, encoding="utf8") as f:
                    results = json.load(f)
            rows = [row1, row2, row_alt]
            names = {row["name"] for row in rows}
            results["scenarios"] = [row for row in results.get("scenarios", []) if row["name"] not in names] + rows
            with open(path, "w", encoding="utf8") as f:
                json.dump(results, f, indent=2)
                f.write("\n")
            self.log.info(f"Results written to {path}")

    def tree_public_key(self, tree):
        """The public key in leaf B of a tree, read back from its script."""
        script = tree.leaves["fndsa"].script
        return bytes(script[3:3 + fndsa.PK_SIZE])


if __name__ == '__main__':
    PQCompareFNDSATest(__file__).main()
