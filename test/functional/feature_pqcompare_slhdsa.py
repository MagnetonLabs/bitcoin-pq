#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Measure the size of P2MR spends through the SLH-DSA leaf, for a comparison of signature schemes.

Every transaction has the same shape: version 2, lock time 0, one input that spends a confirmed
P2MR output with sequence 0xfffffffd and an empty scriptSig, and one P2MR output. The spent output
has two leaves at depth 1: leaf A, a Schnorr key with OP_CHECKSIG, and leaf B, an SLH-DSA key with
OP_CHECKSLHDSA. Each transaction pays 10 sat/vB exactly, is mined, and its size, weight and vsize
are read from the node.

Rows:
- payment: the first spend from a fresh key, through leaf B.
- recovery: a second output locked to the same key, spent by a signer that was made again from the
  32-byte seed of the first (the backup), and knows nothing of the first spend.
- reference_schnorr_leaf: the same kind of transaction spent through leaf A.
- wallet_payment, wallet_recovery: the same two scenarios with the wallet, started with
  -p2mrspend=slhdsa. The backup is a file from backupwallet, restored on a second node.

The nodes run with the pqshrincs deployment off, so that the wallet's addresses have the two
leaves measured here, as where pqshrincs is not active.

When the environment variable PQCOMPARE_RESULTS names a file, the rows are written to its
"scenarios" list (rows of the same name are replaced, the rest of the file is kept).
"""

import json
import os

from test_framework import slhdsa
from test_framework.key import (
    compute_xonly_pubkey,
    sign_schnorr,
)
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.script import (
    CScript,
    OP_CHECKSIG,
    OP_CHECKSLHDSA,
    SIGHASH_DEFAULT,
    SLHDSA_KEY_VERSION,
    TaprootSignatureHash,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

SHRINCS_OFF = "-vbparams=pqshrincs:-2:9223372036854775807"
FEE_RATE = 10  # sat/vB
AMOUNT = 100_000
SEQUENCE = 0xfffffffd
SIGNATURE_SIZE = {"slhdsa": slhdsa.SIG_SIZE, "schnorr": 64}
LEAF_SCRIPT_SIZE = 34  # a push of 32 bytes and the opcode
CONTROL_BLOCK_SIZE = 33  # the control byte and one hash
# The size of the transaction without its witness: version (4), input count (1), outpoint (36),
# scriptSig length (1), sequence (4), output count (1), amount (8), scriptPubKey length (1),
# scriptPubKey (34), lock time (4).
BASE_SIZE = 4 + 1 + 36 + 1 + 4 + 1 + 8 + 1 + 34 + 4


def compact_size_len(n):
    return 1 if n < 0xfd else 3 if n <= 0xffff else 5


def witness_size(items):
    """Marker and flag, the number of items, and each item with its length."""
    return 2 + compact_size_len(len(items)) + sum(compact_size_len(n) + n for n in items)


class SLHDSASigner:
    """An SLH-DSA signer made from the 32-byte seed it was derived from.

    The seed is the private key of a hardened BIP 32 child, from which the wallet derives SLH-DSA
    keys too (doc/pq/spec.md); the derivation is test_framework.slhdsa.derive_from_bip32_child. The
    scheme is stateless: the seed is all a signer is."""

    def __init__(self, seed):
        assert_equal(len(seed), 32)
        self.secret_key, self.public_key = slhdsa.derive_from_bip32_child(bytes(seed))

    def sign(self, msg):
        return slhdsa.sign(msg, self.secret_key)


class PQCompareSLHDSATest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.extra_args = [["-p2mrspend=slhdsa", SHRINCS_OFF], ["-p2mrspend=slhdsa", SHRINCS_OFF]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def sighash(self, tx, prevout, leaf, key_version):
        return TaprootSignatureHash(tx, [prevout], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script, leaf_ver=leaf.version, codeseparator_pos=0xffffffff, key_version=key_version)

    def fund(self, script_pubkey):
        res = self.miniwallet.send_to(from_node=self.nodes[0], scriptPubKey=script_pubkey, amount=AMOUNT)
        return COutPoint(int(res["txid"], 16), res["sent_vout"]), res["tx"].vout[res["sent_vout"]]

    def build_spend(self, utxo, path, sign):
        """Spend utxo through the leaf named path to the payee, at exactly FEE_RATE. sign(tx, prevout, leaf) gives the signature."""
        outpoint, prevout = utxo
        leaf = self.tree.leaves[path]
        control = p2mr_control_block(leaf)
        items = [SIGNATURE_SIZE[path], len(leaf.script), len(control)]
        assert_equal(items[1:], [LEAF_SCRIPT_SIZE, CONTROL_BLOCK_SIZE])
        weight = 4 * BASE_SIZE + witness_size(items)
        vsize = (weight + 3) // 4
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = 0
        tx.vin = [CTxIn(outpoint, b"", SEQUENCE)]
        tx.vout = [CTxOut(prevout.nValue - vsize * FEE_RATE, self.payee.scriptPubKey)]
        sig = sign(tx, prevout, leaf)
        assert_equal(len(sig), SIGNATURE_SIZE[path])
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, leaf.script, control]
        assert_equal(len(tx.serialize_without_witness()), BASE_SIZE)
        assert_equal(tx.get_weight(), weight)
        return tx

    def measure(self, node, name, path, txid, blockhash, fee_sat):
        """Read the numbers of a mined transaction from the node, and check them against its parts."""
        assert_equal(node.getbestblockhash(), blockhash)
        block = node.getblock(blockhash)
        assert txid in block["tx"]
        info = node.getrawtransaction(txid, True, blockhash)
        assert_equal(info["confirmations"], 1)
        raw = bytes.fromhex(info["hex"])
        tx = tx_from_hex(info["hex"])
        witness = tx.wit.vtxinwit[0].scriptWitness.stack
        items = [len(item) for item in witness]
        stripped_size = len(tx.serialize_without_witness())

        # One input and one P2MR output, no change.
        assert_equal((len(tx.vin), len(tx.vout)), (1, 1))
        assert_equal((len(tx.vin[0].scriptSig), len(tx.vout[0].scriptPubKey), tx.vout[0].scriptPubKey[:2]), (0, 34, bytes([0x52, 0x20])))
        assert_equal(items, [SIGNATURE_SIZE[path], LEAF_SCRIPT_SIZE, CONTROL_BLOCK_SIZE])
        # The hand-built transactions spend the test's tree, the wallet's its own tree of the same shape.
        expected_leaf = self.tree.leaves[path].script if not name.startswith("wallet") else CScript([witness[1][1:33], OP_CHECKSLHDSA])
        assert_equal(witness[1], expected_leaf)
        assert_equal(info["size"], len(raw))
        assert_equal(stripped_size, BASE_SIZE)
        assert_equal(info["size"], stripped_size + witness_size(items))
        assert_equal(info["weight"], 3 * stripped_size + info["size"])
        assert_equal(info["vsize"], (info["weight"] + 3) // 4)
        assert_equal(fee_sat, info["vsize"] * FEE_RATE)
        row = {
            "name": name, "path": path, "integrated": True, "txid": txid, "block_height": block["height"],
            "size": info["size"], "stripped_size": stripped_size, "weight": info["weight"], "vsize": info["vsize"],
            "witness_items": items, "fee_sat_at_10_sat_vb": info["vsize"] * FEE_RATE, "fee_paid_sat": fee_sat,
            "tx_version": tx.version, "sequence": tx.vin[0].nSequence, "locktime": tx.nLockTime,
        }
        self.log.info(f"{name}: {json.dumps(row)}")
        self.rows.append(row)
        return row

    def mine(self, tx):
        """Send tx through the mempool and mine it. Returns the block hash and the fee the mempool saw, in satoshis."""
        node = self.nodes[0]
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], True)
        assert_equal(node.sendrawtransaction(tx.serialize().hex()), tx.txid_hex)
        return self.generate(node, 1)[0], round(res["fees"]["base"] * COIN)

    def test_hand_built(self):
        self.log.info("payment: the first spend from a fresh SLH-DSA key, through leaf B")
        utxos = [self.fund(self.tree.scriptPubKey) for _ in range(3)]
        self.generate(self.nodes[0], 1)

        def slhdsa_signer(signer):
            return lambda tx, prevout, leaf: signer.sign(self.sighash(tx, prevout, leaf, SLHDSA_KEY_VERSION))

        payment = self.build_spend(utxos[0], "slhdsa", slhdsa_signer(self.signer))
        payment_row = self.measure(self.nodes[0], "payment", "slhdsa", payment.txid_hex, *self.mine(payment))

        self.log.info("recovery: a signer made again from the seed spends a second output locked to the same key")
        restored = SLHDSASigner(bytes(bytearray(self.seed)))
        assert restored is not self.signer
        assert_equal(restored.public_key, self.signer.public_key)
        assert_equal(restored.secret_key, self.signer.secret_key)
        recovery = self.build_spend(utxos[1], "slhdsa", slhdsa_signer(restored))
        recovery_row = self.measure(self.nodes[0], "recovery", "slhdsa", recovery.txid_hex, *self.mine(recovery))
        assert payment.wit.vtxinwit[0].scriptWitness.stack[0] != recovery.wit.vtxinwit[0].scriptWitness.stack[0]
        for field in ("size", "stripped_size", "weight", "vsize", "witness_items", "fee_sat_at_10_sat_vb"):
            assert_equal(recovery_row[field], payment_row[field])

        self.log.info("reference_schnorr_leaf: the same transaction spent through leaf A")
        reference = self.build_spend(utxos[2], "schnorr", lambda tx, prevout, leaf: sign_schnorr(self.schnorr_key, self.sighash(tx, prevout, leaf, 0)))
        self.measure(self.nodes[0], "reference_schnorr_leaf", "schnorr", reference.txid_hex, *self.mine(reference))
        return payment_row

    def test_wallet(self, payment_row):
        self.log.info("wallet_payment: a wallet with P2MR descriptors spends through the SLH-DSA leaf")
        node, other = self.nodes
        node.createwallet("pqcompare")
        wallet = node.get_wallet_rpc("pqcompare")
        wallet.createwalletdescriptor("p2mr")
        address = wallet.getnewaddress("", "p2mr")
        default = node.get_wallet_rpc(self.default_wallet_name)
        # Two coins locked to the same key, at the same address.
        coins = [default.sendtoaddress(address, 2) for _ in range(2)]
        self.generate(node, 1)
        utxos = {u["txid"]: {"txid": u["txid"], "vout": u["vout"]} for u in wallet.listunspent(addresses=[address])}
        assert_equal(sorted(utxos), sorted(coins))
        node.createwallet("payee")
        payee = node.get_wallet_rpc("payee")
        payee.createwalletdescriptor("p2mr")
        destination = payee.getnewaddress("", "p2mr")

        backup = os.path.join(node.datadir_path, "pqcompare_backup.dat")
        wallet.backupwallet(backup)

        sent = wallet.sendall(recipients=[destination], inputs=[utxos[coins[0]]], fee_rate=FEE_RATE)
        assert_equal(sent["complete"], True)
        blockhash = self.generate(node, 1)[0]
        fee = round(-wallet.gettransaction(sent["txid"])["fee"] * COIN)
        wallet_payment = self.measure(node, "wallet_payment", "slhdsa", sent["txid"], blockhash, fee)

        self.log.info("wallet_recovery: the backup, restored on a node that has never seen the wallet, spends the second coin")
        assert "pqcompare" not in other.listwallets()
        other.restorewallet("pqcompare_restored", backup)
        restored = other.get_wallet_rpc("pqcompare_restored")
        assert_equal([u["txid"] for u in restored.listunspent()], [coins[1]])
        sent = restored.sendall(recipients=[destination], inputs=[utxos[coins[1]]], fee_rate=FEE_RATE)
        assert_equal(sent["complete"], True)
        blockhash = self.generate(other, 1)[0]
        fee = round(-restored.gettransaction(sent["txid"])["fee"] * COIN)
        wallet_recovery = self.measure(other, "wallet_recovery", "slhdsa", sent["txid"], blockhash, fee)

        # The same SLH-DSA key signed both: the leaf scripts are equal.
        leaves = [bytes.fromhex(node.getrawtransaction(row["txid"], True, node.getblockhash(row["block_height"]))["vin"][0]["txinwitness"][1]) for row in (wallet_payment, wallet_recovery)]
        assert_equal(leaves[0], leaves[1])
        assert_equal(leaves[0], bytes(CScript([leaves[0][1:33], OP_CHECKSLHDSA])))
        for field in ("size", "stripped_size", "weight", "vsize", "witness_items", "fee_sat_at_10_sat_vb"):
            assert_equal(wallet_recovery[field], wallet_payment[field])
            assert_equal(wallet_payment[field], payment_row[field])
        for row in (wallet_payment, wallet_recovery):
            assert_equal((row["tx_version"], row["sequence"]), (2, SEQUENCE))

    def write_results(self):
        path = os.environ.get("PQCOMPARE_RESULTS")
        if not path:
            return
        results = {}
        if os.path.exists(path):
            with open(path, encoding="utf8") as f:
                results = json.load(f)
        names = {row["name"] for row in self.rows}
        results["scenarios"] = [row for row in results.get("scenarios", []) if row["name"] not in names] + self.rows
        with open(path, "w", encoding="utf8") as f:
            json.dump(results, f, indent=2)
            f.write("\n")
        self.log.info(f"Wrote {len(self.rows)} rows to {path}")

    def run_test(self):
        assert_equal(self.nodes[0].getdeploymentinfo()["deployments"]["pq"]["active"], True)
        self.miniwallet = MiniWallet(self.nodes[0])
        self.rows = []

        self.seed = bytes(range(32))
        self.signer = SLHDSASigner(self.seed)
        assert_equal(len(self.signer.public_key), slhdsa.PK_SIZE)
        self.schnorr_key = (1).to_bytes(32, "big")
        self.tree = p2mr_construct([
            ("schnorr", CScript([compute_xonly_pubkey(self.schnorr_key)[0], OP_CHECKSIG])),
            ("slhdsa", CScript([self.signer.public_key, OP_CHECKSLHDSA])),
        ])
        self.payee = p2mr_construct([("payee", CScript([compute_xonly_pubkey((2).to_bytes(32, "big"))[0], OP_CHECKSIG]))])

        payment_row = self.test_hand_built()
        self.test_wallet(payment_row)
        self.write_results()


if __name__ == '__main__':
    PQCompareSLHDSATest(__file__).main()
