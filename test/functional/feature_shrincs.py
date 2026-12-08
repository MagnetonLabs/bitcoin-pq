#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test OP_CHECKSHRINCS, the SHRINCS signature check in Pay-to-Merkle-Root leaves, and
measure the transactions that spend through it.

Node 0 runs with the defaults: on regtest the "pqshrincs" deployment is always active.
Node 1 has it switched off with -vbparams, and behaves as a node without the rule. The
nodes are not connected: node 1 is given the blocks of node 0, and accepts every one of
them.

SHRINCS has a stateful path (small signatures, each from a one-time key) and a
stateless path (5,777 bytes). The measured transactions are:

- "payment": the first signature of a new key pair, stateful.
- "payment_later_...": the second, fifth and tenth signature of the same signer, and
  the one-time key number 255 of another signer, which is the deepest in the tree.
- "recovery": a signer restored from a backup. A backup holds the seed and the tree
  structure and not the counter of used one-time keys, so the restored signer signs
  through the stateless path.

Every measured transaction has version 2, one input (sequence 0xfffffffd) that spends a
confirmed P2MR output with two leaves at depth 1, one P2MR output, and pays 10 sat/vB.
If the environment variable PQCOMPARE_RESULTS names a file, the numbers the node
reports for the mined transactions are written to it.

The signatures are made by the Python implementation of SHRINCS in the test framework,
which was written from the draft and shares no code with the one the node verifies with.
"""

import json
import os

from test_framework import shrincs
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import compute_xonly_pubkey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ser_string_vector,
)
from test_framework.psbt import (
    PSBT,
    PSBT_IN_FINAL_SCRIPTWITNESS,
    PSBT_IN_PQ_P2MR_LEAF_SCRIPT,
    PSBT_IN_WITNESS_UTXO,
    pq_field_key,
)
from test_framework.descriptors import descsum_create
from test_framework.script import (
    CScript,
    OP_1,
    OP_CHECKSHRINCS,
    OP_CHECKSIG,
    OP_VERIFY,
    SHRINCS_KEY_VERSION,
    SIGHASH_ALL,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet
from test_framework.wallet_util import bytes_to_wif

SHRINCS_OFF = "-vbparams=pqshrincs:-2:9223372036854775807"
PSBT_IN_PQ_SHRINCS_SIG = 0x04
ERR_SIGHASH_MISMATCH = "Specified sighash value does not match value stored in PSBT"
AMOUNT = 1_000_000
FEE_RATE = 10  # satoshis per virtual byte
SEQUENCE = 0xfffffffd

MEMPOOL_SCRIPT_ERROR = "mempool-script-verify-flag-failed"
BLOCK_SCRIPT_ERROR = "block-script-verify-flag-failed"

ERR_SIG = "Invalid SHRINCS signature"
ERR_SIG_SIZE = "Invalid SHRINCS signature size"
ERR_SIG_HASHTYPE = "Invalid SHRINCS signature hash type"
ERR_PUSH_SIZE = "Push value size limit exceeded"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"


def flip_bit(data, pos):
    return data[:pos] + bytes([data[pos] ^ 1]) + data[pos + 1:]


def compact_size_len(n):
    return 1 if n < 253 else 3 if n <= 0xffff else 5


class PQCompareSHRINCSTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        # Wallets where they are compiled, for the RPCs of the wallet; none is created at startup.
        self.uses_wallet = None
        self.extra_args = [
            ["-acceptnonstdtxn=0"],
            ["-acceptnonstdtxn=0", SHRINCS_OFF],
        ]

    def setup_network(self):
        # The nodes disagree on the validity of blocks, so they stay unconnected.
        self.setup_nodes()

    def tree_for(self, public_key):
        """The measured output: leaf A `<x-only key> OP_CHECKSIG`, leaf B `<SHRINCS key> OP_CHECKSHRINCS`."""
        return p2mr_construct([
            ("schnorr", CScript([self.schnorr_pubkey, OP_CHECKSIG])),
            ("shrincs", CScript([public_key, OP_CHECKSHRINCS])),
        ])

    def fund(self, tree):
        """Create an output of AMOUNT to the tree. Returns the outpoint and the output; not mined yet."""
        res = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=tree.scriptPubKey, amount=AMOUNT)
        return COutPoint(int(res["txid"], 16), res["sent_vout"]), res["tx"].vout[res["sent_vout"]]

    def mine(self):
        """Mine the mempool of node 0 and give the block to node 1, which runs without the deployment."""
        blockhash = self.generate(self.wallet, 1, sync_fun=self.no_op)[0]
        assert_equal(self.nodes[1].submitblock(self.nodes[0].getblock(blockhash, 0)), None)
        assert_equal(self.nodes[1].getbestblockhash(), blockhash)
        return blockhash

    def unsigned(self, utxo, tree, signature_size):
        """The measured transaction without its witness. It pays FEE_RATE for a signature of the given size."""
        outpoint, prevout = utxo
        leaf = tree.leaves["shrincs"]
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = 0
        tx.vin = [CTxIn(outpoint, nSequence=SEQUENCE)]
        tx.vout = [CTxOut(prevout.nValue, tree.scriptPubKey)]
        stripped_size = len(tx.serialize_without_witness())
        items = [signature_size, len(leaf.script), len(p2mr_control_block(leaf))]
        # Marker and flag, the number of items, and each item with its length.
        witness_size = 2 + 1 + sum(compact_size_len(n) + n for n in items)
        vsize = (4 * stripped_size + witness_size + 3) // 4
        tx.vout[0].nValue = prevout.nValue - FEE_RATE * vsize
        return tx

    def set_witness(self, tx, witness):
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = witness

    def sighash(self, tx, utxo, leaf, hash_type=SIGHASH_DEFAULT, key_version=SHRINCS_KEY_VERSION):
        return TaprootSignatureHash(tx, [utxo[1]], hash_type, 0, scriptpath=True, leaf_script=leaf.script, leaf_ver=leaf.version, codeseparator_pos=0xffffffff, key_version=key_version)

    def signed(self, utxo, tree, signer, signature_size):
        """The measured transaction, signed by the signer with whatever path its state selects."""
        leaf = tree.leaves["shrincs"]
        tx = self.unsigned(utxo, tree, signature_size)
        message = self.sighash(tx, utxo, leaf)
        sig = signer.sign(message)
        assert_equal(len(sig), signature_size)
        assert shrincs.shrincs_verify(message, sig, b"", signer.pubkey)
        self.set_witness(tx, [sig, leaf.script, p2mr_control_block(leaf)])
        return tx

    def measure(self, name, path, tx, utxo, **extra):
        """Send the transaction, mine it, and record what node 0 says about it."""
        node = self.nodes[0]
        accepted = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(accepted["allowed"], True)
        txid = node.sendrawtransaction(tx.serialize().hex())
        assert_equal(txid, tx.txid_hex)
        blockhash = self.mine()
        mined = node.getrawtransaction(txid, 2, blockhash)
        assert_equal(mined["confirmations"], 1)
        assert_equal(mined["in_active_chain"], True)
        # Node 1, without the deployment, has the same transaction in the same block.
        assert_equal(self.nodes[1].getrawtransaction(txid, 1, blockhash)["hash"], mined["hash"])

        # The shape of the measured transaction.
        assert_equal((mined["version"], mined["locktime"], len(mined["vin"]), len(mined["vout"])), (2, 0, 1, 1))
        assert_equal(mined["vin"][0]["sequence"], SEQUENCE)
        assert_equal(mined["vin"][0]["scriptSig"]["hex"], "")
        assert_equal(len(mined["vout"][0]["scriptPubKey"]["hex"]) // 2, 34)
        assert_equal(mined["vout"][0]["scriptPubKey"]["type"], "witness_v2_p2mr")
        witness_items = [len(item) // 2 for item in mined["vin"][0]["txinwitness"]]
        assert_equal(len(witness_items), 3)

        # The sizes that the node reports, against the ones counted here.
        size, weight, vsize = mined["size"], mined["weight"], mined["vsize"]
        stripped_size = len(tx.serialize_without_witness())
        assert_equal(size, len(tx.serialize()))
        assert_equal(weight, 3 * stripped_size + size)
        assert_equal(vsize, (weight + 3) // 4)
        assert_equal(accepted["vsize"], vsize)
        fee = utxo[1].nValue - tx.vout[0].nValue
        assert_equal(fee, FEE_RATE * vsize)
        assert_equal(int(mined["fee"] * COIN), fee)
        assert_equal(int(accepted["fees"]["base"] * COIN), fee)

        row = {
            "name": name, "path": path, "integrated": True, "txid": txid, "block_height": node.getblock(blockhash)["height"],
            "size": size, "stripped_size": stripped_size, "weight": weight, "vsize": vsize,
            "witness_items": witness_items, "fee_sat_at_10_sat_vb": fee,
        }
        row.update(extra)
        self.scenarios.append(row)
        self.log.info(f"- {name}: signature {witness_items[0]} bytes, size {size}, weight {weight}, vsize {vsize}, fee {fee} sat")
        return COutPoint(int(txid, 16), 0), tx.vout[0]

    def submit_block(self, node, txs):
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), ntime=node.getblockheader(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return block, node.submitblock(block.serialize().hex())

    def check_invalid(self, tx, error, *, mempool_reason=None):
        """Check that node 0 refuses tx in its mempool and in a block, and that node 1, without the
        deployment, accepts the same block: the rule is a soft fork."""
        node, old_node = self.nodes
        reason = mempool_reason or f"{MEMPOOL_SCRIPT_ERROR} ({error})"
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], reason)
        assert_raises_rpc_error(-26, reason, node.sendrawtransaction, tx.serialize().hex())

        tip = node.getbestblockhash()
        block, res = self.submit_block(node, [tx])
        assert_equal(res, f"{BLOCK_SCRIPT_ERROR} ({error})")
        assert_equal(node.getbestblockhash(), tip)

        assert_equal(old_node.getbestblockhash(), tip)
        assert_equal(old_node.submitblock(block.serialize().hex()), None)
        assert_equal(old_node.getbestblockhash(), block.hash_hex)
        # Take node 1 back to the chain of node 0.
        old_node.invalidateblock(block.hash_hex)
        assert_equal(old_node.getbestblockhash(), tip)

    def test_deployment(self):
        self.log.info("The deployment is active on node 0 by default, and off on node 1 because -vbparams says so")
        node, old_node = self.nodes
        info = node.getdeploymentinfo()
        assert_equal(info["deployments"]["pqshrincs"]["active"], True)
        assert_equal(info["deployments"]["pqshrincs"]["type"], "bip9")
        assert "SHRINCS" in info["script_flags"]
        assert_equal(info["deployments"]["pq"]["active"], True)
        old_info = old_node.getdeploymentinfo()
        assert "pqshrincs" not in old_info["deployments"]
        assert "SHRINCS" not in old_info["script_flags"]
        assert "P2MR" in old_info["script_flags"]
        assert "pqsunset" not in info["deployments"]
        # Listed as pq is: always active from the genesis block, without signalling.
        assert_equal(info["deployments"]["pqshrincs"], info["deployments"]["pq"])
        assert_equal(info["deployments"]["pqshrincs"]["bip9"]["status"], "active")
        assert_equal(info["deployments"]["pqshrincs"]["height"], 0)
        self.log.info("- getblocktemplate lists the rule pqshrincs on node 0, a rule a client may ignore, and not on node 1")
        template = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(template["rules"][-2:], ["pq", "pqshrincs"])
        assert "pqshrincs" not in template["vbavailable"]
        old_template = old_node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(old_template["rules"][-1], "pq")
        assert "pqshrincs" not in old_template["vbavailable"]

    def test_payments(self):
        node = self.nodes[0]
        self.log.info("Scenario 1: a new key pair signs its first payment with a one-time key")
        signer = shrincs.Signer.generate(bytes(range(1, 49)))
        assert_equal(signer.sf_structure, bytes([0, 255]))
        assert_equal(len(signer.pubkey), 48)
        tree = self.tree_for(signer.pubkey)
        leaf = tree.leaves["shrincs"]
        assert_equal(len(leaf.script), 50)
        assert_equal(len(p2mr_control_block(leaf)), 33)
        assert_equal(node.decodescript(leaf.script.hex())["asm"], f"{signer.pubkey.hex()} OP_RIGHT")
        self.sizes = {"public_key": len(signer.pubkey), "leaf_script": len(leaf.script), "control_block": len(p2mr_control_block(leaf)), "signature": {}}

        # A backup of the signer, taken before it signs anything: the seed and the tree structure.
        backup = signer.backup()
        assert_equal(len(backup[0]) + len(backup[1]), 50)

        # Two outputs locked to the same key: one for the signer, one for the restored signer below.
        utxo = self.fund(tree)
        self.recovery_utxo = self.fund(tree)
        self.recovery_tree = tree
        self.backup = backup
        self.mine()

        size = shrincs.stateful_signature_size(1)
        assert_equal(size, 548)
        tx = self.signed(utxo, tree, signer, size)
        first_sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        self.first_signature = first_sig
        # The first byte is the height of the one-time key, 254: one level below the root.
        assert_equal(first_sig[0], 254)
        assert_equal(signer.state_ctr, 1)
        self.sizes["signature"]["stateful, signature 1 (one-time key at depth 1)"] = size

        self.log.info("- a changed signature is refused by node 0 and accepted in a block by node 1")
        bad = self.unsigned(utxo, tree, size)
        self.set_witness(bad, [flip_bit(first_sig, 30), leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(bad, ERR_SIG)
        self.set_witness(bad, [flip_bit(first_sig, 17), leaf.script, p2mr_control_block(leaf)])  # another one-time key
        self.check_invalid(bad, ERR_SIG)
        self.set_witness(bad, [bytes([253]) + first_sig[1:], leaf.script, p2mr_control_block(leaf)])  # another height
        self.check_invalid(bad, ERR_SIG_SIZE)
        self.set_witness(bad, [bytes([255]) + first_sig[1:], leaf.script, p2mr_control_block(leaf)])  # presented as stateless
        self.check_invalid(bad, ERR_SIG_SIZE)
        self.set_witness(bad, [first_sig + bytes([SIGHASH_DEFAULT]), leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(bad, ERR_SIG_HASHTYPE)
        self.set_witness(bad, [first_sig + bytes([SIGHASH_ALL]), leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(bad, ERR_SIG)
        self.set_witness(bad, [first_sig[:-1], leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(bad, ERR_PUSH_SIZE, mempool_reason="bad-witness-nonstandard")
        self.set_witness(bad, [first_sig[:64], leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(bad, ERR_SIG_SIZE)
        self.set_witness(bad, [b"", leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(bad, ERR_EVAL_FALSE)
        self.log.info("- node 1, without the deployment, does not relay the valid spend: for it the opcode is OP_SUCCESS129")
        res = self.nodes[1].testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "bad-witness-nonstandard")

        utxo = self.measure("payment", "stateful, signature 1 of the key pair (one-time key at depth 1)", tx, utxo, signature_number=1)

        self.log.info("Later payments of the same signer: each one-time key is one level deeper, and 16 bytes more")
        for number in range(2, 11):
            size = shrincs.stateful_signature_size(number)
            tx = self.signed(utxo, tree, signer, size)
            sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
            assert_equal(sig[0], 255 - number)
            assert_equal(signer.state_ctr, number)
            if number in (2, 5, 10):
                self.sizes["signature"][f"stateful, signature {number} (one-time key at depth {number})"] = size
                utxo = self.measure(f"payment_later_{number}", f"stateful, signature {number} of the key pair (one-time key at depth {number})", tx, utxo, signature_number=number)
            else:
                node.sendrawtransaction(tx.serialize().hex())
                self.mine()
                utxo = COutPoint(tx.txid_int, 0), tx.vout[0]
        self.last_utxo = utxo
        self.signer = signer

        self.log.info("- a signature with a hash type byte is one byte longer")
        tx = self.unsigned(utxo, tree, shrincs.stateful_signature_size(11) + 1)
        sig = signer.sign(self.sighash(tx, utxo, leaf, hash_type=SIGHASH_ALL)) + bytes([SIGHASH_ALL])
        assert_equal(len(sig), 710)
        self.set_witness(tx, [sig, leaf.script, p2mr_control_block(leaf)])
        assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"], True)
        node.sendrawtransaction(tx.serialize().hex())
        blockhash = self.mine()
        assert_equal(node.getrawtransaction(tx.txid_hex, 1, blockhash)["confirmations"], 1)

    def test_deepest(self):
        self.log.info("The largest stateful signature: one-time key number 255 of a key pair, at depth 255")
        # Another key pair, whose signer starts at counter 254 as if it had signed 254 times. The
        # one-time keys before that are skipped, which is safe; they are never used.
        signer = shrincs.Signer.generate(bytes(range(101, 149)))
        signer.state_ctr = 254
        tree = self.tree_for(signer.pubkey)
        utxo = self.fund(tree)
        self.mine()
        size = shrincs.stateful_signature_size(255)
        assert_equal(size, 4619)
        tx = self.signed(utxo, tree, signer, size)
        assert_equal(tx.wit.vtxinwit[0].scriptWitness.stack[0][0], 0)
        self.sizes["signature"]["stateful, signature 255 (one-time key at depth 255)"] = size
        utxo = self.measure("payment_later_255", "stateful, one-time key number 255 of a key pair (depth 255); the 254 keys before it were skipped, not used", tx, utxo, signature_number=255)

        self.log.info("- after the last one-time key, number 256, the signer has only the stateless path left")
        assert_equal(signer.state_ctr, 255)
        message = b"\x01" * 32
        last = signer.sign(message)
        assert_equal((len(last), last[0], signer.state_ctr), (4619, 0, None))
        assert shrincs.shrincs_verify(message, last, b"", signer.pubkey)
        stateless = signer.sign(message)
        assert_equal((len(stateless), stateless[0], signer.state_ctr), (5777, 255, None))
        assert shrincs.shrincs_verify(message, stateless, b"", signer.pubkey)

    def test_recovery(self):
        node = self.nodes[0]
        self.log.info("Scenario 2: a signer restored from a backup signs through the stateless path")
        # The original signer has made 11 signatures since the backup was taken.
        assert_equal(self.signer.state_ctr, 11)
        restored = shrincs.Signer.restore(self.backup)
        tree = self.recovery_tree
        leaf = tree.leaves["shrincs"]
        # The same keys, and no counter: the backup has none, and a counter that is not known to be
        # current must not be used. The restored signer knows it was made from a backup.
        assert_equal(restored.pubkey, self.signer.pubkey)
        assert_equal(restored.seckey, self.signer.seckey)
        assert_equal(restored.state_ctr, None)

        utxo = self.recovery_utxo
        size = shrincs.SHRINCS_SL_SIGNATURE_SIZE
        assert_equal(size, 5777)
        tx = self.signed(utxo, tree, restored, size)
        sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        assert_equal(sig[0], 255)
        assert_equal(restored.state_ctr, None)
        self.sizes["signature"]["stateless"] = size

        # Had the restored signer started a counter at 0 instead, it would have signed with the
        # one-time key that the original used for "payment". Nothing in the node can tell: the
        # result verifies. The transaction is not sent.
        reused = shrincs.shrincs_sign(self.sighash(self.unsigned(utxo, tree, 548), utxo, leaf), b"", restored.seckey, 0)
        assert_equal(reused[:1] + reused[17:18], self.first_signature[:1] + self.first_signature[17:18])
        assert reused != self.first_signature

        self.log.info("- a changed stateless signature, and one presented as stateful, are refused")
        bad = self.unsigned(utxo, tree, size)
        self.set_witness(bad, [flip_bit(sig, 3000), leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(bad, ERR_SIG)
        self.set_witness(bad, [bytes([0]) + sig[1:], leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(bad, ERR_SIG_SIZE)
        self.set_witness(bad, [bytes([0]) + sig[1:4619], leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(bad, ERR_SIG)
        # A signature for the message of another key version: BIP 342 (0) and OP_CHECKSLHDSA (2).
        for key_version in (0, 2):
            wrong = shrincs.shrincs_sign(self.sighash(bad, utxo, leaf, key_version=key_version), b"", restored.seckey, None)
            self.set_witness(bad, [wrong, leaf.script, p2mr_control_block(leaf)])
            self.check_invalid(bad, ERR_SIG)

        utxo = self.measure("recovery", "stateless, by a signer restored from a backup taken before signature 1", tx, utxo)

        self.log.info("- the restored signer stays stateless: its next payment has the same size")
        tx = self.signed(utxo, tree, restored, size)
        assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"], True)
        node.sendrawtransaction(tx.serialize().hex())
        blockhash = self.mine()
        again = node.getrawtransaction(tx.txid_hex, 1, blockhash)
        recovery = self.scenarios[-1]
        assert_equal((again["size"], again["weight"], again["vsize"]), (recovery["size"], recovery["weight"], recovery["vsize"]))

    def finished_psbt(self, tx, utxo):
        """A PSBT for tx. Its only input has the witness of tx as its final witness."""
        psbt = PSBT.from_base64(self.nodes[0].converttopsbt(tx.serialize_without_witness().hex()))
        psbt.i[0].map[PSBT_IN_WITNESS_UTXO] = utxo[1].serialize()
        psbt.i[0].map[PSBT_IN_FINAL_SCRIPTWITNESS] = ser_string_vector(tx.wit.vtxinwit[0].scriptWitness.stack)
        return psbt.to_base64()

    def partial_psbt(self, tx, utxo, tree, public_key, sig=None):
        """A PSBT for tx, not finalized: the script of its SHRINCS leaf and the signature of tx (or
        sig) in "bitcoin-pq" fields."""
        leaf = tree.leaves["shrincs"]
        psbt = PSBT.from_base64(self.nodes[0].converttopsbt(tx.serialize_without_witness().hex()))
        psbt.i[0].map[PSBT_IN_WITNESS_UTXO] = utxo[1].serialize()
        psbt.i[0].map[pq_field_key(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, p2mr_control_block(leaf))] = bytes(leaf.script) + bytes([leaf.version])
        psbt.i[0].map[pq_field_key(PSBT_IN_PQ_SHRINCS_SIG, public_key + leaf.leaf_hash)] = sig or tx.wit.vtxinwit[0].scriptWitness.stack[0]
        return psbt.to_base64()

    def check_join(self, node, kept):
        """joinpsbts of two PSBTs with "bitcoin-pq" fields of every subtype keeps those of the
        subtypes in kept: a signature is for the transaction that it came from."""
        prefix = pq_field_key(0)[:-1]
        fields = {
            0x00: (bytes([0xc1]) + bytes(32), bytes(CScript([bytes(48), OP_CHECKSHRINCS])) + bytes([0xc0])),
            0x01: (bytes([0x11]) * 64, bytes([0x33]) * 7856),
            0x02: (bytes([0x11]) * 32, bytes(9)),
            0x04: (bytes([0x44]) * 48 + bytes(32), bytes([254]) + bytes(547)),
            0x05: (bytes([0x44]) * 48, bytes(9)),
            0x7f: (b"key", b"value"),
        }
        psbts = []
        for n in range(2):
            psbt = PSBT.from_base64(node.createpsbt([{"txid": f"{n + 1:064x}", "vout": 0}], [{"data": "00"}], psbt_version=0))
            for subtype, (key_data, value) in fields.items():
                psbt.i[0].map[pq_field_key(subtype, key_data)] = value
            psbts.append(psbt.to_base64())
        joined = PSBT.from_base64(node.joinpsbts(psbts))
        assert_equal(len(joined.i), 2)
        for input_map in joined.i:
            assert_equal(sorted(key[len(prefix)] for key in input_map.map if isinstance(key, bytes) and key.startswith(prefix)), kept)

    def check_rpcs(self, node, tx, utxo, tree, public_key, complete, partial):
        """Every RPC that signs, finalizes or judges the input of tx keeps its witness and calls it
        complete if and only if the rules of node's next block accept it. With partial, also a PSBT
        with the signature of tx in its field, which a finalizer completes only where the rule
        applies (it completes the leaf that the wallet makes, `<key> OP_CHECKSHRINCS`)."""
        signed = tx.serialize().hex()
        assert_equal(node.testmempoolaccept([signed])[0]["allowed"], complete)
        prevtxs = [{"txid": f"{utxo[0].hash:064x}", "vout": utxo[0].n, "scriptPubKey": utxo[1].scriptPubKey.hex(), "amount": utxo[1].nValue / COIN}]
        res = node.signrawtransactionwithkey(signed, [], prevtxs)
        assert_equal((res["hex"], res["complete"]), (signed, complete))
        assert_equal(node.combinerawtransaction([signed, signed]), signed if complete else tx.serialize_without_witness().hex())

        finished = self.finished_psbt(tx, utxo)
        res = node.finalizepsbt(finished)
        assert_equal((res["complete"], res.get("hex")), (complete, signed if complete else None))
        analysis = node.analyzepsbt(finished)
        assert_equal((analysis["inputs"][0]["is_final"], analysis["next"]), (complete, "extractor" if complete else "updater"))
        assert_equal(node.descriptorprocesspsbt(finished, [])["complete"], complete)

        if partial:
            partial = self.partial_psbt(tx, utxo, tree, public_key)
            res = node.finalizepsbt(partial)
            assert_equal((res["complete"], res.get("hex")), (complete, signed if complete else None))
            assert_equal(node.analyzepsbt(partial)["next"], "finalizer" if complete else "updater")
            assert_equal(node.descriptorprocesspsbt(partial, [])["complete"], complete)
            # A signature with a hash type byte that is not the input's is refused while the rule
            # applies, and is not read at all where it does not.
            wrong = self.partial_psbt(tx, utxo, tree, public_key, sig=tx.wit.vtxinwit[0].scriptWitness.stack[0] + bytes([SIGHASH_ALL]))
            if complete:
                assert_raises_rpc_error(-22, ERR_SIGHASH_MISMATCH, node.descriptorprocesspsbt, wrong, [])
            else:
                assert_equal(node.descriptorprocesspsbt(wrong, [])["complete"], False)

        if self.is_wallet_compiled():
            w = node.get_wallet_rpc("rpcs")
            assert_equal(w.walletprocesspsbt(finished)["complete"], complete)
            if partial:
                assert_equal(w.walletprocesspsbt(partial)["complete"], complete)
            res = w.signrawtransactionwithwallet(signed)
            assert_equal((res["hex"], res["complete"]), (signed, complete))

    def test_rpcs_follow_the_chain(self):
        self.log.info("RPCs take the rule of OP_CHECKSHRINCS from the chain, not from the witness")
        node, old_node = self.nodes
        if self.is_wallet_compiled():
            for n in self.nodes:
                n.createwallet("rpcs")
        signer = shrincs.Signer.generate(bytes(range(201, 249)))
        template = self.tree_for(signer.pubkey)
        # A leaf that uses the opcode and is not the leaf the wallet makes.
        custom = p2mr_construct([
            ("schnorr", CScript([self.schnorr_pubkey, OP_CHECKSIG])),
            ("shrincs", CScript([signer.pubkey, OP_CHECKSHRINCS, OP_VERIFY, OP_1])),
        ])
        utxos = [self.fund(tree) for tree in (template, custom)]
        self.mine()
        txs = [self.signed(utxo, tree, signer, shrincs.stateful_signature_size(n + 1)) for n, (utxo, tree) in enumerate(zip(utxos, (template, custom)))]

        for name, tx, utxo, tree in zip(("the wallet's leaf", "another leaf"), txs, utxos, (template, custom)):
            self.log.info(f"- {name}: complete where the rule applies, and not on the node without it")
            self.check_rpcs(node, tx, utxo, tree, signer.pubkey, complete=True, partial=tree is template)
            self.check_rpcs(old_node, tx, utxo, tree, signer.pubkey, complete=False, partial=tree is template)

        self.log.info("- joinpsbts removes the signatures of P2MR leaves, of SHRINCS ones only where the rule applies")
        self.check_join(node, kept=[0x00, 0x02, 0x05, 0x7f])
        self.check_join(old_node, kept=[0x00, 0x02, 0x04, 0x05, 0x7f])

        if not self.is_wallet_compiled():
            return
        self.log.info("- a wallet that signs through the Schnorr leaf keeps a valid SHRINCS witness")
        node.createwallet("schnorr_key", blank=True)
        w = node.get_wallet_rpc("schnorr_key")
        desc = descsum_create(f"mr({{pk({bytes_to_wif((1).to_bytes(32, 'big'))}),shrincs({signer.pubkey.hex()})}})")
        assert_equal(w.importdescriptors([{"desc": desc, "timestamp": "now"}])[0]["success"], True)
        signed = txs[0].serialize().hex()
        assert_equal(w.signrawtransactionwithwallet(signed), {"hex": signed, "complete": True})
        # It signs an input that has no witness yet through its own leaf.
        res = w.signrawtransactionwithwallet(txs[0].serialize_without_witness().hex())
        assert_equal(res["complete"], True)
        assert_equal(len(node.decoderawtransaction(res["hex"])["vin"][0]["txinwitness"][0]) // 2, 64)

    def test_pq_off(self):
        self.log.info("With pq off, pqshrincs is off too, and the RPCs answer as Bitcoin Core v32.1")
        self.restart_node(1, extra_args=["-acceptnonstdtxn=0", "-vbparams=pq:-2:9223372036854775807"])
        info = self.nodes[1].getdeploymentinfo()
        assert_equal(sorted(info["deployments"]), ["bip34", "bip65", "bip66", "csv", "segwit", "testdummy"])
        assert not {"P2MR", "SLHDSA", "SHRINCS"} & set(info["script_flags"])
        assert_equal(self.nodes[1].getblocktemplate({"rules": ["segwit"]})["rules"], ["csv", "!segwit", "taproot"])
        # joinpsbts keeps every "bitcoin-pq" field, as v32.1 keeps every proprietary field.
        self.check_join(self.nodes[1], kept=[0x00, 0x01, 0x02, 0x04, 0x05, 0x7f])

        self.log.info("With pq scheduled, or scheduled to fail, pqshrincs is never active unless scheduled too")
        for pq in ["-vbparams=pq:0:9223372036854775807", "-vbparams=pq:0:1"]:
            self.restart_node(1, extra_args=["-acceptnonstdtxn=0", pq])
            info = self.nodes[1].getdeploymentinfo()
            assert "pqshrincs" not in info["deployments"]
            assert_equal(info["deployments"]["pq"]["active"], False)
            assert not {"P2MR", "SLHDSA", "SHRINCS"} & set(info["script_flags"])
            assert_equal(self.nodes[1].getblocktemplate({"rules": ["segwit"]})["rules"], ["csv", "!segwit", "taproot"])
        self.restart_node(1, extra_args=["-acceptnonstdtxn=0", "-vbparams=pq:0:9223372036854775807", "-vbparams=pqshrincs:0:9223372036854775807"])
        info = self.nodes[1].getdeploymentinfo()
        assert_equal(info["deployments"]["pqshrincs"]["active"], False)
        assert_equal(info["deployments"]["pqshrincs"]["bip9"]["start_time"], 0)

    def write_results(self):
        path = os.environ.get("PQCOMPARE_RESULTS")
        if not path:
            return
        results = {}
        if os.path.exists(path):
            with open(path, encoding="utf8") as f:
                results = json.load(f)
        results["sizes"] = self.sizes
        results["scenarios"] = self.scenarios
        with open(path, "w", encoding="utf8") as f:
            json.dump(results, f, indent=2)
            f.write("\n")
        self.log.info(f"Wrote {len(self.scenarios)} scenarios to {path}")

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.schnorr_pubkey = compute_xonly_pubkey((1).to_bytes(32, "big"))[0]
        self.scenarios = []

        self.test_deployment()
        self.test_payments()
        self.test_deepest()
        self.test_recovery()

        assert_equal([row["name"] for row in self.scenarios], ["payment", "payment_later_2", "payment_later_5", "payment_later_10", "payment_later_255", "recovery"])
        assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())
        self.test_rpcs_follow_the_chain()
        self.test_pq_off()
        self.write_results()


if __name__ == '__main__':
    PQCompareSHRINCSTest(__file__).main()
