#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Pay-to-Merkle-Root outputs (BIP 360).

Node 0 enforces the post-quantum deployment ("pq"), which is always active on
regtest. Node 1 has the deployment turned off, so a P2MR output is an undefined
witness program for it. Node 2 activates the deployment through version bits
signalling. The nodes are not connected.
"""

import base64

from test_framework.address import (
    address_to_scriptpubkey,
    merkle_root_to_p2mr,
)
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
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
    ser_string_vector,
    tx_from_hex,
)
from test_framework.psbt import (
    PSBT,
    PSBT_IN_FINAL_SCRIPTWITNESS,
    PSBT_IN_NON_WITNESS_UTXO,
    PSBT_IN_PQ_P2MR_LEAF_SCRIPT,
    PSBT_IN_PQ_P2MR_MERKLE_ROOT,
    PSBT_IN_PQ_SLHDSA_DERIVATION,
    PSBT_IN_PQ_SLHDSA_SIG,
    PSBT_IN_TAP_SCRIPT_SIG,
    PSBT_IN_WITNESS_UTXO,
    PSBT_OUT_PQ_P2MR_TREE,
    PSBT_OUT_PQ_SLHDSA_DERIVATION,
    PSBT_PQ_IDENTIFIER,
    pq_field_key,
)
from test_framework.script import (
    ANNEX_TAG,
    CScript,
    OP_CHECKSIG,
    OP_CHECKSLHDSA,
    OP_DROP,
    OP_RETURN,
    SIGHASH_DEFAULT,
    SLHDSA_KEY_VERSION,
    TaprootSignatureHash,
    hash160,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework import slhdsa
from test_framework.slhdsa import derive_from_bip32_child
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

PQ_OFF = "-vbparams=pq:-2:9223372036854775807"
# Signalling starts at once. On regtest the deployment then locks in at height 432 and its
# rules apply from block 576 on.
PQ_SIGNALLED = "-vbparams=pq:0:9223372036854775807"
PQ_ACTIVATION_HEIGHT = 576
AMOUNT = 100_000
FEE = 1_000
UNKNOWN_LEAF_VERSION = 0xc2

MEMPOOL_SCRIPT_ERROR = "mempool-script-verify-flag-failed"
BLOCK_SCRIPT_ERROR = "block-script-verify-flag-failed"

ERR_SIG = "Invalid Schnorr signature"
ERR_CONTROL_BYTE = "Invalid P2MR control byte"
ERR_CONTROL_SIZE = "Invalid Taproot control block size"
ERR_MISMATCH = "Witness program hash mismatch"
ERR_WITNESS_SIZE = "P2MR witness must contain a script and a control block"
ERR_WITNESS_EMPTY = "Witness program was passed an empty witness"
ERR_UNKNOWN_LEAF = "Taproot version reserved for soft-fork upgrades"
ERR_UNDEFINED_WITNESS_VERSION = "Witness version reserved for soft-fork upgrades"


class P2MRTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        # The wallet is only used by one part of the test, which is skipped without it.
        self.uses_wallet = None
        self.extra_args = [
            # The block filter index is for scanblocks.
            ["-acceptnonstdtxn=0", "-blockfilterindex=1"],
            ["-acceptnonstdtxn=0", "-blockfilterindex=1", PQ_OFF],
            ["-acceptnonstdtxn=0", PQ_SIGNALLED],
        ]

    def setup_network(self):
        # The nodes disagree on the validity of blocks, so they stay unconnected.
        self.setup_nodes()

    def fund(self, wallet, node, script_pubkey):
        """Create a P2MR output. Returns the outpoint and the output."""
        res = wallet.send_to(from_node=node, scriptPubKey=script_pubkey, amount=AMOUNT)
        self.funding_txs[int(res["txid"], 16)] = res["tx"]
        return COutPoint(int(res["txid"], 16), res["sent_vout"]), res["tx"].vout[res["sent_vout"]]

    def spend(self, wallet, utxo, witness=None):
        """Create a transaction that spends a single P2MR output to the wallet."""
        outpoint, prevout = utxo
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint)]
        tx.vout = [CTxOut(prevout.nValue - FEE, wallet.get_output_script())]
        if witness is not None:
            self.set_witness(tx, witness)
        return tx

    def set_witness(self, tx, witness):
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = witness

    def sign(self, tx, utxo, leaf, key, *, annex=None):
        """Sign the only input of tx for a script path spend through the given leaf."""
        sighash = TaprootSignatureHash(tx, [utxo[1]], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script, leaf_ver=leaf.version, codeseparator_pos=0xffffffff, annex=annex)
        return sign_schnorr(key, sighash)

    def submit_block(self, node, txs):
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), ntime=node.getblockheader(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return block, node.submitblock(block.serialize().hex())

    def check_block_accepted(self, node, tx):
        block, res = self.submit_block(node, [tx])
        assert_equal(res, None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        assert_equal(node.gettxout(tx.txid_hex, 0)["confirmations"], 1)

    def check_block_rejected(self, node, tx, error):
        tip = node.getbestblockhash()
        _, res = self.submit_block(node, [tx])
        assert_equal(res, f"{BLOCK_SCRIPT_ERROR} ({error})")
        assert_equal(node.getbestblockhash(), tip)

    def check_mempool_rejected(self, node, tx, reason):
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], reason)
        assert_raises_rpc_error(-26, reason, node.sendrawtransaction, tx.serialize().hex())

    def check_invalid(self, node, tx, error, *, mempool_reason=None):
        """Check that tx is rejected by the mempool and makes a block invalid."""
        self.check_mempool_rejected(node, tx, mempool_reason or f"{MEMPOOL_SCRIPT_ERROR} ({error})")
        self.check_block_rejected(node, tx, error)

    def check_nonstandard(self, node, tx, mempool_reason):
        """Check that tx is rejected by the mempool but valid in a block."""
        self.check_mempool_rejected(node, tx, mempool_reason)
        self.check_block_accepted(node, tx)

    def check_standard(self, node, wallet, tx):
        """Check that tx is accepted by the mempool and mined."""
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], True)
        txid = node.sendrawtransaction(tx.serialize().hex())
        assert_equal(txid, tx.txid_hex)
        assert txid in node.getrawmempool()
        blockhash = self.generate(wallet, 1, sync_fun=self.no_op)[0]
        assert_equal(node.gettxout(txid, 0)["confirmations"], 1)
        assert_equal(node.getrawtransaction(txid, True, blockhash)["confirmations"], 1)
        assert_equal(node.gettxout(tx.vin[0].prevout.hash.to_bytes(32, "big").hex(), tx.vin[0].prevout.n), None)

    def test_deployment(self):
        self.log.info("The pq deployment is active on regtest unless it is turned off")
        pq_on = self.nodes[0].getdeploymentinfo()["deployments"]["pq"]
        assert_equal(pq_on["type"], "bip9")
        assert_equal(pq_on["active"], True)
        assert_equal(pq_on["bip9"]["status"], "active")
        # A deployment that can never activate is not listed.
        assert "pq" not in self.nodes[1].getdeploymentinfo()["deployments"]

    def test_address(self, tree):
        self.log.info("P2MR outputs have a bech32m address with witness version 2")
        for node in self.nodes:
            address = merkle_root_to_p2mr(tree.merkle_root)
            assert address.startswith("bcrt1z")
            assert_equal(address_to_scriptpubkey(address), tree.scriptPubKey)
            info = node.validateaddress(address)
            assert_equal(info["isvalid"], True)
            assert_equal(info["address"], address)
            assert_equal(info["scriptPubKey"], tree.scriptPubKey.hex())
            # The same fields as for any other witness program that the wallet cannot solve.
            assert "isscript" not in info
            assert_equal(info["iswitness"], True)
            assert_equal(info["witness_version"], 2)
            assert_equal(info["witness_program"], tree.merkle_root.hex())
            decoded = node.decodescript(tree.scriptPubKey.hex())
            assert_equal(decoded["type"], "witness_v2_p2mr")
            assert_equal(decoded["address"], address)
            assert_equal(decoded["asm"], f"2 {tree.merkle_root.hex()}")
            assert "segwit" not in decoded
            assert "p2sh" not in decoded

    def test_valid_spends(self, node, wallet, tree, keys):
        self.log.info("A P2MR output is created and spent through each of its signature leaves")
        address = merkle_root_to_p2mr(tree.merkle_root)
        utxos = {name: self.fund(wallet, node, tree.scriptPubKey) for name in ["a", "b"]}
        blockhash = self.generate(wallet, 1, sync_fun=self.no_op)[0]
        for outpoint, _ in utxos.values():
            funding_txid = outpoint.hash.to_bytes(32, "big").hex()
            txout = node.gettxout(funding_txid, outpoint.n)
            assert_equal(txout["scriptPubKey"]["type"], "witness_v2_p2mr")
            assert_equal(txout["scriptPubKey"]["address"], address)
            vout = node.getrawtransaction(funding_txid, True, blockhash)["vout"][outpoint.n]
            assert_equal(vout["scriptPubKey"]["type"], "witness_v2_p2mr")
            assert_equal(vout["scriptPubKey"]["address"], address)

        # Leaf "a" is at depth 1, leaf "b" at depth 2.
        assert_equal(len(p2mr_control_block(tree.leaves["a"])), 1 + 32)
        assert_equal(len(p2mr_control_block(tree.leaves["b"])), 1 + 2 * 32)
        for name, utxo in utxos.items():
            leaf = tree.leaves[name]
            tx = self.spend(wallet, utxo)
            self.set_witness(tx, [self.sign(tx, utxo, leaf, keys[name]), leaf.script, p2mr_control_block(leaf)])
            self.check_standard(node, wallet, tx)

    def test_invalid_spends(self, node, wallet, tree, keys):
        self.log.info("Spends that break the P2MR rules are rejected by the mempool and in blocks")
        utxo = self.fund(wallet, node, tree.scriptPubKey)
        self.generate(wallet, 1, sync_fun=self.no_op)

        leaf = tree.leaves["b"]
        control = p2mr_control_block(leaf)
        tx = self.spend(wallet, utxo)
        sig = self.sign(tx, utxo, leaf, keys["b"])

        self.log.info("- invalid signature")
        bad_sig = sig[:-1] + bytes([sig[-1] ^ 1])
        self.set_witness(tx, [bad_sig, leaf.script, control])
        self.check_invalid(node, tx, ERR_SIG)

        self.log.info("- signature for another leaf")
        self.set_witness(tx, [self.sign(tx, utxo, tree.leaves["a"], keys["b"]), leaf.script, control])
        self.check_invalid(node, tx, ERR_SIG)

        self.log.info("- control byte with the lowest bit unset")
        self.set_witness(tx, [sig, leaf.script, bytes([leaf.version]) + leaf.merklebranch])
        self.check_invalid(node, tx, ERR_CONTROL_BYTE)

        self.log.info("- tampered Merkle path")
        self.set_witness(tx, [sig, leaf.script, control[:-1] + bytes([control[-1] ^ 1])])
        self.check_invalid(node, tx, ERR_MISMATCH)

        self.log.info("- Merkle path of another leaf")
        self.set_witness(tx, [sig, leaf.script, p2mr_control_block(tree.leaves["a"])])
        self.check_invalid(node, tx, ERR_MISMATCH)

        self.log.info("- tampered script")
        self.set_witness(tx, [sig, bytes(leaf.script) + bytes([OP_DROP]), control])
        self.check_invalid(node, tx, ERR_MISMATCH)

        self.log.info("- control block size that is not 1 + 32 * m")
        for bad_control in [control + b"\x00", control[:-1], control[:1] + bytes(32 * 129)]:
            self.set_witness(tx, [sig, leaf.script, bad_control])
            self.check_invalid(node, tx, ERR_CONTROL_SIZE)

        self.log.info("- empty control block")
        self.set_witness(tx, [sig, leaf.script, b""])
        self.check_invalid(node, tx, ERR_CONTROL_SIZE, mempool_reason="bad-witness-nonstandard")

        self.log.info("- single witness element")
        for element in [leaf.script, control, b""]:
            self.set_witness(tx, [element])
            self.check_invalid(node, tx, ERR_WITNESS_SIZE, mempool_reason="bad-witness-nonstandard")

        self.log.info("- two witness elements of which the last is an annex")
        self.set_witness(tx, [leaf.script, bytes([ANNEX_TAG]) + leaf.merklebranch])
        self.check_invalid(node, tx, ERR_WITNESS_SIZE)

        self.log.info("- empty witness")
        tx.wit.vtxinwit = []
        self.check_invalid(node, tx, ERR_WITNESS_EMPTY)

        self.log.info("- the same output is still spendable with a valid witness")
        self.set_witness(tx, [sig, leaf.script, control])
        self.check_standard(node, wallet, tx)

    def test_nonstandard_spends(self, node, wallet, tree, keys):
        self.log.info("Spends that are valid but not relayed")
        utxos = [self.fund(wallet, node, tree.scriptPubKey) for _ in range(3)]
        self.generate(wallet, 1, sync_fun=self.no_op)

        self.log.info("- annex")
        leaf = tree.leaves["a"]
        annex = bytes([ANNEX_TAG]) + b"annex"
        tx = self.spend(wallet, utxos[0])
        self.set_witness(tx, [self.sign(tx, utxos[0], leaf, keys["a"], annex=annex), leaf.script, p2mr_control_block(leaf), annex])
        self.check_nonstandard(node, tx, "bad-witness-nonstandard")

        self.log.info("- annex that the signature does not commit to")
        tx = self.spend(wallet, utxos[1])
        self.set_witness(tx, [self.sign(tx, utxos[1], leaf, keys["a"]), leaf.script, p2mr_control_block(leaf), annex])
        self.check_invalid(node, tx, ERR_SIG, mempool_reason="bad-witness-nonstandard")

        self.log.info("- stack item larger than 80 bytes")
        leaf = tree.leaves["drop"]
        self.set_witness(tx, [self.sign(tx, utxos[1], leaf, keys["a"]), bytes(81), leaf.script, p2mr_control_block(leaf)])
        self.check_nonstandard(node, tx, "bad-witness-nonstandard")

        self.log.info("- unknown leaf version")
        leaf = tree.leaves["unknown"]
        assert_equal(p2mr_control_block(leaf)[0], UNKNOWN_LEAF_VERSION | 1)
        tx = self.spend(wallet, utxos[2], [leaf.script, p2mr_control_block(leaf)])
        self.check_nonstandard(node, tx, f"{MEMPOOL_SCRIPT_ERROR} ({ERR_UNKNOWN_LEAF})")

    def test_depth_zero(self, node, wallet, keys):
        self.log.info("A leaf at depth zero is not executed, and spending it is not standard")
        script = CScript([compute_xonly_pubkey(keys["a"])[0], OP_CHECKSIG])
        tree = p2mr_construct([("only", script)])
        leaf = tree.leaves["only"]
        assert_equal(tree.merkle_root, leaf.leaf_hash)
        assert_equal(p2mr_control_block(leaf), bytes([0xc1]))
        utxos = [self.fund(wallet, node, tree.scriptPubKey) for _ in range(2)]
        self.generate(wallet, 1, sync_fun=self.no_op)

        self.log.info("- the commitment to the script is still checked")
        tx = self.spend(wallet, utxos[0], [bytes(script) + bytes([OP_DROP]), p2mr_control_block(leaf)])
        self.check_invalid(node, tx, ERR_MISMATCH, mempool_reason="bad-witness-nonstandard")
        tx = self.spend(wallet, utxos[0], [script, bytes([0xc0])])
        self.check_invalid(node, tx, ERR_CONTROL_BYTE, mempool_reason="bad-witness-nonstandard")

        self.log.info("- without a signature: valid, but not relayed")
        tx = self.spend(wallet, utxos[0], [script, p2mr_control_block(leaf)])
        self.check_nonstandard(node, tx, "bad-witness-nonstandard")

        self.log.info("- with stack items that would fail the script: valid, but not relayed")
        tx = self.spend(wallet, utxos[1], [bytes(64), b"\x01", script, p2mr_control_block(leaf)])
        self.check_nonstandard(node, tx, "bad-witness-nonstandard")

    def test_pq_off(self, node, wallet, tree, keys):
        self.log.info("With the deployment off, a P2MR output is an undefined witness program")
        utxos = [self.fund(wallet, node, tree.scriptPubKey) for _ in range(3)]
        self.generate(wallet, 1, sync_fun=self.no_op)

        self.log.info("- a valid P2MR spend is not relayed")
        leaf = tree.leaves["a"]
        tx = self.spend(wallet, utxos[0])
        self.set_witness(tx, [self.sign(tx, utxos[0], leaf, keys["a"]), leaf.script, p2mr_control_block(leaf)])
        self.check_mempool_rejected(node, tx, "bad-txns-nonstandard-inputs")
        assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["reject-details"], "bad-txns-nonstandard-inputs, input 0 witness program is undefined")

        self.log.info("- it is valid in a block")
        self.check_block_accepted(node, tx)

        self.log.info("- so is a spend with an arbitrary witness")
        tx = self.spend(wallet, utxos[1], [b"\x01"])
        self.check_mempool_rejected(node, tx, "bad-txns-nonstandard-inputs")
        self.check_block_accepted(node, tx)

        self.log.info("- and a spend without a witness")
        tx = self.spend(wallet, utxos[2])
        self.check_mempool_rejected(node, tx, "bad-txns-nonstandard-inputs")
        self.check_block_accepted(node, tx)

    def test_mixed_inputs(self, node, wallet, tree, keys):
        self.log.info("A P2MR output is spent together with an output of another type")
        utxo = self.fund(wallet, node, tree.scriptPubKey)
        self.generate(wallet, 1, sync_fun=self.no_op)
        other = wallet.get_utxo()
        other_prevout = CTxOut(int(other["value"] * COIN), wallet.get_output_script())

        leaf = tree.leaves["a"]
        tx = self.spend(wallet, utxo)
        tx.vin.append(CTxIn(COutPoint(int(other["txid"], 16), other["vout"])))
        tx.vout[0].nValue += other_prevout.nValue
        wallet.sign_tx(tx)
        # The wallet uses one witness object for all inputs.
        tx.wit.vtxinwit[0] = CTxInWitness()

        def sign(spent_outputs):
            sighash = TaprootSignatureHash(tx, spent_outputs, SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script, leaf_ver=leaf.version, codeseparator_pos=0xffffffff)
            return sign_schnorr(keys["a"], sighash)

        self.log.info("- the signature must commit to every spent output")
        tx.wit.vtxinwit[0].scriptWitness.stack = [sign([utxo[1], utxo[1]]), leaf.script, p2mr_control_block(leaf)]
        self.check_invalid(node, tx, ERR_SIG)

        tx.wit.vtxinwit[0].scriptWitness.stack = [sign([utxo[1], other_prevout]), leaf.script, p2mr_control_block(leaf)]
        self.check_standard(node, wallet, tx)

    def test_signrawtransaction(self, tree, keys):
        self.log.info("signrawtransactionwithkey keeps the witness of a P2MR input while the rules are active")
        leaf = tree.leaves["a"]
        txs = []
        for node, wallet in zip(self.nodes[:2], self.wallets[:2]):
            utxo = self.fund(wallet, node, tree.scriptPubKey)
            self.generate(wallet, 1, sync_fun=self.no_op)
            tx = self.spend(wallet, utxo)
            self.set_witness(tx, [self.sign(tx, utxo, leaf, keys["a"]), leaf.script, p2mr_control_block(leaf)])
            txs.append((tx, utxo))

        node = self.nodes[0]
        tx, utxo = txs[0]
        res = node.signrawtransactionwithkey(tx.serialize().hex(), [])
        assert_equal(res["complete"], True)
        assert "errors" not in res
        assert_equal(res["hex"], tx.serialize().hex())

        self.log.info("- an invalid witness is reported with its script error and is not removed")
        sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        self.set_witness(tx, [sig[:-1] + bytes([sig[-1] ^ 1]), leaf.script, p2mr_control_block(leaf)])
        res = node.signrawtransactionwithkey(tx.serialize().hex(), [])
        assert_equal(res["complete"], False)
        assert_equal(res["errors"][0]["error"], ERR_SIG)
        assert_equal(res["hex"], tx.serialize().hex())
        tx.wit.vtxinwit = []
        res = node.signrawtransactionwithkey(tx.serialize().hex(), [])
        assert_equal(res["complete"], False)
        assert_equal(res["errors"][0]["error"], ERR_WITNESS_EMPTY)

        self.log.info("- with the deployment off, the input is treated as any undefined witness program")
        node = self.nodes[1]
        tx, utxo = txs[1]
        res = node.signrawtransactionwithkey(tx.serialize().hex(), [])
        assert_equal(res["complete"], False)
        assert_equal(res["errors"][0]["error"], ERR_UNDEFINED_WITNESS_VERSION)
        assert_equal(res["errors"][0]["witness"], [])
        assert_equal(node.decoderawtransaction(res["hex"])["vin"][0].get("txinwitness"), None)

    def finished_psbt(self, node, tx, utxo, *, whole_prev_tx=False):
        """A PSBT for tx. Its only input has the witness of tx as its final witness, and the spent
        output or the whole transaction that created it."""
        psbt = PSBT.from_base64(node.converttopsbt(tx.serialize_without_witness().hex()))
        if whole_prev_tx:
            psbt.i[0].map[PSBT_IN_NON_WITNESS_UTXO] = self.funding_txs[utxo[0].hash].serialize()
        else:
            psbt.i[0].map[PSBT_IN_WITNESS_UTXO] = utxo[1].serialize()
        psbt.i[0].map[PSBT_IN_FINAL_SCRIPTWITNESS] = ser_string_vector(tx.wit.vtxinwit[0].scriptWitness.stack)
        return psbt.to_base64()

    def check_rpcs_agree_with_mempool(self, node, tx, utxo):
        """Every RPC that says whether the input of tx is finished must give the answer of the mempool."""
        allowed = node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"]
        prevtxs = [{"txid": f"{utxo[0].hash:064x}", "vout": utxo[0].n, "scriptPubKey": utxo[1].scriptPubKey.hex(), "amount": utxo[1].nValue / COIN}]
        assert_equal(node.signrawtransactionwithkey(tx.serialize().hex(), [], prevtxs)["complete"], allowed)
        for whole_prev_tx in (False, True):
            psbt = self.finished_psbt(node, tx, utxo, whole_prev_tx=whole_prev_tx)
            assert_equal(node.finalizepsbt(psbt)["complete"], allowed)
            assert_equal(node.analyzepsbt(psbt)["inputs"][0]["is_final"], allowed)
            assert_equal(node.descriptorprocesspsbt(psbt, [])["complete"], allowed)
        return allowed

    def test_psbt_and_wallet(self, tree, keys):
        self.log.info("PSBT RPCs accept a finished P2MR input while the rules are active")
        leaf = tree.leaves["a"]

        def witness(tx, utxo):
            return [self.sign(tx, utxo, leaf, keys["a"]), leaf.script, p2mr_control_block(leaf)]

        txs = []
        for node, wallet in zip(self.nodes[:2], self.wallets[:2]):
            utxo = self.fund(wallet, node, tree.scriptPubKey)
            self.generate(wallet, 1, sync_fun=self.no_op)
            tx = self.spend(wallet, utxo)
            self.set_witness(tx, witness(tx, utxo))
            txs.append((tx, utxo))

        node = self.nodes[0]
        tx, utxo = txs[0]
        psbt = self.finished_psbt(node, tx, utxo)
        assert_equal(node.finalizepsbt(psbt), {"hex": tx.serialize().hex(), "complete": True})
        analysis = node.analyzepsbt(psbt)
        assert_equal(analysis["inputs"][0]["is_final"], True)
        assert_equal(analysis["next"], "extractor")
        res = node.descriptorprocesspsbt(psbt, [])
        assert_equal((res["complete"], res["hex"]), (True, tx.serialize().hex()))
        assert_equal(node.testmempoolaccept([res["hex"]])[0]["allowed"], True)
        assert_equal(self.check_rpcs_agree_with_mempool(node, tx, utxo), True)
        assert_equal(node.finalizepsbt(self.finished_psbt(node, tx, utxo, whole_prev_tx=True)), {"hex": tx.serialize().hex(), "complete": True})
        # The size is estimated from the finished input.
        assert_equal(analysis["estimated_vsize"], tx.get_vsize())

        self.log.info("- a finished input with an invalid witness is not complete")
        bad = self.spend(wallet=self.wallets[0], utxo=utxo)
        sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        self.set_witness(bad, [sig[:-1] + bytes([sig[-1] ^ 1]), leaf.script, p2mr_control_block(leaf)])
        bad_psbt = self.finished_psbt(node, bad, utxo)
        assert_equal(node.finalizepsbt(bad_psbt)["complete"], False)
        assert_equal(node.analyzepsbt(bad_psbt)["inputs"][0]["is_final"], False)
        assert_equal(node.descriptorprocesspsbt(bad_psbt, [])["complete"], False)
        assert_equal(self.check_rpcs_agree_with_mempool(node, bad, utxo), False)

        self.log.info("- the same for a witness that is too short and for an unknown leaf version")
        short = self.spend(self.wallets[0], utxo, [b"\x01"])
        assert_equal(self.check_rpcs_agree_with_mempool(node, short, utxo), False)
        unknown = tree.leaves["unknown"]
        upgradable = self.spend(self.wallets[0], utxo, [unknown.script, p2mr_control_block(unknown)])
        assert_equal(self.check_rpcs_agree_with_mempool(node, upgradable, utxo), False)

        self.log.info("- an input that cannot be checked because another spent output is unknown says so")
        two_inputs = self.spend(self.wallets[0], utxo)
        self.set_witness(two_inputs, tx.wit.vtxinwit[0].scriptWitness.stack)
        two_inputs.vin.append(CTxIn(COutPoint(0xabcd, 0)))
        prevtxs = [{"txid": f"{utxo[0].hash:064x}", "vout": utxo[0].n, "scriptPubKey": utxo[1].scriptPubKey.hex(), "amount": utxo[1].nValue / COIN}]
        errors = node.signrawtransactionwithkey(two_inputs.serialize().hex(), [], prevtxs)["errors"]
        assert_equal([e["error"] for e in errors], ["Unable to check the signature: an output spent by another input is not known", "Input not found or already spent"])

        self.log.info("- combinerawtransaction keeps a valid witness")
        unsigned = self.spend(self.wallets[0], utxo)
        assert_equal(node.combinerawtransaction([tx.serialize().hex(), tx.serialize().hex()]), tx.serialize().hex())
        assert_equal(node.combinerawtransaction([unsigned.serialize().hex(), bad.serialize().hex(), tx.serialize().hex()]), tx.serialize().hex())
        assert_equal(node.combinerawtransaction([unsigned.serialize().hex(), bad.serialize().hex()]), unsigned.serialize().hex())

        self.log.info("- with the deployment off, the input is treated as any undefined witness program")
        off_node = self.nodes[1]
        off_tx, off_utxo = txs[1]
        off_psbt = self.finished_psbt(off_node, off_tx, off_utxo)
        assert_equal(off_node.finalizepsbt(off_psbt)["complete"], False)
        assert_equal(off_node.analyzepsbt(off_psbt)["inputs"][0]["is_final"], False)
        assert_equal(off_node.descriptorprocesspsbt(off_psbt, [])["complete"], False)
        assert_equal(off_node.combinerawtransaction([off_tx.serialize().hex(), off_tx.serialize().hex()]), off_tx.serialize_without_witness().hex())
        # The same with the whole previous transaction, where v32.1 takes the witness as it is.
        assert_equal(off_node.testmempoolaccept([off_tx.serialize().hex()])[0]["reject-reason"], "bad-txns-nonstandard-inputs")
        off_whole = self.finished_psbt(off_node, off_tx, off_utxo, whole_prev_tx=True)
        assert_equal(off_node.finalizepsbt(off_whole)["complete"], False)
        assert_equal(off_node.analyzepsbt(off_whole)["inputs"][0]["is_final"], False)
        assert_equal(off_node.descriptorprocesspsbt(off_whole, [])["complete"], False)

        if not self.is_wallet_compiled():
            return

        self.log.info("The wallet keeps a finished P2MR input while the rules are active")
        node.createwallet("w")
        w = node.get_wallet_rpc("w")
        res = w.signrawtransactionwithwallet(tx.serialize().hex())
        assert_equal(res, {"hex": tx.serialize().hex(), "complete": True})
        res = w.walletprocesspsbt(psbt)
        assert_equal((res["complete"], res["hex"]), (True, tx.serialize().hex()))
        assert_equal(w.walletprocesspsbt(bad_psbt)["complete"], False)
        res = w.signrawtransactionwithwallet(bad.serialize().hex())
        assert_equal(res["complete"], False)
        assert_equal(res["errors"][0]["error"], ERR_SIG)
        assert_equal(res["hex"], bad.serialize().hex())

        self.log.info("- next to an input that the wallet signs")
        mini = self.wallets[0]
        funding = mini.send_to(from_node=node, scriptPubKey=address_to_scriptpubkey(w.getnewaddress(address_type="bech32m")), amount=AMOUNT)
        self.generate(mini, 1, sync_fun=self.no_op)
        own = (COutPoint(int(funding["txid"], 16), funding["sent_vout"]), funding["tx"].vout[funding["sent_vout"]])
        mixed = CTransaction()
        mixed.version = 2
        mixed.vin = [CTxIn(utxo[0]), CTxIn(own[0])]
        mixed.vout = [CTxOut(2 * AMOUNT - FEE, mini.get_output_script())]
        sighash = TaprootSignatureHash(mixed, [utxo[1], own[1]], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script, leaf_ver=leaf.version, codeseparator_pos=0xffffffff)
        mixed.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        mixed.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(keys["a"], sighash), leaf.script, p2mr_control_block(leaf)]
        res = w.signrawtransactionwithwallet(mixed.serialize().hex())
        assert_equal(res["complete"], True)
        assert "errors" not in res
        signed = node.decoderawtransaction(res["hex"])
        assert_equal(signed["vin"][0]["txinwitness"], [e.hex() for e in mixed.wit.vtxinwit[0].scriptWitness.stack])
        assert_equal(len(signed["vin"][1]["txinwitness"]), 1)
        assert_equal(node.testmempoolaccept([res["hex"]])[0]["allowed"], True)

        self.log.info("- with the deployment off, the wallet treats the input as any undefined witness program")
        off_node.createwallet("w")
        off_w = off_node.get_wallet_rpc("w")
        res = off_w.signrawtransactionwithwallet(off_tx.serialize().hex())
        assert_equal(res["complete"], False)
        assert_equal(res["errors"][0]["error"], ERR_UNDEFINED_WITNESS_VERSION)
        assert_equal(res["errors"][0]["witness"], [])
        assert_equal(off_node.decoderawtransaction(res["hex"])["vin"][0].get("txinwitness"), None)
        assert_equal(off_w.walletprocesspsbt(off_psbt)["complete"], False)

    def test_descriptors(self):
        self.log.info("mr() descriptors with pk() and slh() leaves are read while the deployment is active")
        node, node_off = self.nodes[0], self.nodes[1]

        # The keys as the test framework derives them: Schnorr keys below m/360h/1h/0h/0, and
        # SLH-DSA keys made from the hardened children of m/360h/1h/1h/0h.
        master = ExtendedPrivateKey.from_seed(bytes(range(16)))
        fingerprint = master._fingerprint().hex()
        account = master.derive_path("360h/1h/0h")
        slh_node = master.derive_path("360h/1h/1h/0h")
        xonly, slh, scripts = [], [], []
        for i in range(3):
            xonly.append(compute_xonly_pubkey(account.derive_path(f"0/{i}").key.get_bytes())[0])
            slh.append(derive_from_bip32_child(slh_node.derive_path(f"{i}h").key.get_bytes())[1])
            scripts.append(p2mr_construct([
                ("pk", CScript([xonly[i], OP_CHECKSIG])),
                ("slh", CScript([slh[i], OP_CHECKSLHDSA])),
            ]).scriptPubKey)
        addresses = [merkle_root_to_p2mr(script[2:]) for script in scripts]

        pk_origin = f"[{fingerprint}/360h/1h/0h]"
        private = f"mr({{pk({pk_origin}{account.to_string()}/0/*),slh({master.to_string()}/360h/1h/1h/0h/*h)}})"
        public = (f"mr({{pk({pk_origin}{account.pubkey().to_string()}/0/*),"
                  f"slh([{fingerprint}/360h/1h/1h/0h]{hash160(slh_node.key.get_pubkey().get_bytes()).hex()}:{slh_node.chaincode.hex()}/*h)}})")
        fixed = [f"mr({{pk({xonly[i].hex()}),slh({slh[i].hex()})}})" for i in range(3)]

        assert_equal(node.deriveaddresses(descsum_create(private), [0, 2]), addresses)
        assert_equal(node.deriveaddresses(descsum_create(fixed[1])), [addresses[1]])
        info = node.getdescriptorinfo(private)
        assert_equal(info["descriptor"], descsum_create(public))
        assert_equal((info["isrange"], info["issolvable"], info["hasprivatekeys"]), (True, True, True))
        info = node.getdescriptorinfo(fixed[1])
        assert_equal(info["descriptor"], descsum_create(fixed[1]))
        assert_equal((info["isrange"], info["issolvable"], info["hasprivatekeys"]), (False, True, False))

        self.log.info("Without the private key, SLH-DSA public keys cannot be derived")
        assert_equal(node.getdescriptorinfo(public)["descriptor"], descsum_create(public))
        assert_raises_rpc_error(-5, "Cannot derive script without private keys", node.deriveaddresses, descsum_create(public), [0, 0])

        self.log.info("The descriptor never shows an extended public key at or above the SLH-DSA keys")
        for ancestor in ("", "360h", "360h/1h", "360h/1h/1h", "360h/1h/1h/0h"):
            assert master.derive_path(ancestor).pubkey().to_string() not in public
        assert slh_node.key.get_pubkey().get_bytes()[1:].hex() not in public
        assert_raises_rpc_error(-5, "slh(): an extended public key is not allowed", node.getdescriptorinfo,
                                f"mr({{pk({xonly[0].hex()}),slh({slh_node.pubkey().to_string()}/*h)}})")
        assert_raises_rpc_error(-5, "mr(): the key in pk() must not be above, at or below the node of the slh() keys", node.getdescriptorinfo,
                                f"mr({{pk({master.to_string()}/360h/1h/0h/0/*),slh({master.to_string()}/360h/1h/1h/0h/*h)}})")
        assert_raises_rpc_error(-5, "mr() needs at least two leaves", node.getdescriptorinfo, f"mr(pk({xonly[0].hex()}))")

        self.log.info("Mine to an mr() descriptor and find the output again")
        blockhash = self.generatetodescriptor(node, 1, descsum_create(fixed[1]), sync_fun=self.no_op)[0]
        coinbase = node.getblock(blockhash, 2)["tx"][0]
        assert_equal(coinbase["vout"][0]["scriptPubKey"]["hex"], scripts[1].hex())
        assert_equal(coinbase["vout"][0]["scriptPubKey"]["address"], addresses[1])
        for scan_object in (descsum_create(fixed[1]), {"desc": descsum_create(private), "range": [0, 2]}):
            found = node.scantxoutset("start", [scan_object])
            assert_equal([(utxo["txid"], utxo["scriptPubKey"]) for utxo in found["unspents"]], [(coinbase["txid"], scripts[1].hex())])
            # The output is described by its tree, without any extended public key.
            desc = found["unspents"][0]["desc"]
            assert desc.startswith("mr({") and f"{slh[1].hex()})" in desc and "pub" not in desc, desc
            assert_equal(node.deriveaddresses(desc), [addresses[1]])
        assert_equal(node.scantxoutset("start", [descsum_create(fixed[0])])["unspents"], [])

        self.log.info("generateblock pays to an mr() descriptor, and scanblocks and getdescriptoractivity find the block through it")
        desc = descsum_create(fixed[2])
        blockhash = self.generateblock(node, desc, [], sync_fun=self.no_op)["hash"]
        block = node.getblock(blockhash, 2)
        coinbase = block["tx"][0]
        assert_equal(coinbase["vout"][0]["scriptPubKey"]["hex"], scripts[2].hex())
        self.wait_until(lambda: node.getindexinfo()["basic block filter index"]["best_block_height"] == block["height"])
        for scan_object in (desc, {"desc": descsum_create(private), "range": [2, 2]}):
            assert_equal(node.scanblocks("start", [scan_object], 0, None, "basic", {"filter_false_positives": True})["relevant_blocks"], [blockhash])
        assert_equal(node.scanblocks("start", [descsum_create(fixed[0])], block["height"], None, "basic", {"filter_false_positives": True})["relevant_blocks"], [])
        (receive,) = node.getdescriptoractivity([blockhash], [desc], True)["activity"]
        assert_equal((receive["type"], receive["txid"], receive["vout"], receive["blockhash"], receive["output_spk"]["hex"]),
                     ("receive", coinbase["txid"], 0, blockhash, scripts[2].hex()))
        assert_equal(node.getdescriptoractivity([blockhash], [descsum_create(fixed[0])], True)["activity"], [])

        self.log.info("With the deployment off, mr() is an unknown function as it is in Bitcoin Core")
        for desc in (fixed[1], private, public):
            unknown = "zz" + desc[2:]
            for text in (desc, unknown):
                text_sum = descsum_create(text)
                error = f"'{text}' is not a valid descriptor function"
                assert_raises_rpc_error(-5, error, node_off.getdescriptorinfo, text_sum)
                assert_raises_rpc_error(-5, error, node_off.deriveaddresses, text_sum)
                assert_raises_rpc_error(-5, error, node_off.generatetodescriptor, 1, text_sum, called_by_framework=True)
                assert_raises_rpc_error(-5, error, node_off.scantxoutset, "start", [text_sum])
                assert_raises_rpc_error(-5, error, node_off.scanblocks, "start", [text_sum])
                assert_raises_rpc_error(-5, error, node_off.getdescriptoractivity, [node_off.getbestblockhash()], [text_sum])
                # generateblock reads an address where it does not read a descriptor.
                assert_raises_rpc_error(-5, "Error: Invalid address or descriptor", node_off.generateblock, text_sum, [], called_by_framework=True)
        # An address of the type is still an address there.
        assert_equal(node_off.deriveaddresses(descsum_create(f"addr({addresses[1]})")), [addresses[1]])

    def test_psbt_fields(self, wallet):
        self.log.info("A PSBT carries the script tree and the signatures of a P2MR input in proprietary fields")
        node, node_off = self.nodes[0], self.nodes[1]

        # The keys of test_descriptors, from another seed.
        master = ExtendedPrivateKey.from_seed(bytes(range(32, 48)))
        fingerprint = master._fingerprint()
        account = master.derive_path("360h/1h/0h")
        slh_node = master.derive_path("360h/1h/1h/0h")
        schnorr_keys, xonly, slh, trees = [], [], [], []
        for i in range(2):
            schnorr_keys.append(account.derive_path(f"0/{i}").key.get_bytes())
            xonly.append(compute_xonly_pubkey(schnorr_keys[i])[0])
            slh.append(derive_from_bip32_child(slh_node.derive_path(f"{i}h").key.get_bytes()))
            trees.append(p2mr_construct([
                ("pk", CScript([xonly[i], OP_CHECKSIG])),
                ("slh", CScript([slh[i][1], OP_CHECKSLHDSA])),
            ]))
        addresses = [merkle_root_to_p2mr(tree.merkle_root) for tree in trees]
        private = {"desc": descsum_create(f"mr({{pk([{fingerprint.hex()}/360h/1h/0h]{account.to_string()}/0/*),slh({master.to_string()}/360h/1h/1h/0h/*h)}})"), "range": [0, 1]}
        pk_leaf, slh_leaf = trees[0].leaves["pk"], trees[0].leaves["slh"]
        hardened = 0x80000000

        def path(*elements):
            return fingerprint + b"".join(element.to_bytes(4, "little") for element in elements)

        def pq_fields(psbt_map):
            return {key: value for key, value in psbt_map.map.items() if isinstance(key, bytes) and PSBT_PQ_IDENTIFIER in key}

        def new_psbt(utxo):
            return node.createpsbt([{"txid": f"{utxo[0].hash:064x}", "vout": utxo[0].n}], [{addresses[1]: (AMOUNT - FEE) / COIN}])

        def witness_of(tx_hex):
            return [bytes.fromhex(element) for element in node.decoderawtransaction(tx_hex)["vin"][0]["txinwitness"]]

        def canonical(psbt):
            """A PSBT as the node writes it."""
            return node.combinepsbt([psbt, psbt])

        utxos = [self.fund(wallet, node, trees[0].scriptPubKey) for _ in range(2)]
        self.generate(wallet, 1, sync_fun=self.no_op)

        self.log.info("- the updater adds the tree and where the keys come from")
        created = new_psbt(utxos[0])
        updated = node.utxoupdatepsbt(created, [private])
        fields = PSBT.from_base64(updated)
        assert_equal(pq_fields(fields.i[0]), {
            pq_field_key(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, p2mr_control_block(pk_leaf)): bytes(pk_leaf.script) + b"\xc0",
            pq_field_key(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, p2mr_control_block(slh_leaf)): bytes(slh_leaf.script) + b"\xc0",
            pq_field_key(PSBT_IN_PQ_SLHDSA_DERIVATION, slh[0][1]): b"\x01" + slh_leaf.leaf_hash + path(360 | hardened, 1 | hardened, 1 | hardened, hardened, hardened),
            pq_field_key(PSBT_IN_PQ_P2MR_MERKLE_ROOT): trees[0].merkle_root,
        })
        out_fields = pq_fields(fields.o[0])
        assert_equal(sorted(out_fields), [pq_field_key(PSBT_OUT_PQ_P2MR_TREE), pq_field_key(PSBT_OUT_PQ_SLHDSA_DERIVATION, slh[1][1])])
        tree_field = out_fields[pq_field_key(PSBT_OUT_PQ_P2MR_TREE)]
        assert_equal((len(tree_field), tree_field[:3], tree_field[37:40]), (74, b"\x01\xc0\x22", b"\x01\xc0\x22"))
        assert_equal(sorted([tree_field[3:37], tree_field[40:]]), sorted(bytes(leaf.script) for leaf in trees[1].leaves.values()))
        assert_equal(out_fields[pq_field_key(PSBT_OUT_PQ_SLHDSA_DERIVATION, slh[1][1])], b"\x01" + trees[1].leaves["slh"].leaf_hash + path(360 | hardened, 1 | hardened, 1 | hardened, hardened, 1 | hardened))

        # decodepsbt shows them as the proprietary fields that they are; the Schnorr key is in
        # the fields that Taproot leaves use.
        decoded = node.decodepsbt(updated)
        assert_equal(sorted((entry["identifier"], entry["subtype"]) for entry in decoded["inputs"][0]["proprietary"]), [(PSBT_PQ_IDENTIFIER.hex(), subtype) for subtype in (0, 0, 2, 3)])
        assert_equal(sorted((entry["identifier"], entry["subtype"]) for entry in decoded["outputs"][0]["proprietary"]), [(PSBT_PQ_IDENTIFIER.hex(), subtype) for subtype in (0, 1)])
        assert_equal(decoded["inputs"][0]["taproot_bip32_derivs"], [{"pubkey": xonly[0].hex(), "master_fingerprint": fingerprint.hex(), "path": "m/360h/1h/0h/0/0", "leaf_hashes": [pk_leaf.leaf_hash.hex()]}])
        assert_equal(decoded["outputs"][0]["taproot_bip32_derivs"][0]["path"], "m/360h/1h/0h/0/1")
        for key in ("taproot_script_path_sigs", "taproot_scripts", "taproot_merkle_root", "taproot_internal_key", "final_scriptwitness"):
            assert key not in decoded["inputs"][0]
        assert_equal(node.analyzepsbt(updated)["inputs"][0]["is_final"], False)

        self.log.info("- no public key above an SLH-DSA key is in it")
        raw = base64.b64decode(updated)
        for ancestor in ("", "360h", "360h/1h", "360h/1h/1h", "360h/1h/1h/0h", "360h/1h/1h/0h/0h", "360h/1h/1h/0h/1h"):
            assert master.derive_path(ancestor).key.get_pubkey().get_bytes()[1:] not in raw
        assert xonly[0] in raw and slh[0][1] in raw

        self.log.info("- the signer signs through the Schnorr leaf, and the finalizer makes the witness")
        partly = node.descriptorprocesspsbt(updated, [private], "DEFAULT", True, False)
        assert_equal(partly["complete"], False)  # nothing is final yet
        signatures = node.decodepsbt(partly["psbt"])["inputs"][0]["taproot_script_path_sigs"]
        assert_equal([(sig["pubkey"], sig["leaf_hash"], len(sig["sig"])) for sig in signatures], [(xonly[0].hex(), pk_leaf.leaf_hash.hex(), 128)])
        assert_equal(node.analyzepsbt(partly["psbt"])["inputs"][0]["next"], "finalizer")
        final = node.finalizepsbt(partly["psbt"])
        assert_equal(final["complete"], True)
        assert_equal(witness_of(final["hex"])[1:], [bytes(pk_leaf.script), p2mr_control_block(pk_leaf)])
        assert_equal(node.decoderawtransaction(final["hex"])["weight"], 4 * 94 + 2 + 135)
        one_step = node.descriptorprocesspsbt(created, [private])
        assert_equal((one_step["complete"], one_step["hex"]), (True, final["hex"]))
        assert_equal(node.testmempoolaccept([final["hex"]])[0]["allowed"], True)

        self.log.info("- a signature for the SLH-DSA leaf, made elsewhere, finishes the input as well")
        updated_2 = node.utxoupdatepsbt(new_psbt(utxos[1]), [private])
        with_schnorr = node.descriptorprocesspsbt(updated_2, [private], "DEFAULT", True, False)["psbt"]
        final_schnorr = node.finalizepsbt(with_schnorr)
        assert_equal(final_schnorr["complete"], True)
        tx = tx_from_hex(final_schnorr["hex"])
        sighash = TaprootSignatureHash(tx, [utxos[1][1]], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=slh_leaf.script, leaf_ver=slh_leaf.version, codeseparator_pos=0xffffffff, key_version=SLHDSA_KEY_VERSION)
        signature = slhdsa.sign(sighash, slh[0][0])
        slhdsa_sig_key = pq_field_key(PSBT_IN_PQ_SLHDSA_SIG, slh[0][1] + slh_leaf.leaf_hash)
        with_slhdsa = PSBT.from_base64(updated_2)
        with_slhdsa.i[0].map[slhdsa_sig_key] = signature
        with_slhdsa = canonical(with_slhdsa.to_base64())
        assert_equal(node.analyzepsbt(with_slhdsa)["inputs"][0]["next"], "finalizer")
        final_slhdsa = node.finalizepsbt(with_slhdsa)
        assert_equal(final_slhdsa["complete"], True)
        assert_equal(witness_of(final_slhdsa["hex"]), [signature, bytes(slh_leaf.script), p2mr_control_block(slh_leaf)])
        assert_equal(node.decoderawtransaction(final_slhdsa["hex"])["weight"], 4 * 94 + 2 + 7929)
        # So does a signer that has no private key: it makes no signature, and it takes the one that is there.
        fixed = descsum_create(f"mr({{pk({xonly[0].hex()}),slh({slh[0][1].hex()})}})")
        assert_equal(node.descriptorprocesspsbt(with_slhdsa, [fixed])["hex"], final_slhdsa["hex"])
        # A signer that has the key of its own leaf signs through that one.
        assert_equal(node.descriptorprocesspsbt(with_slhdsa, [private])["hex"], final_schnorr["hex"])

        self.log.info("- two PSBTs with one signature each are combined; the smaller witness is made")
        combined = node.combinepsbt([with_slhdsa, with_schnorr])
        both = PSBT.from_base64(combined).i[0].map
        assert slhdsa_sig_key in both and bytes([PSBT_IN_TAP_SCRIPT_SIG]) + xonly[0] + pk_leaf.leaf_hash in both
        assert_equal(node.finalizepsbt(combined), final_schnorr)

        self.log.info("- both spends are mined")
        for tx_hex in (final["hex"], final_slhdsa["hex"]):
            node.sendrawtransaction(tx_hex)
        self.generate(wallet, 1, sync_fun=self.no_op)
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.gettxout(node.decoderawtransaction(final_slhdsa["hex"])["txid"], 0)["scriptPubKey"]["address"], addresses[1])

        self.log.info("- a field that is not well-formed is kept and not used")
        broken = PSBT.from_base64(updated_2)
        broken.i[0].map[slhdsa_sig_key] = signature[:-1]
        broken.i[0].map[pq_field_key(0x7f, b"key")] = b"value"
        broken = canonical(broken.to_base64())
        assert_equal(len(pq_fields(PSBT.from_base64(broken).i[0])), 6)
        assert_equal(node.finalizepsbt(broken), {"psbt": broken, "complete": False})
        assert_equal(node.descriptorprocesspsbt(broken, [fixed]), {"psbt": broken, "complete": False})

        self.log.info("- an input with a tree that the signer does not know is not signed")
        foreign = p2mr_construct([("pk", pk_leaf.script), ("other", CScript([bytes(32), OP_CHECKSLHDSA]))])
        foreign_utxo = self.fund(wallet, node, foreign.scriptPubKey)
        self.generate(wallet, 1, sync_fun=self.no_op)
        from_other_party = PSBT.from_base64(node.utxoupdatepsbt(new_psbt(foreign_utxo)))
        for leaf in foreign.leaves.values():
            from_other_party.i[0].map[pq_field_key(PSBT_IN_PQ_P2MR_LEAF_SCRIPT, p2mr_control_block(leaf))] = bytes(leaf.script) + b"\xc0"
        from_other_party.i[0].map[pq_field_key(PSBT_IN_PQ_P2MR_MERKLE_ROOT)] = foreign.merkle_root
        from_other_party = canonical(from_other_party.to_base64())
        res = node.descriptorprocesspsbt(from_other_party, [private])
        assert_equal(res["complete"], False)
        # The signer has the key of one leaf. It adds no signature and says nothing about its key.
        assert_equal(PSBT.from_base64(res["psbt"]).i[0].map, PSBT.from_base64(from_other_party).i[0].map)
        assert_equal(node.finalizepsbt(res["psbt"])["complete"], False)

        self.log.info("- with the deployment off, the fields are proprietary fields that nothing reads")
        for psbt in (updated, partly["psbt"], with_slhdsa, combined, broken, from_other_party):
            assert_equal(node_off.decodepsbt(psbt)["inputs"][0]["proprietary"], node.decodepsbt(psbt)["inputs"][0]["proprietary"])
            assert_equal(node_off.finalizepsbt(psbt), {"psbt": psbt, "complete": False})
            assert_equal(node_off.combinepsbt([psbt, psbt]), psbt)
            assert_equal(node_off.analyzepsbt(psbt)["inputs"][0]["is_final"], False)
        for psbt in (updated, with_slhdsa, broken, from_other_party):
            assert_equal(node_off.utxoupdatepsbt(psbt), psbt)
            assert_equal(node_off.descriptorprocesspsbt(psbt, []), {"psbt": psbt, "complete": False})

    def test_activation(self, node, wallet, tree, keys):
        self.log.info("The rules apply from the activation height on, in blocks and in the mempool")

        def pq():
            return node.getdeploymentinfo()["deployments"]["pq"]

        self.log.info("- while the deployment is started, blocks signal with bit 3")
        assert_equal((pq()["bip9"]["status_next"], pq()["bip9"]["bit"]), ("started", 3))
        template = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(template["vbavailable"]["pq"], 3)
        assert_equal(template["version"] & (1 << 3), 1 << 3)
        assert "pq" not in template["rules"]

        leaf = tree.leaves["a"]
        utxos = [self.fund(wallet, node, tree.scriptPubKey) for _ in range(5)]
        self.generate(wallet, PQ_ACTIVATION_HEIGHT - 2 - node.getblockcount(), sync_fun=self.no_op)
        valid = self.spend(wallet, utxos[0])
        self.set_witness(valid, [self.sign(valid, utxos[0], leaf, keys["a"]), leaf.script, p2mr_control_block(leaf)])

        self.log.info("- two blocks before: not relayed, and any witness is valid in the next block")
        assert_equal(node.getblockcount(), PQ_ACTIVATION_HEIGHT - 2)
        assert_equal((pq()["active"], pq()["bip9"]["status"], pq()["bip9"]["status_next"]), (False, "locked_in", "locked_in"))
        self.check_mempool_rejected(node, valid, "bad-txns-nonstandard-inputs")
        valid_psbt = self.finished_psbt(node, valid, utxos[0])
        valid_prevtxs = [{"txid": f"{utxos[0][0].hash:064x}", "vout": utxos[0][0].n, "scriptPubKey": utxos[0][1].scriptPubKey.hex(), "amount": utxos[0][1].nValue / COIN}]
        assert_equal(node.finalizepsbt(valid_psbt)["complete"], False)
        assert_equal(node.analyzepsbt(valid_psbt)["inputs"][0]["is_final"], False)
        assert_equal(node.signrawtransactionwithkey(valid.serialize().hex(), [], valid_prevtxs)["complete"], False)
        self.check_block_accepted(node, self.spend(wallet, utxos[1], [b"\x01"]))

        self.log.info("- one block before: the mempool applies the rules of the next block")
        assert_equal(node.getblockcount(), PQ_ACTIVATION_HEIGHT - 1)
        # "active" and "status_next" describe the next block, "status" and "script_flags" the tip.
        assert_equal((pq()["active"], pq()["bip9"]["status"], pq()["bip9"]["status_next"]), (True, "locked_in", "active"))
        assert "P2MR" not in node.getdeploymentinfo()["script_flags"]
        invalid = self.spend(wallet, utxos[2], [b"\x01"])
        self.check_invalid(node, invalid, ERR_WITNESS_SIZE, mempool_reason="bad-witness-nonstandard")
        assert_equal(node.finalizepsbt(valid_psbt), {"hex": valid.serialize().hex(), "complete": True})
        assert_equal(node.analyzepsbt(valid_psbt)["inputs"][0]["is_final"], True)
        assert_equal(node.signrawtransactionwithkey(valid.serialize().hex(), [], valid_prevtxs)["complete"], True)
        assert_equal(node.sendrawtransaction(valid.serialize().hex()), valid.txid_hex)

        self.log.info("- the first block with the rules")
        blockhash = self.generate(wallet, 1, sync_fun=self.no_op)[0]
        assert_equal(node.getblockcount(), PQ_ACTIVATION_HEIGHT)
        assert_equal((pq()["active"], pq()["bip9"]["status"]), (True, "active"))
        assert "P2MR" in node.getdeploymentinfo()["script_flags"]
        assert valid.txid_hex in node.getblock(blockhash)["tx"]

        self.log.info("- the same after that block is disconnected")
        node.invalidateblock(blockhash)
        assert_equal(node.getblockcount(), PQ_ACTIVATION_HEIGHT - 1)
        assert valid.txid_hex in node.getrawmempool()
        self.check_mempool_rejected(node, invalid, "bad-witness-nonstandard")
        # The block that was rejected above is still invalid.
        assert_equal(self.submit_block(node, [invalid])[1], "duplicate-invalid")
        assert_equal(node.getblockcount(), PQ_ACTIVATION_HEIGHT - 1)
        node.reconsiderblock(blockhash)
        assert_equal(node.getbestblockhash(), blockhash)
        assert_equal(node.getrawmempool(), [])

        self.log.info("- an accepted spend stays in the mempool when the tip moves back to two blocks before")
        signed = []
        for utxo in utxos[3:]:
            tx = self.spend(wallet, utxo)
            self.set_witness(tx, [self.sign(tx, utxo, leaf, keys["a"]), leaf.script, p2mr_control_block(leaf)])
            signed.append(tx)
        node.sendrawtransaction(signed[0].serialize().hex())
        before = node.getblockhash(PQ_ACTIVATION_HEIGHT - 1)
        node.invalidateblock(before)
        assert_equal(node.getblockcount(), PQ_ACTIVATION_HEIGHT - 2)
        assert_equal(pq()["active"], False)
        assert signed[0].txid_hex in node.getrawmempool()
        # It is valid in the next block, where the rules do not apply yet. A new one is not relayed.
        self.check_mempool_rejected(node, signed[1], "bad-txns-nonstandard-inputs")
        node.reconsiderblock(before)
        assert_equal(node.getbestblockhash(), blockhash)

    def run_test(self):
        wallets = self.wallets = [MiniWallet(node) for node in self.nodes]
        self.funding_txs = {}

        keys = {"a": (1).to_bytes(32, "big"), "b": (2).to_bytes(32, "big")}
        pubkeys = {name: compute_xonly_pubkey(key)[0] for name, key in keys.items()}
        tree = p2mr_construct([
            ("a", CScript([pubkeys["a"], OP_CHECKSIG])),
            [
                ("b", CScript([pubkeys["b"], OP_CHECKSIG])),
                [
                    ("drop", CScript([OP_DROP, pubkeys["a"], OP_CHECKSIG])),
                    ("unknown", CScript([OP_RETURN]), UNKNOWN_LEAF_VERSION),
                ],
            ],
        ])

        self.test_deployment()
        self.test_address(tree)
        self.test_valid_spends(self.nodes[0], wallets[0], tree, keys)
        self.test_invalid_spends(self.nodes[0], wallets[0], tree, keys)
        self.test_nonstandard_spends(self.nodes[0], wallets[0], tree, keys)
        self.test_depth_zero(self.nodes[0], wallets[0], keys)
        self.test_mixed_inputs(self.nodes[0], wallets[0], tree, keys)
        self.test_pq_off(self.nodes[1], wallets[1], tree, keys)
        self.test_signrawtransaction(tree, keys)
        self.test_psbt_and_wallet(tree, keys)
        self.test_descriptors()
        self.test_psbt_fields(wallets[0])
        self.test_activation(self.nodes[2], wallets[2], tree, keys)


if __name__ == '__main__':
    P2MRTest(__file__).main()
