#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the pqshrincs deployment where it is not simply always active.

Node 0 schedules it by signalling (bit 1, periods of 144 blocks, threshold 108): 107 signalling
blocks do not lock it in, 108 do, and the rule of OP_CHECKSHRINCS applies to blocks and to the
mempool from the first block of the period after that, and not one block before.

Node 1 has pq off and pqshrincs always active: getdeploymentinfo and getblocktemplate list
pqshrincs, and nothing is enforced. Then pq is scheduled and not active yet, with pqshrincs and
pqsunset always active: both are listed as active, and neither is enforced.

Node 2 is in Phase B of pqsunset with pqshrincs off and -p2mrspend=shrincs: its wallet spends a
two-leaf coin through the SLH-DSA leaf.

The nodes are not connected: they follow different rules.
"""

from test_framework import shrincs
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
    tx_from_hex,
)
from test_framework.script import (
    CScript,
    OP_CHECKSHRINCS,
    OP_CHECKSIG,
    OP_CHECKSLHDSA,
    SHRINCS_KEY_VERSION,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

PERIOD = 144
THRESHOLD = 108
SIGNAL = 0x20000000 | (1 << 1)
NO_SIGNAL = 0x20000000
AMOUNT = 1_000_000
FEE = 10_000
ERR_SIG = "Invalid SHRINCS signature"
PQ_OFF = "-vbparams=pq:-2:9223372036854775807"
SHRINCS_ALWAYS = "-vbparams=pqshrincs:-1:9223372036854775807"
SHRINCS_OFF = "-vbparams=pqshrincs:-2:9223372036854775807"
PHASE_A = 120
PHASE_B = 130
SLHDSA_SIGNATURE_SIZE = 7856


class SHRINCSDeploymentTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        # The wallet of node 2 is used if the wallet is compiled.
        self.uses_wallet = None
        self.extra_args = [
            ["-acceptnonstdtxn=0", "-vbparams=pqshrincs:0:9223372036854775807"],
            ["-acceptnonstdtxn=0", PQ_OFF, SHRINCS_ALWAYS],
            ["-vbparams=pqsunset:-1:9223372036854775807", f"-pqsunsetphasea={PHASE_A}", f"-pqsunsetphaseb={PHASE_B - PHASE_A}", SHRINCS_OFF, "-p2mrspend=shrincs"],
        ]

    def setup_network(self):
        self.setup_nodes()

    # Helpers

    def tree(self, signer):
        return p2mr_construct([
            ("schnorr", CScript([compute_xonly_pubkey((1).to_bytes(32, "big"))[0], OP_CHECKSIG])),
            ("shrincs", CScript([signer.pubkey, OP_CHECKSHRINCS])),
        ])

    def spend(self, utxo, tree, signer, *, valid=True):
        """A spend of `utxo` through the SHRINCS leaf of `tree`, with a valid or a changed signature."""
        outpoint, prevout = utxo
        leaf = tree.leaves["shrincs"]
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint)]
        tx.vout = [CTxOut(prevout.nValue - FEE, tree.scriptPubKey)]
        message = TaprootSignatureHash(tx, [prevout], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script, leaf_ver=leaf.version,
                                       codeseparator_pos=0xffffffff, key_version=SHRINCS_KEY_VERSION)
        sig = signer.sign(message)
        if not valid:
            sig = sig[:30] + bytes([sig[30] ^ 1]) + sig[31:]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, leaf.script, p2mr_control_block(leaf)]
        return tx

    def fund(self, wallet, node, tree):
        res = wallet.send_to(from_node=node, scriptPubKey=tree.scriptPubKey, amount=AMOUNT)
        return COutPoint(int(res["txid"], 16), res["sent_vout"]), res["tx"].vout[res["sent_vout"]]

    def submit(self, node, version=NO_SIGNAL, txs=()):
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), ntime=node.getblockheader(tip)["time"] + 1, version=version, txlist=list(txs))
        if txs:
            add_witness_commitment(block)
        block.solve()
        return block, node.submitblock(block.serialize().hex())

    def pqshrincs(self, node, blockhash=None):
        info = node.getdeploymentinfo(blockhash) if blockhash else node.getdeploymentinfo()
        return info["deployments"]["pqshrincs"], info["script_flags"]

    # Tests

    def test_activation_by_signalling(self):
        self.log.info("pqshrincs scheduled by signalling: 107 of 144 blocks do not lock it in, 108 do")
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 120, sync_fun=self.no_op)
        signer = shrincs.Signer.generate(bytes(range(1, 49)))
        tree = self.tree(signer)
        valid_utxo, early_utxo, late_utxo = (self.fund(wallet, node, tree) for _ in range(3))
        self.generate(node, PERIOD - 1 - node.getblockcount(), sync_fun=self.no_op)
        deployment, _ = self.pqshrincs(node)
        assert_equal(deployment["bip9"]["status_next"], "started")

        for signalling, status in ((THRESHOLD - 1, "started"), (THRESHOLD, "locked_in")):
            for n in range(PERIOD):
                _, res = self.submit(node, SIGNAL if n < signalling else NO_SIGNAL)
                assert_equal(res, None)
            deployment, _ = self.pqshrincs(node)
            assert_equal(node.getblockcount() % PERIOD, PERIOD - 1)
            assert_equal(deployment["bip9"]["statistics"]["count"], signalling)
            assert_equal(deployment["bip9"]["status_next"], status)
            assert_equal(deployment["active"], False)

        self.log.info("The last block before the boundary is checked without the rule, as is the mempool for it")
        activation_height = node.getblockcount() + 1 + PERIOD
        self.generate(node, PERIOD - 1, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), activation_height - 2)
        deployment, flags = self.pqshrincs(node)
        assert_equal(deployment["bip9"]["status_next"], "locked_in")
        assert "SHRINCS" not in flags
        valid = self.spend(valid_utxo, tree, signer)
        res = node.testmempoolaccept([valid.serialize().hex()])[0]
        assert_equal((res["allowed"], res["reject-reason"]), (False, "bad-witness-nonstandard"))
        # A changed SHRINCS signature is valid in the last block before the boundary.
        block, res = self.submit(node, txs=[self.spend(early_utxo, tree, signer, valid=False)])
        assert_equal(res, None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        deployment, flags = self.pqshrincs(node, block.hash_hex)
        assert "SHRINCS" not in flags
        assert_equal(deployment["bip9"]["status_next"], "active")

        self.log.info("The mempool for the first block of the period applies the rule, and so does that block")
        res = node.testmempoolaccept([valid.serialize().hex()])[0]
        assert_equal(res["allowed"], True)
        invalid = self.spend(late_utxo, tree, signer, valid=False)
        res = node.testmempoolaccept([invalid.serialize().hex()])[0]
        assert_equal((res["allowed"], res["reject-reason"]), (False, f"mempool-script-verify-flag-failed ({ERR_SIG})"))
        tip = node.getbestblockhash()
        _, res = self.submit(node, txs=[invalid])
        assert_equal(res, f"block-script-verify-flag-failed ({ERR_SIG})")
        assert_equal(node.getbestblockhash(), tip)
        node.sendrawtransaction(valid.serialize().hex())
        blockhash = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert_equal(node.getblockcount(), activation_height)
        assert valid.txid_hex in node.getblock(blockhash)["tx"]
        deployment, flags = self.pqshrincs(node, blockhash)
        assert "SHRINCS" in flags
        assert_equal((deployment["active"], deployment["height"], deployment["bip9"]["status"]), (True, activation_height, "active"))

    def test_always_active_with_pq_off(self):
        self.log.info("pq off and pqshrincs always active: both RPCs list pqshrincs, and nothing is enforced")
        node = self.nodes[1]
        wallet = MiniWallet(node)
        self.generate(wallet, 101, sync_fun=self.no_op)
        deployment, flags = self.pqshrincs(node)
        assert_equal((deployment["type"], deployment["active"], deployment["height"]), ("bip9", True, 0))
        assert "pq" not in node.getdeploymentinfo()["deployments"]
        assert not {"P2MR", "SLHDSA", "SHRINCS"} & set(flags)
        assert_equal(node.getblocktemplate({"rules": ["segwit"]})["rules"], ["csv", "!segwit", "taproot", "pqshrincs"])
        # A spend through a SHRINCS leaf with a changed signature is valid in a block.
        signer = shrincs.Signer.generate(bytes(range(2, 50)))
        tree = self.tree(signer)
        utxo = self.fund(wallet, node, tree)
        self.generate(node, 1, sync_fun=self.no_op)
        block, res = self.submit(node, txs=[self.spend(utxo, tree, signer, valid=False)])
        assert_equal(res, None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

    def test_listed_active_before_pq(self):
        self.log.info("pq scheduled and not active yet: pqshrincs and pqsunset are listed as active, as pqsunset always was, and neither is enforced")
        node = self.nodes[1]
        self.restart_node(1, extra_args=["-acceptnonstdtxn=0", "-vbparams=pq:0:9223372036854775807:1000", SHRINCS_ALWAYS, "-vbparams=pqsunset:-1:9223372036854775807"])
        info = node.getdeploymentinfo()
        deployments = info["deployments"]
        assert_equal(deployments["pq"]["active"], False)
        for name in ("pqshrincs", "pqsunset"):
            assert_equal((deployments[name]["active"], deployments[name]["height"]), (True, 0))
        assert not {"P2MR", "SLHDSA", "SHRINCS", "PQ_SUNSET"} & set(info["script_flags"])
        assert_equal(node.getblocktemplate({"rules": ["segwit", "pqsunset"]})["rules"], ["csv", "!segwit", "taproot", "pqshrincs", "!pqsunset"])
        # Neither rule applies: a block spends through a SHRINCS leaf with a changed signature, and
        # its coinbase pays P2WPKH, which Phase A of pqsunset would refuse.
        wallet = MiniWallet(node)
        signer = shrincs.Signer.generate(bytes(range(3, 51)))
        tree = self.tree(signer)
        utxo = self.fund(wallet, node, tree)
        self.generate(node, 1, sync_fun=self.no_op)
        block, res = self.submit(node, txs=[self.spend(utxo, tree, signer, valid=False)])
        assert_equal(res, None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        assert "SHRINCS" not in node.getdeploymentinfo()["script_flags"]

    def test_phase_b_with_shrincs_off(self):
        self.log.info("Phase B with pqshrincs off and -p2mrspend=shrincs: a two-leaf coin is spent through its SLH-DSA leaf")
        node = self.nodes[2]
        node.createwallet("w")
        w = node.get_wallet_rpc("w")
        assert all("shrincs(" not in d for d in w.createwalletdescriptor("p2mr")["descs"])
        # Block rewards to a two-leaf address, up to the block before the first one of Phase B.
        p2mr = w.getnewaddress("", "p2mr")
        self.generatetoaddress(node, PHASE_B - 1, p2mr, sync_fun=self.no_op)
        coin = w.listunspent()[0]
        assert_equal(coin["address"], p2mr)
        res = w.send([{w.getnewaddress("", "p2mr"): coin["amount"]}], options={"inputs": [{"txid": coin["txid"], "vout": coin["vout"]}], "add_inputs": False,
                                                                              "subtract_fee_from_outputs": [0], "fee_rate": 3})
        assert res["complete"]
        tx = tx_from_hex(w.gettransaction(res["txid"])["hex"])
        ((sig, leaf, control),) = [wit.scriptWitness.stack for wit in tx.wit.vtxinwit]
        assert_equal((leaf[-1], len(sig), len(control)), (OP_CHECKSLHDSA, SLHDSA_SIGNATURE_SIZE, 33))
        self.generatetoaddress(node, 1, p2mr, sync_fun=self.no_op)
        assert_equal(w.gettransaction(res["txid"])["confirmations"], 1)

    def run_test(self):
        if self.options.pqshrincsoff:
            raise SkipTest("this test sets the pqshrincs deployment of each node itself")
        self.test_activation_by_signalling()
        self.test_always_active_with_pq_off()
        self.test_listed_active_before_pq()
        if self.is_wallet_compiled():
            self.test_phase_b_with_shrincs_off()


if __name__ == '__main__':
    SHRINCSDeploymentTest(__file__).main()
