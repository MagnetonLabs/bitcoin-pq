#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test a wallet that spends P2MR outputs through an ML-DSA-44 leaf, for a comparison of signature schemes.

The wallets import the descriptors mr({pk(KEY),mldsa(KEY)}) for receiving and for change. The
Schnorr keys are at m/360h/1h/0h/<0 or 1>/i, the ML-DSA-44 keys are made from the hardened child i
of m/360h/1h/2h/<0h or 1h> (test_framework.mldsa.derive_from_bip32_child). Nodes 0 and 1 are
started with -p2mrspend=mldsa and the pqmldsa deployment active; node 2 with -p2mrspend=mldsa and
the deployment off: there the wallet imports no descriptor with an ML-DSA leaf, gives out no address
of one, and neither signs nor sets a fee through the leaf. Every transaction is built, funded and signed by a wallet through its RPCs,
pays at least 10 sat/vB of its actual size, and is mined; its numbers are read from the node.

Rows of the comparison matrix:
- W1: sendall of one coin to a P2MR address of another wallet: the shape of the standalone
  measurement (one input, one P2MR output, 4,155 WU, 1,039 vB).
- W2: the 2nd, 5th and 10th payment, from coins on separate addresses and from coins on one address.
- W3: a stale backup, restored on node 1 after three more payments, pays.
- W4: the node is killed after signrawtransactionwithwallet and walletprocesspsbt returned
  signed transactions; both are valid after the restart, and the wallet pays again.
- W5: the node is killed while signing calls are in flight; after the restart the wallet pays and
  every signature that left the process is valid.
- W6: 8 signing calls at the same time, each for a coin of the same key.
- W7: bumpfee twice; each of the three transactions pays enough, the last is mined.
- W8: a copy of the wallet file on node 1 and the wallet on node 0 pay from coins of the same key
  without knowing of each other.
- W9: PSBTs: processed twice, signed without finalizing then finalized (by the node and by the
  wallet), and funded by a watch-only copy and completed by the signing wallet. The signature and
  the origin of the ML-DSA key travel in "bitcoin-pq" fields of subtypes 0x04 and 0x05 of an
  input, the origin of a key of an output in subtype 0x02.
- W10: the fee that walletcreatefundedpsbt sets against the size of the mined transaction.

When the environment variable PQCOMPARE_RESULTS names a file, the rows (each with "signer":
"wallet") and the wallet measurements are written to it.
"""

import base64
from decimal import Decimal
import json
import os
import re
import threading
import time

from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.messages import (
    COIN,
    tx_from_hex,
)
from test_framework.mldsa import derive_from_bip32_child
from test_framework.script import OP_CHECKMLDSA
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)

MLDSA_ON = "-vbparams=pqmldsa:-1:9223372036854775807"
FEE_RATE = 10  # sat/vB
SIGNATURE_SIZE = 2420
LEAF_SCRIPT_SIZE = 1316  # OP_PUSHDATA2, 2 length bytes, the 1,312-byte key and OP_CHECKMLDSA
CONTROL_BLOCK_SIZE = 33
WITNESS = [SIGNATURE_SIZE, LEAF_SCRIPT_SIZE, CONTROL_BLOCK_SIZE]
# The standalone measurement of the first phase: one input, one P2MR output, signed by a Python signer.
STANDALONE = {"size": 3873, "stripped_size": 94, "weight": 4155, "vsize": 1039, "witness_items": WITNESS}
SEQUENCE = 0xfffffffd
GATE_ERROR = "-p2mrspend=mldsa: the pqmldsa deployment is not active for the next block, and the wallet neither signs through the ML-DSA leaf nor sets a fee for it until it is"
KEYPOOL_SIZE = 1000
ADDRESS_ERROR = "No address with an ML-DSA leaf before the pqmldsa deployment is active for the next block: until then OP_CHECKMLDSA is OP_SUCCESS, and anyone can spend from such an address"
IMPORT_ERROR = "Cannot import a descriptor with an ML-DSA leaf before the pqmldsa deployment is active for the next block: until then OP_CHECKMLDSA is OP_SUCCESS, and anyone can spend from its addresses"
PQ_IDENTIFIER = b"bitcoin-pq".hex()
PQ_OUT_MLDSA_DERIVATION = 2


class MLDSAKeys:
    """The keys of a wallet's P2MR addresses, derived by the test from the master key."""

    def __init__(self, seed):
        self.seed = seed
        self.master = ExtendedPrivateKey.from_seed(seed)
        self.xprv = self.master.to_string()
        self.fingerprint = self.master._fingerprint().hex()
        self.account = self.master.derive_path("360h/1h/0h").to_string()
        self.nodes = [self.master.derive_path(f"360h/1h/2h/{internal}h") for internal in (0, 1)]

    def descriptor(self, internal):
        # The Schnorr keys come from the account key: a key in pk() must not be above the
        # node of the ML-DSA keys.
        return descsum_create(f"mr({{pk([{self.fingerprint}/360h/1h/0h]{self.account}/{int(internal)}/*),mldsa({self.xprv}/360h/1h/2h/{int(internal)}h/*h)}})")

    def mldsa_pubkey(self, internal, index):
        return derive_from_bip32_child(self.nodes[internal].derive_path(f"{index}h").key.get_bytes())[0]


def is_mldsa_leaf(script):
    return len(script) == LEAF_SCRIPT_SIZE and script[:3] == bytes([0x4d, 0x20, 0x05]) and script[-1] == OP_CHECKMLDSA


class WalletPQCompareMLDSATest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.extra_args = [
            ["-p2mrspend=mldsa", MLDSA_ON, "-rpcthreads=16", "-rpcworkqueue=64"],
            ["-p2mrspend=mldsa", MLDSA_ON],
            ["-p2mrspend=mldsa"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def make_wallet(self, node, name, seed):
        """A wallet whose P2MR addresses are mr({pk(),mldsa()}) of the master key made from seed."""
        node.createwallet(name)
        wallet = node.get_wallet_rpc(name)
        keys = MLDSAKeys(seed)
        res = wallet.importdescriptors([{"desc": keys.descriptor(internal), "active": True, "internal": internal, "timestamp": "now", "range": [0, 0]} for internal in (False, True)])
        assert_equal(res, [{"success": True}, {"success": True}])
        return wallet, keys

    def fund(self, wallet, address, amounts):
        """Pay each amount to address from the default wallet of node 0, and mine. Returns the outpoints."""
        node = self.nodes[0]
        txids = [self.funder.sendtoaddress(address, amount) for amount in amounts]
        self.generate(node, 1)
        outpoints = []
        for txid in txids:
            tx = self.funder.gettransaction(txid, verbose=True)["decoded"]
            (vout,) = [o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == address]
            outpoints.append({"txid": txid, "vout": vout})
        return outpoints

    def check_signed(self, hex_tx, fee_sat, fee_rate=FEE_RATE):
        """Check a signed transaction of the wallet that is not mined: every input through the
        ML-DSA leaf, and a fee of at least fee_rate (and 10 sat/vB) of its size."""
        tx = tx_from_hex(hex_tx)
        for txin_wit in tx.wit.vtxinwit:
            stack = txin_wit.scriptWitness.stack
            assert_equal([len(item) for item in stack], WITNESS)
            assert is_mldsa_leaf(stack[1])
        vsize = (tx.get_weight() + 3) // 4
        assert_greater_than_or_equal(fee_sat, FEE_RATE * vsize)
        assert_greater_than_or_equal(fee_sat, fee_rate * vsize)
        return vsize

    def measure(self, node, wallet, name, txid, fee_rate=FEE_RATE, fee_sat=None):
        """Read the numbers of a mined transaction of the wallet from the node, and check them."""
        blockhash = wallet.gettransaction(txid)["blockhash"]
        info = node.getrawtransaction(txid, True, blockhash)
        block = node.getblock(blockhash)
        assert txid in block["tx"]
        tx = tx_from_hex(info["hex"])
        stripped_size = len(tx.serialize_without_witness())
        items = []
        for txin_wit in tx.wit.vtxinwit:
            stack = txin_wit.scriptWitness.stack
            items.append([len(item) for item in stack])
            # Through the ML-DSA leaf, with a signature of 2,420 bytes (the default hash type).
            assert_equal(items[-1], WITNESS)
            assert is_mldsa_leaf(stack[1])
        assert_equal(info["weight"], 3 * stripped_size + info["size"])
        assert_equal(info["vsize"], (info["weight"] + 3) // 4)
        if fee_sat is None:
            fee_sat = round(-wallet.gettransaction(txid)["fee"] * COIN)
        # The wallet paid at least the fee rate of the actual size, and 10 sat/vB.
        assert_greater_than_or_equal(fee_sat, FEE_RATE * info["vsize"])
        assert_greater_than_or_equal(fee_sat, fee_rate * info["vsize"])
        # The size the wallet set the fee for, against the actual size.
        estimate_error_vb = fee_sat / fee_rate - info["vsize"]
        assert_greater_than_or_equal(estimate_error_vb, 0)
        row = {
            "name": name, "path": "mldsa_leaf", "integrated": True, "signer": "wallet", "txid": txid, "block_height": block["height"],
            "inputs": len(tx.vin), "outputs": len(tx.vout),
            "size": info["size"], "stripped_size": stripped_size, "weight": info["weight"], "vsize": info["vsize"],
            "witness_items": items[0] if len(items) == 1 else items, "fee_rate_sat_vb": fee_rate,
            "fee_sat_at_10_sat_vb": info["vsize"] * FEE_RATE, "fee_paid_sat": fee_sat, "estimate_error_vb": estimate_error_vb,
            "tx_version": tx.version, "sequence": tx.vin[0].nSequence, "locktime": tx.nLockTime,
        }
        self.log.info(f"{name}: {json.dumps(row)}")
        self.rows.append(row)
        return row

    def sendall(self, wallet, outpoint, destination):
        sent = wallet.sendall(recipients=[destination], inputs=[outpoint], fee_rate=FEE_RATE)
        assert_equal(sent["complete"], True)
        return sent["txid"]

    def test_gate(self):
        self.log.info("Without the pqmldsa deployment the wallet hands out no ML-DSA address, imports no ML-DSA descriptor, and neither signs nor sets a fee through the leaf")
        node, active = self.nodes[2], self.nodes[0]
        assert_equal(node.getdeploymentinfo()["deployments"]["pq"]["active"], True)
        assert "pqmldsa" not in node.getdeploymentinfo()["deployments"]
        keys = MLDSAKeys(b"\x02" * 32)

        # Until OP_CHECKMLDSA is defined, anyone can spend from an address with an ML-DSA leaf:
        # the descriptors are not imported.
        node.createwallet("gate_import")
        refused = node.get_wallet_rpc("gate_import")
        res = refused.importdescriptors([{"desc": keys.descriptor(internal), "active": True, "internal": internal, "timestamp": "now", "range": [0, 0]} for internal in (False, True)])
        assert_equal([r["success"] for r in res], [False, False])
        assert_equal({r["error"]["message"] for r in res}, {IMPORT_ERROR})
        assert not [d for d in refused.listdescriptors()["descriptors"] if d["desc"].startswith("mr(")]

        # A wallet that has them already (here a backup of a wallet made where the deployment is
        # active) gives out none of their addresses, for receiving or for change.
        wallet, _ = self.make_wallet(active, "gate", keys.seed)
        address = wallet.getnewaddress("", "p2mr")
        (coin,) = self.fund(wallet, address, [1])
        backup = os.path.join(active.datadir_path, "gate_backup.dat")
        wallet.backupwallet(backup)
        node.restorewallet("gate", backup)
        wallet = node.get_wallet_rpc("gate")
        assert_equal(wallet.getbalance(), 1)
        assert_raises_rpc_error(None, ADDRESS_ERROR, wallet.getnewaddress, "", "p2mr")
        assert_raises_rpc_error(None, ADDRESS_ERROR, wallet.getrawchangeaddress, "p2mr")
        # Other address types are given out as before.
        wallet.getnewaddress("", "bech32")

        destination = self.payee.getnewaddress("", "p2mr")
        assert_raises_rpc_error(-4, GATE_ERROR, wallet.sendall, recipients=[destination], inputs=[coin], fee_rate=FEE_RATE)
        assert_raises_rpc_error(None, GATE_ERROR, wallet.sendtoaddress, destination, 0.5)
        assert_raises_rpc_error(-4, GATE_ERROR, wallet.walletcreatefundedpsbt, [coin], [{destination: 0.5}], 0, {"add_inputs": False})
        assert_raises_rpc_error(-4, GATE_ERROR, wallet.fundrawtransaction, wallet.createrawtransaction([coin], [{destination: 0.5}]))
        raw = wallet.createrawtransaction([coin], [{destination: 0.99}])
        assert_raises_rpc_error(-4, GATE_ERROR, wallet.signrawtransactionwithwallet, raw)
        psbt = wallet.converttopsbt(raw)
        assert_raises_rpc_error(-4, GATE_ERROR, wallet.walletprocesspsbt, psbt)
        # Without signing, the PSBT is filled in as before, and not signed.
        assert_equal(wallet.walletprocesspsbt(psbt, sign=False)["complete"], False)

        # A wallet that spends through the Schnorr leaf makes no change to such an address either.
        self.restart_node(2, extra_args=["-p2mrspend=schnorr"])
        self.connect_nodes(1, 2)
        node.loadwallet("gate")
        wallet = node.get_wallet_rpc("gate")
        assert_raises_rpc_error(None, ADDRESS_ERROR, wallet.sendtoaddress, destination, 0.5)
        assert_equal(wallet.getbalance(), 1)

    def test_payment(self):
        self.log.info("W1: sendall of one coin to a P2MR address of another wallet, through the ML-DSA leaf")
        node = self.nodes[0]
        wallet, keys = self.make_wallet(node, "w1", b"\x01" * 32)
        address = wallet.getnewaddress("", "p2mr")
        (coin,) = self.fund(wallet, address, [1])
        txid = self.sendall(wallet, coin, self.payee.getnewaddress("", "p2mr"))
        self.generate(node, 1)
        row = self.measure(node, wallet, "wallet_w1_payment", txid)
        # The key in the leaf is the one that the test derives: the first receiving key.
        leaf = tx_from_hex(wallet.gettransaction(txid)["hex"]).wit.vtxinwit[0].scriptWitness.stack[1]
        assert_equal(leaf[3:-1], keys.mldsa_pubkey(0, 0))
        # The shape of the standalone measurement, to the weight unit.
        assert_equal((row["inputs"], row["outputs"]), (1, 1))
        assert_equal((row["tx_version"], row["sequence"]), (2, SEQUENCE))
        for field, value in STANDALONE.items():
            assert_equal(row[field], value)
        assert_equal(row["fee_paid_sat"], row["fee_sat_at_10_sat_vb"])
        assert_equal(row["estimate_error_vb"], 0)

    def test_repeat(self):
        self.log.info("W2: the 2nd, 5th and 10th payment, from coins on separate addresses and from coins on one address")
        node = self.nodes[0]
        for kind, seed in (("separate", b"\x03" * 32), ("reuse", b"\x04" * 32)):
            wallet, _ = self.make_wallet(node, f"w2_{kind}", seed)
            if kind == "separate":
                coins = [self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1])[0] for _ in range(10)]
            else:
                coins = self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1] * 10)
            leaves = set()
            for number, coin in enumerate(coins, start=1):
                txid = self.sendall(wallet, coin, self.payee.getnewaddress("", "p2mr"))
                self.generate(node, 1)
                name = f"wallet_w2_{kind}_{number}"
                row = self.measure(node, wallet, name, txid)
                leaves.add(tx_from_hex(wallet.gettransaction(txid)["hex"]).wit.vtxinwit[0].scriptWitness.stack[1])
                for field, value in STANDALONE.items():
                    assert_equal(row[field], value)
                if number not in (2, 5, 10):
                    self.rows.remove(row)
            # Ten keys, or one key ten times.
            assert_equal(len(leaves), 10 if kind == "separate" else 1)

    def test_estimate(self):
        self.log.info("W10: the fee of walletcreatefundedpsbt against the mined transaction")
        node = self.nodes[0]
        wallet, _ = self.make_wallet(node, "w10", b"\x05" * 32)
        (coin,) = self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1])
        funded = wallet.walletcreatefundedpsbt([coin], [{self.payee.getnewaddress("", "p2mr"): 1}], 0, {"add_inputs": False, "subtractFeeFromOutputs": [0], "fee_rate": FEE_RATE})
        fee_sat = round(funded["fee"] * COIN)
        processed = wallet.walletprocesspsbt(funded["psbt"])
        assert_equal(processed["complete"], True)
        txid = node.sendrawtransaction(processed["hex"])
        self.generate(node, 1)
        row = self.measure(node, wallet, "wallet_w10_estimate", txid, fee_sat=fee_sat)
        for field, value in STANDALONE.items():
            assert_equal(row[field], value)
        self.measurements["psbt_bytes"] = {
            "unsigned_1_input": len(base64.b64decode(funded["psbt"])),
            "signed_finalized_1_input": len(base64.b64decode(processed["psbt"])),
        }

    def test_bumpfee(self):
        self.log.info("W7: bumpfee twice; the same input is signed three times, the last transaction is mined")
        node = self.nodes[0]
        wallet, _ = self.make_wallet(node, "w7", b"\x06" * 32)
        self.fund(wallet, wallet.getnewaddress("", "p2mr"), [2])
        destination = self.payee.getnewaddress("", "p2mr")
        txids = [wallet.sendtoaddress(destination, 1, fee_rate=FEE_RATE)]
        rates = [FEE_RATE, 15, 20]
        for rate in rates[1:]:
            txids.append(wallet.bumpfee(txids[-1], {"fee_rate": rate})["txid"])
        inputs = set()
        for txid, rate in zip(txids, rates):
            wtx = wallet.gettransaction(txid)
            tx = tx_from_hex(wtx["hex"])
            assert_equal(len(tx.vin), 1)
            inputs.add((tx.vin[0].prevout.hash, tx.vin[0].prevout.n))
            vsize = self.check_signed(wtx["hex"], round(-wtx["fee"] * COIN), rate)
            self.log.info(f"W7 rate {rate}: vsize {vsize}, fee {round(-wtx['fee'] * COIN)}")
        assert_equal(len(inputs), 1)
        assert_equal(node.getrawmempool(), [txids[-1]])
        self.generate(node, 1)
        row = self.measure(node, wallet, "wallet_w7_bumpfee_mined", txids[-1], fee_rate=rates[-1])
        assert_equal((row["inputs"], row["outputs"]), (1, 2))

    def reload_wallets(self, node, names):
        loaded = node.listwallets()
        for name in names:
            if name not in loaded:
                node.loadwallet(name)

    def restart_after_kill(self, names):
        """Start node 0 again after it was killed, connect it and load the wallets."""
        self.start_node(0, extra_args=self.extra_args[0])
        self.connect_nodes(0, 1)
        self.reload_wallets(self.nodes[0], names)
        # Connections made before the restart are closed.
        self.funder = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        self.payee = self.nodes[0].get_wallet_rpc("payee")

    def signing_proxy(self, name):
        """A connection of its own to the wallet on node 0, for a thread."""
        return self.nodes[0].create_new_rpc_connection(mode="AUTHPROXY") / f"wallet/{name}"

    def fund_raw(self, wallet, coin, destination):
        """A transaction that pays the coin to destination at FEE_RATE, funded and not signed."""
        raw = wallet.createrawtransaction([coin], [{destination: 1}])
        funded = wallet.fundrawtransaction(raw, {"add_inputs": False, "subtractFeeFromOutputs": [0], "fee_rate": FEE_RATE})
        return funded["hex"], round(funded["fee"] * COIN)

    def test_stale_backup(self):
        self.log.info("W3: a backup, restored after the wallet made three more payments, pays")
        node, other = self.nodes[0], self.nodes[1]
        wallet, keys = self.make_wallet(node, "w3", b"\x08" * 32)
        coins = self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1] * 4)
        backup = os.path.join(node.datadir_path, "w3_backup.dat")
        wallet.backupwallet(backup)
        # After the backup: three payments, and coins to three addresses that the backup does not
        # have the keys of yet.
        later = [self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1])[0] for _ in range(3)]
        for coin in coins[:3]:
            self.sendall(wallet, coin, self.payee.getnewaddress("", "p2mr"))
            self.generate(node, 1)
        self.sync_blocks([node, other])

        other.restorewallet("w3_restored", backup)
        restored = other.get_wallet_rpc("w3_restored")
        # The rescan found the coin that is left on the first address and the coins on the
        # addresses made after the backup: the restored wallet made their ML-DSA keys again.
        unspent = {(u["txid"], u["vout"]) for u in restored.listunspent()}
        assert_equal(unspent, {(c["txid"], c["vout"]) for c in [coins[3], *later]})
        for number, coin in enumerate([coins[3], later[2]], start=1):
            txid = self.sendall(restored, coin, self.payee.getnewaddress("", "p2mr"))
            self.generate(other, 1)
            row = self.measure(other, restored, f"wallet_w3_restored_{number}", txid)
            for field, value in STANDALONE.items():
                assert_equal(row[field], value)
        # The second payment went through the key of the last address made after the backup.
        leaf = tx_from_hex(restored.gettransaction(txid)["hex"]).wit.vtxinwit[0].scriptWitness.stack[1]
        assert_equal(leaf[3:-1], keys.mldsa_pubkey(0, 3))
        self.sync_blocks([node, other])

    def test_crash_after_signing(self):
        self.log.info("W4: the node is killed after signed transactions were returned and before they were broadcast")
        node = self.nodes[0]
        wallet, _ = self.make_wallet(node, "w4", b"\x09" * 32)
        coins = self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1, 1, 1])
        raw_hex, raw_fee = self.fund_raw(wallet, coins[0], self.payee.getnewaddress("", "p2mr"))
        signed = wallet.signrawtransactionwithwallet(raw_hex)
        assert_equal(signed["complete"], True)
        funded = wallet.walletcreatefundedpsbt([coins[1]], [{self.payee.getnewaddress("", "p2mr"): 1}], 0, {"add_inputs": False, "subtractFeeFromOutputs": [0], "fee_rate": FEE_RATE})
        processed = wallet.walletprocesspsbt(funded["psbt"])
        assert_equal(processed["complete"], True)
        names = node.listwallets()
        node.kill_process()
        self.restart_after_kill(names)
        wallet = node.get_wallet_rpc("w4")

        # Both are valid after the restart, and the wallet signs them again to the byte: the
        # signatures are deterministic and no state was lost.
        assert_equal(wallet.signrawtransactionwithwallet(raw_hex)["hex"], signed["hex"])
        assert_equal([r["allowed"] for r in node.testmempoolaccept([signed["hex"], processed["hex"]])], [True, True])
        txids = [node.sendrawtransaction(signed["hex"]), node.sendrawtransaction(processed["hex"])]
        txids.append(self.sendall(wallet, coins[2], self.payee.getnewaddress("", "p2mr")))
        self.generate(node, 1)
        for name, txid, fee in zip(("raw_before_kill", "psbt_before_kill", "after_restart"), txids, (raw_fee, round(funded["fee"] * COIN), None)):
            row = self.measure(node, wallet, f"wallet_w4_{name}", txid, fee_sat=fee)
            for field, value in STANDALONE.items():
                assert_equal(row[field], value)

    def test_concurrent_signing(self):
        self.log.info("W6: 8 signing calls at the same time, each for a different coin of the same key")
        node = self.nodes[0]
        wallet, _ = self.make_wallet(node, "w6", b"\x0a" * 32)
        coins = self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1] * 8)
        raws = [self.fund_raw(wallet, coin, self.payee.getnewaddress("", "p2mr")) for coin in coins]
        barrier = threading.Barrier(len(raws))
        results = [None] * len(raws)

        def sign(i):
            proxy = self.signing_proxy("w6")
            barrier.wait()
            results[i] = proxy.signrawtransactionwithwallet(raws[i][0])

        threads = [threading.Thread(target=sign, args=(i,)) for i in range(len(raws))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert all(r["complete"] for r in results)
        hexes = [r["hex"] for r in results]
        assert_equal([r["allowed"] for r in node.testmempoolaccept(hexes)], [True] * len(hexes))
        txids = [node.sendrawtransaction(h) for h in hexes]
        self.generate(node, 1)
        leaves = set()
        for i, (txid, (_, fee)) in enumerate(zip(txids, raws)):
            row = self.measure(node, wallet, f"wallet_w6_concurrent_{i + 1}", txid, fee_sat=fee)
            for field, value in STANDALONE.items():
                assert_equal(row[field], value)
            leaves.add(tx_from_hex(wallet.gettransaction(txid)["hex"]).wit.vtxinwit[0].scriptWitness.stack[1])
            if i > 0:
                self.rows.remove(row)
        assert_equal(len(leaves), 1)

    def test_crash_inside_signing(self):
        self.log.info("W5: the node is killed while signing calls are in flight")
        node = self.nodes[0]
        wallet, _ = self.make_wallet(node, "w5", b"\x0b" * 32)
        coins = self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1] * 8)
        raws = [self.fund_raw(wallet, coin, self.payee.getnewaddress("", "p2mr")) for coin in coins]
        returned = [[] for _ in raws]
        failed = [0] * len(raws)
        stop = threading.Event()

        def sign(i):
            proxy = self.signing_proxy("w5")
            while not stop.is_set():
                try:
                    returned[i].append(proxy.signrawtransactionwithwallet(raws[i][0])["hex"])
                except Exception:
                    failed[i] += 1
                    return

        threads = [threading.Thread(target=sign, args=(i,)) for i in range(len(raws))]
        for t in threads:
            t.start()
        # Kill once every thread has had signatures returned to it: the calls run in a loop, so
        # calls are in flight when the signal arrives.
        self.wait_until(lambda: all(len(r) >= 3 for r in returned))
        names = node.listwallets()
        node.kill_process()
        stop.set()
        for t in threads:
            t.join()
        in_flight = sum(failed)
        self.log.info(f"W5: {sum(len(r) for r in returned)} signed transactions returned before the kill, {in_flight} calls cut off by it")
        self.restart_after_kill(names)
        wallet = node.get_wallet_rpc("w5")

        # Every signature that left the process is valid, the wallet signs each transaction again
        # to the byte, and it pays.
        for i, hexes in enumerate(returned):
            assert_equal(set(hexes), {hexes[0]})
            assert_equal(wallet.signrawtransactionwithwallet(raws[i][0])["hex"], hexes[0])
        firsts = [hexes[0] for hexes in returned]
        assert_equal([r["allowed"] for r in node.testmempoolaccept(firsts)], [True] * len(firsts))
        txid = node.sendrawtransaction(firsts[0])
        paid = self.sendall(wallet, coins[1], self.payee.getnewaddress("", "p2mr"))
        self.generate(node, 1)
        for name, t, fee in (("signed_before_kill", txid, raws[0][1]), ("after_restart", paid, None)):
            row = self.measure(node, wallet, f"wallet_w5_{name}", t, fee_sat=fee)
            for field, value in STANDALONE.items():
                assert_equal(row[field], value)
        self.measurements["w5_kill"] = {"signed_returned": sum(len(r) for r in returned), "calls_cut_off": in_flight}

    def test_cloned_signer(self):
        self.log.info("W8: a copy of the wallet file on node 1 and the wallet on node 0 pay from the same key")
        node, other = self.nodes[0], self.nodes[1]
        wallet, _ = self.make_wallet(node, "w8", b"\x0c" * 32)
        coins = self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1] * 3)
        self.sync_blocks([node, other])
        copy = os.path.join(node.datadir_path, "w8_copy.dat")
        wallet.backupwallet(copy)
        other.restorewallet("w8_clone", copy)
        clone = other.get_wallet_rpc("w8_clone")
        self.disconnect_nodes(0, 1)

        # Neither knows of the other: both give out the same next address.
        assert_equal(wallet.getnewaddress("", "p2mr"), clone.getnewaddress("", "p2mr"))
        destinations = [self.payee.getnewaddress("", "p2mr") for _ in range(4)]
        # Different coins of the same key.
        txid_wallet = self.sendall(wallet, coins[0], destinations[0])
        txid_clone = self.sendall(clone, coins[1], destinations[1])
        # The same coin, to two different payees.
        conflict_wallet = self.sendall(wallet, coins[2], destinations[2])
        conflict_clone = self.sendall(clone, coins[2], destinations[3])
        assert conflict_wallet != conflict_clone

        self.connect_nodes(0, 1)
        # A node does not announce what is in its mempool to a peer that connects later: the
        # clone's transactions reach node 0 as a broadcast of them would.
        node.sendrawtransaction(clone.gettransaction(txid_clone)["hex"])
        # The clone's spend of the coin that the wallet spent too is refused there: it pays the
        # same fee, so it cannot replace the wallet's.
        try:
            node.sendrawtransaction(clone.gettransaction(conflict_clone)["hex"])
            raise AssertionError("the conflicting spend was accepted")
        except JSONRPCException as e:
            assert_equal(e.error["code"], -26)
            self.measurements["w8_conflict_reject_reason"] = e.error["message"]
            self.log.info(f"W8: the clone's spend of the same coin is refused by node 0: {e.error['message']}")
        self.generate(node, 1)
        for w, n, name, txid in ((wallet, node, "wallet", txid_wallet), (clone, other, "clone", txid_clone), (wallet, node, "conflict_mined", conflict_wallet)):
            row = self.measure(n, w, f"wallet_w8_{name}", txid)
            for field, value in STANDALONE.items():
                assert_equal(row[field], value)
        # The clone's spend of the same coin lost: it is conflicted, and both wallets agree on
        # what is left.
        assert_equal(clone.gettransaction(conflict_clone)["confirmations"], -1)
        assert_equal(wallet.getbalance(), 0)
        assert_equal(clone.getbalance(), 0)
        leaves = {tx_from_hex(w.gettransaction(t)["hex"]).wit.vtxinwit[0].scriptWitness.stack[1] for w, t in ((wallet, txid_wallet), (clone, txid_clone), (wallet, conflict_wallet), (clone, conflict_clone))}
        assert_equal(len(leaves), 1)

    def test_psbt(self):
        self.log.info("W9: PSBTs processed twice, signed without finalizing then finalized, and funded by a watch-only copy")
        node = self.nodes[0]
        wallet, keys = self.make_wallet(node, "w9", b"\x0d" * 32)
        coins = self.fund(wallet, wallet.getnewaddress("", "p2mr"), [1, 1, 1])

        # Processed twice: the same complete transaction both times (signing is deterministic),
        # and processing the result again changes nothing.
        funded = wallet.walletcreatefundedpsbt([coins[0]], [{self.payee.getnewaddress("", "p2mr"): 1}], 0, {"add_inputs": False, "subtractFeeFromOutputs": [0], "fee_rate": FEE_RATE})
        first = wallet.walletprocesspsbt(funded["psbt"])
        second = wallet.walletprocesspsbt(funded["psbt"])
        assert_equal((first["complete"], second["complete"]), (True, True))
        assert_equal(first["hex"], second["hex"])
        again = wallet.walletprocesspsbt(first["psbt"])
        assert_equal((again["complete"], again["hex"]), (True, first["hex"]))
        txid = node.sendrawtransaction(first["hex"])
        self.generate(node, 1)
        self.measure(node, wallet, "wallet_w9_processed_twice", txid, fee_sat=round(funded["fee"] * COIN))

        # Signed without finalizing: the signature is in a "bitcoin-pq" field of subtype 0x04,
        # the key's origin in one of subtype 0x05.
        funded = wallet.walletcreatefundedpsbt([coins[1]], [{self.payee.getnewaddress("", "p2mr"): 1}], 0, {"add_inputs": False, "subtractFeeFromOutputs": [0], "fee_rate": FEE_RATE})
        signed = wallet.walletprocesspsbt(funded["psbt"], finalize=False)
        assert_equal(signed["complete"], False)
        decoded = node.decodepsbt(signed["psbt"])["inputs"][0]
        assert "final_scriptwitness" not in decoded
        fields = {f["subtype"]: f for f in decoded["proprietary"] if f["identifier"] == PQ_IDENTIFIER}
        assert_equal(sorted(fields), [0, 3, 4, 5])
        pubkey = keys.mldsa_pubkey(0, 0)
        assert_equal(len(bytes.fromhex(fields[4]["value"])), SIGNATURE_SIZE)
        assert fields[4]["key"].endswith(pubkey.hex() + fields[5]["value"][2:66])
        self.measurements["psbt_bytes"]["signed_not_finalized_1_input"] = len(base64.b64decode(signed["psbt"]))
        # Finalized by the node and by the wallet: the same transaction.
        by_node = node.finalizepsbt(signed["psbt"])
        by_wallet = wallet.walletprocesspsbt(signed["psbt"])
        assert_equal((by_node["complete"], by_wallet["complete"]), (True, True))
        assert_equal(by_node["hex"], by_wallet["hex"])
        txid = node.sendrawtransaction(by_node["hex"])
        self.generate(node, 1)
        self.measure(node, wallet, "wallet_w9_signed_then_finalized", txid, fee_sat=round(funded["fee"] * COIN))

        # A watch-only copy funds a PSBT, the signing wallet completes it.
        path = os.path.join(node.datadir_path, "w9_watch_only.dat")
        wallet.exportwatchonlywallet(path)
        node.restorewallet("w9_watch_only", path)
        watch_only = node.get_wallet_rpc("w9_watch_only")
        assert_equal(watch_only.getwalletinfo()["private_keys_enabled"], False)
        for descriptor in watch_only.listdescriptors()["descriptors"]:
            if descriptor["desc"].startswith("mr("):
                # The public form shows no extended public key above an ML-DSA key.
                assert re.search(r"mldsa\(\[[0-9a-f]{8}/360h/1h/2h/[01]h\][0-9a-f]{40}:[0-9a-f]{64}/\*h\)", descriptor["desc"]), descriptor["desc"]
        assert_equal(watch_only.getbalance(), 1)
        funded = watch_only.walletcreatefundedpsbt([], [{self.payee.getnewaddress("", "p2mr"): Decimal("0.5")}], 0, {"fee_rate": FEE_RATE})
        decoded = node.decodepsbt(funded["psbt"])
        (change,) = [o for o in decoded["outputs"] if "proprietary" in o]
        assert PQ_OUT_MLDSA_DERIVATION in {f["subtype"] for f in change["proprietary"]}
        assert 5 in {f["subtype"] for f in decoded["inputs"][0]["proprietary"]}
        completed = wallet.walletprocesspsbt(funded["psbt"])
        assert_equal(completed["complete"], True)
        txid = node.sendrawtransaction(completed["hex"])
        self.generate(node, 1)
        row = self.measure(node, wallet, "wallet_w9_watch_only_funded", txid, fee_sat=round(funded["fee"] * COIN))
        assert_equal((row["inputs"], row["outputs"]), (1, 2))

    def test_key_pool_and_file_size(self):
        self.log.info("The descriptor cache and the wallet file, with key pools of 1,000 keys, against SLH-DSA")
        node = self.nodes[0]
        sizes = {}
        seconds = {}
        for kind in ("mldsa", "slhdsa"):
            if kind == "mldsa":
                wallet, _ = self.make_wallet(node, "pool_mldsa", b"\x07" * 32)
            else:
                node.createwallet("pool_slhdsa")
                wallet = node.get_wallet_rpc("pool_slhdsa")
                wallet.createwalletdescriptor("p2mr")
            before = os.path.join(node.datadir_path, f"{kind}_before.dat")
            wallet.backupwallet(before)
            start = time.monotonic()
            wallet.keypoolrefill(KEYPOOL_SIZE)
            seconds[kind] = time.monotonic() - start
            after = os.path.join(node.datadir_path, f"{kind}_after.dat")
            wallet.backupwallet(after)
            (external,) = [d for d in wallet.listdescriptors()["descriptors"] if d["desc"].startswith("mr(") and not d["internal"]]
            assert_greater_than_or_equal(external["range"][1] + 1, KEYPOOL_SIZE)
            sizes[kind] = (os.path.getsize(before), os.path.getsize(after))
        keys_added = 2 * KEYPOOL_SIZE - 2  # receiving and change, each from 1 key to 1,000
        self.measurements["key_pool"] = {
            "keys_per_chain": KEYPOOL_SIZE,
            "fill_seconds": {kind: round(value, 3) for kind, value in seconds.items()},
            "wallet_file_bytes_before": {kind: value[0] for kind, value in sizes.items()},
            "wallet_file_bytes_after": {kind: value[1] for kind, value in sizes.items()},
            "file_growth_bytes_per_address": {kind: round((value[1] - value[0]) / keys_added, 1) for kind, value in sizes.items()},
            # One record per ML-DSA key: the key ("walletdescriptormldsacache", descriptor id,
            # key expression index, derivation index) and the 1,312-byte public key.
            "mldsa_cache_record_bytes": 1 + len("walletdescriptormldsacache") + 32 + 4 + 4 + 1312,
        }
        self.log.info(f"key pool: {json.dumps(self.measurements['key_pool'])}")

    def write_results(self):
        path = os.environ.get("PQCOMPARE_RESULTS")
        if not path:
            return
        results = {}
        if os.path.exists(path):
            with open(path, encoding="utf8") as f:
                results = json.load(f)
        results.update({"scheme": "ML-DSA", "parameter_set": "ML-DSA-44"})
        names = {row["name"] for row in self.rows}
        results["scenarios"] = [row for row in results.get("scenarios", []) if row["name"] not in names] + self.rows
        results["wallet_measurements"] = {**results.get("wallet_measurements", {}), **self.measurements}
        with open(path, "w", encoding="utf8") as f:
            json.dump(results, f, indent=2)
            f.write("\n")
        self.log.info(f"Wrote {len(self.rows)} rows to {path}")

    def run_test(self):
        assert_equal(self.nodes[0].getdeploymentinfo()["deployments"]["pqmldsa"]["active"], True)
        self.rows = []
        self.measurements = {}
        self.funder = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        self.nodes[0].createwallet("payee")
        self.payee = self.nodes[0].get_wallet_rpc("payee")
        self.payee.createwalletdescriptor("p2mr")

        self.test_gate()
        self.test_payment()
        self.test_repeat()
        self.test_estimate()
        self.test_bumpfee()
        self.test_stale_backup()
        self.test_crash_after_signing()
        self.test_crash_inside_signing()
        self.test_concurrent_signing()
        self.test_cloned_signer()
        self.test_psbt()
        self.test_key_pool_and_file_size()
        self.write_results()


if __name__ == '__main__':
    WalletPQCompareMLDSATest(__file__).main()
