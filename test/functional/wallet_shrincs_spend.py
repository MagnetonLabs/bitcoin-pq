#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test spending P2MR coins of three-leaf trees mr({pk(K),{shrincs(S),slh(H)}}) through each leaf.

The Schnorr leaf is at depth 1 (control block 33 bytes), the SHRINCS and SLH-DSA leaves are at
depth 2 (control block 65 bytes). With -p2mrspend=shrincs the wallet chooses the leaf per input:
the SHRINCS leaf of a tree that has one, else the SLH-DSA leaf. A wallet signs SHRINCS statelessly
unless it was imported with shrincs_stateful; then it uses one-time keys, and never one for two
different messages.

Node 0 signs through the SHRINCS leaf, node 1 through the SLH-DSA leaf, node 2 through the Schnorr
leaf. All three have the pqshrincs deployment active, as it is on regtest by default.

Most wallets here import descriptors that the test made. One test uses wallets that made their own
descriptors with createwalletdescriptor: one spends through each leaf; a second opts in with
shrincs_stateful, receives its old coins with migratetop2mr, spends statefully, and its backup,
restored on node 1, signs statelessly.

At the end every transaction of every block and of every mempool is read, and no one-time key of
a SHRINCS key may have signed two different messages.
"""

import os
import random

from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.messages import COIN, CTxOut, ser_compact_size, ser_string, tx_from_hex
from test_framework.psbt import PSBT, PSBT_IN_FINAL_SCRIPTWITNESS, PSBT_IN_WITNESS_UTXO
from test_framework.script import CScript, OP_0, OP_1, OP_CHECKSHRINCS, OP_CHECKSIG, OP_CHECKSLHDSA, OP_DROP, p2mr_construct, p2mr_control_block
from test_framework.shrincs import wallet_one_time_index, wallet_signature_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)

SHRINCS_OFF = "-vbparams=pqshrincs:-2:9223372036854775807"
KEYPOOL = 4
FEE_RATE = 10  # sat/vB
STATELESS = 5777
SLHDSA = 7856
SCHNORR = 64
SIGNED_TOO_LARGE = "The signed transaction is larger than its fee was set for (for example, a SHRINCS key of this wallet turned stateless-only between funding and signing). Nothing was sent; make the transaction again"
LEAF_KIND = {OP_CHECKSIG: "schnorr", OP_CHECKSLHDSA: "slhdsa", OP_CHECKSHRINCS: "shrincs"}
# The size of the control block of a leaf at depth 1 and at depth 2.
DEPTH_1 = 33
DEPTH_2 = 65


def p2mr_descriptors(master, three_leaf=True):
    """The receive and change descriptors of a master key made by the test: three leaves, or the
    two leaves {Schnorr, SLH-DSA} of the wallets made before SHRINCS."""
    fp = master._fingerprint().hex()
    account = master.derive_path("360h/1h/0h").to_string()
    descs = []
    for internal in (0, 1):
        pk = f"pk([{fp}/360h/1h/0h]{account}/{internal}/*)"
        slh = f"slh({master.to_string()}/360h/1h/1h/{internal}h/*h)"
        if three_leaf:
            shrincs = f"shrincs({master.to_string()}/360h/1h/3h/{internal}h/*h)"
            descs.append(descsum_create(f"mr({{{pk},{{{shrincs},{slh}}}}})"))
        else:
            descs.append(descsum_create(f"mr({{{pk},{slh}}})"))
    return descs


def spends(tx):
    """For each input that spends through a P2MR leaf: (kind of leaf, control block size, signature)."""
    found = []
    for wit in tx.wit.vtxinwit:
        stack = wit.scriptWitness.stack
        assert_equal(len(stack), 3)
        found.append((LEAF_KIND[stack[1][-1]], len(stack[2]), stack[0]))
    return found


def shrincs_pubkey(tx, n):
    return tx.wit.vtxinwit[n].scriptWitness.stack[1][1:49]


class WalletSHRINCSSpendTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        common = [f"-keypool={KEYPOOL}"]
        self.extra_args = [
            common + ["-p2mrspend=shrincs", "-unsafesqlitesync=0"],
            common + ["-p2mrspend=slhdsa"],
            common + ["-p2mrspend=schnorr"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # Helpers

    @property
    def miner(self):
        return self.nodes[0].get_wallet_rpc("miner")

    def mine(self):
        return self.generate(self.nodes[0], 1)[0]

    def wallet(self, node, name, stateful=False, master=None, three_leaf=True, create=True):
        """A wallet with P2MR descriptors of a master key made here; `stateful` imports them with
        shrincs_stateful. Returns (wallet RPC, master key)."""
        master = master or ExtendedPrivateKey.from_seed(random.randbytes(32))
        if create:
            node.createwallet(name, blank=True)
        w = node.get_wallet_rpc(name)
        request = [{"desc": d, "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, KEYPOOL - 1]}
                   for internal, d in enumerate(p2mr_descriptors(master, three_leaf))]
        if stateful and three_leaf:
            for r in request:
                r["shrincs_stateful"] = True
        res = w.importdescriptors(request)
        assert all(r["success"] for r in res), res
        return w, master

    def restart_node_0(self, *args):
        """Restart node 0 with the wallets miner and receiver loaded, and connect it again. A wallet
        RPC object made before a restart has a closed connection: make it again."""
        self.restart_node(0, self.extra_args[0] + ["-wallet=miner", "-wallet=receiver", *args])
        self.receiver = self.nodes[0].get_wallet_rpc("receiver")
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)

    def two_leaf_wallet_of_its_own(self, name):
        """A wallet with a seed of its own whose createwalletdescriptor made a two-leaf pair, on node
        0 restarted with pqshrincs off for it. Returns the wallet and its first two-leaf address."""
        node = self.nodes[0]
        # Nothing waits in the mempool: with pqshrincs off it would refuse a SHRINCS spend.
        self.mine()
        self.sync_all()
        self.restart_node_0(SHRINCS_OFF)
        node.createwallet(name)
        w = node.get_wallet_rpc(name)
        assert all("shrincs(" not in d for d in w.createwalletdescriptor("p2mr")["descs"])
        old = w.getnewaddress("", "p2mr")
        self.restart_node_0(f"-wallet={name}")
        return node.get_wallet_rpc(name), old

    @staticmethod
    def wallet_dir(node, name):
        return (node.wallets_path if node.wallets_path.exists() else node.chain_path) / name

    def state_file(self, node, name):
        return self.wallet_dir(node, name) / "wallet.dat.shrincs"

    def fund(self, address, amount=0.01):
        return self.miner.sendtoaddress(address, amount)

    def coin(self, wallet, address=None, exclude=()):
        for u in wallet.listunspent():
            if (u["txid"], u["vout"]) not in exclude and address in (None, u["address"]):
                return {"txid": u["txid"], "vout": u["vout"]}
        raise AssertionError("no coin left")

    def mined(self, wallet, txid, rate=FEE_RATE):
        """The mined transaction `txid` of `wallet`, its fee and its vsize. Its fee is at least `rate`
        times its actual vsize."""
        wtx = wallet.gettransaction(txid)
        assert_greater_than_or_equal(wtx["confirmations"], 1)
        raw = self.nodes[0].getrawtransaction(txid, 2, wtx["blockhash"])
        fee = round(-wtx["fee"] * COIN)
        assert_greater_than_or_equal(fee, rate * raw["vsize"])
        return tx_from_hex(raw["hex"]), fee, raw["vsize"]

    def pay_one(self, wallet, dest, expected_leaf, expected_sig_size, label):
        """A payment of one coin to one P2MR output, mined: through `expected_leaf`, with a fee of
        the fee rate times the vsize, the estimate equal to the actual size within 1 vB."""
        address = wallet.getnewaddress("", "p2mr")
        self.fund(address)
        self.mine()
        self.sync_all()
        res = wallet.sendall([dest], fee_rate=FEE_RATE)
        self.sync_mempools()
        self.mine()
        self.sync_all()
        tx, fee, vsize = self.mined(wallet, res["txid"])
        ((leaf, control, sig),) = spends(tx)
        assert_equal((leaf, control, len(sig)), (expected_leaf, DEPTH_1 if leaf == "schnorr" else DEPTH_2, expected_sig_size))
        assert_equal((len(tx.vin), len(tx.vout)), (1, 1))
        estimate = fee // FEE_RATE
        assert 0 <= estimate - vsize <= 1, (estimate, vsize)
        self.log.info(f"  {label}: {vsize} vB, weight {tx.get_weight()} WU, signature {len(sig)} bytes, fee {fee} sat (estimate {estimate} vB)")
        self.vsizes[label] = vsize
        self.weights[label] = tx.get_weight()
        return tx, vsize

    # Tests

    def test_one_leaf_each(self):
        self.log.info("A payment of one coin to one P2MR output through each leaf of a three-leaf tree")
        dest = self.receiver.getnewaddress("", "p2mr")
        schnorr, _ = self.wallet(self.nodes[2], "leaf_schnorr")
        slhdsa, _ = self.wallet(self.nodes[1], "leaf_slhdsa")
        stateless, _ = self.wallet(self.nodes[0], "leaf_shrincs_stateless")
        stateful, _ = self.wallet(self.nodes[0], "leaf_shrincs_stateful", stateful=True)
        self.pay_one(schnorr, dest, "schnorr", SCHNORR, "schnorr")
        self.pay_one(slhdsa, dest, "slhdsa", SLHDSA, "slhdsa")
        self.pay_one(stateless, dest, "shrincs", STATELESS, "shrincs_stateless")
        tx, _ = self.pay_one(stateful, dest, "shrincs", wallet_signature_size(0), "shrincs_stateful_first_key")
        assert_equal(wallet_one_time_index(spends(tx)[0][2]), 0)
        # The sizes that doc/pq/spec.md states, in weight units and in virtual bytes.
        assert_equal(self.weights, {"schnorr": 513, "slhdsa": 8339, "shrincs_stateless": 6276, "shrincs_stateful_first_key": 1047})
        assert_equal(self.vsizes, {"schnorr": 129, "slhdsa": 2085, "shrincs_stateless": 1569, "shrincs_stateful_first_key": 262})

    def test_sendtoaddress(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        for stateful in (False, True):
            self.log.info(f"sendtoaddress with change from a {'stateful' if stateful else 'default (stateless)'} wallet: mined, estimate within 1 vB")
            w, _ = self.wallet(self.nodes[0], f"sendto_{'stateful' if stateful else 'stateless'}", stateful=stateful)
            self.fund(w.getnewaddress("", "p2mr"), 0.02)
            self.mine()
            txid = w.sendtoaddress(dest, 0.005, fee_rate=FEE_RATE)
            self.mine()
            tx, fee, vsize = self.mined(w, txid)
            ((leaf, control, sig),) = spends(tx)
            assert_equal((leaf, control, len(sig)), ("shrincs", DEPTH_2, wallet_signature_size(0) if stateful else STATELESS))
            assert 0 <= fee // FEE_RATE - vsize <= 1, (fee, vsize)
            # The change is at a three-leaf address of the wallet too.
            change = [o for o in w.gettransaction(txid, False, True)["decoded"]["vout"] if o["scriptPubKey"]["address"] != dest]
            assert_equal(w.getaddressinfo(change[0]["scriptPubKey"]["address"])["ischange"], True)

            self.log.info("send that signs and sends in one call, from the same wallet: sized like sendtoaddress, within 1 vB")
            txid = w.send({dest: 0.005}, fee_rate=FEE_RATE)["txid"]
            self.mine()
            tx, fee, vsize = self.mined(w, txid)
            ((leaf, control, sig),) = spends(tx)
            # The coin may be at another key of the wallet (the change above): a stateful signature of
            # whatever one-time key that key gives next.
            assert_equal((leaf, control), ("shrincs", DEPTH_2))
            assert (len(sig) < STATELESS) if stateful else (len(sig) == STATELESS), len(sig)
            assert 0 <= fee // FEE_RATE - vsize <= 1, (fee, vsize)
            if not stateful:
                continue

            for options in ({"psbt": True}, {"add_to_wallet": False}):
                self.log.info(f"send with {options} signs in the same call: sized for the stateful signature it holds, within 1 vB")
                res = w.send({dest: 0.005}, fee_rate=FEE_RATE, options=options)
                self.signed.append(res["hex"])
                vsize = self.nodes[0].decoderawtransaction(res["hex"])["vsize"]
                fee = round(w.decodepsbt(res["psbt"])["fee"] * COIN)
                ((leaf, control, sig),) = spends(tx_from_hex(res["hex"]))
                assert len(sig) < STATELESS, len(sig)
                assert 0 <= fee // FEE_RATE - vsize <= 1, (fee, vsize)

    def test_incomplete_send_with_inputs_of_other_types(self):
        self.log.info("An incomplete send of a wallet with a SHRINCS state is returned when its own signed inputs are of other types than P2MR, also with only non-witness inputs")
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        # A wallet with a seed of its own (legacy, P2SH-SegWit and SegWit coins) that opts in with
        # its first SHRINCS keys.
        node.createwallet("incomplete_types")
        w = node.get_wallet_rpc("incomplete_types")
        w.createwalletdescriptor("p2mr", shrincs_stateful=True)
        assert_equal(w.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        own = {t: w.getnewaddress("", t) for t in ("legacy", "p2sh-segwit", "bech32", "p2mr")}
        external_address = self.miner.getnewaddress("", "legacy")
        external_desc = self.miner.getaddressinfo(external_address)["desc"]
        # One transaction pays all of them, so that the wallet knows the external coin, which the
        # signature of its P2MR input commits to.
        txid = self.miner.sendmany("", {**{a: 0.01 for a in own.values()}, external_address: 0.01})
        self.mine()
        vout = {o["scriptPubKey"]["address"]: o["n"] for o in self.miner.gettransaction(txid, True, True)["decoded"]["vout"] if "address" in o["scriptPubKey"]}
        external = {"txid": txid, "vout": vout[external_address]}
        for types in (("legacy",), ("p2sh-segwit",), ("bech32",), ("legacy", "p2mr")):
            inputs = [{"txid": txid, "vout": vout[own[t]]} for t in types] + [external]
            res = w.send({dest: 0.005}, fee_rate=FEE_RATE, inputs=inputs, add_inputs=False, solving_data={"descriptors": [external_desc]})
            assert not res["complete"]
            finalized = [i for i in node.decodepsbt(res["psbt"])["inputs"] if "final_scriptSig" in i or "final_scriptwitness" in i]
            assert_equal(len(finalized), len(types))
            if "p2mr" in types:
                witness = [i["final_scriptwitness"] for i in finalized if "final_scriptwitness" in i]
                assert_equal(len(witness), 1)
                assert max(len(e) // 2 for e in witness[0]) < STATELESS, [len(e) // 2 for e in witness[0]]
        assert_equal(w.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})

    def test_switch_between_funding_and_signing(self):
        self.log.info("A stateful wallet that turns stateless-only between funding and signing refuses the transaction: sendtoaddress, send, bumpfee, sendall, and send with an input that another wallet signs")
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        names = ("switch_sendto", "switch_send", "switch_bump", "switch_sendall", "switch_send_external")
        for name in names[:-1]:
            w, _ = self.wallet(node, name, stateful=True)
            self.fund(w.getnewaddress("", "p2mr"), 0.02)
        # An input of the miner's wallet, which the stateful wallet cannot sign: its send result
        # stays incomplete, with its own input signed. One transaction pays both, so that the
        # stateful wallet knows the external coin, which the signature of its P2MR input commits to.
        w, _ = self.wallet(node, names[-1], stateful=True)
        external_address = self.miner.getnewaddress("", "bech32")
        external_txid = self.miner.sendmany("", {w.getnewaddress("", "p2mr"): 0.02, external_address: 0.01})
        external_desc = self.miner.getaddressinfo(external_address)["desc"]
        self.mine()
        external_vout = [o["n"] for o in self.miner.gettransaction(external_txid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == external_address][0]
        bump_txid = node.get_wallet_rpc("switch_bump").sendtoaddress(dest, 0.005, fee_rate=FEE_RATE)
        # Without the switch, the same incomplete send is returned, its own input signed with a
        # one-time key: the check of each signed input against its sized weight refuses nothing here.
        res = node.get_wallet_rpc(names[-1]).send({dest: 0.025}, fee_rate=FEE_RATE, inputs=[{"txid": external_txid, "vout": external_vout}],
                                                  add_inputs=True, solving_data={"descriptors": [external_desc]})
        assert not res["complete"]
        signed = [i["final_scriptwitness"] for i in node.decodepsbt(res["psbt"])["inputs"] if "final_scriptwitness" in i]
        assert_equal(len(signed), 1)
        assert max(len(e) // 2 for e in signed[0]) < STATELESS, [len(e) // 2 for e in signed[0]]
        self.stop_node(0)
        node.assert_start_raises_init_error(["-nowallet", "-testshrincsswitch=0"], "Error: Unknown -testshrincsswitch value '0'")
        self.start_node(0, self.extra_args[0] + ["-wallet=miner", "-wallet=receiver", *[f"-wallet={name}" for name in names], "-testshrincsswitch=1"])
        self.receiver = node.get_wallet_rpc("receiver")
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        calls = {
            "switch_sendto": lambda w: w.sendtoaddress(dest, 0.005, fee_rate=FEE_RATE),
            "switch_send": lambda w: w.send({dest: 0.005}, fee_rate=FEE_RATE, lock_unspents=True),
            "switch_bump": lambda w: w.bumpfee(bump_txid, fee_rate=2 * FEE_RATE),
            "switch_sendall": lambda w: w.sendall([dest], fee_rate=FEE_RATE, lock_unspents=True),
            "switch_send_external": lambda w: w.send({dest: 0.025}, fee_rate=FEE_RATE, inputs=[{"txid": external_txid, "vout": external_vout}],
                                                     add_inputs=True, solving_data={"descriptors": [external_desc]}),
        }
        for name in names:
            w = node.get_wallet_rpc(name)
            assert_equal(w.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
            mempool = node.getrawmempool()
            transactions = w.listtransactions()
            assert_raises_rpc_error(None, SIGNED_TOO_LARGE, calls[name], w)
            # Nothing was sent or added to the wallet, and no coin stays locked (send and sendall
            # lock the coins they spend with lock_unspents).
            assert_equal(node.getrawmempool(), mempool)
            assert_equal(w.listtransactions(), transactions)
            assert_equal(w.listlockunspent(), [])
            assert_equal(w.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": "-testshrincsswitch"})
        self.restart_node_0()

    def test_two_and_three_leaf_coins(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        for stateful in (False, True):
            self.log.info(f"One transaction spends a two-leaf and a three-leaf coin with -p2mrspend=shrincs ({'stateful' if stateful else 'stateless'}): each through its own leaf")
            name = f"mixed_{'stateful' if stateful else 'stateless'}"
            # The wallet had two-leaf addresses before it got three-leaf ones.
            if stateful:
                # It made its own two-leaf pair while pqshrincs was off, and opts in with the call
                # that makes its three-leaf pair. An import of the two-leaf pair's private keys would
                # mark it as a possible copy, which refuses the opt-in.
                w, old = self.two_leaf_wallet_of_its_own(name)
                assert all("shrincs(" in d for d in w.createwalletdescriptor("p2mr", shrincs_stateful=True)["descs"])
                assert_equal(w.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
            else:
                w, _ = self.wallet(self.nodes[0], name, three_leaf=False)
                old = w.getnewaddress("", "p2mr")
                self.wallet(self.nodes[0], name, create=False)
            new = w.getnewaddress("", "p2mr")
            self.fund(old, 0.01)
            self.fund(new, 0.01)
            self.mine()
            txid = w.sendtoaddress(dest, 0.015, fee_rate=FEE_RATE)
            self.mine()
            tx, fee, vsize = self.mined(w, txid)
            by_address = {}
            for n, txin in enumerate(tx.vin):
                prev = w.gettransaction(f"{txin.prevout.hash:064x}", False, True)["decoded"]["vout"][txin.prevout.n]
                by_address[prev["scriptPubKey"]["address"]] = spends(tx)[n]
            assert_equal(set(by_address), {old, new})
            assert_equal(by_address[old][:2], ("slhdsa", 33))
            assert_equal(len(by_address[old][2]), SLHDSA)
            assert_equal(by_address[new][:2], ("shrincs", DEPTH_2))
            assert_equal(len(by_address[new][2]), wallet_signature_size(0) if stateful else STATELESS)
            self.log.info(f"  {vsize} vB, fee {fee} sat")

    def test_state_not_trusted(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        node = self.nodes[0]
        for case in ("missing", "older", "held_by_another_wallet"):
            self.log.info(f"A stateful wallet whose state file is {case.replace('_', ' ')} signs statelessly; the fee covers the signature")
            name = f"untrusted_{case}"
            w, master = self.wallet(node, name, stateful=True)
            address = w.getnewaddress("", "p2mr")
            for _ in range(2):
                self.fund(address)
            self.mine()
            spent = set()
            if case == "missing":
                node.unloadwallet(name)
                self.state_file(node, name).unlink()
                node.loadwallet(name)
            elif case == "older":
                node.unloadwallet(name)
                old = self.state_file(node, name).read_bytes()
                node.loadwallet(name)
                first = self.coin(w)
                spent.add((first["txid"], first["vout"]))
                w.sendall([dest], fee_rate=FEE_RATE, inputs=[first])
                self.mine()
                node.unloadwallet(name)
                self.state_file(node, name).write_bytes(old)
                node.loadwallet(name)
            else:
                self.wallet(node, name + "_other", stateful=True, master=master)
            res = w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(w, exclude=spent)])
            self.mine()
            tx, fee, vsize = self.mined(w, res["txid"])
            ((leaf, _, sig),) = spends(tx)
            assert_equal((leaf, len(sig)), ("shrincs", STATELESS))

    def test_bumpfee_and_resigning(self):
        self.log.info("bumpfee of a stateful spend signs a new message with the next one-time key")
        dest = self.receiver.getnewaddress("", "p2mr")
        w, _ = self.wallet(self.nodes[0], "bump", stateful=True)
        address = w.getnewaddress("", "p2mr")
        self.fund(address, 0.02)
        self.mine()
        txids = [w.sendtoaddress(dest, 0.005, fee_rate=FEE_RATE)]
        for rate in (2 * FEE_RATE, 3 * FEE_RATE):
            txids.append(w.bumpfee(txids[-1], fee_rate=rate)["txid"])
        indexes = []
        for txid, rate in zip(txids, (FEE_RATE, 2 * FEE_RATE, 3 * FEE_RATE)):
            wtx = w.gettransaction(txid)
            tx = tx_from_hex(wtx["hex"])
            ((leaf, _, sig),) = spends(tx)
            assert_equal(leaf, "shrincs")
            indexes.append(wallet_one_time_index(sig))
            assert_greater_than_or_equal(round(-wtx["fee"] * COIN), rate * self.nodes[0].decoderawtransaction(wtx["hex"])["vsize"])
            self.signed.append(wtx["hex"])
        assert_equal(indexes, [0, 1, 2])
        self.mine()
        self.mined(w, txids[-1], rate=3 * FEE_RATE)

        self.log.info("The same message signed again gives the same signature and uses no one-time key")
        self.fund(address, 0.02)
        self.mine()
        # The coin at the key of the three signatures above, not the change of the last one.
        coin = self.coin(w, address)
        funded = w.fundrawtransaction(self.nodes[0].createrawtransaction([coin], [{dest: 0.005}]), {"add_inputs": False, "fee_rate": FEE_RATE})
        state_before = self.state_file(self.nodes[0], "bump").read_bytes()
        first = w.signrawtransactionwithwallet(funded["hex"])
        state_after_first = self.state_file(self.nodes[0], "bump").read_bytes()
        assert state_after_first != state_before
        second = w.signrawtransactionwithwallet(funded["hex"])
        assert_equal(first["hex"], second["hex"])
        # Nothing was written for the second signature.
        assert_equal(self.state_file(self.nodes[0], "bump").read_bytes(), state_after_first)
        assert_equal(wallet_one_time_index(spends(tx_from_hex(first["hex"]))[0][2]), 3)
        psbt = w.walletcreatefundedpsbt([coin], [{dest: 0.005}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})["psbt"]
        processed = [w.walletprocesspsbt(psbt)["hex"] for _ in range(2)]
        assert_equal(processed[0], processed[1])
        # Another message (another change output, other fee): the next one-time key.
        assert_equal(wallet_one_time_index(spends(tx_from_hex(processed[0]))[0][2]), 4)
        self.signed += [first["hex"], processed[0]]

        self.log.info("After a reload the same message is signed with the next one-time key: another signature, no key twice")
        w.unloadwallet()
        self.nodes[0].loadwallet("bump")
        again = w.signrawtransactionwithwallet(funded["hex"])
        assert again["complete"]
        assert again["hex"] != first["hex"]
        assert_equal(wallet_one_time_index(spends(tx_from_hex(again["hex"]))[0][2]), 5)
        self.signed.append(again["hex"])
        self.nodes[0].sendrawtransaction(processed[0])
        self.mine()

    def test_watch_only_psbt(self):
        self.log.info("A watch-only wallet funds a PSBT from three-leaf coins; the signing wallet completes it through the SHRINCS leaf")
        dest = self.receiver.getnewaddress("", "p2mr")
        signer, _ = self.wallet(self.nodes[0], "psbt_signer", stateful=True)
        export = self.nodes[0].datadir_path / "psbt_watch.dat"
        signer.exportwatchonlywallet(str(export))
        self.nodes[0].restorewallet("psbt_watch", str(export))
        watch = self.nodes[0].get_wallet_rpc("psbt_watch")
        assert_equal(watch.getwalletinfo()["private_keys_enabled"], False)
        self.fund(signer.getnewaddress("", "p2mr"), 0.02)
        self.mine()
        funded = watch.walletcreatefundedpsbt([], [{dest: 0.005}], 0, {"fee_rate": FEE_RATE})
        completed = signer.walletprocesspsbt(funded["psbt"])
        assert completed["complete"]
        txid = self.nodes[0].sendrawtransaction(completed["hex"])
        self.mine()
        tx, fee, vsize = self.mined(signer, txid)
        ((leaf, control, sig),) = spends(tx)
        assert_equal((leaf, control, len(sig), wallet_one_time_index(sig)), ("shrincs", DEPTH_2, wallet_signature_size(0), 0))
        self.log.info(f"  {vsize} vB, fee {fee} sat: sized for the stateless signature, signed with a one-time key")

    def test_crash_in_stateless_switch(self):
        self.log.info("Killed between the two writes of a switch to stateless-only, the old state file put back alone: stateless-only, no one-time key signs twice")
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        w, master = self.wallet(node, "switch", stateful=True)
        address = w.getnewaddress("", "p2mr")
        for _ in range(4):
            self.fund(address)
        self.mine()
        self.sync_all()
        w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(w)])
        self.mine()
        self.sync_all()
        # A copy of the wallet directory on node 1, which signs with the next one-time key.
        self.restart_node(1, [a.replace("slhdsa", "shrincs") for a in self.extra_args[1]])
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        node.unloadwallet("switch")
        old_state = self.state_file(node, "switch").read_bytes()
        source = self.wallet_dir(node, "switch")
        target = self.wallet_dir(self.nodes[1], "switch_copy")
        target.mkdir()
        for f in source.iterdir():
            (target / f.name).write_bytes(f.read_bytes())
        node.loadwallet("switch")
        self.nodes[1].loadwallet("switch_copy")
        copy = self.nodes[1].get_wallet_rpc("switch_copy")
        coin = self.coin(copy)
        # To an address of no wallet of node 0, which would send it to the mempool again at its start.
        outside = self.nodes[2].get_wallet_rpc("leaf_schnorr").getnewaddress("", "p2mr")
        raw = copy.fundrawtransaction(self.nodes[1].createrawtransaction([coin], [{outside: 0.005}]), {"add_inputs": False, "fee_rate": FEE_RATE})["hex"]
        copied = copy.signrawtransactionwithwallet(raw)["hex"]
        assert_equal(wallet_one_time_index(spends(tx_from_hex(copied))[0][2]), 1)
        self.signed.append(copied)

        # The wallet sees the copy's signature and turns stateless-only: the process stops between
        # the two writes of that switch.
        self.restart_node(0, self.extra_args[0] + ["-wallet=miner", "-wallet=receiver", "-wallet=switch", "-testshrincscrash=stateless_switch:1"])
        try:
            node.sendrawtransaction(copied)
        except Exception:  # noqa: BLE001 (the node may stop while it answers)
            pass
        node.wait_until_stopped()
        with open(node.debug_log_path, encoding="utf-8") as log:
            assert "Simulating a crash at the SHRINCS signing point stateless_switch." in log.read()
        # The state file of before the switch, put back alone.
        self.state_file(node, "switch").write_bytes(old_state)
        # Node 0 alone: the copy's transaction does not reach it again.
        self.start_node(0, self.extra_args[0] + ["-wallet=miner", "-wallet=receiver", "-wallet=switch"])
        w = node.get_wallet_rpc("switch")
        assert_equal(node.getrawmempool(), [])
        signed = w.signrawtransactionwithwallet(w.fundrawtransaction(node.createrawtransaction([self.coin(w, exclude={(coin["txid"], coin["vout"])})], [{dest: 0.005}]), {"add_inputs": False, "fee_rate": FEE_RATE})["hex"])["hex"]
        self.signed.append(signed)
        assert_equal(len(spends(tx_from_hex(signed))[0][2]), STATELESS)
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        self.sync_blocks()

    def test_wallet_made_keys(self):
        self.log.info("A wallet that made its own three-leaf descriptors (no import) receives, and spends through each leaf, the estimate within 1 vB")
        node = self.nodes[0]
        self.restart_node_0()
        dest = self.receiver.getnewaddress("", "p2mr")
        node.createwallet("own")
        own = node.get_wallet_rpc("own")
        assert all("shrincs(" in d for d in own.createwalletdescriptor("p2mr")["descs"])
        assert_equal(own.getwalletinfo()["shrincs_signing"]["mode"], "stateless-only")
        for leaf, sig_size in (("schnorr", SCHNORR), ("slhdsa", SLHDSA), ("shrincs", STATELESS)):
            self.restart_node_0(f"-p2mrspend={leaf}", "-wallet=own")
            self.pay_one(node.get_wallet_rpc("own"), dest, leaf, sig_size, f"own_{leaf}")
        assert_equal({k: v for k, v in self.vsizes.items() if k.startswith("own_")}, {"own_schnorr": 129, "own_slhdsa": 2085, "own_shrincs": 1569})

        self.log.info("A second fresh wallet opts in with shrincs_stateful; migratetop2mr moves its old coins into it and uses no one-time key")
        self.restart_node_0()
        node.createwallet("own_stateful")
        w = node.get_wallet_rpc("own_stateful")
        assert all("shrincs(" in d for d in w.createwalletdescriptor("p2mr", shrincs_stateful=True)["descs"])
        assert_equal(w.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        for _ in range(2):
            self.fund(w.getnewaddress("", "bech32"))
        self.mine()
        self.sync_all()
        state = self.state_file(node, "own_stateful").read_bytes()
        result = w.migratetop2mr({"dry_run": False, "fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["complete"]), ([2], True))
        self.mine()
        self.sync_all()
        assert_equal(self.state_file(node, "own_stateful").read_bytes(), state)
        (migrated,) = w.listunspent()
        assert_equal(migrated["address"], result["transactions"][0]["address"])

        self.log.info("It spends statefully, with the first one-time key of the key, the estimate within 1 vB")
        kept_address = w.getnewaddress("", "p2mr")
        self.fund(kept_address)
        self.mine()
        txid = w.sendall([dest], inputs=[{"txid": migrated["txid"], "vout": migrated["vout"]}], fee_rate=FEE_RATE)["txid"]
        self.mine()
        self.sync_all()
        tx, fee, vsize = self.mined(w, txid)
        ((leaf, control, sig),) = spends(tx)
        assert_equal((leaf, control, len(sig), wallet_one_time_index(sig)), ("shrincs", DEPTH_2, wallet_signature_size(0), 0))
        assert 0 <= fee // FEE_RATE - vsize <= 1, (fee, vsize)
        self.log.info(f"  {vsize} vB, signature {len(sig)} bytes, fee {fee} sat")

        self.log.info("Its backup restored on node 1 signs statelessly, and pays at least the fee rate times the actual size")
        backup = os.path.join(self.options.tmpdir, "own_stateful.bak")
        w.backupwallet(backup)
        self.restart_node(1, [a.replace("slhdsa", "shrincs") for a in self.extra_args[1]])
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.nodes[1].restorewallet("own_restored", backup)
        restored = self.nodes[1].get_wallet_rpc("own_restored")
        assert_equal(restored.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": "the wallet was restored from a backup"})
        kept = self.coin(restored, kept_address)
        txid = restored.sendall([dest], inputs=[kept], fee_rate=FEE_RATE)["txid"]
        self.sync_mempools()
        self.mine()
        self.sync_all()
        tx, fee, vsize = self.mined(restored, txid)
        ((leaf, control, sig),) = spends(tx)
        assert_equal((leaf, control, len(sig)), ("shrincs", DEPTH_2, STATELESS))
        assert 0 <= fee // FEE_RATE - vsize <= 1, (fee, vsize)
        self.log.info(f"  {vsize} vB, signature {len(sig)} bytes, fee {fee} sat")

    def check_no_reuse(self):
        self.log.info("Every SHRINCS signature of every block, mempool and signed transaction here: no one-time key signed two messages")
        seen = {}
        stateful = stateless = 0
        txs = []
        node = self.nodes[0]
        for height in range(1, node.getblockcount() + 1):
            block = node.getblock(node.getblockhash(height), 2)
            txs += [tx_from_hex(t["hex"]) for t in block["tx"]]
        for n in self.nodes:
            txs += [tx_from_hex(n.getrawtransaction(txid)) for txid in n.getrawmempool()]
        txs += [tx_from_hex(h) for h in self.signed]
        for tx in txs:
            for n, wit in enumerate(tx.wit.vtxinwit):
                stack = wit.scriptWitness.stack
                if len(stack) != 3 or not stack[1] or stack[1][-1] != OP_CHECKSHRINCS:
                    continue
                sig = stack[0]
                index = wallet_one_time_index(sig)
                if index is None:
                    # A stateless signature, nothing else.
                    assert len(sig) in (STATELESS, STATELESS + 1), len(sig)
                    stateless += 1
                    continue
                stateful += 1
                body = bytes(sig[:wallet_signature_size(index)])
                assert_equal(seen.setdefault((shrincs_pubkey(tx, n), index), body), body)
        self.log.info(f"  {stateful} stateful and {stateless} stateless signatures, {len(seen)} one-time keys")
        assert stateful > 0 and stateless > 0

    def test_other_party_leaf_with_checkshrincs(self):
        self.log.info("walletprocesspsbt with another party's input already final through a leaf of its own with OP_CHECKSHRINCS: complete, one one-time key, none on a retry")
        node = self.nodes[0]
        w, _ = self.wallet(node, "other_party_leaf", stateful=True)
        self.fund(w.getnewaddress("", "p2mr"), 1)
        self.mine()
        coin = self.coin(w)
        # The other party's coin is a two-leaf tree; its leaf is valid under the rule (an empty
        # signature pushes false) but is not the wallet's template. Only its witness_utxo is read.
        leaf = CScript([OP_0, random.randbytes(48), OP_CHECKSHRINCS, OP_DROP, OP_1])
        tree = p2mr_construct([("custom", leaf), ("other", CScript([random.randbytes(32), OP_CHECKSIG]))])
        psbt = PSBT.from_base64(node.createpsbt([coin, {"txid": random.randbytes(32).hex(), "vout": 0}], [{self.receiver.getnewaddress("", "p2mr"): 1.999}]))
        psbt.i[1].map[PSBT_IN_WITNESS_UTXO] = CTxOut(1 * COIN, tree.scriptPubKey).serialize()
        psbt.i[1].map[PSBT_IN_FINAL_SCRIPTWITNESS] = ser_compact_size(2) + ser_string(bytes(leaf)) + ser_string(p2mr_control_block(tree.leaves["custom"]))
        state_file = self.state_file(node, "other_party_leaf")
        state_before = state_file.read_bytes() if state_file.exists() else None
        first = w.walletprocesspsbt(psbt.to_base64())
        assert_equal(first["complete"], True)
        own = tx_from_hex(first["hex"]).wit.vtxinwit[0].scriptWitness.stack
        assert_equal((LEAF_KIND[own[1][-1]], wallet_one_time_index(own[0])), ("shrincs", 0))
        state_after = state_file.read_bytes()
        assert state_after != state_before
        # The same PSBT again: the same signature, no second one-time key.
        assert_equal(w.walletprocesspsbt(psbt.to_base64()), first)
        assert_equal(state_file.read_bytes(), state_after)

    def test_psbtbumpfee_external_shrincs_input(self, phase_b=False):
        """In Phase B of pqsunset (node 0 restarted with it, alone: the other nodes do not have it),
        the payer's own coin is P2MR too, as every coin that moves then."""
        self.log.info(f"psbtbumpfee sizes another party's SHRINCS input for a stateless signature{' (Phase B of pqsunset)' if phase_b else ''}: the bump signed again statelessly pays its fee rate")
        node = self.nodes[0]
        bump_rate = 6 * FEE_RATE
        suffix = "_phase_b" if phase_b else ""
        if phase_b:
            payer, _ = self.wallet(node, "bump_payer" + suffix)
        else:
            node.createwallet("bump_payer")
            payer = node.get_wallet_rpc("bump_payer")
        owner, master = self.wallet(node, "bump_owner" + suffix, stateful=True)
        self.fund(payer.getnewaddress("", "p2mr" if phase_b else "bech32m"), 0.01)
        owner_address = owner.getnewaddress("", "p2mr")
        self.fund(owner_address, 0.02)
        self.mine()
        coin = self.coin(owner, owner_address)
        if phase_b:
            # Phase B from block 1: only P2MR coins move, and a coinbase pays a P2MR address.
            self.restart_node(0, self.extra_args[0] + ["-vbparams=pqsunset:-1:9223372036854775807", "-pqsunsetphasea=0", "-pqsunsetphaseb=0",
                                                      "-wallet=receiver", "-wallet=bump_payer" + suffix, "-wallet=bump_owner" + suffix])
            assert_equal(node.getdeploymentinfo()["deployments"]["pqsunset"]["active"], True)
            self.receiver = node.get_wallet_rpc("receiver")
            payer = node.get_wallet_rpc("bump_payer" + suffix)
            owner = node.get_wallet_rpc("bump_owner" + suffix)
            mine_to = self.receiver.getnewaddress("", "p2mr")
            self.mine = lambda: self.generatetoaddress(node, 1, mine_to, sync_fun=self.no_op)[0]
        outpoint = (int(coin["txid"], 16), coin["vout"])

        def external_signature(hex_tx):
            tx = tx_from_hex(hex_tx)
            (n,) = [n for n, txin in enumerate(tx.vin) if (txin.prevout.hash, txin.prevout.n) == outpoint]
            return tx.wit.vtxinwit[n].scriptWitness.stack[0]

        # The original: the owner's input, given the weight of a stateless spend, signed statefully.
        funded = payer.walletcreatefundedpsbt([dict(coin, weight=6064)], [{self.receiver.getnewaddress("", "p2mr"): 0.025}], 0, {"add_inputs": True, "fee_rate": FEE_RATE, "replaceable": True})
        final = node.finalizepsbt(payer.walletprocesspsbt(owner.walletprocesspsbt(funded["psbt"])["psbt"])["psbt"])
        assert final["complete"]
        assert_equal(wallet_one_time_index(external_signature(final["hex"])), 0)
        original = node.sendrawtransaction(final["hex"])

        # The bump, signed by a copy of the owner's keys that signs statelessly.
        node.unloadwallet("bump_owner" + suffix)
        copy, _ = self.wallet(node, "bump_owner_copy" + suffix, master=master)
        bump = payer.psbtbumpfee(original, {"fee_rate": bump_rate})
        final = node.finalizepsbt(payer.walletprocesspsbt(copy.walletprocesspsbt(bump["psbt"])["psbt"])["psbt"])
        assert final["complete"]
        assert_equal(len(external_signature(final["hex"])), STATELESS)
        vsize = node.decoderawtransaction(final["hex"])["vsize"]
        self.log.info(f"  bump: {vsize} vB signed, fee {round(bump['fee'] * COIN)} sat for {bump_rate} sat/vB")
        assert_greater_than_or_equal(round(bump["fee"] * COIN), bump_rate * vsize)
        node.sendrawtransaction(final["hex"])
        self.mine()

    def run_test(self):
        self.vsizes = {}
        self.weights = {}
        self.signed = []
        node = self.nodes[0]
        node.createwallet("miner")
        self.generatetoaddress(node, 110, self.miner.getnewaddress())
        node.createwallet("receiver")
        self.receiver = node.get_wallet_rpc("receiver")
        self.receiver.createwalletdescriptor("p2mr")

        self.test_one_leaf_each()
        self.test_sendtoaddress()
        self.test_two_and_three_leaf_coins()
        self.test_state_not_trusted()
        self.test_bumpfee_and_resigning()
        self.test_incomplete_send_with_inputs_of_other_types()
        self.test_switch_between_funding_and_signing()
        self.test_watch_only_psbt()
        self.test_crash_in_stateless_switch()
        self.test_wallet_made_keys()
        self.check_no_reuse()
        self.test_other_party_leaf_with_checkshrincs()
        self.test_psbtbumpfee_external_shrincs_input()
        # Last: node 0 stays in Phase B of pqsunset and apart from the other nodes.
        self.test_psbtbumpfee_external_shrincs_input(phase_b=True)


if __name__ == '__main__':
    WalletSHRINCSSpendTest(__file__).main()
