#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test a wallet that signs through a SHRINCS leaf (-p2mrspend=shrincs), and whether it ever
uses a one-time key twice.

A SHRINCS key has 256 one-time keys. Two signatures of one one-time key for two different
messages let anyone forge a third. The wallet keeps the next one-time key of each key in a state
file beside its database, writes it before it signs, and signs with the stateless path (5,777
bytes) when it cannot trust that file.

Every call that can return a signature goes through a reuse oracle. The oracle reads the
SHRINCS signatures out of what the call returned (or, for calls that return a transaction id,
out of the transaction) and records, for each key and one-time key, the signatures it has seen.
Stateful signing is deterministic: the same one-time key and message give the same signature.
Two different signatures of one one-time key are therefore a reuse.

The pqshrincs deployment is active on regtest by default; one part of the test switches it off
on one node with -vbparams. The test keys are made here.

If the environment variable PQCOMPARE_RESULTS names a file, the numbers of the mined wallet
transactions are written to it.

With --crashruns=N, each point of -testshrincscrash is hit N times (default 2).
"""

import http.client
import json
import os
import random
import shutil
import sqlite3
import stat
import struct
import threading
import time

from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    sha256,
    tx_from_hex,
)
from test_framework.psbt import (
    PSBT,
    PSBT_IN_NON_WITNESS_UTXO,
    PSBT_IN_WITNESS_UTXO,
)
from test_framework.script import OP_CHECKSHRINCS
from test_framework.shrincs import (
    derive_from_bip32_child,
    wallet_one_time_index,
    wallet_signature_size,
)
from test_framework.address import address_to_scriptpubkey
from test_framework.authproxy import JSONRPCException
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
PSBT_VARIANTS = 260
INVENTED_INPUTS = 40
RESULTS_SAFE_NAME = "results.json"  # phase 1's file; never written here
# Calls that can return a signature, and where it is in what they return.
SIGNING_CALLS = {
    "sendtoaddress": "txid", "sendmany": "txid", "bumpfee": "txid",
    "send": "result", "sendall": "result",
    "signrawtransactionwithwallet": "hex", "walletprocesspsbt": "psbt",
}
SHRINCS_INACTIVE = "pqshrincs is not active for the next block"
CRASH_POINTS = ["before_write", "before_rename", "before_database", "before_sign", "before_release"]


def shrincs_signatures(tx):
    """(input, public key, signature, one-time key or None) of every input that spends through a SHRINCS leaf."""
    found = []
    for n, wit in enumerate(tx.wit.vtxinwit):
        stack = wit.scriptWitness.stack
        if len(stack) != 3 or len(stack[1]) != 50 or stack[1][0] != 48 or stack[1][-1] != OP_CHECKSHRINCS:
            continue
        found.append((n, stack[1][1:49], stack[0], wallet_one_time_index(stack[0])))
    return found


def read_compact_size(data, pos):
    """A CompactSize at pos: (value, position after it)."""
    first = data[pos]
    if first < 253:
        return first, pos + 1
    size = {253: 2, 254: 4, 255: 8}[first]
    return int.from_bytes(data[pos + 1:pos + 1 + size], "little"), pos + 1 + size


def read_state(path):
    """The wallet's SHRINCS state file, read as src/wallet/shrincsstate.cpp writes it."""
    with open(path, "rb") as f:
        data = f.read()
    body, checksum = data[:-32], data[-32:]
    assert_equal(sha256(body), checksum)
    magic, version = struct.unpack_from("<IB", body, 0)
    assert_equal(magic, 0x53524853)
    assert version in (1, 2)
    pos = 5
    instance_id = body[pos:pos + 32]
    pos += 32
    generation = None
    if version == 2:
        (generation,) = struct.unpack_from("<Q", body, pos)
        pos += 8
    mode = body[pos]
    pos += 1
    reason_len, pos = read_compact_size(body, pos)
    reason = body[pos:pos + reason_len].decode()
    pos += reason_len
    count, pos = read_compact_size(body, pos)
    nexts = {}
    for _ in range(count):
        pubkey = body[pos:pos + 48]
        (nxt,) = struct.unpack_from("<Q", body, pos + 48)
        nexts[pubkey.hex()] = nxt
        pos += 56
    assert_equal(pos, len(body))
    return {"instance_id": instance_id.hex(), "generation": generation, "mode": ["stateful", "stateless-only"][mode], "reason": reason, "next": nexts}


class ReuseOracle:
    """Every SHRINCS signature that left a wallet, by key and one-time key."""

    def __init__(self, log):
        self.log = log
        self.seen = {}  # (pubkey hex, one-time key) -> {signature without hash type: where from}
        self.stateless = 0
        self.reuses = []

    def observe_tx(self, tx, source):
        for _, pubkey, sig, index in shrincs_signatures(tx):
            self.observe(pubkey, sig, index, source)

    def observe(self, pubkey, sig, index, source):
        if index is None:
            # Not a stateful signature that can be decoded: then a stateless one, nothing else.
            assert len(sig) in (STATELESS, STATELESS + 1), f"{source}: a SHRINCS signature of {len(sig)} bytes"
            self.stateless += 1
            return
        body = bytes(sig[:wallet_signature_size(index)])
        sigs = self.seen.setdefault((pubkey.hex(), index), {})
        if body not in sigs and sigs:
            self.reuses.append({"pubkey": pubkey.hex(), "index": index, "sources": list(sigs.values()) + [source]})
            self.log.info(f"REUSE: one-time key {index} of {pubkey.hex()[:16]} signed two messages ({list(sigs.values())} and {source})")
        sigs.setdefault(body, source)

    def indexes(self, pubkey):
        return sorted(i for (pk, i) in self.seen if pk == pubkey.hex())


class OracledWallet:
    """A wallet RPC whose calls that can return a signature report it to the oracle."""

    def __init__(self, rpc, oracle, name):
        self._rpc = rpc
        self._oracle = oracle
        self.name = name

    def __getattr__(self, method):
        call = getattr(self._rpc, method)
        if method not in SIGNING_CALLS:
            return call

        def observed(*args, **kwargs):
            res = call(*args, **kwargs)
            self.report(method, res)
            return res
        return observed

    def report(self, method, res):
        where = SIGNING_CALLS[method]
        source = f"{self.name}.{method}"
        if where == "txid" or (where == "result" and isinstance(res, dict) and "txid" in res and "hex" not in res):
            txid = res if isinstance(res, str) else res["txid"]
            self._oracle.observe_tx(tx_from_hex(self._rpc.gettransaction(txid)["hex"]), source)
        if isinstance(res, dict) and "hex" in res:
            self._oracle.observe_tx(tx_from_hex(res["hex"]), source)
        if isinstance(res, dict) and "psbt" in res:
            decoded = self._rpc.decodepsbt(res["psbt"])
            for n, inp in enumerate(decoded["inputs"]):
                if "final_scriptwitness" in inp:
                    stack = [bytes.fromhex(item) for item in inp["final_scriptwitness"]]
                    if len(stack) == 3 and len(stack[1]) == 50 and stack[1][-1] == OP_CHECKSHRINCS:
                        self._oracle.observe(stack[1][1:49], stack[0], wallet_one_time_index(stack[0]), source)
                for prop in inp.get("proprietary", []):
                    # bitcoin-pq field "SHRINCS signature": the key is 0xfc, the identifier with its
                    # length, the subtype, then the public key and the leaf hash.
                    if prop["identifier"] == b"bitcoin-pq".hex() and prop["subtype"] == SHRINCS_SIG_SUBTYPE:
                        key = bytes.fromhex(prop["key"])
                        assert_equal(key[:13], bytes([0xfc, 10]) + b"bitcoin-pq" + bytes([SHRINCS_SIG_SUBTYPE]))
                        pubkey = key[13:13 + 48]
                        sig = bytes.fromhex(prop["value"])
                        self._oracle.observe(pubkey, sig, wallet_one_time_index(sig), source)


SHRINCS_SIG_SUBTYPE = 4


class Signer:
    """A wallet with the descriptors mr({pk(...), shrincs(...)}) of a master key made by the test."""

    def __init__(self, test, node, name, stateful=True, master=None, create=True, keypool=KEYPOOL):
        self.test = test
        self.node = node
        self.name = name
        self.master = master or ExtendedPrivateKey.from_seed(random.randbytes(32))
        fp = self.master._fingerprint().hex()
        account = self.master.derive_path("360h/1h/0h")
        self.descriptors = [descsum_create(
            f"mr({{pk([{fp}/360h/1h/0h]{account.to_string()}/{internal}/*),"
            f"shrincs({self.master.to_string()}/360h/1h/3h/{internal}h/*h)}})") for internal in (0, 1)]
        if create:
            node.createwallet(name, blank=True)
            request = [{"desc": d, "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, keypool - 1]}
                       for internal, d in enumerate(self.descriptors)]
            if stateful:
                for r in request:
                    r["shrincs_stateful"] = True
            res = node.get_wallet_rpc(name).importdescriptors(request)
            assert all(r["success"] for r in res), res
        self.w = OracledWallet(node.get_wallet_rpc(name), test.oracle, name)

    def rebind(self, node):
        self.node = node
        self.w = OracledWallet(node.get_wallet_rpc(self.name), self.test.oracle, self.name)

    @staticmethod
    def dir_of(node, name):
        return (node.wallets_path if node.wallets_path.exists() else node.chain_path) / name

    def wallet_dir(self, node=None):
        return Signer.dir_of(node or self.node, self.name)

    def state_file(self, node=None):
        return self.wallet_dir(node) / "wallet.dat.shrincs"

    def state(self, node=None):
        return read_state(self.state_file(node))

    def pubkey(self, internal, index):
        """The SHRINCS public key of an address, derived again here."""
        child = self.master.derive_path(f"360h/1h/3h/{internal}h/{index}h")
        return derive_from_bip32_child(child.key.get_bytes())[1]


class WalletPQCompareSHRINCSTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--crashruns", type=int, default=2, help="Runs per point of -testshrincscrash (default: 2)")
        parser.add_argument("--keypool1000", action="store_true", help="Measure the import of a SHRINCS descriptor with a keypool of 1000")
        parser.add_argument("--only", default="", help="Run only these test methods (comma-separated names without test_)")

    def set_test_params(self):
        self.num_nodes = 2
        self.base_args = ["-p2mrspend=shrincs", f"-keypool={KEYPOOL}", "-unsafesqlitesync=0"]
        self.extra_args = [self.base_args, self.base_args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # Helpers

    def fund(self, address, amount=0.01):
        txid = self.miner.sendtoaddress(address, amount)
        return txid

    @property
    def miner(self):
        return self.nodes[0].get_wallet_rpc("miner")

    @property
    def receiver(self):
        return self.nodes[0].get_wallet_rpc("receiver")

    def fund_many(self, address, count, amount=0.01):
        """`count` outputs to one address in one transaction of the miner wallet."""
        spk = address_to_scriptpubkey(address)
        coin = max(self.miner.listunspent(), key=lambda u: u["amount"])
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
        value = int(amount * COIN)
        tx.vout = [CTxOut(value, spk) for _ in range(count)]
        change = int(coin["amount"] * COIN) - count * value - 100_000
        tx.vout.append(CTxOut(change, address_to_scriptpubkey(self.miner.getrawchangeaddress())))
        signed = self.miner.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"]
        txid = self.nodes[0].sendrawtransaction(signed["hex"])
        return [(txid, n) for n in range(count)]

    def mine(self):
        return self.generate(self.nodes[0], 1)[0]

    def measure(self, row, label, wallet, txid, rate=FEE_RATE, **extra):
        """The mined transaction txid of wallet, as the node reports it. Asserts it is mined and
        pays at least `rate` per vB of its actual size."""
        node = self.nodes[0]
        wtx = wallet.gettransaction(txid)
        assert_greater_than_or_equal(wtx["confirmations"], 1)
        raw = node.getrawtransaction(txid, 2, wtx["blockhash"])
        tx = tx_from_hex(raw["hex"])
        fee = round(-wtx["fee"] * COIN)
        size, weight, vsize = raw["size"], raw["weight"], raw["vsize"]
        assert_greater_than_or_equal(fee, rate * vsize)
        sigs = shrincs_signatures(tx)
        assert sigs, "no input spends through a SHRINCS leaf"
        estimate = fee // rate
        row_data = {
            "name": label, "row": row, "signer": "wallet", "integrated": True, "txid": txid,
            "block_height": node.getblock(wtx["blockhash"])["height"],
            "size": size, "stripped_size": len(tx.serialize_without_witness()), "weight": weight, "vsize": vsize,
            "witness_items": [len(item) for item in tx.wit.vtxinwit[sigs[0][0]].scriptWitness.stack],
            "inputs": len(tx.vin), "outputs": len(tx.vout),
            "path": ["stateless" if index is None else "stateful" for _, _, _, index in sigs],
            "one_time_keys": [index for _, _, _, index in sigs],
            "signature_sizes": [len(sig) for _, _, sig, _ in sigs],
            "fee_sat": fee, "fee_rate": rate,
            "estimate_vsize": estimate, "estimate_error_vb": estimate - vsize,
        }
        if rate == FEE_RATE:
            row_data["fee_sat_at_10_sat_vb"] = fee
        row_data.update(extra)
        self.rows.append(row_data)
        self.log.info(f"  {row} {label}: {weight} WU, {vsize} vB, signatures {row_data['signature_sizes']} at one-time keys {row_data['one_time_keys']}, "
                      f"estimate {estimate} vB (error {estimate - vsize:+d})")
        return row_data

    def utxo_of(self, wallet, txid, vout):
        return {"txid": txid, "vout": vout}

    # Rows

    def test_w1_payment(self):
        self.log.info("W1: sendall of one P2MR coin to a P2MR address of another wallet, through the SHRINCS leaf")
        s = Signer(self, self.nodes[0], "w1")
        address = s.w.getnewaddress("", "p2mr")
        self.fund(address)
        self.mine()
        res = s.w.sendall([self.receiver.getnewaddress("", "p2mr")], fee_rate=FEE_RATE)
        self.mine()
        row = self.measure("W1", "payment", s.w, res["txid"])
        # The measurement of the signer of phase 1, signature 1 of a key.
        assert_equal((row["weight"], row["vsize"], row["witness_items"], row["fee_sat"]), (1015, 254, [548, 50, 33], 2540))
        assert_equal(row["estimate_error_vb"], 0)
        # The address and its key are the ones the derivation gives.
        assert_equal(s.state()["next"], {s.pubkey(0, 0).hex(): 1})
        assert_equal(s.state()["mode"], "stateful")

    def test_w2_repeat(self):
        self.log.info("W2: ten payments from ten addresses, against ten payments from one address")
        dest = self.receiver.getnewaddress("", "p2mr")
        apart = Signer(self, self.nodes[0], "w2_apart", create=True)
        coins_apart = []
        for _ in range(10):
            address = apart.w.getnewaddress("", "p2mr")
            coins_apart.append((self.fund(address), address))
        same = Signer(self, self.nodes[0], "w2_same")
        address = same.w.getnewaddress("", "p2mr")
        coins_same = self.fund_many(address, 10)
        self.mine()
        for n in range(10):
            txid, addr = coins_apart[n]
            vout = next(o["n"] for o in self.miner.gettransaction(txid, False, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == addr)
            res = apart.w.sendall([dest], fee_rate=FEE_RATE, inputs=[{"txid": txid, "vout": vout}])
            self.mine()
            row = self.measure("W2", f"apart_{n + 1}", apart.w, res["txid"], payment=n + 1)
            assert_equal((row["vsize"], row["one_time_keys"], row["estimate_error_vb"]), (254, [0], 0))
        for n in range(10):
            txid, vout = coins_same[n]
            res = same.w.sendall([dest], fee_rate=FEE_RATE, inputs=[{"txid": txid, "vout": vout}])
            self.mine()
            row = self.measure("W2", f"same_{n + 1}", same.w, res["txid"], payment=n + 1)
            assert_equal((row["one_time_keys"], row["signature_sizes"], row["estimate_error_vb"]), ([n], [wallet_signature_size(n)], 0))
        assert_equal([r["vsize"] for r in self.rows if r["name"] in ("same_2", "same_5", "same_10")], [258, 270, 290])
        assert_equal(same.state()["next"], {same.pubkey(0, 0).hex(): 10})

        self.log.info("W2: two coins of one key in one transaction use two one-time keys in a row, and the fee covers both")
        pair = Signer(self, self.nodes[0], "w2_pair")
        address = pair.w.getnewaddress("", "p2mr")
        self.fund_many(address, 2, amount=0.01)
        self.mine()
        txid = pair.w.sendtoaddress(dest, 0.015, fee_rate=FEE_RATE)
        self.mine()
        row = self.measure("W2", "two_coins_one_key", pair.w, txid)
        assert_equal((row["inputs"], sorted(row["one_time_keys"])), (2, [0, 1]))
        assert_greater_than_or_equal(row["estimate_error_vb"], 0)

    def test_w10_estimate(self):
        self.log.info("W10: the fee of a funded transaction that is signed later, against the mined one")
        s = Signer(self, self.nodes[0], "w10")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 2)
        self.mine()
        dest = self.receiver.getnewaddress("", "p2mr")
        # walletcreatefundedpsbt, then walletprocesspsbt.
        funded = s.w.walletcreatefundedpsbt([], [{dest: 0.005}], 0, {"fee_rate": FEE_RATE})
        processed = s.w.walletprocesspsbt(funded["psbt"])
        assert processed["complete"]
        txid = self.nodes[0].sendrawtransaction(processed["hex"])
        self.mine()
        row = self.measure("W10", "walletcreatefundedpsbt", s.w, txid)
        assert_greater_than_or_equal(row["estimate_error_vb"], 0)
        # fundrawtransaction, then signrawtransactionwithwallet.
        raw = self.nodes[0].createrawtransaction([], [{dest: 0.005}])
        funded = s.w.fundrawtransaction(raw, {"fee_rate": FEE_RATE})
        signed = s.w.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"]
        txid = self.nodes[0].sendrawtransaction(signed["hex"])
        self.mine()
        row = self.measure("W10", "fundrawtransaction", s.w, txid)
        assert_greater_than_or_equal(row["estimate_error_vb"], 0)

    def test_w7_bumpfee(self):
        self.log.info("W7: bumpfee twice; the same input is signed in three transactions")
        s = Signer(self, self.nodes[0], "w7")
        address = s.w.getnewaddress("", "p2mr")
        coins = self.fund_many(address, 2, amount=0.01)
        self.mine()
        dest = self.receiver.getnewaddress("", "p2mr")
        # The second coin waits for the payment after the bumps.
        s.w.lockunspent(False, [{"txid": coins[1][0], "vout": coins[1][1]}])
        txids = [s.w.sendtoaddress(dest, 0.002, fee_rate=FEE_RATE)]
        rates = [FEE_RATE]
        for rate in (20, 30):
            txids.append(s.w.bumpfee(txids[-1], fee_rate=rate)["txid"])
            rates.append(rate)
        for txid, rate in zip(txids, rates):
            wtx = s.w.gettransaction(txid)
            raw = tx_from_hex(wtx["hex"])
            vsize = self.nodes[0].decoderawtransaction(wtx["hex"])["vsize"]
            assert_greater_than_or_equal(round(-wtx["fee"] * COIN), rate * vsize)
            assert_equal([index for *_, index in shrincs_signatures(raw)], [len(rates[:rates.index(rate)])])
        self.mine()
        row = self.measure("W7", "bumped_twice", s.w, txids[-1], rate=30, keys_consumed=3)
        assert_equal(row["one_time_keys"], [2])
        # The next payment from the same key uses the next one-time key.
        s.w.lockunspent(True, [{"txid": coins[1][0], "vout": coins[1][1]}])
        res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[{"txid": coins[1][0], "vout": coins[1][1]}])
        self.mine()
        row = self.measure("W7", "next_payment_after_bumps", s.w, res["txid"])
        assert_equal((row["one_time_keys"], row["vsize"]), ([3], 266))

    def test_deployment_off(self):
        self.log.info("Without pqshrincs active for the next block: no SHRINCS address, change address, import or signature")
        node = self.nodes[1]
        # A wallet made while the deployment is active, with a coin at a SHRINCS tree.
        s = Signer(self, node, "off")
        address = s.w.getnewaddress("", "p2mr")
        self.miner.sendtoaddress(address, 0.01)
        self.mine()
        self.sync_blocks()
        dest = self.receiver.getnewaddress("", "p2mr")
        off_args = self.base_args + [SHRINCS_OFF]
        self.restart_node(1, off_args + ["-wallet=off"])
        self.connect_nodes(0, 1)
        s.rebind(node)
        # Until then opcode 0x81 is OP_SUCCESS129: anyone could spend through the SHRINCS leaf of an
        # address handed out now.
        assert_raises_rpc_error(-12, SHRINCS_INACTIVE, s.w.getnewaddress, "", "p2mr")
        assert_raises_rpc_error(-12, SHRINCS_INACTIVE, s.w.getrawchangeaddress, "p2mr")
        node.createwallet("off_import", blank=True)
        res = node.get_wallet_rpc("off_import").importdescriptors([{"desc": s.descriptors[0], "timestamp": "now", "range": [0, 3], "shrincs_stateful": True}])
        assert_equal(res[0]["success"], False)
        assert SHRINCS_INACTIVE in res[0]["error"]["message"], res
        assert_equal(node.get_wallet_rpc("off_import").listdescriptors()["descriptors"], [])
        # No signature through the SHRINCS leaf.
        assert_raises_rpc_error(-6, "Missing solving data for estimating transaction size", s.w.sendtoaddress, dest, 0.001)
        assert_equal(s.state(node)["next"], {})

        self.log.info("Without pqshrincs active: through the Schnorr leaf, a payment that needs change is refused; one without change is made")
        self.restart_node(1, [a for a in off_args if a != "-p2mrspend=shrincs"] + ["-wallet=off"])
        self.connect_nodes(0, 1)
        s.rebind(node)
        assert_raises_rpc_error(-6, SHRINCS_INACTIVE, s.w.sendtoaddress, dest, 0.001)
        txid = s.w.sendall([dest], fee_rate=FEE_RATE)["txid"]
        tx = tx_from_hex(s.w.gettransaction(txid)["hex"])
        assert_equal([len(item) for item in tx.wit.vtxinwit[0].scriptWitness.stack[:2]], [64, 34])
        assert_equal(s.state(node)["next"], {})
        self.sync_mempools()
        self.mine()
        self.restart_node(1, self.base_args)
        self.connect_nodes(0, 1)

    @staticmethod
    def shrincs_records(wallet_dir):
        """The three SHRINCS records of the database of a wallet that is not loaded: raw values, None if absent."""
        con = sqlite3.connect(f"file:{wallet_dir / 'wallet.dat'}?mode=ro", uri=True)
        try:
            rows = dict(con.execute("SELECT key, value FROM main").fetchall())
        finally:
            con.close()
        return {name: rows.get(bytes([len(name)]) + name.encode()) for name in ("shrincsinstance", "shrincsgeneration", "shrincsstatelessonly")}

    @staticmethod
    def shrincs_record_keys(wallet_dir):
        """The keys of the records of the database of a wallet that is not loaded whose type starts with "shrincs"."""
        con = sqlite3.connect(f"file:{wallet_dir / 'wallet.dat'}?mode=ro", uri=True)
        try:
            keys = [row[0] for row in con.execute("SELECT key FROM main").fetchall()]
        finally:
            con.close()
        return [key for key in keys if key[1:1 + len(b"shrincs")] == b"shrincs"]

    def test_deployment_off_and_on(self):
        self.log.info("A stateful wallet loaded while pqshrincs is off keeps its state: active, off, active")
        node = self.nodes[1]
        s = Signer(self, node, "offon")
        address = s.w.getnewaddress("", "p2mr")
        for _ in range(2):
            self.miner.sendtoaddress(address, 0.01)
        self.mine()
        self.sync_blocks()
        dest = self.receiver.getnewaddress("", "p2mr")
        coins = [u for u in s.w.listunspent() if u["address"] == address]
        assert_equal(len(coins), 2)
        pubkey = s.pubkey(0, 0).hex()

        def pay(coin):
            res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[{"txid": coin["txid"], "vout": coin["vout"]}])
            return shrincs_signatures(tx_from_hex(s.w.gettransaction(res["txid"])["hex"]))[0][3]
        assert_equal(pay(coins[0]), 0)
        self.sync_mempools()
        self.mine()
        self.sync_blocks()
        self.stop_node(1)
        state_bytes = s.state_file(node).read_bytes()
        records = self.shrincs_records(s.wallet_dir(node))
        assert records["shrincsinstance"] is not None
        assert_equal(struct.unpack("<Q", records["shrincsgeneration"])[0], read_state(s.state_file(node))["generation"])
        assert_equal(records["shrincsstatelessonly"], None)

        # Off: the wallet loads (getwalletinfo shows no SHRINCS mode where pqshrincs is not
        # active), and writes nothing.
        self.start_node(1, self.base_args + [SHRINCS_OFF, "-wallet=offon"])
        self.connect_nodes(0, 1)
        s.rebind(node)
        assert "shrincs_signing" not in s.w.getwalletinfo()
        self.stop_node(1)
        assert_equal(s.state_file(node).read_bytes(), state_bytes)
        assert_equal(self.shrincs_records(s.wallet_dir(node)), records)

        # Active again: the next one-time key, neither the one used before nor a later one.
        self.start_node(1, self.base_args + ["-wallet=offon"])
        self.connect_nodes(0, 1)
        s.rebind(node)
        assert_equal(s.w.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        assert_equal(pay(coins[1]), 1)
        assert_equal(s.state(node)["next"], {pubkey: 2})
        assert_equal(s.state(node)["mode"], "stateful")
        self.sync_mempools()
        self.mine()

        self.log.info("A state file put back alone and loaded while pqshrincs is off: reconciled at that load, stateless-only")
        r = Signer(self, node, "offroll")
        address = r.w.getnewaddress("", "p2mr")
        self.miner.sendtoaddress(address, 0.01)
        self.mine()
        self.sync_blocks()
        old = r.state_file(node).read_bytes()
        r.w.sendall([dest], fee_rate=FEE_RATE)
        self.sync_mempools()
        self.mine()
        self.sync_blocks()
        self.stop_node(1)
        r.state_file(node).write_bytes(old)
        self.start_node(1, self.base_args + [SHRINCS_OFF, "-wallet=offroll"])
        self.stop_node(1)
        assert_equal(read_state(r.state_file(node))["mode"], "stateless-only")
        self.start_node(1, self.base_args)
        self.connect_nodes(0, 1)

        self.log.info("A wallet without SHRINCS records, with pqshrincs off: no state file, no SHRINCS log line")
        self.restart_node(1, self.base_args + [SHRINCS_OFF])
        self.connect_nodes(0, 1)
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["SHRINCS"]):
            node.createwallet("plain_off")
            node.unloadwallet("plain_off")
            node.loadwallet("plain_off")
        assert not (Signer.dir_of(node, "plain_off") / "wallet.dat.shrincs").exists()

        self.log.info("With pqshrincs off: a stray wallet.dat.shrincs (a file, then a FIFO) beside a wallet without SHRINCS records is not opened, and no record is written")
        plain_dir = Signer.dir_of(node, "plain_off")
        node.unloadwallet("plain_off")
        stray = plain_dir / "wallet.dat.shrincs"
        stray_bytes = random.randbytes(192)
        stray.write_bytes(stray_bytes)
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["SHRINCS"]):
            node.loadwallet("plain_off")
            node.unloadwallet("plain_off")
        assert_equal(stray.read_bytes(), stray_bytes)
        assert_equal(self.shrincs_record_keys(plain_dir), [])
        stray.unlink()
        os.mkfifo(stray)
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["SHRINCS"]):
            node.loadwallet("plain_off")
            backup = os.path.join(self.options.tmpdir, "plain_off.bak")
            node.get_wallet_rpc("plain_off").backupwallet(backup)
            node.unloadwallet("plain_off")
        assert stat.S_ISFIFO(os.lstat(stray).st_mode)
        assert_equal(self.shrincs_record_keys(plain_dir), [])

        self.log.info("With pqshrincs off: restorewallet of a backup without SHRINCS records into a directory with a wallet.dat.shrincs leaves that file as it was")
        restored_dir = Signer.dir_of(node, "restored_off")
        restored_dir.mkdir()
        (restored_dir / "wallet.dat.shrincs").write_bytes(stray_bytes)
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["SHRINCS"]):
            node.restorewallet("restored_off", backup)
            node.unloadwallet("restored_off")
        assert_equal((restored_dir / "wallet.dat.shrincs").read_bytes(), stray_bytes)
        assert_equal(self.shrincs_record_keys(restored_dir), [])
        self.restart_node(1, self.base_args)
        self.connect_nodes(0, 1)

    def test_migrate_destination(self):
        self.log.info("migratetop2mr does not move coins to a {Schnorr, SHRINCS} tree, and uses no one-time key")
        s = Signer(self, self.nodes[0], "migrate")
        legacy = descsum_create(f"wpkh({s.master.to_string()}/84h/1h/0h/0/*)")
        res = s.w.importdescriptors([{"desc": legacy, "timestamp": "now", "range": [0, 3]}])
        assert all(r["success"] for r in res), res
        self.miner.sendtoaddress(self.nodes[0].deriveaddresses(legacy, [0, 0])[0], 0.01)
        self.mine()
        for dry_run in (True, False):
            # The spendability proof signs through the Schnorr and SLH-DSA leaves only, never with
            # a SHRINCS key, and stops at the missing SLH-DSA leaf before any transaction.
            assert_raises_rpc_error(-4, "through the SLH-DSA leaf", s.w.migratetop2mr, dry_run=dry_run, fee_rate=FEE_RATE)
        assert_equal(s.state()["next"], {})

    def signraw(self, s, coin, dest):
        raw = s.node.createrawtransaction([coin], [{dest: 0.005}])
        funded = s.w.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": FEE_RATE})
        return s.w.signrawtransactionwithwallet(funded["hex"])["hex"]

    def test_state_file_rolled_back_alone(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        for variant in ("loadwallet", "restart"):
            self.log.info(f"The state file alone put back to an older copy, wallet.dat current ({variant}): stateless-only, no reuse")
            name = f"alone_{variant}"
            s = Signer(self, self.nodes[0], name)
            address = s.w.getnewaddress("", "p2mr")
            self.fund_many(address, 6)
            self.mine()
            self.nodes[0].unloadwallet(name)
            old = s.state_file().read_bytes()
            self.nodes[0].loadwallet(name)
            spent = set()
            for _ in range(2):
                coin = self.coin(s.w, exclude=spent)
                spent.add((coin["txid"], coin["vout"]))
                s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[coin])
                self.mine()
            if variant == "restart":
                self.stop_node(0)
                s.state_file().write_bytes(old)
                self.start0_after_stop([name])
                s.rebind(self.nodes[0])
            else:
                self.nodes[0].unloadwallet(name)
                s.state_file().write_bytes(old)
                self.nodes[0].loadwallet(name)
            # The wallet's own transactions show one-time keys 0 and 1, which the old file would
            # give out again.
            assert_equal(s.state()["mode"], "stateless-only")
            reuses_before = len(self.oracle.reuses)
            res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w, exclude=spent)])
            self.mine()
            row = self.measure("fix", f"state_file_alone_{variant}", s.w, res["txid"])
            assert_equal((row["path"], len(self.oracle.reuses)), (["stateless"], reuses_before))

    def test_state_file_alone_signature_outside_wallet(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        for variant in ("signraw", "psbt", "removeprunedfunds"):
            self.log.info(f"The state file alone put back after a signature that is not among the wallet's transactions ({variant}): stateless-only, no reuse")
            name = f"outside_{variant}"
            if variant == "removeprunedfunds":
                self.restart0([], extra=["-deprecatedrpc=removeprunedfunds"])
            s = Signer(self, self.nodes[0], name)
            self.fund_many(s.w.getnewaddress("", "p2mr"), 6)
            self.mine()
            self.nodes[0].unloadwallet(name)
            old = s.state_file().read_bytes()
            self.nodes[0].loadwallet(name)
            x = self.coin(s.w)
            if variant == "signraw":
                kept = self.signraw(s, x, dest)
            elif variant == "psbt":
                psbt = s.w.walletcreatefundedpsbt([x], [{dest: 0.005}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})["psbt"]
                kept = s.w.walletprocesspsbt(psbt)["hex"]
            else:
                txid = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[x])["txid"]
                self.mine()
                s.w.removeprunedfunds(txid)
            assert_equal(s.state()["next"], {s.pubkey(0, 0).hex(): 1})
            self.nodes[0].unloadwallet(name)
            s.state_file().write_bytes(old)
            self.nodes[0].loadwallet(name)
            assert_equal(s.state()["mode"], "stateless-only")
            reuses_before = len(self.oracle.reuses)
            res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w, exclude={(x["txid"], x["vout"])})])
            if variant != "removeprunedfunds":
                self.nodes[0].sendrawtransaction(kept)
            self.mine()
            row = self.measure("fix2", f"state_file_alone_{variant}", s.w, res["txid"])
            assert_equal((row["path"], len(self.oracle.reuses)), (["stateless"], reuses_before))
        self.restart0([])

    def test_state_file_alone_after_stateless_switch(self):
        self.log.info("The state file put back across a switch to stateless-only that no signature followed: stateless-only, no reuse")
        dest = self.receiver.getnewaddress("", "p2mr")
        w = Signer(self, self.nodes[0], "switch_w")
        self.fund_many(w.w.getnewaddress("", "p2mr"), 3)
        self.mine()
        w.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(w.w)])
        self.mine()
        self.nodes[0].unloadwallet("switch_w")
        before_switch = w.state_file().read_bytes()
        db_before_switch = (w.wallet_dir() / "wallet.dat").read_bytes()
        self.nodes[0].loadwallet("switch_w")
        # Another device, stateful on node 1, whose descriptor this wallet imports without the flag.
        y = Signer(self, self.nodes[1], "switch_y")
        y_address = y.w.getnewaddress("", "p2mr")
        self.fund_many(y_address, 3)
        self.mine()
        self.sync_blocks()
        assert w.w.importdescriptors([{"desc": y.descriptors[0], "timestamp": 0, "range": [0, 3]}])[0]["success"]
        assert_equal(w.state()["mode"], "stateless-only")
        switched = w.state_file().read_bytes()
        # A stop between the stateless write and the database record leaves the file ahead of
        # the database: the stateless file loads stateless.
        self.nodes[0].unloadwallet("switch_w")
        current_db = (w.wallet_dir() / "wallet.dat").read_bytes()
        (w.wallet_dir() / "wallet.dat").write_bytes(db_before_switch)
        self.nodes[0].loadwallet("switch_w")
        assert_equal(w.state()["mode"], "stateless-only")
        self.nodes[0].unloadwallet("switch_w")
        (w.wallet_dir() / "wallet.dat").write_bytes(current_db)
        w.state_file().write_bytes(switched)
        # The file of before the switch put back alone.
        w.state_file().write_bytes(before_switch)
        self.nodes[0].loadwallet("switch_w")
        assert_equal(w.state()["mode"], "stateless-only")
        reuses_before = len(self.oracle.reuses)
        coins = [u for u in w.w.listunspent() if u["address"] == y_address]
        signed = [self.signraw(w, {"txid": coins[0]["txid"], "vout": coins[0]["vout"]}, dest),
                  self.signraw(y, {"txid": coins[1]["txid"], "vout": coins[1]["vout"]}, dest)]
        assert_equal([[index for *_, index in shrincs_signatures(tx_from_hex(h))] for h in signed], [[None], [0]])
        assert_equal(len(self.oracle.reuses), reuses_before)

    def test_database_then_state_file_rolled_back(self):
        self.log.info("wallet.dat put back alone, later the state file put back alone: stateless-only, no reuse")
        dest = self.receiver.getnewaddress("", "p2mr")
        s = Signer(self, self.nodes[0], "two_rollbacks")
        self.fund_many(s.w.getnewaddress("", "p2mr"), 6)
        self.mine()
        spent = set()

        def pay():
            coin = self.coin(s.w, exclude=spent)
            spent.add((coin["txid"], coin["vout"]))
            s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[coin])
            self.mine()
        pay()
        self.nodes[0].unloadwallet(s.name)
        db_old = (s.wallet_dir() / "wallet.dat").read_bytes()
        self.nodes[0].loadwallet(s.name)
        pay()
        self.nodes[0].unloadwallet(s.name)
        file_mid = s.state_file().read_bytes()
        self.nodes[0].loadwallet(s.name)
        coin = self.coin(s.w, exclude=spent)
        spent.add((coin["txid"], coin["vout"]))
        kept = self.signraw(s, coin, dest)
        self.nodes[0].unloadwallet(s.name)
        (s.wallet_dir() / "wallet.dat").write_bytes(db_old)
        self.nodes[0].loadwallet(s.name)
        # W3 (b): the file wins, stateful.
        assert_equal(s.state()["mode"], "stateful")
        self.nodes[0].unloadwallet(s.name)
        s.state_file().write_bytes(file_mid)
        self.nodes[0].loadwallet(s.name)
        assert_equal(s.state()["mode"], "stateless-only")
        reuses_before = len(self.oracle.reuses)
        later = self.signraw(s, self.coin(s.w, exclude=spent), dest)
        self.nodes[0].sendrawtransaction(kept)
        self.nodes[0].sendrawtransaction(later)
        self.mine()
        assert_equal([index for *_, index in shrincs_signatures(tx_from_hex(later))], [None])
        assert_equal(len(self.oracle.reuses), reuses_before)

    def test_overlap_found_when_sizing(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        for call in ("sendall", "sendtoaddress"):
            self.log.info(f"Another wallet of the node holds a key statefully that this one derives later ({call}): the fee covers the signature")
            name = f"overlap_{call}"
            s = Signer(self, self.nodes[0], name)
            self.nodes[0].createwallet(name + "_b", blank=True)
            b = Signer(self, self.nodes[0], name + "_b", master=s.master, create=False)
            fp = s.master._fingerprint().hex()
            single = descsum_create(f"mr({{pk([{fp}/360h/1h/0h]{s.master.derive_path('360h/1h/0h').to_string()}/0/20),shrincs({s.master.to_string()}/360h/1h/3h/0h/20h)}})")
            assert b.w.importdescriptors([{"desc": single, "timestamp": "now", "shrincs_stateful": True}])[0]["success"]
            assert_equal((s.state()["mode"], b.state()["mode"]), ("stateful", "stateful"))
            target = [s.w.getnewaddress("", "p2mr") for _ in range(21)][20]
            self.fund_many(target, 2)
            self.mine()
            coin = self.coin(s.w, address=target)
            if call == "sendall":
                txid = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[coin])["txid"]
            else:
                txid = s.w.sendtoaddress(dest, 0.005, fee_rate=FEE_RATE)
            self.mine()
            self.measure("fix2", f"overlap_found_when_sizing_{call}", s.w, txid)
            assert_equal((s.state()["mode"], b.state()["mode"]), ("stateless-only", "stateless-only"))

    def test_two_copies_one_node(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        self.log.info("One key imported with shrincs_stateful into two wallets of one node: both stateless-only, no reuse")
        master = ExtendedPrivateKey.from_seed(random.randbytes(32))
        a = Signer(self, self.nodes[0], "same_a", master=master)
        self.fund_many(a.w.getnewaddress("", "p2mr"), 4)
        self.mine()
        b = Signer(self, self.nodes[0], "same_b", master=master)
        b.w.rescanblockchain()
        assert_equal((a.state()["mode"], b.state()["mode"]), ("stateless-only", "stateless-only"))
        self.copies_sign_stateless(a, b, dest)

        self.log.info("A wallet directory copied to a second name and loaded beside the original: both stateless-only, no reuse")
        s = Signer(self, self.nodes[0], "dircopy")
        self.fund_many(s.w.getnewaddress("", "p2mr"), 4)
        self.mine()
        self.nodes[0].unloadwallet("dircopy")
        shutil.copytree(s.wallet_dir(), Signer.dir_of(self.nodes[0], "dircopy_copy"))
        self.nodes[0].loadwallet("dircopy")
        self.nodes[0].loadwallet("dircopy_copy")
        copy = Signer(self, self.nodes[0], "dircopy_copy", master=s.master, create=False)
        assert_equal((s.state()["mode"], copy.state()["mode"]), ("stateless-only", "stateless-only"))
        self.copies_sign_stateless(s, copy, dest)

    def sign_only(self, s, coin, dest, amount):
        """A spend of `coin` signed by s and handed out, not broadcast: its one-time keys."""
        psbt = s.w.walletcreatefundedpsbt([coin], [{dest: amount}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})["psbt"]
        res = s.w.walletprocesspsbt(psbt)
        assert res["complete"]
        return [index for *_, index in shrincs_signatures(tx_from_hex(res["hex"]))]

    def mode(self, s):
        return s.w.getwalletinfo()["shrincs_signing"]["mode"]

    def test_copies_after_a_conflict(self):
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        self.log.info("A signs (handed out, not broadcast); A and a later copy B, loaded together, stop")
        s = Signer(self, node, "conflict_a")
        self.fund_many(s.w.getnewaddress("", "p2mr"), 4)
        self.mine()
        node.unloadwallet("conflict_a")
        for name in ("conflict_c2", "conflict_c3"):
            shutil.copytree(s.wallet_dir(), Signer.dir_of(node, name))
        node.loadwallet("conflict_a")
        assert_equal(self.sign_only(s, self.coin(s.w), dest, 0.00101), [0])
        node.unloadwallet("conflict_a")
        shutil.copytree(s.wallet_dir(), Signer.dir_of(node, "conflict_b"))
        node.loadwallet("conflict_a")
        node.loadwallet("conflict_b")
        b = Signer(self, node, "conflict_b", master=s.master, create=False)
        assert_equal((self.mode(s), self.mode(b)), ("stateless-only", "stateless-only"))
        reuses_before = len(self.oracle.reuses)

        self.log.info("A and B unloaded, then a copy from before A signed (C2) loaded: stateless-only, no reuse")
        node.unloadwallet("conflict_a")
        node.unloadwallet("conflict_b")
        node.loadwallet("conflict_c2")
        c2 = Signer(self, node, "conflict_c2", master=s.master, create=False)
        assert_equal(self.sign_only(c2, self.coin(c2.w), dest, 0.00102), [None])
        assert_equal(self.mode(c2), "stateless-only")
        node.unloadwallet("conflict_c2")

        self.log.info("A loaded again (stateless-only from its own files), and another copy from before (C3) beside it: stateless-only, no reuse")
        node.loadwallet("conflict_a")
        assert_equal(self.mode(s), "stateless-only")
        node.loadwallet("conflict_c3")
        c3 = Signer(self, node, "conflict_c3", master=s.master, create=False)
        assert_equal(self.sign_only(c3, self.coin(c3.w), dest, 0.00103), [None])
        assert_equal(self.mode(c3), "stateless-only")
        assert_equal(len(self.oracle.reuses), reuses_before)

        self.log.info("A wallet unloaded and loaded again from the same directory, nothing else loaded: stateful, the next one-time key")
        r = Signer(self, node, "conflict_reload")
        self.fund_many(r.w.getnewaddress("", "p2mr"), 3)
        self.mine()
        assert_equal(self.sign_only(r, self.coin(r.w), dest, 0.00104), [0])
        node.unloadwallet("conflict_reload")
        node.loadwallet("conflict_reload")
        assert_equal(self.mode(r), "stateful")
        assert_equal(self.sign_only(r, self.coin(r.w), dest, 0.00105), [1])

        self.log.info("The same wallet's directory put back to a copy from before a signature and loaded again in this node: stateless-only, no reuse")
        snapshot = os.path.join(self.options.tmpdir, "conflict_reload.snapshot")
        node.unloadwallet("conflict_reload")
        shutil.copytree(r.wallet_dir(), snapshot)
        node.loadwallet("conflict_reload")
        assert_equal(self.sign_only(r, self.coin(r.w), dest, 0.00106), [2])
        node.unloadwallet("conflict_reload")
        self.cleanup_folder(r.wallet_dir())
        shutil.copytree(snapshot, r.wallet_dir())
        node.loadwallet("conflict_reload")
        assert_equal(self.mode(r), "stateless-only")
        assert_equal(self.sign_only(r, self.coin(r.w), dest, 0.00107), [None])

        self.log.info("A wallet moved to another directory and loaded again in this node: stateless-only")
        m = Signer(self, node, "conflict_moved")
        self.fund_many(m.w.getnewaddress("", "p2mr"), 2)
        self.mine()
        assert_equal(self.sign_only(m, self.coin(m.w), dest, 0.00108), [0])
        node.unloadwallet("conflict_moved")
        os.rename(m.wallet_dir(), Signer.dir_of(node, "conflict_moved2"))
        node.loadwallet("conflict_moved2")
        m2 = Signer(self, node, "conflict_moved2", master=m.master, create=False)
        assert_equal(self.mode(m2), "stateless-only")
        assert_equal(self.sign_only(m2, self.coin(m2.w), dest, 0.00109), [None])
        assert_equal(len(self.oracle.reuses), reuses_before)

        self.log.info("Each wallet stopped here stays stateless-only after a reload and after a restart")
        names = ["conflict_c2", "conflict_c3", "conflict_reload", "conflict_moved2"]
        node.unloadwallet("conflict_c3")
        node.loadwallet("conflict_c2")
        node.loadwallet("conflict_c3")
        stopped = [c2, c3, r, m2]
        assert_equal([self.mode(w) for w in stopped], ["stateless-only"] * 4)
        self.restart0(names)
        for w in stopped:
            w.rebind(node)
        assert_equal([self.mode(w) for w in stopped], ["stateless-only"] * 4)
        assert_equal([w.state()["mode"] for w in stopped], ["stateless-only"] * 4)
        for name in names:
            node.unloadwallet(name)

    def copies_sign_stateless(self, a, b, dest):
        reuses_before = len(self.oracle.reuses)
        x = self.coin(a.w)
        y = self.coin(b.w, exclude={(x["txid"], x["vout"])})
        signed = [self.signraw(a, x, dest), self.signraw(b, y, dest)]
        assert_equal([[index for *_, index in shrincs_signatures(tx_from_hex(h))] for h in signed], [[None], [None]])
        assert_equal(len(self.oracle.reuses), reuses_before)

    def test_opt_in_after_a_conflict(self):
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        self.log.info("Two copies loaded together stop; a later opt-in on one of them, before it is unloaded, is refused")
        s = Signer(self, node, "optin_conflict_a")
        self.fund_many(s.w.getnewaddress("", "p2mr"), 2)
        self.mine()
        node.unloadwallet("optin_conflict_a")
        shutil.copytree(s.wallet_dir(), Signer.dir_of(node, "optin_conflict_b"))
        node.loadwallet("optin_conflict_a")
        node.loadwallet("optin_conflict_b")
        b = Signer(self, node, "optin_conflict_b", master=s.master, create=False)
        assert_equal((self.mode(s), self.mode(b)), ("stateless-only", "stateless-only"))
        reason = s.w.getwalletinfo()["shrincs_signing"]["reason"]
        refusal = (f"shrincs_stateful is refused: {reason}. Another wallet may hold the same SHRINCS keys, "
                   "and two stateful copies would sign two messages with one one-time key")
        descriptors_before = s.w.listdescriptors()["descriptors"]

        # importdescriptors with shrincs_stateful, of keys new to both wallets.
        other = Signer(self, node, "optin_conflict_a", create=False)
        request = [{"desc": d, "timestamp": "now", "range": [0, 1], "shrincs_stateful": True} for d in other.descriptors]
        res = s.w.importdescriptors(request)
        assert_equal([r["success"] for r in res], [False, False])
        assert_equal([r["error"]["message"] for r in res], [refusal, refusal])
        assert_equal(s.w.listdescriptors()["descriptors"], descriptors_before)
        # createwalletdescriptor "p2mr" with shrincs_stateful, from a key the wallet makes.
        xpub = s.w.addhdkey()["xpub"]
        descriptors_before = s.w.listdescriptors()["descriptors"]
        assert_raises_rpc_error(-4, refusal, s.w.createwalletdescriptor, "p2mr", hdkey=xpub, shrincs_stateful=True)
        assert_equal(s.w.listdescriptors()["descriptors"], descriptors_before)

        assert_equal(s.w.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": reason})
        assert_equal(self.sign_only(s, self.coin(s.w), dest, 0.00101), [None])
        assert_equal(self.mode(b), "stateless-only")
        node.unloadwallet("optin_conflict_a")
        node.unloadwallet("optin_conflict_b")

    def test_signature_seen_just_before_signing(self):
        self.log.info("A copy's signature reaches this node just before this wallet signs: stateless-only, no reuse")
        dest = self.receiver.getnewaddress("", "p2mr")
        for trial in range(3):
            name = f"race_{trial}"
            s = Signer(self, self.nodes[0], name)
            self.fund_many(s.w.getnewaddress("", "p2mr"), 3)
            self.mine()
            self.sync_blocks()
            self.nodes[0].unloadwallet(name)
            shutil.copytree(s.wallet_dir(), Signer.dir_of(self.nodes[1], name + "_copy"))
            self.nodes[0].loadwallet(name)
            self.nodes[1].loadwallet(name + "_copy")
            copy = Signer(self, self.nodes[1], name + "_copy", master=s.master, create=False)
            x = self.coin(copy.w)
            other = self.signraw(copy, x, dest)
            reuses_before = len(self.oracle.reuses)
            # Unlike sendrawtransaction, submitpackage returns without waiting until the wallets have
            # been told of the transaction (it is in the mempool before BroadcastTransaction runs). No
            # queue is drained here: the wallet's own signing call must wait for it.
            assert_equal(self.nodes[0].submitpackage([other])["package_msg"], "success")
            res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w, exclude={(x["txid"], x["vout"])})])
            assert_equal(len(self.oracle.reuses), reuses_before)
            self.mine()
            self.sync_blocks()
            assert_equal(self.measure("fix", f"seen_just_before_{trial}", s.w, res["txid"])["path"], ["stateless"])

    def test_signature_seen_before_each_signing_call(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        for call in ("sendtoaddress", "sendmany", "send", "walletprocesspsbt", "signrawtransactionwithwallet", "bumpfee"):
            self.log.info(f"A copy's signature reaches this node just before {call} signs: stateless-only, no reuse")
            name = f"seen_{call}"
            s = Signer(self, self.nodes[0], name)
            self.fund_many(s.w.getnewaddress("", "p2mr"), 3)
            self.mine()
            self.sync_blocks()
            bumped = None
            if call == "bumpfee":
                # The transaction to bump, signed (one-time key 0) before the copy is taken: the
                # copy has it, and signs its own spend with one-time key 1.
                bumped = s.w.send(outputs=[{dest: 0.005}], inputs=[self.coin(s.w)], add_inputs=False, fee_rate=FEE_RATE)["txid"]
                self.sync_mempools()
            self.nodes[0].unloadwallet(name)
            shutil.copytree(s.wallet_dir(), Signer.dir_of(self.nodes[1], name + "_copy"))
            self.nodes[0].loadwallet(name)
            self.nodes[1].loadwallet(name + "_copy")
            copy = Signer(self, self.nodes[1], name + "_copy", master=s.master, create=False)
            x = self.coin(copy.w)
            other = self.signraw(copy, x, dest)
            y = self.coin(s.w, exclude={(x["txid"], x["vout"])})
            # Made before the sighting, signed after it.
            unsigned = None
            if call == "walletprocesspsbt":
                unsigned = s.w.walletcreatefundedpsbt([y], [{dest: 0.005}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})["psbt"]
            elif call == "signrawtransactionwithwallet":
                raw = s.node.createrawtransaction([y], [{dest: 0.005}])
                unsigned = s.w.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": FEE_RATE})["hex"]
            reuses_before = len(self.oracle.reuses)
            # submitpackage returns before the wallets are told; the signing call itself must wait.
            assert_equal(self.nodes[0].submitpackage([other])["package_msg"], "success")
            if call == "sendtoaddress":
                txid = s.w.sendtoaddress(dest, 0.005, fee_rate=FEE_RATE)
            elif call == "sendmany":
                txid = s.w.sendmany("", {dest: 0.005}, fee_rate=FEE_RATE)
            elif call == "send":
                txid = s.w.send(outputs=[{dest: 0.005}], inputs=[y], add_inputs=False, fee_rate=FEE_RATE)["txid"]
            elif call == "walletprocesspsbt":
                txid = self.nodes[0].sendrawtransaction(s.w.walletprocesspsbt(unsigned)["hex"])
            elif call == "signrawtransactionwithwallet":
                txid = self.nodes[0].sendrawtransaction(s.w.signrawtransactionwithwallet(unsigned)["hex"])
            else:
                txid = s.w.bumpfee(bumped, {"fee_rate": 2 * FEE_RATE})["txid"]
            assert_equal(len(self.oracle.reuses), reuses_before)
            self.mine()
            self.sync_blocks()
            rate = 2 * FEE_RATE if call == "bumpfee" else FEE_RATE
            assert_equal(set(self.measure("fix", f"seen_before_{call}", s.w, txid, rate=rate)["path"]), {"stateless"})

    def test_locked_sendall(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        for variant in ("key_advanced", "turned_stateless"):
            self.log.info(f"sendall from a locked wallet, signed later ({variant}): the fee covers the signature")
            name = f"locked_{variant}"
            s = Signer(self, self.nodes[0], name)
            self.fund_many(s.w.getnewaddress("", "p2mr"), 4)
            self.mine()
            s.w.encryptwallet("pass")
            x = self.coin(s.w)
            unsigned = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[x])
            assert_equal(unsigned["complete"], False)
            s.w.walletpassphrase("pass", 60)
            if variant == "key_advanced":
                s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w, exclude={(x["txid"], x["vout"])})])
            else:
                other = ExtendedPrivateKey.from_seed(random.randbytes(32))
                desc = descsum_create(f"mr({{pk({other.derive_path('360h/1h/0h').to_string()}/0/*),shrincs({other.to_string()}/360h/1h/3h/0h/*h)}})")
                assert s.w.importdescriptors([{"desc": desc, "timestamp": "now", "range": [0, 1]}])[0]["success"]
                assert_equal(s.state()["mode"], "stateless-only")
            signed = s.w.walletprocesspsbt(unsigned["psbt"])
            txid = self.nodes[0].sendrawtransaction(signed["hex"])
            self.mine()
            self.measure("fix", f"locked_sendall_{variant}", s.w, txid)
            s.w.walletlock()

    def test_keys_per_call(self):
        self.log.info("One-time keys used by sendtoaddress and sendall: one per input, none for a candidate that is dropped")
        s = Signer(self, self.nodes[0], "calls")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 3)
        self.mine()
        dest = self.receiver.getnewaddress("", "p2mr")
        counts = []

        def used():
            return sum(s.state()["next"].values())

        def aps_lines():
            with open(self.nodes[0].debug_log_path, encoding="utf-8") as log:
                return log.read().count("[calls] Fee non-grouped = ")

        for call, amount in (("sendtoaddress", 0.001), ("sendtoaddress", 0.015), ("sendall", None)):
            before, aps_before = used(), aps_lines()
            if call == "sendtoaddress":
                txid = s.w.sendtoaddress(dest, amount, fee_rate=FEE_RATE)
            else:
                txid = s.w.sendall([dest], fee_rate=FEE_RATE)["txid"]
            self.mine()
            row = self.measure("calls", f"{call}_{len(counts) + 1}", s.w, txid)
            inputs = len(row["one_time_keys"])
            counts.append({"call": call, "inputs": inputs, "one_time_keys_used": used() - before, "second_candidate_built": aps_lines() > aps_before})
            assert_equal(used() - before, inputs)
        # sendtoaddress built the second (avoid-partial-spends) candidate each time, unsigned.
        assert counts[0]["second_candidate_built"], counts
        self.extra["keys_per_call"] = counts
        self.log.info(f"  {counts}")

    def restart0(self, names, extra=()):
        """Restart node 0 with the wallets `names` (and the miner and receiver), and connect it to node 1."""
        self.restart_node(0, self.base_args + [f"-wallet={n}" for n in ["miner", "receiver", *names]] + list(extra))
        self.connect_nodes(0, 1)

    def start0_after_stop(self, names, extra=()):
        self.start_node(0, self.base_args + [f"-wallet={n}" for n in ["miner", "receiver", *names]] + list(extra))
        self.connect_nodes(0, 1)
        # A killed node has not written the index of its latest blocks; it gets them back from node 1.
        self.sync_blocks()

    def coin(self, wallet, exclude=(), address=None):
        """A confirmed coin of wallet that is not in `exclude` (and is at `address`, if given)."""
        for u in wallet.listunspent():
            if (u["txid"], u["vout"]) not in exclude and address in (None, u["address"]):
                return {"txid": u["txid"], "vout": u["vout"]}
        raise AssertionError("no coin left")

    def test_w6_concurrent(self):
        self.log.info("W6: 8 calls at the same time, each signing a transaction that spends a coin of the same key")
        s = Signer(self, self.nodes[0], "w6")
        address = s.w.getnewaddress("", "p2mr")
        coins = self.fund_many(address, 8)
        self.mine()
        dest = self.receiver.getnewaddress("", "p2mr")
        results = [None] * len(coins)
        errors = []

        def pay(n):
            try:
                rpc = self.nodes[0].create_new_rpc_connection() / "wallet/w6"
                results[n] = rpc.sendall([dest], fee_rate=FEE_RATE, inputs=[{"txid": coins[n][0], "vout": coins[n][1]}])
            except Exception as e:  # noqa: BLE001 (reported below)
                errors.append(e)
        threads = [threading.Thread(target=pay, args=(n,)) for n in range(len(coins))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert_equal(errors, [])
        for res in results:
            s.w.report("sendall", res)
        self.mine()
        used = []
        for n, res in enumerate(results):
            row = self.measure("W6", f"concurrent_{n + 1}", s.w, res["txid"])
            used += row["one_time_keys"]
            assert_greater_than_or_equal(row["estimate_error_vb"], 0)
        assert_equal(sorted(used), list(range(len(coins))))
        assert_equal(s.state()["next"], {s.pubkey(0, 0).hex(): len(coins)})

    def test_w4_kill_after_signing(self):
        self.log.info("W4: the node is killed after a signed transaction was returned, before any broadcast")
        s = Signer(self, self.nodes[0], "w4")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 4)
        self.mine()
        dest = self.receiver.getnewaddress("", "p2mr")
        for how in ("signrawtransactionwithwallet", "walletprocesspsbt"):
            coin = self.coin(s.w)
            before = s.state()["next"].get(s.pubkey(0, 0).hex(), 0)
            if how == "signrawtransactionwithwallet":
                raw = self.nodes[0].createrawtransaction([coin], [{dest: 0.005}])
                funded = s.w.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": FEE_RATE})
                signed = s.w.signrawtransactionwithwallet(funded["hex"])["hex"]
            else:
                funded = s.w.walletcreatefundedpsbt([coin], [{dest: 0.005}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})
                signed = s.w.walletprocesspsbt(funded["psbt"])["hex"]
            assert_equal([index for *_, index in shrincs_signatures(tx_from_hex(signed))], [before])
            # SIGKILL, by the process id of the node that this test started.
            names = [s.name]
            self.nodes[0].kill_process()
            self.start0_after_stop(names)
            s.rebind(self.nodes[0])
            # The one-time key of the returned signature stays used.
            assert_equal(s.state()["next"][s.pubkey(0, 0).hex()], before + 1)
            accept = self.nodes[0].testmempoolaccept([signed])[0]
            assert accept["allowed"], accept
            res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[coin])
            self.mine()
            row = self.measure("W4", f"after_kill_{how}", s.w, res["txid"])
            assert_equal(row["one_time_keys"], [before + 1])

    def crash_run(self, s, point, n, dest):
        """Restart node 0 so that it stops at the n-th time a signature reaches `point`; sign until it does."""
        key = s.pubkey(0, 0).hex()
        before = s.state()["next"].get(key, 0)
        names = [s.name]
        self.restart0(names, extra=[f"-testshrincscrash={point}:{n}"])
        s.rebind(self.nodes[0])
        spent = set()
        left = []
        crashed = False
        for _ in range(n):
            coin = self.coin(s.w, exclude=spent)
            spent.add((coin["txid"], coin["vout"]))
            try:
                res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[coin])
                left.append(res["txid"])
            except (ConnectionError, OSError, http.client.HTTPException, JSONRPCException):
                crashed = True
                break
        assert crashed, "the node did not stop"
        self.nodes[0].wait_until_stopped()
        # It stopped where it was told to, not for another reason.
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as log:
            assert_equal(log.read().count(f"Simulating a crash at the SHRINCS signing point {point}."), self.crashes.get(point, 0) + 1)
        self.crashes[point] = self.crashes.get(point, 0) + 1
        self.start0_after_stop(names)
        s.rebind(self.nodes[0])
        # The state on the disk: the one-time keys of the signatures that left, and the one being
        # signed if the state had reached the disk.
        written = point in ("before_database", "before_sign", "before_release")
        after = s.state()["next"].get(key, 0)
        assert_equal(after, before + len(left) + (1 if written else 0))
        assert_equal(s.state()["mode"], "stateful")
        # The wallet pays, with the next one-time key.
        res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w, exclude=spent)])
        self.mine()
        return after, res["txid"]

    def test_w5_crash_points(self):
        self.log.info(f"W5: the process stops at each point of a signature, {self.options.crashruns} times per point")
        dest = self.receiver.getnewaddress("", "p2mr")
        runs = self.options.crashruns
        for point in CRASH_POINTS:
            s = Signer(self, self.nodes[0], f"w5_{point}")
            address = s.w.getnewaddress("", "p2mr")
            self.fund_many(address, 4 * runs + 4)
            self.mine()
            counts = []
            for r in range(runs):
                n = 1 + (r % 3)
                after, txid = self.crash_run(s, point, n, dest)
                row = self.measure("W5", f"{point}_run_{r + 1}", s.w, txid, crash_point=point, crash_at=n)
                assert_equal(row["one_time_keys"], [after])
                counts.append(n)
            self.extra.setdefault("crash_runs", {})[point] = {"runs": runs, "signature_hit": counts}
            self.log.info(f"  {point}: {runs} runs, stopped at the 1st/2nd/3rd signature of a process {[counts.count(k) for k in (1, 2, 3)]} times")

    def copy_wallet_dir(self, src_node, name, dst_node, dst_name, only_db=False):
        src = Signer.dir_of(src_node, name)
        dst = Signer.dir_of(dst_node, dst_name)
        if only_db:
            os.makedirs(dst)
            shutil.copy2(src / "wallet.dat", dst / "wallet.dat")
        else:
            shutil.copytree(src, dst)

    def test_w3_stale_backup(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        self.log.info("W3 (a): backupwallet, 3 more payments, restorewallet on a second node")
        s = Signer(self, self.nodes[0], "w3")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 5)
        self.mine()
        s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w)])
        self.mine()
        backup = os.path.join(self.options.tmpdir, "w3.bak")
        s.w.backupwallet(backup)
        for _ in range(3):
            s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w)])
            self.mine()
        assert_equal(s.state()["next"][s.pubkey(0, 0).hex()], 4)
        self.sync_blocks()
        self.nodes[1].restorewallet("w3_restored", backup)
        restored = Signer(self, self.nodes[1], "w3_restored", master=s.master, create=False)
        assert_equal(restored.state()["mode"], "stateless-only")
        assert_equal(restored.state()["reason"], "the wallet was restored from a backup")
        res = restored.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(restored.w)])
        self.sync_mempools()
        self.mine()
        row = self.measure("W3", "restored_on_second_node", restored.w, res["txid"], why="restorewallet: the state file is written stateless-only before the wallet loads")
        assert_equal((row["path"], row["signature_sizes"], row["vsize"]), (["stateless"], [STATELESS], 1561))
        assert_equal(row["estimate_error_vb"], 0)

        self.log.info("W3 (b): wallet.dat replaced by the old backup while the state file stays")
        s = Signer(self, self.nodes[0], "w3b")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 4)
        self.mine()
        backup = os.path.join(self.options.tmpdir, "w3b.bak")
        s.w.backupwallet(backup)
        for _ in range(2):
            s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w)])
            self.mine()
        self.nodes[0].unloadwallet("w3b")
        shutil.copy2(backup, s.wallet_dir() / "wallet.dat")
        self.nodes[0].loadwallet("w3b")
        assert_equal(s.state()["mode"], "stateful")
        res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w)])
        self.mine()
        row = self.measure("W3", "database_rolled_back_state_file_kept", s.w, res["txid"])
        assert_equal(row["one_time_keys"], [2])

        self.log.info("W3 (c1): the whole directory rolled back; the later signatures were mined before it signs")
        s = Signer(self, self.nodes[0], "w3c1")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 4)
        self.mine()
        snapshot = os.path.join(self.options.tmpdir, "w3c1.snapshot")
        self.nodes[0].unloadwallet("w3c1")
        shutil.copytree(s.wallet_dir(), snapshot)
        self.nodes[0].loadwallet("w3c1")
        for _ in range(2):
            s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w)])
            self.mine()
        self.nodes[0].unloadwallet("w3c1")
        self.cleanup_folder(s.wallet_dir())
        shutil.copytree(snapshot, s.wallet_dir())
        # A restart: a node that ran the wallet before the rollback stops it at the load already
        # (test_copies_after_a_conflict).
        self.restart0(["w3c1"])
        s.rebind(self.nodes[0])
        # Loading rescans the blocks since the snapshot: signatures with one-time keys 0 and 1,
        # which the rolled-back state would give out again.
        assert_equal(s.state()["mode"], "stateless-only")
        assert "is on the chain or in the mempool" in s.state()["reason"]
        res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w)])
        self.mine()
        row = self.measure("W3", "directory_rolled_back_later_signatures_mined", s.w, res["txid"])
        assert_equal(row["path"], ["stateless"])

        self.log.info("W3 (c2): the whole directory rolled back; the later signatures were not broadcast")
        s = Signer(self, self.nodes[0], "w3c2")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 4)
        self.mine()
        snapshot = os.path.join(self.options.tmpdir, "w3c2.snapshot")
        self.nodes[0].unloadwallet("w3c2")
        shutil.copytree(s.wallet_dir(), snapshot)
        self.nodes[0].loadwallet("w3c2")
        unsent = []
        spent = set()
        for _ in range(2):
            coin = self.coin(s.w, exclude=spent)
            spent.add((coin["txid"], coin["vout"]))
            raw = self.nodes[0].createrawtransaction([coin], [{dest: 0.005}])
            unsent.append(s.w.signrawtransactionwithwallet(s.w.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": FEE_RATE})["hex"])["hex"])
        self.nodes[0].unloadwallet("w3c2")
        self.cleanup_folder(s.wallet_dir())
        shutil.copytree(snapshot, s.wallet_dir())
        # After a restart: the node that signed with the later state would stop the rollback.
        self.restart0(["w3c2"])
        s.rebind(self.nodes[0])
        assert_equal(s.state()["mode"], "stateful")
        reuses_before = len(self.oracle.reuses)
        res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w, exclude=spent)])
        # The oracle sees one-time key 0 sign two messages: nothing in the wallet could know.
        assert_equal(len(self.oracle.reuses), reuses_before + 1)
        self.expected_reuses.append("W3 (c2)")
        self.mine()
        self.measure("W3", "directory_rolled_back_later_signature_not_broadcast", s.w, res["txid"], reuse=True)
        assert_equal(s.state()["mode"], "stateful")
        # The earlier signatures are broadcast. One-time key 0 is below the state's next key (1):
        # not caught. One-time key 1 is not: from then on the wallet signs stateless only.
        self.nodes[0].sendrawtransaction(unsent[0])
        self.mine()
        assert_equal(s.state()["mode"], "stateful")
        self.nodes[0].sendrawtransaction(unsent[1])
        self.mine()
        assert_equal(s.state()["mode"], "stateless-only")
        self.log.info("  the chain rule caught the rollback at the earlier signature with one-time key 1, after the reuse of key 0")

    def test_w8_cloned_signer(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        self.log.info("W8 (a): only wallet.dat copied to a second node")
        s = Signer(self, self.nodes[0], "w8a")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 4)
        self.mine()
        self.sync_blocks()
        self.nodes[0].unloadwallet("w8a")
        os.makedirs(Signer.dir_of(self.nodes[1], "w8a_copy"))
        shutil.copy2(s.wallet_dir() / "wallet.dat", Signer.dir_of(self.nodes[1], "w8a_copy") / "wallet.dat")
        self.nodes[0].loadwallet("w8a")
        self.nodes[1].loadwallet("w8a_copy")
        copy = Signer(self, self.nodes[1], "w8a_copy", master=s.master, create=False)
        assert_equal(copy.state()["mode"], "stateless-only")
        assert_equal(copy.state()["reason"], "the SHRINCS state file is missing")
        coin = self.coin(s.w)
        res0 = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[coin])
        res1 = copy.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(copy.w, exclude={(coin["txid"], coin["vout"])})])
        self.sync_mempools()
        self.mine()
        assert_equal(self.measure("W8", "db_copied_original", s.w, res0["txid"])["one_time_keys"], [0])
        assert_equal(self.measure("W8", "db_copied_copy", copy.w, res1["txid"])["path"], ["stateless"])

        self.log.info("W8 (b): the whole directory copied; both sign before either sees the other's transaction")
        s = Signer(self, self.nodes[0], "w8b")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 6)
        self.mine()
        self.sync_blocks()
        self.nodes[0].unloadwallet("w8b")
        shutil.copytree(s.wallet_dir(), Signer.dir_of(self.nodes[1], "w8b_copy"))
        self.nodes[0].loadwallet("w8b")
        self.nodes[1].loadwallet("w8b_copy")
        copy = Signer(self, self.nodes[1], "w8b_copy", master=s.master, create=False)
        assert_equal(copy.state()["mode"], "stateful")
        self.disconnect_nodes(0, 1)
        coin = self.coin(s.w)
        reuses_before = len(self.oracle.reuses)
        res0 = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[coin])
        res1 = copy.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(copy.w, exclude={(coin["txid"], coin["vout"])})])
        assert_equal(len(self.oracle.reuses), reuses_before + 1)
        self.expected_reuses.append("W8 (b)")
        self.connect_nodes(0, 1)
        # A node does not announce transactions that were in its mempool before a peer connected.
        self.nodes[1].sendrawtransaction(self.nodes[0].getrawtransaction(res0["txid"]))
        self.nodes[0].sendrawtransaction(self.nodes[1].getrawtransaction(res1["txid"]))
        self.sync_mempools()
        self.mine()
        self.sync_blocks()
        self.measure("W8", "dir_copied_original", s.w, res0["txid"], reuse=True)
        self.measure("W8", "dir_copied_copy", copy.w, res1["txid"], reuse=True)
        # Each sees the other's signature with one-time key 0, below its own next key: not caught.
        assert_equal((s.state()["mode"], copy.state()["mode"]), ("stateful", "stateful"))

        self.log.info("W8 (b'): the whole directory copied; the copy sees the original's transaction before it signs")
        s = Signer(self, self.nodes[0], "w8c")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 4)
        self.mine()
        self.sync_blocks()
        self.nodes[0].unloadwallet("w8c")
        shutil.copytree(s.wallet_dir(), Signer.dir_of(self.nodes[1], "w8c_copy"))
        self.nodes[0].loadwallet("w8c")
        self.nodes[1].loadwallet("w8c_copy")
        copy = Signer(self, self.nodes[1], "w8c_copy", master=s.master, create=False)
        coin = self.coin(s.w)
        res0 = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[coin])
        self.sync_mempools()
        assert_equal(copy.state()["mode"], "stateless-only")
        res1 = copy.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(copy.w, exclude={(coin["txid"], coin["vout"])})])
        self.sync_mempools()
        self.mine()
        self.measure("W8", "dir_copied_seen_first_original", s.w, res0["txid"])
        assert_equal(self.measure("W8", "dir_copied_seen_first_copy", copy.w, res1["txid"])["path"], ["stateless"])

        self.log.info("W8: a second process cannot open a wallet directory that a node has open")
        path = str(Signer.dir_of(self.nodes[0], "w8c"))
        assert_raises_rpc_error(-4, "Unable to obtain an exclusive lock", self.nodes[1].loadwallet, path)

    def shrincs_sig_fields(self, wallet, psbt):
        """The "bitcoin-pq" SHRINCS signature fields of the inputs of psbt."""
        fields = []
        for inp in wallet.decodepsbt(psbt)["inputs"]:
            fields += [p for p in inp.get("proprietary", []) if p["identifier"] == b"bitcoin-pq".hex() and p["subtype"] == SHRINCS_SIG_SUBTYPE]
        return fields

    def sig_indexes(self, wallet, psbt):
        """The one-time key of each SHRINCS signature field of psbt; None for a stateless one."""
        sigs = [f["value"] for f in self.shrincs_sig_fields(wallet, psbt)]
        # A finalized input has its signature in its final witness.
        for inp in wallet.decodepsbt(psbt)["inputs"]:
            w = inp.get("final_scriptwitness")
            if w and len(w) == 3 and len(w[1]) == 100 and w[1].endswith("81"):
                sigs.append(w[0])
        out = []
        for value in sigs:
            sig = bytes.fromhex(value)
            out.append(None if len(sig) == STATELESS else wallet_one_time_index(sig))
        return out

    def test_psbt_of_another_party(self):
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        s = Signer(self, node, "other_party")
        address = s.w.getnewaddress("", "p2mr")
        theirs = self.miner.getnewaddress("", "bech32m")
        txid = self.fund(address, 1)
        their_txid = self.miner.sendtoaddress(theirs, 1)
        self.mine()
        coin = next(u for u in s.w.listunspent() if u["txid"] == txid)
        their_coin = next(u for u in self.miner.listunspent() if u["txid"] == their_txid and u["address"] == theirs)
        key = s.pubkey(0, 0).hex()

        self.log.info(f"A PSBT of another party, sent {PSBT_VARIANTS} times with only its own input's witness_utxo changed, uses one one-time key")
        base = node.createpsbt([{"txid": coin["txid"], "vout": coin["vout"]}, {"txid": their_coin["txid"], "vout": their_coin["vout"]}], [{dest: 1.999}])
        their_spk = bytes.fromhex(their_coin["scriptPubKey"])
        their_amount = int(round(their_coin["amount"] * COIN))

        def variant(amount, spk):
            q = PSBT.from_base64(base)
            q.i[1].map.pop(PSBT_IN_NON_WITNESS_UTXO, None)
            q.i[1].map[PSBT_IN_WITNESS_UTXO] = CTxOut(amount, spk).serialize()
            return q.to_base64()
        indexes = []
        first = None
        for i in range(PSBT_VARIANTS):
            # The amount of their input, or only its scriptPubKey (the fee shown stays the same).
            v = variant(their_amount + i, their_spk) if i % 2 == 0 else variant(their_amount, bytes([0x51, 0x20]) + random.randbytes(32))
            res = s.w.walletprocesspsbt(v)
            assert not res["complete"]
            found = self.sig_indexes(s.w, res["psbt"])
            assert_equal(len(found), 1)
            indexes += found
            if i == 0:
                first = (v, res["psbt"])
        assert_equal(indexes[0], 0)
        assert_equal(indexes[1:], [None] * (PSBT_VARIANTS - 1))
        assert_equal(s.state()["next"], {key: 1})
        # The first message again: its signature again.
        again = s.w.walletprocesspsbt(first[0])
        assert_equal(again["psbt"], first[1])

        self.log.info("Another unsigned transaction of the same coin takes the next one-time key")
        res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[{"txid": coin["txid"], "vout": coin["vout"]}])
        tx = tx_from_hex(s.w.gettransaction(res["txid"])["hex"])
        assert_equal([sig[3] for sig in shrincs_signatures(tx)], [1])
        self.mine()

    def test_psbt_invented_inputs(self):
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        s = Signer(self, node, "invented")
        self.log.info(f"A PSBT whose {INVENTED_INPUTS} inputs spend outputs that no transaction of the wallet has is signed statelessly")
        address2 = s.w.getnewaddress("", "p2mr")
        spk2 = address_to_scriptpubkey(address2)
        invented = [{"txid": random.randbytes(32).hex(), "vout": 0} for _ in range(INVENTED_INPUTS)]
        q = PSBT.from_base64(node.createpsbt(invented, [{dest: 0.001}]))
        for inp in q.i:
            inp.map[PSBT_IN_WITNESS_UTXO] = CTxOut(100_000, spk2).serialize()
        res = s.w.walletprocesspsbt(q.to_base64())
        assert_equal(self.sig_indexes(s.w, res["psbt"]), [None] * INVENTED_INPUTS)
        assert_equal(s.state()["next"], {})

    def test_raw_of_another_party(self):
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        s = Signer(self, node, "raw_other_party")
        address = s.w.getnewaddress("", "p2mr")
        theirs = self.miner.getnewaddress("", "bech32m")
        mine = {"txid": self.fund(address, 1), "vout": None}
        mine["vout"] = next(o["n"] for o in self.miner.gettransaction(mine["txid"], True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
        their_txid = self.miner.sendtoaddress(theirs, 1)
        their_vout = next(o["n"] for o in self.miner.gettransaction(their_txid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == theirs)
        self.mine()
        self.log.info("signrawtransactionwithwallet, 12 times, with the other party's scriptSig and amount varied: one one-time key")
        spk = address_to_scriptpubkey(theirs).hex()
        base = tx_from_hex(node.createrawtransaction([mine, {"txid": their_txid, "vout": their_vout}], [{dest: 1.999}]))
        found = []
        for i in range(12):
            t = tx_from_hex(base.serialize().hex())
            t.vin[1].scriptSig = bytes([1, i + 1])
            prev = [{"txid": their_txid, "vout": their_vout, "scriptPubKey": spk, "amount": 1 + i / COIN}]
            stack = tx_from_hex(s.w.signrawtransactionwithwallet(t.serialize().hex(), prev)["hex"]).wit.vtxinwit[0].scriptWitness.stack
            found.append(None if len(stack[0]) == STATELESS else wallet_one_time_index(stack[0]))
        assert_equal(found, [0] + [None] * 11)

        self.log.info("A PSBT with an invented input of the wallet's key before its real coin: the real coin takes the one-time key")
        s2 = Signer(self, node, "invented_first")
        address2 = s2.w.getnewaddress("", "p2mr")
        real = {"txid": self.fund(address2, 1), "vout": None}
        real["vout"] = next(o["n"] for o in self.miner.gettransaction(real["txid"], True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address2)
        self.mine()
        q = PSBT.from_base64(node.createpsbt([{"txid": random.randbytes(32).hex(), "vout": 0}, real], [{dest: 0.5}]))
        q.i[0].map[PSBT_IN_WITNESS_UTXO] = CTxOut(100_000, address_to_scriptpubkey(address2)).serialize()
        res = s2.w.walletprocesspsbt(q.to_base64(), finalize=False)
        per_input = []
        for inp in s2.w.decodepsbt(res["psbt"])["inputs"]:
            sigs = [bytes.fromhex(p["value"]) for p in inp.get("proprietary", []) if p["identifier"] == b"bitcoin-pq".hex() and len(p["value"]) > 1000]
            per_input.append([None if len(sig) == STATELESS else wallet_one_time_index(sig) for sig in sigs])
        assert_equal(per_input, [[None], [0]])

    def paid(self, address, amount, **options):
        """A new coin of the miner's paying amount to address (not confirmed yet)."""
        txid = self.miner.sendtoaddress(address, amount, **options)
        vout = next(o["n"] for o in self.miner.gettransaction(txid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
        return {"txid": txid, "vout": vout}

    def test_hash_types(self):
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        s = Signer(self, node, "hash_types")
        address = s.w.getnewaddress("", "p2mr")
        spk = address_to_scriptpubkey(address).hex()
        theirs = self.miner.getnewaddress("", "bech32m")

        for sighash in ("ALL|ANYONECANPAY", "NONE|ANYONECANPAY"):
            self.log.info(f"signrawtransactionwithwallet with {sighash}, 12 calls, the other party's sequence and the wallet's own amount (prevtxs) changed each time: no one-time key")
            mine = self.paid(address, 1)
            their = self.paid(theirs, 1)
            self.mine()
            base = tx_from_hex(node.createrawtransaction([mine, their], [{dest: 1.999}]))
            found = []
            for i in range(12):
                t = tx_from_hex(base.serialize().hex())
                t.vin[1].nSequence = 0xfffffffd - i
                prev = [{"txid": mine["txid"], "vout": mine["vout"], "scriptPubKey": spk, "amount": 1 + i / COIN}]
                signed = tx_from_hex(s.w.signrawtransactionwithwallet(t.serialize().hex(), prev, sighash)["hex"])
                found.append([index for *_, index in shrincs_signatures(signed)])
            assert_equal(found, [[None]] * 12)

        self.log.info("walletprocesspsbt with each ANYONECANPAY hash type, twice, the other party's sequence changed each time: no one-time key")
        mine = self.paid(address, 1)
        their = self.paid(theirs, 1)
        self.mine()

        def psbt_with_sequence(seq):
            raw = node.createrawtransaction([mine, dict(their, sequence=seq)], [{dest: 1.5}])
            return self.miner.walletprocesspsbt(node.converttopsbt(raw), False)["psbt"]
        found = []
        for n, sighash in enumerate(["ALL|ANYONECANPAY", "NONE|ANYONECANPAY", "SINGLE|ANYONECANPAY"] * 2):
            res = s.w.walletprocesspsbt(psbt_with_sequence(0xfffffff0 - n), True, sighash, True, False)
            found.append(self.sig_indexes(s.w, res["psbt"]))
        assert_equal(found, [[None]] * 6)
        assert_equal(s.state()["next"], {})

        self.log.info("DEFAULT and ALL sign with a one-time key; NONE, SINGLE and each ANYONECANPAY type sign statelessly, valid, at the fee rate asked")
        coins = [self.paid(address, 0.01) for _ in range(3)]
        self.mine()

        def signed_with(coin, sighash):
            raw = node.createrawtransaction([coin], [{dest: 0.005}])
            funded = s.w.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": FEE_RATE})["hex"]
            return s.w.signrawtransactionwithwallet(funded, [], sighash)["hex"]

        def accepted(hex_tx):
            res = node.testmempoolaccept([hex_tx])[0]
            assert res["allowed"], res
            assert_greater_than_or_equal(res["fees"]["base"] * COIN, FEE_RATE * res["vsize"])
            return res
        for sighash, coin, index in (("DEFAULT", coins[0], 0), ("ALL", coins[1], 1)):
            hex_tx = signed_with(coin, sighash)
            assert_equal([index for *_, index in shrincs_signatures(tx_from_hex(hex_tx))], [index])
            accepted(hex_tx)
        for sighash in ("NONE", "SINGLE", "ALL|ANYONECANPAY", "NONE|ANYONECANPAY", "SINGLE|ANYONECANPAY"):
            hex_tx = signed_with(coins[2], sighash)
            sigs = shrincs_signatures(tx_from_hex(hex_tx))
            assert_equal([(len(sig), index) for _, _, sig, index in sigs], [(STATELESS + 1, None)])
            accepted(hex_tx)
        # Funded by walletcreatefundedpsbt (sized for the stateless signature plus one byte), signed
        # by walletprocesspsbt with another hash type: the rate asked for is paid.
        psbt = s.w.walletcreatefundedpsbt([coins[2]], [{dest: 0.005}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})["psbt"]
        res = s.w.walletprocesspsbt(psbt, True, "ALL|ANYONECANPAY")
        assert_equal(self.sig_indexes(s.w, res["psbt"]), [None])
        rate = accepted(res["hex"])
        self.log.info(f"  ALL|ANYONECANPAY after walletcreatefundedpsbt at {FEE_RATE} sat/vB: {rate['vsize']} vB, {rate['fees']['base'] * COIN / rate['vsize']:.3f} sat/vB paid")
        self.extra["hash_type_stateless_rate"] = {"vsize": rate["vsize"], "fee_sat": int(rate["fees"]["base"] * COIN)}
        assert_equal(s.state()["next"], {s.pubkey(0, 0).hex(): 2})

    def test_coins_that_take_a_key(self):
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        s = Signer(self, node, "safe_coins")
        address = s.w.getnewaddress("", "p2mr")
        spk = address_to_scriptpubkey(address)
        key = s.pubkey(0, 0).hex()

        def signed(outpoints, amount):
            res = s.w.walletprocesspsbt(node.createpsbt(outpoints, [{dest: amount}]), True, "DEFAULT", True, False)
            return self.sig_indexes(s.w, res["psbt"])

        self.log.info("A fan-out of another party to the wallet's address, replaced before it confirmed: its 8 outputs are signed statelessly")
        fanout_count = 8
        funding = max(self.miner.listunspent(), key=lambda u: u["amount"])
        funding_value = int(funding["amount"] * COIN)
        fanout = CTransaction()
        fanout.vin = [CTxIn(COutPoint(int(funding["txid"], 16), funding["vout"]), nSequence=0xfffffffd)]
        fanout.vout = [CTxOut(100_000, spk) for _ in range(fanout_count)]
        fanout.vout.append(CTxOut(funding_value - fanout_count * 100_000 - 100_000, address_to_scriptpubkey(self.miner.getrawchangeaddress())))
        fanout_txid = node.sendrawtransaction(self.miner.signrawtransactionwithwallet(fanout.serialize().hex())["hex"])
        replacement = CTransaction()
        replacement.vin = [CTxIn(COutPoint(int(funding["txid"], 16), funding["vout"]), nSequence=0xfffffffd)]
        replacement.vout = [CTxOut(funding_value - 200_000, address_to_scriptpubkey(self.miner.getnewaddress()))]
        node.sendrawtransaction(self.miner.signrawtransactionwithwallet(replacement.serialize().hex())["hex"])
        assert fanout_txid not in node.getrawmempool()
        replaced_outputs = [{"txid": fanout_txid, "vout": n} for n in range(fanout_count)]
        assert_equal(signed(replaced_outputs, 0.002), [None] * fanout_count)
        self.mine()
        assert_equal(s.w.gettransaction(fanout_txid)["confirmations"], -1)
        assert_equal(signed(replaced_outputs, 0.003), [None] * fanout_count)
        assert_equal(s.state()["next"], {})

        self.log.info("A payment of another party still in the mempool: signed statelessly, also by send with include_unsafe, at the fee rate asked")
        # Its fee rate is above the one asked for below: the payment pays for itself only.
        unconfirmed = self.paid(address, 0.01, fee_rate=2 * FEE_RATE)
        assert_equal(signed([unconfirmed], 0.005), [None])
        res = s.w.send(outputs=[{dest: 0.005}], inputs=[unconfirmed], add_inputs=False, include_unsafe=True, fee_rate=FEE_RATE)
        wtx = s.w.gettransaction(res["txid"])
        vsize = node.decoderawtransaction(wtx["hex"])["vsize"]
        assert_equal([index for *_, index in shrincs_signatures(tx_from_hex(wtx["hex"]))], [None])
        assert_greater_than_or_equal(round(-wtx["fee"] * COIN), FEE_RATE * vsize)
        assert_greater_than_or_equal(FEE_RATE * (vsize + 1), round(-wtx["fee"] * COIN))
        assert_equal(s.state()["next"], {})

        self.log.info("A confirmed coin takes a one-time key")
        confirmed = self.paid(address, 0.01)
        self.mine()
        assert_equal(signed([confirmed], 0.004), [0])

        self.log.info("The wallet's own change still in the mempool takes a one-time key")
        res = s.w.send(outputs=[{dest: 0.002}], inputs=[confirmed], add_inputs=False, change_position=1, fee_rate=FEE_RATE)
        spend = res["txid"]
        assert_equal([index for *_, index in shrincs_signatures(tx_from_hex(s.w.gettransaction(spend)["hex"]))], [1])
        change = {"txid": spend, "vout": 1}
        assert s.w.getaddressinfo(s.w.gettransaction(spend, True, True)["decoded"]["vout"][1]["scriptPubKey"]["address"])["ischange"]
        assert_equal(signed([change], 0.001), [0])

        self.log.info("A coin spent by a transaction in the mempool takes a one-time key (it can be replaced); psbtbumpfee and walletprocesspsbt take the next one")
        assert_equal(signed([confirmed], 0.003), [2])
        bumped = s.w.psbtbumpfee(spend, {"fee_rate": 2 * FEE_RATE})["psbt"]
        res = s.w.walletprocesspsbt(bumped)
        assert res["complete"]
        assert_equal([index for *_, index in shrincs_signatures(tx_from_hex(res["hex"]))], [3])

        self.log.info("A coin spent by a confirmed transaction is signed statelessly")
        self.mine()
        assert_equal(s.w.gettransaction(spend)["confirmations"], 1)
        assert_equal(signed([confirmed], 0.0025), [None])
        assert_equal(s.state()["next"][key], 4)

    def test_state_file_cannot_be_written(self):
        node = self.nodes[0]
        dest = self.receiver.getnewaddress("", "p2mr")
        s = Signer(self, node, "unwritable")
        address = s.w.getnewaddress("", "p2mr")
        coins = [{"txid": txid, "vout": vout} for txid, vout in self.fund_many(address, 3)]
        self.mine()
        # A directory with a file in it at the name of the temporary state file: no write succeeds.
        blocked = s.wallet_dir() / "wallet.dat.shrincs.new"
        blocked.mkdir()
        (blocked / "kept").write_bytes(b"k")

        def stateless_lines():
            return node.debug_log_path.read_text().count("this input is signed with the stateless path")

        self.log.info("A state file that cannot be written: walletprocesspsbt signs both inputs statelessly in the same call, and logs the failure once")
        before = stateless_lines()
        with node.assert_debug_log(expected_msgs=["SHRINCS state: cannot create", "wallet.dat.shrincs.new: "]):
            res = s.w.walletprocesspsbt(node.createpsbt(coins[:2], [{dest: 0.019}]))
        assert res["complete"]
        assert_equal(self.sig_indexes(s.w, res["psbt"]), [None, None])
        assert node.testmempoolaccept([res["hex"]])[0]["allowed"]
        assert_equal(stateless_lines() - before, 1)

        self.log.info("A call that funds and signs refuses, and names the state file write as the cause")
        assert_raises_rpc_error(-6, "The SHRINCS state file could not be written", s.w.sendtoaddress, dest, 0.005, fee_rate=FEE_RATE)
        assert_raises_rpc_error(-4, "The SHRINCS state file could not be written", s.w.send, outputs=[{dest: 0.005}], inputs=[coins[2]], add_inputs=False, fee_rate=FEE_RATE)
        assert_equal(s.state()["next"], {})
        assert_equal(s.w.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})

        self.log.info("Once it can be written, the next signature takes the one-time key after the three counted while it could not")
        (blocked / "kept").unlink()
        blocked.rmdir()
        res = s.w.sendall([dest], inputs=[coins[2]], fee_rate=FEE_RATE)
        assert_equal([index for *_, index in shrincs_signatures(tx_from_hex(s.w.gettransaction(res["txid"])["hex"]))], [3])
        assert_equal(s.state()["next"], {s.pubkey(0, 0).hex(): 4})
        self.mine()

    def test_w9_psbt(self):
        dest = self.receiver.getnewaddress("", "p2mr")
        s = Signer(self, self.nodes[0], "w9")
        address = s.w.getnewaddress("", "p2mr")
        self.fund_many(address, 5)
        self.mine()
        self.sync_blocks()
        key = s.pubkey(0, 0).hex()

        self.log.info("W9: walletprocesspsbt twice on the same PSBT")
        coin = self.coin(s.w, address=address)
        funded = s.w.walletcreatefundedpsbt([coin], [{dest: 0.002}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})
        first = s.w.walletprocesspsbt(funded["psbt"])
        second = s.w.walletprocesspsbt(funded["psbt"])
        assert first["complete"] and second["complete"]
        # The same message signed again: the same one-time key, the same signature.
        assert_equal(first["hex"], second["hex"])
        assert_equal(s.state()["next"][key], 1)
        txid = self.nodes[0].sendrawtransaction(first["hex"])
        self.mine()
        row = self.measure("W9", "processed_twice", s.w, txid, keys_consumed=1)
        assert_equal(row["one_time_keys"], [0])

        self.log.info("W9: signed without finalizing, then finalized by a node without the keys")
        coin = self.coin(s.w, address=address)
        funded = s.w.walletcreatefundedpsbt([coin], [{dest: 0.002}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})
        signed = s.w.walletprocesspsbt(psbt=funded["psbt"], finalize=False)
        assert not signed["complete"]
        fields = self.shrincs_sig_fields(s.w, signed["psbt"])
        assert_equal(len(fields), 1)
        assert_equal(wallet_one_time_index(bytes.fromhex(fields[0]["value"])), 1)
        # Processed again before it is finalized: the signature in the PSBT is kept, no key is used.
        again = s.w.walletprocesspsbt(psbt=signed["psbt"], finalize=False)
        assert_equal(self.shrincs_sig_fields(s.w, again["psbt"]), fields)
        assert_equal(s.state()["next"][key], 2)
        final = self.nodes[1].finalizepsbt(again["psbt"])
        assert final["complete"]
        txid = self.nodes[1].sendrawtransaction(final["hex"])
        self.sync_mempools()
        self.mine()
        row = self.measure("W9", "signed_then_finalized", s.w, txid, keys_consumed=1)
        assert_equal(row["one_time_keys"], [1])

        self.log.info("W9: a watch-only wallet from the public descriptors funds a PSBT; the signer completes it")
        export = os.path.join(self.options.tmpdir, "w9_watchonly.dat")
        s.w.exportwatchonlywallet(export)
        self.nodes[1].restorewallet("w9_watch", export)
        watch = self.nodes[1].get_wallet_rpc("w9_watch")
        assert_equal(watch.getwalletinfo()["private_keys_enabled"], False)
        assert all("shrincs(" in d["desc"] and "prv" not in d["desc"] for d in watch.listdescriptors()["descriptors"] if "mr(" in d["desc"])
        funded = watch.walletcreatefundedpsbt([], [{dest: 0.002}], 0, {"fee_rate": FEE_RATE})
        assert_equal(self.shrincs_sig_fields(watch, funded["psbt"]), [])
        completed = s.w.walletprocesspsbt(funded["psbt"])
        assert completed["complete"]
        txid = self.nodes[0].sendrawtransaction(completed["hex"])
        self.mine()
        row = self.measure("W9", "watch_only_funded", s.w, txid, keys_consumed=len(watch.decodepsbt(funded["psbt"])["inputs"]))
        assert_greater_than_or_equal(row["estimate_error_vb"], 0)

        # Three PSBTs, each with one input: three one-time keys, of all the wallet's keys together.
        used = sum(s.state()["next"].values())
        assert_equal(used, 3)
        self.extra["w9_one_time_keys_used"] = used

        self.log.info("W9: the next payment after the PSBTs")
        res = s.w.sendall([dest], fee_rate=FEE_RATE, inputs=[self.coin(s.w, address=address)])
        self.mine()
        row = self.measure("W9", "next_payment_after_psbts", s.w, res["txid"])
        self.log.info(f"  one-time keys used by the three PSBTs: {used}; next payment {row['vsize']} vB")

    def test_keypool_1000(self):
        self.log.info("Keypool of 1000: the import of the two SHRINCS descriptors, 2000 keys")
        start = time.monotonic()
        s = Signer(self, self.nodes[0], "keypool1000", keypool=1000)
        seconds = time.monotonic() - start
        assert_equal(s.w.getwalletinfo()["keypoolsize"], 1000)
        self.extra["keypool_1000"] = {"keys": 2000, "seconds": round(seconds, 2), "ms_per_key": round(seconds * 1000 / 2000, 3)}
        self.log.info(f"  {seconds:.2f} s for 2000 keys, {seconds * 1000 / 2000:.2f} ms per key")

    def write_results(self):
        path = os.environ.get("PQCOMPARE_RESULTS")
        if not path:
            return
        assert os.path.basename(path) != RESULTS_SAFE_NAME, "the results of phase 1 are not to be overwritten"
        results = {}
        if os.path.exists(path):
            with open(path, encoding="utf8") as f:
                results = json.load(f)
        results["scenarios"] = self.rows
        results["reuses"] = self.oracle.reuses
        results["extra"] = self.extra
        with open(path, "w", encoding="utf8") as f:
            json.dump(results, f, indent=2)
            f.write("\n")
        self.log.info(f"Wrote {len(self.rows)} rows to {path}")

    def test_read_state_compact_sizes(self):
        self.log.info("The test's reader of the state file takes lengths of 253 and more")
        reason = "r" * 300
        keys = {bytes([n % 256, n // 256]) * 24: n % 7 for n in range(253)}
        body = struct.pack("<IB", 0x53524853, 2) + bytes(32) + struct.pack("<QB", 9, 1)
        body += bytes([253]) + struct.pack("<H", len(reason)) + reason.encode()
        body += bytes([253]) + struct.pack("<H", len(keys))
        for pubkey, nxt in sorted(keys.items()):
            body += pubkey + struct.pack("<Q", nxt)
        path = os.path.join(self.options.tmpdir, "compact_sizes.shrincs")
        with open(path, "wb") as f:
            f.write(body + sha256(body))
        state = read_state(path)
        assert_equal((state["generation"], state["mode"], state["reason"]), (9, "stateless-only", reason))
        assert_equal(state["next"], {k.hex(): v for k, v in keys.items()})

    def run_test(self):
        self.test_read_state_compact_sizes()
        self.oracle = ReuseOracle(self.log)
        self.expected_reuses = []
        self.crashes = {}
        self.rows = []
        self.extra = {}
        node = self.nodes[0]
        node.createwallet("miner")
        self.generatetoaddress(node, 110, self.miner.getnewaddress())
        node.createwallet("receiver")
        self.receiver.createwalletdescriptor("p2mr")

        if self.options.only:
            for name in self.options.only.split(","):
                getattr(self, f"test_{name}")()
            return
        self.test_w1_payment()
        self.test_w2_repeat()
        self.test_w10_estimate()
        self.test_w7_bumpfee()
        self.test_deployment_off()
        self.test_deployment_off_and_on()
        self.test_keys_per_call()
        self.test_migrate_destination()
        self.test_state_file_rolled_back_alone()
        self.test_state_file_alone_signature_outside_wallet()
        self.test_two_copies_one_node()
        self.test_copies_after_a_conflict()
        self.test_opt_in_after_a_conflict()
        self.test_signature_seen_just_before_signing()
        self.test_signature_seen_before_each_signing_call()
        self.test_locked_sendall()
        self.test_overlap_found_when_sizing()
        self.test_state_file_alone_after_stateless_switch()
        self.test_database_then_state_file_rolled_back()
        self.test_w6_concurrent()
        self.test_w3_stale_backup()
        self.test_w8_cloned_signer()
        self.test_w4_kill_after_signing()
        self.test_w9_psbt()
        self.test_psbt_of_another_party()
        self.test_psbt_invented_inputs()
        self.test_raw_of_another_party()
        self.test_hash_types()
        self.test_coins_that_take_a_key()
        self.test_state_file_cannot_be_written()
        if self.options.keypool1000:
            self.test_keypool_1000()
        self.test_w5_crash_points()

        # The wallet database was really flushed in every run here: no node ran with -unsafesqlitesync.
        for n in self.nodes:
            with open(n.debug_log_path, encoding="utf-8") as log:
                assert "SQLite is configured to not wait for data to be flushed to disk" not in log.read()
        # Every transaction of every block and mempool of every node, also one that no call above
        # returned. A second oracle that sees only these finds the reuses planted above too.
        sweep = ReuseOracle(self.log)
        for n in self.nodes:
            txs = [tx_from_hex(n.getrawtransaction(txid)) for txid in n.getrawmempool()]
            for height in range(n.getblockcount() + 1):
                txs += [tx_from_hex(tx["hex"]) for tx in n.getblock(n.getblockhash(height), 2)["tx"]]
            for tx in txs:
                self.oracle.observe_tx(tx, f"node{n.index}.chain_or_mempool")
                sweep.observe_tx(tx, f"node{n.index}.chain_or_mempool")
        assert_equal(len(sweep.reuses), len(self.expected_reuses))
        # The only reuses are those of the cases that the wallet cannot see.
        assert_equal(len(self.oracle.reuses), len(self.expected_reuses))
        self.extra["expected_reuses"] = self.expected_reuses
        self.write_results()


if __name__ == '__main__':
    WalletPQCompareSHRINCSTest(__file__).main()
