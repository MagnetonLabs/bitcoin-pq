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

The pqshrincs deployment is switched on with -vbparams on every node; it is never active
otherwise. The test keys are made here.

If the environment variable PQCOMPARE_RESULTS names a file, the numbers of the mined wallet
transactions are written to it.

With --crashruns=N, each point of -testshrincscrash is hit N times (default 2).
"""

import json
import os
import random
import struct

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
from test_framework.script import OP_CHECKSHRINCS
from test_framework.shrincs import (
    derive_from_bip32_child,
    wallet_one_time_index,
    wallet_signature_size,
)
from test_framework.address import address_to_scriptpubkey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)

SHRINCS_ON = "-vbparams=pqshrincs:-1:9223372036854775807"
KEYPOOL = 4
FEE_RATE = 10  # sat/vB
STATELESS = 5777
RESULTS_SAFE_NAME = "results.json"  # phase 1's file; never written here
# Calls that can return a signature, and where it is in what they return.
SIGNING_CALLS = {
    "sendtoaddress": "txid", "sendmany": "txid", "bumpfee": "txid",
    "send": "result", "sendall": "result",
    "signrawtransactionwithwallet": "hex", "walletprocesspsbt": "psbt",
}
CRASH_POINTS = ["before_write", "before_rename", "before_sign", "before_release"]


def shrincs_signatures(tx):
    """(input, public key, signature, one-time key or None) of every input that spends through a SHRINCS leaf."""
    found = []
    for n, wit in enumerate(tx.wit.vtxinwit):
        stack = wit.scriptWitness.stack
        if len(stack) != 3 or len(stack[1]) != 50 or stack[1][0] != 48 or stack[1][-1] != OP_CHECKSHRINCS:
            continue
        found.append((n, stack[1][1:49], stack[0], wallet_one_time_index(stack[0])))
    return found


def read_state(path):
    """The wallet's SHRINCS state file, read as src/wallet/shrincsstate.cpp writes it."""
    with open(path, "rb") as f:
        data = f.read()
    body, checksum = data[:-32], data[-32:]
    assert_equal(sha256(body), checksum)
    magic, version = struct.unpack_from("<IB", body, 0)
    assert_equal((magic, version), (0x53524853, 1))
    pos = 5
    instance_id = body[pos:pos + 32]
    pos += 32
    mode = body[pos]
    pos += 1
    reason_len = body[pos]
    assert reason_len < 253
    pos += 1
    reason = body[pos:pos + reason_len].decode()
    pos += reason_len
    count = body[pos]
    assert count < 253
    pos += 1
    nexts = {}
    for _ in range(count):
        pubkey = body[pos:pos + 48]
        (nxt,) = struct.unpack_from("<Q", body, pos + 48)
        nexts[pubkey.hex()] = nxt
        pos += 56
    assert_equal(pos, len(body))
    return {"instance_id": instance_id.hex(), "mode": ["stateful", "stateless-only"][mode], "reason": reason, "next": nexts}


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
                    # bitcoin-pq field "SHRINCS signature": key data = public key || leaf hash.
                    if prop["identifier"] == b"bitcoin-pq".hex() and prop["subtype"] == SHRINCS_SIG_SUBTYPE:
                        pubkey = bytes.fromhex(prop["key"])[:48]
                        sig = bytes.fromhex(prop["value"])
                        self._oracle.observe(pubkey, sig, wallet_one_time_index(sig), source)


SHRINCS_SIG_SUBTYPE = 4


class Signer:
    """A wallet with the descriptors mr({pk(...), shrincs(...)}) of a master key made by the test."""

    def __init__(self, test, node, name, stateful=True, master=None, create=True):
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
            request = [{"desc": d, "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, KEYPOOL - 1]}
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

    def set_test_params(self):
        self.num_nodes = 2
        self.base_args = [SHRINCS_ON, "-p2mrspend=shrincs", f"-keypool={KEYPOOL}", "-unsafesqlitesync=0"]
        self.extra_args = [self.base_args, self.base_args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # Helpers

    def fund(self, address, amount=0.01):
        txid = self.miner.sendtoaddress(address, amount)
        return txid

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
        self.log.info("Without pqshrincs active, the wallet does not spend through the SHRINCS leaf")
        node = self.nodes[1]
        self.restart_node(1, [a for a in self.base_args if a != SHRINCS_ON])
        self.connect_nodes(0, 1)
        s = Signer(self, node, "off")
        address = s.w.getnewaddress("", "p2mr")
        self.miner.sendtoaddress(address, 0.01)
        self.mine()
        self.sync_blocks()
        assert_raises_rpc_error(-6, "Missing solving data for estimating transaction size", s.w.sendtoaddress, self.receiver.getnewaddress("", "p2mr"), 0.001)
        assert_equal(s.state(node)["next"], {})
        self.restart_node(1, self.base_args)
        self.connect_nodes(0, 1)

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

    def run_test(self):
        self.oracle = ReuseOracle(self.log)
        self.expected_reuses = []
        self.rows = []
        self.extra = {}
        node = self.nodes[0]
        node.createwallet("miner")
        self.miner = node.get_wallet_rpc("miner")
        self.generatetoaddress(node, 110, self.miner.getnewaddress())
        node.createwallet("receiver")
        self.receiver = node.get_wallet_rpc("receiver")
        self.receiver.createwalletdescriptor("p2mr")

        self.test_w1_payment()
        self.test_w2_repeat()
        self.test_w10_estimate()
        self.test_w7_bumpfee()
        self.test_deployment_off()

        # The only reuses are those of the cases that the wallet cannot see.
        assert_equal(len(self.oracle.reuses), len(self.expected_reuses))
        self.extra["expected_reuses"] = self.expected_reuses
        self.write_results()


if __name__ == '__main__':
    WalletPQCompareSHRINCSTest(__file__).main()
