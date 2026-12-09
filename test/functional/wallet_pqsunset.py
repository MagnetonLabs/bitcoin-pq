#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the wallet under the sunset rules of BIP 361 (doc/pq/spec.md, Part 4).

Part 1, Phase A: the wallet makes no output that the rule refuses, its change and new addresses
are P2MR whatever -changetype says, and a wallet without P2MR descriptors is told to make them.

Part 2, Phase B (freeze only): node 0 restarts with Phase B from height 130 and -p2mrspend=schnorr.
The wallet signs P2MR inputs through the SHRINCS leaf of a three-leaf tree (the tree its
createwalletdescriptor makes while pqshrincs is active, as by default on regtest) and through the
SLH-DSA leaf of a two-leaf tree, and pays the fee for that leaf; it never selects a coin outside
P2MR, refuses such a coin when it is named, and reports no transaction as complete that the
mempool refuses. getbalances still counts such a coin.

With --pqshrincsoff the wallet's trees have two leaves, Phase B signs through the SLH-DSA leaf, and
the cases that need a SHRINCS leaf are left out.

Node 0 has the pqsunset deployment active from the genesis block. Node 1 has the post-quantum
deployment ("pq", always active on regtest) but not pqsunset: it follows the chain of node 0,
and its wallet keeps the behaviour of a node without the sunset rules.
"""

from decimal import Decimal
import random

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.messages import COIN, tx_from_hex
from test_framework.script import OP_CHECKSHRINCS, OP_CHECKSLHDSA
from test_framework.shrincs import derive_from_bip32_child as shrincs_from_bip32_child
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

PQSUNSET_ON = "-vbparams=pqsunset:-1:9223372036854775807"
# The first block of Phase A. The coinbase outputs of blocks 1 to 10 are mature from it on.
PHASE_A = COINBASE_MATURITY + 10
# Phase B is out of reach in part 1.
PHASE_B_DELAY = 1000
# The first block of Phase B in part 2.
PHASE_B = 130
# The fee rate of part 2, in sat/vB.
FEE_RATE = 3
# The size of an SLH-DSA signature with SIGHASH_DEFAULT, and of a Schnorr signature.
SLHDSA_SIGNATURE_SIZE = 7856
SCHNORR_SIGNATURE_SIZE = 64
# The size of a stateless SHRINCS signature with SIGHASH_DEFAULT.
SHRINCS_SIGNATURE_SIZE = 5777
KEYPOOL = 10
OUTPUT_ERROR = "This output type is not allowed after Phase A of the pqsunset deployment"
CHANGE_ERROR = 'Change must be P2MR after Phase A of the pqsunset deployment: run createwalletdescriptor "p2mr"'
ADDRESS_ERROR = 'Addresses must be P2MR after Phase A of the pqsunset deployment: run createwalletdescriptor "p2mr"'
FROZEN_ERROR = "Coins outside P2MR addresses cannot move after Phase B of the pqsunset deployment"
SUNSET_SCRIPT_ERROR = "ECDSA and Schnorr signatures are no longer accepted"
RPC_WALLET_ERROR = -4
RPC_WALLET_INSUFFICIENT_FUNDS = -6
RPC_INVALID_PARAMETER = -8
OLD_TYPES = ["legacy", "p2sh-segwit", "bech32", "bech32m"]


def is_p2mr(address):
    return address.startswith("bcrt1z")


class WalletPQSunsetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.sync_fun = None
        self.extra_args = [
            [PQSUNSET_ON, f"-pqsunsetphasea={PHASE_A}", f"-pqsunsetphaseb={PHASE_B_DELAY}", f"-keypool={KEYPOOL}", "-changetype=bech32"],
            [f"-keypool={KEYPOOL}"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        # The leaf that Phase B signs a coin of the wallet's own tree through, and its signature size.
        self.phase_b_leaf, self.phase_b_signature = ("SLH-DSA", SLHDSA_SIGNATURE_SIZE) if self.options.pqshrincsoff else ("SHRINCS", SHRINCS_SIGNATURE_SIZE)
        self.prepare()
        self.test_before_phase_a()
        self.test_payments_in_phase_a()
        self.test_addresses_in_phase_a()
        self.test_funding_in_phase_a()
        self.test_bumpfee_in_phase_a()
        self.test_wallet_without_p2mr_descriptors()
        self.test_migratetop2mr_in_phase_a()
        self.test_node_without_pqsunset()
        self.prepare_phase_b()
        self.test_payment_in_phase_b()
        self.test_frozen_coin_in_phase_b()
        self.test_signing_in_phase_b()
        self.test_migratetop2mr_in_phase_b()
        self.test_sendall_in_phase_b()
        self.test_shrincs_in_phase_b()

    def outputs(self, wallet, txid):
        return [out["scriptPubKey"]["address"] for out in wallet.gettransaction(txid, verbose=True)["decoded"]["vout"]]

    def mine(self, blocks=1):
        """Mine to a P2MR address, the only kind of address a coinbase may pay in Phase A. Node 0
        is alone in part 2."""
        return self.generatetoaddress(self.nodes[0], blocks, self.miner_address, sync_fun=self.sync_fun)

    def prepare(self):
        self.log.info("Two wallets with coins at addresses of the older types; one gets P2MR descriptors")
        node, node_off = self.nodes
        default = node.get_wallet_rpc(self.default_wallet_name)
        self.generatetoaddress(node, PHASE_A - 3, default.getnewaddress("", "bech32"))

        node.createwallet("mr")
        self.mr = node.get_wallet_rpc("mr")
        self.mr.createwalletdescriptor("p2mr")
        node.createwallet("nomr")
        self.nomr = node.get_wallet_rpc("nomr")
        # The wallet of part 2. Its P2WPKH coin is the coin that Phase B freezes.
        node.createwallet("frozen")
        self.frozen = node.get_wallet_rpc("frozen")
        self.off = node_off.get_wallet_rpc(self.default_wallet_name)

        outputs = {self.mr.getnewaddress("", address_type): Decimal("5") for address_type in OLD_TYPES}
        outputs[self.nomr.getnewaddress("", "bech32")] = Decimal("5")
        outputs[self.frozen.getnewaddress("", "bech32")] = Decimal("5")
        outputs[self.off.getnewaddress("", "bech32")] = Decimal("5")
        default.sendmany("", outputs)
        self.generate(node, 1)
        # Addresses outside the wallets under test, made while all address types are allowed.
        self.p2wpkh = default.getnewaddress("", "bech32")
        self.p2tr = default.getnewaddress("", "bech32m")
        self.miner_address = self.mr.getnewaddress("", "p2mr")
        assert is_p2mr(self.miner_address)

    def test_before_phase_a(self):
        node = self.nodes[0]
        assert_equal(node.getblockcount(), PHASE_A - 2)
        self.log.info("Before Phase A the wallet pays a P2WPKH address and its change follows -changetype")
        txid = self.mr.sendtoaddress(self.p2wpkh, Decimal("1"))
        outputs = self.outputs(self.mr, txid)
        assert self.p2wpkh in outputs
        (change,) = [address for address in outputs if address != self.p2wpkh]
        assert change.startswith("bcrt1q")
        assert self.mr.getnewaddress().startswith("bcrt1q")
        # The last block before Phase A may still pay a P2WPKH address.
        self.generatetoaddress(node, 1, self.p2wpkh)
        assert_equal(self.mr.gettransaction(txid)["confirmations"], 1)
        assert_equal(node.getblockcount(), PHASE_A - 1)

    def test_payments_in_phase_a(self):
        node = self.nodes[0]
        self.log.info("In Phase A the wallet refuses to pay a P2WPKH address")
        assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, OUTPUT_ERROR, self.mr.sendtoaddress, self.p2wpkh, Decimal("1"))
        assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, OUTPUT_ERROR, self.mr.sendmany, "", {self.p2wpkh: Decimal("1")})
        assert_raises_rpc_error(RPC_INVALID_PARAMETER, OUTPUT_ERROR, self.mr.sendall, [self.p2wpkh])
        assert_equal(node.getrawmempool(), [])

        self.log.info("It pays a P2MR address, with P2MR change although -changetype=bech32")
        destination = self.mr.getnewaddress("", "p2mr")
        txid = self.mr.sendtoaddress(destination, Decimal("1"))
        outputs = self.outputs(self.mr, txid)
        assert_equal(len(outputs), 2)
        assert all(is_p2mr(address) for address in outputs)
        (change,) = [address for address in outputs if address != destination]
        assert self.mr.getaddressinfo(change)["ischange"]

        self.log.info("An OP_RETURN data output stays allowed")
        result = self.mr.send(outputs=[{destination: Decimal("1")}, {"data": "00"}])
        assert result["complete"]
        self.mine()
        for mined in (txid, result["txid"]):
            assert_equal(self.mr.gettransaction(mined)["confirmations"], 1)

    def test_addresses_in_phase_a(self):
        self.log.info("New addresses are P2MR; another address type is refused")
        assert is_p2mr(self.mr.getnewaddress())
        assert is_p2mr(self.mr.getrawchangeaddress())
        assert is_p2mr(self.mr.getnewaddress("", "p2mr"))
        assert is_p2mr(self.mr.getrawchangeaddress("p2mr"))
        for address_type in OLD_TYPES:
            assert_raises_rpc_error(RPC_INVALID_PARAMETER, OUTPUT_ERROR, self.mr.getnewaddress, "", address_type)
            assert_raises_rpc_error(RPC_INVALID_PARAMETER, OUTPUT_ERROR, self.mr.getrawchangeaddress, address_type)

    def test_funding_in_phase_a(self):
        node = self.nodes[0]
        self.log.info("walletcreatefundedpsbt, send and fundrawtransaction refuse a P2TR or P2WPKH output")
        assert_raises_rpc_error(RPC_WALLET_ERROR, OUTPUT_ERROR, self.mr.walletcreatefundedpsbt, [], [{self.p2tr: Decimal("1")}])
        assert_raises_rpc_error(RPC_WALLET_ERROR, OUTPUT_ERROR, self.mr.send, [{self.p2tr: Decimal("1")}])
        raw = node.createrawtransaction([], [{self.p2wpkh: Decimal("1")}])
        assert_raises_rpc_error(RPC_WALLET_ERROR, OUTPUT_ERROR, self.mr.fundrawtransaction, raw)

        self.log.info("A change address of an older type is refused; change_type is overridden")
        destination = self.mr.getnewaddress()
        raw = node.createrawtransaction([], [{destination: Decimal("1")}])
        assert_raises_rpc_error(RPC_WALLET_ERROR, OUTPUT_ERROR, self.mr.fundrawtransaction, raw, {"changeAddress": self.p2wpkh})
        assert_raises_rpc_error(RPC_WALLET_ERROR, OUTPUT_ERROR, self.mr.walletcreatefundedpsbt, [], [{destination: Decimal("1")}], 0, {"changeAddress": self.p2wpkh})
        funded = self.mr.fundrawtransaction(raw, {"change_type": "bech32"})
        decoded = node.decoderawtransaction(funded["hex"])
        assert_equal(len(decoded["vout"]), 2)
        assert all(is_p2mr(out["scriptPubKey"]["address"]) for out in decoded["vout"])

    def test_bumpfee_in_phase_a(self):
        node = self.nodes[0]
        self.log.info("bumpfee keeps every output P2MR; psbtbumpfee refuses a P2WPKH output")
        txid = self.mr.sendtoaddress(self.mr.getnewaddress(), Decimal("1"))
        bumped = self.mr.bumpfee(txid)["txid"]
        outputs = self.outputs(self.mr, bumped)
        assert_equal(len(outputs), 2)
        assert all(is_p2mr(address) for address in outputs)
        assert_raises_rpc_error(RPC_WALLET_ERROR, OUTPUT_ERROR, self.mr.psbtbumpfee, bumped, {"outputs": [{self.p2wpkh: Decimal("1")}]})
        assert_equal(node.getrawmempool(), [bumped])
        self.mine()

    def test_wallet_without_p2mr_descriptors(self):
        node = self.nodes[0]
        self.log.info("A wallet without P2MR descriptors can make neither change nor addresses")
        destination = self.mr.getnewaddress()
        assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, CHANGE_ERROR, self.nomr.sendtoaddress, destination, Decimal("1"))
        assert_raises_rpc_error(RPC_WALLET_ERROR, CHANGE_ERROR, self.nomr.getrawchangeaddress)
        assert_raises_rpc_error(RPC_WALLET_ERROR, ADDRESS_ERROR, self.nomr.getnewaddress)
        assert_equal(node.getrawmempool(), [])

        self.log.info("After createwalletdescriptor \"p2mr\" it can")
        self.nomr.createwalletdescriptor("p2mr")
        txid = self.nomr.sendtoaddress(destination, Decimal("1"))
        assert all(is_p2mr(address) for address in self.outputs(self.nomr, txid))
        assert is_p2mr(self.nomr.getnewaddress())
        self.mine()
        assert_equal(self.nomr.gettransaction(txid)["confirmations"], 1)

    def test_migratetop2mr_in_phase_a(self):
        self.log.info("migratetop2mr still moves the coins at addresses of the older types")
        old = [coin for coin in self.mr.listunspent() if not is_p2mr(coin["address"])]
        assert old
        result = self.mr.migratetop2mr({"dry_run": False})
        assert_equal(result["remaining"], 0)
        assert result["complete"]
        assert result["transactions"]
        assert all(is_p2mr(transaction["address"]) for transaction in result["transactions"])
        self.mine()
        assert all(is_p2mr(coin["address"]) for coin in self.mr.listunspent())

    def test_node_without_pqsunset(self):
        self.log.info("On a node without pqsunset, at the same height, the wallet pays a P2WPKH address")
        node_off = self.nodes[1]
        assert_equal(node_off.getblockcount(), self.nodes[0].getblockcount())
        assert self.off.getnewaddress().startswith("bcrt1q")
        txid = self.off.sendtoaddress(self.p2wpkh, Decimal("1"))
        assert txid in node_off.getrawmempool()

    def prepare_phase_b(self):
        self.log.info("Restart node 0 with Phase B from height %d and -p2mrspend=schnorr", PHASE_B)
        node = self.nodes[0]
        self.restart_node(0, extra_args=[PQSUNSET_ON, f"-pqsunsetphasea={PHASE_A}", f"-pqsunsetphaseb={PHASE_B - PHASE_A}",
                                         f"-keypool={KEYPOOL}", "-changetype=bech32", "-p2mrspend=schnorr"])
        # The restart leaves node 0 without peers: node 1 has a transaction in its mempool that
        # node 0 refuses.
        self.sync_fun = self.no_op
        node.loadwallet("mr")
        node.loadwallet("frozen")
        self.mr = node.get_wallet_rpc("mr")
        self.frozen = node.get_wallet_rpc("frozen")
        assert_equal(node.getrawmempool(), [])

        self.log.info("In Phase A the wallet gets P2MR descriptors and P2MR coins; its P2WPKH coin stays")
        self.frozen.createwalletdescriptor("p2mr")
        (self.legacy,) = self.frozen.listunspent()
        assert self.legacy["address"].startswith("bcrt1q")
        self.mr.sendmany("", {self.frozen.getnewaddress(): Decimal("2") for _ in range(3)})
        self.mine(PHASE_B - 2 - node.getblockcount())
        assert_equal(len(self.frozen.listunspent()), 4)

        self.log.info("A PSBT that spends a P2MR coin gets a Schnorr signature, not finalized, before Phase B")
        # A coin of the wallet "mr", locked so that its other payments leave it for Phase B.
        coin = [coin for coin in self.mr.listunspent() if is_p2mr(coin["address"]) and coin["amount"] >= 2][0]
        # The fee rate pays for the larger witness of the SHRINCS leaf as well.
        funded = self.mr.walletcreatefundedpsbt([{"txid": coin["txid"], "vout": coin["vout"]}], [{self.mr.getnewaddress(): Decimal("1")}], 0, {"fee_rate": 50, "lockUnspents": True})
        partial = self.mr.walletprocesspsbt(psbt=funded["psbt"], finalize=False)
        assert not partial["complete"]
        (signature,) = node.decodepsbt(partial["psbt"])["inputs"][0]["taproot_script_path_sigs"]
        assert_equal(len(bytes.fromhex(signature["sig"])), SCHNORR_SIGNATURE_SIZE)
        self.schnorr_partial = partial["psbt"]
        finished = self.mr.walletprocesspsbt(psbt=funded["psbt"])
        assert finished["complete"]
        self.schnorr_finished = finished["hex"]

        self.log.info("A spend of the P2WPKH coin into P2MR is in the mempool when the next block is the last of Phase A")
        self.destination = self.mr.getnewaddress()
        self.pending = self.frozen.send(outputs=[{self.destination: Decimal("1")}], inputs=[self.legacy], add_inputs=False)["txid"]
        assert_equal(node.getrawmempool(), [self.pending])

        self.log.info("A payment from P2MR coins then still signs through the Schnorr leaf and pays for that leaf")
        self.p2mr_pending = self.mr.sendtoaddress(address=self.destination, amount=Decimal("1"), fee_rate=FEE_RATE)
        tx = self.mr.gettransaction(txid=self.p2mr_pending, verbose=True)
        for txin in tx["decoded"]["vin"]:
            assert_equal(len(bytes.fromhex(txin["txinwitness"][0])), SCHNORR_SIGNATURE_SIZE)
        assert -tx["fee"] * COIN <= FEE_RATE * (tx["decoded"]["vsize"] + 1), (tx["fee"], tx["decoded"]["vsize"])
        assert_equal(set(node.getrawmempool()), {self.pending, self.p2mr_pending})

        self.log.info("A block without them makes the next block the first of Phase B: the mempool is emptied")
        self.generateblock(node, self.miner_address, [], sync_fun=self.no_op)
        assert_equal(node.getblockcount(), PHASE_B - 1)
        assert_equal(node.getrawmempool(), [])

    def test_payment_in_phase_b(self):
        node = self.nodes[0]
        self.log.info(f"sendtoaddress spends a P2MR coin of the wallet's tree through the {self.phase_b_leaf} leaf whatever -p2mrspend says")
        txid = self.frozen.sendtoaddress(address=self.destination, amount=Decimal("1"), fee_rate=FEE_RATE)
        tx = self.frozen.gettransaction(txid=txid, verbose=True)
        assert txid in node.getrawmempool(), node.testmempoolaccept([tx["hex"]])
        for txin in tx["decoded"]["vin"]:
            assert_equal(len(bytes.fromhex(txin["txinwitness"][0])), self.phase_b_signature)

        self.log.info("Its fee is at least the fee rate times its size")
        entry = node.getmempoolentry(txid)
        assert entry["fees"]["base"] * COIN >= FEE_RATE * entry["vsize"], (entry["fees"]["base"], entry["vsize"])

        self.log.info(f"bumpfee replaces the dropped payment from P2MR coins with one through the {self.phase_b_leaf} leaf")
        bumped = self.mr.bumpfee(self.p2mr_pending, {"fee_rate": 2 * FEE_RATE})["txid"]
        tx = self.mr.gettransaction(txid=bumped, verbose=True)
        for txin in tx["decoded"]["vin"]:
            assert_equal(len(bytes.fromhex(txin["txinwitness"][0])), self.phase_b_signature)
        entry = node.getmempoolentry(bumped)
        assert entry["fees"]["base"] * COIN >= 2 * FEE_RATE * entry["vsize"], (entry["fees"]["base"], entry["vsize"])

        self.log.info("Both are mined in the first block of Phase B")
        self.mine()
        assert_equal(node.getblockcount(), PHASE_B)
        assert_equal(self.frozen.gettransaction(txid)["confirmations"], 1)
        assert_equal(self.mr.gettransaction(bumped)["confirmations"], 1)


    def test_frozen_coin_in_phase_b(self):
        node = self.nodes[0]
        legacy_input = [{"txid": self.legacy["txid"], "vout": self.legacy["vout"]}]
        self.log.info("bumpfee refuses the spend of the P2WPKH coin that the mempool dropped")
        assert_raises_rpc_error(RPC_WALLET_ERROR, FROZEN_ERROR, self.frozen.bumpfee, self.pending)
        assert_raises_rpc_error(RPC_WALLET_ERROR, FROZEN_ERROR, self.frozen.psbtbumpfee, self.pending)
        self.frozen.abandontransaction(self.pending)

        self.log.info("listunspent shows the P2WPKH coin as not spendable, getbalances counts it")
        coins = self.frozen.listunspent()
        (legacy,) = [coin for coin in coins if not is_p2mr(coin["address"])]
        assert_equal((legacy["txid"], legacy["vout"], legacy["spendable"]), (self.legacy["txid"], self.legacy["vout"], False))
        p2mr_coins = [coin for coin in coins if is_p2mr(coin["address"])]
        assert p2mr_coins and all(coin["spendable"] for coin in p2mr_coins)
        p2mr_balance = sum(coin["amount"] for coin in p2mr_coins)
        assert_equal(self.frozen.getbalances()["mine"]["trusted"], p2mr_balance + self.legacy["amount"])

        self.log.info("No command selects it: a payment larger than the P2MR coins fails")
        amount = p2mr_balance + Decimal("1")
        assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds", self.frozen.sendtoaddress, self.destination, amount)
        raw = node.createrawtransaction([], [{self.destination: amount}])
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Insufficient funds", self.frozen.fundrawtransaction, raw, {"add_inputs": True})
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Insufficient funds", self.frozen.send, [{self.destination: amount}])

        self.log.info("Named as an input, it is refused")
        raw = node.createrawtransaction(legacy_input, [{self.destination: Decimal("1")}])
        assert_raises_rpc_error(RPC_WALLET_ERROR, FROZEN_ERROR, self.frozen.fundrawtransaction, raw)
        assert_raises_rpc_error(RPC_WALLET_ERROR, FROZEN_ERROR, self.frozen.send, [{self.destination: Decimal("1")}], inputs=legacy_input)
        assert_raises_rpc_error(RPC_WALLET_ERROR, FROZEN_ERROR, self.frozen.walletcreatefundedpsbt, legacy_input, [{self.destination: Decimal("1")}])
        assert_raises_rpc_error(RPC_INVALID_PARAMETER, FROZEN_ERROR, self.frozen.sendall, [self.destination], inputs=legacy_input)
        assert_equal(node.getrawmempool(), [])

    def test_signing_in_phase_b(self):
        node = self.nodes[0]
        legacy_input = [{"txid": self.legacy["txid"], "vout": self.legacy["vout"]}]
        outputs = [{self.destination: self.legacy["amount"] - Decimal("0.001")}]
        self.log.info("signrawtransactionwithwallet and walletprocesspsbt do not complete a spend of the P2WPKH coin")
        signed = self.frozen.signrawtransactionwithwallet(node.createrawtransaction(legacy_input, outputs))
        assert not signed["complete"]
        assert_equal([error["error"] for error in signed["errors"]], [SUNSET_SCRIPT_ERROR])
        processed = self.frozen.walletprocesspsbt(node.createpsbt(legacy_input, outputs))
        assert not processed["complete"]
        assert "hex" not in processed

        self.log.info(f"They complete a spend of a P2MR coin of the wallet's tree, through the {self.phase_b_leaf} leaf")
        coin = [coin for coin in self.frozen.listunspent() if is_p2mr(coin["address"])][0]
        p2mr_input = [{"txid": coin["txid"], "vout": coin["vout"]}]
        outputs = [{self.destination: coin["amount"] - Decimal("0.001")}]
        signed = self.frozen.signrawtransactionwithwallet(node.createrawtransaction(p2mr_input, outputs))
        processed = self.frozen.walletprocesspsbt(node.createpsbt(p2mr_input, outputs))
        for hex_tx in (signed["hex"], processed["hex"]):
            assert_equal(len(bytes.fromhex(node.decoderawtransaction(hex_tx)["vin"][0]["txinwitness"][0])), self.phase_b_signature)
            assert node.testmempoolaccept([hex_tx])[0]["allowed"]
        assert signed["complete"] and processed["complete"]

        self.log.info("signrawtransactionwithwallet keeps a finished spend through the Schnorr leaf, which is not complete")
        signed = self.mr.signrawtransactionwithwallet(self.schnorr_finished)
        assert not signed["complete"]
        assert_equal([error["error"] for error in signed["errors"]], [SUNSET_SCRIPT_ERROR])
        assert_equal(signed["hex"], self.schnorr_finished)

        self.log.info(f"walletprocesspsbt completes the PSBT with the Schnorr signature through the {self.phase_b_leaf} leaf")
        processed = self.mr.walletprocesspsbt(self.schnorr_partial)
        final_witness = node.decodepsbt(processed["psbt"])["inputs"][0].get("final_scriptwitness", [])
        assert processed["complete"], f"final witness element sizes {[len(element) // 2 for element in final_witness]}"
        assert_equal(len(bytes.fromhex(node.decoderawtransaction(processed["hex"])["vin"][0]["txinwitness"][0])), self.phase_b_signature)
        assert node.testmempoolaccept([processed["hex"]])[0]["allowed"]

    def test_migratetop2mr_in_phase_b(self):
        self.log.info("migratetop2mr fails while a coin outside P2MR remains")
        assert_raises_rpc_error(RPC_WALLET_ERROR, FROZEN_ERROR, self.frozen.migratetop2mr)
        assert_raises_rpc_error(RPC_WALLET_ERROR, FROZEN_ERROR, self.frozen.migratetop2mr, {"dry_run": False})

    def test_sendall_in_phase_b(self):
        node = self.nodes[0]
        self.log.info("sendall moves the P2MR coins and leaves the P2WPKH coin")
        result = self.frozen.sendall(recipients=[self.destination], fee_rate=FEE_RATE)
        assert result["complete"]
        entry = node.getmempoolentry(result["txid"])
        assert entry["fees"]["base"] * COIN >= FEE_RATE * entry["vsize"]
        (legacy,) = self.frozen.listunspent(minconf=0)
        assert_equal((legacy["txid"], legacy["vout"], legacy["spendable"]), (self.legacy["txid"], self.legacy["vout"], False))
        self.mine()
        assert_equal(self.frozen.gettransaction(result["txid"])["confirmations"], 1)
        assert_equal(self.frozen.getbalances()["mine"]["trusted"], self.legacy["amount"])

    def test_shrincs_in_phase_b(self):
        self.log.info("With pqshrincs active, Phase B signs a three-leaf coin through its SHRINCS leaf and a two-leaf coin through its SLH-DSA leaf, whatever -p2mrspend says")
        node = self.nodes[0]
        self.restart_node(0, extra_args=[PQSUNSET_ON, f"-pqsunsetphasea={PHASE_A}", f"-pqsunsetphaseb={PHASE_B - PHASE_A}",
                                         f"-keypool={KEYPOOL}", "-changetype=bech32", "-p2mrspend=schnorr"])
        node.loadwallet("mr")
        self.mr = node.get_wallet_rpc("mr")
        node.createwallet("shrincs", blank=True)
        wallet = node.get_wallet_rpc("shrincs")
        # Two-leaf addresses first, as a wallet made before SHRINCS has them, then three-leaf ones
        # (not with pqshrincs off: the wallet refuses a descriptor with shrincs() keys then).
        addresses = {}
        for three_leaf in (False,) if self.options.pqshrincsoff else (False, True):
            master = ExtendedPrivateKey.from_seed(random.randbytes(32))
            fp, account = master._fingerprint().hex(), master.derive_path("360h/1h/0h").to_string()
            request = []
            for internal in (0, 1):
                pk = f"pk([{fp}/360h/1h/0h]{account}/{internal}/*)"
                slh = f"slh({master.to_string()}/360h/1h/1h/{internal}h/*h)"
                tree = f"{{{pk},{{shrincs({master.to_string()}/360h/1h/3h/{internal}h/*h),{slh}}}}}" if three_leaf else f"{{{pk},{slh}}}"
                request.append({"desc": descsum_create(f"mr({tree})"), "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, 3]})
            assert all(r["success"] for r in wallet.importdescriptors(request))
            addresses[wallet.getnewaddress("", "p2mr")] = "shrincs" if three_leaf else "slhdsa"
        self.mr.sendmany("", {address: Decimal("1") for address in addresses})
        self.mine()

        result = wallet.sendall(recipients=[self.destination], fee_rate=FEE_RATE)
        assert result["complete"]
        tx = tx_from_hex(wallet.gettransaction(result["txid"])["hex"])
        leaves = {}
        for txin, wit in zip(tx.vin, tx.wit.vtxinwit):
            spent = wallet.gettransaction(f"{txin.prevout.hash:064x}", False, True)["decoded"]["vout"][txin.prevout.n]["scriptPubKey"]["address"]
            sig, leaf, control = wit.scriptWitness.stack
            leaves[spent] = ({OP_CHECKSHRINCS: "shrincs", OP_CHECKSLHDSA: "slhdsa"}[leaf[-1]], len(sig), len(control))
        # The three-leaf tree has its SHRINCS and SLH-DSA leaves at depth 2: a control block of 65 bytes.
        assert_equal(leaves, {address: (kind, SHRINCS_SIGNATURE_SIZE, 65) if kind == "shrincs" else (kind, SLHDSA_SIGNATURE_SIZE, 33) for address, kind in addresses.items()})
        entry = node.getmempoolentry(result["txid"])
        assert entry["fees"]["base"] * COIN >= FEE_RATE * entry["vsize"], (entry["fees"]["base"], entry["vsize"])
        self.mine()
        assert_equal(wallet.gettransaction(result["txid"])["confirmations"], 1)

        self.log.info("walletprocesspsbt and bumpfee also map a two-leaf coin to its SLH-DSA leaf in Phase B")
        node.createwallet("two_leaf", blank=True)
        two_leaf = node.get_wallet_rpc("two_leaf")
        master = ExtendedPrivateKey.from_seed(random.randbytes(32))
        fp, account = master._fingerprint().hex(), master.derive_path("360h/1h/0h").to_string()
        request = [{"desc": descsum_create(f"mr({{pk([{fp}/360h/1h/0h]{account}/{internal}/*),slh({master.to_string()}/360h/1h/1h/{internal}h/*h)}})"),
                    "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, 3]} for internal in (0, 1)]
        assert all(r["success"] for r in two_leaf.importdescriptors(request))
        self.mr.sendmany("", {two_leaf.getnewaddress("", "p2mr"): Decimal("1") for _ in range(2)})
        self.mine()
        psbt = two_leaf.walletcreatefundedpsbt([], [{self.destination: Decimal("0.5")}], 0, {"fee_rate": FEE_RATE})["psbt"]
        processed = two_leaf.walletprocesspsbt(psbt)
        assert processed["complete"]
        self.check_two_leaf_spend(processed["hex"])
        accepted = node.testmempoolaccept([processed["hex"]])[0]
        assert accepted["allowed"], accepted
        assert accepted["fees"]["base"] * COIN >= FEE_RATE * accepted["vsize"], (accepted["fees"]["base"], accepted["vsize"])
        txid = two_leaf.sendtoaddress(address=self.destination, amount=Decimal("0.5"), fee_rate=FEE_RATE)
        bumped = two_leaf.bumpfee(txid, {"fee_rate": 2 * FEE_RATE})["txid"]
        self.check_two_leaf_spend(two_leaf.gettransaction(bumped)["hex"])
        entry = node.getmempoolentry(bumped)
        assert entry["fees"]["base"] * COIN >= 2 * FEE_RATE * entry["vsize"], (entry["fees"]["base"], entry["vsize"])
        self.mine()
        assert_equal(two_leaf.gettransaction(bumped)["confirmations"], 1)
        if self.options.pqshrincsoff:
            return

        self.log.info("A three-leaf coin whose SHRINCS private key the wallet does not hold is spent in Phase B through its SLH-DSA leaf, whose key it holds")
        node.createwallet("shrincs_public", blank=True)
        public = node.get_wallet_rpc("shrincs_public")
        self.mr.sendtoaddress(self.import_public_shrincs(public), Decimal("1"))
        self.mine()
        result = public.sendall(recipients=[self.destination], fee_rate=FEE_RATE)
        assert result["complete"]
        self.check_slhdsa_spend(node, public, result["txid"])
        self.mine()
        assert_equal(public.gettransaction(result["txid"])["confirmations"], 1)

        self.log.info("The same with -p2mrspend=shrincs outside Phase B (node 1, without pqsunset)")
        node_off = self.nodes[1]
        self.restart_node(1, extra_args=[f"-keypool={KEYPOOL}", "-p2mrspend=shrincs"])
        off = node_off.get_wallet_rpc(self.default_wallet_name)
        node_off.createwallet("shrincs_public", blank=True)
        public = node_off.get_wallet_rpc("shrincs_public")
        off.sendtoaddress(self.import_public_shrincs(public), Decimal("1"))
        self.generatetoaddress(node_off, 1, off.getnewaddress(), sync_fun=self.no_op)
        result = public.sendall(recipients=[off.getnewaddress()], fee_rate=FEE_RATE)
        assert result["complete"]
        self.check_slhdsa_spend(node_off, public, result["txid"])
        self.generatetoaddress(node_off, 1, off.getnewaddress(), sync_fun=self.no_op)
        assert_equal(public.gettransaction(result["txid"])["confirmations"], 1)

    def import_public_shrincs(self, wallet):
        """Import mr({pk(K),{shrincs(S),slh(H)}}) with the private keys of K and H and only the public
        key of S, which a wallet with private keys accepts with a warning. Return its first address."""
        master = ExtendedPrivateKey.from_seed(random.randbytes(32))
        other = ExtendedPrivateKey.from_seed(random.randbytes(32))
        shrincs_pubkey = shrincs_from_bip32_child(other.derive_path("360h/1h/3h/0h/0h").key.get_bytes())[1].hex()
        fp, account = master._fingerprint().hex(), master.derive_path("360h/1h/0h").to_string()
        request = []
        for internal in (0, 1):
            pk = f"pk([{fp}/360h/1h/0h]{account}/{internal}/*)"
            slh = f"slh({master.to_string()}/360h/1h/1h/{internal}h/*h)"
            request.append({"desc": descsum_create(f"mr({{{pk},{{shrincs({shrincs_pubkey}),{slh}}}}})"), "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, 3]})
        for r in wallet.importdescriptors(request):
            assert r["success"], r
            assert any("Not all private keys provided" in w for w in r["warnings"]), r
        return wallet.getnewaddress("", "p2mr")

    def check_two_leaf_spend(self, hex_tx):
        """Every input of `hex_tx` is signed through the SLH-DSA leaf of a two-leaf tree, at depth 1."""
        tx = tx_from_hex(hex_tx)
        assert tx.vin
        for wit in tx.wit.vtxinwit:
            sig, leaf, control = wit.scriptWitness.stack
            assert_equal((leaf[-1], len(sig), len(control)), (OP_CHECKSLHDSA, SLHDSA_SIGNATURE_SIZE, 33))

    def check_slhdsa_spend(self, node, wallet, txid):
        """The one input of `txid` is signed through the SLH-DSA leaf at depth 2, and its fee is at
        least the fee rate times its size."""
        tx = tx_from_hex(wallet.gettransaction(txid)["hex"])
        ((sig, leaf, control),) = [wit.scriptWitness.stack for wit in tx.wit.vtxinwit]
        assert_equal((leaf[-1], len(sig), len(control)), (OP_CHECKSLHDSA, SLHDSA_SIGNATURE_SIZE, 65))
        entry = node.getmempoolentry(txid)
        assert entry["fees"]["base"] * COIN >= FEE_RATE * entry["vsize"], (entry["fees"]["base"], entry["vsize"])


if __name__ == '__main__':
    WalletPQSunsetTest(__file__).main()
