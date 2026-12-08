#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test migratetop2mr, which moves the coins of a wallet to P2MR (BIP 360) addresses.

The command sends nothing unless it is told to. Before a coin moves, the wallet shows that it
can spend from the address that the coin goes to, through the Schnorr leaf, through the SLH-DSA
leaf and, if its tree has one, through the SHRINCS leaf. A backup of the wallet from before it had
P2MR addresses finds the coins again.

Node 0 has pqshrincs active, as by default on regtest, so the wallets that it makes have
three-leaf addresses; the last test also moves coins to a two-leaf address. With --pqshrincsoff
the wallets make two-leaf addresses, and the last test moves coins to a two-leaf address only.
"""

from decimal import Decimal
import os
import random

from test_framework.authproxy import JSONRPCException
from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.messages import COIN
from test_framework.shrincs import derive_from_bip32_child
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)
from test_framework.wallet_util import WalletUnlock, generate_keypair

PQ_OFF = "-vbparams=pq:-2:9223372036854775807"
KEYPOOL = 10
FEE_RATE = 10  # sat/vB
RPC_TYPE_ERROR = -3
RPC_WALLET_ERROR = -4
RPC_INVALID_PARAMETER = -8
RPC_WALLET_UNLOCK_NEEDED = -13
PASSPHRASE = "a passphrase"
ADDRESS_TYPES = ["legacy", "p2sh-segwit", "bech32", "bech32m"]


def mr_descriptors(wallet):
    return [d for d in wallet.listdescriptors()["descriptors"] if d["desc"].startswith("mr(")]


def next_addresses(wallet):
    """Which address each P2MR descriptor gives out next."""
    return {d["desc"]: d["next_index"] for d in mr_descriptors(wallet)}


def is_p2mr(coin):
    return coin["scriptPubKey"].startswith("5220") and len(coin["scriptPubKey"]) == 68


class WalletP2MRMigrateTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.extra_args = [
            [f"-keypool={KEYPOOL}"],
            [f"-keypool={KEYPOOL}", PQ_OFF],
            [f"-keypool={KEYPOOL}", "-p2mrspend=slhdsa"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_cli()

    def run_test(self):
        self.make_wallet()
        self.test_refusals()
        self.test_dry_run()
        self.test_migration()
        self.test_what_was_left()
        self.test_backup_from_before()
        self.test_stop_at_first_failure()
        self.test_small_coins()
        self.test_default_batch_size()
        self.test_immature_coinbase()
        self.test_destination_is_checked()
        self.test_coin_that_cannot_be_signed_for()
        self.test_coins_that_count()
        self.test_backup_and_a_row_of_unused_addresses()
        self.test_wallet_that_does_not_broadcast()
        self.test_transaction_that_the_mempool_refuses()
        self.test_three_leaf_destination()

    def unspent(self, wallet):
        """All coins of the wallet, the locked ones too, by outpoint."""
        coins = {(coin["txid"], coin["vout"]): coin for coin in wallet.listunspent(0)}
        for locked in wallet.listlockunspent():
            out = wallet.gettxout(locked["txid"], locked["vout"])
            coins[(locked["txid"], locked["vout"])] = {"txid": locked["txid"], "vout": locked["vout"], "amount": out["value"], "scriptPubKey": out["scriptPubKey"]["hex"], "confirmations": out["confirmations"]}
        return coins

    def make_wallet(self):
        self.log.info("A wallet with 30 coins at addresses of the four older types, a locked coin and an unconfirmed coin")
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("old")
        wallet = node.get_wallet_rpc("old")
        outputs = {wallet.getnewaddress("", ADDRESS_TYPES[i % 4]): Decimal("0.1") + i * Decimal("0.001") for i in range(30)}
        locked_address = wallet.getnewaddress()
        outputs[locked_address] = Decimal("0.5")
        default.sendmany("", outputs)
        self.generate(node, 1)
        (self.locked,) = [{"txid": coin["txid"], "vout": coin["vout"]} for coin in wallet.listunspent() if coin["address"] == locked_address]
        wallet.lockunspent(False, [self.locked])
        self.unconfirmed_txid = default.sendtoaddress(wallet.getnewaddress(), Decimal("0.7"))
        node.syncwithvalidationinterfacequeue()
        assert_equal(len(wallet.listunspent(1)), 30)
        assert_equal(len(self.unspent(wallet)), 32)
        self.wallet = wallet
        self.movable = sum(Decimal("0.1") + i * Decimal("0.001") for i in range(30))

        # The backup that is restored at the end: the wallet has no P2MR addresses yet.
        self.backup = os.path.join(node.datadir_path, "old.bak")
        wallet.backupwallet(self.backup)

    def test_refusals(self):
        node, node_off, _ = self.nodes
        wallet = self.wallet
        self.log.info("Nothing is moved by a wallet that has no P2MR addresses")
        assert_raises_rpc_error(RPC_WALLET_ERROR, 'This wallet has no P2MR addresses. Make them with createwalletdescriptor "p2mr" first.', wallet.migratetop2mr)
        assert_raises_rpc_error(RPC_WALLET_ERROR, 'This wallet has no P2MR addresses. Make them with createwalletdescriptor "p2mr" first.', wallet.migratetop2mr, {"dry_run": False})

        self.log.info("Nor on a node where the deployment is not active")
        off = node_off.get_wallet_rpc(self.default_wallet_name)
        assert_raises_rpc_error(RPC_WALLET_ERROR, "P2MR addresses are not available: the pq deployment is not active", off.migratetop2mr)
        assert_raises_rpc_error(RPC_WALLET_ERROR, "P2MR addresses are not available: the pq deployment is not active", off.migratetop2mr, {"dry_run": False})
        # That is the answer whatever the options are.
        for options in ({"max_inputs": 0}, {"no_such_option": 1}, {"dry_run": "false"}):
            assert_raises_rpc_error(RPC_WALLET_ERROR, "P2MR addresses are not available: the pq deployment is not active", off.migratetop2mr, options)
        # The list of commands is the one of Bitcoin Core v32.1. The command has its own help, and
        # is in what a call for the hidden commands gets.
        assert "migratetop2mr" not in off.help()
        assert "Move the coins of this wallet to P2MR (BIP 360) addresses" in off.help("migratetop2mr")
        assert "migratetop2mr" not in [method["name"] for method in off.getopenrpcinfo()["methods"]]
        assert "migratetop2mr" in [method["name"] for method in off.getopenrpcinfo(True)["methods"]]
        assert "migratetop2mr" in str(off.help("dump_all_command_conversions"))

        self.log.info("Nor by a locked wallet, which cannot show that it can spend from the new addresses")
        node.createwallet("encrypted", passphrase=PASSPHRASE)
        encrypted = node.get_wallet_rpc("encrypted")
        with WalletUnlock(encrypted, PASSPHRASE):
            encrypted.createwalletdescriptor("p2mr")
        assert_raises_rpc_error(RPC_WALLET_UNLOCK_NEEDED, "Please enter the wallet passphrase with walletpassphrase first", encrypted.migratetop2mr)
        with WalletUnlock(encrypted, PASSPHRASE):
            assert_equal(encrypted.migratetop2mr(), {"transactions": [], "remaining": 0, "complete": True, "dry_run": True})
        encrypted.unloadwallet()

        self.log.info("Nor by a wallet without private keys")
        wallet.createwalletdescriptor("p2mr")
        path = os.path.join(node.datadir_path, "watch_only.dat")
        wallet.exportwatchonlywallet(path)
        node.restorewallet("watch_only", path)
        watch_only = node.get_wallet_rpc("watch_only")
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Error: Private keys are disabled for this wallet", watch_only.migratetop2mr)
        watch_only.unloadwallet()

        self.log.info("The options are checked")
        assert_raises_rpc_error(RPC_INVALID_PARAMETER, "max_inputs must be at least 1", wallet.migratetop2mr, {"max_inputs": 0})
        assert_raises_rpc_error(RPC_TYPE_ERROR, "Unexpected key no_such_option", wallet.migratetop2mr, {"no_such_option": 1})
        assert_raises_rpc_error(RPC_TYPE_ERROR, "JSON value of type string for field dry_run is not of expected type bool", wallet.migratetop2mr, {"dry_run": "false"})

    def test_dry_run(self):
        self.log.info("Without dry_run=false the command says what it would do and sends nothing")
        node = self.nodes[0]
        wallet = self.wallet
        before = self.unspent(wallet)
        descriptors = next_addresses(wallet)
        mempool = node.getrawmempool()
        for options in ({}, {"dry_run": True}):
            result = wallet.migratetop2mr(options) if options else wallet.migratetop2mr()
            assert_equal((result["dry_run"], result["remaining"], result["complete"]), (True, 2, False))
            (transaction,) = result["transactions"]
            assert_equal(transaction["inputs"], 30)
            assert_equal(transaction["amount"] + transaction["fee"], self.movable)
            assert_greater_than(transaction["fee"], 0)
            assert "txid" not in transaction
            info = wallet.getaddressinfo(transaction["address"])
            assert_equal((info["ismine"], info["witness_version"]), (True, 2))
        # Twice the same answer, and nothing has changed: no transaction, no coin, no address used.
        assert_equal(wallet.migratetop2mr(), result)
        assert_equal(node.getrawmempool(), mempool)
        assert_equal(self.unspent(wallet), before)
        assert_equal(next_addresses(wallet), descriptors)

        # With at most 12 inputs in a transaction: three transactions, to three addresses.
        result = wallet.migratetop2mr({"max_inputs": 12, "fee_rate": FEE_RATE})
        assert_equal([t["inputs"] for t in result["transactions"]], [12, 12, 6])
        assert_equal(len({t["address"] for t in result["transactions"]}), 3)
        assert_equal(sum(t["amount"] + t["fee"] for t in result["transactions"]), self.movable)
        assert_equal(node.getrawmempool(), mempool)
        assert_equal(next_addresses(wallet), descriptors)

        # A limit that does not fit in 32 bits: all the coins in one transaction.
        (transaction,) = wallet.migratetop2mr({"max_inputs": 2**32})["transactions"]
        assert_equal(transaction["inputs"], 30)

        # bitcoin-cli gives the same answer, with the options by name and as one object.
        cli = node.cli("-rpcwallet=old")
        assert_equal(cli.migratetop2mr(dry_run=True, max_inputs=12, fee_rate=FEE_RATE), result)
        assert_equal(cli.migratetop2mr({"dry_run": True, "max_inputs": 12, "fee_rate": FEE_RATE}), result)
        assert_equal(next_addresses(wallet), descriptors)

    def test_migration(self):
        self.log.info("With dry_run=false the confirmed coins move, 12 in a transaction")
        node = self.nodes[0]
        wallet = self.wallet
        before = self.unspent(wallet)
        total_before = sum(coin["amount"] for coin in before.values())
        result = wallet.migratetop2mr({"dry_run": False, "max_inputs": 12, "fee_rate": FEE_RATE})
        assert_equal((result["dry_run"], result["remaining"], result["complete"]), (False, 2, False))
        assert_equal([t["inputs"] for t in result["transactions"]], [12, 12, 6])
        assert_equal(sorted(node.getrawmempool()), sorted([self.unconfirmed_txid] + [t["txid"] for t in result["transactions"]]))
        spent = set()
        for transaction in result["transactions"]:
            sent = wallet.gettransaction(txid=transaction["txid"], verbose=True)
            decoded = sent["decoded"]
            # One output, to a P2MR address of the wallet that no other transaction pays to.
            (output,) = decoded["vout"]
            assert_equal((output["scriptPubKey"]["address"], output["value"]), (transaction["address"], transaction["amount"]))
            assert_equal(output["scriptPubKey"]["type"], "witness_v2_p2mr")
            assert_equal(len(decoded["vin"]), transaction["inputs"])
            assert_equal(-sent["fee"], transaction["fee"])
            # The fee is for the size of the transaction, or for up to a byte more for each signature.
            fee_sat = int(transaction["fee"] * COIN)
            assert decoded["vsize"] * FEE_RATE <= fee_sat <= (decoded["vsize"] + transaction["inputs"]) * FEE_RATE, (decoded["vsize"], fee_sat)
            spent.update((vin["txid"], vin["vout"]) for vin in decoded["vin"])
        assert_equal(len({t["address"] for t in result["transactions"]}), 3)
        # Exactly the 30 confirmed coins that were not locked are spent.
        assert_equal(spent, {outpoint for outpoint, coin in before.items() if coin["confirmations"] > 0 and outpoint != (self.locked["txid"], self.locked["vout"])})
        assert_equal(len(spent), 30)

        fees = sum(t["fee"] for t in result["transactions"])
        after = self.unspent(wallet)
        assert_equal(sum(coin["amount"] for coin in after.values()), total_before - fees)
        # The wallet counts on its own unconfirmed transactions, and on the locked coin.
        balances = wallet.getbalances()["mine"]
        assert_equal((balances["trusted"], balances["untrusted_pending"]), (self.movable - fees + Decimal("0.5"), Decimal("0.7")))

        self.generate(node, 1)
        after = self.unspent(wallet)
        assert_equal(sum(coin["amount"] for coin in after.values()), total_before - fees)
        others = {outpoint for outpoint, coin in after.items() if not is_p2mr(coin)}
        assert_equal(len(after), 5)
        assert_equal(len(others), 2)
        assert (self.locked["txid"], self.locked["vout"]) in others
        assert_equal({outpoint[0] for outpoint in others}, {self.locked["txid"], self.unconfirmed_txid})
        self.migrated = self.movable - fees

    def test_what_was_left(self):
        self.log.info("A second call moves the coin that was not confirmed, a third the coin that was locked")
        node = self.nodes[0]
        wallet = self.wallet
        result = wallet.migratetop2mr()
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([1], 1, False))
        result = wallet.migratetop2mr({"dry_run": False, "fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([1], 1, False))
        self.migrated += result["transactions"][0]["amount"]
        self.generate(node, 1)

        # Nothing to do while the last coin is locked.
        assert_equal(wallet.migratetop2mr({"dry_run": False}), {"transactions": [], "remaining": 1, "complete": False, "dry_run": False})
        wallet.lockunspent(True, [self.locked])
        result = wallet.migratetop2mr({"dry_run": False, "fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([1], 0, True))
        self.migrated += result["transactions"][0]["amount"]
        self.generate(node, 1)

        assert_equal(wallet.migratetop2mr({"dry_run": False}), {"transactions": [], "remaining": 0, "complete": True, "dry_run": False})
        coins = wallet.listunspent()
        assert_equal(len(coins), 5)
        assert all(is_p2mr(coin) for coin in coins)
        assert_equal(wallet.getbalance(), self.migrated)

    def test_backup_from_before(self):
        self.log.info("A backup from before the wallet had P2MR addresses finds the coins and spends them")
        node, _, node_restore = self.nodes
        self.sync_blocks()
        node_restore.restorewallet("restored", self.backup)
        restored = node_restore.get_wallet_rpc("restored")
        assert_equal(mr_descriptors(restored), [])
        # It sees its coins leave, to addresses that it does not know.
        assert_equal(restored.getbalance(), 0)
        restored.createwalletdescriptor("p2mr")
        assert_equal(sorted(d["desc"] for d in mr_descriptors(restored)), sorted(d["desc"] for d in mr_descriptors(self.wallet)))
        restored.rescanblockchain()
        assert_equal(restored.getbalance(), self.migrated)
        assert_equal(restored.migratetop2mr(), {"transactions": [], "remaining": 0, "complete": True, "dry_run": True})

        # This node spends through the SLH-DSA leaf, at depth 2 of the three-leaf tree that the
        # wallet makes while pqshrincs is active: the control block has two hashes. With pqshrincs
        # off the tree has two leaves: one hash.
        destination = node.get_wallet_rpc(self.default_wallet_name).getnewaddress()
        txid = restored.sendall(recipients=[destination], fee_rate=FEE_RATE)["txid"]
        decoded = restored.gettransaction(txid=txid, verbose=True)["decoded"]
        assert_equal(len(decoded["vin"]), 5)
        for vin in decoded["vin"]:
            assert_equal([len(item) // 2 for item in vin["txinwitness"]], [7856, 34, 33 if self.options.pqshrincsoff else 65])
        self.generate(node_restore, 1)
        assert_equal(restored.gettransaction(txid)["confirmations"], 1)
        assert_equal(restored.getbalance(), 0)
        assert_equal(self.wallet.getbalance(), 0)

    def test_stop_at_first_failure(self):
        self.log.info("The call stops at the first transaction that cannot be made, and says what was sent")
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("stops")
        wallet = node.get_wallet_rpc("stops")
        wallet.createwalletdescriptor("p2mr")
        # Two coins that are cheap to spend, then two that cost more than twice as much, then
        # two cheap ones again. The oldest go first.
        for address_type in ("bech32m", "legacy", "bech32m"):
            default.sendmany("", {wallet.getnewaddress("", address_type): 1, wallet.getnewaddress("", address_type): 1})
            self.generate(node, 1)
        (internal,) = [d["desc"] for d in mr_descriptors(wallet) if d["internal"]]
        assert_equal(next_addresses(wallet)[internal], 0)

        # At this fee rate the first transaction pays less than -maxtxfee (0.1) and the second
        # more. The third would pay less again, and is not made.
        options = {"max_inputs": 2, "fee_rate": 40000}
        too_much = "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)"
        dry = wallet.migratetop2mr(options)
        assert_equal((len(dry["transactions"]), dry["remaining"], dry["complete"], dry["error"]), (1, 4, False, too_much))
        assert_equal(next_addresses(wallet)[internal], 0)

        result = wallet.migratetop2mr(options | {"dry_run": False})
        (sent,) = result["transactions"]
        assert_equal((result["remaining"], result["complete"], result["error"]), (4, False, too_much))
        assert_equal((sent["inputs"], sent["address"], sent["amount"], sent["fee"]), (2, dry["transactions"][0]["address"], dry["transactions"][0]["amount"], dry["transactions"][0]["fee"]))
        assert_greater_than(Decimal("0.1"), sent["fee"])
        assert_equal(node.getrawmempool(), [sent["txid"]])
        # One address was used. The one for the transaction that was not made is given out next.
        assert_equal(next_addresses(wallet)[internal], 1)

        # With nothing sent, the reason is an error.
        assert_raises_rpc_error(RPC_WALLET_ERROR, too_much, wallet.migratetop2mr, options | {"dry_run": False})
        assert_raises_rpc_error(RPC_WALLET_ERROR, too_much, wallet.migratetop2mr, options)
        assert_equal(next_addresses(wallet)[internal], 1)
        assert_raises_rpc_error(RPC_INVALID_PARAMETER, "is lower than the minimum fee rate setting", wallet.migratetop2mr, {"fee_rate": 0.1})

        result = wallet.migratetop2mr({"dry_run": False, "fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([4], 0, True))
        assert "error" not in result
        assert_equal(next_addresses(wallet)[internal], 2)
        self.generate(node, 1)
        assert all(is_p2mr(coin) for coin in wallet.listunspent())
        assert_equal(len(wallet.listunspent()), 2)

    def test_small_coins(self):
        self.log.info("A coin that is worth less than a transaction that moves it stays where it is")
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        wallet = node.get_wallet_rpc("stops")
        # At 10 sat/vB a transaction that moves one such coin costs 1,220 sat (122 vB), and the
        # output must hold 330 sat.
        default.sendmany("", {wallet.getnewaddress("", "bech32"): Decimal("0.00001549"), wallet.getnewaddress("", "bech32"): Decimal("0.00001550")})
        self.generate(node, 1)
        for max_inputs in (1, 200):
            result = wallet.migratetop2mr({"fee_rate": FEE_RATE, "max_inputs": max_inputs})
            assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([1], 1, False))
            assert "error" not in result
        result = wallet.migratetop2mr({"dry_run": False, "fee_rate": FEE_RATE, "max_inputs": 1})
        (sent,) = result["transactions"]
        assert_equal((sent["inputs"], result["remaining"], result["complete"]), (1, 1, False))
        decoded = wallet.gettransaction(txid=sent["txid"], verbose=True)["decoded"]
        assert_equal(decoded["vin"][0]["txinwitness"][0][-2:], "01")
        # The coin of 1,550 sat: 1,220 sat of fee, and the 330 sat that the output must hold.
        assert_equal((sent["fee"], sent["amount"]), (Decimal("0.00001220"), Decimal("0.00000330")))
        (left,) = [coin for coin in wallet.listunspent(0) if not is_p2mr(coin)]
        assert_equal(left["amount"], Decimal("0.00001549"))
        self.generate(node, 1)
        # At a lower fee rate the other coin moves too.
        result = wallet.migratetop2mr({"dry_run": False, "fee_rate": 1})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([1], 0, True))

    def test_default_batch_size(self):
        self.log.info("Without max_inputs a transaction spends at most 200 coins")
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("many")
        wallet = node.get_wallet_rpc("many")
        wallet.createwalletdescriptor("p2mr")
        default.sendmany("", {wallet.getnewaddress("", "bech32"): Decimal("0.001") for _ in range(201)})
        self.generate(node, 1)
        result = wallet.migratetop2mr({"fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([200, 1], 0, True))
        wallet.unloadwallet()

    def test_immature_coinbase(self):
        self.log.info("A block reward that cannot be spent yet stays, and is counted")
        node = self.nodes[0]
        wallet = node.get_wallet_rpc("stops")
        (block,) = self.generatetoaddress(node, 1, wallet.getnewaddress("", "bech32"))
        reward = node.getblock(block)["tx"][0]
        assert_greater_than(wallet.getbalances()["mine"]["immature"], 0)
        for dry_run in (True, False):
            result = wallet.migratetop2mr({"dry_run": dry_run, "fee_rate": FEE_RATE})
            assert_equal((result["transactions"], result["remaining"], result["complete"]), ([], 1, False))
        assert_equal(node.getrawmempool(), [])
        # At 100 confirmations the wallet does not spend it yet; at 101 it does.
        self.generate(node, 99)
        assert_equal(wallet.gettransaction(reward)["confirmations"], 100)
        result = wallet.migratetop2mr({"fee_rate": FEE_RATE})
        assert_equal((result["transactions"], result["remaining"], result["complete"]), ([], 1, False))
        self.generate(node, 1)
        assert_equal(wallet.gettransaction(reward)["confirmations"], 101)
        result = wallet.migratetop2mr({"dry_run": False, "fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([1], 0, True))
        self.generate(node, 1)

    def test_destination_is_checked(self):
        self.log.info("No coin goes to an address that the wallet cannot spend from through both leaves")
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("unspendable")
        wallet = node.get_wallet_rpc("unspendable")
        wallet.createwalletdescriptor("p2mr")
        default.sendtoaddress(wallet.getnewaddress("", "bech32"), 1)
        self.generate(node, 1)
        # The change addresses become ones with an SLH-DSA key that the wallet has no private key of:
        # a tree of two leaves, the Schnorr leaf of the wallet's own three-leaf tree and that key.
        (internal,) = [d["desc"] for d in wallet.listdescriptors(True)["descriptors"] if d["desc"].startswith("mr(") and d["internal"]]
        schnorr_leaf = internal[len("mr({"):internal.index(",slh(" if self.options.pqshrincsoff else ",{shrincs(")]
        foreign = descsum_create("mr({%s,slh(%s)})" % (schnorr_leaf, "5a" * 32))
        assert_equal(wallet.importdescriptors([{"desc": foreign, "active": True, "internal": True, "range": [0, 9], "timestamp": "now"}])[0]["success"], True)
        address = wallet.getrawchangeaddress("p2mr")
        assert_equal(wallet.getaddressinfo(address)["ismine"], True)

        for dry_run in (True, False):
            assert_raises_rpc_error(RPC_WALLET_ERROR, "The wallet cannot spend from bcrt1z", wallet.migratetop2mr, {"dry_run": dry_run, "fee_rate": FEE_RATE})
        assert_raises_rpc_error(RPC_WALLET_ERROR, "through the SLH-DSA leaf", wallet.migratetop2mr, {"dry_run": False, "fee_rate": FEE_RATE})
        assert_equal(node.getrawmempool(), [])
        assert_equal(len(wallet.listunspent()), 1)
        assert not is_p2mr(wallet.listunspent()[0])

    def test_coin_that_cannot_be_signed_for(self):
        self.log.info("A coin that the wallet cannot sign for alone stops the call, until it is locked")
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("partial")
        wallet = node.get_wallet_rpc("partial")
        wallet.createwalletdescriptor("p2mr")
        # An output that needs two signatures. The wallet has one of the two keys.
        (private_key, _), (_, public_key) = generate_keypair(wif=True), generate_keypair()
        shared = descsum_create(f"wsh(multi(2,{private_key},{public_key.hex()}))")
        assert_equal(wallet.importdescriptors([{"desc": shared, "timestamp": "now"}])[0]["success"], True)
        default.sendtoaddress(node.deriveaddresses(shared)[0], 1)
        self.generate(node, 1)
        default.sendtoaddress(wallet.getnewaddress("", "bech32"), 1)
        self.generate(node, 1)
        (first, _) = sorted(wallet.listunspent(), key=lambda coin: -coin["confirmations"])
        assert_equal(first["desc"].startswith("wsh(multi(2,"), True)
        before = next_addresses(wallet)

        # A dry run makes and signs the same transactions, and stops at the same one.
        options = {"fee_rate": FEE_RATE, "max_inputs": 1}
        for dry_run in (True, False):
            assert_raises_rpc_error(RPC_WALLET_ERROR, "Signing transaction failed", wallet.migratetop2mr, options | {"dry_run": dry_run})
        assert_equal(node.getrawmempool(), [])
        assert_equal(next_addresses(wallet), before)

        wallet.lockunspent(False, [{"txid": first["txid"], "vout": first["vout"]}])
        assert_equal([t["inputs"] for t in wallet.migratetop2mr(options)["transactions"]], [1])
        result = wallet.migratetop2mr(options | {"dry_run": False})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([1], 1, False))
        assert "error" not in result
        self.generate(node, 1)

    def test_coins_that_count(self):
        self.log.info("Every coin that is not at a P2MR address counts, also one that the wallet leaves out of every other transaction")
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("counted")
        wallet = node.get_wallet_rpc("counted")
        wallet.createwalletdescriptor("p2mr")
        assert_equal(wallet.migratetop2mr(), {"transactions": [], "remaining": 0, "complete": True, "dry_run": True})

        def pay(amount, version):
            coin = next(coin for coin in default.listunspent() if coin["amount"] > 1)
            outputs = [{wallet.getnewaddress("", "bech32"): amount}, {default.getrawchangeaddress(): coin["amount"] - amount - Decimal("0.0001")}]
            raw = default.createrawtransaction(inputs=[{"txid": coin["txid"], "vout": coin["vout"]}], outputs=outputs, version=version)
            signed = default.signrawtransactionwithwallet(raw)
            assert_equal(signed["complete"], True)
            return signed["hex"]

        # A confirmed coin that holds nothing (the mempool takes no such output, a block may have
        # it), and a coin of a version 3 transaction in the mempool.
        self.generateblock(node, default.getnewaddress(), [pay(0, 2)])
        node.sendrawtransaction(pay(Decimal("0.5"), 3))
        node.syncwithvalidationinterfacequeue()
        assert_equal(sorted(coin["amount"] for coin in wallet.listunspent(0)), [0, Decimal("0.5")])
        for dry_run in (True, False):
            assert_equal(wallet.migratetop2mr({"dry_run": dry_run, "fee_rate": FEE_RATE}), {"transactions": [], "remaining": 2, "complete": False, "dry_run": dry_run})
        self.generate(node, 1)

    def test_backup_and_a_row_of_unused_addresses(self):
        self.log.info("A backup from before finds a payment past a row of unused addresses once the key pool is made larger")
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("row")
        wallet = node.get_wallet_rpc("row")
        backup = os.path.join(node.datadir_path, "row.bak")
        wallet.backupwallet(backup)
        wallet.createwalletdescriptor("p2mr")
        addresses = [wallet.getnewaddress("", "p2mr") for _ in range(KEYPOOL + 2)]
        default.sendtoaddress(addresses[-1], 1)
        self.generate(node, 1)
        assert_equal(wallet.getbalance(), 1)

        node.restorewallet("row_restored", backup)
        restored = node.get_wallet_rpc("row_restored")
        restored.createwalletdescriptor("p2mr")
        restored.rescanblockchain()
        # The wallet looks as many addresses ahead as its key pool holds. The payment is past them.
        assert_equal(restored.getbalance(), 0)
        restored.keypoolrefill(KEYPOOL + 2)
        restored.rescanblockchain()
        assert_equal(restored.getbalance(), 1)
        restored.unloadwallet()
        wallet.unloadwallet()

    def test_wallet_that_does_not_broadcast(self):
        self.log.info("A wallet that does not broadcast its transactions makes none")
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        for _ in range(2):
            default.sendtoaddress(node.get_wallet_rpc("stops").getnewaddress("", "bech32"), 1)
        self.generate(node, 1)
        self.restart_node(0, extra_args=self.extra_args[0] + ["-walletbroadcast=0"])
        node.loadwallet("stops")
        wallet = node.get_wallet_rpc("stops")
        before = (next_addresses(wallet), len(wallet.listtransactions("*", 1000)))
        assert_raises_rpc_error(RPC_WALLET_ERROR, "This wallet does not broadcast its transactions (-walletbroadcast=0)", wallet.migratetop2mr, {"dry_run": False, "fee_rate": FEE_RATE})
        assert_equal((next_addresses(wallet), len(wallet.listtransactions("*", 1000))), before)
        assert_equal(node.getrawmempool(), [])
        # A dry run sends nothing in any wallet, and is answered.
        result = wallet.migratetop2mr({"fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([2], 0, True))

    def test_transaction_that_the_mempool_refuses(self):
        self.log.info("A transaction that the mempool of the node refuses stops the call, and its coins count as not moved")
        node = self.nodes[0]
        # This node counts a transaction as larger for every signature check in it. The wallet
        # does not, so it makes a transaction whose fee the node finds too low.
        self.restart_node(0, extra_args=self.extra_args[0] + ["-bytespersigop=1000000"])
        node.loadwallet("stops")
        wallet = node.get_wallet_rpc("stops")
        (internal,) = [d["desc"] for d in mr_descriptors(wallet) if d["internal"]]
        before = next_addresses(wallet)[internal]
        options = {"fee_rate": FEE_RATE, "max_inputs": 1}

        def refused():
            """Make the next transaction for real, and return its id from the error."""
            try:
                wallet.migratetop2mr(options | {"dry_run": False})
                raise AssertionError("No exception raised")
            except JSONRPCException as e:
                assert_equal(e.error["code"], RPC_WALLET_ERROR)
                message = e.error["message"]
            txid = message.split()[1]
            assert_equal(message, f"Transaction {txid} is in the wallet, but the mempool of the node did not accept it. The wallet sends it again later; abandontransaction gives its coins back to the wallet.")
            assert_equal(node.getrawmempool(), [])
            assert_equal(wallet.gettransaction(txid)["confirmations"], 0)
            return txid

        def dry_run():
            result = wallet.migratetop2mr(options)
            return [t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]

        # The call stops at the first of the two transactions. Its address is not given out again.
        assert_equal(dry_run(), ([1, 1], 0, True))
        first = refused()
        paid_to = wallet.gettransaction(txid=first, verbose=True)["decoded"]["vout"][0]["scriptPubKey"]["address"]
        assert_equal(next_addresses(wallet)[internal], before + 1)
        assert paid_to != wallet.getrawchangeaddress("p2mr")
        # As far as the node knows, its coin is where it was: it counts, in this call and the next.
        assert_equal(dry_run(), ([1], 1, False))
        second = refused()
        assert_equal(dry_run(), ([], 2, False))
        assert_equal(wallet.migratetop2mr(options | {"dry_run": False}), {"transactions": [], "remaining": 2, "complete": False, "dry_run": False})
        # The coin of a transaction that the wallet gave up is a coin to move again.
        wallet.abandontransaction(first)
        assert_equal(dry_run(), ([1], 1, False))

        # A wallet sends its transactions again when it is loaded. This node takes them.
        self.restart_node(0, extra_args=self.extra_args[0])
        node.loadwallet("stops")
        wallet = node.get_wallet_rpc("stops")
        self.wait_until(lambda: node.getrawmempool() == [second])
        result = wallet.migratetop2mr(options | {"dry_run": False})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["remaining"], result["complete"]), ([1], 0, True))
        assert_equal(sorted(node.getrawmempool()), sorted([second, result["transactions"][0]["txid"]]))

    def test_three_leaf_destination(self):
        self.log.info("To a three-leaf tree {Schnorr, {SHRINCS, SLH-DSA}}: the wallet shows it can spend through all three leaves, and uses no one-time key")
        node = self.nodes[0]
        self.restart_node(0, extra_args=self.extra_args[0] + ["-p2mrspend=shrincs"])
        default = node.get_wallet_rpc(self.default_wallet_name)

        def three_leaf_wallet(name, foreign_shrincs_change=False, three_leaf=True):
            """A wallet with three-leaf P2MR descriptors that signs statefully, and a P2WPKH coin.
            Without `three_leaf`, the descriptors have the two leaves of a wallet made before SHRINCS."""
            master = ExtendedPrivateKey.from_seed(random.randbytes(32))
            fp, account = master._fingerprint().hex(), master.derive_path("360h/1h/0h").to_string()
            request = []
            for internal in (0, 1):
                shrincs = f"shrincs({master.to_string()}/360h/1h/3h/{internal}h/*h)"
                if internal and foreign_shrincs_change:
                    # A SHRINCS key that the wallet has no private key of.
                    shrincs = f"shrincs({derive_from_bip32_child(random.randbytes(32))[1].hex()})"
                slh = f"slh({master.to_string()}/360h/1h/1h/{internal}h/*h)"
                pk = f"pk([{fp}/360h/1h/0h]{account}/{internal}/*)"
                if three_leaf:
                    request.append({"desc": descsum_create(f"mr({{{pk},{{{shrincs},{slh}}}}})"), "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, 3]})
                    # shrincs_stateful is refused for an import without a SHRINCS private key.
                    if not (internal and foreign_shrincs_change):
                        request[-1]["shrincs_stateful"] = True
                else:
                    request.append({"desc": descsum_create(f"mr({{{pk},{slh}}})"), "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, 3]})
            legacy = descsum_create(f"wpkh({master.to_string()}/84h/1h/0h/0/*)")
            request.append({"desc": legacy, "timestamp": "now", "range": [0, 3]})
            node.createwallet(name, blank=True)
            wallet = node.get_wallet_rpc(name)
            assert all(r["success"] for r in wallet.importdescriptors(request))
            default.sendtoaddress(node.deriveaddresses(legacy, [0, 0])[0], 1)
            self.generate(node, 1, sync_fun=self.no_op)
            return wallet

        self.log.info("To a two-leaf tree {Schnorr, SLH-DSA}, as a wallet made before SHRINCS has: the wallet shows it can spend through both leaves")
        wallet = three_leaf_wallet("two_leaf", three_leaf=False)
        result = wallet.migratetop2mr({"dry_run": False, "fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["complete"]), ([1], True))
        self.generate(node, 1, sync_fun=self.no_op)
        (coin,) = wallet.listunspent()
        assert is_p2mr(coin)
        assert_equal(coin["address"], result["transactions"][0]["address"])
        assert all("shrincs(" not in d["desc"] for d in mr_descriptors(wallet))
        if self.options.pqshrincsoff:
            # Without pqshrincs the wallet has no three-leaf descriptor to move coins to.
            return

        wallet = three_leaf_wallet("three_leaf")
        state_file = (node.wallets_path if node.wallets_path.exists() else node.chain_path) / "three_leaf" / "wallet.dat.shrincs"
        state = state_file.read_bytes()
        result = wallet.migratetop2mr({"fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["complete"]), ([1], True))
        result = wallet.migratetop2mr({"dry_run": False, "fee_rate": FEE_RATE})
        assert_equal(([t["inputs"] for t in result["transactions"]], result["complete"]), ([1], True))
        self.generate(node, 1, sync_fun=self.no_op)
        (coin,) = wallet.listunspent()
        assert is_p2mr(coin)
        assert_equal(coin["address"], result["transactions"][0]["address"])
        # No one-time key was used, and the state file was not written: same bytes, same generation.
        assert_equal(state_file.read_bytes(), state)

        self.log.info("No coin goes to a three-leaf address whose SHRINCS leaf the wallet cannot sign through")
        wallet = three_leaf_wallet("foreign_shrincs", foreign_shrincs_change=True)
        for dry_run in (True, False):
            assert_raises_rpc_error(RPC_WALLET_ERROR, "through the SHRINCS leaf", wallet.migratetop2mr, {"dry_run": dry_run, "fee_rate": FEE_RATE})
        assert_equal(node.getrawmempool(), [])
        assert not is_p2mr(wallet.listunspent()[0])


if __name__ == '__main__':
    WalletP2MRMigrateTest(__file__).main()
