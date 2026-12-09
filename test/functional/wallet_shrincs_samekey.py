#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the size of a transaction with a preset coin and an added coin of one SHRINCS key.

A stateful wallet signs two inputs of one SHRINCS key with two one-time keys, one after the other,
and the second signature is larger. The preset coin and the coin that coin selection adds are both
sized as part of one transaction, the preset coin first, also when the caller gives the weight of
the preset coin. The fee then covers the signed transaction: send, walletcreatefundedpsbt and a
bumpfee that has to add a coin succeed, pay at least their fee rate, and use one one-time key per
input.

A coinbase output that is not mature yet is not a coin the wallet could select: it takes no
one-time key, is signed statelessly and sized so. Once mature it takes one.
"""

from decimal import Decimal

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import COIN, tx_from_hex
from test_framework.script import OP_CHECKSHRINCS
from test_framework.shrincs import wallet_one_time_index, wallet_signature_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than_or_equal, assert_raises_rpc_error

FEE_RATE = 10  # sat/vB


class WalletShrincsSameKeyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-p2mrspend=shrincs"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def wallet_with_two_coins(self, name):
        """A stateful wallet with two coins of 0.01 at one address, that is of one SHRINCS key."""
        node = self.nodes[0]
        node.createwallet(name)
        w = node.get_wallet_rpc(name)
        assert all("shrincs(" in d for d in w.createwalletdescriptor("p2mr", shrincs_stateful=True)["descs"])
        address = w.getnewaddress("", "p2mr")
        coins = []
        for _ in range(2):
            txid = self.miner.sendtoaddress(address, Decimal("0.01"))
            vout = next(o["n"] for o in self.miner.gettransaction(txid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
            coins.append({"txid": txid, "vout": vout})
        self.generate(node, 1)
        return w, coins

    def check_signed(self, tx_hex, fee, rate, first_key=0):
        """Both inputs are signed through the SHRINCS leaf with two one-time keys in a row, from
        first_key, and the fee is at least the fee rate times the size of the signed transaction."""
        tx = tx_from_hex(tx_hex)
        sigs = [wit.scriptWitness.stack[0] for wit in tx.wit.vtxinwit]
        assert all(wit.scriptWitness.stack[1][-1] == OP_CHECKSHRINCS for wit in tx.wit.vtxinwit)
        keys = [first_key, first_key + 1]
        assert_equal(sorted(wallet_one_time_index(sig) for sig in sigs), keys)
        assert_equal(sorted(len(sig) for sig in sigs), [wallet_signature_size(k) for k in keys])
        assert_greater_than_or_equal(fee, rate * tx.get_vsize())
        return tx

    def coins_at(self, address, count):
        coins = []
        for _ in range(count):
            txid = self.miner.sendtoaddress(address, Decimal("0.01"))
            vout = next(o["n"] for o in self.miner.gettransaction(txid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
            coins.append({"txid": txid, "vout": vout})
        return coins

    def stateful_wallet(self, name):
        self.nodes[0].createwallet(name)
        w = self.nodes[0].get_wallet_rpc(name)
        w.createwalletdescriptor("p2mr", shrincs_stateful=True)
        return w

    def check_keys(self, tx_hex, fee, rate, expected):
        """Each SHRINCS key of the inputs signs with the one-time keys in `expected` (a sorted list
        of sorted lists, one per key), each signature has the size of its one-time key, and the fee
        is at least the fee rate times the size of the signed transaction."""
        tx = tx_from_hex(tx_hex)
        by_key = {}
        for wit in tx.wit.vtxinwit:
            stack = wit.scriptWitness.stack
            assert_equal(stack[1][-1], OP_CHECKSHRINCS)
            by_key.setdefault(bytes(stack[1]), []).append(stack[0])
        assert_equal(sorted(sorted(wallet_one_time_index(sig) for sig in sigs) for sigs in by_key.values()), expected)
        for sigs in by_key.values():
            assert_equal([len(sig) for sig in sigs], [wallet_signature_size(wallet_one_time_index(sig)) for sig in sigs])
        assert_greater_than_or_equal(fee, rate * tx.get_vsize())

    def test_three_coins_and_two_keys(self):
        self.log.info("send: three coins of one key, one preset and two added; two preset and one added")
        for name, preset in (("three_one_preset", 1), ("three_two_preset", 2)):
            w = self.stateful_wallet(name)
            coins = self.coins_at(w.getnewaddress("", "p2mr"), 3)
            self.generate(self.nodes[0], 1)
            res = w.send({self.dest: Decimal("0.025")}, fee_rate=FEE_RATE, inputs=coins[:preset], add_inputs=True)
            self.check_keys(*self.wallet_tx(w, res["txid"]), FEE_RATE, [[0, 1, 2]])

        self.log.info("send: two keys with two coins each, one of each preset")
        w = self.stateful_wallet("two_keys")
        first, second = self.coins_at(w.getnewaddress("", "p2mr"), 2), self.coins_at(w.getnewaddress("", "p2mr"), 2)
        self.generate(self.nodes[0], 1)
        res = w.send({self.dest: Decimal("0.035")}, fee_rate=FEE_RATE, inputs=[first[0], second[0]], add_inputs=True)
        self.check_keys(*self.wallet_tx(w, res["txid"]), FEE_RATE, [[0, 1], [0, 1]])

        self.log.info("sendall: three coins of one key")
        w = self.stateful_wallet("sendall_three")
        coins = self.coins_at(w.getnewaddress("", "p2mr"), 3)
        self.generate(self.nodes[0], 1)
        res = w.sendall([self.dest], fee_rate=FEE_RATE, inputs=coins)
        self.check_keys(*self.wallet_tx(w, res["txid"]), FEE_RATE, [[0, 1, 2]])

    def wallet_tx(self, w, txid):
        wtx = w.gettransaction(txid)
        return wtx["hex"], round(-wtx["fee"] * COIN)

    def test_send(self):
        self.log.info("send: a preset coin and a coin added by coin selection, of one SHRINCS key")
        w, coins = self.wallet_with_two_coins("send")
        res = w.send({self.dest: Decimal("0.015")}, fee_rate=FEE_RATE, inputs=[coins[0]], add_inputs=True)
        assert res["complete"]
        return self.check_signed(*self.wallet_tx(w, res["txid"]), FEE_RATE)

    def test_send_with_input_weight(self, input_weight):
        self.log.info("send: the same, with the weight of the preset coin given by the caller")
        w, coins = self.wallet_with_two_coins("send_weight")
        res = w.send({self.dest: Decimal("0.015")}, fee_rate=FEE_RATE, inputs=[dict(coins[0], weight=input_weight)], add_inputs=True)
        assert res["complete"]
        self.check_signed(*self.wallet_tx(w, res["txid"]), FEE_RATE)

    def test_send_with_too_small_weight(self, input_weight):
        self.log.info("send: a given weight below the size of the wallet's own SHRINCS signature is refused before signing")
        w, coins = self.wallet_with_two_coins("small_weight")
        coin = coins[0]
        # 1 WU short: the signed transaction rounds to the same vsize, so only this check refuses it.
        small = input_weight - 1
        for _ in range(3):
            assert_raises_rpc_error(-4, f"Input {coin['txid']}:{coin['vout']} was given the weight {small}, less than {input_weight}, the weight that this wallet signs it with through its SHRINCS leaf",
                                    w.send, {self.dest: Decimal("0.005")}, fee_rate=FEE_RATE, inputs=[dict(coin, weight=small)], add_inputs=False)
        # No refusal used a one-time key: the next payment signs with the first one.
        res = w.send({self.dest: Decimal("0.005")}, fee_rate=FEE_RATE, inputs=[dict(coin, weight=input_weight + 40)], add_inputs=False)
        assert res["complete"]
        tx = tx_from_hex(w.gettransaction(res["txid"])["hex"])
        assert_equal([wallet_one_time_index(wit.scriptWitness.stack[0]) for wit in tx.wit.vtxinwit], [0])

        self.log.info("send: the weight given for an external input keeps its meaning")
        txid = self.miner.sendtoaddress(self.miner.getnewaddress("", "bech32"), Decimal("0.01"))
        self.generate(self.nodes[0], 1)
        vout = next(o["n"] for o in self.miner.gettransaction(txid, True, True)["decoded"]["vout"] if o["value"] == Decimal("0.01"))
        res = w.send({self.dest: Decimal("0.015")}, fee_rate=FEE_RATE, inputs=[coins[1], {"txid": txid, "vout": vout, "weight": 272}], add_inputs=False)
        assert not res["complete"]

    def test_preset_order(self, input_weight):
        self.log.info("send: preset coins of one key are sized in the order given, not in the order of their outpoints")
        for count in (2, 3):
            w = self.stateful_wallet(f"order{count}")
            coins = self.coins_at(w.getnewaddress("", "p2mr"), count)
            self.generate(self.nodes[0], 1)
            # The coin with the highest outpoint (txid compared as the node compares it) goes first,
            # with the exact weight of an input signed with the first one-time key.
            coins.sort(key=lambda c: (bytes.fromhex(c["txid"])[::-1], c["vout"]), reverse=True)
            inputs = [dict(coins[0], weight=input_weight)] + coins[1:]
            res = w.send({self.dest: Decimal("0.005") * (2 * count - 1)}, fee_rate=FEE_RATE, inputs=inputs, add_inputs=False)
            tx_hex, fee = self.wallet_tx(w, res["txid"])
            tx = tx_from_hex(tx_hex)
            assert_equal([(c.prevout.hash, c.prevout.n) for c in tx.vin], [(int(c["txid"], 16), c["vout"]) for c in coins])
            assert_equal([wallet_one_time_index(wit.scriptWitness.stack[0]) for wit in tx.wit.vtxinwit], list(range(count)))
            self.check_keys(tx_hex, fee, FEE_RATE, [list(range(count))])

    def test_preset_errors_in_outpoint_order(self):
        self.log.info("A wallet without SHRINCS reports the first bad preset input in outpoint order, as v32.1 does")
        self.nodes[0].createwallet("no_shrincs")
        w = self.nodes[0].get_wallet_rpc("no_shrincs")
        # Two coins of another wallet, given as external inputs without solving data.
        coins = []
        for _ in range(2):
            txid = self.miner.sendtoaddress(self.miner.getnewaddress(), Decimal("0.01"))
            vout = next(o["n"] for o in self.miner.gettransaction(txid, True, True)["decoded"]["vout"] if o["value"] == Decimal("0.01"))
            coins.append({"txid": txid, "vout": vout})
        self.generate(self.nodes[0], 1)
        # The node compares txids in their internal byte order: the reverse of the hex.
        coins.sort(key=lambda c: (bytes.fromhex(c["txid"])[::-1], c["vout"]))
        low, high = coins
        assert_raises_rpc_error(-4, f"Not solvable pre-selected input COutPoint({low['txid'][:10]}, {low['vout']})",
                                w.send, {self.dest: Decimal("0.001")}, inputs=[high, low], add_inputs=False)

    def test_walletcreatefundedpsbt(self):
        # This case guards the sizing; it never failed, because walletcreatefundedpsbt sizes every
        # SHRINCS input for the stateless signature, not from the state.
        self.log.info("walletcreatefundedpsbt: the same")
        w, coins = self.wallet_with_two_coins("psbt")
        funded = w.walletcreatefundedpsbt([coins[0]], [{self.dest: Decimal("0.015")}], 0, {"fee_rate": FEE_RATE, "add_inputs": True})
        processed = w.walletprocesspsbt(funded["psbt"])
        assert processed["complete"]
        self.check_signed(processed["hex"], round(funded["fee"] * COIN), FEE_RATE)

    def test_bumpfee(self):
        self.log.info("bumpfee of a transaction without change that has to add the other coin of the key")
        w, coins = self.wallet_with_two_coins("bump")
        txid = w.sendall([self.dest], fee_rate=FEE_RATE, inputs=[coins[0]])["txid"]
        res = w.bumpfee(txid, fee_rate=3 * FEE_RATE)
        # The transaction that it replaces used the first one-time key.
        self.check_signed(w.gettransaction(res["txid"])["hex"], round(res["fee"] * COIN), 3 * FEE_RATE, first_key=1)

    def test_immature_coinbase(self):
        self.log.info("an immature coinbase output takes no one-time key; once mature it takes one")
        node = self.nodes[0]
        w = self.stateful_wallet("coinbase")
        address = w.getnewaddress("", "p2mr")
        block = self.generatetoaddress(node, 1, address)[0]
        txid = node.getblock(block)["tx"][0]
        cb = node.getrawtransaction(txid, True, block)
        coin = {"txid": txid, "vout": next(o["n"] for o in cb["vout"] if o["scriptPubKey"].get("address") == address)}
        value = cb["vout"][coin["vout"]]["value"]
        assert not [u for u in w.listunspent(0) if u["txid"] == txid]

        def signed_psbt():
            psbt = node.converttopsbt(node.createrawtransaction([coin], {self.dest: value - Decimal("0.001")}))
            processed = w.walletprocesspsbt(psbt)
            assert processed["complete"]
            ((sig, leaf, _),) = [wit.scriptWitness.stack for wit in tx_from_hex(processed["hex"]).wit.vtxinwit]
            assert_equal(leaf[-1], OP_CHECKSHRINCS)
            return sig

        sig = signed_psbt()
        assert_equal((wallet_one_time_index(sig), len(sig)), (None, wallet_signature_size(None)))
        # A transaction funded and signed in one call is sized for the stateless signature it gets.
        res = w.send({self.dest: Decimal("1")}, fee_rate=FEE_RATE, inputs=[coin], add_to_wallet=False)
        tx = tx_from_hex(res["hex"])
        (sig,) = [wit.scriptWitness.stack[0] for wit in tx.wit.vtxinwit]
        assert_equal(wallet_one_time_index(sig), None)
        fee = round(value * COIN) - sum(o.nValue for o in tx.vout)
        assert_greater_than_or_equal(fee, FEE_RATE * tx.get_vsize())

        self.generate(node, COINBASE_MATURITY)
        assert [u for u in w.listunspent(0) if u["txid"] == txid]
        sig = signed_psbt()
        assert_equal((wallet_one_time_index(sig), len(sig)), (0, wallet_signature_size(0)))

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("miner")
        self.miner = node.get_wallet_rpc("miner")
        self.generatetoaddress(node, 110, self.miner.getnewaddress())
        self.dest = self.miner.getnewaddress()

        tx = self.test_send()
        # The weight of the input signed with the first one-time key, as the caller would give it.
        first = next(n for n, wit in enumerate(tx.wit.vtxinwit) if wallet_one_time_index(wit.scriptWitness.stack[0]) == 0)
        input_weight = 4 * (32 + 4 + 4 + 1) + len(tx.wit.vtxinwit[first].serialize())
        self.test_send_with_input_weight(input_weight)
        self.test_send_with_too_small_weight(input_weight)
        self.test_preset_order(input_weight)
        self.test_preset_errors_in_outpoint_order()
        self.test_walletcreatefundedpsbt()
        self.test_bumpfee()
        self.test_three_coins_and_two_keys()
        self.test_immature_coinbase()


if __name__ == '__main__':
    WalletShrincsSameKeyTest(__file__).main()
