#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the wallet under the sunset rules of BIP 361 (doc/pq/spec.md, Part 4).

Part 1, Phase A: the wallet makes no output that the rule refuses, its change and new addresses
are P2MR whatever -changetype says, and a wallet without P2MR descriptors is told to make them.

Node 0 has the pqsunset deployment active from the genesis block. Node 1 has the post-quantum
deployment ("pq", always active on regtest) but not pqsunset: it follows the chain of node 0,
and its wallet keeps the behaviour of a node without the sunset rules.
"""

from decimal import Decimal

from test_framework.blocktools import COINBASE_MATURITY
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
KEYPOOL = 10
OUTPUT_ERROR = "This output type is not allowed after Phase A of the pqsunset deployment"
CHANGE_ERROR = 'Change must be P2MR after Phase A of the pqsunset deployment: run createwalletdescriptor "p2mr"'
ADDRESS_ERROR = 'Addresses must be P2MR after Phase A of the pqsunset deployment: run createwalletdescriptor "p2mr"'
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
        self.extra_args = [
            [PQSUNSET_ON, f"-pqsunsetphasea={PHASE_A}", f"-pqsunsetphaseb={PHASE_B_DELAY}", f"-keypool={KEYPOOL}", "-changetype=bech32"],
            [f"-keypool={KEYPOOL}"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        self.prepare()
        self.test_before_phase_a()
        self.test_payments_in_phase_a()
        self.test_addresses_in_phase_a()
        self.test_funding_in_phase_a()
        self.test_bumpfee_in_phase_a()
        self.test_wallet_without_p2mr_descriptors()
        self.test_migratetop2mr_in_phase_a()
        self.test_node_without_pqsunset()

    def outputs(self, wallet, txid):
        return [out["scriptPubKey"]["address"] for out in wallet.gettransaction(txid, verbose=True)["decoded"]["vout"]]

    def mine(self, blocks=1):
        """Mine to a P2MR address, the only kind of address a coinbase may pay in Phase A."""
        return self.generatetoaddress(self.nodes[0], blocks, self.miner_address)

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
        self.off = node_off.get_wallet_rpc(self.default_wallet_name)

        outputs = {self.mr.getnewaddress("", address_type): Decimal("5") for address_type in OLD_TYPES}
        outputs[self.nomr.getnewaddress("", "bech32")] = Decimal("5")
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


if __name__ == '__main__':
    WalletPQSunsetTest(__file__).main()
