#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the P2MR (BIP 360) addresses with a SHRINCS leaf that a wallet makes itself.

While pqshrincs is active for the next block, `createwalletdescriptor "p2mr"` makes a tree of
three leaves: a Schnorr key at depth 1, a SHRINCS key and an SLH-DSA key at depth 2. All three
keys come from the wallet's BIP 32 master key; the test derives them a second time in Python.
While pqshrincs is not active, the tree has the two leaves it had before.

The wallet signs with its SHRINCS keys statelessly unless `shrincs_stateful` was set when it made
its first SHRINCS keys. That opt-in is refused for a wallet that was restored from a backup,
migrated, or given a private key by an import: another wallet may hold the same keys.

Node 0 and node 1 have pqshrincs active, as it is on regtest by default. Node 2 has it off
(-vbparams), as on a chain where it is not deployed. Node 1 is a signet node for one test.
"""

import os
import subprocess
import threading
import time

from test_framework.address import (
    base58_to_byte,
    merkle_root_to_p2mr,
)
from test_framework.authproxy import JSONRPCException
from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.key import (
    ECKey,
    compute_xonly_pubkey,
)
from test_framework.messages import tx_from_hex
from test_framework.script import (
    CScript,
    OP_CHECKSHRINCS,
    OP_CHECKSIG,
    OP_CHECKSLHDSA,
    hash160,
    p2mr_construct,
)
from test_framework.shrincs import derive_from_bip32_child as shrincs_from_bip32_child
from test_framework.slhdsa import derive_from_bip32_child as slh_from_bip32_child
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet_util import WalletUnlock

SHRINCS_OFF = "-vbparams=pqshrincs:-2:9223372036854775807"
KEYPOOL = 3
RPC_INVALID_ADDRESS_OR_KEY = -5
RPC_INVALID_PARAMETER = -8
RPC_WALLET_ERROR = -4
RPC_WALLET_KEYPOOL_RAN_OUT = -12
PASSPHRASE = "a passphrase"
STATELESS_SIGNATURE = 5777
RESTORE_RACES = 60
STATELESS_DEFAULT = "shrincs_stateful was not set when the wallet made its first SHRINCS keys"
RESTORED = "the wallet was restored from a backup"
IMPORTED = "a descriptor with private keys was imported"
IMPORTED_SHRINCS = "a descriptor with SHRINCS private keys was imported without shrincs_stateful"
ADDHDKEY = "an extended private key was added with addhdkey"
FROM_DUMP = "the wallet was made from a dump file"
ONCE = "shrincs_stateful is accepted only by the call that makes the wallet's first SHRINCS keys"
STATELESS_AFTER_OPT_IN = "shrincs_stateful was accepted, but the wallet signs with the stateless path only from now on: "
SAME_PROCESS = "another wallet loaded in this process signs statefully for the same wallet instance or the same SHRINCS keys"
NO_SHRINCS_PRIVATE_KEY = "shrincs_stateful is only for an import that gives the wallet the private key of a shrincs() key"
NOT_THREE_LEAF = "shrincs_stateful is only for P2MR descriptors with a SHRINCS leaf, which the wallet makes while pqshrincs is active for the next block"
# The fields of getwalletinfo in Bitcoin Core v32.1 that a wallet with private keys and no scan has.
V32_INFO_FIELDS = {"walletname", "walletversion", "format", "txcount", "keypoolsize", "keypoolsize_hd_internal",
                   "private_keys_enabled", "avoid_reuse", "scanning", "descriptors", "external_signer", "blank",
                   "birthtime", "flags", "lastprocessedblock"}


def refused(reason):
    return f"shrincs_stateful is refused: {reason}. Another wallet may hold the same SHRINCS keys, and two stateful copies would sign two messages with one one-time key"


class ShrincsKeys:
    """The keys of the P2MR addresses with a SHRINCS leaf of a wallet, derived from its master key.

    Schnorr keys: m/360h/1h/0h/<0 or 1>/i. SLH-DSA keys: from the hardened child i of the node
    m/360h/1h/1h/<0h or 1h>. SHRINCS keys: from the hardened child i of m/360h/1h/3h/<0h or 1h>.
    """

    def __init__(self, master):
        self.master = master
        self.fingerprint = master._fingerprint().hex()
        self.account = master.derive_path("360h/1h/0h")
        self.slh_nodes = [master.derive_path(f"360h/1h/1h/{internal}h") for internal in (0, 1)]
        self.shrincs_nodes = [master.derive_path(f"360h/1h/3h/{internal}h") for internal in (0, 1)]

    @classmethod
    def of_wallet(cls, wallet):
        """Read the master key from a descriptor in use that Bitcoin Core v32.1 makes too."""
        for descriptor in wallet.listdescriptors(True)["descriptors"]:
            if descriptor["desc"].startswith("wpkh(tprv") and descriptor["active"]:
                payload, _ = base58_to_byte(descriptor["desc"][5:].split("/")[0])
                assert_equal(len(payload), 77)
                key = ECKey()
                key.set(payload[45:77], compressed=True)
                return cls(ExtendedPrivateKey(key, payload[12:44]))
        raise AssertionError("the wallet has no wpkh() descriptor")

    @staticmethod
    def node_text(node):
        return f"{hash160(node.key.get_pubkey().get_bytes()).hex()}:{node.chaincode.hex()}"

    def descriptor(self, internal, shrincs=True):
        """The descriptor as the wallet shows it without private keys."""
        i = int(internal)
        pk = f"pk([{self.fingerprint}/360h/1h/0h]{self.account.pubkey().to_string()}/{i}/*)"
        slh = f"slh([{self.fingerprint}/360h/1h/1h/{i}h]{self.node_text(self.slh_nodes[i])}/*h)"
        if not shrincs:
            return descsum_create(f"mr({{{pk},{slh}}})")
        shr = f"shrincs([{self.fingerprint}/360h/1h/3h/{i}h]{self.node_text(self.shrincs_nodes[i])}/*h)"
        return descsum_create(f"mr({{{pk},{{{shr},{slh}}}}})")

    def address(self, internal, index, shrincs=True):
        i = int(internal)
        xonly = compute_xonly_pubkey(self.account.derive_path(f"{i}/{index}").key.get_bytes())[0]
        slh = slh_from_bip32_child(self.slh_nodes[i].derive_path(f"{index}h").key.get_bytes())[1]
        pk_leaf = ("pk", CScript([xonly, OP_CHECKSIG]))
        slh_leaf = ("slh", CScript([slh, OP_CHECKSLHDSA]))
        if not shrincs:
            tree = p2mr_construct([pk_leaf, slh_leaf])
        else:
            shr = shrincs_from_bip32_child(self.shrincs_nodes[i].derive_path(f"{index}h").key.get_bytes())[1]
            tree = p2mr_construct([pk_leaf, [("shrincs", CScript([shr, OP_CHECKSHRINCS])), slh_leaf]])
        return merkle_root_to_p2mr(tree.merkle_root)


def mr_descriptors(wallet, private=False, active=None):
    return [d for d in wallet.listdescriptors(private)["descriptors"]
            if d["desc"].startswith("mr(") and (active is None or d["active"] == active)]


def wallet_dir(node, name):
    return (node.wallets_path if node.wallets_path.exists() else node.chain_path) / name


def state_file(node, name):
    return wallet_dir(node, name) / "wallet.dat.shrincs"


class WalletShrincsCreateTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.extra_args = [
            [f"-keypool={KEYPOOL}"],
            [f"-keypool={KEYPOOL}"],
            [f"-keypool={KEYPOOL}", SHRINCS_OFF],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        self.generate(self.nodes[0], 101)
        self.test_three_leaves()
        self.test_opt_in()
        self.test_deployment_off()
        self.test_two_leaf_wallet_gets_three_leaves()
        self.test_pair_follows_the_deployment()
        self.test_restored_backup_on_second_node()
        self.test_restore_killed_between_its_writes()
        self.test_concurrent_restores()
        self.test_import_is_a_copy()
        self.test_opt_in_that_ends_stateless()
        self.test_imported_seed()
        self.test_addhdkey()
        self.test_locked_wallet()
        self.test_encryptwallet()
        if self.is_wallet_tool_compiled():
            self.test_wallet_from_dump()
        self.test_restore_where_shrincs_cannot_be_active()
        self.test_import_without_shrincs_private_key()
        self.test_failed_multipath_import()

    def test_three_leaves(self):
        self.log.info("With pqshrincs active, createwalletdescriptor \"p2mr\" makes the tree of three leaves")
        node = self.nodes[0]
        node.createwallet("three")
        wallet = node.get_wallet_rpc("three")
        info_before = wallet.getwalletinfo()
        assert "shrincs_signing" not in info_before
        keys = ShrincsKeys.of_wallet(wallet)
        res = wallet.createwalletdescriptor("p2mr")
        assert_equal(res, {"descs": [keys.descriptor(False), keys.descriptor(True)]})
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Descriptor already exists", wallet.createwalletdescriptor, "p2mr")
        for internal in (False, True):
            (entry,) = [d for d in mr_descriptors(wallet) if d["internal"] == internal]
            assert_equal((entry["desc"], entry["active"], entry["range"]), (keys.descriptor(internal), True, [0, KEYPOOL - 1]))

        self.log.info("The addresses are the ones that Python makes from the master key")
        for index in range(KEYPOOL):
            assert_equal(wallet.getnewaddress("", "p2mr"), keys.address(False, index))
        assert_equal(wallet.getrawchangeaddress("p2mr"), keys.address(True, 0))

        self.log.info("Nothing the wallet shows without private keys has an extended public key inside shrincs()")
        for d in mr_descriptors(wallet):
            inside = d["desc"].split("shrincs(")[1].split(")")[0]
            assert "tpub" not in inside and "tprv" not in inside, inside
        for above in (keys.master, keys.master.derive_path("360h"), keys.master.derive_path("360h/1h"),
                      keys.master.derive_path("360h/1h/3h"), *keys.shrincs_nodes):
            for d in wallet.listdescriptors()["descriptors"]:
                assert above.pubkey().to_string() not in d["desc"]
                assert above.key.get_pubkey().get_bytes().hex() not in d["desc"]

        self.log.info("By default the wallet signs with its SHRINCS keys statelessly, and says so")
        info = wallet.getwalletinfo()
        assert_equal(info["shrincs_signing"], {"mode": "stateless-only", "reason": STATELESS_DEFAULT})
        assert_equal(set(info) - {"shrincs_signing"}, set(info_before))
        assert not state_file(node, "three").exists()
        self.three_keys = keys

    def test_opt_in(self):
        self.log.info("shrincs_stateful at the first SHRINCS keys of a wallet that made its own seed: stateful")
        node = self.nodes[0]
        node.createwallet("stateful")
        wallet = node.get_wallet_rpc("stateful")
        keys = ShrincsKeys.of_wallet(wallet)
        assert "shrincs_stateful" in node.help("createwalletdescriptor")
        assert_raises_rpc_error(RPC_INVALID_PARAMETER, NOT_THREE_LEAF, wallet.createwalletdescriptor, "bech32m", shrincs_stateful=True)
        res = wallet.createwalletdescriptor("p2mr", shrincs_stateful=True)
        assert_equal(res, {"descs": [keys.descriptor(False), keys.descriptor(True)]})
        assert_equal(wallet.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        assert state_file(node, "stateful").exists()
        # Again is no change, and the descriptors exist already.
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Descriptor already exists", wallet.createwalletdescriptor, "p2mr", shrincs_stateful=True)
        assert_equal(wallet.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        # It stays stateful when the node restarts.
        self.restart_node(0)
        self.connect_nodes(0, 1)
        node.loadwallet("stateful")
        node.loadwallet("three")
        wallet = node.get_wallet_rpc("stateful")
        assert_equal(wallet.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})

        self.log.info("The opt-in is made once: not for a wallet that made SHRINCS keys without it")
        three = node.get_wallet_rpc("three")
        xpub = three.addhdkey()["xpub"]
        assert_raises_rpc_error(RPC_WALLET_ERROR, ONCE, three.createwalletdescriptor, "p2mr", hdkey=xpub, shrincs_stateful=True)
        assert_equal(len(mr_descriptors(three)), 2)
        assert_equal(three.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": STATELESS_DEFAULT})

    def test_deployment_off(self):
        self.log.info("With pqshrincs off, createwalletdescriptor \"p2mr\" makes the tree of two leaves, as before")
        node = self.nodes[2]
        node.createwallet("off")
        wallet = node.get_wallet_rpc("off")
        keys = ShrincsKeys.of_wallet(wallet)
        assert_raises_rpc_error(RPC_INVALID_PARAMETER, NOT_THREE_LEAF, wallet.createwalletdescriptor, "p2mr", shrincs_stateful=True)
        assert_equal(mr_descriptors(wallet), [])
        res = wallet.createwalletdescriptor("p2mr")
        assert_equal(res, {"descs": [keys.descriptor(False, shrincs=False), keys.descriptor(True, shrincs=False)]})
        assert_equal(wallet.getnewaddress("", "p2mr"), keys.address(False, 0, shrincs=False))
        assert_equal(wallet.getrawchangeaddress("p2mr"), keys.address(True, 0, shrincs=False))
        info = wallet.getwalletinfo()
        assert_equal(set(info), V32_INFO_FIELDS)
        assert not state_file(node, "off").exists()

    def test_two_leaf_wallet_gets_three_leaves(self):
        self.log.info("A wallet with two-leaf descriptors, on a chain where pqshrincs becomes active, gets the three-leaf pair")
        node = self.nodes[2]
        payer = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        node.createwallet("old")
        old = node.get_wallet_rpc("old")
        keys = ShrincsKeys.of_wallet(old)
        old.createwalletdescriptor("p2mr")
        old_address = old.getnewaddress("", "p2mr")
        assert_equal(old_address, keys.address(False, 0, shrincs=False))
        payer.sendtoaddress(old_address, 3)
        # A second two-leaf wallet that is encrypted only after pqshrincs is active.
        node.createwallet("old_to_encrypt")
        node.get_wallet_rpc("old_to_encrypt").createwalletdescriptor("p2mr")
        self.generate(self.nodes[0], 1)

        self.restart_node(2, extra_args=[f"-keypool={KEYPOOL}"])
        self.connect_nodes(1, 2)
        node.loadwallet("old")
        old = node.get_wallet_rpc("old")
        assert_equal(old.getbalance(), 3)
        res = old.createwalletdescriptor("p2mr")
        assert_equal(res, {"descs": [keys.descriptor(False), keys.descriptor(True)]})
        assert_equal(sorted(d["desc"] for d in mr_descriptors(old, active=True)), sorted(res["descs"]))
        assert_equal(sorted(d["desc"] for d in mr_descriptors(old, active=False)),
                     sorted([keys.descriptor(False, shrincs=False), keys.descriptor(True, shrincs=False)]))
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Descriptor already exists", old.createwalletdescriptor, "p2mr")
        assert_equal(old.getnewaddress("", "p2mr"), keys.address(False, 0))
        assert_equal(old.getrawchangeaddress("p2mr"), keys.address(True, 0))
        assert_equal(old.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": STATELESS_DEFAULT})

        self.log.info("The coin on the old address is still found and spent")
        (coin,) = old.listunspent()
        assert_equal((coin["address"], coin["spendable"], coin["solvable"]), (old_address, True, True))
        assert_equal(old.getaddressinfo(old_address)["ismine"], True)
        destination = node.get_wallet_rpc(self.default_wallet_name).getnewaddress()
        txid = old.sendall([destination])["txid"]
        self.generate(node, 1)
        assert_equal(old.gettransaction(txid)["confirmations"], 1)
        assert_equal(old.getbalance(), 0)

        self.log.info("encryptwallet makes the descriptors again with the tree that pqshrincs gives now")
        node.loadwallet("old_to_encrypt")
        to_encrypt = node.get_wallet_rpc("old_to_encrypt")
        assert all("shrincs(" not in d["desc"] for d in mr_descriptors(to_encrypt, active=True))
        to_encrypt.encryptwallet(PASSPHRASE)
        active = mr_descriptors(to_encrypt, active=True)
        assert_equal(len(active), 2)
        assert all("shrincs(" in d["desc"] for d in active)
        to_encrypt.getnewaddress("", "p2mr")
        to_encrypt.getrawchangeaddress("p2mr")

        node.unloadwallet("old")
        node.unloadwallet("old_to_encrypt")
        self.restart_node(2, extra_args=[f"-keypool={KEYPOOL}", SHRINCS_OFF])
        self.connect_nodes(1, 2)

        self.log.info("With pqshrincs off, encryptwallet makes the two-leaf tree, and the wallet has P2MR addresses")
        node.createwallet("off_to_encrypt")
        off = node.get_wallet_rpc("off_to_encrypt")
        off.createwalletdescriptor("p2mr")
        off.encryptwallet(PASSPHRASE)
        active = mr_descriptors(off, active=True)
        assert_equal(len(active), 2)
        assert all("shrincs(" not in d["desc"] for d in active)
        off.getnewaddress("", "p2mr")
        off.getrawchangeaddress("p2mr")
        assert "shrincs_signing" not in off.getwalletinfo()

    def test_pair_follows_the_deployment(self):
        self.log.info("pqshrincs off, on, off, on across restarts: createwalletdescriptor puts back the pair that fits, and every coin stays spendable")
        node = self.nodes[2]

        def restart(*args):
            self.restart_node(2, extra_args=[f"-keypool={KEYPOOL}", *args])
            self.connect_nodes(1, 2)
            node.loadwallet("toggle")
            return node.get_wallet_rpc("toggle"), node.get_wallet_rpc(self.default_wallet_name).getnewaddress()

        def fund(address, amount):
            txid = self.nodes[0].get_wallet_rpc(self.default_wallet_name).sendtoaddress(address, amount)
            vout = next(o["n"] for o in self.nodes[0].getrawtransaction(txid, True)["vout"] if o["scriptPubKey"].get("address") == address)
            self.generate(self.nodes[0], 1)
            return {"txid": txid, "vout": vout}

        def spendable(wallet, outpoints):
            coins = {(c["txid"], c["vout"]): c for c in wallet.listunspent()}
            for o in outpoints:
                c = coins[(o["txid"], o["vout"])]
                assert_equal((c["spendable"], c["solvable"]), (True, True))

        def spend(wallet, outpoint, destination):
            txid = wallet.sendall([destination], inputs=[outpoint])["txid"]
            self.generate(node, 1)
            assert_equal(wallet.gettransaction(txid)["confirmations"], 1)

        node.createwallet("toggle")
        toggle = node.get_wallet_rpc("toggle")
        keys = ShrincsKeys.of_wallet(toggle)
        two = [keys.descriptor(False, shrincs=False), keys.descriptor(True, shrincs=False)]
        three = [keys.descriptor(False), keys.descriptor(True)]
        assert_equal(toggle.createwalletdescriptor("p2mr"), {"descs": two})
        a0 = fund(toggle.getnewaddress("", "p2mr"), 3)

        self.log.info("On: the three-leaf pair becomes active")
        toggle, _ = restart()
        assert_equal(toggle.createwalletdescriptor("p2mr"), {"descs": three})
        b0 = fund(toggle.getnewaddress("", "p2mr"), 2)
        spendable(toggle, [a0, b0])

        self.log.info("Off: the two-leaf pair becomes active again, no new pair is made")
        toggle, destination = restart(SHRINCS_OFF)
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "No address with a SHRINCS leaf", toggle.getnewaddress, "", "p2mr")
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "No address with a SHRINCS leaf", toggle.getrawchangeaddress, "p2mr")
        spendable(toggle, [a0, b0])
        assert_equal(toggle.createwalletdescriptor("p2mr"), {"descs": two})
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Descriptor already exists", toggle.createwalletdescriptor, "p2mr")
        assert_equal(len(mr_descriptors(toggle)), 4)
        assert_equal(sorted(d["desc"] for d in mr_descriptors(toggle, active=True)), sorted(two))
        a1_address = toggle.getnewaddress("", "p2mr")
        assert_equal(a1_address, keys.address(False, 1, shrincs=False))
        assert_equal(toggle.getrawchangeaddress("p2mr"), keys.address(True, 0, shrincs=False))
        spend(toggle, b0, destination)
        a1 = fund(a1_address, 1)
        spendable(toggle, [a0, a1])

        self.log.info("On again: the three-leaf pair is active again")
        toggle, destination = restart()
        assert_equal(toggle.createwalletdescriptor("p2mr"), {"descs": three})
        assert_equal(len(mr_descriptors(toggle)), 4)
        assert_equal(sorted(d["desc"] for d in mr_descriptors(toggle, active=True)), sorted(three))
        assert_equal(toggle.getnewaddress("", "p2mr"), keys.address(False, 1))
        spendable(toggle, [a0, a1])
        spend(toggle, a0, destination)
        spend(toggle, a1, destination)
        assert_equal(toggle.getbalance(), 0)
        node.unloadwallet("toggle")
        self.restart_node(2, extra_args=[f"-keypool={KEYPOOL}", SHRINCS_OFF])
        self.connect_nodes(1, 2)

    def test_restored_backup_on_second_node(self):
        self.log.info("A backup from before the P2MR descriptors, restored on another node: both derive the same SHRINCS keys")
        node0, node1 = self.nodes[0], self.nodes[1]
        node0.createwallet("original")
        original = node0.get_wallet_rpc("original")
        backup = os.path.join(self.options.tmpdir, "original.bak")
        original.backupwallet(backup)

        node1.restorewallet("restored", backup)
        restored = node1.get_wallet_rpc("restored")
        # The mark is in the restored database; the restore writes no state file.
        assert not state_file(node1, "restored").exists()
        assert_raises_rpc_error(RPC_WALLET_ERROR, refused(RESTORED), restored.createwalletdescriptor, "p2mr", shrincs_stateful=True)
        assert_equal(mr_descriptors(restored), [])
        res_restored = restored.createwalletdescriptor("p2mr")
        res_original = original.createwalletdescriptor("p2mr")
        assert_equal(res_restored, res_original)
        assert_equal(restored.getnewaddress("", "p2mr"), original.getnewaddress("", "p2mr"))

        self.log.info("With the default neither of them signs statefully")
        assert_equal(original.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": STATELESS_DEFAULT})
        assert_equal(restored.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": RESTORED})
        assert not state_file(node0, "original").exists()

        self.log.info("The restored wallet cannot opt in through an import either, and the mark is kept without the state file")
        private = mr_descriptors(restored, private=True)
        request = [{"desc": d["desc"], "timestamp": "now", "active": True, "internal": d["internal"], "shrincs_stateful": True} for d in private]
        for r in restored.importdescriptors(request):
            assert_equal(r["success"], False)
            assert_equal(r["error"]["message"], refused(RESTORED))
        node1.unloadwallet("restored")
        if state_file(node1, "restored").exists():
            os.remove(state_file(node1, "restored"))
        node1.loadwallet("restored")
        restored = node1.get_wallet_rpc("restored")
        assert_equal(restored.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": RESTORED})
        xpub = restored.addhdkey()["xpub"]
        assert_raises_rpc_error(RPC_WALLET_ERROR, refused(RESTORED), restored.createwalletdescriptor, "p2mr", hdkey=xpub, shrincs_stateful=True)
        assert_equal(len(mr_descriptors(restored)), 2)
        for r in restored.importdescriptors(request):
            assert_equal(r["error"]["message"], refused(RESTORED))
        assert_equal(restored.getwalletinfo()["shrincs_signing"]["mode"], "stateless-only")

    def test_restore_killed_between_its_writes(self):
        self.log.info("-testshrincscrash is checked when the node starts, also with no wallet loaded")
        node0, node1 = self.nodes[0], self.nodes[1]
        self.stop_node(1)
        node1.assert_start_raises_init_error(["-nowallet", "-testshrincscrash=bogus"], "Error: Unknown -testshrincscrash value 'bogus'")

        self.log.info("restorewallet killed after the marked copy has the wallet's name leaves no restored wallet that can opt in")
        node0.createwallet("killed_original")
        original = node0.get_wallet_rpc("killed_original")
        backup = os.path.join(self.options.tmpdir, "killed_original.bak")
        original.backupwallet(backup)
        self.start_node(1, extra_args=self.extra_args[1] + ["-testshrincscrash=restore:1"])
        try:
            node1.restorewallet("killed_restore", backup)
        except Exception:  # noqa: BLE001 (the node stops while it answers)
            pass
        node1.wait_until_stopped()
        with open(node1.debug_log_path, encoding="utf-8") as log:
            assert "Simulating a crash at the SHRINCS point restore." in log.read()
        # The database is there with the mark in it, and so is the marked copy under its own name,
        # which no call loads.
        names = sorted(p.name for p in wallet_dir(node1, "killed_restore").iterdir())
        assert_equal(len(names), 2)
        assert_equal(names[0], "wallet.dat")
        assert names[1].startswith("wallet.dat.restore-"), names
        self.start_node(1, extra_args=self.extra_args[1] + ["-p2mrspend=shrincs"])
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        try:
            node1.loadwallet("killed_restore")
        except JSONRPCException:
            # No restored wallet is there: the restore is run again.
            node1.restorewallet("killed_restore", backup)
        restored = node1.get_wallet_rpc("killed_restore")
        assert_raises_rpc_error(RPC_WALLET_ERROR, refused(RESTORED), restored.createwalletdescriptor, "p2mr", shrincs_stateful=True)
        assert_equal(mr_descriptors(restored), [])
        restored.createwalletdescriptor("p2mr")
        assert_equal(restored.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": RESTORED})

        self.log.info("The restored wallet signs through its SHRINCS leaf statelessly")
        address = restored.getnewaddress("", "p2mr")
        txid = node0.get_wallet_rpc(self.default_wallet_name).sendtoaddress(address, 1)
        self.generate(node0, 1)
        vout = next(o["n"] for o in restored.gettransaction(txid, verbose=True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
        raw = node1.createrawtransaction([{"txid": txid, "vout": vout}], [{original.getnewaddress(): 0.99}])
        signed = restored.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        stack = tx_from_hex(signed["hex"]).wit.vtxinwit[0].scriptWitness.stack
        assert_equal((stack[1][-1], len(stack[0])), (OP_CHECKSHRINCS, STATELESS_SIGNATURE))
        node1.unloadwallet("killed_restore")
        self.restart_node(1)
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)

    def test_concurrent_restores(self):
        self.log.info(f"Two restorewallet calls of one name at once, {RESTORE_RACES} times: every restored wallet that loads refuses the opt-in")
        node0, node1 = self.nodes[0], self.nodes[1]
        node0.createwallet("raced_original")
        backup = os.path.join(self.options.tmpdir, "raced_original.bak")
        node0.get_wallet_rpc("raced_original").backupwallet(backup)
        conns = [node1.create_new_rpc_connection() for _ in range(2)]
        loaded = 0
        outcomes = {}
        unmarked = []
        for i in range(RESTORE_RACES):
            name = f"raced_{i}"
            # An empty wallet directory is allowed; with it both calls pass the directory check.
            if i % 4:
                os.mkdir(wallet_dir(node1, name))
            barrier = threading.Barrier(2)
            results = [None, None]

            def restore(k):
                barrier.wait()
                # The second call starts a little later in most races: the window in which the
                # first one has written its files and the second has passed its checks.
                time.sleep(k * (i % 7) * 0.001)
                try:
                    results[k] = conns[k].restorewallet(name, backup)
                except JSONRPCException as e:
                    results[k] = e.error["message"]
            threads = [threading.Thread(target=restore, args=(k,)) for k in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            kind = tuple(sorted("ok" if isinstance(r, dict) else r.split("'")[0][:50] for r in results))
            outcomes[kind] = outcomes.get(kind, 0) + 1
            if name not in node1.listwallets():
                continue
            loaded += 1
            restored = node1.get_wallet_rpc(name)
            for again in (False, True):
                if again:
                    # Also when loaded again.
                    node1.loadwallet(name)
                try:
                    restored.createwalletdescriptor("p2mr", shrincs_stateful=True)
                    unmarked.append(name)
                    break
                except JSONRPCException as e:
                    assert_equal(e.error["message"], refused(RESTORED))
                finally:
                    node1.unloadwallet(name)
        self.log.info(f"  {loaded} of {RESTORE_RACES} races left a restored wallet loaded; outcomes {outcomes}")
        assert_equal(unmarked, [])
        assert loaded > 0

    def test_import_is_a_copy(self):
        self.log.info("A wallet that made its SHRINCS keys statelessly cannot opt in later by importing them with shrincs_stateful")
        node = self.nodes[0]
        three = node.get_wallet_rpc("three")
        private = mr_descriptors(three, private=True)
        for d in private:
            assert "]tprv" in d["desc"].split("shrincs(")[1].split(")")[0], d["desc"]
        flagged = [{"desc": d["desc"], "timestamp": "now", "active": True, "internal": d["internal"], "range": d["range"], "shrincs_stateful": True} for d in private]
        had_state_file = state_file(node, "three").exists()
        res = three.importdescriptors(flagged)
        assert_equal([(r["success"], r.get("error", {}).get("message")) for r in res], [(False, ONCE), (False, ONCE)])
        assert_equal(three.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": STATELESS_DEFAULT})
        assert_equal(state_file(node, "three").exists(), had_state_file)

        self.log.info("A blank wallet that gets its first SHRINCS keys by a flagged import, in one call, signs statefully")
        self.nodes[1].createwallet("flagged_copy", blank=True)
        flagged_copy = self.nodes[1].get_wallet_rpc("flagged_copy")
        assert_equal(flagged_copy.importdescriptors(flagged), [{"success": True}, {"success": True}])
        assert_equal(flagged_copy.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        self.nodes[1].unloadwallet("flagged_copy")

        self.log.info("listdescriptors true imported into a blank wallet: stateless-only, and the opt-in is refused")
        node.createwallet("copy", blank=True)
        copy = node.get_wallet_rpc("copy")
        res = copy.importdescriptors([{"desc": d["desc"], "timestamp": "now", "active": True, "internal": d["internal"], "range": [0, KEYPOOL - 1]} for d in private])
        assert_equal(res, [{"success": True}, {"success": True}])
        assert_equal(sorted(d["desc"] for d in mr_descriptors(copy)), sorted(d["desc"] for d in mr_descriptors(three)))
        assert_equal(copy.getnewaddress("", "p2mr"), self.three_keys.address(False, 0))
        assert_equal(copy.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": IMPORTED_SHRINCS})
        res = copy.importdescriptors([{"desc": private[0]["desc"], "timestamp": "now", "active": True, "internal": private[0]["internal"], "shrincs_stateful": True}])
        assert_equal(res[0]["error"]["message"], refused(IMPORTED_SHRINCS))
        xpub = copy.addhdkey()["xpub"]
        assert_raises_rpc_error(RPC_WALLET_ERROR, refused(IMPORTED_SHRINCS), copy.createwalletdescriptor, "p2mr", hdkey=xpub, shrincs_stateful=True)

        self.log.info("An import that fails changes no SHRINCS state: a stateful wallet stays stateful")
        stateful = node.get_wallet_rpc("stateful")
        assert_equal(stateful.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        wpkh = [d for d in node.get_wallet_rpc(self.default_wallet_name).listdescriptors(True)["descriptors"] if d["desc"].startswith("wpkh(")][0]
        bad_range = {"timestamp": "now", "range": [0, 3], "next_index": 9}
        for desc in (private[0]["desc"], wpkh["desc"]):
            res = stateful.importdescriptors([{"desc": desc, **bad_range}])
            assert_equal([(r["success"], r["error"]["message"]) for r in res], [(False, "next_index is out of range")])
            assert_equal(stateful.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        # Its own descriptors again, with a range that leaves out the one it has: refused when the
        # descriptor is added, which comes after the checks of the request.
        own = stateful.listdescriptors(True)["descriptors"]
        for prefix in ("mr(", "wpkh("):
            (desc,) = [d for d in own if d["desc"].startswith(prefix) and d["active"] and not d["internal"]]
            res = stateful.importdescriptors([{"desc": desc["desc"], "timestamp": "now", "range": [desc["range"][1] + 5, desc["range"][1] + 6]}])
            assert_equal([r["success"] for r in res], [False])
            assert f"new range must include current range = [{desc['range'][0]},{desc['range'][1]}]" in res[0]["error"]["message"], res
            assert_equal(stateful.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})

        self.log.info("An import that fails writes no state file and no mark to a wallet without a state")
        node.createwallet("failed_import", blank=True)
        failed = node.get_wallet_rpc("failed_import")
        for desc in (private[0]["desc"], wpkh["desc"]):
            res = failed.importdescriptors([{"desc": desc, **bad_range}])
            assert_equal([(r["success"], r["error"]["message"]) for r in res], [(False, "next_index is out of range")])
            assert not state_file(node, "failed_import").exists()
        # Nothing marked it: its first SHRINCS keys, made with shrincs_stateful, sign statefully.
        # (Keys of its own: those of "three" are held by stateless-only wallets of this node, which
        # stop them for every wallet of the node.)
        xpub = failed.addhdkey()["xpub"]
        failed.createwalletdescriptor("p2mr", hdkey=xpub, shrincs_stateful=True)
        assert_equal(failed.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        node.unloadwallet("failed_import")

        self.log.info("A stateful wallet that imports any private key signs statelessly from then on")
        res = stateful.importdescriptors([{"desc": wpkh["desc"], "timestamp": "now", "range": [0, 2]}])
        assert_equal(res, [{"success": True}])
        assert_equal(stateful.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": IMPORTED})
        self.restart_node(0)
        self.connect_nodes(0, 1)
        node.loadwallet("stateful")
        node.loadwallet("three")
        stateful = node.get_wallet_rpc("stateful")
        assert_equal(stateful.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": IMPORTED})

    def test_opt_in_that_ends_stateless(self):
        self.log.info("An opt-in that another loaded wallet with the same keys turns stateless-only at once says so")
        node = self.nodes[0]
        node.createwallet("dup_original")
        original = node.get_wallet_rpc("dup_original")
        wallet_dir(node, "dupcopy").mkdir()
        original.backupwallet(str(wallet_dir(node, "dupcopy") / "wallet.dat"))
        node.loadwallet("dupcopy")
        copy = node.get_wallet_rpc("dupcopy")
        res = original.createwalletdescriptor("p2mr", shrincs_stateful=True)
        assert "warnings" not in res
        assert_equal(original.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        res = copy.createwalletdescriptor("p2mr", shrincs_stateful=True)
        assert_equal(res["warnings"], [STATELESS_AFTER_OPT_IN + SAME_PROCESS])
        for w in (original, copy):
            assert_equal(w.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": SAME_PROCESS})

        self.log.info("The same for an import with shrincs_stateful")
        node.createwallet("dup_stateful")
        stateful = node.get_wallet_rpc("dup_stateful")
        stateful.createwalletdescriptor("p2mr", shrincs_stateful=True)
        node.createwallet("dup_import", blank=True)
        imported = node.get_wallet_rpc("dup_import")
        request = [{"desc": d["desc"], "timestamp": "now", "active": True, "internal": d["internal"], "range": [0, KEYPOOL - 1], "shrincs_stateful": True}
                   for d in mr_descriptors(stateful, private=True)]
        res = imported.importdescriptors(request)
        assert_equal([r["success"] for r in res], [True, True])
        # The keys of the first descriptor already match: both results say so.
        for r in res:
            assert_equal(r["warnings"], [STATELESS_AFTER_OPT_IN + SAME_PROCESS])
        for w in (stateful, imported):
            assert_equal(w.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": SAME_PROCESS})
        for name in ("dup_original", "dupcopy", "dup_stateful", "dup_import"):
            node.unloadwallet(name)

    def test_imported_seed(self):
        self.log.info("An imported non-SHRINCS xprv, then createwalletdescriptor \"p2mr\" with it: the opt-in is refused")
        node = self.nodes[0]
        source = node.get_wallet_rpc(self.default_wallet_name)
        wpkh = [d for d in source.listdescriptors(True)["descriptors"] if d["desc"].startswith("wpkh(") and d["active"] and not d["internal"]][0]
        node.createwallet("imported_seed")
        wallet = node.get_wallet_rpc("imported_seed")
        assert_equal(wallet.importdescriptors([{"desc": wpkh["desc"], "timestamp": "now", "range": [0, 2]}]), [{"success": True}])
        (source_key,) = source.gethdkeys()
        hdkey = source_key["xpub"]
        assert hdkey in [k["xpub"] for k in wallet.gethdkeys()]
        assert_raises_rpc_error(RPC_WALLET_ERROR, refused(IMPORTED), wallet.createwalletdescriptor, "p2mr", hdkey=hdkey, shrincs_stateful=True)
        assert_equal(mr_descriptors(wallet), [])
        # Without the opt-in it makes the same keys as the wallet the key came from would.
        res = wallet.createwalletdescriptor("p2mr", hdkey=hdkey)
        assert_equal(len(res["descs"]), 2)
        assert_equal(wallet.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": IMPORTED})

    def test_addhdkey(self):
        self.log.info("addhdkey with a given xprv is an import; a generated one is not")
        node = self.nodes[0]
        node.createwallet("given_hdkey", blank=True)
        given = node.get_wallet_rpc("given_hdkey")
        xpub = given.addhdkey(ExtendedPrivateKey.from_seed(bytes(range(32))).to_string())["xpub"]
        assert_raises_rpc_error(RPC_WALLET_ERROR, refused(ADDHDKEY), given.createwalletdescriptor, "p2mr", hdkey=xpub, shrincs_stateful=True)
        node.createwallet("generated_hdkey", blank=True)
        generated = node.get_wallet_rpc("generated_hdkey")
        xpub = generated.addhdkey()["xpub"]
        generated.createwalletdescriptor("p2mr", hdkey=xpub, shrincs_stateful=True)
        assert_equal(generated.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})

    def test_locked_wallet(self):
        self.log.info("An encrypted, locked wallet with an empty SHRINCS key pool gives no address it cannot sign for")
        node = self.nodes[0]
        node.createwallet("locked", passphrase=PASSPHRASE)
        wallet = node.get_wallet_rpc("locked")
        with WalletUnlock(wallet, PASSPHRASE):
            keys = ShrincsKeys.of_wallet(wallet)
            assert_equal(wallet.createwalletdescriptor("p2mr"), {"descs": [keys.descriptor(False), keys.descriptor(True)]})
        for index in range(KEYPOOL):
            address = wallet.getnewaddress("", "p2mr")
            assert_equal(address, keys.address(False, index))
            info = wallet.getaddressinfo(address)
            assert_equal((info["ismine"], info["solvable"]), (True, True))
        for _ in range(2):
            assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first", wallet.getnewaddress, "", "p2mr")
        for index in range(KEYPOOL):
            assert_equal(wallet.getrawchangeaddress("p2mr"), keys.address(True, index))
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first", wallet.getrawchangeaddress, "p2mr")
        assert_equal(wallet.getaddressinfo(keys.address(False, KEYPOOL))["ismine"], False)
        with WalletUnlock(wallet, PASSPHRASE):
            assert_equal(wallet.getnewaddress("", "p2mr"), keys.address(False, KEYPOOL))

    def test_encryptwallet(self):
        self.log.info("encryptwallet after the descriptors exist: the new active pair has three leaves again")
        node = self.nodes[0]
        node.createwallet("encrypt_after")
        wallet = node.get_wallet_rpc("encrypt_after")
        before = wallet.createwalletdescriptor("p2mr")["descs"]
        wallet.encryptwallet(PASSPHRASE)
        active = mr_descriptors(wallet, active=True)
        assert_equal(len(active), 2)
        for d in active:
            assert "shrincs(" in d["desc"]
            assert d["desc"] not in before
        assert_equal(sorted(d["desc"] for d in mr_descriptors(wallet, active=False)), sorted(before))
        wallet.getnewaddress("", "p2mr")
        wallet.getrawchangeaddress("p2mr")
        assert_equal(wallet.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": STATELESS_DEFAULT})

        self.log.info("encryptwallet of a stateful wallet keeps it stateful: the new keys come from the wallet's own new seed")
        node.createwallet("encrypt_stateful")
        wallet = node.get_wallet_rpc("encrypt_stateful")
        wallet.createwalletdescriptor("p2mr", shrincs_stateful=True)
        wallet.encryptwallet(PASSPHRASE)
        assert_equal(wallet.getwalletinfo()["shrincs_signing"], {"mode": "stateful"})
        assert all("shrincs(" in d["desc"] for d in mr_descriptors(wallet, active=True))

    def wallet_tool(self, *args):
        node = self.nodes[0]
        argv = self.get_binaries().wallet_argv() + [f"-datadir={node.datadir_path}", "-chain=regtest", *args]
        subprocess.run(argv, check=True, capture_output=True, text=True)

    def test_wallet_from_dump(self):
        self.log.info("A wallet made with createfromdump is a copy: the opt-in is refused")
        node = self.nodes[0]
        node.createwallet("dumped")
        node.unloadwallet("dumped")
        dumpfile = os.path.join(self.options.tmpdir, "dumped.dump")
        self.wallet_tool("-wallet=dumped", f"-dumpfile={dumpfile}", "dump")
        self.wallet_tool("-wallet=from_dump", f"-dumpfile={dumpfile}", "createfromdump")
        node.loadwallet("from_dump")
        wallet = node.get_wallet_rpc("from_dump")
        assert_raises_rpc_error(RPC_WALLET_ERROR, refused(FROM_DUMP), wallet.createwalletdescriptor, "p2mr", shrincs_stateful=True)
        wallet.createwalletdescriptor("p2mr")
        assert_equal(wallet.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": FROM_DUMP})

    def test_restore_where_shrincs_cannot_be_active(self):
        self.log.info("On a chain where pqshrincs cannot be active, restorewallet writes no SHRINCS state file, as in v32.1")
        node = self.nodes[1]
        self.stop_node(1)
        node.chain = "signet"
        node.replace_in_config([("regtest=", "signet="), ("[regtest]", "[signet]")])
        node.assert_start_raises_init_error(["-signetchallenge=51", "-maxconnections=0", "-nowallet", "-testshrincscrash=restore:1"], "Error: -testshrincscrash is for regtest only")
        node.assert_start_raises_init_error(["-signetchallenge=51", "-maxconnections=0", "-nowallet", "-testshrincsswitch=1"], "Error: -testshrincsswitch is for regtest only")
        self.start_node(1, extra_args=["-signetchallenge=51", "-maxconnections=0"])
        # Difference 10 from v32.1 in doc/pq/spec.md, on a network where pqshrincs cannot be active.
        help_text = node.help("createwalletdescriptor")
        assert "shrincs_stateful" in help_text and '"warnings"' in help_text, help_text
        # Difference 11: the named conversion of the option, on this network too.
        assert ["createwalletdescriptor", 1, "shrincs_stateful", False] in node.help("dump_all_command_conversions")
        # The listing with hidden commands has the description of migratetop2mr of difference 10.
        (migrate,) = [m for m in node.getopenrpcinfo(True)["methods"] if m["name"] == "migratetop2mr"]
        assert "if the address has a SHRINCS leaf, one through that leaf" in " ".join(migrate["description"].split()), migrate["description"]
        node.createwallet("signet_wallet")
        wallet = node.get_wallet_rpc("signet_wallet")
        # Where pq is not active the address type p2mr does not exist: that error comes first, as in
        # v32.1. The SHRINCS refusal answers another address type.
        assert_raises_rpc_error(RPC_INVALID_ADDRESS_OR_KEY, "Unknown address type 'p2mr'", wallet.createwalletdescriptor, "p2mr", shrincs_stateful=True)
        assert_raises_rpc_error(RPC_INVALID_PARAMETER, NOT_THREE_LEAF, wallet.createwalletdescriptor, "bech32m", shrincs_stateful=True)
        backup = os.path.join(self.options.tmpdir, "signet_wallet.bak")
        wallet.backupwallet(backup)
        # No log line, no state file and no database record: the load after the restore, and a
        # load after it, find nothing to report.
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["SHRINCS"]):
            node.restorewallet("signet_restored", backup)
            node.unloadwallet("signet_restored")
            node.loadwallet("signet_restored")
        restored = node.get_wallet_rpc("signet_restored")
        assert not state_file(node, "signet_restored").exists()
        assert "shrincs_signing" not in restored.getwalletinfo()
        assert_equal(set(restored.getwalletinfo()), V32_INFO_FIELDS)
        self.stop_node(1)
        node.chain = "regtest"
        node.replace_in_config([("signet=", "regtest="), ("[signet]", "[regtest]")])
        self.start_node(1)
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)

    def test_import_without_shrincs_private_key(self):
        self.log.info("A descriptor with a fixed public SHRINCS key and a private Schnorr key: the import brings no SHRINCS private key")
        node = self.nodes[0]
        master = ExtendedPrivateKey.from_seed(bytes(range(32)))
        shrincs_pubkey = shrincs_from_bip32_child(master.derive_path("9h").key.get_bytes())[1].hex()
        desc = descsum_create(f"mr({{pk({master.to_string()}/0/*),shrincs({shrincs_pubkey})}})")
        request = {"desc": desc, "timestamp": "now", "active": True, "range": [0, 2]}
        node.createwallet("shrincs_public", blank=True)
        wallet = node.get_wallet_rpc("shrincs_public")
        res = wallet.importdescriptors([request])
        assert_equal([(r["success"], r["warnings"]) for r in res], [(True, ["Not all private keys provided. Some wallet functionality may return unexpected errors"])])
        # The generic mark of any imported private key, not that of SHRINCS private keys.
        assert_equal(wallet.getwalletinfo()["shrincs_signing"], {"mode": "stateless-only", "reason": IMPORTED})

        self.log.info("shrincs_stateful on an import that gives the wallet no SHRINCS private key is refused and changes nothing")
        node.createwallet("shrincs_public_flagged", blank=True)
        flagged = node.get_wallet_rpc("shrincs_public_flagged")
        res = flagged.importdescriptors([{**request, "shrincs_stateful": True}])
        assert_equal([(r["success"], r["error"]["code"], r["error"]["message"]) for r in res], [(False, RPC_INVALID_PARAMETER, NO_SHRINCS_PRIVATE_KEY)])
        assert "shrincs_signing" not in flagged.getwalletinfo()
        assert not state_file(node, "shrincs_public_flagged").exists()
        assert_equal(flagged.listdescriptors()["descriptors"], [])

        self.log.info("The same for a watch-only wallet")
        node.createwallet("shrincs_watch_only", disable_private_keys=True, blank=True)
        watch_only = node.get_wallet_rpc("shrincs_watch_only")
        public = wallet.listdescriptors()["descriptors"][0]["desc"]
        res = watch_only.importdescriptors([{"desc": public, "timestamp": "now", "active": True, "range": [0, 2], "shrincs_stateful": True}])
        assert_equal([(r["success"], r["error"]["code"], r["error"]["message"]) for r in res], [(False, RPC_INVALID_PARAMETER, NO_SHRINCS_PRIVATE_KEY)])
        assert "shrincs_signing" not in watch_only.getwalletinfo()
        assert not state_file(node, "shrincs_watch_only").exists()
        assert_equal(watch_only.listdescriptors()["descriptors"], [])
        # Without the option the watch-only import is accepted, as before.
        assert_equal(watch_only.importdescriptors([{"desc": public, "timestamp": "now", "active": True, "range": [0, 2]}]), [{"success": True}])
        for name in ("shrincs_public", "shrincs_public_flagged", "shrincs_watch_only"):
            node.unloadwallet(name)

    def test_failed_multipath_import(self):
        # Bitcoin Core v32.1 (and f55994aac8) adds the descriptors of a multipath request one after
        # the other: the update of the external one to [0,5] is kept when the internal one, which
        # covers [0,9], refuses [0,5]. The request fails. A request that can change the SHRINCS
        # mode is checked as a whole first and changes nothing when it fails.
        master = ExtendedPrivateKey.from_seed(bytes(range(1, 33)))
        changed = {"external": [0, 5], "internal": [0, 9]}
        unchanged = {"external": [0, 2], "internal": [0, 9]}

        def ranges(wallet):
            return {("internal" if d["internal"] else "external"): d["range"] for d in wallet.listdescriptors()["descriptors"]}

        def failed_update(node, name, key, expected):
            wallet = node.get_wallet_rpc(name)
            multipath = descsum_create(f"wpkh({key}/<0;1>/*)")
            assert_equal(wallet.importdescriptors([{"desc": multipath, "active": True, "timestamp": "now", "range": [0, 2]}])[0]["success"], True)
            assert_equal(wallet.importdescriptors([{"desc": descsum_create(f"wpkh({key}/1/*)"), "active": True, "internal": True, "timestamp": "now", "range": [0, 9]}])[0]["success"], True)
            assert_equal(ranges(wallet), unchanged)
            (res,) = wallet.importdescriptors([{"desc": multipath, "active": True, "timestamp": "now", "range": [0, 5]}])
            assert_equal(res["success"], False)
            assert "new range must include current range = [0,9]" in res["error"]["message"], res
            assert_equal(ranges(wallet), expected)
            return wallet

        self.log.info("A failed multipath import that cannot change the SHRINCS mode leaves what v32.1 leaves: pqshrincs off")
        node = self.nodes[2]
        self.restart_node(2, extra_args=[f"-keypool={KEYPOOL}", SHRINCS_OFF])
        assert "pqshrincs" not in node.getdeploymentinfo()["deployments"]
        node.createwallet("multipath_off", blank=True)
        wallet = failed_update(node, "multipath_off", master.to_string(), changed)
        assert "shrincs_signing" not in wallet.getwalletinfo()
        node.unloadwallet("multipath_off")

        self.log.info("The same in a watch-only wallet where pqshrincs is active")
        node = self.nodes[0]
        node.createwallet("multipath_watch_only", disable_private_keys=True, blank=True)
        wallet = failed_update(node, "multipath_watch_only", master.pubkey().to_string(), changed)
        assert "shrincs_signing" not in wallet.getwalletinfo()
        node.unloadwallet("multipath_watch_only")

        self.log.info("With private keys where pqshrincs is active the import would mark the wallet: it changes nothing")
        node.createwallet("multipath_private", blank=True)
        failed_update(node, "multipath_private", master.to_string(), unchanged)
        node.unloadwallet("multipath_private")


if __name__ == '__main__':
    WalletShrincsCreateTest(__file__).main()
