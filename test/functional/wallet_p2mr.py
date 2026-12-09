#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Pay-to-Merkle-Root (BIP 360) addresses in the wallet.

A wallet has P2MR addresses after `createwalletdescriptor "p2mr"`. Each address is a tree of two
leaves: a Schnorr key with OP_CHECKSIG and an SLH-DSA key with OP_CHECKSLHDSA. Both keys come
from the wallet's BIP 32 master key; the test derives them a second time in Python.

Node 0 enforces the post-quantum deployment ("pq"), which is always active on regtest. Node 1
has the deployment turned off and behaves as Bitcoin Core v32.1 does. The nodes are not
connected. Both run with the pqshrincs deployment off, so that the wallet makes the tree of two
leaves it makes where pqshrincs is not active; wallet_shrincs_create.py tests the tree with a
SHRINCS leaf.
"""

from decimal import Decimal
import os
import re

from test_framework.address import (
    base58_to_byte,
    merkle_root_to_p2mr,
)
from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.messages import COIN
from test_framework.key import (
    ECKey,
    compute_xonly_pubkey,
)
from test_framework.script import (
    CScript,
    OP_CHECKSIG,
    OP_CHECKSLHDSA,
    hash160,
    p2mr_construct,
)
from test_framework.slhdsa import derive_from_bip32_child
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet_util import WalletUnlock

PQ_OFF = "-vbparams=pq:-2:9223372036854775807"
SHRINCS_OFF = "-vbparams=pqshrincs:-2:9223372036854775807"
KEYPOOL = 3
RPC_INVALID_ADDRESS_OR_KEY = -5
RPC_WALLET_ERROR = -4
RPC_WALLET_KEYPOOL_RAN_OUT = -12
RPC_WALLET_UNLOCK_NEEDED = -13
PASSPHRASE = "a passphrase"
FEE_RATE = 10  # sat/vB
SCHNORR_WITNESS = (64, 34, 33)
SLHDSA_WITNESS = (7856, 34, 33)
MAX_STANDARD_TX_WEIGHT = 400_000


class P2MRKeys:
    """The keys of the P2MR addresses of a wallet, derived from its master key by the test.

    Schnorr keys: m/360h/1h/0h/<0 or 1>/i. SLH-DSA keys: made from the hardened child i of the
    node m/360h/1h/1h/<0h or 1h>.
    """

    def __init__(self, master):
        self.master = master
        self.fingerprint = master._fingerprint().hex()
        self.account = master.derive_path("360h/1h/0h")
        self.nodes = [master.derive_path(f"360h/1h/1h/{internal}h") for internal in (0, 1)]

    @classmethod
    def of_wallet(cls, wallet):
        """Read the master key from a descriptor in use that Bitcoin Core v32.1 makes too."""
        for descriptor in wallet.listdescriptors(True)["descriptors"]:
            found = re.match(r"wpkh\((tprv\w+)/", descriptor["desc"])
            if found and descriptor["active"]:
                payload, _ = base58_to_byte(found.group(1))
                assert_equal(len(payload), 77)
                key = ECKey()
                key.set(payload[45:77], compressed=True)
                return cls(ExtendedPrivateKey(key, payload[12:44]))
        raise AssertionError("the wallet has no wpkh() descriptor")

    def descriptor(self, internal):
        """The descriptor as the wallet shows it without private keys."""
        node = self.nodes[internal]
        node_id = hash160(node.key.get_pubkey().get_bytes()).hex()
        return descsum_create(
            f"mr({{pk([{self.fingerprint}/360h/1h/0h]{self.account.pubkey().to_string()}/{int(internal)}/*),"
            f"slh([{self.fingerprint}/360h/1h/1h/{int(internal)}h]{node_id}:{node.chaincode.hex()}/*h)}})")

    def tree(self, internal, index):
        xonly = compute_xonly_pubkey(self.account.derive_path(f"{int(internal)}/{index}").key.get_bytes())[0]
        slh = derive_from_bip32_child(self.nodes[internal].derive_path(f"{index}h").key.get_bytes())[1]
        return xonly, slh, p2mr_construct([
            ("pk", CScript([xonly, OP_CHECKSIG])),
            ("slh", CScript([slh, OP_CHECKSLHDSA])),
        ])

    def address(self, internal, index):
        return merkle_root_to_p2mr(self.tree(internal, index)[2].merkle_root)


def mr_descriptors(wallet, private=False):
    return [d for d in wallet.listdescriptors(private)["descriptors"] if d["desc"].startswith("mr(")]


class WalletP2MRTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.extra_args = [
            [f"-keypool={KEYPOOL}", SHRINCS_OFF],
            [f"-keypool={KEYPOOL}", PQ_OFF, SHRINCS_OFF],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()

    def run_test(self):
        self.test_no_p2mr_until_asked()
        self.test_addresses()
        self.test_deployment_off()
        self.test_import()
        self.test_receive()
        self.test_no_key_above_an_slhdsa_key()
        self.test_watch_only_copy()
        self.test_locked_wallet()
        self.test_wallet_from_node_with_deployment_off()
        self.test_spend_through_schnorr_leaf()
        self.test_spend_through_slhdsa_leaf()
        self.test_foreign_input_and_change_type()
        self.test_spend_option()
        self.test_coins_with_deployment_off()
        self.test_finalized_psbt_where_the_wallet_has_no_leaf()

    def test_no_p2mr_until_asked(self):
        self.log.info("A new wallet has no P2MR descriptor and makes no P2MR address")
        node = self.nodes[0]
        node.createwallet("p2mr")
        wallet = node.get_wallet_rpc("p2mr")
        assert_equal(mr_descriptors(wallet), [])
        assert_equal(len(wallet.listdescriptors()["descriptors"]), 8)
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: No p2mr addresses available.", wallet.getnewaddress, "", "p2mr")
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: No p2mr addresses available.", wallet.getrawchangeaddress, "p2mr")
        # The address types that a new address has without being asked for one stay as they are.
        assert wallet.getnewaddress().startswith("bcrt1q")
        assert wallet.getrawchangeaddress().startswith("bcrt1q")
        # What the wallet derives from its master key when it is not told from which key.
        self.derived_before = wallet.derivehdkey("m/7h")

    def test_addresses(self):
        self.log.info("createwalletdescriptor \"p2mr\" adds a receiving and a change descriptor")
        wallet = self.nodes[0].get_wallet_rpc("p2mr")
        self.keys = P2MRKeys.of_wallet(wallet)
        res = wallet.createwalletdescriptor("p2mr")
        assert_equal(res, {"descs": [self.keys.descriptor(False), self.keys.descriptor(True)]})
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Descriptor already exists", wallet.createwalletdescriptor, "p2mr")
        # The extended key in the new descriptors is a key of the wallet's one master key, not a
        # second master key: what is derived without naming a key is what it was.
        assert_equal(wallet.derivehdkey("m/7h"), self.derived_before)

        listed = {d["desc"]: d for d in mr_descriptors(wallet)}
        assert_equal(sorted(listed), sorted(res["descs"]))
        for internal in (False, True):
            entry = listed[self.keys.descriptor(internal)]
            assert_equal((entry["active"], entry["internal"], entry["range"], entry["next_index"]), (True, internal, [0, KEYPOOL - 1], 0))
        assert_equal(len(wallet.listdescriptors()["descriptors"]), 10)

        self.log.info("Addresses are the ones that the keys of BIP 32 give")
        for index in range(3):
            assert_equal(wallet.getnewaddress("", "p2mr"), self.keys.address(False, index))
        assert_equal(wallet.getrawchangeaddress("p2mr"), self.keys.address(True, 0))
        assert_equal(wallet.getnewaddress(address_type="p2mr", label="savings"), self.keys.address(False, 3))
        assert_equal(wallet.getaddressesbylabel("savings"), {self.keys.address(False, 3): {"purpose": "receive"}})
        # Other addresses are not affected.
        assert wallet.getnewaddress().startswith("bcrt1q")
        assert wallet.getnewaddress("", "bech32m").startswith("bcrt1p")

        self.log.info("One descriptor alone can be made, and only once")
        self.nodes[0].createwallet("p2mr_change_only")
        change_only = self.nodes[0].get_wallet_rpc("p2mr_change_only")
        keys = P2MRKeys.of_wallet(change_only)
        assert_equal(change_only.createwalletdescriptor("p2mr", internal=True), {"descs": [keys.descriptor(True)]})
        assert_equal(change_only.getrawchangeaddress("p2mr"), keys.address(True, 0))
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: No p2mr addresses available.", change_only.getnewaddress, "", "p2mr")
        assert_equal(change_only.createwalletdescriptor("p2mr"), {"descs": [keys.descriptor(False)]})
        assert_equal(change_only.getnewaddress("", "p2mr"), keys.address(False, 0))

        self.log.info("A wallet without private keys cannot make the descriptors")
        self.nodes[0].createwallet("p2mr_watch_only", disable_private_keys=True)
        assert_raises_rpc_error(RPC_INVALID_ADDRESS_OR_KEY, "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'",
                                self.nodes[0].get_wallet_rpc("p2mr_watch_only").createwalletdescriptor, "p2mr")

    def test_deployment_off(self):
        self.log.info("With the deployment off there is no such address type, as in Bitcoin Core v32.1")
        node = self.nodes[1]
        node.createwallet("p2mr")
        wallet = node.get_wallet_rpc("p2mr")
        for call, args in ((wallet.createwalletdescriptor, ("p2mr",)), (wallet.getnewaddress, ("", "p2mr")), (wallet.getrawchangeaddress, ("p2mr",))):
            assert_raises_rpc_error(RPC_INVALID_ADDRESS_OR_KEY, "Unknown address type 'p2mr'", call, *args)
        assert_equal(mr_descriptors(wallet), [])
        assert_equal(len(wallet.listdescriptors()["descriptors"]), 8)
        for method in ("createwalletdescriptor", "getnewaddress", "getrawchangeaddress"):
            assert "p2mr" not in self.nodes[0].help(method)
            assert_equal(self.nodes[0].help(method), node.help(method))

    def test_receive(self):
        self.log.info("A payment to a P2MR address is seen and counted")
        node = self.nodes[0]
        wallet = node.get_wallet_rpc("p2mr")
        default = node.get_wallet_rpc(self.default_wallet_name)
        address = self.keys.address(False, 0)
        txid = default.sendtoaddress(address, 2)
        node.syncwithvalidationinterfacequeue()
        assert_equal(wallet.getbalances()["mine"]["untrusted_pending"], 2)
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(wallet.getbalance(), 2)
        assert_equal(wallet.getreceivedbyaddress(address), 2)
        # The wallet that has the same descriptors sees it too.
        assert_equal(node.get_wallet_rpc("p2mr_imported").getbalance(), 2)

        xonly, slh, tree = self.keys.tree(False, 0)
        (unspent,) = wallet.listunspent()
        assert_equal((unspent["txid"], unspent["address"], unspent["amount"], unspent["scriptPubKey"]), (txid, address, Decimal(2), tree.scriptPubKey.hex()))
        assert_equal((unspent["spendable"], unspent["solvable"]), (True, True))
        # The descriptor of one address is read from the tree, which does not say which of two
        # leaves was written first.
        leaves = [f"pk([{self.keys.fingerprint}/360h/1h/0h/0/0]{xonly.hex()})", f"slh([{self.keys.fingerprint}/360h/1h/1h/0h/0h]{slh.hex()})"]
        fixed = [descsum_create(f"mr({{{a},{b}}})") for a, b in (leaves, reversed(leaves))]
        assert unspent["desc"] in fixed
        assert_equal(unspent["parent_descs"], [self.keys.descriptor(False)])

        info = wallet.getaddressinfo(address)
        assert_equal((info["ismine"], info["solvable"], info["ischange"], info["iswitness"], info["witness_version"]), (True, True, False, True, 2))
        assert_equal((info["desc"], info["parent_desc"], info["witness_program"]), (unspent["desc"], self.keys.descriptor(False), tree.merkle_root.hex()))
        assert_equal(wallet.getaddressinfo(self.keys.address(True, 0))["ischange"], True)
        # An address further on than the wallet looks is not the wallet's.
        assert_equal(wallet.getaddressinfo(self.keys.address(False, 4 + KEYPOOL))["ismine"], False)

        self.log.info("A payment to the last address that the wallet looks for moves the window on")
        ahead = self.keys.address(False, 3 + KEYPOOL)
        assert_equal(wallet.getaddressinfo(ahead)["ismine"], True)
        default.sendtoaddress(ahead, 1)
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(wallet.getbalance(), 3)
        assert_equal(wallet.getaddressinfo(self.keys.address(False, 3 + 2 * KEYPOOL))["ismine"], True)
        assert_equal(wallet.getaddressinfo(self.keys.address(False, 4 + 2 * KEYPOOL))["ismine"], False)
        assert_equal(wallet.getnewaddress("", "p2mr"), self.keys.address(False, 4 + KEYPOOL))

    def test_no_key_above_an_slhdsa_key(self):
        self.log.info("Nothing that the wallet shows without private keys gives an SLH-DSA key")
        wallet = self.nodes[0].get_wallet_rpc("p2mr")
        keys = self.keys
        # A public key or an extended public key of one of these gives, with a quantum computer,
        # the private key of every SLH-DSA key below it.
        above = [keys.master, keys.master.derive_path("360h"), keys.master.derive_path("360h/1h"), keys.master.derive_path("360h/1h/1h"), *keys.nodes]
        above += [keys.nodes[0].derive_path(f"{i}h") for i in range(3)]
        secrets = []
        for key in above:
            secrets += [key.pubkey().to_string(), key.key.get_pubkey().get_bytes().hex(), key.key.get_pubkey().get_bytes()[1:].hex()]

        address = keys.address(False, 0)
        shown = [
            str(mr_descriptors(wallet)),
            str(wallet.getaddressinfo(address)),
            str(wallet.getaddressinfo(keys.address(True, 0))),
            str(wallet.listunspent()),
            str(wallet.listreceivedbyaddress()),
            str(wallet.getwalletinfo()),
        ]
        for text in shown:
            for secret in secrets:
                assert secret not in text, f"{secret} is shown"
        # The extended public key of the Schnorr leaves is shown, as it is for every other
        # descriptor. It is at m/360h/1h/0h, and the SLH-DSA keys are not below it.
        assert keys.account.pubkey().to_string() in shown[0]
        for descriptor in mr_descriptors(wallet):
            assert_equal(descriptor["desc"].count("tpub"), 1)
            assert "tpub" not in descriptor["desc"][descriptor["desc"].index("slh("):]
        # gethdkeys shows the master public key of the wallet, as it does in Bitcoin Core v32.1.
        # The P2MR descriptors are not below it there: they do not contain it.
        hdkeys = {key["xpub"]: sorted(d["desc"] for d in key["descriptors"]) for key in wallet.gethdkeys()}
        assert_equal(sorted(hdkeys), sorted([keys.master.pubkey().to_string(), keys.account.pubkey().to_string()]))
        assert_equal(hdkeys[keys.account.pubkey().to_string()], sorted(d["desc"] for d in mr_descriptors(wallet)))
        assert_equal(len(hdkeys[keys.master.pubkey().to_string()]), 8)

    def test_import(self):
        self.log.info("The descriptors with private keys give the same addresses in another wallet")
        node = self.nodes[0]
        wallet = node.get_wallet_rpc("p2mr")
        private = mr_descriptors(wallet, private=True)
        assert_equal(len(private), 2)
        for descriptor in private:
            assert_equal(descriptor["desc"].count("tprv"), 2)
        node.createwallet("p2mr_imported", blank=True)
        imported = node.get_wallet_rpc("p2mr_imported")
        res = imported.importdescriptors([{"desc": d["desc"], "active": True, "internal": d["internal"], "timestamp": "now", "range": [0, 2]} for d in private])
        assert_equal(res, [{"success": True}, {"success": True}])
        assert_equal(sorted(d["desc"] for d in mr_descriptors(imported)), sorted(d["desc"] for d in mr_descriptors(wallet)))
        for index in range(3):
            assert_equal(imported.getnewaddress("", "p2mr"), self.keys.address(False, index))
        assert_equal(imported.getrawchangeaddress("p2mr"), self.keys.address(True, 0))
        # It has the private keys: it makes the keys of more addresses than were imported.
        assert_equal(imported.getnewaddress("", "p2mr"), self.keys.address(False, 3))

        self.log.info("The descriptors without private keys cannot be imported: they do not give the SLH-DSA keys")
        node.createwallet("p2mr_public", blank=True, disable_private_keys=True)
        public = node.get_wallet_rpc("p2mr_public")
        res = public.importdescriptors([{"desc": self.keys.descriptor(False), "timestamp": "now", "range": [0, 2]}])
        assert_equal(res[0]["success"], False)
        assert_equal(res[0]["error"]["message"], "Cannot expand descriptor. Probably because of hardened derivations without private keys provided")
        assert_equal(public.listdescriptors()["descriptors"], [])

    def test_watch_only_copy(self):
        self.log.info("A copy of the wallet without private keys knows the addresses that the wallet has made the keys of")
        node = self.nodes[0]
        wallet = node.get_wallet_rpc("p2mr")
        keys = self.keys
        path = os.path.join(node.datadir_path, "p2mr_watch_only.dat")
        wallet.exportwatchonlywallet(path)
        node.restorewallet("p2mr_copy", path)
        copy = node.get_wallet_rpc("p2mr_copy")
        assert_equal(copy.getwalletinfo()["private_keys_enabled"], False)
        assert_equal(mr_descriptors(copy), mr_descriptors(wallet))
        assert_equal(copy.getbalance(), 3)
        info = copy.getaddressinfo(keys.address(False, 0))
        assert_equal((info["ismine"], info["solvable"], info["parent_desc"]), (True, True, keys.descriptor(False)))

        # The copy holds no key that is above an SLH-DSA key: not the master public key either,
        # which is in no descriptor that is written without private keys.
        above = [keys.master, keys.master.derive_path("360h"), keys.master.derive_path("360h/1h"), keys.master.derive_path("360h/1h/1h"), *keys.nodes]
        shown = str(copy.listdescriptors()) + str(copy.gethdkeys())
        for key in above:
            for secret in (key.pubkey().to_string(), key.key.get_pubkey().get_bytes().hex(), key.key.get_pubkey().get_bytes()[1:].hex()):
                assert secret not in shown, f"{secret} is shown"

        # The next addresses are those of the wallet, as far as it has made their keys. The
        # copy cannot make an SLH-DSA key.
        (external,) = [d for d in mr_descriptors(wallet) if not d["internal"]]
        next_index, last_index = external["next_index"], external["range"][1]
        assert_equal((next_index, last_index), (5 + KEYPOOL, 4 + 2 * KEYPOOL))
        for index in range(next_index, last_index + 1):
            assert_equal(copy.getnewaddress("", "p2mr"), keys.address(False, index))
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "No addresses available", copy.getnewaddress, "", "p2mr")
        assert_equal(copy.getaddressinfo(keys.address(False, last_index + 1))["ismine"], False)
        assert copy.getnewaddress("", "bech32m").startswith("bcrt1p")

    def test_locked_wallet(self):
        self.log.info("A locked wallet gives out the addresses that it has made the keys of, and no more")
        node = self.nodes[0]
        node.createwallet("p2mr_encrypted", passphrase=PASSPHRASE)
        wallet = node.get_wallet_rpc("p2mr_encrypted")
        assert_raises_rpc_error(RPC_WALLET_UNLOCK_NEEDED, "Please enter the wallet passphrase with walletpassphrase first", wallet.createwalletdescriptor, "p2mr")
        assert_equal(mr_descriptors(wallet), [])
        with WalletUnlock(wallet, PASSPHRASE):
            keys = P2MRKeys.of_wallet(wallet)
            assert_equal(wallet.createwalletdescriptor("p2mr"), {"descs": [keys.descriptor(False), keys.descriptor(True)]})

        for index in range(KEYPOOL):
            assert_equal(wallet.getnewaddress("", "p2mr"), keys.address(False, index))
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first", wallet.getnewaddress, "", "p2mr")
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first", wallet.getnewaddress, "", "p2mr")
        # Addresses of the types of Bitcoin Core v32.1 need no private key.
        for _ in range(KEYPOOL + 1):
            wallet.getnewaddress("", "bech32m")
        # The wallet does not see a payment to the address after the last one, and does not claim to.
        assert_equal(wallet.getaddressinfo(keys.address(False, KEYPOOL))["ismine"], False)
        assert_equal(wallet.getaddressinfo(keys.address(False, KEYPOOL - 1))["ismine"], True)

        with WalletUnlock(wallet, PASSPHRASE):
            assert_equal(wallet.getnewaddress("", "p2mr"), keys.address(False, KEYPOOL))
            wallet.keypoolrefill(KEYPOOL + 2)
        for index in range(KEYPOOL + 2):
            assert_equal(wallet.getnewaddress("", "p2mr"), keys.address(False, KEYPOOL + 1 + index))
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first", wallet.getnewaddress, "", "p2mr")
        next_index = 2 * KEYPOOL + 3

        self.log.info("The public keys are stored: after a restart the locked wallet knows its addresses")
        # Unlocking the wallet makes the keys of the next addresses, as many as -keypool says.
        with WalletUnlock(wallet, PASSPHRASE):
            pass
        default = node.get_wallet_rpc(self.default_wallet_name)
        default.sendtoaddress(keys.address(False, 1), 1)
        self.generate(node, 1, sync_fun=self.no_op)
        self.restart_node(0)
        node.loadwallet("p2mr_encrypted")
        wallet = node.get_wallet_rpc("p2mr_encrypted")
        assert_equal(wallet.getbalance(), 1)
        assert_equal(wallet.getaddressinfo(keys.address(False, 0))["ismine"], True)
        for index in range(KEYPOOL):
            assert_equal(wallet.getnewaddress("", "p2mr"), keys.address(False, next_index + index))
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first", wallet.getnewaddress, "", "p2mr")
        assert_raises_rpc_error(RPC_WALLET_UNLOCK_NEEDED, "Please enter the wallet passphrase with walletpassphrase first", wallet.listdescriptors, True)
        with WalletUnlock(wallet, PASSPHRASE):
            assert_equal(sorted(d["desc"] for d in mr_descriptors(wallet)), sorted([keys.descriptor(False), keys.descriptor(True)]))
            assert_equal(len(mr_descriptors(wallet, private=True)), 2)
            assert_equal(wallet.getnewaddress("", "p2mr"), keys.address(False, next_index + KEYPOOL))

        self.log.info("The wallet that was not encrypted knows its addresses after the restart too")
        node.loadwallet("p2mr")
        wallet = node.get_wallet_rpc("p2mr")
        assert_equal(wallet.getbalance(), 3)
        assert_equal(wallet.getnewaddress("", "p2mr"), self.keys.address(False, 5 + KEYPOOL))

        self.log.info("Encrypting a wallet gives it a new master key, for its P2MR addresses as for the others")
        # The keys that were stored without encryption are not used for new addresses.
        old_descriptors = sorted(d["desc"] for d in mr_descriptors(wallet))
        wallet.encryptwallet(PASSPHRASE)
        with WalletUnlock(wallet, PASSPHRASE):
            new_keys = P2MRKeys.of_wallet(wallet)
        # Two fingerprints of four bytes can be equal by chance, two extended keys cannot.
        assert new_keys.master.pubkey().to_string() != self.keys.master.pubkey().to_string()
        for internal in (False, True):
            assert new_keys.address(internal, 0) != self.keys.address(internal, 0)
        listed = {d["desc"]: d["active"] for d in mr_descriptors(wallet)}
        assert_equal(listed, {new_keys.descriptor(False): True, new_keys.descriptor(True): True, old_descriptors[0]: False, old_descriptors[1]: False})
        assert_equal(wallet.getnewaddress("", "p2mr"), new_keys.address(False, 0))
        assert_equal(wallet.getrawchangeaddress("p2mr"), new_keys.address(True, 0))
        # The coins at the old addresses are still the wallet's.
        assert_equal(wallet.getbalance(), 3)
        assert_equal(wallet.getaddressinfo(self.keys.address(False, 0))["ismine"], True)

        self.log.info("A new passphrase unlocks the keys of the P2MR addresses")
        wallet.walletpassphrasechange(PASSPHRASE, PASSPHRASE + "2")
        assert_raises_rpc_error(-14, "The wallet passphrase entered was incorrect", wallet.walletpassphrase, PASSPHRASE, 10)
        for index in range(1, KEYPOOL):
            assert_equal(wallet.getnewaddress("", "p2mr"), new_keys.address(False, index))
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first", wallet.getnewaddress, "", "p2mr")
        with WalletUnlock(wallet, PASSPHRASE + "2"):
            assert_equal(wallet.getnewaddress("", "p2mr"), new_keys.address(False, KEYPOOL))
            assert_equal(len(mr_descriptors(wallet, private=True)), 4)

    def test_wallet_from_node_with_deployment_off(self):
        self.log.info("A node with the deployment off loads a wallet that has P2MR descriptors")
        node, node_off = self.nodes
        node.loadwallet("p2mr_imported")
        wallet = node.get_wallet_rpc("p2mr_imported")
        backup = os.path.join(node.datadir_path, "p2mr_imported.bak")
        wallet.backupwallet(backup)
        node_off.restorewallet("p2mr_restored", backup)
        restored = node_off.get_wallet_rpc("p2mr_restored")
        assert_equal(sorted(d["desc"] for d in mr_descriptors(restored)), sorted(d["desc"] for d in mr_descriptors(wallet)))
        assert_equal(restored.getaddressinfo(self.keys.address(False, 0))["ismine"], True)
        assert_equal(restored.getaddressinfo(self.keys.address(False, 0))["solvable"], True)
        # It makes no new address of a type that the node does not have.
        assert_raises_rpc_error(RPC_INVALID_ADDRESS_OR_KEY, "Unknown address type 'p2mr'", restored.getnewaddress, "", "p2mr")
        assert_raises_rpc_error(RPC_INVALID_ADDRESS_OR_KEY, "Unknown address type 'p2mr'", restored.getrawchangeaddress, "p2mr")
        # Nor does it read mr() in a descriptor that it is given: there is no such descriptor.
        node_off.createwallet("p2mr_blank", blank=True)
        blank = node_off.get_wallet_rpc("p2mr_blank")
        for descriptor in mr_descriptors(wallet) + mr_descriptors(wallet, private=True):
            res = blank.importdescriptors([{"desc": descriptor["desc"], "timestamp": "now", "range": [0, 2]}])
            assert_equal(res, [{"success": False, "error": {"code": RPC_INVALID_ADDRESS_OR_KEY, "message": f"'{descriptor['desc'].split('#')[0]}' is not a valid descriptor function"}}])
        assert_equal(blank.listdescriptors()["descriptors"], [])
        # This wallet has no other descriptors.
        assert_raises_rpc_error(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: No bech32 addresses available.", restored.getnewaddress)
        assert_equal(restored.getwalletinfo()["keypoolsize"], KEYPOOL)

    def fund(self, wallet, amounts):
        """Pay each amount to a new P2MR address of the wallet, in one confirmed transaction."""
        node = self.nodes[0]
        addresses = [wallet.getnewaddress("", "p2mr") for _ in amounts]
        node.get_wallet_rpc(self.default_wallet_name).sendmany("", dict(zip(addresses, amounts)))
        self.generate(node, 1, sync_fun=self.no_op)
        return addresses

    def check_fee(self, fee, decoded, fee_rate=FEE_RATE):
        """The fee is the fee rate times the size that the wallet expected, which is the real size
        and one byte of witness for each input: the wallet counts a signature with a hash type."""
        fee_sat = int(abs(fee) * COIN)
        assert_equal(fee_sat % fee_rate, 0)
        expected_vsize, vsize = fee_sat // fee_rate, decoded["vsize"]
        assert vsize <= expected_vsize <= vsize + (len(decoded["vin"]) + 3) // 4, f"the wallet paid for {expected_vsize} vB, the transaction has {vsize} vB"

    def check_witnesses(self, decoded, sizes):
        """Every input spends a P2MR output through a leaf with a witness of these sizes."""
        opcode = OP_CHECKSIG if sizes == SCHNORR_WITNESS else OP_CHECKSLHDSA
        for vin in decoded["vin"]:
            witness = [bytes.fromhex(item) for item in vin["txinwitness"]]
            assert_equal(tuple(len(item) for item in witness), sizes)
            assert_equal(witness[1], bytes(CScript([witness[1][1:33], opcode])))

    def check_wallet_spends(self, wallet, sizes):
        """Fund, sign, send, replace: every way of making a transaction pays for the leaf that is signed through."""
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        destination = default.getnewaddress()

        self.log.info("- the fee of a funded transaction is the fee of the signed one")
        raw = node.createrawtransaction([], {destination: 1})
        funded = wallet.fundrawtransaction(raw, {"fee_rate": FEE_RATE})
        signed = wallet.signrawtransactionwithwallet(funded["hex"])
        assert_equal(signed["complete"], True)
        decoded = node.decoderawtransaction(signed["hex"])
        self.check_witnesses(decoded, sizes)
        self.check_fee(funded["fee"], decoded)
        assert_equal(node.testmempoolaccept([signed["hex"]])[0]["allowed"], True)

        self.log.info("- change goes to a P2MR address of the wallet")
        change = decoded["vout"][funded["changepos"]]["scriptPubKey"]["address"]
        info = wallet.getaddressinfo(change)
        assert_equal((info["ismine"], info["ischange"], info["witness_version"]), (True, True, 2))
        for change_type, version in (("bech32", 0), ("bech32m", 1), ("p2mr", 2)):
            other = wallet.fundrawtransaction(raw, {"fee_rate": FEE_RATE, "change_type": change_type})
            address = node.decoderawtransaction(other["hex"])["vout"][other["changepos"]]["scriptPubKey"]["address"]
            assert_equal(wallet.getaddressinfo(address)["witness_version"], version)

        self.log.info("- a payment")
        txid = wallet.sendtoaddress(address=destination, amount=1, fee_rate=FEE_RATE)
        sent = wallet.gettransaction(txid=txid, verbose=True)
        self.check_witnesses(sent["decoded"], sizes)
        self.check_fee(sent["fee"], sent["decoded"])

        self.log.info("- its replacement")
        bumped = wallet.bumpfee(txid, {"fee_rate": 3 * FEE_RATE})
        replacement = wallet.gettransaction(txid=bumped["txid"], verbose=True)
        self.check_witnesses(replacement["decoded"], sizes)
        self.check_fee(replacement["fee"], replacement["decoded"], 3 * FEE_RATE)
        assert_equal(node.getrawmempool(), [bumped["txid"]])
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(wallet.gettransaction(bumped["txid"])["confirmations"], 1)

        self.log.info("- a payment with send")
        result = wallet.send(outputs=[{destination: 1}], fee_rate=FEE_RATE)
        assert_equal(result["complete"], True)
        sent = wallet.gettransaction(txid=result["txid"], verbose=True)
        self.check_witnesses(sent["decoded"], sizes)
        self.check_fee(sent["fee"], sent["decoded"])

        self.log.info("- a PSBT that a copy of the wallet without private keys made")
        path = os.path.join(node.datadir_path, f"p2mr_spend_{len(os.listdir(node.datadir_path))}.dat")
        wallet.exportwatchonlywallet(path)
        name = os.path.basename(path)
        node.restorewallet(name, path)
        copy = node.get_wallet_rpc(name)
        assert_equal(copy.getbalance(), wallet.getbalance())
        psbt = copy.walletcreatefundedpsbt([], [{destination: 1}], 0, {"fee_rate": FEE_RATE})
        assert_equal(copy.walletprocesspsbt(psbt["psbt"])["complete"], False)
        processed = wallet.walletprocesspsbt(psbt["psbt"])
        assert_equal(processed["complete"], True)
        decoded = node.decoderawtransaction(processed["hex"])
        self.check_witnesses(decoded, sizes)
        self.check_fee(psbt["fee"], decoded)
        change = decoded["vout"][psbt["changepos"]]["scriptPubKey"]["address"]
        assert_equal((wallet.getaddressinfo(change)["ischange"], wallet.getaddressinfo(change)["witness_version"]), (True, 2))
        node.sendrawtransaction(processed["hex"])
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(copy.getbalance(), wallet.getbalance())
        copy.unloadwallet()

    def test_spend_through_schnorr_leaf(self):
        self.log.info("A wallet spends P2MR coins through the Schnorr leaf, and pays the fee for that leaf")
        node = self.nodes[0]
        node.createwallet("p2mr_spend")
        wallet = node.get_wallet_rpc("p2mr_spend")
        wallet.createwalletdescriptor("p2mr")
        self.fund(wallet, [2] * 4)
        self.check_wallet_spends(wallet, SCHNORR_WITNESS)

        # A wallet that was not given P2MR descriptors pays its change as Bitcoin Core v32.1 does,
        # for which a P2MR address is one of a type that it has no change addresses of.
        default = node.get_wallet_rpc(self.default_wallet_name)
        raw = node.createrawtransaction([], {wallet.getnewaddress("", "p2mr"): 1})
        funded = default.fundrawtransaction(raw, {"fee_rate": FEE_RATE})
        change = node.decoderawtransaction(funded["hex"])["vout"][funded["changepos"]]["scriptPubKey"]["address"]
        assert_equal(default.getaddressinfo(change)["witness_version"], 1)
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Transaction needs a change address, but we can't generate it.", default.fundrawtransaction, raw, {"change_type": "p2mr"})

    def test_spend_through_slhdsa_leaf(self):
        self.log.info("With -p2mrspend=slhdsa the wallet spends through the SLH-DSA leaf, and pays the fee for that leaf")
        node = self.nodes[0]
        self.restart_node(0, extra_args=[f"-keypool={KEYPOOL}", SHRINCS_OFF, "-p2mrspend=slhdsa"])
        node.loadwallet("p2mr_spend")
        wallet = node.get_wallet_rpc("p2mr_spend")
        self.check_wallet_spends(wallet, SLHDSA_WITNESS)

        self.log.info("49 inputs with an SLH-DSA signature fit in a transaction, 50 do not")
        default = node.get_wallet_rpc(self.default_wallet_name)
        destination = default.getnewaddress()
        addresses = self.fund(wallet, [Decimal("0.02")] * 50)
        coins = [{"txid": coin["txid"], "vout": coin["vout"]} for coin in wallet.listunspent(addresses=addresses)]
        assert_equal(len(coins), 50)
        result = wallet.sendall(recipients=[destination], inputs=coins[:49], fee_rate=FEE_RATE, add_to_wallet=False)
        assert_equal(result["complete"], True)
        decoded = node.decoderawtransaction(result["hex"])
        assert_equal(len(decoded["vin"]), 49)
        self.check_witnesses(decoded, SLHDSA_WITNESS)
        assert MAX_STANDARD_TX_WEIGHT - 8094 < decoded["weight"] <= MAX_STANDARD_TX_WEIGHT
        accepted = node.testmempoolaccept([result["hex"]])[0]
        assert_equal(accepted["allowed"], True)
        self.check_fee(accepted["fees"]["base"], decoded)
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Transaction too large", wallet.sendall, recipients=[destination], inputs=coins, fee_rate=FEE_RATE, add_to_wallet=False)
        assert_raises_rpc_error(RPC_WALLET_ERROR, "Transaction too large", wallet.walletcreatefundedpsbt, coins, [{destination: Decimal("0.9")}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})
        # Through the other leaf the same 50 coins are a small transaction.
        self.restart_node(0)
        node.loadwallet("p2mr_spend")
        wallet = node.get_wallet_rpc("p2mr_spend")
        result = wallet.sendall(recipients=[destination], inputs=coins, fee_rate=FEE_RATE, add_to_wallet=False)
        decoded = node.decoderawtransaction(result["hex"])
        self.check_witnesses(decoded, SCHNORR_WITNESS)
        accepted = node.testmempoolaccept([result["hex"]])[0]
        assert_equal(accepted["allowed"], True)
        self.check_fee(accepted["fees"]["base"], decoded)

    def test_foreign_input_and_change_type(self):
        self.log.info("A P2MR input that is not the wallet's is funded only with its weight given")
        node = self.nodes[0]
        wallet = node.get_wallet_rpc("p2mr_spend")
        default = node.get_wallet_rpc(self.default_wallet_name)
        foreign = P2MRKeys(ExtendedPrivateKey.from_seed(bytes(range(16)))).address(False, 0)
        txid = default.sendtoaddress(foreign, 1)
        self.generate(node, 1, sync_fun=self.no_op)
        (vout,) = [out["n"] for out in default.gettransaction(txid=txid, verbose=True)["decoded"]["vout"] if out["scriptPubKey"]["address"] == foreign]
        destination = default.getnewaddress()
        raw = node.createrawtransaction([{"txid": txid, "vout": vout}], {destination: Decimal("0.5")})
        # The wallet knows the size of its own P2MR inputs, not of this one.
        options = {"fee_rate": FEE_RATE, "add_inputs": False}
        assert_raises_rpc_error(RPC_WALLET_ERROR, f"Not solvable pre-selected input COutPoint({txid[:10]}, {vout})", wallet.fundrawtransaction, raw, options)
        # The weights of an input spent through the Schnorr leaf and through the SLH-DSA leaf.
        for weight in (299, 8093):
            funded = wallet.fundrawtransaction(raw, {**options, "input_weights": [{"txid": txid, "vout": vout, "weight": weight}]})
            decoded = node.decoderawtransaction(funded["hex"])
            # The transaction is not signed. Signed, it has the segwit marker and flag (2 WU) and
            # the input weighs what was given instead of its 41 bytes without witness.
            expected_vsize = (decoded["weight"] + 2 + weight - 4 * 41 + 3) // 4
            assert_equal(int(funded["fee"] * COIN), FEE_RATE * expected_vsize)

        self.log.info("-changetype decides the change of a wallet that has P2MR descriptors")
        self.restart_node(0, extra_args=[f"-keypool={KEYPOOL}", SHRINCS_OFF, "-changetype=bech32"])
        node.loadwallet("p2mr_spend")
        wallet = node.get_wallet_rpc("p2mr_spend")
        funded = wallet.fundrawtransaction(node.createrawtransaction([], {destination: 1}), {"fee_rate": FEE_RATE})
        change = node.decoderawtransaction(funded["hex"])["vout"][funded["changepos"]]["scriptPubKey"]["address"]
        info = wallet.getaddressinfo(change)
        assert_equal((info["ismine"], info["ischange"], info["witness_version"]), (True, True, 0))

    def test_spend_option(self):
        self.log.info("-p2mrspend takes the two kinds of leaf and nothing else")
        node = self.nodes[0]
        self.stop_node(0)
        for value in ("both", "", "SLHDSA"):
            node.assert_start_raises_init_error([f"-keypool={KEYPOOL}", f"-p2mrspend={value}"], f"Error: Unknown -p2mrspend value '{value}'")
        self.start_node(0, extra_args=[f"-keypool={KEYPOOL}", SHRINCS_OFF, "-p2mrspend=schnorr"])
        node.loadwallet("p2mr_spend")

    def test_coins_with_deployment_off(self):
        self.log.info("With the deployment off a wallet counts its P2MR coins and does not spend them")
        node, node_off = self.nodes
        self.connect_nodes(0, 1)
        self.sync_blocks()
        restored = node_off.get_wallet_rpc("p2mr_restored")
        assert_equal(restored.getbalance(), 3)
        destination = node_off.get_wallet_rpc(self.default_wallet_name).getnewaddress()
        coins = restored.listunspent()
        assert_equal(len(coins), 2)
        for coin in coins:
            assert_equal(coin["solvable"], False)
        # As for any coin of Bitcoin Core v32.1 that the wallet has no solving data for.
        assert_raises_rpc_error(-6, "Missing solving data for estimating transaction size", restored.sendtoaddress, destination, 1)
        assert_raises_rpc_error(-4, "Not solvable pre-selected input", restored.walletcreatefundedpsbt, [{"txid": coins[0]["txid"], "vout": coins[0]["vout"]}], [{destination: 1}])
        assert_raises_rpc_error(RPC_INVALID_ADDRESS_OR_KEY, "Unknown change type 'p2mr'", restored.walletcreatefundedpsbt, [], [{destination: 1}], 0, {"change_type": "p2mr"})

        self.log.info("With the deployment off the change of a wallet that has P2MR descriptors is that of Bitcoin Core v32.1")
        backup = os.path.join(node.datadir_path, "p2mr_spend.bak")
        node.get_wallet_rpc("p2mr_spend").backupwallet(backup)
        node_off.restorewallet("p2mr_spend_off", backup)
        spend_off = node_off.get_wallet_rpc("p2mr_spend_off")
        assert_equal(len(mr_descriptors(spend_off)), 2)
        txid = node_off.get_wallet_rpc(self.default_wallet_name).sendtoaddress(spend_off.getnewaddress(), 1)
        self.generate(node_off, 1)
        (coin,) = [coin for coin in spend_off.listunspent() if coin["txid"] == txid]
        raw = node_off.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {destination: Decimal("0.5")})
        funded = spend_off.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": FEE_RATE})
        change = node_off.decoderawtransaction(funded["hex"])["vout"][funded["changepos"]]["scriptPubKey"]["address"]
        assert_equal(spend_off.getaddressinfo(change)["witness_version"], 0)

        # The node with the rules spends the coins, through the leaf that -p2mrspend=schnorr names.
        node.loadwallet("p2mr_imported")
        wallet = node.get_wallet_rpc("p2mr_imported")
        txid = wallet.sendall(recipients=[node.get_wallet_rpc(self.default_wallet_name).getnewaddress()], fee_rate=FEE_RATE)["txid"]
        sent = wallet.gettransaction(txid=txid, verbose=True)
        assert_equal(len(sent["decoded"]["vin"]), 2)
        self.check_witnesses(sent["decoded"], SCHNORR_WITNESS)
        self.check_fee(sent["fee"], sent["decoded"])
        self.generate(node, 1)
        assert_equal(wallet.gettransaction(txid)["confirmations"], 1)
        assert_equal(restored.getbalance(), 0)

    def test_finalized_psbt_where_the_wallet_has_no_leaf(self):
        self.log.info("-p2mrspend=shrincs while pqshrincs is not active: a P2MR spend finalized elsewhere is complete, signed or not")
        node = self.nodes[0]
        self.log.info("A spend through the SHRINCS leaf, signed while pqshrincs is active")
        self.restart_node(0, extra_args=[f"-keypool={KEYPOOL}", "-p2mrspend=shrincs"])
        node.createwallet("p2mr_shrincs")
        shrincs = node.get_wallet_rpc("p2mr_shrincs")
        shrincs.createwalletdescriptor("p2mr")
        node.get_wallet_rpc(self.default_wallet_name).sendtoaddress(shrincs.getnewaddress("", "p2mr"), 1)
        self.generate(node, 1, sync_fun=self.no_op)
        coin = shrincs.listunspent()[0]
        psbt = shrincs.walletcreatefundedpsbt([{"txid": coin["txid"], "vout": coin["vout"]}], [{shrincs.getnewaddress("", "p2mr"): Decimal("0.5")}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})["psbt"]
        shrincs_signed = shrincs.walletprocesspsbt(psbt)
        assert shrincs_signed["complete"]
        assert_equal(node.decoderawtransaction(shrincs_signed["hex"])["vin"][0]["txinwitness"][1][-2:], "81")
        self.restart_node(0, extra_args=[f"-keypool={KEYPOOL}", SHRINCS_OFF])
        node.createwallet("p2mr_finalized")
        wallet = node.get_wallet_rpc("p2mr_finalized")
        wallet.createwalletdescriptor("p2mr")
        funder = node.get_wallet_rpc(self.default_wallet_name)
        for _ in range(2):
            funder.sendtoaddress(wallet.getnewaddress("", "p2mr"), 1)
        self.generate(node, 1, sync_fun=self.no_op)
        destination = funder.getnewaddress()
        finalized = {}
        for leaf in ("schnorr", "slhdsa"):
            self.restart_node(0, extra_args=[f"-keypool={KEYPOOL}", SHRINCS_OFF, f"-p2mrspend={leaf}"])
            node.loadwallet("p2mr_finalized")
            wallet = node.get_wallet_rpc("p2mr_finalized")
            coin = [c for c in wallet.listunspent() if (c["txid"], c["vout"]) not in [k for k, _ in finalized.values()]][0]
            psbt = wallet.walletcreatefundedpsbt([{"txid": coin["txid"], "vout": coin["vout"]}], [{destination: Decimal("0.5")}], 0, {"add_inputs": False, "fee_rate": FEE_RATE})["psbt"]
            res = wallet.walletprocesspsbt(psbt)
            assert res["complete"]
            finalized[leaf] = ((coin["txid"], coin["vout"]), res)
        self.restart_node(0, extra_args=[f"-keypool={KEYPOOL}", SHRINCS_OFF, "-p2mrspend=shrincs"])
        node.loadwallet("p2mr_finalized")
        wallet = node.get_wallet_rpc("p2mr_finalized")
        for leaf, (_, signed) in finalized.items():
            for sign in (True, False):
                res = wallet.walletprocesspsbt(signed["psbt"], sign)
                assert_equal((leaf, sign, res["complete"]), (leaf, sign, True))
                assert_equal(res["hex"], signed["hex"])
            assert_equal(node.finalizepsbt(signed["psbt"])["hex"], signed["hex"])
            res = wallet.signrawtransactionwithwallet(signed["hex"])
            assert_equal((leaf, res["complete"], res.get("errors")), (leaf, True, None))
            assert_equal(res["hex"], signed["hex"])
        self.log.info("A spend through the SHRINCS leaf is not complete while pqshrincs is not active")
        node.loadwallet("p2mr_shrincs")
        shrincs = node.get_wallet_rpc("p2mr_shrincs")
        for sign in (True, False):
            assert not shrincs.walletprocesspsbt(shrincs_signed["psbt"], sign)["complete"]
        res = shrincs.signrawtransactionwithwallet(shrincs_signed["hex"])
        assert not res["complete"]
        assert_equal(len(res["errors"]), 1)


if __name__ == '__main__':
    WalletP2MRTest(__file__).main()
