#!/usr/bin/env python3
# Copyright (c) 2017-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test external signer.

Verify that a bitcoind node can use an external signer command
See also rpc_signer.py for tests without wallet context.
"""
import os
import re
import sys

from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)

P2MR_TPRV = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK"


def p2mr_descriptors(key):
    return [{"desc": descsum_create(f"mr({{pk([00000001/86h/1h/0h]{key}/{2 * internal}/*),pk([00000001/86h/1h/0h]{key}/{2 * internal + 1}/*)}})"),
             "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, 5]} for internal in (0, 1)]


class WalletSignerTest(BitcoinTestFramework):
    def mock_signer_path(self):
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'mocks', 'signer.py')
        return sys.executable + " " + path

    def mock_no_connected_signer_path(self):
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'mocks', 'no_signer.py')
        return sys.executable + " " + path

    def mock_invalid_signer_path(self):
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'mocks', 'invalid_signer.py')
        return sys.executable + " " + path

    def mock_multi_signers_path(self):
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'mocks', 'multi_signers.py')
        return sys.executable + " " + path

    def set_test_params(self):
        self.num_nodes = 2

        self.extra_args = [
            [],
            [f"-signer={self.mock_signer_path()}", '-keypool=10'],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_external_signer()
        self.skip_if_no_wallet()

    def set_mock_result(self, node, res):
        with open(os.path.join(node.cwd, "mock_result"), "w") as f:
            f.write(res)

    def clear_mock_result(self, node):
        os.remove(os.path.join(node.cwd, "mock_result"))

    def run_test(self):
        self.test_valid_signer()
        self.test_bumpfee_p2mr()
        self.test_disconnected_signer()
        self.restart_node(1, [f"-signer={self.mock_invalid_signer_path()}", "-keypool=10"])
        self.test_invalid_signer()
        self.restart_node(1, [f"-signer={self.mock_multi_signers_path()}", "-keypool=10"])
        self.test_multiple_signers()
        self.test_bumpfee_p2mr_phase_b()

    def test_valid_signer(self):
        self.log.debug(f"-signer={self.mock_signer_path()}")

        # Create new wallets for an external signer.
        # disable_private_keys and descriptors must be true:
        assert_raises_rpc_error(-4, "Private keys must be disabled when using an external signer", self.nodes[1].createwallet, wallet_name='not_hww', disable_private_keys=False, external_signer=True)
        self.nodes[1].createwallet(wallet_name='hww', disable_private_keys=True, external_signer=True)
        hww = self.nodes[1].get_wallet_rpc('hww')
        assert_equal(hww.getwalletinfo()["external_signer"], True)

        # Flag can't be set afterwards (could be added later for non-blank descriptor based watch-only wallets)
        self.nodes[1].createwallet(wallet_name='not_hww', disable_private_keys=True, external_signer=False)
        not_hww = self.nodes[1].get_wallet_rpc('not_hww')
        assert_equal(not_hww.getwalletinfo()["external_signer"], False)
        assert_raises_rpc_error(-8, "Wallet flag is immutable: external_signer", not_hww.setwalletflag, "external_signer", True)


        self.set_mock_result(self.nodes[1], '0 {"invalid json"}')
        assert_raises_rpc_error(-1, 'Unable to parse JSON',
            self.nodes[1].createwallet, wallet_name='hww2', disable_private_keys=True, external_signer=True
        )
        self.clear_mock_result(self.nodes[1])

        assert_equal(hww.getwalletinfo()["keypoolsize"], 40)

        address1 = hww.getnewaddress(address_type="bech32")
        assert_equal(address1, "bcrt1qm90ugl4d48jv8n6e5t9ln6t9zlpm5th68x4f8g")
        address_info = hww.getaddressinfo(address1)
        assert_equal(address_info['solvable'], True)
        assert_equal(address_info['ismine'], True)
        assert_equal(address_info['hdkeypath'], "m/84h/1h/0h/0/0")

        address2 = hww.getnewaddress(address_type="p2sh-segwit")
        assert_equal(address2, "2N2gQKzjUe47gM8p1JZxaAkTcoHPXV6YyVp")
        address_info = hww.getaddressinfo(address2)
        assert_equal(address_info['solvable'], True)
        assert_equal(address_info['ismine'], True)
        assert_equal(address_info['hdkeypath'], "m/49h/1h/0h/0/0")

        address3 = hww.getnewaddress(address_type="legacy")
        assert_equal(address3, "n1LKejAadN6hg2FrBXoU1KrwX4uK16mco9")
        address_info = hww.getaddressinfo(address3)
        assert_equal(address_info['solvable'], True)
        assert_equal(address_info['ismine'], True)
        assert_equal(address_info['hdkeypath'], "m/44h/1h/0h/0/0")

        address4 = hww.getnewaddress(address_type="bech32m")
        assert_equal(address4, "bcrt1phw4cgpt6cd30kz9k4wkpwm872cdvhss29jga2xpmftelhqll62ms4e9sqj")
        address_info = hww.getaddressinfo(address4)
        assert_equal(address_info['solvable'], True)
        assert_equal(address_info['ismine'], True)
        assert_equal(address_info['hdkeypath'], "m/86h/1h/0h/0/0")

        self.log.info('Test walletdisplayaddress')
        for address in [address1, address2, address3]:
            result = hww.walletdisplayaddress(address)
            assert_equal(result, {"address": address})

        assert_raises_rpc_error(
            -4,
            "Error: sendtoaddress and sendmany are not supported for wallets with external signers; use send instead",
            hww.sendtoaddress,
            self.nodes[0].getnewaddress(),
            0.01,
        )
        assert_raises_rpc_error(
            -4,
            "Error: sendtoaddress and sendmany are not supported for wallets with external signers; use send instead",
            hww.sendmany,
            "",
            {self.nodes[0].getnewaddress(): 0.01},
        )

        # Handle error thrown by script
        self.set_mock_result(self.nodes[1], "2")
        assert_raises_rpc_error(-1, 'RunCommandParseJSON error',
            hww.walletdisplayaddress, address1
        )
        self.clear_mock_result(self.nodes[1])

        # Returned address MUST match:
        address_fail = hww.getnewaddress(address_type="bech32")
        assert_equal(address_fail, "bcrt1ql7zg7ukh3dwr25ex2zn9jse926f27xy2jz58tm")
        assert_raises_rpc_error(-1, 'Signer echoed unexpected address wrong_address',
            hww.walletdisplayaddress, address_fail
        )

        self.log.info('Prepare mock PSBT')
        self.nodes[0].sendtoaddress(address4, 1)
        self.generate(self.nodes[0], 1)

        # Load private key into wallet to generate a signed PSBT for the mock
        self.nodes[1].createwallet(wallet_name="mock", disable_private_keys=False, blank=True)
        mock_wallet = self.nodes[1].get_wallet_rpc("mock")
        assert mock_wallet.getwalletinfo()['private_keys_enabled']

        result = mock_wallet.importdescriptors([{
            "desc": "tr([00000001/86h/1h/0']tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK/0/*)#7ew68cn8",
            "timestamp": 0,
            "range": [0,1],
            "internal": False,
            "active": True
        },
        {
            "desc": "tr([00000001/86h/1h/0']tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK/1/*)#0dtm6drl",
            "timestamp": 0,
            "range": [0, 0],
            "internal": True,
            "active": True
        }])
        assert_equal(result[0], {'success': True})
        assert_equal(result[1], {'success': True})
        assert_equal(mock_wallet.getwalletinfo()["txcount"], 1)
        dest = self.nodes[0].getnewaddress(address_type='bech32')
        mock_psbt = mock_wallet.walletcreatefundedpsbt([], {dest:0.5}, 0, {'replaceable': True}, True)['psbt']
        mock_psbt_signed = mock_wallet.walletprocesspsbt(psbt=mock_psbt, sign=True, sighashtype="ALL", bip32derivs=True)
        mock_tx = mock_psbt_signed["hex"]
        assert mock_wallet.testmempoolaccept([mock_tx])[0]["allowed"]

        assert_equal(hww.getwalletinfo()["txcount"], 1)

        assert hww.testmempoolaccept([mock_tx])[0]["allowed"]

        with open(os.path.join(self.nodes[1].cwd, "mock_psbt"), "w") as f:
            f.write(mock_psbt_signed["psbt"])

        self.log.info('Test send using hww1')

        # Don't broadcast transaction yet so the RPC returns the raw hex
        res = hww.send(outputs={dest:0.5},add_to_wallet=False)
        assert res["complete"]
        assert_equal(res["hex"], mock_tx)

        self.log.info('Test sendall using hww1')

        res = hww.sendall(recipients=[{dest:0.5}, hww.getrawchangeaddress()], add_to_wallet=False)
        assert res["complete"]
        assert_equal(res["hex"], mock_tx)
        # Broadcast transaction so we can bump the fee
        hww.sendrawtransaction(res["hex"])

        self.log.info('Prepare fee bumped mock PSBT')

        # Now that the transaction is broadcast, bump fee in mock wallet:
        orig_tx_id = res["txid"]
        mock_psbt_bumped = mock_wallet.psbtbumpfee(orig_tx_id)["psbt"]
        mock_psbt_bumped_signed = mock_wallet.walletprocesspsbt(psbt=mock_psbt_bumped, sign=True, sighashtype="ALL", bip32derivs=True)

        with open(os.path.join(self.nodes[1].cwd, "mock_psbt"), "w") as f:
            f.write(mock_psbt_bumped_signed["psbt"])

        self.log.info('Test bumpfee using hww1')

        # Bump fee
        res = hww.bumpfee(orig_tx_id)
        assert_greater_than(res["fee"], res["origfee"])
        assert_equal(res["errors"], [])


    def test_bumpfee_p2mr(self):
        self.log.info('Test bumpfee of a P2MR spend using an external signer')
        node = self.nodes[1]
        tpub = node.getdescriptorinfo(f"pk({P2MR_TPRV})")["descriptor"].split("(")[1].split(")")[0]

        node.createwallet(wallet_name="mock_p2mr", blank=True)
        mock_wallet = node.get_wallet_rpc("mock_p2mr")
        assert all(r["success"] for r in mock_wallet.importdescriptors(p2mr_descriptors(P2MR_TPRV)))
        node.createwallet(wallet_name="hww_p2mr", disable_private_keys=True, external_signer=True, blank=True)
        hww = node.get_wallet_rpc("hww_p2mr")
        assert all(r["success"] for r in hww.importdescriptors(p2mr_descriptors(tpub)))
        address = mock_wallet.getnewaddress("", "p2mr")
        assert_equal(hww.getnewaddress("", "p2mr"), address)
        self.nodes[0].sendtoaddress(address, 1)
        self.generate(self.nodes[0], 1)

        orig_tx_id = mock_wallet.send({self.nodes[0].getnewaddress(): 0.5}, options={"replaceable": True, "fee_rate": 2})["txid"]
        # The bump of the signer is the same transaction as that of hww: it takes the same change address.
        hww.getrawchangeaddress()
        mock_psbt_bumped = mock_wallet.psbtbumpfee(orig_tx_id, {"fee_rate": 5})["psbt"]
        mock_psbt_bumped_signed = mock_wallet.walletprocesspsbt(mock_psbt_bumped)
        assert mock_psbt_bumped_signed["complete"]
        with open(os.path.join(node.cwd, "mock_psbt"), "w") as f:
            f.write(mock_psbt_bumped_signed["psbt"])

        # Finalized with the P2MR rules that the external signer's PSBT was filled with.
        res = hww.bumpfee(orig_tx_id, {"fee_rate": 5})
        assert_greater_than(res["fee"], res["origfee"])
        assert_equal(res["errors"], [])
        assert_equal(res["txid"], node.decoderawtransaction(mock_psbt_bumped_signed["hex"])["txid"])
        os.remove(os.path.join(node.cwd, "mock_psbt"))

    def test_bumpfee_p2mr_phase_b(self):
        self.log.info('Test that bumpfee using an external signer refuses a Schnorr signature in Phase B of pqsunset')
        node = self.nodes[1]
        # Phase A begins 3 blocks later and Phase B 1 block after it.
        phase_b = node.getblockcount() + 4
        self.restart_node(1, [f"-signer={self.mock_signer_path()}", "-keypool=10", "-vbparams=pqsunset:-1:9223372036854775807",
                              f"-pqsunsetphasea={phase_b - 1}", "-pqsunsetphaseb=1"])
        self.connect_nodes(0, 1)
        # The keys are in a wallet of node 0, which runs without pqsunset and signs through the Schnorr leaf.
        self.nodes[0].createwallet(wallet_name="p2mr_keys")
        keys = self.nodes[0].get_wallet_rpc("p2mr_keys")
        keys.createwalletdescriptor("p2mr")
        node.createwallet(wallet_name="mock_p2mr_phase_b", blank=True)
        mock_wallet = node.get_wallet_rpc("mock_p2mr_phase_b")
        assert all(r["success"] for r in mock_wallet.importdescriptors([
            {"desc": d["desc"], "active": True, "internal": d["internal"], "timestamp": "now", "range": [0, 5]}
            for d in keys.listdescriptors(True)["descriptors"] if d["desc"].startswith("mr(")]))
        address = mock_wallet.getnewaddress("", "p2mr")
        change = mock_wallet.getrawchangeaddress("p2mr")
        # The mock signer answers for the fingerprint 00000001 only.
        node.createwallet(wallet_name="hww_p2mr_phase_b", disable_private_keys=True, external_signer=True, blank=True)
        hww = node.get_wallet_rpc("hww_p2mr_phase_b")
        assert all(r["success"] for r in hww.importdescriptors([
            {"desc": descsum_create(re.sub(r"\[[0-9a-f]{8}/", "[00000001/", mock_wallet.getaddressinfo(a)["desc"].split("#")[0])),
             "internal": internal, "timestamp": "now"} for a, internal in ((address, False), (change, True))]))
        self.nodes[0].get_wallet_rpc(self.default_wallet_name).sendtoaddress(address, 1)
        self.generate(self.nodes[0], 1)
        while node.getblockcount() < phase_b:
            self.generateblock(node, mock_wallet.getnewaddress("", "p2mr"), [], sync_fun=self.no_op)
        # Signed in Phase B, through a post-quantum leaf.
        orig_tx_id = mock_wallet.send({mock_wallet.getnewaddress("", "p2mr"): 0.5}, options={"replaceable": True, "fee_rate": 2, "change_address": change})["txid"]
        assert orig_tx_id in node.getrawmempool()
        # hww learns of the original from the validation interface.
        node.syncwithvalidationinterfacequeue()

        bump_psbt = hww.psbtbumpfee(orig_tx_id, {"fee_rate": 5})["psbt"]
        schnorr_tx = keys.walletprocesspsbt(bump_psbt)["hex"]
        assert_equal(node.testmempoolaccept([schnorr_tx])[0]["reject-reason"],
                     "mempool-script-verify-flag-failed (ECDSA and Schnorr signatures are no longer accepted)")
        with open(os.path.join(node.cwd, "mock_psbt"), "w") as f:
            f.write(keys.walletprocesspsbt(psbt=bump_psbt, finalize=False)["psbt"])

        transactions = hww.listtransactions("*", 1000)
        assert_raises_rpc_error(-4, "Transaction incomplete. Try psbtbumpfee instead.", hww.bumpfee, orig_tx_id, {"fee_rate": 5})
        assert_equal(hww.listtransactions("*", 1000), transactions)
        assert "replaced_by_txid" not in hww.gettransaction(orig_tx_id)
        assert orig_tx_id in node.getrawmempool()
        os.remove(os.path.join(node.cwd, "mock_psbt"))

    def test_disconnected_signer(self):
        self.log.info('Test disconnected external signer')

        # First create a wallet with the signer connected
        self.nodes[1].createwallet(wallet_name='hww_disconnect', disable_private_keys=True, external_signer=True)
        hww = self.nodes[1].get_wallet_rpc('hww_disconnect')
        assert_equal(hww.getwalletinfo()["external_signer"], True)

        # Fund wallet
        self.nodes[0].sendtoaddress(hww.getnewaddress(address_type="bech32m"), 1)
        self.generate(self.nodes[0], 1)

        # Restart node with no signer connected
        self.log.debug(f"-signer={self.mock_no_connected_signer_path()}")
        self.restart_node(1, [f"-signer={self.mock_no_connected_signer_path()}", "-keypool=10"])
        self.nodes[1].loadwallet('hww_disconnect')
        hww = self.nodes[1].get_wallet_rpc('hww_disconnect')

        # Try to spend
        dest = hww.getrawchangeaddress()
        assert_raises_rpc_error(-25, "External signer not found", hww.send, outputs=[{dest:0.5}])

    def test_invalid_signer(self):
        self.log.debug(f"-signer={self.mock_invalid_signer_path()}")
        self.log.info('Test invalid external signer')
        assert_raises_rpc_error(-1, "Invalid descriptor", self.nodes[1].createwallet, wallet_name='hww_invalid', disable_private_keys=True, external_signer=True)

    def test_multiple_signers(self):
        self.log.debug(f"-signer={self.mock_multi_signers_path()}")
        self.log.info('Test multiple external signers')

        assert_raises_rpc_error(-1, "More than one external signer found", self.nodes[1].createwallet, wallet_name='multi_hww', disable_private_keys=True, external_signer=True)

if __name__ == '__main__':
    WalletSignerTest(__file__).main()
