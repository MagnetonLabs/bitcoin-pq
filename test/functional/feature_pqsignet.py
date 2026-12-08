#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Run a pqsignet network, the signet (BIP 325) on which the pq rules are active from block 1.

Nodes 0 and 1 are on pqsignet with a 1-of-2 challenge over two keys made here, of the same shape
as the network's own. Node 2 is on the default signet. Blocks are made with contrib/signet/miner.
Coins on the four older address types are moved to P2MR addresses with migratetop2mr, and one of
them is spent through the SLH-DSA leaf.
"""

import hashlib
import json
import random
import re
import shlex
import shutil
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.key import ECKey
from test_framework.messages import MAGIC_BYTES, CTransaction, from_binary, hash256, ser_string, tx_from_hex
from test_framework.psbt import PSBT, PSBT_GLOBAL_UNSIGNED_TX, PSBT_IN_FINAL_SCRIPTSIG
from test_framework.script import (
    CScript,
    LegacySignatureHash,
    OP_0,
    OP_1,
    OP_2,
    OP_CHECKMULTISIG,
    SIGHASH_ALL,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    p2p_port,
)
from test_framework.wallet_util import bytes_to_wif

# The genesis block of pqsignet: 2026-12-06 00:00:00 UTC.
GENESIS_TIME = 1796515200
GENESIS_HASH = "000002cdde96f6f31755c916c475f267d3ded6a8d6fab24099e1d2a9f941d58a"
# The challenge of the public network, and so its message start.
PUBLIC_CHALLENGE = "512102579770a70cf684e72bf32d7ba571d82bf049b47af58fec6e79dec0f5d22cdda12103839a255e1529474140392c77fac444dc997043b11ce7b99115607c703d7ce75552ae"
# Every block gets an explicit time, and the nodes run on a fixed clock. contrib/signet/miner still
# reads the host clock: it waits with a block dated more than 1 h 55 min after it. The last block
# here is dated about 20 minutes after the genesis time, so the test needs a host clock later than
# 2026-12-05 22:30 UTC; from then on the date does not matter.
BLOCK_SPACING = 10
MOCKTIME = GENESIS_TIME + 3600
ADDRESS_TYPES = ["legacy", "p2sh-segwit", "bech32", "bech32m"]
SLHDSA_SIGNATURE_SIZE = 7856
V1 = "-v2transport=0"
V2 = "-v2transport=1"
# The -peertimeout of node 2 in the v2 case (the default is 60 s).
V2_PEER_TIMEOUT = 5
# The fallback fee that contrib/pqsignet/README.md and bitcoind.service give the node.
README_FALLBACK_FEE = "-fallbackfee=0.0001"
NO_FEE_ERROR = "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee."

# Block 1 of the default signet (from feature_signet.py).
SIGNET_BLOCK_1 = "00000020f61eee3b63a380a477a063af32b2bbc97c9ff9f01f2c4225e973988108000000f575c83235984e7dc4afc1f30944c170462e84437ab6f2d52e16878a79e4678bd1914d5fae77031eccf4070001010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff025151feffffff0200f2052a010000001600149243f727dd5343293eb83174324019ec16c2630f0000000000000000776a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf94c4fecc7daa2490047304402205e423a8754336ca99dbe16509b877ef1bf98d008836c725005b3c787c41ebe46022047246e4467ad7cc7f1ad98662afcaf14c115e0095a227c7b05c5182591c23e7e01000120000000000000000000000000000000000000000000000000000000000000000000000000"
SIGNET_GENESIS_HASH = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
SIGNET_MESSAGE_START = "0a03cf40"


def make_key(name):
    key = ECKey()
    key.set(hashlib.sha256(name.encode()).digest(), True)
    return key


def block_time(height):
    return GENESIS_TIME + height * BLOCK_SPACING


def file_hashes(folder):
    return {str(path.relative_to(folder)): hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(folder.rglob("*")) if path.is_file()}


class PQSignetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "pqsignet"
        self.setup_clean_chain = True
        self.num_nodes = 3
        # The clock of the nodes stands still, so transactions are relayed only without delay.
        self.noban_tx_relay = True
        self.key1 = make_key("pqsignet test key 1")
        self.key2 = make_key("pqsignet test key 2")
        self.key3 = make_key("pqsignet test key 3")
        self.pub1 = self.key1.get_pubkey().get_bytes()
        self.pub2 = self.key2.get_pubkey().get_bytes()
        self.challenge = CScript([OP_1, self.pub1, self.pub2, OP_2, OP_CHECKMULTISIG])
        # Prune, as feature_signet.py does, against the disk space warning of the networks other
        # than regtest.
        self.pqsignet_args = ["-prune=550", f"-signetchallenge={self.challenge.hex()}", f"-mocktime={MOCKTIME}"]
        self.signet_args = ["-prune=550"]
        # Nodes 0 and 2 start on v1 transport for the v1 case of the cross-network test, and are
        # restarted on v2 transport for its v2 case. Node 1 takes the framework's default, and
        # starts without a fallback fee, as a node started without the README's options.
        self.extra_args = [self.pqsignet_args + [V1], self.pqsignet_args + ["-fallbackfee=0"], self.signet_args + [V1]]
        # Node 2 is on the default signet.
        self.extra_init = [{}, {}, {"chain": "signet"}]

    def skip_test_if_missing_module(self):
        self.skip_if_no_cli()
        self.skip_if_no_wallet()
        self.skip_if_no_bitcoin_util()

    def setup_network(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        node0, node1, node2 = self.nodes

        # Node 2 runs first, so that node 0's data directory holds a signet/ folder before node 0
        # starts there for the first time.
        self.start_node(2)
        self.init_wallet(node=2)
        self.stop_node(2)
        self.signet_folder = node0.datadir_path / "signet"
        shutil.copytree(node2.chain_path, self.signet_folder)
        self.signet_files = file_hashes(self.signet_folder)
        assert len(self.signet_files) > 5
        # A value in the [pqsignet] section applies, one in the [signet] section does not.
        with open(node0.bitcoinconf, "a") as f:
            f.write("[signet]\nmaxmempool=200\n[pqsignet]\nmaxmempool=100\n")

        for i in range(self.num_nodes):
            self.start_node(i)
        self.init_wallet(node=0)
        self.init_wallet(node=1)
        self.connect_nodes(1, 0, peer_advertises_v2=node0.use_v2transport)

    def miner(self, node, args, *, wallet=None, **kwargs):
        miner_path = Path(self.config["environment"]["SRCDIR"]) / "contrib" / "signet" / "miner"
        rpc_argv = node.binaries.rpc_argv() + [f"-datadir={node.datadir_path}", f"-rpcwallet={wallet or self.default_wallet_name}"]
        return subprocess.run([sys.executable, miner_path, f"--cli={shlex.join(rpc_argv)}", "--chain=pqsignet", "--quiet"] + args,
                              check=True, text=True, capture_output=True, timeout=60 * self.options.timeout_factor, **kwargs).stdout.strip()

    def grind_cmd(self, node):
        return f"--grind-cmd={shlex.join(node.binaries.util_argv() + ['grind'])}"

    def mine(self, count, *, wallet=None):
        """Mine blocks on node 0 with contrib/signet/miner, one start of the tool per block."""
        node = self.nodes[0]
        address = node.get_wallet_rpc(self.default_wallet_name).getnewaddress()
        for _ in range(count):
            height = node.getblockcount() + 1
            self.miner(node, ["generate", f"--address={address}", self.grind_cmd(node), "--min-nbits", f"--set-block-time={block_time(height)}"], wallet=wallet)
            assert_equal(node.getblockcount(), height)
        self.sync_blocks(self.nodes[0:2])

    def run_test(self):
        self.import_signing_keys()
        self.test_chain()
        self.test_spare_key()
        self.test_bad_blocks()
        self.test_migration()
        self.test_slhdsa_spend()
        self.test_pq_rules_in_blocks()
        self.test_other_network()
        self.test_other_network_v2()
        self.test_data_folders()

    def import_signing_keys(self):
        node0 = self.nodes[0]
        # The mining wallet holds key 1, a second wallet only key 2.
        result = node0.get_wallet_rpc(self.default_wallet_name).importdescriptors([{"desc": descsum_create(f"multi(1,{bytes_to_wif(self.key1.get_bytes())},{self.pub2.hex()})"), "timestamp": "now"}])
        assert_equal(result[0]["success"], True)
        node0.createwallet("spare", blank=True)
        result = node0.get_wallet_rpc("spare").importdescriptors([{"desc": descsum_create(f"multi(1,{self.pub1.hex()},{bytes_to_wif(self.key2.get_bytes())})"), "timestamp": "now"}])
        assert_equal(result[0]["success"], True)

    def test_chain(self):
        node0, node1, _ = self.nodes
        self.log.info("contrib/signet/miner mines 110 blocks signed by key 1, and node 1 follows")
        assert_equal(node0.getblockhash(0), GENESIS_HASH)
        self.mine(110)
        assert_equal(node1.getbestblockhash(), node0.getbestblockhash())
        assert_equal(node1.getblockcount(), 110)
        assert_equal(node1.getblockheader(node1.getblockhash(110))["time"], block_time(110))

        self.log.info("The RPCs name the chain and its challenge")
        for node in (node0, node1):
            info = node.getblockchaininfo()
            assert_equal((info["chain"], info["signet_challenge"]), ("pqsignet", self.challenge.hex()))
            info = node.getmininginfo()
            assert_equal((info["chain"], info["signet_challenge"]), ("pqsignet", self.challenge.hex()))
            template = node.getblocktemplate({"rules": ["signet", "segwit"]})
            assert_equal(template["signet_challenge"], self.challenge.hex())
            assert "!signet" in template["rules"]
            deployments = node.getdeploymentinfo(node.getblockhash(1))["deployments"]
            assert_equal(deployments["pq"]["active"], True)
            assert_equal(deployments["pqshrincs"]["active"], True)
            assert "pqsunset" not in deployments
            assert_equal(template["rules"][-2:], ["pq", "pqshrincs"])
        assert_equal(node0.getmempoolinfo()["maxmempool"], 100 * 1000 * 1000)

    def test_spare_key(self):
        node0, node1, _ = self.nodes
        self.log.info("A block signed by key 2 alone is accepted")
        (descriptor,) = node0.get_wallet_rpc("spare").listdescriptors(True)["descriptors"]
        assert descriptor["desc"].startswith(f"multi(1,{self.pub1.hex()},{bytes_to_wif(self.key2.get_bytes())})#")
        self.mine(1, wallet="spare")
        assert_equal(node1.getblockcount(), 111)
        assert_equal(node1.getbestblockhash(), node0.getbestblockhash())

    def test_bad_blocks(self):
        node0 = self.nodes[0]
        self.log.info("Unsigned blocks and blocks signed by a third key are refused")
        wallet = node0.get_wallet_rpc(self.default_wallet_name)
        template = node0.getblocktemplate({"rules": ["signet", "segwit"]})
        height = template["height"]
        template["curtime"] = block_time(height)
        unsigned = self.miner(node0, ["genpsbt", f"--address={wallet.getnewaddress()}"], input=json.dumps(template))

        # The hash that key 1 signs, checked against the wallet's own signature.
        psbt = PSBT.from_base64(unsigned)
        to_sign = from_binary(CTransaction, psbt.g.map[PSBT_GLOBAL_UNSIGNED_TX])
        sighash, err = LegacySignatureHash(self.challenge, to_sign, 0, SIGHASH_ALL)
        assert err is None
        signed = wallet.walletprocesspsbt(psbt=unsigned, sign=True, sighashtype="ALL")
        assert_equal(signed["complete"], True)
        script_sig = CScript(PSBT.from_base64(signed["psbt"]).i[0].map[PSBT_IN_FINAL_SCRIPTSIG])
        signature = list(script_sig)[-1]
        assert self.key1.get_pubkey().verify_ecdsa(signature[:-1], sighash)

        # The same block signed by key 3.
        psbt.i[0].map[PSBT_IN_FINAL_SCRIPTSIG] = bytes(CScript([OP_0, self.key3.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])]))
        tip = node0.getbestblockhash()
        for name, block_psbt in (("unsigned", unsigned), ("signed by key 3", psbt.to_base64())):
            block = self.miner(node0, ["solvepsbt", self.grind_cmd(node0)], input=block_psbt)
            self.log.debug(f"Block {name}")
            assert_equal(node0.submitblock(block), "bad-signet-blksig")
            assert_equal(node0.getbestblockhash(), tip)

        # Signed by key 1 it is accepted.
        block = self.miner(node0, ["solvepsbt", self.grind_cmd(node0)], input=signed["psbt"])
        assert_equal(node0.submitblock(block), None)
        assert_equal(node0.getblockcount(), height)
        self.sync_blocks(self.nodes[0:2])

    def test_migration(self):
        node0, node1, _ = self.nodes
        self.log.info("Node 1 gets one coin on each of the four older address types")
        sender = node0.get_wallet_rpc(self.default_wallet_name)
        wallet = node1.get_wallet_rpc(self.default_wallet_name)
        payments = {wallet.getnewaddress("", address_type): Decimal(i + 1) for i, address_type in enumerate(ADDRESS_TYPES)}
        received = sum(payments.values())
        sender.sendmany("", payments)
        self.sync_mempools(self.nodes[0:2])
        self.mine(1)
        assert_equal({coin["address"]: coin["amount"] for coin in wallet.listunspent()}, payments)
        assert not any(address.startswith("tb1z") for address in payments)

        self.log.info("Without a fallback fee migratetop2mr fails: the chain has no fee estimate")
        wallet.createwalletdescriptor("p2mr")
        assert_raises_rpc_error(-4, NO_FEE_ERROR, wallet.migratetop2mr, {"dry_run": False})

        self.log.info("The wallet's descriptors use coin type 1")
        for descriptor in wallet.listdescriptors()["descriptors"]:
            if "range" in descriptor:
                origins = re.findall(r"\[[0-9a-f]{8}/([0-9]+)h/([0-9]+)h/", descriptor["desc"])
                assert origins and all(coin_type == "1" for _, coin_type in origins), descriptor["desc"]

        self.log.info("-vbparams cannot change the pq and pqshrincs deployments on pqsignet")
        self.stop_node(1)
        node1.assert_start_raises_init_error(self.extra_args[1] + ["-vbparams=pq:0:1"], "Error: The pq deployment can only be changed on regtest.")
        node1.assert_start_raises_init_error(self.extra_args[1] + ["-vbparams=pqshrincs:-2:9223372036854775807"], "Error: The pqshrincs deployment can only be changed on regtest.")

        self.log.info("With the README's fallback fee migratetop2mr moves them to a P2MR address")
        # -p2mrspend=slhdsa is for test_slhdsa_spend; it does not change how older coins are spent.
        self.start_node(1, [arg for arg in self.extra_args[1] if arg != "-fallbackfee=0"] + [README_FALLBACK_FEE, "-p2mrspend=slhdsa"])
        self.connect_nodes(1, 0, peer_advertises_v2=node0.use_v2transport)
        wallet = node1.get_wallet_rpc(self.default_wallet_name)
        result = wallet.migratetop2mr({"dry_run": False})
        assert_equal((result["dry_run"], result["remaining"], result["complete"]), (False, 0, True))
        assert_equal(sum(t["inputs"] for t in result["transactions"]), 4)
        fees = sum(t["fee"] for t in result["transactions"])
        self.sync_mempools(self.nodes[0:2])
        assert_equal(sorted(node0.getrawmempool()), sorted(t["txid"] for t in result["transactions"]))
        self.mine(1)
        coins = wallet.listunspent()
        assert len(coins) > 0
        for coin in coins:
            assert coin["address"].startswith("tb1z"), coin["address"]
            assert_equal(coin["confirmations"], 1)
        assert_equal(sum(coin["amount"] for coin in coins), received - fees)

    def test_slhdsa_spend(self):
        node0, node1, _ = self.nodes
        self.log.info("With -p2mrspend=slhdsa a migrated coin is spent through the SLH-DSA leaf")
        wallet = node1.get_wallet_rpc(self.default_wallet_name)
        txid = wallet.sendtoaddress(node0.get_wallet_rpc(self.default_wallet_name).getnewaddress(), 1)
        self.sync_mempools(self.nodes[0:2])
        self.mine(1)
        blockhash = node0.getbestblockhash()
        assert txid in node0.getblock(blockhash)["tx"]
        tx = node0.getrawtransaction(txid, True, blockhash)
        assert len(tx["vin"]) > 0
        for vin in tx["vin"]:
            assert_equal(len(bytes.fromhex(vin["txinwitness"][0])), SLHDSA_SIGNATURE_SIZE)
            # pqshrincs is active on pqsignet, so the wallet's addresses have three leaves: the
            # SLH-DSA leaf is at depth 2, with a control block of two hashes.
            assert_equal(len(bytes.fromhex(vin["txinwitness"][2])), 65)

        self.log.info("A two-leaf coin, from an import of mr({pk,slh}), is tracked and spent through its SLH-DSA leaf")
        # pqshrincs cannot be switched off on pqsignet: only an import makes a two-leaf address.
        node1.createwallet("two_leaf", blank=True)
        two_leaf = node1.get_wallet_rpc("two_leaf")
        master = ExtendedPrivateKey.from_seed(random.randbytes(32))
        fp, account = master._fingerprint().hex(), master.derive_path("360h/1h/0h").to_string()
        request = [{"desc": descsum_create(f"mr({{pk([{fp}/360h/1h/0h]{account}/{internal}/*),slh({master.to_string()}/360h/1h/1h/{internal}h/*h)}})"),
                    "active": True, "internal": bool(internal), "timestamp": "now", "range": [0, 3]} for internal in (0, 1)]
        assert_equal([r["success"] for r in two_leaf.importdescriptors(request)], [True, True])
        address = two_leaf.getnewaddress("", "p2mr")
        assert address.startswith("tb1z"), address
        node0.get_wallet_rpc(self.default_wallet_name).sendtoaddress(address, 1)
        self.sync_mempools(self.nodes[0:2])
        self.mine(1)
        assert_equal(two_leaf.getbalances()["mine"]["trusted"], 1)
        txid = two_leaf.sendall([node0.get_wallet_rpc(self.default_wallet_name).getnewaddress()])["txid"]
        self.sync_mempools(self.nodes[0:2])
        self.mine(1)
        blockhash = node0.getbestblockhash()
        assert txid in node0.getblock(blockhash)["tx"]
        (vin,) = node0.getrawtransaction(txid, True, blockhash)["vin"]
        # Signature, leaf script (a 32-byte key and OP_CHECKSLHDSA), control block of one hash.
        assert_equal([len(bytes.fromhex(item)) for item in vin["txinwitness"]], [SLHDSA_SIGNATURE_SIZE, 34, 33])
        node1.unloadwallet("two_leaf")

    def signed_block(self, transactions):
        """A block on node 0's tip with these transactions, signed by key 1, through the miner's PSBT path."""
        node0 = self.nodes[0]
        wallet = node0.get_wallet_rpc(self.default_wallet_name)
        template = node0.getblocktemplate({"rules": ["signet", "segwit"]})
        template["curtime"] = block_time(template["height"])
        template["transactions"] = [{"data": tx.serialize().hex()} for tx in transactions]
        unsigned = self.miner(node0, ["genpsbt", f"--address={wallet.getnewaddress()}"], input=json.dumps(template))
        signed = wallet.walletprocesspsbt(psbt=unsigned, sign=True, sighashtype="ALL")
        assert_equal(signed["complete"], True)
        return self.miner(node0, ["solvepsbt", self.grind_cmd(node0)], input=signed["psbt"])

    def test_pq_rules_in_blocks(self):
        node0, node1, _ = self.nodes
        self.log.info("A signed block with a P2MR spend whose SLH-DSA signature is wrong is refused by consensus")
        wallet = node1.get_wallet_rpc(self.default_wallet_name)
        coin = next(coin for coin in wallet.listunspent() if coin["address"].startswith("tb1z"))
        res = wallet.send(outputs=[{node0.get_wallet_rpc(self.default_wallet_name).getnewaddress(): 0.5}],
                          options={"inputs": [{"txid": coin["txid"], "vout": coin["vout"]}], "add_inputs": False, "add_to_wallet": False})
        valid = tx_from_hex(res["hex"])
        assert_equal(len(valid.vin), 1)
        assert_equal(len(valid.wit.vtxinwit[0].scriptWitness.stack[0]), SLHDSA_SIGNATURE_SIZE)
        invalid = tx_from_hex(res["hex"])
        signature = bytearray(invalid.wit.vtxinwit[0].scriptWitness.stack[0])
        signature[100] ^= 1
        invalid.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(signature)
        tip, height = node0.getbestblockhash(), node0.getblockcount() + 1
        assert_equal(node0.submitblock(self.signed_block([invalid])), "block-script-verify-flag-failed (Invalid SLH-DSA signature)")
        assert_equal(node0.getbestblockhash(), tip)

        self.log.info("The same block with the valid spend is accepted")
        assert_equal(node0.submitblock(self.signed_block([valid])), None)
        assert_equal(node0.getblockcount(), height)
        assert valid.txid_hex in node0.getblock(node0.getbestblockhash())["tx"]
        self.sync_blocks(self.nodes[0:2])

    def test_other_network(self):
        node0, node1, node2 = self.nodes
        magic = hash256(ser_string(self.challenge))[0:4].hex()
        # The framework's table has the message start of the public network.
        assert_equal(hash256(ser_string(bytes.fromhex(PUBLIC_CHALLENGE)))[0:4], MAGIC_BYTES["pqsignet"])
        self.log.info("Over v1 a node of the default signet and a pqsignet node disconnect at the first message")
        assert not node0.use_v2transport and not node2.use_v2transport
        for source, target, expected in ((node2, node0, SIGNET_MESSAGE_START), (node0, node2, magic)):
            with source.assert_debug_log([f"trying v1 connection (manual) to 127.0.0.1:{p2p_port(target.index)}"]):
                with target.assert_debug_log([f"Header error: Wrong MessageStart {expected} received"], timeout=10):
                    source.addnode(f"127.0.0.1:{p2p_port(target.index)}", "onetry")
            # Node 0's only peer is node 1, and node 2 has none.
            self.wait_until(lambda: [peer["subver"] for peer in node0.getpeerinfo()] == [node1.getnetworkinfo()["subversion"]] and node2.getpeerinfo() == [])

        self.log.info("Neither accepts a block or header of the other")
        tip0, tip2 = node0.getbestblockhash(), node2.getbestblockhash()
        pqsignet_block_1 = node0.getblock(node0.getblockhash(1), 0)
        # submitblock goes on without the previous block, and block processing checks the signature,
        # which needs no previous block, before it would report the previous block missing.
        assert_equal(node0.submitblock(SIGNET_BLOCK_1), "bad-signet-blksig")
        assert_equal(node2.submitblock(pqsignet_block_1), "bad-signet-blksig")
        assert_raises_rpc_error(-25, f"Must submit previous header ({SIGNET_GENESIS_HASH}) first", node0.submitheader, SIGNET_BLOCK_1[0:160])
        assert_raises_rpc_error(-25, f"Must submit previous header ({GENESIS_HASH}) first", node2.submitheader, pqsignet_block_1[0:160])
        assert_equal((node0.getbestblockhash(), node2.getbestblockhash()), (tip0, tip2))
        assert_equal(node2.getblockcount(), 0)

    def test_other_network_v2(self):
        node0, _, node2 = self.nodes
        self.log.info("Over v2 no handshake completes, and the node of the default signet ends the connection")
        self.restart_node(0, self.pqsignet_args + [V2])
        self.restart_node(2, self.signet_args + [V2, f"-peertimeout={V2_PEER_TIMEOUT}"])
        tips = (node0.getchaintips(), node2.getchaintips())
        # Both directions, and again until one connection has ended by the timeout, 6 at most. Each
        # connection ends early, by the garbage limit, about once in 20.
        endings = [self.v2_connection(source, target) for source, target in ((node2, node0), (node0, node2))]
        while "timeout" not in endings and len(endings) < 6:
            endings.append(self.v2_connection(*((node2, node0) if len(endings) % 2 == 0 else (node0, node2))))
        assert "timeout" in endings, f"No v2 connection ended by the timeout of node 2 in {len(endings)}: {endings}"
        assert_equal((node0.getchaintips(), node2.getchaintips()), tips)

    def v2_connection(self, source, target):
        """Open a v2 connection from source to target and wait until it has ended. Say how it ended."""
        node0, _, node2 = self.nodes
        log_start = {node.index: node.debug_log_size() for node in (node0, node2)}
        listed = set()

        def ended():
            for node in (node0, node2):
                for peer in node.getpeerinfo():
                    # While the connection is open, neither the v2 handshake nor the version
                    # handshake completes: a node reports v2 only after the other side's
                    # version packet decrypted with the session's keys.
                    assert_equal((peer["transport_protocol_type"], peer["version"], peer["subver"]), ("detecting", 0, ""))
                    listed.add(node.index)
            return node0.getpeerinfo() == [] and node2.getpeerinfo() == []

        with source.assert_debug_log([f"trying v2 connection (manual) to 127.0.0.1:{p2p_port(target.index)}"]):
            start = time.time()
            source.addnode(f"127.0.0.1:{p2p_port(target.index)}", "onetry", True)
            self.wait_until(ended)
        elapsed = time.time() - start
        logs = {node.index: node.debug_log_path.read_bytes()[log_start[node.index]:].decode() for node in (node0, node2)}
        for index, log in logs.items():
            self.log.debug(f"Log of node {index}:\n{log}")
        for log in logs.values():
            assert "peer connected" not in log
        # A node looks for the garbage terminator it expects among the bytes after the other
        # node's public key, and gives up when 4,111 have come without it: BIP 324 allows up to
        # 4,095 bytes of garbage, of a random length, and a 16-byte terminator. With the keys of
        # another network the terminator never matches. Most of the time fewer bytes come, and
        # node 2 ends the connection after -peertimeout.
        garbage = [index for index, log in logs.items() if "V2 transport error: missing garbage terminator, peer=" in log]
        if garbage:
            self.log.info(f"Ended by node {garbage[0]} after {elapsed:.1f} s: missing garbage terminator")
            return "garbage"
        assert "V2 handshake timeout, disconnecting peer=" in logs[2]
        assert elapsed >= V2_PEER_TIMEOUT, elapsed
        assert_equal(listed, {0, 2})
        self.log.info(f"Ended by node 2 after {elapsed:.1f} s: V2 handshake timeout")
        return "timeout"

    def test_data_folders(self):
        node0 = self.nodes[0]
        self.log.info("Node 0 keeps its data in pqsignet/ and leaves signet/ as it was")
        assert (node0.datadir_path / "pqsignet" / "blocks").is_dir()
        assert f"Using data directory {node0.datadir_path / 'pqsignet'}\n" in node0.debug_log_path.read_text()
        assert_equal(file_hashes(self.signet_folder), self.signet_files)


if __name__ == "__main__":
    PQSignetTest(__file__).main()
