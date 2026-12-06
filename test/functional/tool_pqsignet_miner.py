#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Run contrib/pqsignet/miner.sh in the wallet layout of contrib/pqsignet/README.md.

One pqsignet node with a 1-of-2 challenge of keys made here, on the real clock,
because contrib/signet/miner times the blocks of a run without --set-block-time
by the real clock. The wallet "signer" is blank and holds only the block-signing
descriptor; the wallet "faucet" is an ordinary wallet that gets the block
rewards.

The first part follows README part 2 on a chain at height 0. The miner dates
the first block up to 1,000 minutes back (or just after the genesis block, if
that is later) and the next ones 10 minutes apart, so the test needs a clock
later than the genesis time plus 3 hours (2026-12-06 03:00 UTC). The second
part makes two new wallets on a chain with more blocks than a wallet's key
pool, as on a server that is set up again later.
"""

import os
import subprocess
import time
from pathlib import Path

from test_framework.descriptors import descsum_create
from test_framework.key import ECKey
from test_framework.script import CScript, OP_1, OP_2, OP_CHECKMULTISIG
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal
from test_framework.wallet_util import bytes_to_wif

KEYPOOL = 10
PREMINED = KEYPOOL + 2   # blocks of the first start: more than the key pool of a new wallet
MINED = 3                # blocks of the second start
SUBSIDY = 50


class PQSignetMinerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "pqsignet"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.key1 = ECKey()
        self.key1.generate()
        self.key2 = ECKey()
        self.key2.generate()
        pub1, self.pub2 = self.key1.get_pubkey().get_bytes(), self.key2.get_pubkey().get_bytes()
        challenge = CScript([OP_1, pub1, self.pub2, OP_2, OP_CHECKMULTISIG])
        # Prune, as feature_signet.py does, against the disk space warning of the networks other than regtest.
        self.extra_args = [["-prune=550", f"-signetchallenge={challenge.hex()}", f"-keypool={KEYPOOL}"]]

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        self.skip_if_no_cli()
        self.skip_if_no_wallet()
        self.skip_if_no_bitcoin_util()

    def signing_descriptor(self):
        # The server's key (WIF) first, the spare's public key second, as README part 2 has it.
        return descsum_create(f"multi(1,{bytes_to_wif(self.key1.get_bytes())},{self.pub2.hex()})")

    def miner_env(self, **settings):
        node = self.nodes[0]
        srcdir = Path(self.config["environment"]["SRCDIR"])
        cli = node.binaries.rpc_argv() + [f"-datadir={node.datadir_path}"]
        util = node.binaries.util_argv()
        if any(" " in word for word in cli + util):
            raise SkipTest("miner.sh does not take settings with blanks, and a path here has one")
        env = dict(os.environ,
                   BITCOIN_CLI=" ".join(cli),
                   BITCOIN_UTIL=" ".join(util),
                   MINER=str(srcdir / "contrib" / "signet" / "miner"),
                   WALLET="signer",
                   REWARD_WALLET="faucet",
                   MINER_ARGS=f"--min-nbits --max-blocks={MINED}")
        env.update(settings)
        return env

    def run_miner_sh(self, env):
        script = Path(self.config["environment"]["SRCDIR"]) / "contrib" / "pqsignet" / "miner.sh"
        return subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True,
                              timeout=120 * self.options.timeout_factor)

    def make_wallets(self, signer_name, faucet_name):
        node = self.nodes[0]
        node.createwallet(wallet_name=signer_name, blank=True)
        signer = node.get_wallet_rpc(signer_name)
        assert_equal(signer.importdescriptors([{"desc": self.signing_descriptor(), "timestamp": "now"}])[0]["success"], True)
        node.createwallet(wallet_name=faucet_name)
        return signer, node.get_wallet_rpc(faucet_name)

    def check_rewards(self, first, count, signer, faucet):
        """Blocks first .. first+count-1 pay one address of the faucet wallet, which counts them all."""
        node = self.nodes[0]
        assert_equal(node.getblockcount(), first + count - 1)
        rewards = set()
        for height in range(first, first + count):
            out = node.getblock(node.getblockhash(height), 2)["tx"][0]["vout"][0]
            assert_equal(out["value"], SUBSIDY)
            rewards.add(out["scriptPubKey"]["address"])
        # One address per start of miner.sh, taken from the faucet wallet.
        assert_equal(len(rewards), 1)
        assert_equal(faucet.getaddressinfo(rewards.pop())["ismine"], True)
        # The miner dates these blocks in the past, more than a new wallet looks back, so they
        # are found by the rescan of README part 2 step 5.
        faucet.rescanblockchain()
        assert_equal(faucet.getbalances()["mine"]["immature"], count * SUBSIDY)
        assert_equal(set(signer.getbalances()["mine"].values()), {0})
        assert_equal(signer.listunspent(0), [])

    def run_test(self):
        node = self.nodes[0]
        self.log.info("Make the two wallets of the server on a chain at height 0, as README part 2 does")
        assert_equal(node.getblockcount(), 0)
        signer, faucet = self.make_wallets("signer", "faucet")

        self.log.info("Settings with a blank are refused at once, before anything is mined")
        for setting in ({"BITCOIN_CLI": f'{" ".join(node.binaries.rpc_argv())} "-datadir={node.datadir_path} x"'},
                        {"WALLET": "block signer"}, {"REWARD_WALLET": "my faucet"}, {"MINER": "/opt/bitcoin pq/miner"}):
            start = time.time()
            res = self.run_miner_sh(self.miner_env(**setting))
            assert_equal(res.returncode, 2)
            assert "no setting may contain a blank" in res.stderr, res.stderr
            assert time.time() - start < 30
        assert_equal(node.getblockcount(), 0)

        self.log.info(f"miner.sh makes {PREMINED} blocks, signed by the signer wallet, the rewards paid to the faucet wallet")
        res = self.run_miner_sh(self.miner_env(MINER_ARGS=f"--min-nbits --max-blocks={PREMINED}"))
        assert res.returncode == 0, res.stderr
        self.check_rewards(1, PREMINED, signer, faucet)

        self.log.info(f"Wallets made at height {PREMINED}, above their key pool of {KEYPOOL}, get the rewards too")
        signer2, faucet2 = self.make_wallets("signer2", "faucet2")
        res = self.run_miner_sh(self.miner_env(WALLET="signer2", REWARD_WALLET="faucet2"))
        assert res.returncode == 0, res.stderr
        self.check_rewards(PREMINED + 1, MINED, signer2, faucet2)
        assert_equal(faucet.getbalances()["mine"]["immature"], PREMINED * SUBSIDY)


if __name__ == "__main__":
    PQSignetMinerTest(__file__).main()
