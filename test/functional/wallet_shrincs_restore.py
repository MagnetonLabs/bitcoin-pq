#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test restorewallet where pqshrincs can be active, when it fails.

- A restore whose copy of the backup or whose mark fails returns RPC_WALLET_ERROR, every time.
"""

import os
import stat

from test_framework.messages import MAGIC_BYTES
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

RPC_WALLET_ERROR = -4


class WalletShrincsRestoreTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def wallet_dir(self, name):
        node = self.nodes[0]
        return (node.wallets_path if node.wallets_path.exists() else node.chain_path) / name

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 101)
        node.createwallet("source")
        self.backup = os.path.join(self.options.tmpdir, "source.bak")
        node.get_wallet_rpc("source").backupwallet(self.backup)
        node.unloadwallet("source")
        self.test_error_codes()

    def test_error_codes(self):
        self.log.info("A restore whose copy or mark fails returns RPC_WALLET_ERROR, each time")
        node = self.nodes[0]
        readonly = self.wallet_dir("readonly")
        readonly.mkdir()
        readonly.chmod(stat.S_IRUSR | stat.S_IXUSR)
        fake = os.path.join(self.options.tmpdir, "fake.bak")
        with open(fake, "wb") as f:
            # The header and the application id of a wallet database of this network, and nothing
            # that SQLite can open.
            f.write(b"SQLite format 3\x00" + bytes(52) + MAGIC_BYTES[node.chain] + bytes(4096 - 72))
        for _ in range(3):
            assert_raises_rpc_error(RPC_WALLET_ERROR, "cannot copy the backup", node.restorewallet, "readonly", self.backup)
            assert_raises_rpc_error(RPC_WALLET_ERROR, "cannot record in the copy of the backup", node.restorewallet, "fake", fake)
        readonly.chmod(stat.S_IRWXU)
        assert_equal(os.listdir(readonly), [])
        assert not self.wallet_dir("fake").exists()


if __name__ == '__main__':
    WalletShrincsRestoreTest(__file__).main()
