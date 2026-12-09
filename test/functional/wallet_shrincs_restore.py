#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test restorewallet where pqshrincs can be active, when it fails.

- A restore whose copy of the backup or whose mark fails returns RPC_WALLET_ERROR, every time.
- A backup that cannot be read is an error of the restore: no wallet.dat is made.
- A restore that fails after the load wrote a SHRINCS state file (a rescan that reaches pruned
  blocks) removes that file, so that the same restore can be tried again.

The node prunes by hand (-prune=1, -fastprune) for the last of these, which runs last.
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
RESTORED = "the wallet was restored from a backup"
PRUNED = "Prune: last wallet synchronisation goes beyond pruned data"


def refused(reason):
    return f"shrincs_stateful is refused: {reason}. Another wallet may hold the same SHRINCS keys, and two stateful copies would sign two messages with one one-time key"


class WalletShrincsRestoreTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-prune=1", "-fastprune"]]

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
        self.test_unreadable_backup()
        self.test_late_load_failure()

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


    def test_unreadable_backup(self):
        self.log.info("A backup that cannot be read: an error, and no wallet.dat")
        node = self.nodes[0]
        unreadable = os.path.join(self.options.tmpdir, "unreadable.bak")
        with open(self.backup, "rb") as f, open(unreadable, "wb") as g:
            g.write(f.read())
        os.chmod(unreadable, 0)
        assert_raises_rpc_error(RPC_WALLET_ERROR, "cannot copy the backup", node.restorewallet, "unreadable", unreadable)
        assert not self.wallet_dir("unreadable").exists()
        # Readable again: restored, and marked.
        os.chmod(unreadable, stat.S_IRUSR | stat.S_IWUSR)
        node.restorewallet("unreadable", unreadable)
        assert_raises_rpc_error(RPC_WALLET_ERROR, refused(RESTORED), node.get_wallet_rpc("unreadable").createwalletdescriptor, "p2mr", shrincs_stateful=True)
        node.unloadwallet("unreadable")

    def test_late_load_failure(self):
        self.log.info("A restore that fails after its load wrote a state file (a rescan into pruned blocks) removes it: the retry fails the same way")
        node = self.nodes[0]
        node.createwallet("late")
        late = node.get_wallet_rpc("late")
        late.createwalletdescriptor("p2mr", shrincs_stateful=True)
        backup = os.path.join(self.options.tmpdir, "late.bak")
        late.backupwallet(backup)
        node.unloadwallet("late")
        backup_height = node.getblockcount()
        self.generate(node, 800)
        assert node.pruneblockchain(node.getblockcount() - 300) > backup_height
        for _ in range(2):
            assert_raises_rpc_error(RPC_WALLET_ERROR, PRUNED, node.restorewallet, "late_restored", backup)
            assert_equal(sorted(os.listdir(self.wallet_dir("late_restored"))) if self.wallet_dir("late_restored").exists() else None, None)


if __name__ == '__main__':
    WalletShrincsRestoreTest(__file__).main()
