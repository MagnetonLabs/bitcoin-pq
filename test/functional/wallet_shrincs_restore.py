#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test restorewallet where pqshrincs can be active, when it fails.

- A restore whose copy of the backup or whose mark fails returns RPC_WALLET_ERROR, every time.
- A backup that cannot be read is an error of the restore: no wallet.dat is made (checked as a
  user other than root on a POSIX system, where a mode can deny reading).
- A backup that is not a regular file (a directory, a FIFO, a device) is refused at once, as in
  v32.1; a symbolic link to a backup is restored.
- restorewallet racing loadwallet of the same name: afterwards the restored wallet is loaded, its
  database is on the disk and it loads again, or nothing was made.
- restorewallet racing createwallet of the same name: afterwards the wallet of the one that
  succeeded is loaded, its database is on the disk and it loads again with the same descriptors.
- A restore that fails after the load wrote a SHRINCS state file (a rescan that reaches pruned
  blocks) removes that file, so that the same restore can be tried again.

The node prunes by hand (-prune=1, -fastprune) for the last of these, which runs last.
"""

import os
import random
import stat
import threading
import time

from test_framework.authproxy import JSONRPCException
from test_framework.messages import MAGIC_BYTES
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

RPC_WALLET_ERROR = -4
LOAD_RACES = 200
CREATE_RACES = 400
RESTORED = "the wallet was restored from a backup"
PRUNED = "Prune: last wallet synchronisation goes beyond pruned data"


def refused(reason):
    return f"shrincs_stateful is refused: {reason}. Another wallet may hold the same SHRINCS keys, and two stateful copies would sign two messages with one one-time key"


def descriptors(wallet):
    return sorted(d["desc"] for d in wallet.listdescriptors()["descriptors"])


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
        self.backup_descriptors = descriptors(node.get_wallet_rpc("source"))
        node.unloadwallet("source")
        self.test_error_codes()
        self.test_unreadable_backup()
        self.test_backup_that_is_not_a_file()
        self.test_restore_and_load_race()
        self.test_restore_and_create_race()
        self.test_late_load_failure()

    def name_too_long_for_the_copy(self):
        """A wallet name whose directory can be made, but in which the path of the restore's copy is
        longer than the system allows: the directory's path is PATH_MAX - 15 bytes long, and the
        copy's name adds 36. (A directory that the node may not write to would not stop a node that
        runs as root.)"""
        wallets = str(self.wallet_dir(""))
        length = os.pathconf(wallets, "PC_PATH_MAX") - 15
        assert len(wallets) + 2 < length
        name = ""
        while len(wallets) + 1 + len(name) + 201 < length:
            name += "a" * 200 + "/"
        return name + "a" * (length - len(wallets) - 1 - len(name))

    def test_error_codes(self):
        self.log.info("A restore whose copy or mark fails returns RPC_WALLET_ERROR, each time")
        node = self.nodes[0]
        fake = os.path.join(self.options.tmpdir, "fake.bak")
        with open(fake, "wb") as f:
            # The header and the application id of a wallet database of this network, and nothing
            # that SQLite can open.
            f.write(b"SQLite format 3\x00" + bytes(52) + MAGIC_BYTES[node.chain] + bytes(4096 - 72))
        too_long = self.name_too_long_for_the_copy() if os.name != "nt" else None
        for _ in range(3):
            if too_long:
                assert_raises_rpc_error(RPC_WALLET_ERROR, "cannot copy the backup", node.restorewallet, too_long, self.backup)
            assert_raises_rpc_error(RPC_WALLET_ERROR, "cannot record in the copy of the backup", node.restorewallet, "fake", fake)
        if too_long:
            assert not self.wallet_dir(too_long).exists()
        assert not self.wallet_dir("fake").exists()


    def test_unreadable_backup(self):
        node = self.nodes[0]
        unreadable = os.path.join(self.options.tmpdir, "unreadable.bak")
        with open(self.backup, "rb") as f, open(unreadable, "wb") as g:
            g.write(f.read())
        # A mode that denies reading does not stop a node that runs as root, nor one on Windows.
        if os.name == "nt" or os.geteuid() == 0:
            self.log.warning("Skipping the backup that cannot be read: it needs a non-root user on a POSIX system")
        else:
            self.log.info("A backup that cannot be read: an error, and no wallet.dat")
            os.chmod(unreadable, 0)
            assert_raises_rpc_error(RPC_WALLET_ERROR, "cannot copy the backup", node.restorewallet, "unreadable", unreadable)
            assert not self.wallet_dir("unreadable").exists()
        # Readable again: restored, and marked.
        os.chmod(unreadable, stat.S_IRUSR | stat.S_IWUSR)
        node.restorewallet("unreadable", unreadable)
        assert_raises_rpc_error(RPC_WALLET_ERROR, refused(RESTORED), node.get_wallet_rpc("unreadable").createwalletdescriptor, "p2mr", shrincs_stateful=True)
        node.unloadwallet("unreadable")

    def test_backup_that_is_not_a_file(self):
        self.log.info("A backup that is not a regular file is refused before anything is read from it or made")
        node = self.nodes[0]
        tmpdir = self.options.tmpdir
        directory = os.path.join(tmpdir, "backup_directory")
        os.mkdir(directory)
        cases = [("from_directory", directory)]
        if os.name != "nt":
            fifo = os.path.join(tmpdir, "backup.fifo")
            os.mkfifo(fifo)
            cases += [("from_fifo", fifo), ("from_device", os.devnull)]
        for name, path in cases:
            conn = node.create_new_rpc_connection()
            result = {}

            def restore():
                try:
                    result["ok"] = conn.restorewallet(name, path)
                except JSONRPCException as e:
                    result["error"] = e.error

            thread = threading.Thread(target=restore)
            thread.start()
            thread.join(10)
            blocked = thread.is_alive()
            if blocked:
                # A restore that opened the FIFO waits for a writer: give it one that writes nothing.
                os.close(os.open(fifo, os.O_WRONLY))
                thread.join()
            assert_equal((name, blocked), (name, False))
            assert_equal((name, result.get("error", {}).get("code")), (name, RPC_WALLET_ERROR))
            # The text is the standard library's: checked where it is known ("Operation not
            # supported" from libc++, "Invalid argument" from libstdc++).
            message = result["error"]["message"]
            assert message.startswith("Unexpected exception: "), message
            if os.name != "nt":
                assert message.startswith("Unexpected exception: filesystem error"), message
                assert "Operation not supported" in message or "Invalid argument" in message, message
            assert not self.wallet_dir(name).exists()
        if os.name != "nt":
            self.log.info("A symbolic link to a backup is restored")
            link = os.path.join(tmpdir, "link.bak")
            os.symlink(self.backup, link)
            node.restorewallet("from_link", link)
            assert_equal(descriptors(node.get_wallet_rpc("from_link")), self.backup_descriptors)
            node.unloadwallet("from_link")

    def test_restore_and_load_race(self):
        self.log.info(f"restorewallet and loadwallet of one name at once, {LOAD_RACES} times: the wallet is loaded with its database on the disk, or nothing is made")
        node = self.nodes[0]
        conns = [node.create_new_rpc_connection() for _ in range(2)]
        outcomes = {}
        broken = []
        for i in range(LOAD_RACES):
            name = f"race_{i}"
            done = threading.Event()
            results = [None, None]

            def restore():
                try:
                    results[0] = conns[0].restorewallet(name, self.backup)
                except JSONRPCException as e:
                    results[0] = e.error["message"]
                finally:
                    done.set()

            def load():
                # Again and again until the restore has returned: the window is between the
                # database getting its name and the restore's own load.
                while True:
                    finished = done.is_set()
                    try:
                        results[1] = conns[1].loadwallet(name)
                        return
                    except JSONRPCException as e:
                        results[1] = e.error["message"]
                    if finished:
                        return

            threads = [threading.Thread(target=restore), threading.Thread(target=load)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            kind = tuple("ok" if isinstance(r, dict) else r.replace(name, "<name>")[:60] for r in results)
            outcomes[kind] = outcomes.get(kind, 0) + 1
            database = self.wallet_dir(name) / "wallet.dat"
            if name not in node.listwallets():
                if self.wallet_dir(name).exists():
                    broken.append((name, "not loaded, but its directory is there", kind))
                continue
            if not database.exists():
                broken.append((name, "loaded without its database", kind))
                node.unloadwallet(name)
                continue
            # The backup's database, not one that SQLite made anew at a path removed meanwhile.
            if not node.get_wallet_rpc(name).listdescriptors()["descriptors"]:
                broken.append((name, "loaded an empty database", kind))
                node.unloadwallet(name)
                continue
            node.unloadwallet(name)
            node.loadwallet(name)
            assert_raises_rpc_error(RPC_WALLET_ERROR, refused(RESTORED), node.get_wallet_rpc(name).createwalletdescriptor, "p2mr", shrincs_stateful=True)
            node.unloadwallet(name)
        self.log.info(f"  outcomes (restore, last loadwallet): {outcomes}")
        assert_equal(broken, [])

    def test_restore_and_create_race(self):
        self.log.info(f"restorewallet and createwallet of one name at once, {CREATE_RACES} times: the wallet of the one that succeeds is loaded with its database on the disk")
        node = self.nodes[0]
        conns = [node.create_new_rpc_connection() for _ in range(2)]
        outcomes = {}
        broken = []
        for i in range(CREATE_RACES):
            name = f"create_race_{i}"
            done = threading.Event()
            results = [None, None]

            def restore():
                try:
                    results[0] = conns[0].restorewallet(name, self.backup)
                except JSONRPCException as e:
                    results[0] = e.error["message"]
                finally:
                    done.set()

            def create():
                time.sleep(random.uniform(0, 0.004))
                while True:
                    finished = done.is_set()
                    try:
                        results[1] = conns[1].createwallet(name)
                        return
                    except JSONRPCException as e:
                        results[1] = e.error["message"]
                    if finished:
                        return

            threads = [threading.Thread(target=restore), threading.Thread(target=create)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            kind = tuple("ok" if isinstance(r, dict) else r.replace(name, "<name>")[:60] for r in results)
            outcomes[kind] = outcomes.get(kind, 0) + 1
            restored, created = (isinstance(r, dict) for r in results)
            database = self.wallet_dir(name) / "wallet.dat"
            if restored == created:
                broken.append((name, "both or neither succeeded", kind))
            if name not in node.listwallets():
                broken.append((name, "not loaded", kind))
                continue
            if not database.exists():
                broken.append((name, "loaded without its database", kind))
                node.unloadwallet(name)
                continue
            held = descriptors(node.get_wallet_rpc(name))
            if restored and held != self.backup_descriptors:
                broken.append((name, "restored, but not the backup's descriptors", kind))
            if created and set(held) & set(self.backup_descriptors):
                broken.append((name, "created, but holds the backup's descriptors", kind))
            node.unloadwallet(name)
            node.loadwallet(name)
            if descriptors(node.get_wallet_rpc(name)) != held:
                broken.append((name, "other descriptors after loading again", kind))
            node.unloadwallet(name)
        self.log.info(f"  outcomes (restore, last createwallet): {outcomes}")
        assert_equal(broken, [])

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
