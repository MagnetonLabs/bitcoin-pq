#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the pqsignet faucet (contrib/pqsignet/faucet.py) against a regtest node.

The public faucet runs on pqsignet; the properties tested here do not depend
on the chain. An address of another network is represented by a mainnet bc1
address, which the regtest node rejects as invalid.

The faucet reaches the node under an RPC name of its own, set up as
contrib/pqsignet/README.md and bitcoind.service set it up: an rpcauth entry
made with share/rpcauth/rpcauth.py, the -rpcwhitelist of bitcoind.service and
a password in a configuration file given to bitcoin-cli with -conf. The node
starts without a fallback fee, as a wallet on a new chain without fee
estimates does.
"""

import http.client
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    rpc_port,
)
from test_framework.wallet_util import bytes_to_wif

MAINNET_BECH32 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
LOOPBACK = "127.0.0.1"
# The fallback fee that contrib/pqsignet/README.md and bitcoind.service give the node.
README_FALLBACK_FEE = "-fallbackfee=0.0001"
NO_FEE_ERROR = "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee."
WALLETS = ["faucet", "empty", "visitor", "signer"]


def read_status(sock):
    """The status code of the answer on a raw socket, read up to the end of its status line."""
    reply = b""
    while b"\r\n" not in reply:
        chunk = sock.recv(4096)
        assert chunk, f"connection closed before a status line: {reply!r}"
        reply += chunk
    return int(reply.split(b"\r\n")[0].split(b" ")[1])


def raw_request(port, data):
    """Send raw bytes, return the status code of the answer."""
    with socket.create_connection((LOOPBACK, port), timeout=60) as s:
        s.sendall(data)
        return read_status(s)


class Faucet:
    """One faucet child process, listening on a free local port."""

    def __init__(self, test, *, wallet, state, extra=(), cli=None, env=None):
        self.test = test
        self.state = state
        self.stderr_path = state + ".stderr"
        script = os.path.join(test.config["environment"]["SRCDIR"], "contrib", "pqsignet", "faucet.py")
        self.argv = [
            sys.executable, script,
            f"--rpc-cli={cli or test.faucet_cli()}",
            f"--wallet={wallet}",
            "--listen=127.0.0.1:0",
            f"--state={state}",
            *extra,
        ]
        self.stderr = open(self.stderr_path, "wb")
        self.proc = subprocess.Popen(self.argv, stderr=self.stderr, stdout=subprocess.DEVNULL, env=env)
        self.port = None

    def wait_ready(self):
        deadline = time.time() + 30
        while time.time() < deadline:
            assert self.proc.poll() is None, "faucet exited: " + self.log()
            first = self.log().split("\n")[0]
            if first:
                # The first line names the bound address, "... 127.0.0.1:<port>".
                self.port = int(first.rsplit(":", 1)[1].strip())
                return self
            time.sleep(0.05)
        raise AssertionError("faucet did not report its address")

    def log(self):
        with open(self.stderr_path, "rb") as f:
            return f.read().decode("utf8", "replace")

    def saved(self):
        with open(self.state, encoding="utf8") as f:
            return json.load(f)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(LOOPBACK, self.port, timeout=90)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            res = conn.getresponse()
            data = res.read()
            return res.status, dict(res.getheaders()), data
        finally:
            conn.close()

    def claim(self, address, headers=None):
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        status, hdr, data = self.request("POST", "/claim", json.dumps({"address": address}), hdrs)
        assert_equal(hdr["Content-Type"].split(";")[0], "application/json")
        return status, json.loads(data)

    def exits_with_error(self):
        """True if the faucet refuses to start. It is stopped on every path."""
        try:
            return self.proc.wait(timeout=30) != 0
        finally:
            self.stop()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.stderr.close()


# A stand-in for bitcoin-cli. validateaddress accepts everything. sendtoaddress, by mode:
#   hang      sleeps longer than the faucet waits
#   kill      is killed by a signal
#   garbage   prints something that is not a txid and exits 0
#   binary    prints bytes that are not text and exits 0
#   lost      prints what bitcoin-cli prints when the connection fails, and exits 1
#   generic   prints the node's generic error (code -1) and exits 1
#   refused   prints the node's "insufficient funds" error (code -6) and exits 6
#   noisy     the same as refused, with control characters and a long text
#   relay     runs the real command given in REAL_CLI, then fails as in lost: the
#             node has paid, and the answer was lost on the way
STUB_CLI = r"""
import json, os, shlex, signal, subprocess, sys, time
mode = sys.argv[1]
args = [a for a in sys.argv[2:] if not a.startswith("-")]
LOST = "error: Error while attempting to communicate with server 127.0.0.1:1 (Could not connect to the server)"
if mode == "relay":
    res = subprocess.run(shlex.split(os.environ["REAL_CLI"]) + sys.argv[2:], capture_output=True)
    if args[0] == "sendtoaddress":
        sys.stderr.write(LOST + "\n")
        sys.exit(1)
    sys.stdout.buffer.write(res.stdout)
    sys.stderr.buffer.write(res.stderr)
    sys.exit(res.returncode)
if args[0] == "validateaddress":
    print(json.dumps({"isvalid": True, "address": args[1]}))
elif mode == "hang":
    time.sleep(60)
elif mode == "kill":
    os.kill(os.getpid(), signal.SIGKILL)
elif mode == "garbage":
    print("not a txid")
elif mode == "binary":
    sys.stdout.buffer.write(b"\xff\xfe\x00 not text\n")
elif mode == "lost":
    sys.stderr.write(LOST + "\n")
    sys.exit(1)
elif mode == "generic":
    sys.stderr.write("error code: -1\nerror message:\nsomething went wrong\n")
    sys.exit(1)
elif mode == "refused":
    sys.stderr.write("error code: -6\nerror message:\nInsufficient funds\n")
    sys.exit(6)
elif mode == "noisy":
    sys.stderr.write("error code: -6\nerror message:\nInsufficient\x1b[2J funds\nFAKE claim from 6.6.6.6\n" + "x" * 5000 + "\n")
    sys.exit(6)
"""


class PQSignetFaucetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        self.skip_if_no_cli()
        self.skip_if_no_wallet()

    def kit_file(self, name):
        with open(os.path.join(self.config["environment"]["SRCDIR"], "contrib", "pqsignet", name), encoding="utf8") as f:
            return f.read()

    def node_args(self, fallback):
        """The node's options: the restricted RPC name of bitcoind.service, and the fallback fee given."""
        unit = self.kit_file("bitcoind.service")
        whitelist = re.findall(r"-rpcwhitelist=(\S+)", unit)
        assert_equal(len(whitelist), 1)
        assert "-rpcwhitelistdefault=0" in unit
        self.faucet_user, methods = whitelist[0].split(":")
        self.faucet_methods = methods.split(",")
        return [f"-rpcwhitelist={whitelist[0]}", "-rpcwhitelistdefault=0", fallback]

    def setup_network(self):
        self.add_nodes(1, [self.node_args("-fallbackfee=0")])
        node = self.nodes[0]
        # The rpcauth line and the password, as README part 2 makes them.
        res = subprocess.run([sys.executable, self.config["environment"]["RPCAUTH"], "--json", self.faucet_user],
                             check=True, capture_output=True, text=True)
        auth = json.loads(res.stdout)
        with open(node.bitcoinconf, "a", encoding="utf8") as f:
            f.write(f"rpcauth={auth['rpcauth']}\n")
        self.faucet_home = os.path.join(self.options.tmpdir, "faucet-home")
        os.mkdir(self.faucet_home)
        self.faucet_conf = os.path.join(self.faucet_home, "faucet-cli.conf")
        with open(self.faucet_conf, "w", encoding="utf8") as f:
            f.write(f"rpcuser={auth['username']}\nrpcpassword={auth['password']}\n[regtest]\nrpcport={rpc_port(0)}\n")
        self.start_nodes()
        self.init_wallet(node=0)

    def faucet_cli(self):
        """The bitcoin-cli command of the faucet, under its restricted RPC name."""
        return shlex.join(self.faucet_cli_argv())

    def faucet_cli_argv(self):
        node = self.nodes[0]
        return node.binaries.rpc_argv() + ["-regtest", f"-conf={self.faucet_conf}", f"-datadir={self.faucet_home}"]

    def wallet(self, name):
        return self.nodes[0].get_wallet_rpc(name)

    def received(self, address):
        self.nodes[0].syncwithvalidationinterfacequeue()
        return self.wallet("visitor").getreceivedbyaddress(address, 0)

    def txcount(self):
        self.nodes[0].syncwithvalidationinterfacequeue()
        return len(self.wallet("faucet").listtransactions("*", 10000))

    def addr(self, kind="bech32"):
        return self.wallet("visitor").getnewaddress("", kind)

    def new_faucet(self, name, *, wallet="faucet", extra=(), cli=None, env=None):
        state = os.path.join(self.options.tmpdir, f"{name}.json")
        f = Faucet(self, wallet=wallet, state=state, extra=extra, cli=cli, env=env)
        self.faucets.append(f)
        return f.wait_ready()

    def refused(self, f, address, expected, **kw):
        """The claim is refused with `expected` and nothing is paid."""
        node = self.nodes[0]
        n = self.txcount()
        pool = node.getrawmempool()
        status, res = f.claim(address, **kw)
        assert_equal(status, expected)
        assert "error" in res and "txid" not in res, res
        assert_equal(self.txcount(), n)
        assert_equal(node.getrawmempool(), pool)
        return res

    def run_test(self):
        self.faucets = []
        try:
            self.prepare()
            self.run_cases()
        finally:
            for f in self.faucets:
                f.stop()

    def prepare(self):
        node = self.nodes[0]
        self.generate(node, 101)
        for name in WALLETS:
            node.createwallet(wallet_name=name, blank=(name == "signer"), load_on_startup=True)
        # The signer wallet of the server layout: only a block-signing descriptor, no coins.
        key = ECKey()
        key.generate()
        spare = ECKey()
        spare.generate()
        desc = descsum_create(f"multi(1,{bytes_to_wif(key.get_bytes())},{spare.get_pubkey().get_bytes().hex()})")
        assert_equal(self.wallet("signer").importdescriptors([{"desc": desc, "timestamp": "now"}])[0]["success"], True)
        # No fee estimate and no fallback fee yet: the funding payment names its fee rate.
        miner = self.wallet(self.default_wallet_name)
        miner.sendtoaddress(address=self.wallet("faucet").getnewaddress(), amount=5, fee_rate=1)
        self.generate(node, 1)

    def run_cases(self):
        self.case_no_fee()
        self.case_claim_and_status()
        self.case_bad_addresses()
        self.case_requests()
        self.case_limits()
        self.case_window()
        self.case_restart()
        self.case_state_file()
        self.case_options()
        self.case_drip()
        self.case_outcomes()
        self.case_address_types()
        self.case_empty_wallet()
        self.case_origin()
        self.case_restricted_name()
        self.case_log()

    def case_no_fee(self):
        node = self.nodes[0]
        self.log.info("Without a fee estimate or a fallback fee a claim gets 503 and is undone")
        assert "feerate" not in node.estimatesmartfee(6)
        # The value the server files give the node.
        assert README_FALLBACK_FEE in self.kit_file("bitcoind.service")
        assert README_FALLBACK_FEE in self.kit_file("README.md")
        f = self.new_faucet("nofee", extra=["--behind-proxy"])
        a = self.addr()
        hdr = {"X-Forwarded-For": "10.9.0.1"}
        self.refused(f, a, 503, headers=hdr)
        assert NO_FEE_ERROR in f.log()
        assert_equal(f.saved(), {"addresses": {}, "ips": {}})
        self.log.info("After a restart with the README's fallback fee the same address and client are paid")
        self.restart_node(0, extra_args=self.node_args(README_FALLBACK_FEE))
        assert_equal(sorted(set(WALLETS) & set(node.listwallets())), sorted(WALLETS))
        status, res = f.claim(a, hdr)
        assert_equal(status, 200)
        assert_equal(self.received(a), Decimal("0.01"))
        self.generate(node, 1)

    def case_claim_and_status(self):
        node = self.nodes[0]
        self.log.info("A valid claim pays 0.01 and returns the txid")
        f = self.new_faucet("main")
        a = self.addr()
        before = self.txcount()
        status, res = f.claim(a)
        assert_equal(status, 200)
        assert_equal(list(res), ["txid"])
        assert_equal(self.received(a), Decimal("0.01"))
        assert_equal(node.getrawmempool(), [res["txid"]])
        assert_equal(self.txcount(), before + 1)

        self.log.info("/status reports the chain, blocks, balance and claims")
        status, _, data = f.request("GET", "/status")
        assert_equal(status, 200)
        st = json.loads(data)
        assert_equal(sorted(st), ["balance", "blocks", "chain", "claims_24h"])
        assert_equal(st["chain"], "regtest")
        assert_equal(st["blocks"], node.getblockcount())
        assert_equal(st["claims_24h"], 1)
        assert_equal(st["balance"], float(self.wallet("faucet").getbalance()))
        self.generate(node, 1)

    def case_bad_addresses(self):
        node = self.nodes[0]
        self.log.info("Bad addresses: other network, not an address, option-like, spaces and newlines")
        f = self.new_faucet("bad")
        a = self.addr()
        self.refused(f, MAINNET_BECH32, 400)
        self.refused(f, "hello world, this is not an address", 400)
        self.refused(f, "a" * 30, 400)              # right characters, no address
        for text in ["-regtest00000000000", "-rpcwallet=empty0000000", a + " x", a + "\n", "bcrt1\nq" + a[5:]]:
            res = self.refused(f, text, 400)
            assert_equal(res["error"], "that is not an address")  # stopped before the node saw it
        self.refused(f, "short", 400)
        self.refused(f, "A" * 101, 400)
        self.refused(f, "", 400)
        # None of these used up a claim: the same visitor can still claim.
        status, res = f.claim(self.addr())
        assert_equal(status, 200)
        self.generate(node, 1)

    def case_requests(self):
        self.log.info("Malformed requests")
        f = self.new_faucet("req")
        n = self.txcount()
        js = {"Content-Type": "application/json"}
        body = json.dumps({"address": self.addr()})
        head = b"POST /claim HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
        # A 1 MB body is refused on its Content-Length alone: the answer comes
        # before any of the body is sent, and the connection is closed.
        for size in (1000000, 4097):
            assert_equal(raw_request(f.port, head + b"Content-Length: " + str(size).encode() + b"\r\n\r\n"), 413)
        # no Content-Length at all (a raw request; http.client always adds one)
        assert_equal(raw_request(f.port, head + b"\r\n"), 411)
        assert_equal(raw_request(f.port, head + b"Content-Length: abc\r\n\r\n"), 400)
        assert_equal(raw_request(f.port, head + b"Content-Length: -5\r\n\r\n"), 400)
        assert_equal(raw_request(f.port, head + b"Content-Length: " + b"9" * 5000 + b"\r\n\r\n"), 413)
        # The length is a number: leading zeros do not make it larger.
        small = b'{"address": "not an address"}'
        status = raw_request(f.port, head + b"Content-Length: %06d\r\n\r\n" % len(small) + small)
        assert_equal(status, 400)
        assert_equal(f.request("GET", "/status")[0], 200)
        assert "Traceback" not in f.log()
        # wrong content type
        status, _, _ = f.request("POST", "/claim", body, {"Content-Type": "text/plain"})
        assert_equal(status, 415)
        status, _, _ = f.request("POST", "/claim", body, {})
        assert_equal(status, 415)
        # not a JSON object with exactly a string address; the last one is nested deeper than
        # some versions of Python's decoder allow
        for bad in ["not json", "[]", "null", '"x"', "{}", '{"address": 5}', '{"address": null}',
                    '{"address": ["a"]}', json.dumps({"address": self.addr(), "extra": 1}),
                    json.dumps({"Address": self.addr()}), '{"address": "' + self.addr() + '"', "\xff\xfe",
                    "[" * 2048 + "]" * 2048]:
            status, _, data = f.request("POST", "/claim", bad.encode("latin-1"), js)
            assert_equal(status, 400)
            assert json.loads(data)["error"]
        # methods and paths
        assert_equal(f.request("GET", "/claim")[0], 405)
        assert_equal(f.request("PUT", "/claim", body, js)[0], 405)
        assert_equal(f.request("POST", "/status", body, js)[0], 405)
        assert_equal(f.request("DELETE", "/status")[0], 405)
        assert_equal(f.request("OPTIONS", "/claim")[0], 405)
        # A method the faucet does not define gets the standard 501 of Python's HTTP server.
        assert_equal(f.request("TRACE", "/status")[0], 501)
        assert_equal(f.request("GET", "/")[0], 404)
        assert_equal(f.request("POST", "/claim/x", body, js)[0], 404)
        status, hdr, data = f.request("GET", "/nothing")
        assert_equal(status, 404)
        assert_equal(hdr["Content-Type"].split(";")[0], "application/json")
        assert_equal(self.txcount(), n)
        # a client that sends nothing holds the faucet only until the socket timeout
        idle = socket.create_connection((LOOPBACK, f.port), timeout=90)
        idle.sendall(b"POST /claim HTTP/1.1\r\nContent-Length: 10\r\n")
        start = time.time()
        assert_equal(f.request("GET", "/status")[0], 200)
        assert time.time() - start < 45   # soon after the 10 s deadline, not hours later
        idle.close()
        assert body not in f.log()

    def case_limits(self):
        node = self.nodes[0]
        self.log.info("One claim per address and one per client address")
        f = self.new_faucet("limits")
        a1, a2 = self.addr(), self.addr()
        status, _ = f.claim(a1)
        assert_equal(status, 200)
        res = self.refused(f, a1, 429)
        assert 0 < res["retry_after"] <= 86400
        self.refused(f, a2, 429)                    # same client address, another address
        assert_equal(self.received(a1), Decimal("0.01"))
        assert_equal(self.received(a2), Decimal("0"))
        self.generate(node, 1)

        self.log.info("Upper-case bech32 is the same address")
        f = self.new_faucet("case", extra=["--behind-proxy"])
        a1 = self.addr()
        assert a1.startswith("bcrt1")
        assert_equal(f.claim(a1, {"X-Forwarded-For": "10.0.0.1"})[0], 200)
        self.refused(f, a1.upper(), 429, headers={"X-Forwarded-For": "10.0.0.2"})
        self.generate(node, 1)

        self.log.info("Behind a proxy only the right-most X-Forwarded-For entry counts")
        f = self.new_faucet("proxy", extra=["--behind-proxy"])
        addr = self.addr
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "1.2.3.4"})[0], 200)
        self.refused(f, addr(), 429, headers={"X-Forwarded-For": "1.2.3.4"})
        self.refused(f, addr(), 429, headers={"X-Forwarded-For": "9.9.9.9, 1.2.3.4"})   # spoofed left entry
        self.refused(f, addr(), 429, headers={"X-Forwarded-For": "5.5.5.5,6.6.6.6, 1.2.3.4"})
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "1.2.3.4, 5.6.7.8"})[0], 200)
        self.refused(f, addr(), 400)                                                      # no header
        self.refused(f, addr(), 400, headers={"X-Forwarded-For": "not an address"})
        self.refused(f, addr(), 400, headers={"X-Forwarded-For": "1.2.3.4, "})
        self.refused(f, addr(), 400, headers={"X-Forwarded-For": "1.2.3.4:80"})
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "2001:db8:1:2::1"})[0], 200)
        self.refused(f, addr(), 429, headers={"X-Forwarded-For": "2001:db8:1:2:ffff::9"})  # same /64
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "2001:db8:1:3::1"})[0], 200)
        # an IPv4 address written as IPv4-mapped IPv6 is the same client
        self.refused(f, addr(), 429, headers={"X-Forwarded-For": "::ffff:1.2.3.4"})
        self.generate(node, 1)

        self.log.info("Without --behind-proxy the X-Forwarded-For header is ignored")
        f = self.new_faucet("noproxy")
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "1.1.1.1"})[0], 200)
        self.refused(f, addr(), 429, headers={"X-Forwarded-For": "2.2.2.2"})
        self.generate(node, 1)

    def case_window(self):
        node = self.nodes[0]
        self.log.info("The window expires")
        f = self.new_faucet("window", extra=["--window=6"])
        a1 = self.addr()
        assert_equal(f.claim(a1)[0], 200)
        first = time.time()
        status, res = f.claim(a1)
        if time.time() - first < 3:      # on a slow machine the window may be over already
            assert_equal(status, 429)
        paid = 1 + (status == 200)
        # poll until the window is over instead of sleeping a fixed time, and stop at the
        # second payment
        deadline = time.time() + 90
        while paid < 2:
            assert time.time() < deadline, "the window did not expire"
            time.sleep(0.5)
            status = f.claim(a1)[0]
            assert status in (200, 429), status
            paid += status == 200
        assert_equal(self.received(a1), Decimal("0.02"))
        self.generate(node, 1)

    def case_restart(self):
        node = self.nodes[0]
        self.log.info("The state file survives a restart")
        f = self.new_faucet("restart", extra=["--behind-proxy"])
        a1 = self.addr()
        assert_equal(f.claim(a1, {"X-Forwarded-For": "10.2.0.1"})[0], 200)
        f.stop()
        f.saved()
        f = Faucet(self, wallet="faucet", state=f.state, extra=["--behind-proxy"])
        self.faucets.append(f)
        f.wait_ready()
        # Each limit on its own: the address from another client, the client with another address.
        self.refused(f, a1, 429, headers={"X-Forwarded-For": "10.2.0.2"})
        self.refused(f, self.addr(), 429, headers={"X-Forwarded-For": "10.2.0.1"})
        assert_equal(json.loads(f.request("GET", "/status")[2])["claims_24h"], 1)
        self.generate(node, 1)

    def case_state_file(self):
        self.log.info("A corrupt or unreadable state file stops the faucet at start")
        a = self.addr()
        for content in ["{not json", "[]", '{"addresses": 1, "ips": {}}', '{"addresses": {"x": "y"}, "ips": {}}',
                        # times that are not finite, too large or negative, keys of the wrong shape
                        '{"addresses": {"%s": Infinity}, "ips": {}}' % a,
                        '{"addresses": {"%s": NaN}, "ips": {}}' % a,
                        '{"addresses": {"%s": %s}, "ips": {}}' % (a, "9" * 400),
                        '{"addresses": {}, "ips": {"1.2.3.4": -1}}',
                        '{"addresses": {}, "ips": {"1.2.3.4": true}}',
                        '{"addresses": {"not an address!": 1}, "ips": {}}',
                        '{"addresses": {}, "ips": {"not an ip": 1}}']:
            bad = os.path.join(self.options.tmpdir, "corrupt.json")
            with open(bad, "w", encoding="utf8") as fh:
                fh.write(content)
            f = Faucet(self, wallet="faucet", state=bad)
            assert f.exits_with_error(), content
            assert "state" in f.log().lower()
            assert "Traceback" not in f.log()
            with open(bad, encoding="utf8") as fh:
                assert_equal(fh.read(), content)   # not replaced by an empty state

        self.log.info("A second faucet on the same state file refuses to start")
        first = self.new_faucet("shared")
        second = Faucet(self, wallet="faucet", state=first.state)
        assert second.exits_with_error()
        assert "another faucet" in second.log()
        assert_equal(first.request("GET", "/status")[0], 200)

    def case_options(self):
        node = self.nodes[0]
        self.log.info("Bad options stop the faucet at start")
        for extra in (["--amount=0"], ["--amount=-1"], ["--amount=abc"], ["--amount=1e-2"], ["--amount=0.000000001"],
                      ["--window=0"], ["--rpc-timeout=0"], ["--listen=nonsense"], ["--listen=:0"],
                      ["--listen=[127.0.0.1:0"], ["--listen=127.0.0.1:65536"], ["--listen=::1:0"]):
            f = Faucet(self, wallet="faucet", state=os.path.join(self.options.tmpdir, "o.json"), extra=extra)
            assert f.exits_with_error(), extra

        self.log.info("An amount with leading zeros is passed on in its plain form")
        f = self.new_faucet("amount", extra=["--amount=00.0200"])
        a = self.addr()
        assert_equal(f.claim(a)[0], 200)
        assert_equal(self.received(a), Decimal("0.02"))
        self.generate(node, 1)

    def case_drip(self):
        self.log.info("A client that sends a byte every 2 s is cut off after the request deadline")
        f = self.new_faucet("drip")
        drip = socket.create_connection((LOOPBACK, f.port), timeout=90)
        try:
            drip.sendall(b"POST /claim HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
            answered = {}

            def status_meanwhile():
                t = time.time()
                answered["status"] = f.request("GET", "/status")[0]
                answered["seconds"] = time.time() - t

            t = threading.Thread(target=status_meanwhile)
            t.start()
            start = time.time()
            cut = False
            while time.time() - start < 60 and not cut:
                time.sleep(2)
                try:
                    drip.sendall(b" ")
                except OSError:
                    cut = True
            t.join()
            assert_equal(answered["status"], 200)
            # soon after the 10 s deadline cut the slow client, not hours later
            assert answered["seconds"] < 45, answered
            assert cut or drip.recv(10) == b""
        finally:
            drip.close()

    def stub_faucet(self, mode, extra=()):
        stub = os.path.join(self.options.tmpdir, "stub_cli.py")
        with open(stub, "w", encoding="utf8") as fh:
            fh.write(STUB_CLI)
        env = dict(os.environ, REAL_CLI=self.faucet_cli())
        return self.new_faucet(f"stub-{mode}", extra=["--behind-proxy", *extra], env=env,
                               cli=shlex.join([sys.executable, stub, mode]))

    def case_outcomes(self):
        self.log.info("A payment with an unknown outcome is not undone")
        for n, (mode, extra) in enumerate((("hang", ["--rpc-timeout=5"]), ("garbage", []), ("kill", []), ("binary", []),
                                           ("lost", []), ("generic", []))):
            f = self.stub_faucet(mode, extra)
            a1 = self.addr()
            began = time.time()
            self.refused(f, a1, 503, headers={"X-Forwarded-For": f"10.3.{n}.1"})
            took = time.time() - began
            assert "unknown" in f.log(), mode   # logged as an unknown outcome
            assert "Traceback" not in f.log()
            if mode == "hang":
                # --rpc-timeout is enforced: the stub sleeps 60 s, the answer comes long before
                assert "did not finish in 5 s" in f.log()
                assert took < 40, took
            # Each limit on its own: the address from another client, the client with another address.
            self.refused(f, a1, 429, headers={"X-Forwarded-For": f"10.3.{n}.2"})
            self.refused(f, self.addr(), 429, headers={"X-Forwarded-For": f"10.3.{n}.1"})
            assert_equal(sorted(f.saved()["addresses"]), [a1])

        self.log.info("A payment whose answer is lost after the node paid is not paid again")
        f = self.stub_faucet("relay")
        a1 = self.addr()
        status, res = f.claim(a1, {"X-Forwarded-For": "10.3.9.1"})
        assert_equal(status, 503)
        assert_equal(self.received(a1), Decimal("0.01"))
        self.refused(f, a1, 429, headers={"X-Forwarded-For": "10.3.9.2"})
        self.refused(f, self.addr(), 429, headers={"X-Forwarded-For": "10.3.9.1"})
        assert_equal(self.received(a1), Decimal("0.01"))
        self.generate(self.nodes[0], 1)

        self.log.info("A payment the node refused with an error code is undone")
        f = self.stub_faucet("refused")
        a1 = self.addr()
        hdr = {"X-Forwarded-For": "10.3.10.1"}
        self.refused(f, a1, 503, headers=hdr)
        assert_equal(f.saved(), {"addresses": {}, "ips": {}})
        self.refused(f, a1, 503, headers=hdr)      # the same address and client get through again
        assert "unknown" not in f.log()

    def case_address_types(self):
        node = self.nodes[0]
        self.log.info("Every address type the node accepts is paid, P2MR included")
        self.wallet("visitor").createwalletdescriptor("p2mr")
        f = self.new_faucet("types", extra=["--behind-proxy"])
        for n, kind in enumerate(["legacy", "p2sh-segwit", "bech32", "bech32m", "p2mr"]):
            a = self.addr(kind)
            status, res = f.claim(a, {"X-Forwarded-For": f"10.1.0.{n}"})
            assert_equal(status, 200)
            assert self.received(a) == Decimal("0.01"), kind
        assert a.startswith("bcrt1z")
        self.generate(node, 1)

    def case_empty_wallet(self):
        node = self.nodes[0]
        self.log.info("An empty wallet gives 503 and the claim can be made again later")
        f = self.new_faucet("empty", wallet="empty", extra=["--behind-proxy"])
        a1 = self.addr()
        hdr = {"X-Forwarded-For": "7.7.7.7"}
        res = self.refused(f, a1, 503, headers=hdr)
        assert "nsufficient" not in json.dumps(res)   # the node's own text stays in the log
        assert "nsufficient" in f.log() or "funds" in f.log().lower()
        self.wallet(self.default_wallet_name).sendtoaddress(self.wallet("empty").getnewaddress(), 1)
        self.generate(node, 1)
        status, res = f.claim(a1, hdr)
        assert_equal(status, 200)
        assert_equal(self.received(a1), Decimal("0.01"))
        self.generate(node, 1)

        self.log.info("A wallet that is not loaded gives 503")
        f = self.new_faucet("noload", wallet="nosuchwallet")
        self.refused(f, self.addr(), 503)

        self.log.info("A node that cannot be reached gives 503, and no claim is recorded")
        cli = shlex.join(self.nodes[0].binaries.rpc_argv() + ["-regtest", f"-conf={self.faucet_conf}", "-rpcport=1"])
        f = self.new_faucet("nonode", cli=cli)
        assert_equal(f.request("GET", "/status")[0], 503)
        res = self.refused(f, self.addr(), 503)
        assert_equal(res["error"], "the node is not available")
        assert_equal(f.saved(), {"addresses": {}, "ips": {}})

    def case_origin(self):
        self.log.info("Cross-origin access only when --allow-origin is given")
        f = self.new_faucet("noorigin")
        status, hdr, _ = f.request("GET", "/status", headers={"Origin": "https://example.org"})
        assert "Access-Control-Allow-Origin" not in hdr
        f = self.new_faucet("origin", extra=["--allow-origin=https://example.org", "--behind-proxy"])
        status, hdr, _ = f.request("OPTIONS", "/claim", headers={"Origin": "https://example.org"})
        assert_equal(status, 204)
        assert_equal(hdr["Access-Control-Allow-Origin"], "https://example.org")
        assert "POST" in hdr["Access-Control-Allow-Methods"]
        assert "Content-Type" in hdr["Access-Control-Allow-Headers"]
        status, hdr, _ = f.request("GET", "/status")
        assert_equal(hdr["Access-Control-Allow-Origin"], "https://example.org")
        status, res = f.claim(self.addr(), {"X-Forwarded-For": "8.8.8.8"})
        assert_equal(status, 200)
        self.refused(f, self.addr(), 429, headers={"X-Forwarded-For": "8.8.8.8"})
        assert_equal(f.request("POST", "/claim", "{}", {"Content-Type": "application/json"})[1]["Access-Control-Allow-Origin"],
                     "https://example.org")
        for bad_origin in ["*", "https://example.org/path", ""]:
            f = Faucet(self, wallet="faucet", state=os.path.join(self.options.tmpdir, "o.json"),
                       extra=[f"--allow-origin={bad_origin}"])
            assert f.exits_with_error()

    def case_restricted_name(self):
        node = self.nodes[0]
        self.log.info("The faucet's RPC name can call the four methods the faucet uses and nothing else")
        assert_equal(sorted(self.faucet_methods), ["getbalance", "getblockchaininfo", "sendtoaddress", "validateaddress"])

        def cli(*args):
            return subprocess.run(self.faucet_cli_argv() + list(args), capture_output=True, text=True, timeout=60)

        for args in (["-rpcwallet=signer", "listdescriptors", "true"], ["-rpcwallet=faucet", "listdescriptors", "true"],
                     ["stop"], ["unloadwallet", "signer"], ["dumptxoutset", "utxo.dat", "latest"],
                     ["-rpcwallet=signer", "walletprocesspsbt", "cHNidP8BAAoCAAAAAAAAAAAAAAAA"],
                     ["-rpcwallet=faucet", "sendall", '["' + self.addr() + '"]'], ["createwallet", "x"],
                     ["loadwallet", "x"], ["help"]):
            res = cli(*args)
            assert_equal((res.returncode, res.stdout), (1, ""))
            assert "server returned HTTP error 403" in res.stderr, (args, res.stderr)
        # sendtoaddress is allowed by name on every wallet; on the signer wallet it is harmless,
        # because that wallet holds no coins.
        res = cli("-rpcwallet=signer", "sendtoaddress", self.addr(), "0.01")
        assert_equal(res.returncode, 6)
        assert res.stderr.startswith("error code: -6\n"), res.stderr
        signer = self.wallet("signer")
        assert_equal(set(signer.getbalances()["mine"].values()), {0})
        assert_equal(signer.listunspent(0), [])
        # The node still runs with every wallet, and the cookie keeps full access.
        assert_equal(sorted(set(WALLETS) & set(node.listwallets())), sorted(WALLETS))
        assert_equal(len(signer.listdescriptors(True)["descriptors"]), 1)

    def case_log(self):
        self.log.info("Text from a client or from bitcoin-cli reaches the log escaped and cut")
        f = self.stub_faucet("noisy")
        assert_equal(raw_request(f.port, b"GET /\x1b[2Jstatus HTTP/1.1\r\nHost: x\r\n\r\n"), 404)
        self.refused(f, self.addr(), 503, headers={"X-Forwarded-For": "10.4.0.1"})
        log = f.log()
        assert "\x1b" not in log
        assert "\\x1b[2Jstatus" in log and "Insufficient\\x1b[2J funds" in log
        assert not any(line.startswith("FAKE") for line in log.split("\n"))
        assert max(len(line) for line in log.split("\n")) < 1000, max(len(line) for line in log.split("\n"))


if __name__ == '__main__':
    PQSignetFaucetTest(__file__).main()
