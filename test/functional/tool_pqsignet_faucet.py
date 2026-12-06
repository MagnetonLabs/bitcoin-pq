#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the pqsignet faucet (contrib/pqsignet/faucet.py) against a regtest node.

The public faucet runs on pqsignet; the properties tested here do not depend
on the chain. An address of another network is represented by a mainnet bc1
address, which the regtest node rejects as invalid.
"""

import http.client
import json
import os
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
)

MAINNET_BECH32 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
LOOPBACK = "127.0.0.1"


class Faucet:
    """One faucet child process, listening on a free local port."""

    def __init__(self, test, *, wallet, state, extra=(), cli=None):
        self.test = test
        self.stderr_path = state + ".stderr"
        script = os.path.join(test.config["environment"]["SRCDIR"], "contrib", "pqsignet", "faucet.py")
        node = test.nodes[0]
        cli = cli or shlex.join(node.binaries.rpc_argv() + ["-regtest", f"-datadir={node.datadir_path}"])
        self.argv = [
            sys.executable, script,
            f"--rpc-cli={cli}",
            f"--wallet={wallet}",
            "--listen=127.0.0.1:0",
            f"--state={state}",
            *extra,
        ]
        self.stderr = open(self.stderr_path, "wb")
        self.proc = subprocess.Popen(self.argv, stderr=self.stderr, stdout=subprocess.DEVNULL)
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


# A stand-in for bitcoin-cli: validateaddress accepts everything, sendtoaddress
# hangs, is killed by a signal, or prints something that is not a txid (and exits 0).
STUB_CLI = """
import json, os, signal, sys, time
mode = sys.argv[1]
args = [a for a in sys.argv[2:] if not a.startswith("-")]
if args[0] == "validateaddress":
    print(json.dumps({"isvalid": True, "address": args[1]}))
elif mode == "hang":
    time.sleep(60)
elif mode == "kill":
    os.kill(os.getpid(), signal.SIGKILL)
else:
    print("not a txid")
"""


class PQSignetFaucetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_cli()
        self.skip_if_no_wallet()

    def received(self, address):
        self.nodes[0].syncwithvalidationinterfacequeue()
        return self.nodes[0].get_wallet_rpc("visitor").getreceivedbyaddress(address, 0)

    def txcount(self, wallet):
        self.nodes[0].syncwithvalidationinterfacequeue()
        return len(wallet.listtransactions("*", 10000))

    def new_faucet(self, name, *, wallet="faucet", extra=()):
        state = os.path.join(self.options.tmpdir, f"{name}.json")
        f = Faucet(self, wallet=wallet, state=state, extra=extra)
        self.faucets.append(f)
        return f.wait_ready()

    def run_test(self):
        self.faucets = []
        try:
            self.run_cases()
        finally:
            for f in self.faucets:
                f.stop()

    def run_cases(self):
        node = self.nodes[0]
        miner = node.get_wallet_rpc(self.default_wallet_name)
        self.generate(node, 101)
        node.createwallet("faucet")
        node.createwallet("empty")
        node.createwallet("visitor")
        fw = node.get_wallet_rpc("faucet")
        ew = node.get_wallet_rpc("empty")
        vw = node.get_wallet_rpc("visitor")
        miner.sendtoaddress(fw.getnewaddress(), 5)
        self.generate(node, 1)

        def addr():
            return vw.getnewaddress()

        self.log.info("A valid claim pays 0.01 and returns the txid")
        f = self.new_faucet("main")
        a = addr()
        before = self.txcount(fw)
        status, res = f.claim(a)
        assert_equal(status, 200)
        assert_equal(list(res), ["txid"])
        assert_equal(self.received(a), Decimal("0.01"))
        assert_equal(node.getrawmempool(), [res["txid"]])
        assert_equal(self.txcount(fw), before + 1)
        self.generate(node, 1)

        self.log.info("/status reports the chain, blocks, balance and claims")
        status, _, data = f.request("GET", "/status")
        assert_equal(status, 200)
        st = json.loads(data)
        assert_equal(sorted(st), ["balance", "blocks", "chain", "claims_24h"])
        assert_equal(st["chain"], "regtest")
        assert_equal(st["blocks"], node.getblockcount())
        assert_equal(st["claims_24h"], 1)
        assert_greater_than(st["balance"], 4.9)

        def refused(f, address, expected, **kw):
            """The claim is refused with `expected` and nothing is paid."""
            n = self.txcount(fw)
            pool = node.getrawmempool()
            status, res = f.claim(address, **kw)
            assert_equal(status, expected)
            assert "error" in res and "txid" not in res, res
            assert_equal(self.txcount(fw), n)
            assert_equal(node.getrawmempool(), pool)
            return res

        self.log.info("Bad addresses: other network, not an address, option-like, spaces and newlines")
        f = self.new_faucet("bad")
        refused(f, MAINNET_BECH32, 400)
        refused(f, "hello world, this is not an address", 400)
        refused(f, "a" * 30, 400)              # right characters, no address
        res = refused(f, "-regtest00000000000", 400)  # would be an option of bitcoin-cli
        assert_equal(res["error"], "that is not an address")  # stopped before the node saw it
        res = refused(f, "-rpcwallet=empty0000000", 400)
        assert_equal(res["error"], "that is not an address")  # stopped before the node saw it
        res = refused(f, a + " x", 400)
        assert_equal(res["error"], "that is not an address")  # stopped before the node saw it
        res = refused(f, a + "\n", 400)
        assert_equal(res["error"], "that is not an address")  # stopped before the node saw it
        res = refused(f, "bcrt1\nq" + a[5:], 400)
        assert_equal(res["error"], "that is not an address")  # stopped before the node saw it
        refused(f, "short", 400)
        refused(f, "A" * 101, 400)
        refused(f, "", 400)
        # None of these used up a claim: the same visitor can still claim.
        status, res = f.claim(addr())
        assert_equal(status, 200)
        self.generate(node, 1)

        self.log.info("Malformed requests")
        f = self.new_faucet("req")
        n = self.txcount(fw)
        js = {"Content-Type": "application/json"}
        body = json.dumps({"address": addr()})
        # A 1 MB body is refused on its Content-Length alone: the answer comes
        # before any of the body is sent, and the connection is closed.
        for size in (1000000, 4097):
            s = socket.create_connection((LOOPBACK, f.port), timeout=60)
            s.sendall(b"POST /claim HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                      b"Content-Length: " + str(size).encode() + b"\r\n\r\n")
            reply = b""
            while b"\r\n\r\n" not in reply:
                chunk = s.recv(4096)
                assert chunk
                reply += chunk
            assert b" 413 " in reply.split(b"\r\n")[0]
            s.close()
        # no Content-Length at all (a raw request; http.client always adds one)
        s = socket.create_connection((LOOPBACK, f.port), timeout=60)
        s.sendall(b"POST /claim HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n")
        assert b" 411 " in s.recv(4096).split(b"\r\n")[0]
        s.close()
        s = socket.create_connection((LOOPBACK, f.port), timeout=60)
        s.sendall(b"POST /claim HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: abc\r\n\r\n")
        assert b" 400 " in s.recv(4096).split(b"\r\n")[0]
        s.close()
        s = socket.create_connection((LOOPBACK, f.port), timeout=60)
        s.sendall(b"POST /claim HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: -5\r\n\r\n")
        assert b" 400 " in s.recv(4096).split(b"\r\n")[0]
        s.close()
        s = socket.create_connection((LOOPBACK, f.port), timeout=60)
        s.sendall(b"POST /claim HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\n")
        assert b" 413 " in s.recv(4096).split(b"\r\n")[0]
        s.close()
        assert_equal(f.request("GET", "/status")[0], 200)
        assert "Traceback" not in f.log()
        # wrong content type
        status, _, _ = f.request("POST", "/claim", body, {"Content-Type": "text/plain"})
        assert_equal(status, 415)
        status, _, _ = f.request("POST", "/claim", body, {})
        assert_equal(status, 415)
        # not a JSON object with exactly a string address
        for bad in ["not json", "[]", "null", '"x"', "{}", '{"address": 5}', '{"address": null}',
                    '{"address": ["a"]}', json.dumps({"address": addr(), "extra": 1}),
                    json.dumps({"Address": addr()}), '{"address": "' + addr() + '"', "\xff\xfe"]:
            status, _, data = f.request("POST", "/claim", bad.encode("latin-1"), js)
            assert_equal(status, 400)
            assert json.loads(data)["error"]
        # methods and paths
        assert_equal(f.request("GET", "/claim")[0], 405)
        assert_equal(f.request("PUT", "/claim", body, js)[0], 405)
        assert_equal(f.request("POST", "/status", body, js)[0], 405)
        assert_equal(f.request("DELETE", "/status")[0], 405)
        assert_equal(f.request("OPTIONS", "/claim")[0], 405)
        assert_equal(f.request("GET", "/")[0], 404)
        assert_equal(f.request("POST", "/claim/x", body, js)[0], 404)
        status, hdr, data = f.request("GET", "/nothing")
        assert_equal(status, 404)
        assert_equal(hdr["Content-Type"].split(";")[0], "application/json")
        assert_equal(self.txcount(fw), n)
        # a client that sends nothing holds the faucet only until the socket timeout
        idle = socket.create_connection((LOOPBACK, f.port), timeout=90)
        idle.sendall(b"POST /claim HTTP/1.1\r\nContent-Length: 10\r\n")
        start = time.time()
        assert_equal(f.request("GET", "/status")[0], 200)
        assert time.time() - start < 45   # soon after the 10 s deadline, not hours later
        idle.close()
        assert body not in f.log()

        self.log.info("One claim per address and one per client address")
        f = self.new_faucet("limits")
        a1, a2 = addr(), addr()
        status, _ = f.claim(a1)
        assert_equal(status, 200)
        res = refused(f, a1, 429)
        assert 0 < res["retry_after"] <= 86400
        refused(f, a2, 429)                    # same client address, another address
        assert_equal(self.received(a1), Decimal("0.01"))
        assert_equal(self.received(a2), Decimal("0"))
        self.generate(node, 1)

        self.log.info("Upper-case bech32 is the same address")
        f = self.new_faucet("case", extra=["--behind-proxy"])
        a1 = addr()
        assert a1.startswith("bcrt1")
        assert_equal(f.claim(a1, {"X-Forwarded-For": "10.0.0.1"})[0], 200)
        refused(f, a1.upper(), 429, headers={"X-Forwarded-For": "10.0.0.2"})
        self.generate(node, 1)

        self.log.info("Behind a proxy only the right-most X-Forwarded-For entry counts")
        f = self.new_faucet("proxy", extra=["--behind-proxy"])
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "1.2.3.4"})[0], 200)
        refused(f, addr(), 429, headers={"X-Forwarded-For": "1.2.3.4"})
        refused(f, addr(), 429, headers={"X-Forwarded-For": "9.9.9.9, 1.2.3.4"})   # spoofed left entry
        refused(f, addr(), 429, headers={"X-Forwarded-For": "5.5.5.5,6.6.6.6, 1.2.3.4"})
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "1.2.3.4, 5.6.7.8"})[0], 200)
        refused(f, addr(), 400)                                                      # no header
        refused(f, addr(), 400, headers={"X-Forwarded-For": "not an address"})
        refused(f, addr(), 400, headers={"X-Forwarded-For": "1.2.3.4, "})
        refused(f, addr(), 400, headers={"X-Forwarded-For": "1.2.3.4:80"})
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "2001:db8:1:2::1"})[0], 200)
        refused(f, addr(), 429, headers={"X-Forwarded-For": "2001:db8:1:2:ffff::9"})  # same /64
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "2001:db8:1:3::1"})[0], 200)
        # an IPv4 address written as IPv4-mapped IPv6 is the same client
        refused(f, addr(), 429, headers={"X-Forwarded-For": "::ffff:1.2.3.4"})
        self.generate(node, 1)

        self.log.info("Without --behind-proxy the X-Forwarded-For header is ignored")
        f = self.new_faucet("noproxy")
        assert_equal(f.claim(addr(), {"X-Forwarded-For": "1.1.1.1"})[0], 200)
        refused(f, addr(), 429, headers={"X-Forwarded-For": "2.2.2.2"})
        self.generate(node, 1)

        self.log.info("The window expires")
        f = self.new_faucet("window", extra=["--window=6"])
        a1 = addr()
        assert_equal(f.claim(a1)[0], 200)
        first = time.time()
        status, res = f.claim(a1)
        if time.time() - first < 3:      # on a slow machine the window may be over already
            assert_equal(status, 429)
        # poll until the window is over instead of sleeping a fixed time
        deadline = time.time() + 90
        while f.claim(a1)[0] == 429:
            assert time.time() < deadline, "the window did not expire"
            time.sleep(0.5)
        assert_equal(self.received(a1), Decimal("0.02"))
        self.generate(node, 1)

        self.log.info("The state file survives a restart")
        f = self.new_faucet("restart")
        a1, a2 = addr(), addr()
        assert_equal(f.claim(a1)[0], 200)
        state = f.stderr_path[:-len(".stderr")]
        f.stop()
        with open(state) as fh:
            json.load(fh)
        f = Faucet(self, wallet="faucet", state=state)
        self.faucets.append(f)
        f.wait_ready()
        refused(f, a1, 429)
        refused(f, a2, 429)     # same client address
        assert_equal(json.loads(f.request("GET", "/status")[2])["claims_24h"], 1)
        self.generate(node, 1)

        self.log.info("A corrupt or unreadable state file stops the faucet at start")
        for content in ["{not json", "[]", '{"addresses": 1, "ips": {}}', '{"addresses": {"x": "y"}, "ips": {}}']:
            bad = os.path.join(self.options.tmpdir, "corrupt.json")
            with open(bad, "w") as fh:
                fh.write(content)
            f = Faucet(self, wallet="faucet", state=bad)
            assert f.exits_with_error()
            assert "state" in f.log().lower()
            with open(bad) as fh:
                assert_equal(fh.read(), content)   # not replaced by an empty state

        self.log.info("Bad options stop the faucet at start")
        for extra in (["--amount=0"], ["--amount=-1"], ["--amount=abc"], ["--amount=1e-2"], ["--window=0"],
                      ["--rpc-timeout=0"], ["--listen=nonsense"]):
            f = Faucet(self, wallet="faucet", state=os.path.join(self.options.tmpdir, "o.json"), extra=extra)
            assert f.exits_with_error()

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

        self.log.info("A payment with an unknown outcome is not undone")
        stub = os.path.join(self.options.tmpdir, "stub_cli.py")
        with open(stub, "w") as fh:
            fh.write(STUB_CLI)
        for mode, extra in (("hang", ["--rpc-timeout=5"]), ("garbage", []), ("kill", [])):
            cli = shlex.join([sys.executable, stub, mode])
            state = os.path.join(self.options.tmpdir, f"stub-{mode}.json")
            f = Faucet(self, wallet="faucet", state=state, extra=extra, cli=cli)
            self.faucets.append(f)
            f.wait_ready()
            a1, a2 = addr(), addr()
            began = time.time()
            res = refused(f, a1, 503)
            took = time.time() - began
            assert "unknown" in f.log()   # logged as an unknown outcome
            if mode == "hang":
                # --rpc-timeout is enforced: the stub sleeps 60 s, the answer comes long before
                assert "did not finish in 5 s" in f.log()
                assert took < 40, took
            res = refused(f, a1, 429)                      # same address: no second attempt
            res = refused(f, a2, 429)                      # same client address
            assert_equal(sorted(json.load(open(state))["addresses"]), [a1])

        self.log.info("Every address type the node accepts is paid")
        f = self.new_faucet("types", extra=["--behind-proxy"])
        for n, kind in enumerate(["legacy", "p2sh-segwit", "bech32", "bech32m"]):
            a = vw.getnewaddress("", kind)
            status, res = f.claim(a, {"X-Forwarded-For": f"10.1.0.{n}"})
            assert_equal(status, 200)
            assert self.received(a) == Decimal("0.01"), kind
        self.generate(node, 1)

        self.log.info("An empty wallet gives 503 and the claim can be made again later")
        f = self.new_faucet("empty", wallet="empty", extra=["--behind-proxy"])
        a1 = addr()
        hdr = {"X-Forwarded-For": "7.7.7.7"}
        res = refused(f, a1, 503, headers=hdr)
        assert "nsufficient" not in json.dumps(res)   # the node's own text stays in the log
        assert "nsufficient" in f.log() or "funds" in f.log().lower()
        miner.sendtoaddress(ew.getnewaddress(), 1)
        self.generate(node, 1)
        status, res = f.claim(a1, hdr)
        assert_equal(status, 200)
        assert_equal(self.received(a1), Decimal("0.01"))
        self.generate(node, 1)

        self.log.info("A wallet that is not loaded gives 503")
        f = self.new_faucet("noload", wallet="nosuchwallet")
        refused(f, addr(), 503)

        self.log.info("Cross-origin access only when --allow-origin is given")
        f = self.new_faucet("noorigin")
        status, hdr, _ = f.request("GET", "/status", headers={"Origin": "https://example.org"})
        assert "Access-Control-Allow-Origin" not in hdr
        f = self.new_faucet("origin", extra=["--allow-origin=https://example.org", "--behind-proxy"])
        status, hdr, _ = f.request("OPTIONS", "/claim", headers={"Origin": "https://example.org"})
        assert status in (200, 204)
        assert_equal(hdr["Access-Control-Allow-Origin"], "https://example.org")
        assert "POST" in hdr["Access-Control-Allow-Methods"]
        assert "Content-Type" in hdr["Access-Control-Allow-Headers"]
        status, hdr, _ = f.request("GET", "/status")
        assert_equal(hdr["Access-Control-Allow-Origin"], "https://example.org")
        status, res = f.claim(addr(), {"X-Forwarded-For": "8.8.8.8"})
        assert_equal(status, 200)
        refused(f, addr(), 429, headers={"X-Forwarded-For": "8.8.8.8"})
        assert_equal(f.request("POST", "/claim", "{}", {"Content-Type": "application/json"})[1]["Access-Control-Allow-Origin"],
                     "https://example.org")
        for bad_origin in ["*", "https://example.org/path", ""]:
            f = Faucet(self, wallet="faucet", state=os.path.join(self.options.tmpdir, "o.json"),
                       extra=[f"--allow-origin={bad_origin}"])
            assert f.exits_with_error()


if __name__ == '__main__':
    PQSignetFaucetTest(__file__).main()
