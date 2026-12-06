#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A small coin faucet for pqsignet (or any other test network).

It talks to the node only by running the --rpc-cli command, never through a
shell. POST /claim {"address": "..."} pays --amount from --wallet to the
address, once per address and once per client address in --window seconds.
GET /status reports the chain, the block height, the balance and the claims
inside the window.

The server handles one request at a time, so it is meant to sit behind a
reverse proxy (see --behind-proxy). Test coins have no value. It needs a POSIX
system (it uses SIGALRM and fcntl).
"""

import argparse
import decimal
import http.server
import ipaddress
import json
import math
import os
import re
import shlex
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import time

try:
    import fcntl
except ImportError:  # not a POSIX system; main() says so
    fcntl = None

ADDRESS_RE = re.compile(r"^[A-Za-z0-9]{14,100}$")
AMOUNT_RE = re.compile(r"^[0-9]+(\.[0-9]{1,8})?$")
TXID_RE = re.compile(r"^[0-9a-f]{64}$")
# What bitcoin-cli prints first when the node answered with an RPC error (src/bitcoin-cli.cpp, ParseError).
RPC_ERROR_RE = re.compile(r"^error code: (-?[0-9]{1,9})$")
RPC_MISC_ERROR = -1  # a generic exception in the node: it may have acted before it was raised
LISTEN_RE = re.compile(r"^(?:\[([0-9A-Fa-f:.]+)\]|([0-9.]+)):([0-9]{1,5})$")
MAX_TIME = 2**32  # timestamps in the state file are seconds since 1970, below this
MAX_BODY = 4096
SOCKET_TIMEOUT = 10
RPC_TIMEOUT = 60
REQUEST_DEADLINE = 10  # seconds for the whole request, headers and body
MAX_LOG_LINE = 200


def printable(text, limit=MAX_LOG_LINE):
    """Text for the log: control characters and backslashes escaped, at most `limit` characters."""
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\\]", lambda m: "\\x%02x" % ord(m.group()), text)
    return text if len(text) <= limit else text[:limit] + "..."


class RpcError(Exception):
    """The call gave no result. Whether the node acted is not known."""


class RpcRefused(RpcError):
    """The node answered with an RPC error: it did not act."""


class State:
    """Claims inside the window, kept in a JSON file that is replaced atomically.

    {"addresses": {<address>: <unix time>}, "ips": {<client key>: <unix time>}}
    """

    def __init__(self, path, window):
        self.path = path
        self.window = window
        self.addresses = {}
        self.ips = {}
        self._lock()
        if os.path.exists(path):
            self._load()
        else:
            self.save()  # fail now, not at the first claim, if the path is unusable

    def _lock(self):
        """Hold a lock on <state>.lock for the life of the process: one faucet per state file."""
        lock_path = self.path + ".lock"
        try:
            self.lock_file = open(lock_path, "a")
            fcntl.flock(self.lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit(f"another faucet uses the state file {self.path} (it holds {lock_path})")
        except OSError as e:
            raise SystemExit(f"cannot lock the state file {self.path} with {lock_path}: {e}")

    @staticmethod
    def _valid_time(v):
        return (isinstance(v, (int, float)) and not isinstance(v, bool)
                and (isinstance(v, int) or math.isfinite(v)) and 0 <= v < MAX_TIME)

    @staticmethod
    def _valid_client(k):
        try:
            if "/" in k:
                ipaddress.ip_network(k)
            else:
                ipaddress.ip_address(k)
            return True
        except ValueError:
            return False

    def _load(self):
        try:
            with open(self.path, encoding="utf8") as f:
                data = json.load(f)
        except (OSError, ValueError, RecursionError) as e:
            raise SystemExit(f"cannot read the state file {self.path}: {e}")
        ok = (isinstance(data, dict) and set(data) == {"addresses", "ips"}
              and isinstance(data["addresses"], dict) and isinstance(data["ips"], dict)
              and all(ADDRESS_RE.fullmatch(k) and self._valid_time(v) for k, v in data["addresses"].items())
              and all(self._valid_client(k) and self._valid_time(v) for k, v in data["ips"].items()))
        if not ok:
            raise SystemExit(f"the state file {self.path} is not a faucet state file (keys of the wrong shape, "
                             f"or times that are not finite numbers from 0 to {MAX_TIME})")
        self.addresses = dict(data["addresses"])
        self.ips = dict(data["ips"])

    def _prune(self, now):
        self.addresses = {k: v for k, v in self.addresses.items() if now - v < self.window}
        self.ips = {k: v for k, v in self.ips.items() if now - v < self.window}

    def save(self, now=None):
        self._prune(time.time() if now is None else now)
        directory = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".faucet-state-")
        try:
            with os.fdopen(fd, "w", encoding="utf8") as f:
                json.dump({"addresses": self.addresses, "ips": self.ips}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        # The new name is on disk only once the folder is: a claim must be durable before it is paid.
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def retry_after(self, address, ip_key, now):
        """Seconds until a claim is allowed again, or 0 if it is allowed now."""
        wait = 0
        for table, key in ((self.addresses, address), (self.ips, ip_key)):
            if key in table and now - table[key] < self.window:
                wait = max(wait, math.ceil(table[key] + self.window - now))
        return max(wait, 1) if wait else 0

    def claims_in_window(self, now):
        return sum(1 for v in self.addresses.values() if now - v < self.window)


class Node:
    """The node, reached by running the bitcoin-cli command with an argument list."""

    def __init__(self, cli, wallet, timeout=RPC_TIMEOUT):
        self.cli = shlex.split(cli)
        self.wallet = wallet
        self.timeout = timeout
        if not self.cli:
            raise SystemExit("--rpc-cli is empty")

    def call(self, *args, wallet=False):
        """The output of the call, or RpcRefused if the node answered with an RPC error, or RpcError."""
        argv = list(self.cli)
        if wallet:
            argv.append(f"-rpcwallet={self.wallet}")
        argv.extend(str(a) for a in args)
        try:
            res = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            raise RpcError(f"{args[0]} did not finish in {self.timeout} s")
        except (OSError, subprocess.SubprocessError) as e:
            raise RpcError(f"cannot run the rpc command: {e}")
        stderr = res.stderr.decode("utf8", "replace").strip()
        if res.returncode < 0:
            # Killed by a signal (for example by the out-of-memory killer): it did not
            # exit by itself, and the node may already have acted.
            raise RpcError(f"{args[0]} was killed by signal {-res.returncode}")
        if res.returncode != 0:
            # bitcoin-cli prints "error code: <code>" and exits with the code's absolute value
            # only when the node itself answered with an error. Everything else (no connection,
            # an answer that was lost or could not be read, -1 for a generic exception) leaves
            # open whether the node acted.
            m = RPC_ERROR_RE.match(stderr.split("\n", 1)[0])
            if m and int(m.group(1)) != RPC_MISC_ERROR and abs(int(m.group(1))) % 256 == res.returncode:
                raise RpcRefused(f"{args[0]} refused ({res.returncode}): {stderr}")
            raise RpcError(f"{args[0]} failed ({res.returncode}): {stderr or res.stdout.decode('utf8', 'replace')}")
        try:
            return res.stdout.decode("utf8").strip()
        except UnicodeDecodeError:
            raise RpcError(f"{args[0]} printed something that is not text: {res.stdout[:100]!r}")

    def json_call(self, *args, wallet=False):
        try:
            return json.loads(self.call(*args, wallet=wallet), parse_float=decimal.Decimal)
        except ValueError as e:
            raise RpcError(f"{args[0]} returned something that is not JSON: {e}")


def client_key(ip):
    """The rate limit key of a client: its address, or its /64 for IPv6."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        else:
            return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "pqsignet-faucet"
    sys_version = ""
    timeout = SOCKET_TIMEOUT

    def log_message(self, format, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), printable(format % args)))
        sys.stderr.flush()

    def handle_one_request(self):
        # One deadline for the whole request, so that a client that sends a
        # byte at a time cannot hold the (single-threaded) server. It is
        # cancelled once the request has been read: a payment is never cut off.
        signal.signal(signal.SIGALRM, self._deadline_passed)
        signal.setitimer(signal.ITIMER_REAL, REQUEST_DEADLINE)
        try:
            super().handle_one_request()
        finally:
            self._disarm()

    @staticmethod
    def _deadline_passed(signum, frame):
        raise TimeoutError("the request took too long")

    @staticmethod
    def _disarm():
        signal.setitimer(signal.ITIMER_REAL, 0)

    # -- answers ---------------------------------------------------------
    def _send(self, status, obj, extra=None, close=False):
        self._disarm()
        body = json.dumps(obj, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if self.server.allow_origin:
            self.send_header("Access-Control-Allow-Origin", self.server.allow_origin)
            self.send_header("Vary", "Origin")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _error(self, status, message, **more):
        # The request body may be unread, so every error closes the connection.
        self._send(status, {"error": message, **more}, close=True)

    # -- routing ---------------------------------------------------------
    def do_GET(self):
        if self.path == "/status":
            self._status()
        elif self.path == "/claim":
            self._wrong_method("POST")
        else:
            self._error(404, "not found")

    def do_POST(self):
        if self.path == "/claim":
            self._claim()
        elif self.path == "/status":
            self._wrong_method("GET")
        else:
            self._error(404, "not found")

    def do_OPTIONS(self):
        if self.path == "/claim" and self.server.allow_origin:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", self.server.allow_origin)
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Max-Age", "600")
            self.send_header("Vary", "Origin")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path in ("/claim", "/status"):
            self._wrong_method("GET" if self.path == "/status" else "POST")
        else:
            self._error(404, "not found")

    def _wrong_method(self, allowed):
        self._send(405, {"error": "method not allowed"}, extra={"Allow": allowed}, close=True)

    def _other_method(self):
        if self.path in ("/claim", "/status"):
            self._wrong_method("POST" if self.path == "/claim" else "GET")
        else:
            self._error(404, "not found")

    do_PUT = do_DELETE = do_PATCH = do_HEAD = _other_method

    # -- /status ---------------------------------------------------------
    def _status(self):
        self._disarm()
        node = self.server.node
        try:
            info = node.json_call("getblockchaininfo")
            balance = node.json_call("getbalance", wallet=True)
        except RpcError as e:
            sys.stderr.write(f"status: {printable(str(e))}\n")
            return self._error(503, "the node is not available")
        now = time.time()
        self._send(200, {"chain": info["chain"], "blocks": info["blocks"], "balance": float(balance),
                         "claims_24h": self.server.state.claims_in_window(now)})

    # -- /claim ----------------------------------------------------------
    def _client(self):
        """The client's rate limit key, or None if it cannot be told."""
        if self.server.behind_proxy:
            header = self.headers.get_all("X-Forwarded-For")
            if not header:
                return None
            # The proxy appends the address it saw; everything left of it is the client's own claim.
            entry = header[-1].split(",")[-1].strip()
        else:
            entry = self.client_address[0]
        try:
            return client_key(ipaddress.ip_address(entry))
        except ValueError:
            return None

    def _claim(self):
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return self._error(415, "send Content-Type: application/json")
        length = self.headers.get("Content-Length")
        if length is None:
            return self._error(411, "Content-Length is required")
        if not length.isascii() or not length.isdigit():
            return self._error(400, "bad Content-Length")
        # Decided by the value: leading zeros do not count, and a string of many digits is not converted.
        digits = length.lstrip("0") or "0"
        if len(digits) > len(str(MAX_BODY)) or int(digits) > MAX_BODY:
            return self._error(413, f"the request is larger than {MAX_BODY} bytes")
        length = int(digits)
        raw = self.rfile.read(length)
        if len(raw) != length:
            return self._error(400, "the request body is incomplete")
        self._disarm()
        try:
            data = json.loads(raw.decode("utf8"))
        except (ValueError, RecursionError):
            return self._error(400, 'the body must be JSON like {"address": "..."}')
        if not isinstance(data, dict) or set(data) != {"address"} or not isinstance(data["address"], str):
            return self._error(400, 'the body must be JSON like {"address": "..."}')
        requested = data["address"]
        # What is passed to the node as an argument must not be able to be an option.
        if not ADDRESS_RE.fullmatch(requested):
            return self._error(400, "that is not an address")
        ip_key = self._client()
        if ip_key is None:
            return self._error(400, "cannot tell the client address")
        sys.stderr.write(f"claim from {ip_key}\n")

        node, state = self.server.node, self.server.state
        try:
            check = node.json_call("validateaddress", requested)
        except RpcError as e:
            sys.stderr.write(f"claim: {printable(str(e))}\n")
            return self._error(503, "the node is not available")
        if not isinstance(check, dict) or check.get("isvalid") is not True or not isinstance(check.get("address"), str):
            return self._error(400, "that is not an address of this network")
        address = check["address"]
        if not ADDRESS_RE.fullmatch(address):
            return self._error(400, "that is not an address of this network")

        now = time.time()
        wait = state.retry_after(address, ip_key, now)
        if wait:
            return self._error(429, "one claim per address and per client in the window", retry_after=wait)

        # Record the claim before paying: a crash in between costs a visitor a claim, never pays twice.
        old = (state.addresses.get(address), state.ips.get(ip_key))
        state.addresses[address] = now
        state.ips[ip_key] = now
        try:
            state.save(now)
        except OSError as e:
            self._undo(address, ip_key, old)
            sys.stderr.write(f"claim: cannot write the state file: {e}\n")
            return self._error(503, "the faucet cannot record claims right now")
        try:
            txid = node.call("sendtoaddress", address, self.server.amount, wallet=True)
            if not TXID_RE.fullmatch(txid):
                raise RpcError(f"sendtoaddress returned {txid[:100]!r}")
        except RpcRefused as e:
            # The node answered with an error, so it sent nothing: the claim is undone.
            sys.stderr.write(f"claim: {printable(str(e))}\n")
            self._undo(address, ip_key, old)
            try:
                state.save()
            except OSError as e2:
                sys.stderr.write(f"claim: cannot write the state file: {e2}\n")
            return self._error(503, "the faucet cannot pay right now, try again later")
        except RpcError as e:
            # The coins may have been sent: keep the claim, so that nobody is paid twice.
            sys.stderr.write(f"claim: outcome unknown, the claim is kept: {printable(str(e))}\n")
            return self._error(503, "the faucet cannot pay right now, try again later")
        self._send(200, {"txid": txid})

    def _undo(self, address, ip_key, old):
        for table, key, value in ((self.server.state.addresses, address, old[0]),
                                  (self.server.state.ips, ip_key, old[1])):
            if value is None:
                table.pop(key, None)
            else:
                table[key] = value


class FaucetServer(http.server.HTTPServer):
    def server_bind(self):
        # HTTPServer.server_bind() asks the resolver for the host name, which can stall.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def __init__(self, listen, **kwargs):
        m = LISTEN_RE.fullmatch(listen)
        if not m or int(m.group(3)) > 65535:
            raise SystemExit(f"--listen must look like 127.0.0.1:8080 or [::1]:8080, not {listen!r}")
        host, port = m.group(1) or m.group(2), m.group(3)
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            raise SystemExit(f"--listen needs an IP address, not {host!r}")
        if (ip.version == 6) != bool(m.group(1)):
            raise SystemExit(f"--listen must write an IPv6 address in brackets and an IPv4 address without, not {listen!r}")
        self.address_family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        for k, v in kwargs.items():
            setattr(self, k, v)
        super().__init__((host, int(port)), Handler)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--rpc-cli", required=True, help="the bitcoin-cli command, with the options that select the node")
    p.add_argument("--wallet", required=True, help="name of the wallet that pays")
    p.add_argument("--listen", default="127.0.0.1:8080", help="address:port to listen on (default 127.0.0.1:8080)")
    p.add_argument("--amount", default="0.01", help="BTC per claim (default 0.01)")
    p.add_argument("--state", required=True, help="file that records the claims")
    p.add_argument("--window", type=int, default=86400, help="seconds before an address or client may claim again")
    p.add_argument("--behind-proxy", action="store_true",
                   help="take the client address from the right-most X-Forwarded-For entry")
    p.add_argument("--rpc-timeout", type=int, default=RPC_TIMEOUT, help=argparse.SUPPRESS)
    p.add_argument("--allow-origin", default=None, help="one exact origin that may use the faucet from a web page")
    args = p.parse_args()

    if fcntl is None or not hasattr(signal, "setitimer"):
        raise SystemExit("faucet.py needs a POSIX system: it uses SIGALRM and fcntl")
    if not AMOUNT_RE.fullmatch(args.amount) or decimal.Decimal(args.amount) <= 0:
        p.error("--amount must be a positive number written as digits, with at most 8 decimals")
    # Passed on in its plain form: bitcoin-cli reads the amount as a JSON number, which has no leading zeros.
    args.amount = format(decimal.Decimal(args.amount), "f")
    if args.window <= 0 or args.rpc_timeout <= 0:
        p.error("--window and --rpc-timeout must be positive numbers of seconds")
    if args.allow_origin is not None and not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?", args.allow_origin):
        p.error("--allow-origin must be one origin like https://example.org, no wildcard and no path")
    if not args.wallet or args.wallet.startswith("-"):
        p.error("--wallet must be a wallet name")

    state = State(args.state, args.window)
    server = FaucetServer(args.listen, node=Node(args.rpc_cli, args.wallet, args.rpc_timeout), state=state,
                          amount=args.amount, behind_proxy=args.behind_proxy,
                          allow_origin=args.allow_origin)
    host, port = server.server_address[:2]
    sys.stderr.write(f"faucet listening on {host}:{port}\n")
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
