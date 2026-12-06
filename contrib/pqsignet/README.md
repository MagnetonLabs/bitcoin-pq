# pqsignet

`pqsignet` is a public test network for this fork: a signet-style chain (blocks
are valid only when signed by the network's keys, BIP 325) on which the `pq`
rules are active from block 1. The rules are in [doc/pq/spec.md](../../doc/pq/spec.md).

**The network is not online yet.** The steps below describe how it is to be
used once it is; until then they work only against a network of your own (see
the end of part 2). Test coins have no value.

| | |
|---|---|
| Chosen with | `-chain=pqsignet` (no other flag) |
| Data folder | `pqsignet/` inside the data directory |
| P2P / RPC port | 39333 / 39332 |
| Address prefix | `tb` |
| Blocks | about every 10 minutes |
| Seed name | `seed.pqsignet.magneton.io` |
| Faucet | `https://faucet.pqsignet.magneton.io` (when the network is online) |

## Part 1: join the network

1. Build this fork (see `doc/build-*.md`) and start the node:

   ```sh
   build/bin/bitcoind -chain=pqsignet -fallbackfee=0.0001 -daemon
   ```

   A new chain has too few transactions for the wallet to estimate a fee, and
   without `-fallbackfee` the wallet refuses to send ("Fee estimation failed.
   Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.").
   If the node has no peer after a few minutes, start it again with
   `-addnode=<host>:39333` added, where `<host>` is the network's server, for
   example `seed.pqsignet.magneton.io`.

2. Wait until the node has the chain: `initialblockdownload` is `false`, the
   node has at least one connection, and `blocks` is the height that the
   faucet's `/status` reports.

   ```sh
   build/bin/bitcoin-cli -chain=pqsignet getblockchaininfo
   build/bin/bitcoin-cli -chain=pqsignet getconnectioncount
   curl -sS https://faucet.pqsignet.magneton.io/status
   ```

3. Make a wallet and an address of an old type (the default, bech32):

   ```sh
   build/bin/bitcoin-cli -chain=pqsignet createwallet mywallet
   build/bin/bitcoin-cli -chain=pqsignet -rpcwallet=mywallet getnewaddress
   ```

4. Ask the faucet for coins. It pays 0.01 BTC per claim, once per address and
   once per client address in 24 hours:

   ```sh
   curl -sS -X POST -H 'Content-Type: application/json' \
        -d '{"address": "<your address>"}' \
        https://faucet.pqsignet.magneton.io/claim
   ```

   The faucet's own answers are JSON: `{"txid": "..."}`, or `{"error": "..."}`
   with a 4xx or 503 status. `GET /status` shows the chain, the height, the
   faucet's balance and the claims of the last 24 hours.

5. Wait for one confirmation (a block comes about every 10 minutes, sometimes
   later), then add P2MR addresses to the wallet and move the coins to them:

   ```sh
   build/bin/bitcoin-cli -chain=pqsignet -rpcwallet=mywallet createwalletdescriptor "p2mr"
   build/bin/bitcoin-cli -chain=pqsignet -rpcwallet=mywallet migratetop2mr '{"dry_run": true}'
   build/bin/bitcoin-cli -chain=pqsignet -rpcwallet=mywallet migratetop2mr '{"dry_run": false}'
   ```

   The first call only shows what would be sent (a dry run is the default);
   the second sends the transactions.

The holders of the block-signing keys can make blocks and can reorganise the
chain. Nothing on this network is permanent.

## Part 2: run a server

One Linux server with systemd runs the node, the block signer and the faucet
(planned for 2 cores, 4 GB of memory and 40 GB of disk; not measured). Run the
steps as root. They use `runuser -u <user> --`, which works as root on any
Linux; `sudo -u <user>` does the same where `sudo` is installed.

The faucet is the part that reads requests from the internet, so it is kept
away from the block-signing key: it runs as a user of its own that cannot
enter the node's data folder, reaches the node under an RPC name that may call
only the four methods it uses, and pays from a wallet that holds no signing
key. **These steps and the three systemd units have not been run on a server
yet.** The tests run the faucet through such an RPC name and `miner.sh` with
the two wallets below, on a single machine without systemd; the users, folder
modes and hardening options of the units are not tested.

1. Make the two users and install the programs and scripts:

   ```sh
   useradd --system --home-dir /var/lib/bitcoin-pq --shell /usr/sbin/nologin bitcoin-pq
   useradd --system --home-dir /var/lib/bitcoin-pq-faucet --shell /usr/sbin/nologin bitcoin-pq-faucet
   cmake --install build --prefix /opt/bitcoin-pq
   mkdir -p /opt/bitcoin-pq/contrib
   cp -r contrib/signet contrib/pqsignet /opt/bitcoin-pq/contrib/
   mkdir -p /opt/bitcoin-pq/test/functional
   cp -r test/functional/test_framework /opt/bitcoin-pq/test/functional/
   ```

   The signet miner imports `test_framework` from `../../test/functional`
   relative to itself, which is why the last two lines are needed.
   `bitcoin-util` is built only when the tests are (`BUILD_UTIL` follows
   `BUILD_TESTS`), so do not switch the tests off for this build.
   The service files expect `bitcoind`, `bitcoin-cli` and `bitcoin-util` in
   `/opt/bitcoin-pq/bin`, the scripts under `/opt/bitcoin-pq/contrib`, the
   node's data in `/var/lib/bitcoin-pq` and `python3` in `/usr/bin`.

2. Make the faucet's RPC name. `share/rpcauth/rpcauth.py` makes a random
   password and the `rpcauth` line for it; the line goes into the node's
   configuration file, the password into a file that only root and the
   faucet's user can read. Neither is printed:

   ```sh
   install -d -m 0700 -o bitcoin-pq -g bitcoin-pq /var/lib/bitcoin-pq
   install -d -m 0755 /etc/bitcoin-pq
   python3 share/rpcauth/rpcauth.py --json faucet | (umask 077; python3 -c '
   import json, sys
   a = json.load(sys.stdin)
   open("/var/lib/bitcoin-pq/bitcoin.conf", "a").write("rpcauth=" + a["rpcauth"] + "\n")
   open("/etc/bitcoin-pq/faucet-cli.conf", "w").write("rpcuser=faucet\nrpcpassword=" + a["password"] + "\n")
   ')
   chown bitcoin-pq:bitcoin-pq /var/lib/bitcoin-pq/bitcoin.conf
   chown root:bitcoin-pq-faucet /etc/bitcoin-pq/faucet-cli.conf
   chmod 0640 /etc/bitcoin-pq/faucet-cli.conf
   ```

   `bitcoind.service` lets the name `faucet` call `getblockchaininfo`,
   `getbalance`, `validateaddress` and `sendtoaddress` only
   (`-rpcwhitelist`), and leaves the cookie, which the operator and the block
   signer use, with full access (`-rpcwhitelistdefault=0`).

3. Install the three units and start the node:

   ```sh
   cp contrib/pqsignet/bitcoind.service /etc/systemd/system/bitcoind-pq.service
   cp contrib/pqsignet/miner.service    /etc/systemd/system/miner-pq.service
   cp contrib/pqsignet/faucet.service   /etc/systemd/system/faucet-pq.service
   systemctl daemon-reload
   systemctl enable --now bitcoind-pq
   ```

   The node unit names the two wallets of the next step (`-wallet=signer
   -wallet=faucet`), so this first start only warns that they do not exist,
   and every later start loads them.

4. Make the two wallets: `signer`, a blank wallet that holds only the
   block-signing key and never any coins, and `faucet`, an ordinary wallet
   that gets the block rewards and pays the claims.

   ```sh
   cli="runuser -u bitcoin-pq -- /opt/bitcoin-pq/bin/bitcoin-cli -chain=pqsignet -datadir=/var/lib/bitcoin-pq"
   $cli -named createwallet wallet_name=signer blank=true
   $cli -named createwallet wallet_name=faucet
   ```

   The challenge of the network is `OP_1 <server key> <spare key> OP_2
   OP_CHECKMULTISIG`, so the descriptor to import has the same keys in the
   same order: the private key of the server (WIF) first, the public key of
   the spare (hex) second. Type it at the prompt of `-stdin`, never as an
   argument and never fed with `echo` or `printf`: an argument is kept in the
   shell history, in the log of `runuser` or `sudo`, and in the process list
   while the command runs. First get its checksum: run

   ```sh
   $cli -stdin getdescriptorinfo
   ```

   type `multi(1,<server key WIF>,<spare key hex>)` on one line, press Enter
   and then Ctrl-D, and note the `checksum` field of the answer. Then import:
   run

   ```sh
   $cli -rpcwallet=signer -stdin importdescriptors
   ```

   type `[{"desc": "multi(1,<server key WIF>,<spare key hex>)#<checksum>", "timestamp": "now"}]`
   on one line, press Enter and then Ctrl-D. The answer has `"success": true`.
   Keep a copy of the server's private key offline.

5. Start the block signer and the faucet:

   ```sh
   systemctl enable --now miner-pq faucet-pq
   ```

   `miner.sh` takes one new address from the wallet `faucet` and runs
   `contrib/signet/miner --chain=pqsignet generate --min-nbits --ongoing
   --address=<that address>`, signing every block with the wallet `signer`.
   On a chain at height 0 the first start makes about 100 blocks at once,
   dated up to 1,000 minutes back. A new wallet does not look at blocks dated
   more than 4 hours before it was made, so once they are there (a few
   seconds), let the faucet's wallet find them:

   ```sh
   $cli -rpcwallet=faucet rescanblockchain
   ```

   A block reward can be spent 100 blocks later, so after this the faucet can
   pay at once. Every start of `miner.sh` makes one block at once, so each
   restart of `miner-pq` (a restart of the node restarts it too) moves the
   block times ahead of the 10-minute schedule.

6. Point the names at the server. `faucet.pqsignet.magneton.io` needs an
   address record. For the seed, set up both `seed.pqsignet.magneton.io` and
   `x9.seed.pqsignet.magneton.io` (or `*.seed.pqsignet.magneton.io`): a node
   asks for `x9.seed...` first, and with only the bare name it first makes a
   short connection that only fetches addresses, so its first real connection
   can take minutes.

7. Put a reverse proxy in front of the faucet at port 8080 of this machine. It
   must set `X-Forwarded-For` to the address of the client (the faucet reads
   the last entry only), should terminate TLS, and must buffer the complete
   request before it passes it on, with timeouts for the request header and
   body. (The faucet also drops any request that takes more than 10 seconds
   to arrive, but it serves one request at a time.) Nobody but the proxy may
   reach port 8080: whoever reaches it directly can hold the faucet with idle
   connections and choose the `X-Forwarded-For` value. Keep it on 127.0.0.1,
   closed in the firewall, and give nobody else an account on this machine.
   Open port 39333 of the firewall for P2P (the unit listens on IPv4 only);
   keep 39332 (RPC) closed to the outside.

8. Check it: `curl -s http://127.0.0.1:8080/status`.

### A network of your own

A private network needs no server like the above: start every node with
`-chain=pqsignet -signetchallenge=<your script, in hex>` and, for nodes that
should find each other, `-signetseednode=<host:port>` or `-addnode`. The
network then has its own signers and the `pq` rules are active on it as well.
Mine with `contrib/signet/miner` (see `contrib/signet/README.md`) and a key of
your own.
