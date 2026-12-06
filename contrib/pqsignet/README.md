# pqsignet

`pqsignet` is a public test network for this fork: a signet-style chain (blocks
are valid only when signed by the network's keys, BIP 325) on which the `pq`
rules are active from block 1. The rules are in [doc/pq/spec.md](../../doc/pq/spec.md).

**The network is not online yet.** The steps below describe how it will be
used once it is; until then they work only against a network of your own (see
the end of part 2). Test coins have no value.

| | |
|---|---|
| Chosen with | `-chain=pqsignet` (no other flag) |
| Data folder | `pqsignet/` inside the data directory |
| P2P / RPC port | 39333 / 39332 |
| Address prefix | `tb` |
| Blocks | every 10 minutes |
| Seed name | `seed.pqsignet.magneton.io` |
| Faucet | `https://faucet.pqsignet.magneton.io` (when the network is online) |

## Part 1: join the network

1. Build this fork (see `doc/build-*.md`) and start the node:

   ```sh
   build/bin/bitcoind -chain=pqsignet -daemon
   ```

2. Wait until it has the chain: `blocks` equals `headers`.

   ```sh
   build/bin/bitcoin-cli -chain=pqsignet getblockchaininfo
   ```

3. Make a wallet and an address of an old type (the default, bech32):

   ```sh
   build/bin/bitcoin-cli -chain=pqsignet createwallet mywallet
   build/bin/bitcoin-cli -chain=pqsignet -rpcwallet=mywallet getnewaddress
   ```

4. Ask the faucet for coins. It pays 0.01 per claim, once per address and once
   per client address in 24 hours:

   ```sh
   curl -sS -X POST -H 'Content-Type: application/json' \
        -d '{"address": "<your address>"}' \
        https://faucet.pqsignet.magneton.io/claim
   ```

   The answer is `{"txid": "..."}`, or `{"error": "..."}` with a 4xx or 503
   status. `GET /status` shows the chain, the faucet's balance and the claims
   of the last 24 hours.

5. Wait for one confirmation (up to 10 minutes), then add P2MR addresses to the
   wallet and move the coins to them:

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
(planned for 2 cores, 4 GB of memory and 40 GB of disk; not measured). Run the steps as root
unless a step says otherwise.

1. Make the user and install the programs and scripts:

   ```sh
   useradd --system --home-dir /var/lib/bitcoin-pq --shell /usr/sbin/nologin bitcoin-pq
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
   `/opt/bitcoin-pq/bin`, the scripts under `/opt/bitcoin-pq/contrib`, and the
   data in `/var/lib/bitcoin-pq`.

2. Install the three units and start the node:

   ```sh
   cp contrib/pqsignet/bitcoind.service /etc/systemd/system/bitcoind-pq.service
   cp contrib/pqsignet/miner.service    /etc/systemd/system/miner-pq.service
   cp contrib/pqsignet/faucet.service   /etc/systemd/system/faucet-pq.service
   systemctl daemon-reload
   systemctl enable --now bitcoind-pq
   ```

3. Make the wallet that holds the block-signing key. Type the private key on
   the server only, never into a file of the repository, and keep a copy of
   it offline:

   ```sh
   sudo -u bitcoin-pq /opt/bitcoin-pq/bin/bitcoin-cli -chain=pqsignet -datadir=/var/lib/bitcoin-pq -named createwallet wallet_name=signer load_on_startup=true
   ```

   The node unit names the wallet (`-wallet=signer`), so the node's first
   start before this step only warns that the wallet does not exist, and
   every later start loads it. The challenge of the network is `OP_1 <server key> <spare key> OP_2
   OP_CHECKMULTISIG`, so the descriptor to import has the same keys in the
   same order: the private key of the server (WIF) first, the public key of
   the spare (hex) second. Get its checksum from the node, then import:

   ```sh
   sudo -u bitcoin-pq /opt/bitcoin-pq/bin/bitcoin-cli -chain=pqsignet -datadir=/var/lib/bitcoin-pq getdescriptorinfo 'multi(1,<server key WIF>,<spare key hex>)'
   sudo -u bitcoin-pq /opt/bitcoin-pq/bin/bitcoin-cli -chain=pqsignet -datadir=/var/lib/bitcoin-pq -rpcwallet=signer importdescriptors '[{"desc": "multi(1,<server key WIF>,<spare key hex>)#<checksum>", "timestamp": 0}]'
   ```

   Use the `checksum` field of the first answer. (On a signet with such a
   1-of-2 challenge, a wallet with this descriptor signed a block through the
   unmodified miner.) The wallet also keeps its default descriptors, one of
   which is the active ranged descriptor that `miner.sh` takes the block
   rewards from. The faucet pays from the same wallet, from those rewards.

4. Start the block signer and the faucet:

   ```sh
   systemctl enable --now miner-pq faucet-pq
   ```

   `miner.sh` runs `contrib/signet/miner --chain=pqsignet generate --min-nbits --ongoing` with
   the wallet's first active ranged receive descriptor. Block rewards can be spent
   only after 100 more blocks, so until then the faucet has nothing to pay
   and answers 503.

5. Put a reverse proxy in front of the faucet at port 8080 of this machine. It
   must set `X-Forwarded-For` to the address of the client (the faucet reads
   the last entry only), should terminate TLS, and must buffer the complete
   request before it passes it on, with timeouts for the request header and
   body. (The faucet also drops any request that takes more than 10 seconds
   to arrive, but it serves one request at a time.) Open port 39333 of the
   firewall for P2P (the unit listens on IPv4 only); keep 39332 (RPC) and 8080 closed to the outside.

6. Check it: `curl -s http://127.0.0.1:8080/status`.

### A network of your own

A private network needs no server like the above: start every node with
`-chain=pqsignet -signetchallenge=<your script, in hex>` and, for nodes that
should find each other, `-signetseednode=<host:port>` or `-addnode`. The
network then has its own signers and the `pq` rules are active on it as well.
Mine with `contrib/signet/miner` (see `contrib/signet/README.md`) and a key of
your own.
