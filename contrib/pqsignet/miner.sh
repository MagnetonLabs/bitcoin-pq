#!/usr/bin/env bash
# Mines blocks for a pqsignet server: runs contrib/signet/miner, which signs each
# block with the wallet that holds the block-signing key and pays the reward to
# one new address of the faucet's wallet, taken once per start.
#
# Settings come from the environment; the defaults match the service files.
#   BITCOIN_CLI    the bitcoin-cli command with the options that select the node
#                  (it names the chain too: this script calls it itself, and the
#                  miner's own --chain=pqsignet repeats the same value, which
#                  bitcoin-cli accepts)
#   BITCOIN_UTIL   the bitcoin-util command
#   MINER          the signet miner script
#   WALLET         the wallet that holds the signing key
#   REWARD_WALLET  the wallet that gets the block rewards (the faucet pays from it)
#   MINER_ARGS     the miner's last options (default: --min-nbits --ongoing)
# BITCOIN_CLI, BITCOIN_UTIL and MINER_ARGS are split at blanks, without quoting, so
# no setting may contain a blank inside a path, a name or an option: a quote, a
# backslash or a blank where none belongs stops the script with exit status 2.
export LC_ALL=C.UTF-8
set -euo pipefail

BITCOIN_CLI="${BITCOIN_CLI:-/opt/bitcoin-pq/bin/bitcoin-cli -chain=pqsignet -datadir=/var/lib/bitcoin-pq}"
BITCOIN_UTIL="${BITCOIN_UTIL:-/opt/bitcoin-pq/bin/bitcoin-util}"
MINER="${MINER:-/opt/bitcoin-pq/contrib/signet/miner}"
WALLET="${WALLET:-signer}"
REWARD_WALLET="${REWARD_WALLET:-faucet}"
MINER_ARGS="${MINER_ARGS:---min-nbits --ongoing}"

refuse() {
    echo "miner.sh: $1: no setting may contain a blank (see the top of this script)" >&2
    exit 2
}
for name in BITCOIN_CLI BITCOIN_UTIL MINER_ARGS; do
    case "${!name}" in
        *[\"\'\\]*) refuse "${name} contains a quote or a backslash" ;;
    esac
done
for name in MINER WALLET REWARD_WALLET; do
    case "${!name}" in
        *[[:space:]]*) refuse "${name} contains a blank" ;;
        "") echo "miner.sh: ${name} is empty" >&2; exit 2 ;;
    esac
done

read -r -a cli <<< "${BITCOIN_CLI}"
read -r -a miner_args <<< "${MINER_ARGS}"

# The block rewards go to the faucet's wallet: a new address of it, which that
# wallet knows at any height.
if ! address="$("${cli[@]}" "-rpcwallet=${REWARD_WALLET}" getnewaddress)"; then
    echo "miner.sh: cannot get an address from the wallet ${REWARD_WALLET}" >&2
    exit 1
fi

exec python3 "${MINER}" \
    "--cli=${BITCOIN_CLI} -rpcwallet=${WALLET}" \
    --chain=pqsignet \
    generate \
    "--grind-cmd=${BITCOIN_UTIL} grind" \
    "--address=${address}" \
    "${miner_args[@]}"
