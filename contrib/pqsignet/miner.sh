#!/usr/bin/env bash
# Mines blocks for a pqsignet server: runs contrib/signet/miner on the wallet
# that holds the block-signing key and pays the rewards to a ranged
# descriptor of that wallet.
#
# Settings come from the environment; the defaults match the service files.
#   BITCOIN_CLI   the bitcoin-cli command with the options that select the node
#                 (it names the chain too: this script calls it itself, and the
#                 miner's own --chain=pqsignet repeats the same value, which
#                 bitcoin-cli accepts)
#   BITCOIN_UTIL  the bitcoin-util command
#   MINER         the signet miner script
#   WALLET        the wallet that holds the signing key
export LC_ALL=C.UTF-8
set -euo pipefail

BITCOIN_CLI="${BITCOIN_CLI:-/opt/bitcoin-pq/bin/bitcoin-cli -chain=pqsignet -datadir=/var/lib/bitcoin-pq}"
BITCOIN_UTIL="${BITCOIN_UTIL:-/opt/bitcoin-pq/bin/bitcoin-util}"
MINER="${MINER:-/opt/bitcoin-pq/contrib/signet/miner}"
WALLET="${WALLET:-signer}"

read -r -a cli <<< "${BITCOIN_CLI}"

# The public form of the first active receive descriptor that has a range.
descriptor="$("${cli[@]}" "-rpcwallet=${WALLET}" listdescriptors | python3 -c '
import json, sys
for d in json.load(sys.stdin)["descriptors"]:
    if d["active"] and not d["internal"] and "range" in d:
        print(d["desc"])
        break
')"

if [ -z "${descriptor}" ]; then
    echo "miner.sh: wallet ${WALLET} has no active ranged receive descriptor" >&2
    exit 1
fi

exec python3 "${MINER}" \
    "--cli=${BITCOIN_CLI} -rpcwallet=${WALLET}" \
    --chain=pqsignet \
    generate \
    "--grind-cmd=${BITCOIN_UTIL} grind" \
    --min-nbits \
    --ongoing \
    "--descriptor=${descriptor}"
