# Post-quantum rules implemented by this fork

This document is the normative description of the consensus and policy rules this fork adds to
Bitcoin Core v32.1. Where it and the code disagree, that is a bug: please report it (see
[SECURITY.md](/SECURITY.md)).

Everything else, including the block chain, all existing output types, the transaction format and
the supply schedule, is unchanged.

## Status

| Part | Rule set | State |
|---|---|---|
| 1 | Pay-to-Merkle-Root outputs (P2MR, [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) v0.12.1) | Implemented |
| 2 | Post-quantum signature opcodes (SLH-DSA, FIPS 205) | Not implemented yet |

## Deployment

The rules are one version bits deployment named `pq` (bit 3).

| Network | State |
|---|---|
| main, testnet3, testnet4, signet | Never active |
| regtest | Always active. Override with `-vbparams=pq:<start>:<timeout>`; `-vbparams=pq:-2:9223372036854775807` turns the rules off. |

`-vbparams` cannot change the `pq` deployment on any other network: the node refuses to start
("The pq deployment can only be changed on regtest."). A node that enforced these rules where the
rest of the network does not would reject blocks that everyone else accepts.

`getdeploymentinfo` lists the deployment, except where it is never active: there its output is the
same as Bitcoin Core's. While the deployment is active for a block, the script verification flag
`SCRIPT_VERIFY_P2MR` (shown as `P2MR`) is part of that block's consensus flags.

The rules are a soft fork: every spend that is valid with them is valid without them. While the
deployment is not active, a node behaves as Bitcoin Core v32.1 does:

* a P2MR output is a witness program of an undefined version, spendable by anyone by consensus;
* spending one is non-standard and rejected from the mempool with `bad-txns-nonstandard-inputs`;
* `validateaddress`, the wallet and transaction signing treat it as any other undefined witness
  program.

There is one difference from Bitcoin Core v32.1 that does not depend on the deployment: RPCs that
print a scriptPubKey (`decodescript`, `decoderawtransaction`, `getrawtransaction`, `gettxout`)
report the type of such an output as `witness_v2_p2mr` where v32.1 reports `witness_unknown`, and
their help lists that type. The name says what the output would be under these rules, not that the
rules are in force.

## Part 1: P2MR

### Output

A P2MR output is a native witness program with version 2 and a 32-byte program:

    scriptPubKey = OP_2 <32-byte Merkle root>

The program is the Merkle root of a script tree built as in BIP 341: leaves are hashed with the
`TapLeaf` tagged hash, branches with the `TapBranch` tagged hash over the two lexicographically
sorted child hashes. There is no internal key and no key path.

The same program wrapped in P2SH is not P2MR. Witness version 2 programs of any other size remain
undefined.

Addresses are bech32m ([BIP 350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki))
with witness version 2, so they start with `bc1z` on main. RPCs report the type as
`witness_v2_p2mr`.

### Spending

Let the witness stack of the input be `w[0..n-1]`. Validation proceeds in this order. Each failure
names the script error it produces.

1. If `n == 0`, fail (`SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY`).
2. If `n == 1`, fail (`SCRIPT_ERR_P2MR_WRONG_WITNESS_SIZE`).
3. If the last element is at least one byte long and starts with `0x50`, it is the annex:
   * if `n == 2`, fail (`SCRIPT_ERR_P2MR_WRONG_WITNESS_SIZE`);
   * otherwise remove it. It is committed to by signatures as in BIP 341 and has no other meaning.
4. The last remaining element is the control block `c`, the one before it the leaf script `s`.
   The elements before those are the initial stack.
5. If the length of `c` is not `1 + 32 * m` for an integer `m` with `0 <= m <= 128`, fail
   (`SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE`).
6. If `c[0] & 1` is not 1, fail (`SCRIPT_ERR_P2MR_WRONG_CONTROL_BYTE`). The leaf version is
   `c[0] & 0xfe`.
7. Compute `k = TapLeaf(leaf version, s)`, then for each of the `m` 32-byte nodes `e` of `c`, in
   order, `k = TapBranch(k, e)`. If `k` is not equal to the witness program, fail
   (`SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH`).
8. If `m == 0`, succeed without executing `s`. This is the rule of BIP 360 since its version
   0.12.0 ("If m = 0, succeed immediately"; "script trees of depth 0 - those with a single leaf
   script - are considered anyone-can-spend in P2MR"), which keeps such trees free for a later
   soft fork. An output whose tree is a single leaf can therefore be spent by anyone who knows
   the leaf script, without a signature. **Never pay to a tree with a single leaf.** A node cannot
   warn about it: the output only shows the Merkle root.
9. If the leaf version is `0xc0`, execute `s` with the initial stack under the tapscript rules of
   [BIP 342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki), including its
   resource limits, `OP_SUCCESSx` handling and signature validation weight budget (the size of the
   serialized witness, including the annex, plus 50).
10. For any other leaf version, succeed.

### Signature message

Signatures in a P2MR leaf script use the BIP 342 signature message unchanged, with the `TapLeaf`
hash from step 7, key version 0 and the annex from step 3. The message commits to the scriptPubKey
of every spent output, so a signature made for a P2MR output is not valid for a Taproot output
with the same leaf, or the reverse.

### Policy

While the deployment is active:

* P2MR spends are relayed and mined;
* a spend with an annex is non-standard;
* a spend of a leaf at depth zero (step 8) is non-standard: the leaf is not executed, so the spend
  is reserved for future rules and could carry any number of unused witness elements;
* a spend of a leaf version other than `0xc0` is non-standard
  (`SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION`);
* for leaf version `0xc0`, initial stack elements larger than 80 bytes are non-standard.

P2MR outputs are standard to create on every network, as outputs of undefined witness versions
already are in Bitcoin Core v32.1.

### Not provided yet

The wallet does not create, track or sign for P2MR outputs. `signrawtransactionwithkey` cannot
sign for one either; while the deployment is active it checks an input that spends a P2MR output
against these rules and leaves its witness as it is. `signrawtransactionwithwallet` and PSBTs do
not do that yet: they treat the input as an undefined witness program and remove its witness.

Until part 2 exists, the only
signatures available in a P2MR leaf are the Schnorr signatures of BIP 340, so a P2MR output today
removes the exposed Taproot output key but is not yet secured by a post-quantum signature.

### Tests

| What | Where |
|---|---|
| BIP 360 construction and spending vectors (7 trees, 12 valid spends, 10 invalid spends). The two files are unchanged copies of `p2mr_construction.json` and `p2mr_spending.json` from the BIP repository. | `src/test/p2mr_tests.cpp`, `src/test/data/bip360_p2mr_*.json` |
| Every invalid vector is valid without the `P2MR` flag (soft fork property) | `src/test/p2mr_tests.cpp` |
| Control blocks of every depth from 0 to 130 and of sizes that are not `1 + 32 * m`; a branch presented as a leaf | `src/test/p2mr_tests.cpp` |
| The flag changes nothing for P2SH-wrapped programs, other program sizes and other witness versions | `src/test/p2mr_tests.cpp` |
| Tapscript limits, `OP_SUCCESSx` and the signature validation weight budget in a leaf | `src/test/p2mr_tests.cpp` |
| `-vbparams=pq` is refused on main, testnet3, testnet4 and signet | `src/test/p2mr_tests.cpp` |
| End to end on regtest, with the deployment on and off | `test/functional/feature_p2mr.py` |
| Activation through version bits: the last block before, the first block with the rules, and that block disconnected | `test/functional/feature_p2mr.py` |
| A P2MR output spent together with an output of another type | `test/functional/feature_p2mr.py` |
| Upstream behaviour with the deployment off | `test/functional/feature_taproot.py`, `test/functional/p2p_segwit.py` |
