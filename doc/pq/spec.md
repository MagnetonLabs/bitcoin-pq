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
| 2 | Post-quantum signature opcode `OP_CHECKSLHDSA` (SLH-DSA-SHA2-128s, [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) | Implemented |

## Deployment

The rules are one version bits deployment named `pq` (bit 3).

| Network | State |
|---|---|
| main, testnet3, testnet4, signet | Never active |
| regtest | Always active. Override with `-vbparams=pq:<start>:<timeout>`; `-vbparams=pq:-2:9223372036854775807` turns the rules off. |

`-vbparams` cannot change the `pq` deployment on any other network: the node refuses to start
("The pq deployment can only be changed on regtest."). A node that enforced these rules where the
rest of the network does not would reject blocks that everyone else accepts.

`getdeploymentinfo` lists the deployment, and `getblocktemplate` lists `pq` in `rules` while it
is active, except where it is never active: there their output is the same as Bitcoin Core's.
On regtest, a deployment that `-vbparams` has scheduled but that is not active yet is visible in
the way of every version bits deployment: `getdeploymentinfo` shows its state, and while it is
`started` or `locked_in`, `getblocktemplate` lists `pq` in `vbavailable` and sets bit 3 in the
block version. "Not active" below is about the rules; only "never active" means that no RPC
output differs.

While the deployment is active for a block, the script verification flags
`SCRIPT_VERIFY_P2MR` and `SCRIPT_VERIFY_SLHDSA` (shown as `P2MR` and `SLHDSA`) are part of that
block's consensus flags. The second has no effect without the first.

The rules are a soft fork: every spend that is valid with them is valid without them. While the
deployment is not active, a node behaves as Bitcoin Core v32.1 does:

* a P2MR output is a witness program of an undefined version, spendable by anyone by consensus
  (unless its program is false as a stack element, that is all zero bytes or 31 zero bytes and
  `0x80`: such an output cannot be spent before or after activation);
* spending one is non-standard and rejected from the mempool with `bad-txns-nonstandard-inputs`;
* `validateaddress`, the wallet and transaction signing treat it as any other undefined witness
  program.

There are two differences from Bitcoin Core v32.1 that do not depend on the deployment:

1. Every RPC and REST call that prints a scriptPubKey (`decodescript`, `decoderawtransaction`,
   `getrawtransaction`, `gettxout`, `getblock` with verbosity 2, `decodepsbt` and the others)
   reports the type of such an output as `witness_v2_p2mr` where v32.1 reports `witness_unknown`,
   and their help lists that type. The name says what the output would be under these rules, not
   that the rules are in force.
2. Wallet RPCs that list addresses in the order of the address book (`getaddressesbylabel`,
   `listreceivedbyaddress`, `listaddressgroupings`) put a P2MR address before every other
   address of an undefined witness program. v32.1 sorts all of those by witness version and
   program. Only the order of entries differs, and only in a wallet that holds both kinds.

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
of the output it spends (with `SIGHASH_ANYONECANPAY`) or of every spent output (without), so a
signature made for a P2MR output is not valid for a Taproot output with the same leaf, or the
reverse.

### Policy

While the deployment is active:

* P2MR spends are relayed and mined;
* a spend with an annex is non-standard;
* a spend of a leaf at depth zero (step 8) is non-standard: the leaf is not executed, so the spend
  is reserved for future rules and could carry any number of unused witness elements;
* a spend of a leaf version other than `0xc0` is non-standard
  (`SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION`);
* for leaf version `0xc0`, initial stack elements larger than 80 bytes are non-standard, except
  the two sizes of an SLH-DSA signature (part 2).

P2MR outputs are standard to create on every network, as outputs of undefined witness versions
already are in Bitcoin Core v32.1.

### Not provided yet

The wallet does not create addresses for P2MR outputs and does not sign for them, and no RPC signs
for one. As for any address, a wallet can pay to a P2MR address it is given and can watch one that
is imported with `addr()`. While the deployment is active for the next block, an input that spends
a P2MR output and already has its witness is checked and left as it is by:

* `signrawtransactionwithkey` and `signrawtransactionwithwallet`: a valid witness is kept and the
  input is complete, an invalid one is reported with its script error;
* `finalizepsbt`, `analyzepsbt`, `descriptorprocesspsbt` and `walletprocesspsbt`: an input is
  complete if and only if its final witness is valid, whichever way the PSBT carries the spent
  output;
* `combinerawtransaction`: the witness of the first given transaction in which the input is valid
  is kept.

"Valid" here means that the input passes the script checks of the mempool, the ones a block
applies and the policy ones. A spend of a leaf version other than `0xc0` is valid in a block and
is still reported as not complete. The checks on the shape of a witness that the mempool makes
before running scripts are not applied: a spend with an annex, with a stack element that is too
large, or of a leaf at depth zero is reported as complete although the mempool rejects it with
`bad-witness-nonstandard`. `testmempoolaccept` gives the answer of the mempool.

While the deployment is off, all of them treat the input as an undefined witness program, exactly
as v32.1 does; `combinerawtransaction` removes its witness. `bitcoin-tx` has no access to the state of the deployment and
always behaves as v32.1 does: its `sign` command removes the witness of a P2MR input. A PSBT has
no fields for an unfinished P2MR input. The graphical interface does not pass the state of the
deployment and treats these inputs as v32.1 does.

If the tip moves back over the activation height (a reorganisation of the block before the first
block with the rules), P2MR spends that were accepted stay in the mempool. They are valid in the
next block, in which the rules do not apply yet, and a new submission of the same spend is
rejected as non-standard until the rules apply again.

The `pq` deployment cannot be changed outside regtest by `-vbparams`, and the chain parameters of
the other four networks cannot be built with it changed by any other caller either.

No program in this repository creates SLH-DSA keys or signatures for transactions. The functions
exist (`src/crypto/slhdsa.h`, and `test/functional/test_framework/slhdsa.py` for tests), but no RPC
or wallet calls them.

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

## Part 2: OP_CHECKSLHDSA

A leaf script of a P2MR output can check a signature of the hash-based scheme SLH-DSA, which does
not rely on the hardness of the discrete logarithm.

| Item | Value |
|---|---|
| Opcode | `OP_CHECKSLHDSA`, byte `0x7f` |
| Scheme | SLH-DSA-SHA2-128s of FIPS 205, `slh_verify` (Algorithm 24) with an empty context string |
| Public key | 32 bytes: `PK.seed` followed by `PK.root` |
| Signature | 7,856 bytes, optionally followed by one hash type byte |
| Key version in the signature message | 2 |
| Verification time | 61 us with SHA-256 hardware instructions, 261 us without (Schnorr: 14 us) |

Byte `0x7f` is `OP_SUBSTR` in other scripts, where it stays disabled, and `OP_SUCCESS127` in
Taproot leaves, where it stays that. Programs that print scripts, this one included, show it as
`OP_SUBSTR`. The BIP 360 repository uses the same byte for its post-quantum example leaves
(`p2mr_pqc_construction.json`). There is no `OP_CHECKSLHDSAVERIFY`: write
`OP_CHECKSLHDSA OP_VERIFY`.

### Where the opcode is defined

`OP_CHECKSLHDSA` is defined in the leaf script of a P2MR spend with leaf version `0xc0`, while the
deployment is active. In step 9 of part 1, byte `0x7f` is then not one of the `OP_SUCCESSx`
opcodes. Nothing else in BIP 342 changes, and every other script is executed as before.

A leaf script *has* the opcode if byte `0x7f` appears in it as an opcode, executed or not. Bytes
inside a data push do not count.

### Execution

The opcode takes the public key from the top of the stack and the signature from below it.

1. If the stack has fewer than two elements, fail.
2. If the signature is not empty, subtract its size in bytes from the signature validation weight
   budget of BIP 342, but at least 50. If the budget is then below zero, fail.
3. If the public key is empty, fail.
4. If the public key has 32 bytes and the signature is not empty:
   1. If the signature has neither 7,856 nor 7,857 bytes, fail.
   2. With 7,857 bytes, the last byte is the hash type and is removed. If it is `0x00`, fail.
      With 7,856 bytes the hash type is `0x00` (`SIGHASH_DEFAULT`).
   3. Compute the signature message of BIP 342 for that hash type with key version 2. If the
      hash type is not one BIP 341 defines, or it is `SIGHASH_SINGLE` without a matching output,
      fail.
   4. If `slh_verify(message, signature, context = "", public key)` is false, fail.
5. If the public key has any other size, the check passes for every signature that is not empty.
   Such keys are reserved for future rules, and using one is non-standard
   (`SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE`).
6. Remove both elements. Push `1` if the signature was not empty, an empty element otherwise.

As with `OP_CHECKSIG` in BIP 342, an empty signature is the only way for the check to push false:
any other signature that does not verify fails the script.

### Signature message

The message is the 32-byte signature hash of BIP 342, computed as for `OP_CHECKSIG` in the same
leaf except that the key version byte is 2. `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and
`OP_CHECKSIGADD` in a P2MR leaf keep key version 0, so a message signed for one kind of key is
never the message of the other. (Key version 1 is used by the BIP 118 proposal.)

### Stack elements larger than 520 bytes

BIP 342 limits every element of the initial stack to 520 bytes. A signature does not fit.

* If the leaf script has the opcode, an element of the initial stack may also have exactly 7,856
  or 7,857 bytes. Any other size above 520 bytes fails, as before.
* If the leaf script does not have the opcode, the limit stays 520 bytes.
* In a script with the opcode, an element above 520 bytes cannot be copied or hashed. `OP_DUP`,
  `OP_2DUP`, `OP_3DUP`, `OP_OVER`, `OP_2OVER`, `OP_PICK`, `OP_TUCK`, `OP_IFDUP`, `OP_RIPEMD160`,
  `OP_SHA1`, `OP_SHA256`, `OP_HASH160` and `OP_HASH256` fail (`SCRIPT_ERR_PUSH_SIZE`) if one of
  their operands is that large. The operands are the elements the opcode reads: for `OP_IFDUP` the
  top element, whether it is true or not; for `OP_PICK` the element it selects, not the others;
  for `OP_2OVER` the third and fourth elements from the top. Moving, comparing, measuring and
  dropping a large element is allowed.

Because of the last rule, every large element on the stack came from the witness, and the script
cannot make a second one. The memory a script uses stays bounded by the size of its witness.

Without these rules the same script succeeds through `OP_SUCCESS127` whatever is on the stack, so
they only make spends invalid: a soft fork.

### Cost

A block has 4,000,000 weight units, and a byte of witness is one unit. The numbers are from an
Apple M-series CPU, one thread; "portable" means SHA-256 without hardware instructions. The
second column is measured by the benchmarks in `src/bench/slhdsa.cpp`. The third is the second
multiplied by 4,000,000: no block of that kind was built and timed. The row for moving elements
is the time for each byte of a script that repeats `OP_2ROT`, `OP_5 OP_ROLL` or `OP_TOALTSTACK
OP_FROMALTSTACK` on a stack of six 7,856-byte elements (the slowest of the three); the witness
bytes of those elements are not counted, which makes the figure an upper bound for each weight
unit.

| What a block can be filled with | Time for each weight unit | Whole block |
|---|---|---|
| Schnorr signature checks (50 units of budget each), as today | 278 ns | 1.1 s |
| Hashing 520-byte elements (`OP_DUP OP_RIPEMD160 OP_DROP`), as today | 298 ns | 1.2 s |
| SLH-DSA signature checks (7,856 units each), portable | 33 ns | 0.13 s |
| The same, upper bound for signatures chosen to be slow to verify (computed, not measured) | 59 ns | 0.24 s |
| Moving large elements (`OP_2ROT`, `OP_ROLL`, alternate stack) | 13 ns | 0.05 s |

A block of SLH-DSA checks therefore takes less time to validate than blocks that are valid today.
The numbers hold on this one CPU; other architectures have not been measured.

The implementation moves elements in `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `OP_ROLL` and `OP_2ROT`
where Bitcoin Core v32.1 copies them. With copies, `OP_2ROT` on large elements took 363 ns for
each weight unit. The change has no effect on the result of any script.

Valid signatures are stored in the signature cache under their own domain, separate from ECDSA
and Schnorr entries.

### Policy

* In a P2MR spend of leaf version `0xc0`, initial stack elements of exactly 7,856 or 7,857 bytes
  are standard. All others keep the limit of 80 bytes.
* A public key of an undefined size is non-standard (step 5).
* A spend with one signature has about 2,070 virtual bytes. A standard transaction (400,000 weight
  units) has room for at most 49 such inputs.

### Tests

| What | Where |
|---|---|
| FIPS 205 known-answer tests from NIST ACVP: 10 key generations, 12 signatures, 28 verifications | `src/test/slhdsa_tests.cpp` |
| The Python implementation: one ACVP key generation and one signature on every run. It also passes the 50 ACVP cases above, but that run (20 s) is not in the tree. | `test/functional/test_framework/slhdsa.py` |
| Valid signatures with every hash type; changed bits, other keys, other key versions, wrong sizes and hash types; empty signatures | `src/test/checkslhdsa_tests.cpp` |
| Every spend the rules reject is valid without the `SLHDSA` flag and without the `P2MR` flag (soft fork property) | `src/test/checkslhdsa_tests.cpp` |
| The opcode is unchanged in Taproot leaves, P2WSH scripts, other scripts and unknown leaf versions | `src/test/checkslhdsa_tests.cpp` |
| Large elements: allowed sizes, leaves without the opcode, each opcode that copies or hashes, each opcode that moves (with the position and size of every element afterwards) | `src/test/checkslhdsa_tests.cpp` |
| The opcode scan: a script that cannot be parsed after the opcode, `OP_SUCCESSx` before and after it | `src/test/checkslhdsa_tests.cpp` |
| The signature message commits to the annex, to the last `OP_CODESEPARATOR`, to the leaf script, to the input (also with `SIGHASH_NONE\|SIGHASH_ANYONECANPAY`), and to the type of the spent output (Taproot or P2MR) | `src/test/checkslhdsa_tests.cpp` |
| A large element where another opcode reads it: as a public key, as a Schnorr signature, as a boolean, as a number; `OP_IFDUP` on a large element that is false; the limit of 1,000 stack elements | `src/test/checkslhdsa_tests.cpp` |
| Validation weight of a check; signature cache; relay policy; a leaf with a Schnorr and an SLH-DSA key | `src/test/checkslhdsa_tests.cpp` |
| End to end on regtest, signed by the independent Python implementation: mined spend, invalid signatures, limits, deployment off | `test/functional/feature_pq_sig.py` |
| Fuzz target `slhdsa`: verification of arbitrary inputs and of changed valid signatures | `src/test/fuzz/slhdsa.cpp` |
| Fuzz target `checkslhdsa_eval`: scripts run as leaves with the opcode on stacks with large elements; after every opcode the stack has no more large elements, and no more bytes in them, than at the start | `src/test/fuzz/checkslhdsa.cpp` |
| Fuzz target `p2mr_spend`: spends of P2MR outputs that commit to the leaf in the witness; a spend valid with the rules is valid without `SLHDSA` and without `P2MR` | `src/test/fuzz/checkslhdsa.cpp` |
| Fuzz target `script_sigcache`: a valid signature and versions of it changed in one byte; the cache never changes the result of a verification | `src/test/fuzz/script_sigcache.cpp` |
| Fuzz target `script_flags`: reaches the rules only from inputs built with the Merkle root; none are in the tree | `src/test/fuzz/script_flags.cpp` |
