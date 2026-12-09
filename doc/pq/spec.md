# Post-quantum rules implemented by this fork

This document is the normative description of the consensus and policy rules this fork adds to
Bitcoin Core v32.1, and of what its descriptors, PSBTs and wallet do with them. Where it and the code disagree, that is a bug: please report it (see
[SECURITY.md](/SECURITY.md)).

Everything else, including the block chain, all existing output types, the transaction format and
the supply schedule, is unchanged.

## Status

| Part | Rule set | State |
|---|---|---|
| 1 | Pay-to-Merkle-Root outputs (P2MR, [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) v0.12.1) | Implemented |
| 2 | Post-quantum signature opcode `OP_CHECKSLHDSA` (SLH-DSA-SHA2-128s, [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) | Implemented |
| 3 | Keys, descriptors, PSBT fields and the wallet for P2MR outputs. Not consensus, not from a BIP. | Implemented |
| 4 | Sunset of ECDSA and Schnorr signatures ([BIP 361](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki), Draft), on regtest only, off by default | Implemented: Phase A, and Phase B as a freeze only, without the rescue protocol of the BIP |
| 5 | The `pqsignet` test network: a signet ([BIP 325](https://github.com/bitcoin/bips/blob/master/bip-0325.mediawiki)) on which the rules of Parts 1 to 3 and 6 are active from block 1. Not from a BIP. | Implemented: the chain parameters, a faucet and the files for a server. Not online yet. |
| 6 | Post-quantum signature opcode `OP_CHECKSHRINCS` (SHRINCS, [draft BIP](https://github.com/SHRINCS/shrincs-bip) of 2026-12-05), on regtest and `pqsignet` | Implemented: the opcode, `shrincs()` keys, PSBT fields and the wallet, which signs statelessly unless a wallet opts in |

## Deployment

The rules of Parts 1 to 3 are one version bits deployment named `pq` (bit 3). Part 4 and Part 6
have deployments of their own, `pqsunset` and `pqshrincs`, whose rules apply only while `pq` is
active too.

| Network | State |
|---|---|
| main, testnet3, testnet4, signet | Never active |
| regtest | Always active. Override with `-vbparams=pq:<start>:<timeout>`; `-vbparams=pq:-2:9223372036854775807` turns the rules off. |
| pqsignet | Always active (Part 5). |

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

There are eleven differences from Bitcoin Core v32.1 that do not depend on the deployment:

1. Every RPC and REST call that prints a scriptPubKey (`decodescript`, `decoderawtransaction`,
   `getrawtransaction`, `gettxout`, `getblock` with verbosity 2, `decodepsbt` and the others)
   reports the type of such an output as `witness_v2_p2mr` where v32.1 reports `witness_unknown`,
   and their help lists that type. The name says what the output would be under these rules, not
   that the rules are in force.
2. Wallet RPCs that list addresses in the order of the address book (`getaddressesbylabel`,
   `listreceivedbyaddress`, `listaddressgroupings`) put a P2MR address before every other
   address of an undefined witness program. v32.1 sorts all of those by witness version and
   program. Only the order of entries differs, and only in a wallet that holds both kinds.
3. The wallet RPC `migratetop2mr` exists (Part 3). While the deployment is not active a wallet
   answers "P2MR addresses are not available: the pq deployment is not active", whatever the
   options of the call are, where v32.1 answers "Method not found". It is not in the list that
   `help` prints. `help migratetop2mr` describes it, and the calls that list hidden commands
   have it: `getopenrpcinfo true` and `help dump_all_command_conversions`.
4. The option `-p2mrspend` exists (Part 3), and so do `-pqsunsetphasea` and `-pqsunsetphaseb`
   (Part 4). They are debug options: `-help` does not list them and `-help-debug` does. v32.1
   refuses to start with them. `-vbparams` takes the deployment names `pq`, `pqsunset` and
   `pqshrincs` on regtest, where v32.1 refuses to start with "Invalid deployment (pq)", "Invalid
   deployment (pqsunset)" or "Invalid deployment (pqshrincs)". On the other networks both refuse
   to start; this fork says "The pq deployment can only be changed on regtest.", "The pqsunset
   deployment can only be changed on regtest." or "The pqshrincs deployment can only be changed on
   regtest." `-p2mrspend` also takes the value `shrincs`, which its help names. The hidden options
   `-testshrincscrash` and `-testshrincsswitch` exist: no help lists them, and outside regtest a
   node refuses to start with them ("-testshrincscrash is for regtest only", "-testshrincsswitch is
   for regtest only"); a node built without the wallet starts with them. v32.1 refuses to start
   with them.
5. Fixes that Bitcoin Core merged after v32.1 are included before the release that has them:
   * A wallet refuses a payment with an output amount below zero or above 21,000,000 BTC, or
     with a sum of output amounts above that, with "Transaction output amount must be valid"
     (bitcoin/bitcoin#36342). v32.1 answers "Transaction amounts must not be negative" for a
     negative amount, and for some amounts and sums above the limit it stops the node with a
     failed assertion.
   * `sendall` refuses a list of inputs that names one output twice, with "Invalid parameter,
     duplicated input" (bitcoin/bitcoin#36344). v32.1 answers with the txid of a transaction
     that no block can hold and counts the coin as spent until `abandontransaction`.
   * `encryptwallet` answers "Error: Failed to encrypt the wallet." and leaves the wallet as
     it was, on disk and in memory, when a write to the wallet file fails
     (bitcoin/bitcoin#35752, the part about `encryptwallet`). v32.1 reports success, or stops
     the node, and can leave an unencrypted key record in the file.
6. A descriptor with multipath keys (`<0;1>`) is refused when any of its alternatives has a
   public key twice in one miniscript, with "... is not sane: contains duplicate public keys".
   v32.1 checks the first alternative only. It accepts the descriptor, a wallet stores each
   alternative as a descriptor of its own, and that wallet does not load again ("Unrecognized
   descriptor found"). A wallet that already holds such a descriptor still does not load.
7. Corrections to v32.1 that no release of Bitcoin Core has:
   * `finalizepsbt` answers `"complete": false`, without `hex`, for an input whose final
     scriptSig or witness fails the script checks of the mempool, in a PSBT that carries the
     whole previous transaction and in which every spent output is known; `analyzepsbt` then
     names `updater` as the next role. v32.1 answers `"complete": true` with a transaction that
     the mempool rejects, and `finalizer`. This includes final fields that are valid in a block
     but not standard. With only the spent output in the PSBT both answer as v32.1 does.
   * `utxoupdatepsbt` and `descriptorprocesspsbt` answer error -22 "Input specifies output
     index that does not exist" for an input that names an output its previous transaction
     (found in the transaction index or the mempool) does not have. v32.1 returns a PSBT that
     no RPC can decode.
   * A wallet answers "Transaction too large" when a transaction with preset inputs is heavier
     than `max_tx_weight`. v32.1 applies that limit only to inputs it selects itself and
     returns the heavier transaction.
   * A wallet that was loaded again still signs, in `walletprocesspsbt`, an input of a script
     it does not own with the key of a `tr(<WIF>)` descriptor whose public key has an odd Y
     coordinate. v32.1 signs it only until the wallet is loaded again.
   * A descriptor is refused when one key path has more than 255 derivation steps ("Key path
     must have at most 255 derivation steps") or one multipath specifier has more than 255
     items ("Multipath key path specifiers must have at most 255 items"). v32.1 has no limit,
     and a request of 26 KiB makes it use 445 MiB.
   * A descriptor is refused when `musig(...)` is followed by text that is not a derivation,
     with "musig(): expected '/', got '<character>'". v32.1 drops the text, so that
     `tr(musig(A/0,A/1)0/*)`, which lacks one `/`, is read as a descriptor of one address.
   * `descriptorprocesspsbt` adds no MuSig2 public nonce for a `tr(musig(...))` descriptor
     with private keys: the node has nowhere to keep the secret nonce between calls. v32.1
     adds a public nonce whose secret nonce is lost, after which no signer can complete that
     PSBT, and a build with debugging checks stops.
   * `-vbparams` with a `min_activation_height` outside the range of a 32-bit signed integer
     is refused at startup with "Invalid min_activation_height (<value>)". v32.1 uses the low
     32 bits of the value (4294967296 becomes 0).

   Four more corrections change no answer of the node: `prevector` (the container of every
   script) takes the value before it moves its storage in `push_back`, `emplace_back` and
   `insert`, so an element of the same container can be passed; the passphrase of
   `createwallet` is held in locked memory also when it is short; the key pair of a MuSig2
   partial signature is held in locked memory; and `AES256CBCEncrypt` documents that it does
   not support an empty input.
8. The network `pqsignet` exists (Part 5). v32.1 refuses to start with `-chain=pqsignet`
   ("Unknown chain pqsignet."), and warns that a `[pqsignet]` section of the config file is not
   recognized. On the other networks the help texts name `pqsignet` as well: the allowed values
   of `-chain`, the defaults of `-port`, `-rpcport` (also in `bitcoin-cli`) and `-bind`, the
   descriptions of `-signetchallenge` and `-signetseednode`, and the `chain` field in the help of
   `getblockchaininfo` and `getmininginfo`. On a node of main, testnet3, testnet4, the default
   signet or regtest, `loadtxoutset` with a snapshot made for `pqsignet` fails with "The network of the snapshot (pqsignet) does not match the network of this node
   (<network>).", where v32.1 fails with "This snapshot has been created for an unrecognized
   network. This could be a custom signet, a new testnet or possibly caused by data corruption."
9. `importdescriptors` takes the field `shrincs_stateful` in a request, and its help describes it.
   With `"shrincs_stateful": true` a request for a descriptor without `shrincs()` keys fails with
   "shrincs_stateful is only for descriptors with shrincs() keys". v32.1 ignores the field.
10. `help createwalletdescriptor` and `help getwalletinfo` show the option `shrincs_stateful` and
    the field `shrincs_signing` (Part 6) on every network, and `help createwalletdescriptor` also
    the optional result field `warnings` (Part 6; no result has it while `pqshrincs` is not
    active). `createwalletdescriptor` accepts
    `{"shrincs_stateful": false}` there, and refuses `true` while `pqshrincs` is not active
    ("shrincs_stateful is only for P2MR descriptors with a SHRINCS leaf, which the wallet makes
    while pqshrincs is active for the next block"). Where `pq` is not active (main, testnet3,
    testnet4 and signet) the address type `p2mr` does not exist, and
    `createwalletdescriptor "p2mr" {"shrincs_stateful": true}` fails first with "Unknown address
    type 'p2mr'", as in v32.1; the refusal above answers another address type there. The help of
    `migratetop2mr` (item 3) names the SHRINCS leaf on every network.
    On regtest with `pqshrincs` off, a wallet that has SHRINCS records (made or marked while it was
    active) still loads its state file and reconciles it with the database by the rules that
    apply while it is active (a state file older than the database makes the wallet
    stateless-only), and logs its mode. No wallet of v32.1 has such records. A wallet without them
    writes no state file and logs no SHRINCS line (`wallet_shrincs.py`
    `test_deployment_off_and_on`, which also loads a state file put back alone while it is off:
    that load makes the wallet stateless-only). A wallet without SHRINCS records does not open a
    `wallet.dat.shrincs` that is beside it (a file, or a FIFO), also after a `restorewallet` of a
    backup without SHRINCS records into a directory that holds one: the file stays as it was and
    no SHRINCS record is written. A backup with SHRINCS records restored there replaces that file
    with a stateless-only state of its own. On main, testnet3, testnet4 and signet, where
    `-vbparams` cannot make `pqshrincs` active, no wallet opens that file or writes a SHRINCS
    record, whatever it holds (`shrincsstate_tests_main/stray_state_file_left_alone_where_shrincs_cannot_be_active`).
11. Items 9 and 10 reach the RPC metadata on every network: `getopenrpcinfo` describes the field
    `shrincs_stateful` of `importdescriptors` and of the options of `createwalletdescriptor`, the
    result field `warnings` of `createwalletdescriptor` and the result field `shrincs_signing` of
    `getwalletinfo`; `help dump_all_command_conversions` has the entry
    `["createwalletdescriptor", 1, "shrincs_stateful", false]`. `getopenrpcinfo true`, which also
    lists hidden commands, has besides these the description of `migratetop2mr` of item 10.
    Nothing else in any of them differs from the main line before SHRINCS.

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

### Inputs that already have their witness

Signing for P2MR outputs is Part 3. As for any address, every wallet can pay to a P2MR address it
is given and can watch one that is imported with `addr()`. While the deployment is active for the
next block, an input that spends a P2MR output and already has its witness is checked and left as
it is by:

* `signrawtransactionwithkey` and `signrawtransactionwithwallet`: a valid witness is kept and the
  input is complete, an invalid one is reported with its script error. A wallet that can sign for
  the input (Part 3) signs it again in place of an invalid witness;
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
`bad-witness-nonstandard`. `testmempoolaccept` gives the answer of the mempool. In Phase B of the
`pqsunset` deployment (Part 4) the mempool also refuses every ECDSA and Schnorr signature: of the
commands above only `signrawtransactionwithwallet` and `walletprocesspsbt` apply that rule, and
they keep a valid witness of a Schnorr leaf without signing again and report the input as not
complete.

While the deployment is off, all of them treat the input as an undefined witness program, as
v32.1 does, with the one correction of difference 7: an input whose final witness the mempool
rejects is not complete, also in a PSBT that carries the whole previous transaction.
`combinerawtransaction` removes its witness. `bitcoin-tx` has no access to the state of the deployment and
always behaves as v32.1 does: its `sign` command removes the witness of a P2MR input. The
graphical interface does not pass the state of the deployment and treats these inputs as an
undefined witness program in the same way.

If the tip moves back over the activation height (a reorganisation of the block before the first
block with the rules), P2MR spends that were accepted stay in the mempool. They are valid in the
next block, in which the rules do not apply yet, and a new submission of the same spend is
rejected as non-standard until the rules apply again.

The `pq` deployment cannot be changed outside regtest by `-vbparams`, and the chain parameters of
the other five networks cannot be built with it changed by any other caller either.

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

## Part 3: Keys, descriptors, PSBT and the wallet

BIP 360 defines no key derivation, no descriptor and no PSBT fields. What this part describes is
this fork's own, and it will change when a BIP defines them. Nothing in it is a consensus or a
relay rule, and all of it is available only while the deployment is active.

### SLH-DSA keys from a BIP 32 key

An SLH-DSA key is made from the private key of a BIP 32 child key, so a wallet has no new secret
to store or to back up:

1. `I = HMAC-SHA512(key = "bitcoin-pq SLH-DSA-SHA2-128s", data = the 32 bytes of the private key)`
2. `SK.seed = I[0:16]`, `SK.prf = I[16:32]`, `PK.seed = I[32:48]`
3. The key pair is `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205, Algorithm 18). The
   public key is `PK.seed` followed by `PK.root`.

| Private key of the child | SLH-DSA public key |
|---|---|
| `01` 32 times | `c2c2241235f7a5539bbb85b9ef97ca72609212f0978cfa0538f8632a2b8ae261` |
| `fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140` | `906b9928fc6abe73bf21961f80985bfedfcbf4f0612465040c7e4ee71c9e0a1c` |
| `2b483c8355cdc225f3672038c93a23f0d4638ef7f1d9175e25f3d335443c132c` | `116db5f3755126ea2bb528e75d96195a72cb3a47c7b5e51aba02936255072033` |

A signature is `slh_sign` with an empty context string, in the deterministic variant, of the
signature message of Part 2.

The child is a hardened child of a key that is called the node here. **No public key of the node
or of a key above it is ever shown**, in a descriptor, a PSBT or an RPC answer: a quantum computer
gets the private key from a public key, and from the private key of the node or of a key above it
every SLH-DSA key below. The public keys of SLH-DSA keys cannot be derived from anything public.
Software without the private key of the node knows only the public keys it was given.

### Descriptors

`mr(TREE)` describes a P2MR output. `TREE` is written as the script tree of `tr()`; there is no
internal key. A leaf is one of:

| Leaf | Script | Key |
|---|---|---|
| `pk(KEY)` | `<32-byte key> OP_CHECKSIG` | An x-only key as in a leaf of `tr()` |
| `slh(HEX)` | `<32-byte key> OP_CHECKSLHDSA` | 64 hex characters: a fixed SLH-DSA public key |
| `slh(XPRV/path/*h)` | the same | The keys made from the hardened children of the node `XPRV/path`. With a hardened step in place of `*h`: one key. |
| `slh([origin]KEYID:CHAINCODE/*h)` | the same | The form of the line above without the private key: the HASH160 of the public key of the node and its chain code, in hex, after the key origin of the node. |
| `shrincs(HEX)` | `<48-byte key> OP_CHECKSHRINCS` | 96 hex characters: a fixed SHRINCS public key (Part 6) |
| `shrincs(XPRV/path/*h)` | the same | The SHRINCS keys made from the hardened children of the node `XPRV/path` (Part 6, SHRINCS keys from a BIP 32 key). With a hardened step in place of `*h`: one key. |
| `shrincs([origin]KEYID:CHAINCODE/*h)` | the same | As for `slh()`: the form of the line above without the private key. |

* A tree has at least two leaves ("mr() needs at least two leaves"): BIP 360 lets a tree be one
  leaf, and the mempool does not relay a spend of such an output.
* `mr()` is a top level function only, `slh()` and `shrincs()` are leaves of `mr()` only, and
  `musig()`, multipath keys, and other scripts are not allowed in a leaf.
* An extended public key in `slh()` or `shrincs()` is refused. A key in `pk()` that is the node of
  an `slh()` or a `shrincs()` key, above it or below it is refused, as far as the descriptor shows
  it. Three things show it:
  1. Key origins with one fingerprint, of which one path is the start of the other. A key that is
     written out counts as the start of a path as well: the extended key or the key in `pk()`,
     the extended key in `slh()` or `shrincs()` and each key from it to the node, and the node of
     the form without private key.
  2. The same key on both sides. On the side of `pk()` that is the extended key and each key on
     the fixed steps of its path (from an extended public key the steps that are not hardened);
     on the side of `slh()` or `shrincs()` the keys of the line above.
  3. The fingerprint of the key above it, which every extended key carries: the extended key in
     `pk()` is right below the node, or the extended key in `slh()` or `shrincs()` is right below
     a key of `pk()`.

  **Limit:** two keys that are more than one step apart and are written as different extended
  keys, without key origins of one master key, are not seen as related. Write both keys with
  their key origin.
* A descriptor without the private key of the node gives scripts only for the keys that are in the
  descriptor cache of the caller. `deriveaddresses` has none and fails for such a descriptor.
* A script is described as `mr(...)` when the signing provider knows its tree and all leaves are
  of the kinds of the table, and as `addr(...)` otherwise.
* An `slh()` key and a `shrincs()` key of one descriptor are not checked against each other.

`getdescriptorinfo`, `deriveaddresses`, `scantxoutset`, `scanblocks`, `getdescriptoractivity`,
`generatetodescriptor`, `generateblock`, `utxoupdatepsbt`, `descriptorprocesspsbt` and
`importdescriptors` read `mr()` while the deployment is active. Otherwise `mr` is not a
descriptor function, as in v32.1. A wallet reads the descriptors it
already has whatever the state of the deployment is. While `pqshrincs` is not active for the next
block, `importdescriptors` refuses a descriptor with a `shrincs()` key, and the wallet hands out
no address with a SHRINCS leaf; the other calls of the list read such a descriptor (Part 6, Known
limits).

### PSBT

What a P2MR input or output needs is carried in proprietary fields (BIP 174 type `0xFC`) with the
identifier `bitcoin-pq`. The key of a field is `0xFC`, the identifier with its length, the
subtype, and the key data.

| Map | Subtype | Key data | Value |
|---|---|---|---|
| Input | `0x00` leaf script | The control block | The script, then one byte of leaf version (as `PSBT_IN_TAP_LEAF_SCRIPT`) |
| Input | `0x01` SLH-DSA signature | The public key (32 bytes), then the leaf hash (32 bytes) | The signature: 7,856 bytes, or 7,857 with a hash type |
| Input | `0x02` SLH-DSA key origin | The public key | The number of leaf hashes, the leaf hashes, the fingerprint and the path (as `PSBT_IN_TAP_BIP32_DERIVATION`) |
| Input | `0x03` Merkle root | None | 32 bytes |
| Input | `0x04` SHRINCS signature | The public key (48 bytes), then the leaf hash (32 bytes) | The signature, of one of the 256 sizes of Part 6, or one byte more with a hash type |
| Input | `0x05` SHRINCS key origin | The public key (48 bytes) | As input `0x02` |
| Output | `0x00` script tree | None | For each leaf, depth first: one byte of depth, one byte of leaf version, the script with its length (as `PSBT_OUT_TAP_TREE`) |
| Output | `0x01` SLH-DSA key origin | The public key | As input `0x02` |

The signature and the key origin of a Schnorr leaf are in the fields that Taproot leaves use
(`PSBT_IN_TAP_SCRIPT_SIG`, `PSBT_IN_TAP_BIP32_DERIVATION`, `PSBT_OUT_TAP_BIP32_DERIVATION`).

* The fields stay proprietary fields: a PSBT is read, ordered and written as v32.1 does, and
  `decodepsbt` shows them under `proprietary`. While the deployment is not active nothing uses
  them.
* A field that is not well-formed is kept as it is and not used. Well-formed is: key data and
  value of the sizes above; a control block of `1 + 32 * m` bytes with `m` at most 128; a tree
  that a P2MR output can have; a key origin written in the one way that the writer writes it.
  One field is written over: who knows the tree of the output writes its Merkle root into the
  Merkle root field, whatever was there.
* `joinpsbts` removes the SLH-DSA signature fields of each input while the deployment is active,
  and its SHRINCS signature fields while `pqshrincs` is active too (Part 6), as it removes the
  other signatures of the input: they are for the transaction that the input came from. Leaf
  scripts, key origins, the Merkle root and fields of other subtypes stay. While the deployment is
  not active it keeps them all, as v32.1 does. A version 2 PSBT counts both signature fields as
  signatures: an input that would change its lock time is not added.
* A leaf script from a PSBT is used only if its control block shows that it is in the tree of the
  output that the input spends, and that the tree has more than one leaf. The Merkle root field
  is not what decides: another party cannot stop a signer with it. A signer makes signatures
  only for leaves of a tree that it has itself, from a descriptor: for a tree that only the PSBT
  names it signs nothing, and it adds no key origin.
* An input that spends a tree of one leaf is not signed and not completed from the fields: the
  consensus rules do not run the script of such a leaf, so nothing in the fields would be a
  signature.
* A signer signs through one kind of leaf (the Schnorr leaf, unless the wallet is set otherwise;
  set to the SHRINCS leaf, it signs a tree without one through its SLH-DSA leaf, Part 6). It
  never signs through another kind in its place. An input is complete as soon as there is a
  signature for a leaf of any kind. With signatures for more than one kind, the finalizer takes
  the witness of the kind it is set to: `finalizepsbt` the smallest one, the Schnorr leaf, and
  `walletprocesspsbt` the one of `-p2mrspend` (in Phase B of `pqsunset` the SLH-DSA leaf, or the
  SHRINCS leaf of a tree that has one, and a Schnorr signature alone does not complete the input
  there, Part 4).
  Without a signature of the kind it is set to, it takes the smallest witness of the other kinds:
  a Schnorr signature (not in Phase B), then a SHRINCS signature (while the rule of
  `OP_CHECKSHRINCS` applies, Part 6), then an SLH-DSA signature.
* The default hash type of a P2MR input is `SIGHASH_DEFAULT`.
* No field has a public key above an SLH-DSA or a SHRINCS key: a key origin is a fingerprint
  and a path.
* There is no output field for a SHRINCS key (Part 6, Not provided).

### Wallet addresses

A wallet has no P2MR addresses until it is asked: `createwalletdescriptor "p2mr"` adds two
descriptors, for receiving and for change. The wallet must have private keys and be unlocked.
After that `getnewaddress "" "p2mr"` and `getrawchangeaddress "p2mr"` give addresses. While the
deployment is not active, `p2mr` is not an address type ("Unknown address type 'p2mr'", as in
v32.1), and the options and help texts that list address types never list it.

An address is a tree of two leaves at depth 1. While `pqshrincs` is active for the next block
(by default on regtest and `pqsignet`), the wallet makes a tree of three leaves instead, with a
SHRINCS key beside the SLH-DSA key: see "Wallet: SHRINCS keys" in Part 6.

| Leaf | Key, with `c` 0 for receiving and 1 for change, and `coin` 0 on main and 1 elsewhere |
|---|---|
| `<key> OP_CHECKSIG` | The BIP 32 key `m/360h/coinh/0h/c/i` |
| `<key> OP_CHECKSLHDSA` | The SLH-DSA key made from the hardened child `i` of the node `m/360h/coinh/1h/ch` |

```
mr({pk([fingerprint/360h/coinh/0h]XPUB/c/*),slh([fingerprint/360h/coinh/1h/ch]KEYID:CHAINCODE/*h)})
```

* The descriptor has the extended public key of `m/360h/coinh/0h`, which is not above the node.
  The wallet stores the private keys of that key and of the node for these descriptors, not the
  master private key.
* **Limit:** the SLH-DSA keys are made from the same master key as the keys of the other
  descriptors of the wallet. The wallet file holds the master extended public key without
  encryption, and `gethdkeys` prints it. Who has either and a quantum computer gets every key of
  the wallet, the SLH-DSA and SHRINCS keys included. The output scripts, the transactions, `listdescriptors`
  and PSBTs do not give it. Two more places give a public key at or above a node. The wallet
  file holds the public key of each node without encryption, because a wallet stores a private
  key under its public key: that is so in an encrypted wallet, and in a wallet that has no
  master key because it got its P2MR descriptors from `importdescriptors`. And an unlocked
  wallet answers `derivehdkey` with the extended public key at whatever path it is asked for,
  the path of a node included.
* Each SLH-DSA public key is stored when it is made, since nothing public gives it. Making one
  takes 9 ms: `createwalletdescriptor "p2mr"` takes about 19 s with the default key pool of
  1,000 (2,000 keys), and about 55 s for the tree of three leaves (Part 6, measured). A locked wallet gives out the addresses whose keys it has made, and then reports that
  the key pool ran out. A copy of the wallet without private keys (`exportwatchonlywallet`) knows
  the same addresses and cannot make more. The descriptors without private keys cannot be
  imported into another wallet.
* `listdescriptors true` gives the descriptors with the private keys; imported into another
  wallet they give the same addresses. A backup from before the wallet had P2MR addresses finds
  them again with `createwalletdescriptor "p2mr"` and a rescan, as long as the wallet was not
  encrypted in between: `encryptwallet` gives a wallet a new master key, and with it new P2MR
  descriptors, as it does for the other address types. As for every descriptor, a rescan looks
  as many addresses past the last one it found as the key pool holds (`-keypool`, 1,000 unless
  set). If more addresses in a row were given out and never paid to, the payments after them
  are not found: make the key pool larger with `keypoolrefill` and rescan again.
* While the deployment is not active, a wallet that has P2MR descriptors loads, counts its P2MR
  coins in its balance and does not spend them: they are listed as not solvable. As with any
  coin that a wallet has no solving data for, a payment fails with "Missing solving data for
  estimating transaction size" when coin selection takes such a coin, and `sendall` fails: lock
  the P2MR coins with `lockunspent` to pay from the others. The same holds while the deployment
  is active for a coin whose tree has no leaf of the kind that `-p2mrspend` names (with
  `shrincs`, neither a SHRINCS nor an SLH-DSA leaf).

### Wallet spending

A wallet spends its P2MR coins through the kind of leaf that `-p2mrspend` names: the Schnorr leaf
(the default, `schnorr`), or the SLH-DSA leaf when it is started with `-p2mrspend=slhdsa`. With
`-p2mrspend=shrincs`, while `pqshrincs` is active, it spends a coin whose tree has a SHRINCS leaf
through that leaf and any other coin through its SLH-DSA leaf; while `pqshrincs` is not active it
spends no P2MR coin (Part 6, Wallet: spending through SHRINCS). The option decides the
signature and the size that the fee is set for, except in Phase B of `pqsunset`, where the wallet
uses the SLH-DSA leaf, or the SHRINCS leaf of a tree that has one (Part 4). The table is for the
tree of two leaves; in the tree of three leaves the SLH-DSA leaf is at depth 2, so its control
block is 65 bytes and an input through it weighs 32 more:

| Leaf | Witness | Weight of an input | Size that the fee is set for |
|---|---|---|---|
| Schnorr | A signature of 64 bytes, the script of 34 bytes, the control block of 33 bytes | 299 | 75 vB |
| SLH-DSA | A signature of 7,856 bytes, the same two | 8,093 | 2,024 vB |

* A transaction of standard size has room for 49 inputs with an SLH-DSA signature. With 50 the
  wallet answers "Transaction too large".
* The change of a transaction that a wallet with P2MR descriptors makes goes to a P2MR address
  while the deployment is active, unless `-changetype` or `change_type` say otherwise (in Phase A
  of `pqsunset` whatever they say, Part 4).
  `change_type` takes `p2mr`. `getrawchangeaddress` without a type gives an address of the type
  it gave before the wallet had P2MR descriptors (in Phase A of `pqsunset` a P2MR address).
* **Limit:** a transaction that is funded under one value of `-p2mrspend` and signed under
  another pays the fee of the wrong leaf: for each such input up to 27 times too little for an
  SLH-DSA witness, or that much too much for a Schnorr witness. This can happen with
  `fundrawtransaction` or `walletcreatefundedpsbt` when the transaction is signed after a
  restart with the other value, or by another node.
* Signing an input that spends a P2MR address of the wallet through the Schnorr leaf makes no
  SLH-DSA private key.
* For a P2MR input that is not the wallet's, the wallet does not know the size: give it with
  `input_weights`. `solving_data` does not take an `mr()` descriptor.
* `signrawtransactionwithkey` cannot sign a P2MR input: it has no way to be told the script tree.

### Moving coins to P2MR addresses

`migratetop2mr ( {"dry_run": true, "fee_rate": n, "max_inputs": 200} )` moves the coins of a
wallet to P2MR addresses of the same wallet.

1. It refuses while the deployment is not active, for a wallet without P2MR descriptors, for a
   wallet without private keys and for a locked wallet. With `"dry_run": false` it also refuses
   for a wallet that does not broadcast its transactions (`-walletbroadcast=0`).
2. Without `"dry_run": false` it sends nothing and answers what it would send. It makes and signs
   the same transactions, drops them, and gives their addresses back to the wallet: the next
   call names the same addresses. Taking an address fills the key pool up, as every call for an
   address does, so a dry run can make keys and store them.
3. It moves the coins that are confirmed, not locked with `lockunspent`, not at a P2MR address
   already, not a block reward of fewer than 101 confirmations, and worth a transaction of their
   own at the fee rate (the fee of a transaction with that one input, plus the least amount that
   an output may hold). The oldest coins go first.
4. Each transaction spends at most `max_inputs` coins and pays everything, less the fee, to one
   new change address of the P2MR type. There is no other output.
5. **Before a transaction is made, the wallet signs a spend of a made-up output of that address
   through the Schnorr leaf, one through the SLH-DSA leaf and, if the address's tree has a
   SHRINCS leaf, one through that leaf, and checks each witness against the rules** (for the
   SHRINCS leaf, the rules of Part 6; that signature is stateless and uses no one-time key). If
   any fails, nothing goes to that address: a tree without an SLH-DSA leaf is never a
   destination.
6. It stops at the first transaction that cannot be made, and at the first one that the mempool
   of the node does not take. If one was sent before, the answer lists what was sent and has the
   reason in `error`; otherwise the reason is the error of the call. A transaction that the
   mempool did not take is in the wallet and is named in the reason: its address is not given
   out again, the wallet sends it again later, and `abandontransaction` gives its coins back.

The answer is `{"transactions": [{"txid", "inputs", "amount", "fee", "address"}], "remaining",
"complete", "dry_run"}`: `remaining` counts the coins of the wallet that are not at a P2MR
address after these transactions, whatever the reason, and `complete` says that there is none.
A coin that only a wallet transaction outside the mempool spends is such a coin. `complete` says
nothing about the coins that are at a P2MR address already.

One output a transaction links the coins that are moved together to each other, for everyone
who reads the chain. A coin that the wallet cannot sign for alone stops the call at its
transaction, in a dry run too; lock it to leave it out.

### Not provided

* External signers and hardware wallets: they do not pass the state of the deployment and treat
  P2MR inputs as v32.1 does. The wallet finalizes what such a signer returns with the state of the
  deployment, also in `bumpfee` (`wallet_signer.py`, `test_bumpfee_p2mr`, with the repository's
  mock signer). In Phase B of `pqsunset`, `bumpfee` refuses what such a signer signed through a
  Schnorr leaf with "Transaction incomplete. Try psbtbumpfee instead.", as `send` reports it
  incomplete; it commits nothing and leaves the replaced transaction as it is
  (`test_bumpfee_p2mr_phase_b`).
* The graphical interface signs and sizes P2MR inputs through the wallet, with the wallet's own
  state of the deployment and `-p2mrspend`, as the RPCs do (it passes no rules, and the wallet
  reads its own). It signs a SHRINCS leaf only statelessly (Part 6, Wallet: spending through
  SHRINCS, item 5; `spend_tests/shrincs_gui_signs_stateless`; the other leaves by reading the
  code, not tested). Its receive tab offers no P2MR address type (Part 4, Not provided), and its
  coin control dialog has no size for a P2MR input: for a witness program of version 2 it throws
  "Trying to spend future segwit version script", as in v32.1 (by reading the code, not tested).
* Miniscript, multisignature scripts or a leaf that needs both kinds of signature inside `mr()`.
* A choice of the leaf for one transaction or one coin.
* `analyzepsbt` gives no size and no fee estimate for a P2MR input that is not signed yet.
* `bitcoin-tx` does not sign for P2MR outputs.

### Tests

| What | Where |
|---|---|
| Key derivation: the three vectors above, computed by the Python implementation; signing and verifying | `src/test/pqkey_tests.cpp` |
| Descriptors: parsing and printing, the scripts of the BIP 360 vectors, every refusal, the descriptor cache, sizes by kind of leaf, no public key above an SLH-DSA key in any form | `src/test/p2mr_descriptor_tests.cpp` |
| Signing through each kind of leaf; no signing through the other kind, for a tree that is not known, or with the rules off | `src/test/p2mr_sign_tests.cpp` |
| PSBT fields: each field read and written, fields that are not well-formed, combining, finalizing | `src/test/p2mr_psbt_tests.cpp` |
| Descriptors and PSBT through the RPCs, with the deployment on and off | `test/functional/feature_p2mr.py` |
| The wallet: addresses, the keys of BIP 32, locked and encrypted wallets, copies, restarts, spending through each leaf, fees, change, 49 and 50 inputs, deployment off | `test/functional/wallet_p2mr.py` |
| The check that a P2MR address can be spent from through each of its leaves (three-leaf trees: Part 6, Tests); no SLH-DSA private key to sign through the Schnorr leaf, nor a SHRINCS private key (three-leaf trees) | `src/wallet/test/scriptpubkeyman_tests.cpp` |
| `migratetop2mr`: refusals, dry run, 30 coins of four address types in three transactions, coins that stay, a failure after the first transaction, a backup from before and one with a row of unused addresses, an address that cannot be spent from, a coin that cannot be signed for, coins that only count, a wallet that does not broadcast, transactions that the mempool refuses | `test/functional/wallet_p2mr_migrate.py` |
| Fuzz targets `descriptor_parse`, `psbt` and `script_sign` cover `mr()`, the fields and the signer | `src/test/fuzz/` |
| SHRINCS keys, `shrincs()`, the SHRINCS PSBT fields and the wallet's SHRINCS leaf | Part 6, Tests |

## Part 4: Sunset of ECDSA and Schnorr signatures

[BIP 361](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) (Draft, Informational,
read 2026-12-04) sunsets ECDSA and Schnorr signatures in two phases after a post-quantum output
type exists. Phase A disallows "sending of any funds to quantum-vulnerable addresses". Phase B
restricts "ECDSA/Schnorr spends by encumbering them with a quantum-safe rescue protocol". The BIP
fixes two numbers: Phase A starts 160,000 blocks after activation, and Phase B two years after
Phase A. It does not specify the rescue protocol.

This fork implements Phase A, and Phase B, freeze only; the rescue protocol of BIP 361 is not
specified. Without it, Phase B is a freeze: from its first block, a coin that can only be spent
with an ECDSA or Schnorr signature cannot move at all. That includes every P2PK, P2PKH and P2WPKH
coin, and every multisig or Taproot coin whose scripts all need such a signature. A P2MR coin
moves through its SLH-DSA leaf, or through its SHRINCS leaf (Part 6).

Everything else in this part is this fork's decision. The decisions are listed with their reasons
under Decisions (E1 to E8; the tests cite these numbers). The rules exist on regtest only, and
only when they are turned on there.

### Deployment

The sunset rules are a second version bits deployment named `pqsunset` (bit 4).

| Network | State |
|---|---|
| main, testnet3, testnet4, signet, pqsignet | Never active |
| regtest | Never active. Turn on with `-vbparams=pqsunset:<start>:<timeout>`; `-vbparams=pqsunset:-1:9223372036854775807` makes it active from the genesis block. Signalling uses periods of 144 blocks and a threshold of 108. |

`-vbparams` cannot change the `pqsunset` deployment on any other network, and `-pqsunsetphasea`
and `-pqsunsetphaseb` cannot be used there: the node refuses to start ("The pqsunset deployment
can only be changed on regtest."). The chain parameters of those networks cannot be built with
the deployment changed by any other caller either.

While the deployment is never active, which is the default everywhere, no RPC output differs.
Where `-vbparams` has scheduled it, `getdeploymentinfo` lists it, and `getblocktemplate` lists
it in `vbavailable` while it is `started` or `locked_in` and in `rules` while it is active. Unlike
`pq`, `getblocktemplate` names it `!pqsunset` (BIP 9), because Phase A restricts the coinbase,
which the mining client builds itself: while the deployment is active, a call whose `rules` do not
include `pqsunset` fails with "Support for 'pqsunset' rule requires explicit client support", and
while it is `started` or `locked_in` such a call gets a `version` without bit 4. A block proposal
(`"mode": "proposal"`) needs no `rules`: the block is checked against the rules of its height. No
RPC and no RPC field reports the phase: it follows from the heights below. Only the
`script_flags` that `getdeploymentinfo` lists for a block of Phase B include `PQ_SUNSET` (see
Phase B below).

### Phases

H is the height of the first block for which `pqsunset` is active. For a deployment that is
always active H is 0.

| Phase | First block | On regtest |
|---|---|---|
| A | H + 160,000 | `-pqsunsetphasea=<blocks>` replaces 160,000 |
| B | H + 160,000 + 105,120 (105,120 blocks are two years of 10-minute blocks) | `-pqsunsetphaseb=<blocks>` replaces 105,120 |

Each phase applies to its first block and to every block after it; Phase B includes the rules of
Phase A. The genesis block is in no phase, so with a delay of 0 the first block of the phase is
block 1. The two options take a number from 0 to 2,147,483,647. On regtest another value stops
the node at startup with "Invalid value (<value>) for -pqsunsetphasea=<blocks>." (or
`-pqsunsetphaseb`), also while the deployment is not turned on. A C++ caller of
`CChainParams::RegTest` that sets a negative delay gets the error "The pqsunset phase delays must
not be negative." The public interface of the kernel library cannot set a delay.

The sunset rules apply to a block only if the `pq` deployment is active for that block too. While
`pq` is not active a P2MR output can be spent by anyone, so requiring new outputs to be P2MR would
make no sense. A node with `pq` off and `pqsunset` on enforces no sunset rule. When `pq` becomes
active after the first block of a phase, that phase applies from the first block for which `pq`
is active. That can be Phase B, with no block of Phase A before it.

### Phase A: new outputs must be post-quantum

In a block of Phase A or Phase B, every output of every transaction, the coinbase included, must
be one of:

* a witness program of version 2 to 16, of any length that makes it a witness program (2 to 40
  bytes): P2MR and the undefined versions 3 to 16;
* a provably unspendable script: one that starts with `OP_RETURN`, or one longer than 10,000
  bytes.

Any other output makes the block invalid with `bad-txns-pqsunset-output`. Witness versions 0 and
1 (P2WPKH, P2WSH, P2TR and pay-to-anchor) are refused, and so is every other script that is not a
witness program (P2PK, P2PKH, P2SH, bare multisig, an empty script). The witness commitment of the
coinbase is an `OP_RETURN` output and stays allowed.

Versions 3 to 16 stay allowed because a later soft fork cannot allow again what Phase A refuses:
refusing them would end every future output type. Pay-to-anchor outputs (version 1, two bytes)
cannot be created in Phase A, so zero-fee package relay that depends on them stops working.

The rule restricts outputs only: a coin created before Phase A, of any type, can still be spent
in Phase A into an allowed output.

### Phase A in the mempool and in mining

While the next block is in Phase A or Phase B, the mempool refuses a transaction with an output
that the rule refuses, with the reject reason `bad-txns-pqsunset-output`, also with
`-acceptnonstdtxn`. When a block makes the next block the first one of Phase A, whether it is
connected normally or in a reorg, the transactions in the mempool with such an output are removed,
with their descendants; other transactions stay. The removal reason is `reorg`, the reason for
the other transactions that a new tip makes invalid. Transactions of disconnected blocks return to
the mempool only if the next block allows them. A block template for a block of Phase A therefore
never holds a transaction with such an output.

`generatetoaddress`, `generatetodescriptor` and `generateblock` fail when they pay a script that
the rule refuses, and `generateblock` also when one of its transactions has such an output. The
error starts with "TestBlockValidity failed: bad-txns-pqsunset-output", and the block that fails
is not mined. A call of `generatetoaddress` or `generatetodescriptor` for several blocks keeps the
blocks it mined before that one: at the tip two blocks before Phase A, a call for two blocks mines
the last block before Phase A and then fails, and its answer is the error, not that block's hash.

The block template of `getblocktemplate` has a placeholder coinbase that pays `OP_RETURN` instead
of `OP_TRUE`, because Phase A refuses an `OP_TRUE` output; the client builds its own coinbase, and
the answer of `getblocktemplate` does not change. The mining interface for IPC clients
(`createNewBlock`) keeps the placeholder `OP_TRUE`, and its options have no field for another
coinbase output script, so in Phase A every such call fails (see Not provided).

### The wallet in Phase A

While the next block is in Phase A or Phase B, the wallet makes no output that the rule refuses:

* A payment to such an output fails before anything is signed or sent, with "This output type is
  not allowed after Phase A of the pqsunset deployment". This holds for `sendtoaddress`,
  `sendmany`, `send`, `sendall`, `fundrawtransaction` and `walletcreatefundedpsbt`, and for a
  change address given with `changeAddress` or `change_address`. It holds for `bumpfee` and
  `psbtbumpfee` too: their replacement pays the outputs given with `outputs`, or else those of
  the transaction it replaces, its change address included, so without `outputs` a transaction
  made before Phase A with an output or change of a refused type cannot be bumped (see Known
  limits; not tested). One exception (not tested): without `original_change_index`, of several outputs to the wallet's own
  change addresses, among the outputs of the transaction it replaces or among those given with
  `outputs`, the replacement keeps only the last as change and drops the others (as before
  Phase A). If only a dropped one is of a refused type, the bump succeeds. With
  `original_change_index` only that output is change; the other outputs to change addresses are
  paid as they are, and the rule applies to them. `OP_RETURN` data outputs stay allowed.
* Change that the wallet chooses goes to a P2MR address, whatever `-changetype` or `change_type`
  say. A wallet without P2MR descriptors has no such address: a transaction that needs change
  fails with "Change must be P2MR after Phase A of the pqsunset deployment: run
  createwalletdescriptor "p2mr"". A change address given with `changeAddress` or `change_address`
  may be of any type that the rule allows, a witness program of version 3 for example, also in a
  wallet without P2MR descriptors.
* `getnewaddress` and `getrawchangeaddress` without a type give a P2MR address, whatever
  `-addresstype` and `-changetype` say. With another type they fail with the error for outputs
  above. In a wallet without P2MR descriptors `getnewaddress` fails with "Addresses must be P2MR
  after Phase A of the pqsunset deployment: run createwalletdescriptor "p2mr"" and
  `getrawchangeaddress` with the error for change. The wallet applies this rule wherever it makes
  a new address, the graphical interface included (see Not provided). A wallet with no keys at
  all, a blank wallet, fails with "Error: This wallet has no available keys" first, as before
  Phase A.
* `migratetop2mr` works as before Phase A: it pays only P2MR addresses.

The wallet still spends coins of every type in Phase A, as the rule allows.
`signrawtransactionwithwallet` and `walletprocesspsbt` do not judge outputs: they sign, and report
as complete, a transaction that pays an output the rule refuses, as they do for a dust output, and
the mempool refuses it with `bad-txns-pqsunset-output`.

### Phase B: ECDSA and Schnorr signatures (freeze only)

The script rule of Phase B fails a script, with the script error "ECDSA and Schnorr signatures are
no longer accepted", when:

* `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKMULTISIG`, `OP_CHECKMULTISIGVERIFY` or
  `OP_CHECKSIGADD` is executed with a signature that is not empty, in a script in which the
  opcode is defined: `OP_CHECKSIG` and `OP_CHECKSIGVERIFY` in every script (scriptSig,
  scriptPubKey and P2SH redeem scripts, witness v0 scripts, tapscript and P2MR leaves),
  `OP_CHECKMULTISIG(VERIFY)` outside tapscript and P2MR leaves, and `OP_CHECKSIGADD` only in
  them. Elsewhere these opcodes fail the script with the error they have without the rule.
  For `OP_CHECKMULTISIG(VERIFY)` it holds when any of the signatures the opcode takes is not
  empty, also one that the opcode would not reach; the extra element that the opcode removes is
  not a signature. The rule comes before every check of the signature or the public key, so the
  result does not depend on the key: in tapscript a non-empty signature for a public key of an
  unknown type, which succeeds without a check today, fails too;
* a Taproot output is spent through its key path.

An empty signature keeps the result it has without the rule: the check fails and the script goes
on. Hash locks, timelock branches, `<empty> <key> OP_CHECKSIG OP_NOT` and 0-of-n `OP_CHECKMULTISIG`
therefore stay spendable, by whoever knows the rest of the witness. An opcode that is not executed
(in a branch of `OP_IF` that is not taken) is not affected. `OP_CHECKSLHDSA` and `OP_CHECKSHRINCS`
(Part 6) are not affected, and neither are scripts that are not executed: Taproot leaves of an unknown version, P2MR leaves at
depth zero, and tapscripts with an `OP_SUCCESSx` opcode.

The script verification flag `SCRIPT_VERIFY_PQ_SUNSET` (name `PQ_SUNSET`) implements this rule.
Like every new rule it only makes spends invalid: every spend that is valid with the flag is
valid without it.

### Phase B in blocks, the mempool and mining

Every block of Phase B is checked with `SCRIPT_VERIFY_PQ_SUNSET`: a block with a spend that the
rule refuses is invalid with `block-script-verify-flag-failed (ECDSA and Schnorr signatures are no
longer accepted)`. `getdeploymentinfo` lists `PQ_SUNSET` in the `script_flags` of such a block,
and of no other. With `pq` off no block is in Phase B, so no block is checked with the flag.

While the next block is in Phase B, the mempool checks every transaction with the flag, also with
`-acceptnonstdtxn`, and refuses a spend that the rule refuses with
`mempool-script-verify-flag-failed (ECDSA and Schnorr signatures are no longer accepted)`, as it
refuses every other spend that is invalid for the next block. The second check of the mempool,
against the rules of the tip, adds the flag too, so a transaction accepted when the tip is the last
block before Phase B is stored in the script cache with the flags of the first block of Phase B,
unless `pq` also starts at that block (see Known limits). Results stored with other flags are not
used for a block of Phase B.

When a block makes the next block the first one of Phase B, whether it is connected normally or in
a reorg, and also when no block of Phase A came before, the mempool is emptied, valid transactions
included, with the removal reason `reorg`. Wallets broadcast again what is still valid on their
usual schedule, 12 to 36 hours later, or at restart. This happens each time a block at that height
is connected: a reorg that replaces it empties the mempool again. Transactions of disconnected
blocks return to the mempool only if the next block allows them: a spend without an ECDSA or
Schnorr signature returns, one with such a signature does not. After a reorg to a tip that makes
the next block one before Phase B, the transactions of the disconnected blocks return to the
mempool as for any reorg, and spends with a signature are accepted again. Disconnecting only the
first block of Phase B leaves the next block in Phase B, and such spends stay refused. A block
template for a block of Phase B therefore never holds a transaction that the rule refuses, and the
generate RPCs do not fail because of one.

### The wallet in Phase B

While the next block is in Phase B, the wallet keeps the rules of Phase A above, and:

* It signs every input that spends a P2MR output through the SLH-DSA leaf, or through the SHRINCS
  leaf when the output's tree has one and `pqshrincs` is active (Part 6, Wallet: spending through
  SHRINCS), whatever `-p2mrspend` says, and sets the fee of a transaction for the witness of that
  leaf (Part 3, Wallet spending). Started with `-p2mrspend=schnorr`, it pays the fee of that
  witness, never that of the Schnorr leaf. `walletprocesspsbt` also finalizes an input that has
  signatures for both kinds of leaf with that leaf.
* A coin outside P2MR is frozen. No command selects it (`sendtoaddress`, `sendmany`, `send`,
  `sendall`, `fundrawtransaction` and `walletcreatefundedpsbt`, also with `add_inputs`), so a
  payment that only such coins could fund fails with "Insufficient funds"; `sendall` without
  `inputs` fails with its own error for that case, "Total value of UTXO pool too low to pay for
  transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option.", or
  with `send_max` true "Total value of UTXO pool too low to pay for transaction, try using lower
  feerate." (neither error is tested).
  Named as an input of `send`, `fundrawtransaction`, `walletcreatefundedpsbt` or `sendall`, or as
  an input of the transaction that `bumpfee` or `psbtbumpfee` replaces, it is refused with "Coins
  outside P2MR addresses cannot move after Phase B of the pqsunset deployment". With `send`,
  `fundrawtransaction`, `walletcreatefundedpsbt` and `psbtbumpfee` this holds for every named input
  outside P2MR, also one that is not the wallet's and one whose script needs no signature, which
  the script rule allows (see Known limits). `sendall` refuses an input that is not the wallet's
  with "Input not found. UTXO (<txid>:<n>) is not part of wallet.", and `bumpfee` a transaction
  with such an input with "Transaction contains inputs that don't belong to this wallet", in every
  phase. `migratetop2mr` fails with the same error while the wallet has such a coin, also in a dry
  run; a wallet without P2MR descriptors gets the error for that first ("This wallet has no P2MR
  addresses. Make them with createwalletdescriptor "p2mr" first.").
* `listunspent` lists such a coin with `spendable: false`. Its help text still says that the
  field is always true, which holds whenever the next block is not in Phase B.
* `signrawtransactionwithwallet` and `walletprocesspsbt` report a transaction as complete only if
  the mempool would accept its scripts. `signrawtransactionwithwallet` gives an input with an ECDSA
  or Schnorr signature, a P2MR input through its Schnorr leaf included, the error "ECDSA and
  Schnorr signatures are no longer accepted"; `walletprocesspsbt` answers `"complete": false` and
  returns no `hex`. When the previous output of one input is missing,
  `signrawtransactionwithwallet` reports that ("Input not found or already spent") and not the
  Phase B error for the other inputs; the transaction is incomplete either way. An input that
  already holds a valid witness of the Schnorr leaf of a P2MR output is not signed again: it keeps
  that witness and is not complete. A Schnorr signature that a PSBT holds for a P2MR input, not yet
  made into a witness, stays in the PSBT and does not complete the input: `walletprocesspsbt` signs
  the input through the SLH-DSA leaf, or the SHRINCS leaf of a tree that has one while `pqshrincs`
  is active, if the wallet can, and makes the witness of that leaf; with `finalize` false it adds
  that signature to the PSBT and makes no witness (not tested). The commands
  that sign and send (`sendtoaddress`, `sendmany`, `send`, `sendall`, `bumpfee`) make no such
  transaction.

Each wallet command that makes, funds or signs a transaction (`sendtoaddress`, `sendmany`, `send`,
`sendall`, `bumpfee`, `psbtbumpfee`, `fundrawtransaction`, `walletcreatefundedpsbt`,
`walletprocesspsbt`, `signrawtransactionwithwallet`, `migratetop2mr`), and `listunspent`, reads the
phase of the next block once, when it starts, and follows that phase to the end. A block that
changes the phase while the command runs does not change it: the fee is set for the leaf that the
transaction is signed through, and the change is of a type that the phase allows. Such a
transaction is one of the phase before the block, and the mempool refuses it if the new phase
refuses it (see Known limits).

### Decisions

| # | Decision | Reason | Cost |
|---|---|---|---|
| E1 | Phase B without a rescue protocol is a freeze. | The rules are on regtest only and off by default, and Phase B shows what the BIP does to wallets only if it exists. The alternative was Phase A alone, until the BIP specifies the protocol. | A freeze is stricter than the Phase B that the BIP describes; it is not a proposal to confiscate coins. |
| E2 | Phase A allows witness versions 2 to 16 of any valid length and provably unspendable scripts, and nothing else. | Phase A stops new coins from going to output types that have no post-quantum way to be spent: witness versions 0 and 1 and every script that is not a witness program. A P2SH or P2WSH output does not show its script, so the rule goes by output type, and P2MR is the only defined type with a post-quantum leaf. A P2MR output may still have a Schnorr leaf; Phase B stops that leaf from being used. Versions 3 to 16 stay open because a later soft fork cannot allow again what Phase A refuses. An unspendable output holds no coin that a key could take. | Pay-to-anchor outputs become impossible, and zero-fee package relay that depends on them stops working. |
| E3 | Phase B fails the five signature opcodes when one is executed with a non-empty signature, and every Taproot key path spend; an empty signature keeps today's result; `OP_CHECKSLHDSA` and `OP_CHECKSHRINCS` are not affected. | Every ECDSA or Schnorr signature that these opcodes check is non-empty, and the key path is a Schnorr signature. An empty signature proves nothing and can only make a check fail, so keeping its result keeps every script whose spend needs no signature (hash locks, timelocks, 0-of-n) spendable. | Coins behind "empty signature means false" branches stay spendable by whoever knows the rest of the witness. |
| E4 | Phases count from the first block for which `pqsunset` is active: Phase A 160,000 blocks after it, Phase B 105,120 blocks after that. Regtest options replace both numbers. | The BIP counts from activation; it gives Phase B in years, and 105,120 blocks are two years of 10-minute blocks. A block height is known in advance. The options make the phases reachable in tests. | None on regtest. |
| E5 | The sunset rules apply to a block only if `pq` is active for it too. | Without `pq` a P2MR output can be spent by anyone, so forcing every output into one would hand the coins to anyone. | A node with `pq` off and `pqsunset` on enforces nothing. |
| E6 | At the start of Phase A the mempool drops the transactions with a refused output and their descendants; at the start of Phase B it is emptied. | A miner never builds an invalid block from the mempool, and the generate RPCs do not fail. In Phase A the refused transactions are found from their outputs alone; in Phase B any spend can be refused, and emptying needs no script to be run again. | Valid spends, SLH-DSA ones included, are dropped at Phase B and must be broadcast again. |
| E7 | `-vbparams=pqsunset` is refused outside regtest. No new RPC and no new RPC field. | A node that enforced these rules where the network does not would leave it. While the deployment is never active, every RPC answers as before. | A user computes the phase heights from E4 by hand. |
| E8 | The wallet makes no refused output and makes change and new addresses P2MR from Phase A; in Phase B it signs P2MR through the SLH-DSA leaf (the SHRINCS leaf of a tree that has one while `pqshrincs` is active, Part 6) whatever `-p2mrspend` says and treats coins outside P2MR as not spendable. | The wallet does not hand out an address that cannot be paid, or make a transaction that the mempool refuses. | A wallet without P2MR descriptors cannot receive or make change after Phase A until `createwalletdescriptor "p2mr"` is run; the error says so. |

### Differences from BIP 361

* **Phase B, freeze only; the rescue protocol of BIP 361 is not specified.** The BIP restricts
  ECDSA and Schnorr spends by a rescue protocol, so that their owners can still move them. Here
  they cannot: Phase B is a freeze (E1).
* The BIP does not say which outputs are quantum-vulnerable. Here Phase A allows only witness
  versions 2 to 16 and provably unspendable scripts. Witness versions 3 to 16 stay open (E2).
* Pay-to-anchor becomes impossible in Phase A, which the BIP does not mention.
* The BIP gives Phase B as "2 years after Phase A activation" (its abstract: a flag day five years
  after activation). Here it is a block height, 105,120 blocks after the first block of Phase A
  (E4).
* The BIP describes a series of soft forks that follows a post-quantum output type, and does not
  say how they activate. Here one version bits deployment carries both phases at fixed distances
  (E4), applies only while `pq` is active (E5), and is never active outside regtest.
* The script rule of Phase B (which opcodes, empty signatures, the Taproot key path) is this
  fork's (E3). The BIP says only that nodes "tighten requirements on verification of
  ECDSA/Schnorr".

### Not provided

* Activation outside regtest. On main, testnet3, testnet4, signet and pqsignet the deployment is
  never active, and nothing can change that (Deployment above).
* An Hourglass rule for P2PK. BIP 361 says that it is compatible with an "Hourglass" style BIP for
  spending P2PK coins, which its authors support because no rescue protocol is known for P2PK.
  Here P2PK coins freeze in Phase B like the others.
* An RPC or RPC field that reports the phase (E7).
* Mining through IPC in Phase A. The options of `createNewBlock` have no field for a coinbase
  output script, so its template pays the placeholder `OP_TRUE`, which Phase A refuses, and every
  call fails. `getblocktemplate` is not affected.
* The graphical interface beyond the address rule. Its receive tab offers no P2MR address type:
  in Phase A it asks to unlock an encrypted wallet and then shows "Could not generate new <type>
  address", without the text of the rule. External signers and hardware wallets do not know the
  phase.
* Node-side commands that know the phase. `signrawtransactionwithkey`, `finalizepsbt`,
  `analyzepsbt`, `combinerawtransaction` and `descriptorprocesspsbt` sign, finalize or judge
  inputs without a wallet and answer as they do before Phase B: they report an input signed with
  ECDSA or Schnorr as complete (for a PSBT whose inputs are all finalized, `analyzepsbt` names
  `extractor` as the next role), and the mempool refuses the transaction. `testmempoolaccept`
  gives the answer of the mempool. `bitcoin-tx` does not know the phase either.
* The kernel library and `bitcoin-chainstate`. The public script verification flags of the
  kernel library cannot express the rules of this fork, and `bitcoin-chainstate -regtest` cannot
  be given a sunset schedule, so neither can check a regtest chain that one applies to.

### Known limits

* `getbalances` and `getbalance` still count frozen coins, a confirmed one under `mine.trusted`:
  the balance is what the wallet holds, not what it can spend.
* The wallet freezes more than the script rule does (E8): in Phase B `send`,
  `fundrawtransaction`, `walletcreatefundedpsbt` and `psbtbumpfee` refuse every input outside
  P2MR, also an external one whose script needs no signature, such as a hash lock or a timelock
  branch, which the script rule allows (E3).
* A P2MR coin cannot move in Phase B unless the wallet can sign through the leaf that Phase B
  chooses for its tree: the SHRINCS leaf of a tree that has one while `pqshrincs` is active, and
  otherwise an SLH-DSA leaf, also for a coin of the tree of three leaves whose descriptor gives the
  wallet the SLH-DSA private key and not the SHRINCS one (Part 6, Wallet: spending through
  SHRINCS, item 1; `wallet_pqsunset.py` `test_shrincs_in_phase_b`). If the
  wallet knows no such leaf (the tree has none, or the wallet lacks its data), it treats the coin
  as Part 3 treats a coin without a leaf of the kind that `-p2mrspend` names:
  `listunspent` shows it as not solvable, a payment whose coin selection takes it fails with
  "Missing solving data for estimating transaction size", and one that names it as an input
  fails with "Not solvable pre-selected input" and the outpoint. If the wallet knows the leaf but
  not its private key, as a watch-only wallet does, `listunspent` shows the coin as solvable, and
  signing leaves the input incomplete.
* A wallet transaction that the mempool drops at a phase boundary, or refuses because the block
  that starts a phase arrived while the command made it, stays in the wallet, and its inputs count
  as spent, until it is mined, replaced or abandoned. `abandontransaction` gives its coins back,
  and they can be sent again. `bumpfee` and `psbtbumpfee` refuse it in Phase B when it spends a
  coin outside P2MR, and in Phase A, without `outputs`, when it has an output or change of a
  refused type.
* A transaction that is funded on one side of the first block of Phase B and signed on the other
  pays the fee of the wrong leaf for each P2MR input (the limit of Part 3, Wallet spending).
  Funded before Phase B with `-p2mrspend=schnorr` (`fundrawtransaction`,
  `walletcreatefundedpsbt`) and signed in Phase B, it pays the fee of the Schnorr leaf for a
  witness of the SLH-DSA leaf, up to 27 times too little; `walletprocesspsbt` still answers
  `"complete": true` with `hex`, and the mempool may refuse the transaction ("min relay fee not
  met"). Funded in Phase B and signed after a reorg below it by a wallet started with
  `-p2mrspend=schnorr`, it pays the fee of the SLH-DSA witness for a Schnorr witness, that much
  too much. For a coin of the tree of three leaves the witness signed in Phase B is that of the
  SHRINCS leaf (Part 6, Wallet: spending through SHRINCS, Limits). Fund the transaction again on the
  side where it is signed.
* `psbtbumpfee` of a transaction with an input of another party's P2MR coin that was signed
  through the Schnorr leaf sizes that input by its old witness, so in Phase B, where the other
  party must sign it again through a post-quantum leaf, the replacement can pay less than the fee
  rate asked for.
* The schedule (`-vbparams=pqsunset`, `-pqsunsetphasea`, `-pqsunsetphaseb`) must not change for an
  existing data directory. The output rule of Phase A is checked when a block is first accepted,
  as every contextual block rule of Bitcoin Core is; blocks already stored are checked against a
  new schedule only by `-reindex`.
* The assumeutxo snapshots of regtest were made without the sunset rules: the one at height 110
  from a chain whose coinbases pay P2PK, the one at height 200 from a chain whose coinbases pay a
  P2WSH script, and the one at height 299 from the chain of `feature_assumeutxo.py`, whose
  coinbases pay P2PKH and P2TR addresses and which holds P2TR outputs of other transactions. They
  are not valid under a schedule whose Phase A covers their heights, and the node does not refuse
  them for it.
* When `pq` and Phase B start at the same block, a transaction that the mempool accepts while the
  tip is the block before is stored in the script cache without the P2MR flags of that block, so
  the block runs its scripts again. The result is the same; only the time is lost.
* After a signalled activation, each lookup of the phase walks back one period at a time to the
  height at which `pqsunset` became active, so it costs more the more periods have passed: 275
  periods after activation, a mempool acceptance took about 25 microseconds longer. The answer is
  not cached.

### Tests

| What | Where |
|---|---|
| The deployment: never active by default on main, testnet3, testnet4, signet and regtest; refused outside regtest, through `-vbparams`, the two options and the parameters of a caller; the phase of each block when always active, when activated by signalling, with the default delays, with `pq` off and with `pq` active later; the genesis block in no phase and block 1 in Phase A or Phase B with delays of 0; the block after the largest height an int holds; the values of the two options, and a negative delay from a C++ caller of `CChainParams::RegTest` | `src/test/pqsunset_tests.cpp` |
| The outputs that Phase A allows and refuses | `src/test/pqsunset_tests.cpp` |
| The script rule of Phase B: spends of P2PK, P2PKH, bare and P2SH multisig, P2SH `OP_CHECKSIGVERIFY` and `OP_CHECKMULTISIGVERIFY`, P2WPKH, P2WSH multisig, `OP_CHECKSIGVERIFY` and `OP_CHECKMULTISIGVERIFY`, the P2TR key path, P2TR script paths with `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and 1-of-2 `OP_CHECKSIGADD`, and a P2MR Schnorr leaf are valid without the rule and fail with it; a P2MR SLH-DSA leaf, a P2WSH hash lock, `<empty> <key> OP_CHECKSIG OP_NOT` (bare, P2WSH, tapscript), 0-of-1 `OP_CHECKMULTISIG` and a tapscript `OP_CHECKSIGADD` with an empty signature are valid with it; the error does not depend on an invalid or unknown public key, nor on which signature of `OP_CHECKMULTISIG` is not empty; a key path spend with an invalid signature fails with the error of the rule | `src/test/pqsunset_tests.cpp` |
| No script vector of v32.1 changes without the rule, and adding the rule never makes an invalid spend valid | `src/test/transaction_tests.cpp`, `src/test/script_tests.cpp`, `src/test/txvalidationcache_tests.cpp`, the `script_flags` fuzz target |
| `getdeploymentinfo` lists `pqsunset` when it is turned on, and not otherwise; `getblocktemplate` names it `!pqsunset` while it is started, locked in and active, refuses a client that does not know it while it is active, and does not signal for such a client before; in blocks: before Phase A, a P2WPKH output of a transaction and a coinbase that pays P2WPKH; in Phase A a coinbase paying P2PKH, a P2TR output and a pay-to-anchor output make a block invalid, and the same blocks are valid for a node without `pqsunset`; P2MR, version 3 and `OP_RETURN` outputs, the witness commitment, and a spend of a P2WPKH coin created before Phase A into P2MR are valid; after a reorg below Phase A, each block is judged by the rules of its own height; in the mempool: a transaction with a P2WPKH output and its child are removed, with the reason `reorg`, when the tip makes the next block Phase A, a transaction that pays P2MR stays, and the template does not list them; in Phase A the mempool refuses a P2WPKH output and a P2TR output, and a node without `pqsunset` accepts the second; it accepts P2MR and `OP_RETURN`; `generatetoaddress`, `generatetodescriptor` and `generateblock` paying P2WPKH fail, and `generatetoaddress` to a P2MR address mines; after a reorg to a chain whose tip is the first block of Phase A, a transaction with a P2WPKH output from a disconnected block does not return to the mempool, and does on a node without `pqsunset`; with a Phase A delay of 0, block 1 whose coinbase pays the bare script `OP_TRUE` is invalid, and after `-reindex` the node has the same tip | `test/functional/feature_pqsunset.py` |
| Phase B, on a chain of its own: when the tip makes the next block the first one of Phase B, the mempool, holding a P2WPKH spend and a P2MR SLH-DSA spend, is emptied with the reason `reorg` and the template is empty; the block that does so holds a P2WPKH spend; then spends of P2PK, P2PKH, P2SH 2-of-3 multisig, P2WPKH (one that the mempool had accepted before), P2WSH 1-of-2 multisig with one signature, the P2TR key path, a P2TR `OP_CHECKSIG` script path, a P2TR 1-of-2 `OP_CHECKSIGADD` with one signature and a P2MR Schnorr leaf are refused by the mempool and in a block, accepted by the mempool and in a block by a node without `pqsunset`, and accepted in a block by a node with `pqsunset` but not `pq`; a P2WSH hash lock, `<empty> <key> OP_CHECKSIG OP_NOT`, 0-of-1 `OP_CHECKMULTISIG`, a timelock branch beside an untaken `OP_CHECKSIG` branch, a tapscript `OP_CHECKSIGADD` with an empty signature and a P2MR SLH-DSA leaf are mined in the first block of Phase B; the `script_flags` of `getdeploymentinfo`; a reorg below Phase B returns the spends of the disconnected blocks to the mempool, a P2WPKH spend is mined two blocks before Phase B, and the mempool accepts a P2PKH spend for the block before Phase B; a reorg into Phase B empties the mempool, a spend without a signature from a disconnected block returns and the P2WPKH spend does not, except on a node without `pqsunset` | `test/functional/feature_pqsunset.py` |
| The wallet reads the phase once for a transaction: with a chain whose answer changes after any number of questions, a payment from a P2MR coin pays the fee of the leaf that it is signed through and has only change that its phase allows; with rules handed to it in the coin control it asks the chain nothing and follows them; a signed P2MR input larger than the size its fee was set for is an error | `src/wallet/test/spend_tests.cpp` |
| Where `pqsunset` can never be active, the node gives the wallet the phase while another thread holds `cs_main` | `src/test/pqsunset_tests.cpp` |
| The wallet in Phase A, below the RPCs: the functions that make new addresses for every caller, the graphical interface included, refuse a P2WPKH address for receiving and for change, and a P2MR address in a wallet without P2MR descriptors, with the errors of the RPCs; with P2MR descriptors they give P2MR addresses | `src/wallet/test/wallet_tests.cpp` |
| The wallet in Phase A: before it, a payment to P2WPKH and change of the type of `-changetype`; in it, payments to P2WPKH and P2TR refused by `sendtoaddress`, `sendmany`, `sendall`, `send`, `walletcreatefundedpsbt`, `fundrawtransaction` and `psbtbumpfee`, and a P2WPKH change address; P2MR change with `-changetype=bech32` and `change_type` `bech32`, after `bumpfee` too; an `OP_RETURN` output; addresses of each type; a wallet without P2MR descriptors before and after `createwalletdescriptor "p2mr"`; `migratetop2mr`; a node without `pqsunset` pays P2WPKH at the same height | `test/functional/wallet_pqsunset.py` |
| The wallet in Phase B, after a restart with Phase B from height 130 and `-p2mrspend=schnorr`: a spend of a P2WPKH coin that the mempool held is dropped at the boundary; a payment from P2MR coins when the next block is the last of Phase A signs through the Schnorr leaf and pays for that leaf, is dropped at the boundary, and `bumpfee` replaces it with one through the SHRINCS leaf that pays at least the fee rate times its size and is mined; `sendtoaddress` signs a coin of the tree of three leaves through the SHRINCS leaf, pays at least the fee rate times the size, and is mined in the first block of Phase B; `bumpfee` and `psbtbumpfee` of the dropped spend, and `fundrawtransaction`, `send`, `walletcreatefundedpsbt` and `sendall` naming the P2WPKH coin, are refused; after `abandontransaction` of the dropped spend the coin is listed again; payments larger than the P2MR coins fail with "Insufficient funds"; `listunspent` shows the coin as not spendable and `getbalances` counts it; `signrawtransactionwithwallet` and `walletprocesspsbt` do not complete its spend, and complete a P2MR spend through the SHRINCS leaf; `signrawtransactionwithwallet` returns unchanged, and not complete, a spend through the Schnorr leaf finished before Phase B; `walletprocesspsbt` completes through the SHRINCS leaf a PSBT that got a Schnorr signature, not finalized, before Phase B, and the mempool accepts it; `migratetop2mr` fails; `sendall` leaves the coin; a wallet with a coin of each tree spends, with `sendall`, the coin of the tree of three leaves through its SHRINCS leaf (control block of 65 bytes) and the coin of the tree of two leaves through its SLH-DSA leaf, pays at least the fee rate times the size, and is mined; a three-leaf coin whose descriptor gives only the SLH-DSA private key, and the coins of a wallet with two-leaf coins only (PSBT, `sendtoaddress`, `bumpfee`), are spent through the SLH-DSA leaf (`test_shrincs_in_phase_b`) | `test/functional/wallet_pqsunset.py` |

## Part 5: the pqsignet test network

`pqsignet` is a sixth network, a signet as BIP 325 defines it: a block is valid only when its
coinbase carries a solution that satisfies the network's challenge script, so only the holders of
the challenge's keys can make blocks. The genesis block is the one exception: it is exempt from the
check (`src/signet.cpp`). It has its own genesis block, message start, data folder and ports, so
that it cannot mix with another network. On it the `pq` and `pqshrincs` deployments are always
active, so that P2MR outputs and SLH-DSA and SHRINCS signatures can be used from block 1 on a chain
meant to be shared by several people.

The network is not online yet: no public node, block signer or faucet runs. This part describes
the code and the files in this repository, and what the tests show on networks that they start
themselves. [contrib/pqsignet/README.md](/contrib/pqsignet/README.md) has the steps for joining the
network once it is online and for running its server.

Everything in this part is this fork's decision. The decisions are listed with their reasons under
Decisions (F1 to F9). A statement that no test shows is marked "not tested".

### The network

| | |
|---|---|
| Name | `pqsignet` |
| Chosen with | `-chain=pqsignet`, on the command line or as `chain=pqsignet` in the config file. There is no `-pqsignet` option (F1). |
| Config file section | `[pqsignet]`. A `[signet]` section does not apply to it. |
| Data folder | `pqsignet/` in the data directory |
| P2P port | 39333. The default onion port is 39334 (not tested). |
| RPC port | 39332 |
| Genesis block | Time 1796515200 (2026-12-06 00:00:00 UTC), nonce 11012615, bits `0x1e0377ae`, version 1, and the coinbase transaction of the genesis block of signet (which main, testnet3 and regtest share; testnet4 has its own): 50 BTC. The nonce is the lowest that meets the target (found by searching from 0, not tested). |
| Genesis block hash | `000002cdde96f6f31755c916c475f267d3ded6a8d6fab24099e1d2a9f941d58a` |
| Challenge | `512102579770a70cf684e72bf32d7ba571d82bf049b47af58fec6e79dec0f5d22cdda12103839a255e1529474140392c77fac444dc997043b11ce7b99115607c703d7ce75552ae`, that is `OP_1 <key 1> <key 2> OP_2 OP_CHECKMULTISIG`: a block needs a signature by either key (F3) |
| Message start | `12c7a018`, the first four bytes of the double SHA-256 of the challenge with its length byte, as on signet |
| Addresses | Bech32 prefix `tb`; the base58 and extended key prefixes of signet; BIP 32 coin type 1, which the wallet uses on every network but main (F5) |
| Seeds | The DNS seed `seed.pqsignet.magneton.io` (F6). No fixed seeds. |
| `pq` deployment | Always active (F2) |
| `pqsunset` deployment | Never active (F2a) |
| `pqshrincs` deployment | Always active (H1, Part 6) |
| Other consensus numbers | Those of signet (F4): a target of 10 minutes per block, a new difficulty every 2016 blocks, the proof-of-work limit and the subsidy of signet, and BIP 34, BIP 65, BIP 66, CSV and segwit from block 1 |
| Not present | Assumeutxo snapshots, an assumed-valid block, a minimum chain work and transaction statistics for the progress estimate. The node assumes 1 GB of disk space for blocks and 1 GB for the chain state. |

On `pqsignet`, `-vbparams=pq:...`, `-vbparams=pqsunset:...`, `-vbparams=pqshrincs:...`,
`-pqsunsetphasea` and `-pqsunsetphaseb` make the node refuse to start, with "The pq deployment can
only be changed on regtest.", "The pqsunset deployment can only be changed on regtest." or "The
pqshrincs deployment can only be changed on regtest.", as on the other networks outside regtest.
The chain parameters cannot be built with any of the three deployments changed by any other caller
either. For any other deployment `-vbparams` is ignored outside regtest, as in v32.1:
`bitcoin-util -chain=pqsignet -vbparams=testdummy:0:1 getchainparams` succeeds and prints the same
as without the option (not tested).

`-signetchallenge` and `-signetseednode` work on `pqsignet` as they do on signet (F3a). Another
challenge gives a separate network with another message start, the same genesis block, the same
P2P port and the same deployments. Such a network has no seeds unless `-signetseednode` names some.
On main, testnet3, testnet4 and regtest the two options are ignored, as in v32.1; the tests show
this for main only.

`getblockchaininfo` and `getmininginfo` give `signet_challenge`, and their `chain` field is
`pqsignet`. `getblocktemplate`, called with the rules `signet` and `segwit`, gives
`signet_challenge` and lists `!signet` in `rules`; as on signet, the code refuses a call without
the `signet` rule (not tested on `pqsignet`); its `rules` also list `pq` and `pqshrincs`.
`getdeploymentinfo` lists `pq` and `pqshrincs` as active and does not list `pqsunset`.

### What a node accepts and refuses

A node on `pqsignet` (in the test, one given a 1-of-2 challenge of its own with
`-signetchallenge`, of the same shape as the network's challenge):

* accepts a block whose coinbase carries a signature by either key of a 1-of-2 challenge, the
  second key alone included. `contrib/signet/miner --chain=pqsignet` makes such blocks; with
  `--chain` other than `signet` the tool calls `bitcoin-cli` with `-chain=<name>` instead of
  `-signet`.
* refuses a block without a signature, and a block signed by a key that is not in the challenge:
  `submitblock` answers `bad-signet-blksig`.
* refuses block 1 of the default signet with `bad-signet-blksig` too; a node of the default signet
  answers the same for block 1 of a `pqsignet` network. `submitblock` looks the previous block up
  first, but only to complete the block's witness commitment when it knows that block, and goes on
  without it. Block processing then checks the signature in the checks that need no previous block,
  before it looks the previous block up again, so the missing previous block is never reported. `submitheader` with the header of either block is refused by the
  node of the other network with "Must submit previous header (<hash>) first", where `<hash>` is
  the genesis block of the network the header belongs to.
* ends a v1 connection with a node of the default signet at the first message, in either direction.
  The receiving node logs "Header error: Wrong MessageStart <message start> received" with the
  message start of the other network, and neither node keeps the other as a peer.
* completes neither the v2 (BIP 324) handshake nor the version handshake over a v2 connection with
  a node of the default signet, in either direction. While the connection is open both nodes list
  the peer with transport `detecting`, version 0 and no user agent, and neither chain changes. A
  node ends the connection after `-peertimeout` (60 seconds by default) and logs "V2 handshake
  timeout, disconnecting peer=<id>". It ends earlier when the bytes it receives after the other
  node's public key reach 4,111 without the garbage terminator it expects (BIP 324 allows up to
  4,095 bytes of garbage, of a random length, and a 16-byte terminator); the node then logs "V2
  transport error: missing garbage terminator, peer=<id>".
* reads the `[pqsignet]` section of the config file and not the `[signet]` section, and keeps its
  data in `pqsignet/`. A `signet/` folder in the same data directory stays unchanged, file for file.
* lets a wallet move coins from `legacy`, `p2sh-segwit`, `bech32` and `bech32m` addresses to a
  `tb1z...` P2MR address with `createwalletdescriptor "p2mr"` and `migratetop2mr {"dry_run":
  false}`, and with `-p2mrspend=slhdsa` spend a migrated coin through the SLH-DSA leaf, with a
  7,856-byte signature in the witness. The wallet's addresses there have three leaves (Part 6), so
  that leaf is at depth 2. The wallet needs a fallback fee or a fee rate for this: on
  a node without `-fallbackfee` the chain has no fee estimate, and `migratetop2mr {"dry_run":
  false}` fails with error -4, "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or
  enable -fallbackfee." The ranged descriptors of the wallet use coin type 1.
* refuses a block, signed by a key of the challenge, that spends a P2MR output with a wrong
  SLH-DSA signature: `submitblock` answers "block-script-verify-flag-failed (Invalid SLH-DSA
  signature)". The same block with the valid spend is accepted. The `pq` rules are enforced by
  consensus, not only by the wallet and the mempool.

### The faucet and the server files

`contrib/pqsignet/` holds the faucet, the script that makes blocks and three systemd units for
one server (F7, F9). [contrib/pqsignet/README.md](/contrib/pqsignet/README.md) gives the steps.

A wallet on `pqsignet` needs a fallback fee or an explicit fee rate to send anything: a new chain
has too few transactions for a fee estimate, and without either `sendtoaddress` and
`migratetop2mr` fail with "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or
enable -fallbackfee." `bitcoind.service` and part 1 of the README give the node
`-fallbackfee=0.0001`.

The faucet, `faucet.py`, is one Python file that uses only the standard library and needs a POSIX
system (it uses `SIGALRM` and `fcntl`; elsewhere it refuses to start, not tested). It reaches the
node only by running the `bitcoin-cli` command given with `--rpc-cli`, with a list of arguments
and without a shell, and pays from the wallet given with `--wallet`. It serves one request at a
time and is meant to run behind a reverse proxy.

* `POST /claim` with the body `{"address": "<address>"}` and the content type `application/json`
  pays `--amount` (0.01 BTC by default) to the address with `sendtoaddress` and answers
  `{"txid": "<txid>"}`. It pays an address of each of the types `legacy`, `p2sh-segwit`,
  `bech32`, `bech32m` and `p2mr`.
* `GET /status` answers `chain`, `blocks`, `balance` (the answer of the wallet's `getbalance`)
  and `claims_24h`, the number of addresses that claimed within the window.
* An address can claim once in `--window` seconds (86,400 by default), and so can a client
  address. The address counts in the form `validateaddress` returns, so a bech32 address in upper
  case is the same address. An IPv6 client counts by its /64, and an IPv4 address written as an
  IPv4-mapped IPv6 address is the same client. With `--behind-proxy` the client address is the
  right-most entry of `X-Forwarded-For`, the one the proxy adds; without it the header is ignored.
* The faucet's own answers are JSON. It refuses these requests and pays nothing:

  | Request | Answer |
  |---|---|
  | A content type other than `application/json` | 415 |
  | No `Content-Length` | 411 |
  | A `Content-Length` that is not a decimal number | 400 |
  | A `Content-Length` above 4,096, by its value (leading zeros do not count) | 413, before the body is read, also for 1 MB |
  | A body that is not a JSON object with only a string `address`, also one nested too deeply for the JSON decoder | 400 |
  | An address that is not 14 to 100 letters and digits | 400, "that is not an address", before the node is asked |
  | An address the node does not accept, an address of another network for example | 400 |
  | An address or a client that claimed within the window | 429, with `retry_after` in seconds |
  | With `--behind-proxy`, no `X-Forwarded-For` or a last entry that is not an IP address | 400 |
  | `GET /claim`, `POST /status`, and `PUT`, `DELETE`, `PATCH`, `HEAD` or `OPTIONS` on either path | 405, except `OPTIONS /claim` with `--allow-origin`: 204 with the cross-origin headers |
  | Another path | 404 |
  | A method the faucet does not define, `TRACE` for example | 501 from Python's HTTP server, with an HTML body |

  Python's HTTP server also makes the errors for a request line or headers it cannot read (400,
  414, 431); those have an HTML body too.
* It answers 503 and pays nothing when the node cannot be reached ("the node is not available"),
  when the wallet cannot pay, because it is empty, not loaded or has no fee rate (the text of the
  node stays in the faucet's log), and when the state file cannot be written (not tested).
* A claim is written to the state file (`--state`) before the payment; the file is replaced
  atomically, and the file and its folder are flushed to disk first (the flush is not tested). The
  claim is undone, so that the same address and client can claim again, only when the node
  answered `sendtoaddress` with an RPC error: `bitcoin-cli` printed `error code: <code>` on its
  first line and exited with the code's absolute value, and the code is not -1, the code of a
  generic exception, after which the node may have acted. In every other case the outcome is not
  known, the claim is kept and the answer is 503, so that an address is not paid twice:
  `bitcoin-cli` did not finish within `--rpc-timeout` (60 seconds by default, not tested; the test
  uses 5), was killed by a signal, could not connect or lost the answer (exit status 1 without an
  error code; the test also has the node pay before the answer is lost), reported error -1, or
  printed something that is not a txid or not text.
* A request that has not arrived completely after 10 seconds is cut off, so that a client that
  sends slowly, or nothing, cannot hold the faucet; the test shows that another request is then
  answered within 45 seconds.
* Text from a client or from `bitcoin-cli` reaches the log with control characters escaped and
  cut to 200 characters.
* The claims survive a restart. While the faucet runs it holds a lock on `<state>.lock`; a second
  faucet given the same `--state` refuses to start ("another faucet uses the state file ...").
  The faucet does not start with a state file that is not one of its own, which it leaves
  unchanged: keys that are not addresses or client addresses, or times that are not finite numbers
  from 0 to 2^32. It does not start with an `--amount` that is not a positive number written as
  digits with at most 8 decimals, a `--window` or `--rpc-timeout` of 0, or a `--listen` that is
  not an IPv4 address and port or an IPv6 address in brackets and port. It passes `--amount` to
  `bitcoin-cli` in its plain form (`00.0200` as `0.0200`). Cross-origin headers are sent only
  with `--allow-origin`, which takes one exact origin; a wildcard or a path is refused.

The test runs the faucet against a node on regtest, and uses a mainnet `bc1...` address as the
address of another network. Nothing in the faucet depends on the chain except the answers of the
node.

The server keeps the faucet away from the block-signing key. `bitcoind.service` starts the node
with `-chain=pqsignet`, P2P on `0.0.0.0:39333`, RPC on `127.0.0.1` only, the fallback fee above,
the wallets `signer` and `faucet`, and an RPC name `faucet` that `-rpcwhitelist` limits to the
four methods `faucet.py` calls: `getblockchaininfo`, `getbalance`, `validateaddress` and
`sendtoaddress`. With `-rpcwhitelistdefault=0` the cookie, which the operator and the block signer
use, keeps full access. The node's folder has the mode 0700. The wallet `signer` is blank and
holds only the block-signing descriptor; the wallet `faucet` gets the block rewards and pays the
claims.

`miner.sh` takes one new address from the wallet `faucet` at each start and runs
`contrib/signet/miner --chain=pqsignet generate --address=<that address> --min-nbits --ongoing`
with the wallet `signer`; `MINER_ARGS` replaces the last two options. Its settings are split at
blanks: one with a quote or a backslash, or a wallet name or path with a blank, stops it with exit
status 2. `miner.service` runs it as the node's user, with `Restart=always` because the miner can
exit with status 0 after an error, and without a restart after exit status 2. `faucet.service` runs
the faucet as the user `bitcoin-pq-faucet`, with a state folder of its own and the node's folder
inaccessible, on `127.0.0.1:8080` with `--behind-proxy`, paying 0.01 BTC from the wallet `faucet`;
the password of the RPC name is in a file that `bitcoin-cli` reads with `-conf`. A wallet made
after the chain's first blocks does not look at blocks dated more than 4 hours before it was made,
and the miner dates the first blocks of a chain up to 1,000 minutes back, so the README has the
wallet `faucet` rescan the chain once after the first start.

The tests show the faucet working end to end under such an RPC name, made with
`share/rpcauth/rpcauth.py` and with the whitelist of `bitcoind.service`; that this name gets HTTP
403 for `listdescriptors`, `stop`, `unloadwallet`, `dumptxoutset`, `walletprocesspsbt`, `sendall`,
`createwallet`, `loadwallet` and `help`; and that its `sendtoaddress` on the wallet `signer` is
refused by the node for lack of funds. They run `miner.sh` with the two wallets on a `pqsignet`
node: the blocks are signed by the wallet `signer`, which stays without coins, and the wallet
`faucet` counts every reward after the rescan, also when it was made at a height above its key
pool. The systemd units, their users, folder modes and hardening options, and the server steps of
the README have not been run (see Not provided).

### Decisions

| # | Decision | Reason | Cost |
|---|---|---|---|
| F1 | The name is `pqsignet`, chosen with `-chain=pqsignet` only. It has the data folder `pqsignet/`, the P2P port 39333, the RPC port 39332 and its own genesis block. | A genesis block, message start, folder and ports of its own keep a `pqsignet` node from joining, or writing into the data of, any other network, the default signet included. Without a `-pqsignet` option the parsing of the chain options does not change. | About 12 files of Bitcoin Core get one more case for the new network, and each is a possible conflict when the fork moves to a new release. |
| F2 | `pq` is always active on `pqsignet`. | The network exists so that P2MR outputs and SLH-DSA signatures can be used on a chain shared with others. A new chain has no users who would have to signal. | None for existing networks: it is a new chain, and ending it costs only its server. |
| F2a | `pqsunset` is never active on `pqsignet`. | In Phase A the wallet pays no address of an older type, so the faucet could not pay the addresses that coins are moved from, and Phase B freezes every coin outside P2MR: a public chain with the deployment would stop being usable for the tests it exists for. A later release can start the deployment with signalling by the block signer. | The phases of Part 4 cannot be seen on the public chain until then. |
| F3 | A block is signed by one of two keys, one kept on the network's server and one offline as a spare. The private keys are not in this repository. | If the server's key is lost, the spare can sign blocks without a new release. | Whoever gets a key can make blocks and reorganise the test chain. No money is at risk. |
| F3a | `-signetchallenge` and `-signetseednode` work on `pqsignet` as on signet. | Another challenge gives a private network with the `pq` rules active, which tests use. | None. |
| F4 | 10-minute blocks and every other consensus number as on signet. | Tools and users that know signet need nothing new, and the network behaves like the others in time. | A confirmation takes about 10 minutes. |
| F5 | The address prefix `tb` and BIP 32 coin type 1, as on every Bitcoin test network. | Wallets, libraries and the faucet already handle test network addresses and keys; a new prefix would need a change in each. | An address does not say which test network it belongs to. |
| F6 | The seed is `seed.pqsignet.magneton.io`, compiled into the node, and the faucet is `faucet.pqsignet.magneton.io`, named in `contrib/pqsignet/README.md`. Their DNS records have not been set up yet. | A node finds its first peers without an option, and visitors find the faucet under a name that says what it is. | Changing the seed's name needs a new release. |
| F7 | The faucet is one Python file without dependencies. It pays 0.01 BTC per claim, once per address and once per client address in 24 hours, to every address type the node accepts. | One file that uses only the standard library can be read in full before it runs on the server and needs nothing installed beyond Python. Paying the older address types lets a visitor try the move to P2MR that the network exists for. | A patient script with many client addresses can drain it slowly; every block pays its reward to the wallet the faucet pays from. |
| F8 | Not part of this network: a block explorer, released binaries, a DNS seeder program, a `pqsignet` chain type in the kernel library and a style of its own in the graphical interface. | The network will be usable without them, by building this fork and using the node's RPCs; each can be added later without a change to the chain. | Visitors look up their transactions with their own node. See Not provided. |
| F9 | One Linux server, planned with 2 cores, 4 GB of memory, 40 GB of disk and a public IPv4 address, runs the node, the block signer and the faucet. The faucet runs as a user of its own, pays from a wallet without the signing key and reaches the node under an RPC name limited to the methods it uses. | A signet needs one block signer, and the faucet pays from the block rewards, so one machine holds all three. The faucet reads requests from the internet, so a fault in it must not lead to the signing key. | While the server is down no blocks are made and the faucet does not answer; the spare key can sign blocks on another machine. |

### Not provided

* A server (F9) and DNS records for the names of F6. The three systemd units and the server steps
  of `contrib/pqsignet/README.md` have not been run on a server: the users, the folder modes, the
  hardening options, the restart rules and `systemd-notify` are not tested. `miner.sh` with the two
  wallets, the faucet under its restricted RPC name and the `rpcauth` line made as the README makes
  it are run by the tests, on one machine without systemd.
* A block explorer, released binaries (the network is meant to be used by building this fork) and a DNS
  seeder program.
* A `pqsignet` chain type in the kernel library: `btck_chain_parameters_create` offers the five
  upstream networks only.
* A network style of its own in the graphical interface. It uses the name `Bitcoin-Qt-pqsignet`
  and the icon colours of signet (not tested).
* A message start that tells a custom `pqsignet` network from a custom signet: both are taken
  from the challenge alone, so a signet and a `pqsignet` node given the same `-signetchallenge`
  have the same message start (not tested). Their genesis blocks differ.
* A clear `loadtxoutset` error on a node given its own `-signetchallenge`. Its message start is not
  one the code recognizes, so a snapshot made for a recognized network, `pqsignet` included, fails
  at a lookup of the node's own network that finds nothing (`src/node/utxo_snapshot.h`, unmodified
  upstream code, which does the same on a custom signet in v32.1; not tested). Part 1 item 8 holds
  for the five upstream networks.
* Support in external signers beyond the name: a signer is called with `--chain pqsignet`, and
  whether it accepts that name depends on the signer (not tested).

### Tests

| What | Where |
|---|---|
| The name and `-chain=pqsignet`; `-pqsignet` refused ("Invalid parameter -pqsignet"); the `[pqsignet]` section of the config file recognized and used, `[signet]` not, also for an option set only in `[signet]` (`pqsignet_name`) | `src/test/pqsignet_tests.cpp` |
| The genesis block, its time, nonce and hash, and that it differs from signet's; the challenge, the message start and the network it maps back to; the ports and the data folder; the consensus numbers equal to signet's; the address and key prefixes and a test network; the DNS seed and no fixed seeds, snapshots, minimum chain work, assumed-valid block or transaction statistics; assumed sizes of 1 GB; the headers-sync parameters of signet (`pqsignet_default_params`) | `src/test/pqsignet_tests.cpp` |
| `pq` and `pqshrincs` active and `pqsunset` not, for block 1 and block 1,000, and no sunset phase (`pqsignet_deployments`) | `src/test/pqsignet_tests.cpp` |
| `pq`, `pqsunset` and `pqshrincs` not active on main, testnet3, testnet4 and signet at heights 0, 1 and 4,033 on a chain where every block signals every bit, and each message start maps back to its network (`pqsignet_other_networks_unchanged`) | `src/test/pqsignet_tests.cpp` |
| `-vbparams=pq:0:1`, `-vbparams=pqsunset:0:1`, `-vbparams=pqshrincs:0:1`, `-pqsunsetphasea` and `-pqsunsetphaseb` refused with the errors above, and so are the three deployments changed by a caller that builds the parameters (`pqsignet_deployments_not_changeable`) | `src/test/pqsignet_tests.cpp` |
| Another challenge: another message start that maps to no network, the same genesis block and P2P port, `pq` and `pqshrincs` active and `pqsunset` not; `-signetseednode` replaces the seeds, and without it there are none (`pqsignet_other_challenge`) | `src/test/pqsignet_tests.cpp` |
| `-signetchallenge` and `-signetseednode` change nothing on main (`pqsignet_options_ignored_on_main`) | `src/test/pqsignet_tests.cpp` |
| A snapshot made for `pqsignet` read on main fails with the error that names both networks; one made for another challenge with the error for an unrecognized network (`pqsignet_snapshot_network`) | `src/test/pqsignet_tests.cpp` |
| A block signed by either key of a 1-of-2 challenge is valid; unsigned, signed by a third key, changed after signing, or signed for the test challenge and checked against the network's challenge, it is not (`pqsignet_block_signature`) | `src/test/pqsignet_tests.cpp` |
| No two deployments of `pqsignet` share a bit, and each can reach its final state (`versionbits_computeblockversion`); the genesis block, the target timespan and the proof-of-work limit of `pqsignet` are consistent (`ChainParams_PQSIGNET_sanity`) | `src/test/versionbits_tests.cpp`, `src/test/pow_tests.cpp` |
| 110 blocks signed by key 1 made with `contrib/signet/miner --chain=pqsignet`, one start of the tool per block, and followed by a second node (on a host clock later than 2026-12-05 22:30 UTC, because the tool holds back a block dated more than 1 h 55 min after the host clock); `chain` and `signet_challenge` in `getblockchaininfo` and `getmininginfo`; `signet_challenge`, `!signet`, `pq` and `pqshrincs` in `getblocktemplate`; `pq` and `pqshrincs` active and `pqsunset` not listed in `getdeploymentinfo`; the value of the `[pqsignet]` section used and that of `[signet]` not (`test_chain`) | `test/functional/feature_pqsignet.py` |
| A block made with a wallet that holds only key 2 accepted by the other node (`test_spare_key`) | `test/functional/feature_pqsignet.py` |
| An unsigned block and the same block signed by a third key refused with `bad-signet-blksig`, the tip unchanged; signed by key 1 it is accepted (`test_bad_blocks`) | `test/functional/feature_pqsignet.py` |
| Coins on `legacy`, `p2sh-segwit`, `bech32` and `bech32m` addresses: `migratetop2mr {"dry_run": false}` refused with the error above on a node with `-fallbackfee=0`; coin type 1 in the wallet's ranged descriptors; `-vbparams=pq:0:1` and `-vbparams=pqshrincs:-2:9223372036854775807` refused at startup; after a restart with `-fallbackfee=0.0001` the coins moved with 4 inputs in all, mined, and held on `tb1z...` addresses, less the fees reported (`test_migration`) | `test/functional/feature_pqsignet.py` |
| With `-p2mrspend=slhdsa` a payment from migrated coins mined with a 7,856-byte signature and a 65-byte control block (the tree of three leaves, Part 6) in every input, and a coin of an imported tree of two leaves found and spent with a 33-byte control block (`test_slhdsa_spend`) | `test/functional/feature_pqsignet.py` |
| A block signed by key 1 with a P2MR spend whose SLH-DSA signature has one bit changed refused with "block-script-verify-flag-failed (Invalid SLH-DSA signature)", the tip unchanged; the same block with the valid spend accepted (`test_pq_rules_in_blocks`) | `test/functional/feature_pqsignet.py` |
| The message start of the public network in the framework's table equals the one derived from its challenge; a v1 connection to and from a node of the default signet ended at the first message with the log line above; neither network's node accepts the other's block 1 (`bad-signet-blksig`) or its header ("Must submit previous header (<hash>) first"), and neither tip moves (`test_other_network`) | `test/functional/feature_pqsignet.py` |
| A v2 connection to and from a node of the default signet: listed as `detecting`, version 0 and no user agent, no version handshake, ended by `-peertimeout` (5 seconds in the test) with "V2 handshake timeout", or earlier with "V2 transport error: missing garbage terminator"; one connection of at most six must end by the timeout; neither chain changes (`test_other_network_v2`) | `test/functional/feature_pqsignet.py` |
| The data in `pqsignet/`, and a `signet/` folder copied into the same data directory before the first start unchanged, file for file (`test_data_folders`) | `test/functional/feature_pqsignet.py` |
| The faucet on regtest, under the restricted RPC name: a claim pays 0.01 BTC and answers the txid; `/status`, with the wallet's balance; addresses refused (another network, not an address, text that `bitcoin-cli` would read as an option, spaces and line breaks, too short, too long, empty) without using a claim; requests refused (1 MB and 4,097-byte bodies by their `Content-Length`, no `Content-Length`, one that is not a number or has 5,000 digits, while one with leading zeros counts by its value, the wrong content type, bodies that are not `{"address": "<string>"}`, one of them nested 2,048 deep, other methods and paths, `TRACE` with 501); a client that sends nothing holds the faucet only until the deadline | `test/functional/tool_pqsignet_faucet.py` |
| The faucet's limits: a second claim by the same address or client refused with 429 and `retry_after`; a bech32 address in upper case is the same address; behind a proxy only the right-most `X-Forwarded-For` entry counts, a missing or unreadable one is refused, an IPv6 client counts by its /64 and an IPv4-mapped address as IPv4; without `--behind-proxy` the header is ignored; the window ends; the claims survive a restart, each limit checked on its own | `test/functional/tool_pqsignet_faucet.py` |
| The faucet's failures: no fee estimate and no fallback fee answered with 503 and the claim undone, then paid after a restart with `-fallbackfee=0.0001`; a state file that cannot be read, has times that are infinite, not a number, negative or 400 digits long, or keys of the wrong shape, and bad options (amounts, `--listen` values `:0`, `[127.0.0.1:0`, `::1:0`) stop it at start; a second faucet on the same state file refuses to start; `--amount=00.0200` pays 0.02; a client that sends a byte every 2 seconds is cut off; a payment whose outcome is not known (no answer within `--rpc-timeout`, an answer that is not a txid or not text, `bitcoin-cli` killed, a failed connection, error -1, and a payment made by the node whose answer is lost) answered with 503 and the claim kept for the address and for the client; error -6 answered with 503 and the claim undone; an empty wallet answered with 503 without the node's text, and the claim made again after the wallet is funded; a wallet that is not loaded and a node that cannot be reached answered with 503; control characters from a client and from `bitcoin-cli` escaped in the log, and long text cut | `test/functional/tool_pqsignet_faucet.py` |
| The faucet pays a `legacy`, a `p2sh-segwit`, a `bech32`, a `bech32m` and a `p2mr` address; cross-origin headers only with `--allow-origin` (the preflight answered with 204), which refuses a wildcard, a path and an empty value; the restricted RPC name refused (HTTP 403) for every other method tried, and its `sendtoaddress` on the coinless wallet `signer` refused for lack of funds | `test/functional/tool_pqsignet_faucet.py` |
| `miner.sh` with the wallets `signer` (blank, the signing key only) and `faucet`: settings with a blank or a quote stop it with exit status 2 before anything is mined; a first start on a chain at height 0 and a second start with two wallets made above their key pool each pay one address of the faucet wallet, which counts every reward after `rescanblockchain`, while the signer wallet holds no coins | `test/functional/tool_pqsignet_miner.py` |

## Part 6: SHRINCS

A leaf script of a P2MR output can check a signature of SHRINCS, a hash-based scheme with two ways
to sign under one public key: a stateful one, whose small signatures each use up one of 256
one-time keys, and a stateless one, an SLH-DSA signature with other parameters. A signer that
cannot be sure which one-time keys it has used signs statelessly. Which way a signature was made
is visible only in its size; the opcode accepts both.

The scheme is the draft BIP "SHRINCS: A Compact Hash-Based Signature Scheme" as it stood on
2026-12-05 ([shrincs-bip](https://github.com/SHRINCS/shrincs-bip), commit `0dc3bf3`), which has no
BIP number. The draft is not final: a later revision can change every byte of a signature (H2).
Everything else in this part is this fork's decision; the decisions are listed under Decisions (H1
to H7), and the places where this part differs from the draft under Differences from the draft.
The measured numbers of the opcode below are from [signature-comparison.md](signature-comparison.md),
which says how each was obtained; the numbers of the wallet were measured on regtest with this
code, and each section says how.

| Item | Value |
|---|---|
| Opcode | `OP_CHECKSHRINCS`, byte `0x81` |
| Scheme | `shrincs_verify` of the draft with an empty context string |
| Public key | 48 bytes: `pk_seed`, the root of the stateless tree and the root of the stateful tree, 16 bytes each (the draft's `PK = pk_seed + sl_root + sf_root`) |
| Signature, stateful | 531 + ⌈min(d, 64) / 8⌉ + 16 d bytes for a one-time key at depth d (1 to 255): 548 to 4,619 bytes |
| Signature, stateless | 5,777 bytes |
| Hash type | Optionally one byte after the signature, as in Part 2 |
| Key version in the signature message | 4 |
| Deployment | `pqshrincs`, bit 1 |

Byte `0x81` is `OP_RIGHT` in other scripts, where it stays disabled, and `OP_SUCCESS129` in
Taproot leaves, where it stays that. Programs that print scripts, this one included, show it as
`OP_RIGHT`. There is no `OP_CHECKSHRINCSVERIFY`: write `OP_CHECKSHRINCS OP_VERIFY`.

### Deployment

| Network | State |
|---|---|
| main, testnet3, testnet4, signet | Never active |
| regtest | Always active (H1). `-vbparams=pqshrincs:-2:9223372036854775807` turns it off, and `-vbparams=pqshrincs:<start>:<timeout>` schedules it. Signalling uses periods of 144 blocks and a threshold of 108. Unless `pq` is always active, `pqshrincs` is never active unless `-vbparams=pqshrincs:...` is given too, so a tester who schedules `pq` by version bits must schedule `pqshrincs` explicitly as well. |
| pqsignet | Always active, also with another `-signetchallenge` (Part 5) |

The rules apply to a block only while `pq` is active for it too. While both are, the script
verification flag `SCRIPT_VERIFY_SHRINCS` (shown as `SHRINCS`) is part of the block's consensus
flags, and of the flags of the mempool for the next block. At an activation by signalling on
regtest, `feature_shrincs_deployment.py` `test_activation_by_signalling` checks that the flag is
absent for the last block before the boundary and for the mempool for it, and present for the
first block of the next period and for the mempool for it.
`-vbparams=pqshrincs:-1:9223372036854775807` with `pq` off is accepted on regtest and enforces
nothing.

`-vbparams` cannot change the `pqshrincs` deployment on any other network: the node refuses to
start ("The pqshrincs deployment can only be changed on regtest."). The chain parameters of those
networks cannot be built with the deployment changed by any other caller either.

`getdeploymentinfo` lists `pqshrincs` where it is not never active, and `getblocktemplate` lists
`pqshrincs` in `rules` while it is active, without the `!` prefix of BIP 9: the rules change no
part of a block that a mining client builds itself. On main, testnet3, testnet4 and signet, and
on regtest with `pq` off and no `-vbparams=pqshrincs:...`, their output is the same as Bitcoin
Core's. On regtest with `pq` off and `-vbparams=pqshrincs:-1:9223372036854775807`, both list
`pqshrincs` (`getdeploymentinfo` as active from height 0, `getblocktemplate` in `rules`), although
nothing is enforced: the `script_flags` of `getdeploymentinfo` have none of `P2MR`, `SLHDSA` and
`SHRINCS`, and a block may spend through a SHRINCS leaf with any witness. The same holds on
regtest while `pq` is scheduled and not active yet: `pqshrincs` is listed with the state of its own
deployment, so `getdeploymentinfo` can call it active and `getblocktemplate` list it in `rules`
(when it locks in first, or is always active) while its rules are not enforced, because they apply
only while `pq` is active too. `pqsunset`, whose phases also need `pq` (Part 4), is listed the
same way. The `script_flags` of `getdeploymentinfo` are the flags that the given block (the tip by
default) was checked with, while `active` is the state for the block after it. On regtest
with `pq` scheduled or scheduled to fail and no `-vbparams=pqshrincs:...`, they do not list
`pqshrincs`.

The rules are a soft fork: every spend that is valid with them is valid without them. While they
do not apply, `0x81` in a P2MR leaf is `OP_SUCCESS129`: a block may spend through such a leaf
with any witness, and the mempool refuses the spend as non-standard. A SHRINCS signature is larger
than 80 bytes, so such a spend is refused with `bad-witness-nonstandard`.

The commands that sign, finalize or judge an input that already has its witness (Part 1, Inputs
that already have their witness: `signrawtransactionwithkey`, `signrawtransactionwithwallet`,
`combinerawtransaction`, `finalizepsbt`, `analyzepsbt`, `descriptorprocesspsbt` and
`walletprocesspsbt`) check it with the rules of `OP_CHECKSHRINCS` exactly when the chain says that
they apply to the next block: not according to the shape of the witness or of its leaf, and not
according to the leaf that a signer prefers (`-p2mrspend` applies only when a signature is made).
While they apply, a valid witness through any leaf with the opcode is kept and the input is
complete, also for a wallet that would sign through another leaf. While they do not, such a
witness is not valid, and a PSBT's SHRINCS signature field (subtype `0x04`) is not read at all:
these commands answer as they did before this part for the same bytes. The signer and the finalizer of
`walletprocesspsbt` and `descriptorprocesspsbt` judge an input with the same rules; should they
ever differ, the PSBT is returned with the signatures made, as not complete, and no error.
With `pqshrincs` off, one answer of another PSBT command differs from before this part: while
`pq` is active, `joinpsbts` removes the SLH-DSA signature fields of each input (Part 3), as it
removes its other signatures.

### Where the opcode is defined

`OP_CHECKSHRINCS` is defined in the leaf script of a P2MR spend with leaf version `0xc0`, while the
rules apply. In step 9 of part 1, byte `0x81` is then not one of the `OP_SUCCESSx` opcodes. A
leaf script *has* the opcode if byte `0x81` appears in it as an opcode, executed or not, as in
Part 2. Nothing else changes, and `OP_CHECKSLHDSA` keeps its rules in the same leaf.

### Execution

The opcode takes the public key from the top of the stack and the signature from below it.

1. If the stack has fewer than two elements, fail.
2. If the signature is not empty, subtract its size in bytes from the signature validation weight
   budget of BIP 342, but at least 50. If the budget is then below zero, fail.
3. If the public key is empty, fail.
4. If the public key has 48 bytes and the signature is not empty:
   1. The first byte of the signature gives its size S: 5,777 bytes if the byte is 255, and
      otherwise the size of a stateful signature at depth d = 255 − (first byte). If the signature
      has neither S nor S + 1 bytes, fail ("Invalid SHRINCS signature size").
   2. With S + 1 bytes, the last byte is the hash type and is removed. If it is `0x00`, fail
      ("Invalid SHRINCS signature hash type"). With S bytes the hash type is `0x00`
      (`SIGHASH_DEFAULT`).
   3. Compute the signature message of BIP 342 for that hash type with key version 4. If the hash
      type is not one BIP 341 defines, or it is `SIGHASH_SINGLE` without a matching output, fail
      ("Invalid SHRINCS signature hash type").
   4. If `shrincs_verify(message, signature, context = "", public key)` is false, fail ("Invalid
      SHRINCS signature"). For a stateful signature at a depth d below 64, an index of the
      one-time key of 2^d or more is false.
5. If the public key has any other size, the check passes for every signature that is not empty.
   Such keys are reserved for future rules, and using one is non-standard
   (`SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE`).
6. Remove both elements. Push `1` if the signature was not empty, an empty element otherwise.

As in Part 2, an empty signature is the only way for the check to push false. Nothing in a block
shows that one one-time key signed two messages: both signatures verify. Avoiding that is the
signer's task.

Phase B of Part 4 (`SCRIPT_VERIFY_PQ_SUNSET`) fails ECDSA and Schnorr checks only, and does not
affect `OP_CHECKSHRINCS`: a wallet's SHRINCS spends are mined in Phase B (`wallet_pqsunset.py`,
`test_payment_in_phase_b` and `test_shrincs_in_phase_b`).

### Signature message

The message is the 32-byte signature hash of BIP 342, computed as for `OP_CHECKSIG` in the same
leaf except that the key version byte is 4. A message signed for a Schnorr key (0) or an SLH-DSA
key (2) is never the message of a SHRINCS key.

### Stack elements larger than 520 bytes

The rules of Part 2 apply with the sizes of this part. If the leaf script has `OP_CHECKSHRINCS`,
an element of the initial stack may also have one of the 256 signature sizes (548 to 4,619 bytes
for stateful signatures, 5,777 for stateless ones), or one of them and one byte more. Any other
size above 520 bytes fails, as before. In a P2MR leaf in which the rules apply, an element above
520 bytes cannot be copied or hashed, with the opcodes and the error of Part 2.

### Cost

Measured on an Apple M5 Max with SHA-256 hardware instructions, one thread (medians;
[signature-comparison.md](signature-comparison.md), Times):

| Signature | Size (bytes) | Verification |
|---|---:|---:|
| Stateful, first one-time key (depth 1) | 548 | 6,720 ns |
| Stateful, tenth one-time key (depth 10) | 693 | 6,996 ns |
| Stateful, deepest one-time key (depth 255) | 4,619 | 14,057 ns |
| Stateless | 5,777 | 43,704 ns |
| For comparison: Schnorr, BIP 340 | 64 | 13,284 ns |
| For comparison: SLH-DSA-SHA2-128s (Part 2) | 7,856 | 60,362 ns |

The four SHRINCS rows are from the benchmarks in `src/bench/shrincs.cpp`. The Schnorr and SLH-DSA
rows are `SchnorrVerify` and `SLHDSAVerify` from the main table of signature-comparison.md, not from
`src/bench/shrincs.cpp`; Schnorr ranged 13,284 to 13,887 ns across runs, and the worst-case figure
of 277.73 ns per weight unit below uses 13,887.

A check costs at least the size of its signature in validation weight. The worst case for each
weight unit, with SHA-256 without hardware instructions, is 55.73 ns, computed from the draft's
largest count of compressions, against 277.73 ns for Schnorr checks computed from the measured
time; 4,000,000 weight units of the worst case take about 0.22 s (computed). No block full of
`OP_CHECKSHRINCS` was built or timed.

Measured transactions with one P2MR input and one P2MR output, spent through a tree of two leaves
at depth 1 (a Schnorr leaf and a SHRINCS leaf; leaf script 50 bytes, control block 33 bytes):

| Spend through | Weight (WU) | vB |
|---|---:|---:|
| Stateful, first one-time key | 1,015 | 254 |
| Stateful, deepest one-time key | 5,086 | 1,272 |
| Stateless | 6,244 | 1,561 |
| For comparison: SLH-DSA (Part 2) | 8,307 | 2,077 |

The wallet's tree has three leaves, so its SHRINCS leaf is at depth 2 and every number of this
table is 8 vB larger there (Wallet: spending through SHRINCS).

Valid signatures are stored in the signature cache under their own domain, separate from ECDSA,
Schnorr and SLH-DSA entries.

### Policy

* In a P2MR spend of leaf version `0xc0`, while the rules apply to the next block, initial stack
  elements of the 256 signature sizes, and of each size plus one byte, are standard. All others
  keep the limits of Part 2.
* A public key of an undefined size is non-standard (step 5).

### SHRINCS keys from a BIP 32 key

A SHRINCS key is made from the private key of a BIP 32 child key, as an SLH-DSA key is (Part 3):

1. `I = HMAC-SHA512(key = "bitcoin-pq SHRINCS", data = the 32 bytes of the private key)`
2. The seed of the draft's key generation is `I[0:48]`: `sk_seed`, `sk_prf` and `pk_seed`, 16 bytes
   each.
3. The stateful tree has the shape the draft recommends for most uses: unbalanced, of depth 255,
   with 256 one-time keys. One-time key i (0 to 254) is at depth i + 1, and key 255 at depth 255.

| Private key of the child | SHRINCS public key |
|---|---|
| `01` 32 times | `f5c149344cdab852a3892586aca834ef18d4656e03aa48cfbb6fb513a731af2e526a0b44716781d7a43ab494d1f26495` |
| `fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140` | `26a2cc1c7ba816c8c4787841019ef479234ce280e25f3317825283b468bef4180bdd7b2dab298980735d91bd98ed2169` |
| `2b483c8355cdc225f3672038c93a23f0d4638ef7f1d9175e25f3d335443c132c` | `cbc304bd7993281eed3cf92d900cb9720e8b936aa2c20dc50b1aaf875117810542f30d948aa02e4ba875f4e1aa2f233e` |

The child is a hardened child of the node, and no public key of the node or of a key above it is
shown, for the reason Part 3 gives. The descriptor forms are in the table of Part 3, Descriptors,
and the PSBT fields (input subtypes `0x04` and `0x05`) in Part 3, PSBT.

### Wallet: SHRINCS keys

While `pqshrincs` is active for the next block, `createwalletdescriptor "p2mr"` makes a tree of
three leaves instead of two. While it is not active and `pq` is (on regtest with
`-vbparams=pqshrincs:-2:...`, or with `pqshrincs` scheduled and not active yet), it makes the tree
of two leaves of Part 3. Where `pq` is not active (main, testnet3, testnet4, signet, and regtest
with `pq` off or not active yet), the address type `p2mr` does not exist: the call fails with
"Unknown address type 'p2mr'", as in v32.1 (difference 10).

| Leaf | Depth | Key, with `c` 0 for receiving and 1 for change |
|---|---|---|
| `<key> OP_CHECKSIG` | 1 | The BIP 32 key `m/360h/coinh/0h/c/i` |
| `<key> OP_CHECKSHRINCS` | 2 | The SHRINCS key made from the hardened child `i` of the node `m/360h/coinh/3h/ch` |
| `<key> OP_CHECKSLHDSA` | 2 | The SLH-DSA key made from the hardened child `i` of the node `m/360h/coinh/1h/ch` |

```
mr({pk([fingerprint/360h/coinh/0h]XPUB/c/*),{shrincs([fingerprint/360h/coinh/3h/ch]KEYID:CHAINCODE/*h),slh([fingerprint/360h/coinh/1h/ch]KEYID:CHAINCODE/*h)}})
```

* The SHRINCS node is named and stored as the SLH-DSA node is: by the identifier of its public
  key and its chain code, and the wallet keeps its private key with the descriptor, not the
  master private key. Nothing that `listdescriptors` shows without private keys is an extended
  public key or a public key at or above the SHRINCS node. With private keys it shows
  `shrincs([fingerprint/360h/coinh/3h/ch]TPRV/*h)`.
* The tree is chosen when the descriptors are made, by whether `pqshrincs` is active for the
  next block: at `createwalletdescriptor "p2mr"`, and when `encryptwallet` makes the wallet's
  descriptors again from its new master key. So a wallet always gets P2MR addresses it may hand
  out (the address gate of `pqshrincs` refuses addresses with a SHRINCS leaf while it is not
  active).
* A wallet whose active P2MR descriptors have two leaves, on a chain where `pqshrincs` is
  active, gets the three-leaf pair from `createwalletdescriptor "p2mr"`, and the new pair is the
  active one. The two-leaf pair stays in the wallet, inactive: the coins on its addresses are
  still found and spent. If the active pair has three leaves already, the call fails with
  "Descriptor already exists".
* If `pqshrincs` is then no longer active for the next block, the three-leaf pair's addresses
  are refused, and `createwalletdescriptor "p2mr"` makes the two-leaf pair active again instead
  of failing; when `pqshrincs` is active again, the same call makes the three-leaf pair active
  again. No third pair is made, each pair goes on from the index it had reached, and the coins on
  both pairs stay found and spent. `createwalletdescriptor "p2mr"` makes active again any
  existing P2MR pair that it would make, also one that `encryptwallet` retired when it is called
  with that pair's `hdkey`; only P2MR descriptors are made active again this way (for the other
  address types an existing descriptor still gives "Descriptor already exists",
  `wallet_createwalletdescriptor.py` `test_imported_other_keys`). The call needs
  an unlocked wallet, as in v32.1.
* Each SHRINCS public key is stored when it is made, as the SLH-DSA keys are. A locked wallet
  gives out the addresses whose keys it has made, and then reports "Keypool ran out, please call
  keypoolrefill first": it never gives an address it has no keys for.
* With the default key pool of 1,000 (2,000 addresses), `createwalletdescriptor "p2mr"` took
  54.6 s, 55.4 s and 54.6 s for the three-leaf pair, and 19.5 s, 19.6 s and 19.3 s for the
  two-leaf pair (with `pqshrincs` off), measured on the 18-core Mac while no other build or test
  ran (other programs kept its load average at 6 to 9). The keys are made one after the other.
  The three-leaf pair adds 811,008 to 815,104 bytes to `wallet.dat` (about 406 bytes per address);
  the two-leaf pair 380,928 (190 bytes per address). The SHRINCS leaf adds about 216 bytes per
  address.
* **Limit:** creating the P2MR descriptors with the SHRINCS leaf takes about 55 s for the default
  key pool, and an RPC client with a 60-second timeout can give up before the node finishes,
  sooner on a slower or busier machine.

**Stateless unless told otherwise.** A wallet signs through the SHRINCS leaf with the stateless
path (about 1,516 vB per input; 1,569 vB for a payment from one coin) unless `shrincs_stateful`
was set when it made or imported its first SHRINCS keys. Then it signs with one-time keys (about
209 vB per input at the first one-time key; 262 vB for a payment from one coin), recorded in the
state file beside `wallet.dat`.

* `createwalletdescriptor "p2mr" {"shrincs_stateful": true}` is the opt-in. It is accepted only
  by the call that makes the wallet's first SHRINCS keys, or by a wallet that signs statefully
  already (otherwise: "shrincs_stateful is
  accepted only by the call that makes the wallet's first SHRINCS keys"), only for the
  three-leaf tree ("shrincs_stateful is only for P2MR descriptors with a SHRINCS leaf, which the
  wallet makes while pqshrincs is active for the next block"), and it cannot be undone. Its help
  says it is safe only if the wallet's directory is never copied, restored from a backup or
  loaded elsewhere, and no other wallet is made from the same seed.
* It is refused for a wallet whose database records that it may share its keys with another
  wallet (the events below): "shrincs_stateful is
  refused: REASON. Another wallet may hold the same SHRINCS keys, and two stateful copies would
  sign two messages with one one-time key". The same refusal answers `importdescriptors` with
  `shrincs_stateful`, whose help carries the same warning. An import with `shrincs_stateful` is
  itself the opt-in and sets no mark. It must give the wallet the private key of a `shrincs()`
  key (a private key of another leaf does not count, and neither does a watch-only import):
  otherwise it fails with "shrincs_stateful is only for an import that gives the wallet the
  private key of a shrincs() key" and changes nothing. It too is accepted only with the wallet's first SHRINCS
  keys, or by a wallet that signs statefully already (several such imports in one call into a
  blank wallet are accepted): a wallet that made or imported SHRINCS keys without it is refused
  with "shrincs_stateful is accepted only by the call that makes the wallet's first SHRINCS
  keys", even for its own descriptors. A wallet whose state turned stateless-only while it is
  loaded (another wallet of the process holds the same keys, event 4 of What the wallet
  guarantees, detects and cannot detect) refuses a later opt-in by either call with
  "shrincs_stateful is refused: REASON. ...", REASON that of its state, and adds nothing
  (`wallet_shrincs.py` `test_opt_in_after_a_conflict`); only the later imports of the call whose
  own opt-in found the other holder are accepted, with its warning. Each of these events, where `pqshrincs` can be active
  (below), records REASON in the wallet database, for good, and makes a stateful state
  stateless-only:

  | Event | REASON |
  |---|---|
  | `restorewallet` (the mark goes into a copy of the backup before the copy gets the wallet's name; see below) | the wallet was restored from a backup |
  | `migratewallet`: the legacy wallet, or its backup, can be migrated again, and each copy makes the same SHRINCS keys from the same seed | the wallet was migrated from a legacy wallet |
  | `importdescriptors` of a descriptor with SHRINCS private keys (the private key of a `shrincs()` key itself), without `shrincs_stateful` | a descriptor with SHRINCS private keys was imported without shrincs_stateful |
  | `importdescriptors` of any other descriptor with private keys, also one with a `shrincs()` key whose private key it does not give: `createwalletdescriptor "p2mr" {"hdkey": ...}` can make SHRINCS keys from it | a descriptor with private keys was imported |
  | `addhdkey` with an extended private key (not without one: the wallet then makes the key) | an extended private key was added with addhdkey |
  | `bitcoin-wallet createfromdump` | the wallet was made from a dump file |

  The record stays when the state file is deleted or put back from before. A wallet that loads
  with a stateless-only state file and no record writes the record. An event succeeds only if it
  read a mark that is there (which it keeps) or wrote its own: a read of the record that fails
  is not taken for a mark; the event reads it once more, keeps a mark (and its reason) that this
  read finds, and otherwise writes REASON, also over a record that cannot be read; if that write
  fails, the event fails (`shrincsstate_tests_wallet/failed_read_is_not_a_mark`).

  **The events are recorded only where `pqshrincs` can be active:** where the chain parameters of
  the node's network do not make `pqshrincs` never active (`ShrincsCanBeActive()` in
  `src/wallet/walletutil.cpp`). That is regtest by default, regtest with
  `-vbparams=pqshrincs:<start>:<timeout>` for any start other than -2 (also while the deployment
  is only scheduled), and `pqsignet`. The same event anywhere else writes no mark (the bullet
  "Where `pqshrincs` cannot be active" below). So a wallet that once imported private keys
  without `shrincs_stateful` where `pqshrincs` can be active, its own two-leaf descriptors
  included, never signs statefully; one that imported them anywhere else can opt in later (Known
  limits).
* `getwalletinfo` reports the mode in `shrincs_signing`: `{"mode": "stateful"}`, or
  `{"mode": "stateless-only", "reason": REASON}`, where REASON is that of the state file, of the
  record, or "shrincs_stateful was not set when the wallet made its first SHRINCS keys". The
  field is there only for a wallet with a SHRINCS key while `pqshrincs` is active for the next
  block; otherwise `getwalletinfo` answers as before.
* A backup taken before the wallet had P2MR descriptors and restored elsewhere makes the same
  SHRINCS keys with `createwalletdescriptor "p2mr"` as the original wallet. By default neither
  signs statefully; the restored one can never opt in if it was restored where `pqshrincs` can be
  active.
* `encryptwallet` of a stateful wallet keeps it stateful: its new descriptors are made from the
  wallet's own new master key.
* **Where `pqshrincs` cannot be active** (main, testnet3, testnet4, signet, and regtest where it
  is never active: with `-vbparams=pqshrincs:-2:...`, or with `pq` not always active and no
  `-vbparams=pqshrincs:...`), none of these events writes a mark. A wallet that went through one
  of them there carries no mark (Known limits). On main, testnet3, testnet4 and signet,
  `restorewallet` writes no state file and no SHRINCS record, as in v32.1. On regtest where
  `pqshrincs` is never active, the same holds for a backup without SHRINCS records. The load of a
  restored backup with a SHRINCS instance id there writes a stateless-only state file ("the
  SHRINCS state file is missing") and two records (the generation and the stateless-only mark).
  The load of a restored backup with any SHRINCS record replaces a `wallet.dat.shrincs` that was
  already in the directory with a stateless-only state. Either restored wallet signs statelessly
  for good.
* **Limit:** a wallet cannot tell that it is a copy when nothing recorded it. A wallet file or
  directory copied by hand, a wallet restored, migrated, made from a dump or given private keys
  (`importdescriptors`, `addhdkey`) by a program that does not record it (Bitcoin Core v32.1, a
  version of this program from before SHRINCS, or this program where `pqshrincs` cannot be
  active on that chain), or another wallet made from the same seed (by such a copy, or by a
  wallet that imported the same seed before this rule), can opt in as if it were the only one.
  This includes every wallet restored, migrated or made from a dump, and every wallet that
  imported a private key, on main, testnet3, testnet4 or signet, or on regtest where `pqshrincs`
  is never active: it carries no mark, and if `pqshrincs` later becomes active on that chain it
  can opt in as if it were the only copy. The same holds for a copy of the wallet directory
  loaded after a restart of the node, when no wallet of the node run since then held its keys (in
  one node run it stops: event 4 of What the wallet guarantees, detects and cannot detect); for
  `wallet.dat` and its state file put back to older copies (together, by a file-system or VM
  snapshot, or one after the other with no load in between) and loaded after a restart; and for
  the same keys imported with `shrincs_stateful` into a wallet loaded only in another node run
  than this one. An import with `shrincs_stateful` marks nothing for
  the other private keys of the same descriptor: if one of them is the master key of another
  wallet, `createwalletdescriptor "p2mr" {"hdkey": ...}` on this wallet makes that wallet's SHRINCS
  keys and signs them statefully. If two of them sign statefully, a one-time key can sign two
  messages, and then anyone who sees both signatures can forge a spend of that key. The wallet
  notices only another wallet of the same keys in the same node run (event 4; both turn
  stateless-only; an opt-in by `createwalletdescriptor` or `importdescriptors` that ends so
  returns a warning, "shrincs_stateful was accepted, but the wallet signs with the stateless path
  only from now on: REASON", `wallet_shrincs_create.py` `test_opt_in_that_ends_stateless`) and the
  other wallet's
  signatures that reach it (What the wallet guarantees,
  detects and cannot detect, below). Only opt in on a wallet that has never left the one device
  that signs with it.

### Wallet: spending through SHRINCS

While `pqshrincs` is active, a wallet started with `-p2mrspend=shrincs` spends its P2MR coins
through the SHRINCS leaf of the three-leaf tree `{Schnorr, {SHRINCS, SLH-DSA}}`. The SHRINCS and
SLH-DSA leaves are at depth 2, so their control blocks are 65 bytes; the Schnorr leaf is at depth
1 (33 bytes). The size that the fee is set for is taken from the tree of the coin. While
`pqshrincs` is not active, a wallet started with `-p2mrspend=shrincs` spends no P2MR coin, also not
through the SLH-DSA leaf of a two-leaf tree; start it with `-p2mrspend=slhdsa`. It still checks
the witnesses that are there under the chain's rules: `walletprocesspsbt` of a P2MR spend finalized
elsewhere, through the Schnorr or the SLH-DSA leaf, reports it complete, with or without `sign`,
and so does `signrawtransactionwithwallet` of the finished transaction, which it returns unchanged;
a spend through the SHRINCS leaf is not complete for either
(`wallet_p2mr.py` `test_finalized_psbt_where_the_wallet_has_no_leaf`). The exception is
Phase B of `pqsunset`, where every wallet spends through the SLH-DSA leaf while `pqshrincs` is not
active, whatever `-p2mrspend` says: a two-leaf coin is then spent through it with
`-p2mrspend=shrincs` too.

1. **The leaf is chosen per input.** A coin whose tree has a SHRINCS leaf is sized and signed
   through it; a coin whose tree has none (the two-leaf tree `{Schnorr, SLH-DSA}`) through its
   SLH-DSA leaf, and so is a coin whose descriptor gives the wallet the private key of its SLH-DSA
   leaf and not that of its SHRINCS leaf (an import of `mr(pk(XPRV/...),{shrincs(HEX),slh(XPRV/...)})`).
   In a tree with several leaves of one kind, the private key of one of them is enough, for the
   choice, for the private keys given to the signer and for the signature; the input is sized for
   the deepest leaf of the kind.
   A wallet that holds neither key (watch-only) sizes the SHRINCS leaf. One transaction can spend
   both kinds of coin.
2. **Stateful or stateless.** A wallet that opted in with `shrincs_stateful` (Wallet: SHRINCS keys
   above) and whose state file it trusts signs with the next one-time key; every other SHRINCS
   signature is stateless (5,777 bytes). So is every signature with a hash type other than
   `SIGHASH_DEFAULT` and `SIGHASH_ALL` (the `sighashtype` of `signrawtransactionwithwallet` or
   `walletprocesspsbt`, or a hash type that a PSBT input carries), also by a wallet that signs
   statefully: the message of any other hash type leaves out other inputs or outputs of the
   unsigned transaction by which the wallet counts its one-time keys
   (`shrincs_descriptor_tests/one_time_key_only_for_default_and_all`, `wallet_shrincs.py`
   `test_hash_types`). So, too, is the signature of an input whose coin the wallet could not select
   as safe at that moment. Only an output whose transaction is confirmed in the active chain, or is
   in the mempool and trusted (`CachedTxIsTrusted`: the wallet's own, with trusted inputs), so not
   conflicted, abandoned or replaced, that is not a coinbase output before it is mature, and that
   no confirmed transaction other than the one being signed spends, takes a one-time key
   (`wallet_shrincs.py` `test_coins_that_take_a_key`, `wallet_shrincs_samekey.py`
   `test_immature_coinbase`). A spend still in the mempool does not count, as it can be replaced:
   the replacement that `bumpfee` signs, or that `walletprocesspsbt` signs after `psbtbumpfee`,
   takes a new one-time key. The wallet sizes every other coin stateless. A
   transaction that is signed in the call that funds it
   (`sendtoaddress`, `sendmany`, `bumpfee`, `sendall`, and `send`, also with `psbt: true` or
   `add_to_wallet: false`, which return it signed) is sized from the state under the same hold of
   the wallet lock that signs it. The inputs of one SHRINCS key are sized at one one-time key after
   the other, counted once for the whole transaction: its preset inputs first, in the order in
   which they are given (the order of the inputs of the transaction), then the coins that
   coin selection may add (`wallet_shrincs_samekey.py`). An input whose weight the caller gives
   (`inputs` with `weight`, `input_weights`) is sized at that weight and still counts: the next
   input of its key is sized at the one-time key after it. `send` refuses, before anything is
   signed and with no one-time key used, a given weight below the weight with which the wallet
   itself signs that input through its SHRINCS leaf ("Input TXID:N was given the weight W, less
   than X, ..."), also 1 WU below it, which the check after signing does not catch when both round
   to the same virtual size. A wallet that signs through the SHRINCS leaf statelessly (one that
   never opted in, or one that is stateless-only) refuses in the same way a weight below the size
   of its stateless signature. The limit is the size of the largest SHRINCS leaf of the coin's
   tree, not necessarily that of the leaf the wallet signs with: a leaf whose key the wallet does
   not hold is sized for
   a stateless signature, so a coin of an imported tree with another party's SHRINCS leaf next to
   the wallet's own is held to the stateless size. A weight given for any other input keeps its
   meaning. The wallet keeps the size that the fee was set for, computed
   when the fee was set, and refuses a signed transaction that is larger, by any amount (an input
   sized for a one-time key and signed statelessly, because the state changed in between), with
   "The signed transaction is larger than its fee was set for (for example, ...). Nothing was
   sent; make the transaction again": nothing is sent or added to the wallet, and the coins that
   `lock_unspents` locked for it are unlocked. A signed transaction of that size or smaller is accepted. So its fee is at least the
   fee rate times the size of the signed transaction. A `send` or `sendall` result that is not
   complete (an input that another wallet signs) cannot be measured whole: each P2MR input that
   it signed is checked against the weight that input was sized for, and the result is refused the
   same way if one is heavier; inputs of other types cannot carry a SHRINCS signature and are not
   checked (`wallet_shrincs_spend.py`
   `test_switch_between_funding_and_signing`, for `sendtoaddress`, `send`, `bumpfee`, `sendall`
   and `send` with an external input, with `-testshrincsswitch`;
   `spend_tests/shrincs_switch_after_funding_refused` and
   `shrincs_bumpfee_signed_size_checked`). A transaction that is signed in another call or by
   another wallet (`fundrawtransaction`, `walletcreatefundedpsbt`, `psbtbumpfee`, a wallet without
   private keys, locked, or with an external signer) is sized for the stateless signature plus one
   byte, the largest. `psbtbumpfee` sizes an input of another party from its witness in the
   transaction it replaces; while the rules apply to the next block, each SHRINCS signature that
   this witness verifies with is counted as the stateless signature plus one byte too, the rest of
   the witness as it is (`test_psbtbumpfee_external_shrincs_input`). If the other party signs the
   replacement through a larger leaf than the one it signed the replaced transaction with, for
   example its SLH-DSA leaf instead of its SHRINCS leaf, the replacement pays less than the rate
   asked for.
3. **One copy of the wallet never signs two messages with one one-time key.** `bumpfee` and
   every other signing of a changed transaction take a new one-time key for each input that may
   take one (item 2): two coins of one key take two keys, and a stateless signature takes none.
   Signing the same
   transaction again (`signrawtransactionwithwallet`, `walletprocesspsbt`) while the wallet stays
   loaded gives the same signature, bit for bit, and uses no further key. After the wallet is
   loaded again it signs that transaction with the next one-time key: another signature, and one
   more key used. Copies of the wallet are not covered (What the wallet guarantees, detects and
   cannot detect).
4. **In Phase B of `pqsunset`** the wallet signs a coin through its SHRINCS leaf when its tree has
   one (as item 1 says) and `pqshrincs` is active, and otherwise through its SLH-DSA leaf, whatever `-p2mrspend`
   says, as the first item of The wallet in Phase B (Part 4) says too. The check of a Phase B
   transaction before it is reported complete includes the `OP_CHECKSHRINCS` rules.
5. **The graphical interface always signs statelessly.** One value in the wallet interface that
   it uses (`src/wallet/interfaces.cpp`) is read by both the sizing and the signing of each of its
   routes (send, fee bump, PSBT). It uses no one-time key and writes nothing to the state file.
6. **`migratetop2mr` proves the SHRINCS leaf too.** For an address whose tree has a SHRINCS leaf,
   the proof of item 5 of Moving coins to P2MR addresses (Part 3) also signs through that leaf and
   checks the witness with the `OP_CHECKSHRINCS` rules. That signature is stateless: the proof uses
   no one-time key and writes nothing to the state file. If the wallet cannot sign through the
   SHRINCS leaf, the call fails with an error that names that leaf, and no coin moves.
7. **A switch to stateless-only is recorded in the wallet database before the state file is
   written.** A crash between the two leaves a state file older than the database, which the wallet
   does not trust: after a restart it signs statelessly, also when the old state file is put back
   alone. Either write alone makes a restart stateless-only. If both fail, the wallet signs
   statelessly in memory, the switch reports a failure, and both writes are tried again at every
   later switch, signature, signature seen on the chain or in the mempool, and at the unload,
   until both are done; each call reports a failure until one of them is
   (`shrincsstate_tests/failed_stateless_switch_is_retried`). A wallet whose generation record
   cannot be read has no database write here: its switch fails, with the same log line, until
   the file is written (`failed_stateless_switch_without_record`).

Measured on regtest, a payment from one coin at a three-leaf address to one P2MR output
(`wallet_shrincs_spend.py`, `test_one_leaf_each`, asserts these sizes):

| Leaf | Signature | Weight | Size |
|---|---|---|---|
| Schnorr | 64 bytes | 513 | 129 vB |
| SLH-DSA | 7,856 bytes | 8,339 | 2,085 vB |
| SHRINCS, stateless | 5,777 bytes | 6,276 | 1,569 vB |
| SHRINCS, stateful, first one-time key | 548 bytes | 1,047 | 262 vB |

**Limits.** The sizes per input below are computed from the measured payments above (the weight of
an input is that of the payment less 214), not measured on their own.

| Limit | Worst case per input |
|---|---|
| A transaction funded under one leaf and signed under another pays the fee of the wrong leaf (the limit of Part 3, Wallet spending). Funded for SHRINCS and signed through SLH-DSA (signed by a node started with `-p2mrspend=slhdsa`, or without `pqshrincs` active) | Sized 1,516 vB, signed 2,032 vB: 516 vB of fee too little |
| The same, funded under `-p2mrspend=schnorr` and signed through SHRINCS, stateless | Sized 75 vB, signed 1,516 vB: 20 times too little |
| Funded by one call (sized stateless plus one byte) and signed statefully by another | Sized 1,516 vB, signed 209 vB: about 7 times too much |
| The graphical interface signs statelessly a coin that the wallet could sign statefully | 1,516 vB in place of 209 vB |
| A signature with a hash type other than `SIGHASH_DEFAULT` and `SIGHASH_ALL` is stateless (item 2), also of a coin that the wallet could sign statefully. No call that funds and signs takes a hash type (`sendtoaddress`, `sendmany`, `send`, `sendall` and `bumpfee` sign with `SIGHASH_DEFAULT`); `fundrawtransaction` and `walletcreatefundedpsbt` size the stateless signature plus one byte, which is the size of such a signature | None paid too little: measured, 1,605 vB at 10.000 sat/vB for 10 asked (`walletcreatefundedpsbt`, then `walletprocesspsbt` with `ALL\|ANYONECANPAY`, `test_hash_types`); 1,516 vB in place of 209 vB against a stateful signature |
| A later one-time key makes a larger stateful signature. A transaction sized and signed in one call pays for it; one funded first is sized for the stateless signature | Measured: 548 bytes at the first key, 564 at the second |
| Each coin takes its own one-time key: 256 confirmed payments to one address use up the one-time keys of its SHRINCS key, and the coins after them are signed statelessly. A coin that the wallet could not select as safe (another party's payment still unconfirmed, a replaced one, or a coinbase output before it is mature) is signed statelessly, also by a wallet that signs statefully | 1,516 vB in place of 209 vB for each such coin |

### What the wallet guarantees, detects and cannot detect

The wallet keeps a state file beside `wallet.dat` (`wallet.dat.shrincs`) with the next one-time
key of each SHRINCS key that has signed, and a generation number that rises with every write of
that file. Before each stateful signature it writes the new state file to a temporary file
(`wallet.dat.shrincs.new`: whatever is at that name is removed first, a link and not what it leads
to, and the file is made new, never opened through a link nor as a FIFO; if it cannot be made, the
write fails), flushes it, renames it over the state file and flushes the directory, then records the generation
in `wallet.dat`, and only then signs; every other write of the state file is recorded in
`wallet.dat` the same way, a switch to stateless-only before the file is written (item 7 above).
The first write, at the opt-in, is recorded too (generation 1) before the opt-in succeeds
(`shrincsstate_tests_wallet/opt_in_records_generation_one`); if it cannot be recorded, the opt-in
fails and removes the state file it wrote (or, if that cannot be removed, makes it stateless-only),
so that nothing loads stateful from it (`shrincsstate_tests/failed_creation_record_leaves_no_file`).
A state file older than the recorded generation, or one it cannot trust, makes the wallet sign
statelessly for good. Crashes were tested as a killed process only. No write makes the state file
larger than the 64 MiB that the wallet reads back, and generation 2^64 - 1 is terminal: a stateful
write never reaches it, and a stateless-only state stays at it. A signature whose write would pass
either bound (a key new to a full file, or a state at generation 2^64 - 2) turns the wallet
stateless-only for good and is made statelessly; it is never refused for good ("the SHRINCS state
file has room for no further key", "the SHRINCS state generation cannot rise further"). A state
file at generation 2^64 - 2 or above loads stateless-only. A stateless-only file that would pass
the size bound leaves out the next indexes, which it does not use
(`shrincsstate_tests/file_size_bound`, `largest_generation_is_terminal`).

"Guaranteed" holds inside one copy of the wallet. "Detected" means that the wallet sees the case
and answers it by signing statelessly from then on. "Not detectable" means that a one-time key can
sign two messages.

| Situation | Class | Rests on | Test |
|---|---|---|---|
| Several signing calls at once that spend coins of one key | **Guaranteed**: each one-time key once, no call fails | the wallet lock, then the lock of the state | `wallet_shrincs.py` `test_w6_concurrent` (8 calls: keys 0 to 7, each once) |
| The process killed at any of 5 points between deciding to sign and releasing the signature | **Guaranteed**: it restarts stateful, and no later signature uses a one-time key that one before the kill could have used | write order: temporary file, flush, rename, directory flush, database record, signature | `wallet_shrincs.py` `test_w5_crash_points` (`-testshrincscrash`, each point 2 times by default) |
| The process killed after a signature was returned, before it was broadcast | **Guaranteed**: the one-time key stays used | as above | `wallet_shrincs.py` `test_w4_kill_after_signing` |
| A write of the state file, or its record in the database, fails (a full disk, a wallet directory that cannot be written, something at the temporary file's name that cannot be removed) | **Guaranteed**: no one-time key signs; the input is signed with the stateless path in the same call, as is every later input of that call without another try (an input under a limit, which asks for a one-time key, is refused), and the failure is logged once per call with the file and the system error. The wallet stays stateful, and the one-time key counts as used while it stays loaded. A reload before a later write succeeds can give that key again if the write failed before its rename (the file of before is read); no signature was made with it. A call that funds and signs, whose fee was set for the one-time key, refuses: "The SHRINCS state file could not be written (the log names the file and the error), so an input was signed with the stateless path, and the signed transaction is larger than its fee was set for. ..." | error checks | `shrincsstate_tests/write_failure_gives_no_key`, `failed_write_then_reload`, `failed_write_once_per_call`; `wallet_shrincs.py` `test_state_file_cannot_be_written` (`walletprocesspsbt`: two inputs stateless, complete, one log line; `sendtoaddress` and `send` refused with that text; afterwards the next one-time key after the three counted) |
| A key of the wallet turns stateless-only between funding and signing (another wallet of the process with the same keys) | **Guaranteed**: a transaction signed larger than its fee was set for is refused; nothing is sent, and no one-time key signs another message | the size kept from funding; a one-time key is recorded before it signs | `wallet_shrincs_spend.py` `test_switch_between_funding_and_signing`, `spend_tests/shrincs_switch_after_funding_refused` |
| An `importdescriptors` request that fails its checks, including a descriptor the wallet has with a range that leaves out the current one | **Guaranteed**: no change of the SHRINCS state, no state file, no mark. Only a failed write to the wallet database, or a key that fails to derive after the first one did, can come after the change, and that fails safe | every descriptor of a request that would change the SHRINCS mode (an opt-in, a SHRINCS private key, or any private key where `pqshrincs` can be active) is checked before the first is added; any other request adds each descriptor once it is checked, as v32.1 does (a failed multipath request keeps the update of an alternative added before the one that failed) | `wallet_shrincs_create.py` `test_import_is_a_copy`, `test_failed_multipath_import` |
| The same message signed again | **Guaranteed**: the same one-time key and the same signature while the wallet stays loaded and stateful; after it is loaded again, the next key; once the wallet is stateless-only, a stateless signature | deterministic signing; a memo per key and signature hash, consulted after the mode | `wallet_shrincs_spend.py` `test_bumpfee_and_resigning`, `wallet_shrincs.py` `test_w9_psbt`, `shrincsstate_tests/same_message_same_one_time_key`, `same_message_same_signature` and `stateless_only_before_the_memo` |
| Another party's PSBT or raw transaction: inputs that spend outputs no transaction of the wallet has (also paying the wallet's own address), or one unsigned transaction sent again and again with another amount or scriptPubKey of an input, or another scriptSig of another party's input (each a new message for the wallet's input, or a new txid) | **Guaranteed** while the wallet stays loaded: a one-time key only for the input that spends a coin that the wallet could itself select as safe at that moment (item 2: an output of a transaction confirmed in the active chain, or in the mempool and trusted, so not conflicted, abandoned or replaced, not a coinbase output that is not mature yet, and spent by no confirmed transaction other than the one being signed), by a SHRINCS key of that output, with hash type `SIGHASH_DEFAULT` or `SIGHASH_ALL`, and a key signs statefully at most once per coin of that key that an unsigned transaction spends (two coins of one key in one transaction take two keys, as their fee is sized). The unsigned transaction is the one with every scriptSig and witness left out, on both routes, as a PSBT has it; the message of those two hash types commits to every field of it (version, every input's outpoint and sequence, every output, lock time), so one message never gets two unsigned transactions. Every other signature is stateless (never refused, no index reused), also one of another hash type, whose message leaves out other inputs or outputs. The count is in memory, like the memo of messages: each restart lets the same unsigned transaction take at most that many more keys | the keeper of one signing call (`ShrincsTxKeeper`, given the outpoint each input spends) on both signing routes (`SignTransaction`, `FillPSBT`) | `wallet_shrincs.py` `test_psbt_of_another_party` (260 variants of one unsigned transaction: one key, 259 stateless signatures; another transaction of the same coin takes the next key), `test_psbt_invented_inputs` (40 inputs: no key) and `test_raw_of_another_party` (12 `signrawtransactionwithwallet` calls with another scriptSig and amount of the other party's input: one key; an invented input of the wallet's address before its real coin: stateless, the real coin key 0), `test_hash_types` (12 `signrawtransactionwithwallet` calls with `ALL\|ANYONECANPAY`, and 12 with `NONE\|ANYONECANPAY`, each with another sequence of the other party's input and another amount of the wallet's own coin in `prevtxs`: no key; each ANYONECANPAY type twice through `walletprocesspsbt`: no key), `test_coins_that_take_a_key` (one `walletprocesspsbt` of the 8 outputs of another party's fan-out to the wallet's address that it replaced: no key; another party's payment still in the mempool: no key, also through `send` with `include_unsafe`, at the rate asked; a confirmed coin, the wallet's own change in the mempool, a coin spent in the mempool and its `psbtbumpfee` replacement: one key each; a coin spent by a confirmed transaction: no key); `wallet_shrincs_samekey.py` `test_immature_coinbase` (an immature coinbase output: no key, through `walletprocesspsbt` and `send`; once mature: key 0); `shrincsstate_tests/one_key_per_unsigned_transaction` |
| `bumpfee`; a candidate transaction that `sendtoaddress` or `sendall` drops | **Guaranteed**: each bump takes a new one-time key for each input that may take one (two inputs of one key take two; a stateless bump takes none); a dropped candidate is not signed | each version is another message; candidates are built unsigned | `wallet_shrincs.py` `test_w7_bumpfee` and `test_keys_per_call`, `wallet_shrincs_spend.py` `test_bumpfee_and_resigning` |
| The last of the 256 one-time keys of a key | **Guaranteed**: one-time key 255 is recorded as used before it signs; after it, that key signs statelessly | write first | `shrincsstate_tests/last_one_time_key` |
| A locked wallet | **Guaranteed**: it cannot sign; `sendall` returns an incomplete PSBT, which `walletprocesspsbt` completes after the wallet is unlocked | the private keys are encrypted | `wallet_shrincs.py` `test_locked_sendall` |
| The graphical interface; the proof of `migratetop2mr` | **Guaranteed**: stateless, no one-time key used | item 5 and item 6 above | `spend_tests/shrincs_gui_signs_stateless`; `wallet_shrincs_spend.py` `test_wallet_made_keys`, `wallet_p2mr_migrate.py` `test_three_leaf_destination` |
| A wallet that did not opt in | **Guaranteed**: it never signs statefully | stateless unless told otherwise | `wallet_shrincs_create.py` `test_three_leaves` and `test_restored_backup_on_second_node` |
| `wallet.dat` put back to an older copy, the state file kept | **Guaranteed**: the state file wins; the next payment uses the next one-time key. A `wallet.dat` from before the opt-in has no instance id and signs statelessly ("the wallet database has no SHRINCS instance id, but a SHRINCS state file is there") | the state file is the authority | `wallet_shrincs.py` `test_w3_stale_backup` (b) |
| A second process that opens the same wallet directory | **Guaranteed**: refused | SQLite's exclusive lock | `wallet_shrincs.py` `test_w8_cloned_signer` |
| Where `pqshrincs` cannot be active | **Guaranteed**: no event writes a mark. On main, testnet3, testnet4 and signet no wallet writes a state file or a SHRINCS record, and a `wallet.dat.shrincs` already there (a file or a FIFO) is not opened and stays as it was. On regtest with it off, the same holds for a wallet without SHRINCS records, also one that `restorewallet` restores into a directory that holds such a file. On regtest with it off, a wallet with SHRINCS records loads a state file that is there and reconciles it (difference 10); the load of a restored backup with a SHRINCS instance id writes a stateless-only state file, and the load of one with any SHRINCS record replaces a file already at that name with one | the events write only where it can be active; the load returns before the state file where `pqshrincs` can never be active, and, where it is only off, for a wallet without SHRINCS records | `shrincsstate_tests_main/nothing_written_where_shrincs_cannot_be_active`, `stray_state_file_left_alone_where_shrincs_cannot_be_active` (main: a file, a FIFO, a restore); `wallet_shrincs.py` `test_deployment_off_and_on` (regtest with `pqshrincs` off: the same three); `wallet_shrincs_create.py` `test_restore_where_shrincs_cannot_be_active` (no state file) |
| The events of the table under Wallet: SHRINCS keys (restore, migration, import of private keys without `shrincs_stateful`, `addhdkey` with a key, `createfromdump`), where `pqshrincs` can be active | **Detected**: stateless for good, recorded in the database | the record is kept when the state file is deleted or put back | `wallet_shrincs_create.py`, `wallet_shrincs.py` `test_w3_stale_backup` (a), `shrincsstate_tests_wallet/migrated_wallet_never_signs_statefully` and `first_mark_is_kept` |
| The state file missing, torn, unreadable, of another wallet instance, or there while the database has no instance id | **Detected** at load | checksum, version, instance id | `shrincsstate_tests/torn_write`, `wrong_instance_id`, `missing_file`, `file_without_instance_in_database`; `wallet_shrincs.py` `test_w8_cloned_signer` (a: only `wallet.dat` copied) |
| A SHRINCS record of the database there but unreadable, beside a state file that matches | **Detected** at load: stateless for good; the record is not overwritten | absent, readable and unreadable records are told apart | `shrincsstate_tests_wallet/unreadable_record_fails_closed` |
| The state file alone put back to a copy from before a signature, also when that signature is not among the wallet's transactions | **Detected** at load | the generation recorded in `wallet.dat`, and the check of the wallet's transactions | `wallet_shrincs.py` `test_state_file_rolled_back_alone` and `test_state_file_alone_signature_outside_wallet`; `wallet_shrincs_spend.py` `test_state_not_trusted` |
| A switch to stateless-only, then the state file of before the switch put back alone | **Detected** at load | every write is recorded | `wallet_shrincs.py` `test_state_file_alone_after_stateless_switch` |
| The process killed between the two writes of a switch to stateless-only, then the old state file put back alone | **Detected** at load | the database is written first | `wallet_shrincs_spend.py` `test_crash_in_stateless_switch`, `shrincsstate_tests/stateless_switch_recorded_before_the_file` |
| `wallet.dat` put back, and later the state file put back, with a load in between | **Detected** at the second load | the first load records the state file's generation | `wallet_shrincs.py` `test_database_then_state_file_rolled_back` |
| The same keys stateful in two wallets loaded at the same time in one process (imported twice, or a directory copied to a second name) | **Detected** at load or import: both wallets stateless for good | the registry of stateful keys of the process | `wallet_shrincs.py` `test_two_copies_one_node`, `wallet_shrincs_spend.py` `test_state_not_trusted`, `shrincsstate_tests/two_signers_in_one_process` |
| The same, when one wallet derives the key only later | **Detected** when the input is sized | the registry is checked when an input is sized and when a key is used | `wallet_shrincs.py` `test_overlap_found_when_sizing` |
| In one node run: a copy loaded after the wallets that held its keys were unloaded, or beside one of them loaded stateless-only (in either order); a wallet moved to another directory, or its whole directory put back to a copy from before a signature, and loaded again | **Detected** at load: stateless for good | the registry remembers every SHRINCS key of the node run (event 4) | `wallet_shrincs.py` `test_copies_after_a_conflict`; `shrincsstate_tests/copies_after_their_holders_unloaded`, `stateless_only_copy_stops_a_loaded_holder`, `rolled_back_file_loaded_again_stops`, `moved_file_loaded_again_stops` |
| Another holder's transaction reached this node before the signing call | **Detected**, within the scope of Known limits: stateless | every RPC that can sign statefully (`sendtoaddress`, `sendmany`, `send`, `sendall`, `bumpfee`, `signrawtransactionwithwallet`, `walletprocesspsbt`) waits for the whole queue of wallet notifications while the wallet signs statefully. So do `psbtbumpfee`, which does not sign, and `migratetop2mr`, whose proof is stateless. Every other RPC waits only as in v32.1 | `wallet_shrincs.py` `test_signature_seen_just_before_signing` (`sendall`), `test_signature_seen_before_each_signing_call` (`sendtoaddress`, `sendmany`, `send`, `walletprocesspsbt`, `signrawtransactionwithwallet`, `bumpfee`) and `test_w8_cloned_signer` (b'); `psbtbumpfee` and `migratetop2mr` by reading the code |
| **Another holder's spend of a coin whose funding transaction this wallet never stored (an address that the copy handed out and this wallet has not yet seen paid)** | **Not detectable** when the spend arrives: only a spend of a coin the wallet has counts as a sighting. A rescan over the funding block and the spending block detects it (every transaction it scans is checked, after the funding transaction is stored) | the coin must be the wallet's | by reading the code, not tested |
| The whole wallet directory rolled back; the later signatures were mined or in the mempool before it signs | **Detected** at load | the rescan from the old position | `wallet_shrincs.py` `test_w3_stale_backup` (c1) |
| **The whole wallet directory copied to another node; both sign before either sees the other's transaction, or a PSBT is handed over** | **Not detectable** | one holder only | `wallet_shrincs.py` `test_w8_cloned_signer` (b): the test finds the reuse of one-time key 0 |
| **The whole wallet directory rolled back (also by a file-system or VM snapshot) and loaded after a restart of the node (in the same node run: detected, above); the later signatures never reached this wallet** | **Not detectable**; seen later only when a signature at or above its next one-time key appears | both files never go back | `wallet_shrincs.py` `test_w3_stale_backup` (c2, with a restart): the reuse of key 0; snapshots not tested |
| **A copy loaded after a restart of the node, when no wallet of the node run since then held its keys: a copy that was not loaded when a conflict happened is not marked on disk, nor is one whose mark the node did not write before it stopped (it stopped between writing the two wallets' marks of a conflict; that copy and the marked one loaded again in one node run complete it, in either order: `copies_after_their_holders_unloaded`, `stateless_only_copy_stops_a_loaded_holder`), and after a restart nothing stops it until a signature of the key is seen on the chain or in the mempool; both files put back one after the other with no load in between; the same keys imported with `shrincs_stateful` into a wallet loaded only in another node run than this one** | **Not detectable** | one holder only | not tested |
| **A copy, a restore, a migration, a dump or an import of private keys that nothing recorded (v32.1, a version of this program from before SHRINCS, or this program where `pqshrincs` cannot be active), or another wallet made from the same seed, that opts in** | **Not detectable** | the Limit of Wallet: SHRINCS keys | not tested by a test; reproduced by hand on regtest for an import (Known limits) |
| The process stopped by `restorewallet` at any point, or two calls of `restorewallet`, `createwallet` or `loadwallet` of one name at once | **Detected**: the restored database is marked before any call can load it; the wallet signs statelessly and refuses the opt-in, whatever lies beside it | the mark is written into a copy under a name of its own, whose application id is zeroed until then (no call takes it for a wallet), and the copy gets the wallet's name by a hard link that fails if a database is there | `wallet_shrincs_create.py` `test_restore_killed_between_its_writes` (`-testshrincscrash=restore:1`, after the copy has the wallet's name) and `test_concurrent_restores` (60 races of two `restorewallet` calls); `wallet_shrincs_restore.py` `test_restore_and_load_race` (200 races of `restorewallet` and `loadwallet`) and `test_restore_and_create_race` (400 races of `restorewallet` and `createwallet`); `shrincsstate_tests_wallet/restore_mark_is_in_the_copied_database` |
| **An import with `shrincs_stateful` whose descriptor holds the master key of another wallet** | **Not detectable** | the Limit of Wallet: SHRINCS keys | not tested |
| **Another holder's signatures outside the scope of Known limits** | **Not detectable** | | not tested |
| **A power cut, an operating-system crash, a disk that ignores flushes** | **Not detectable** if the disk ignores flushes; not tested otherwise | Known limits | none |
| **Someone who can write files but has no passphrase puts back both the state file and `wallet.dat`, or writes a state file of their own** | **Not detectable**: neither file is authenticated by the wallet passphrase, and the state file's checksum is not keyed: a forged state file with lower next one-time keys and a correct checksum, at the recorded generation or above it, loads stateful, and its one-time keys sign again | both files never go back; no one writes the state file but the wallet | not tested (the mechanism of the rollback rows) |
| Someone who can write only into this wallet's directory puts a link at the temporary file's name (to another wallet's `wallet.dat` or state file), or a link, a FIFO or a directory at the state file's name | **Guaranteed**: no file outside this wallet's own two names is written, and no load or signature waits on a FIFO | the temporary file is made new, never through a link; a state file that is not a regular file is not opened | `shrincsstate_tests/temporary_name_planted_as_a_link` (the target byte for byte as before), `fifo_at_the_temporary_name`, `state_file_that_is_not_a_regular_file`, `temporary_name_that_cannot_be_made_is_a_failed_write` |

A one-time key that signed two messages costs its coins: anyone who sees the two signatures can
forge a third. Counted, not run (signature-comparison.md, SHRINCS): a forger needs a median of
2^38.5 SHA-256 compressions after two signatures of one one-time key (2^26.1 to 2^51.7 over 300
random pairs), about 3.3 hours on one core of the 18-core Mac, and 2^24.7 after three. The node
cannot see a reuse: both signatures verify.

Every event that makes a wallet stateless-only:

1. The six events of the table under Wallet: SHRINCS keys, where `pqshrincs` can be active. They
   are recorded in the database. Elsewhere they make no wallet stateless-only.
2. A wallet that made or imported its first SHRINCS keys without `shrincs_stateful`: it never
   had a stateful state ("shrincs_stateful was not set when the wallet made its first SHRINCS
   keys").
3. At load: the state file is missing ("the SHRINCS state file is missing"), cannot be read ("the
   SHRINCS state file cannot be read"; so is anything at that name that is not a regular file: a
   link, also one that leads nowhere, a FIFO or a device, none of which is opened; a directory
   there makes the load fail, as the stateless-only file cannot replace it), is of another wallet instance, is there while the database
   has no instance id, or is older than the database ("the SHRINCS state file is older than the
   wallet database (generation <n>, the database has <m>)"); or the generation of a newer state
   file cannot be recorded in the database.
   Also at load: one of the three SHRINCS records of the database (instance id, generation,
   stateless-only record) is there but cannot be read or decoded ("the SHRINCS instance id in the
   wallet database cannot be read", "the SHRINCS state generation in the wallet database cannot be
   read", "the SHRINCS stateless-only record in the wallet database cannot be read"). The wallet
   still loads, so that its coins can be spent statelessly, and leaves that record as it is (an
   event of the table under Wallet: SHRINCS keys later replaces a stateless-only record that
   cannot be read with its own mark). A
   wallet with no SHRINCS keys and no state file whose records cannot be read (also when the
   database cannot open a cursor) gets no state, no file and no record, on every network; nothing
   it holds signs through a SHRINCS leaf, and an opt-in to stateful signing is refused while any
   of its SHRINCS records cannot be read ("A SHRINCS record of this wallet cannot be read; this
   wallet signs with the stateless path only. Its coins can still be spent; to sign statefully,
   send them to a new wallet that opts in with shrincs_stateful"; for the stateless-only record,
   the refusal "shrincs_stateful is refused: the SHRINCS stateless-only record in the wallet
   database cannot be read. ..." comes first), so that no record is overwritten
   (`shrincsstate_tests_wallet/unreadable_record_without_shrincs_keys_writes_nothing`, each of the
   three records).
4. Another stateful wallet of the process holds the same wallet instance or one of the same
   SHRINCS keys, found when a wallet is loaded or opts in, when an input is sized or when a key is
   used: both turn stateless-only ("another wallet loaded in this process signs statefully for the
   same wallet instance or the same SHRINCS keys").
   Both turn stateless-only in memory while the process-wide registry is held, so that neither
   gives out a one-time key from then on; the writes of the switch (each wallet's database record
   and state file) follow after the registry is released, so that a wallet of the process that
   signs for other keys does not wait for another wallet's database
   (`shrincsstate_tests/claim_writes_without_the_registry`). A later claim of the same keys does
   not wait for a wallet that is stateless-only already, whose switch may still be being written
   (`overlapping_claim_does_not_hold_up_an_unrelated_one`). Through the wallet one wait remains: a
   claim that turns a stateful wallet stateless-only while that wallet writes a one-time key (its
   state file and database record) waits, holding the registry, until that write is done, and
   claims of other keys wait behind it for that one write. Inside the state class, a second
   signature of the same state while its first one writes would wait in the same way. No call of
   the wallet makes one, because every signing call of a wallet holds that wallet's lock for the
   whole call. What a user can observe: while a stateful wallet writes one one-time key, a load,
   an opt-in, a sizing or a signature of another wallet of the process with the same key waits
   until that write is done, and so can such a call of any other wallet of the process that comes
   after it. A database that fails while it records a switch
   (one that throws, as SQLite does when it cannot prepare its statements) counts as a failed
   write: the switch stays pending and is tried again, and the unload does not wait for ever
   (`throwing_record_is_a_failed_write`). A loaded wallet that held that
   instance or key while it was stateful counts also once it is stateless-only (after an earlier
   conflict, or for any other reason): it may have used the one-time keys that the later wallet
   would give, so the later wallet turns stateless-only too
   (`shrincsstate_tests/third_copy_after_a_conflict`).
   For the life of the process the registry never forgets a SHRINCS key it has seen, also after
   every wallet that held it is unloaded. Per key it remembers whether the key is stopped (a
   wallet that held it was switched to stateless-only in this process, or was loaded
   stateless-only), the path of the state file that last held it statefully, and the next
   one-time key after the highest that a wallet of the process gave out for it. A wallet that
   claims a key turns stateless-only before it can sign if the key is stopped ("another wallet of
   this process with the same SHRINCS keys signs, or signed, with the stateless path only"), if
   another loaded wallet holds it (the reason above), if its state file is at another path ("the
   same SHRINCS keys signed statefully in this process from a state file at another path (a copy,
   or this wallet moved)"), or if its next one-time key of that key is below the remembered one
   ("this process gave out later one-time keys of the same SHRINCS keys than this state file has
   (a copy, or this file put back)"). Paths are compared with links resolved
   (`weakly_canonical` of the state file's directory): the same directory loaded through a link
   to it is the same file, and a copy reached through a link is still the copy
   (`same_directory_through_a_link_stays_stateful`). The key is then stopped, and every loaded wallet that holds
   it turns stateless-only too. A wallet that loads stateless-only reports its keys: they are
   stopped, and every loaded wallet that holds one of them statefully turns stateless-only
   ("another wallet loaded in this process holds the same SHRINCS keys and signs with the
   stateless path only"). So a copy loaded after the wallets of a conflict were unloaded stops,
   and so does one loaded beside one of them that is loaded again, in either order
   (`copies_after_their_holders_unloaded`, `stateless_only_copy_stops_a_loaded_holder`;
   `wallet_shrincs.py` `test_copies_after_a_conflict`). The same directory unloaded and loaded
   again, with nothing else, stays stateful and goes on at its next one-time key
   (`same_file_loaded_again_stays_stateful`). The cost: a wallet moved to another directory and
   loaded again in the same node run, and a stateful wallet loaded in the same node run as a
   stateless-only copy of itself (or another wallet with its keys), sign statelessly for good
   (`moved_file_loaded_again_stops`). The second includes `restorewallet` of a backup of a wallet
   while that wallet is loaded: the restored wallet is stateless-only, and the original turns
   stateless-only for good. The process remembers at most 2^20 keys, about 128 bytes
   each (128 MiB in all; about 500 wallets with two SHRINCS descriptors at the default keypool of
   1,000); a key it cannot remember counts as stopped ("this process remembers no further SHRINCS
   keys", `key_the_process_cannot_remember_is_stopped`). Nothing of this survives a restart: a
   copy that was not loaded when the conflict happened is not marked on disk.
5. A transaction on the chain or in the mempool has a stateful signature of one of the wallet's
   keys at or above that key's next one-time key ("a signature with one-time key <i> of the
   SHRINCS key <key> is on the chain or in the mempool, and this wallet did not make it (its next
   one-time key is <n>)"). It counts only in the spend of a coin of the wallet through the SHRINCS
   leaf of that coin's tree (the leaf script and a control block that leads to the coin's Merkle
   root), and, where the wallet has every coin that the transaction spends, only if the signature
   verifies. The same witness in a spend of another coin changes nothing
   (`shrincsstate_tests_wallet/signature_seen_only_for_own_coin`). Someone else can still turn the
   wallet stateless-only this way only by spending one of its coins through that leaf: with a
   signature that verifies, or, where the transaction also spends a coin the wallet does not have,
   in a block where `pqshrincs` did not apply, in which that coin was theirs to take anyway.

Items 3 to 5 are written to the state file. One key whose 256 one-time keys are used signs
statelessly; the wallet's other keys stay stateful.

### Decisions

| # | Decision | Reason | Cost |
|---|---|---|---|
| H1 | `pqshrincs` (bit 1) is a deployment of its own, separate from `pq`. It is always active on regtest and `pqsignet`, never active on main, testnet3, testnet4 and signet, and `-vbparams=pqshrincs` is refused outside regtest. Its rules apply only where `pq` is active too. | Part 1 to 3 stay as they are, and the SHRINCS rules can be switched off on regtest on their own, which shows that they are a soft fork and that the node behaves as before without them. Active on the two networks where `pq` is, so that wallets and tests can use SHRINCS without an option. | The January 2027 drafts may change the scheme, the leaf version or the output type: the rules then change, and `pqsignet` (not online yet) starts a new chain. The wallet records copies, restores, migrations, dumps and imports of private keys only where `pqshrincs` can be active, so a release that later makes it active on another network inherits, for every wallet copied, restored, migrated, made from a dump or given private keys there before that release, a wallet without a mark (Known limits), and must deal with that then. |
| H2 | The scheme is the draft of 2026-12-05: `OP_CHECKSHRINCS` is `0x81` and the key version is 4. Keys are made from hardened BIP 32 children of the nodes `m/360h/coinh/3h/ch`, and no public key above a SHRINCS key is shown. | SHRINCS is the hash-based scheme being proposed for Bitcoin. A payment through its first one-time key costs 254 vB against 2,077 vB for SLH-DSA, and a signer that has lost its state signs statelessly under the same key. The draft's sizes have been stable since 2026-08-26. | A new draft is a breaking change: signatures made under this one would not verify under it. The draft has no negative test vectors, and its security analysis is not yet peer reviewed. |
| H3 | While `pqshrincs` is active for the next block, new P2MR descriptors of the wallet have three leaves, `mr({pk(K),{shrincs(S),slh(H)}})`: Schnorr at depth 1, SHRINCS and SLH-DSA at depth 2. Two-leaf descriptors and their addresses stay valid, found and spendable. | The draft is not final and not peer reviewed (H2): the SLH-DSA leaf of a final standard (FIPS 205) stays as a way to spend if the draft changes or fails. The Schnorr leaf stays at depth 1, so the smallest spend does not grow. | A spend through the SHRINCS or the SLH-DSA leaf carries a control block of 65 bytes instead of 33: 8 vB more (2,085 vB against 2,077 vB through SLH-DSA). Making the default key pool takes about 55 s instead of about 19 s, and `wallet.dat` grows about 216 bytes more per address. |
| H4 | A wallet signs through the SHRINCS leaf statelessly unless it opted in with `shrincs_stateful` at its first SHRINCS keys, on a wallet that no event marked as a possible copy. | A wallet on a general-purpose computer cannot tell that its files were copied by hand, put back from a snapshot or restored by another program, nor that another wallet was made from the same seed, and two stateful copies let anyone forge. The draft's state guide says that state must not be kept only on files or SQL databases. A stateless signature is safe in every copy. | A payment from one coin costs 1,569 vB stateless against 262 vB stateful (measured), and each input 1,516 vB against 209 vB (computed, Limits of Wallet: spending through SHRINCS): about 6 times the fee for every user who does not opt in, 7 times per input. |
| H5 | `-p2mrspend=schnorr\|slhdsa\|shrincs`, default still `schnorr`. With `shrincs`, a coin whose tree has no SHRINCS leaf is spent through its SLH-DSA leaf, chosen per input. In Phase B of `pqsunset` the wallet signs through the SHRINCS leaf when the tree has one and `pqshrincs` is active, else through the SLH-DSA leaf. Outside Phase B, while `pqshrincs` is not active, a wallet started with `-p2mrspend=shrincs` spends no P2MR coin, also not through the SLH-DSA leaf of a two-leaf tree; start it with `-p2mrspend=slhdsa`. | A wallet that had P2MR addresses before SHRINCS holds coins of both trees, and one payment may need both. In Phase B the SHRINCS leaf is the smaller post-quantum witness. | No choice of the leaf per transaction or per coin. A transaction funded under one value and signed under another pays the fee of the wrong leaf (Limits above). |
| H6 | PSBT fields: input subtypes `0x04` (SHRINCS signature) and `0x05` (SHRINCS key origin) of the proprietary fields with the identifier `bitcoin-pq` (Part 3). There is no output field for a SHRINCS key. | The same form as the SLH-DSA fields: a wallet without private keys funds a PSBT, and the signing wallet completes it through the SHRINCS leaf (`wallet_shrincs_spend.py`, `test_watch_only_psbt`). | The subtypes are renumbered if a BIP assigns fields. A PSBT does not carry the origin of the SHRINCS key of an output (Not provided). |
| H7 | Not provided: stateful signing from the graphical interface (it signs statelessly), hardware and external signers for SHRINCS, miniscript inside `mr()`, aggregation. | Signing statelessly is safe on every route of the graphical interface without sharing the state with it. A hardware signer would keep the state itself, as the draft's guide recommends, but no signer interface for SHRINCS exists. Miniscript inside `mr()` is not provided for the other leaves either (Part 3). | A payment from the graphical interface costs the stateless size even for an opted-in wallet: 1,516 vB in place of 209 vB per input (computed, Limits above). |

### Differences from the draft

* **Where the state is kept.** The draft's state guide (`docs/state.md`, supplemental to the
  draft) says that wallets "must *not* store state only on standard filesystems, SQL databases"
  and the like, and that at least one storage medium should be durable and rollback-resistant: a
  secure element, a TPM or a dedicated signing device. This wallet keeps the state in a file beside
  `wallet.dat` and records each write's generation in the SQLite wallet database: two such media,
  and no rollback-resistant one. That is why stateful signing is an opt-in (H4), and why a rollback
  of both files cannot be detected.
* **The stateless limit is not counted.** The draft's stateless parameters allow 2^40 signatures
  per key, against 2^64 for SLH-DSA. Nothing counts them.
* **Choices where the draft is silent.** The draft names no opcode, leaf version or key version,
  and leaves the context string to the caller (its example is `bitcoin-tx`). This fork chooses
  opcode `0x81`, leaf version `0xc0` in P2MR, key version 4 in the signature message of BIP 342,
  the empty context string, and an optional hash type byte. Also its own: the key derivation from
  a BIP 32 child and the path `m/360h/coinh/3h/ch` (above), no public key above the SHRINCS node
  shown, the `shrincs()` descriptor, the PSBT fields (H6) and the state file.
* **Stateful signing without a cache.** The signer computes the stateful tree of depth 255 again
  for each signature. The draft says that caching leaves or nodes can make stateful signing
  "orders of magnitude" faster; it was not built or measured. A stateful signature took about
  4.0 ms and a stateless one 52.4 ms (signature-comparison.md, Main table, measured on the
  comparison branch), not counting the durable write of the state.

### Not provided

* Stateful signing from the graphical interface, hardware and external signers for SHRINCS,
  miniscript inside `mr()`, and aggregation (H7).
* A choice of the leaf for one transaction or one coin (H5).
* A PSBT field for the one-time key that a signer plans to use, and PSBT output fields for the
  SHRINCS keys of change outputs (H6).
* Detection of another holder's signature at a one-time key below this wallet's next one, and
  detection of a reuse beyond this node's chain and mempool.
* A count of the stateless signatures of a key (Differences from the draft).
* A record of the events of Wallet: SHRINCS keys made where `pqshrincs` cannot be active (H1,
  Known limits).

### Known limits

* With `shrincs_stateful`, a one-time key is recorded as used before it signs. This was tested
  only by killing the process. Surviving a power cut or an operating-system crash depends on the
  drive honouring `F_FULLFSYNC` (macOS) or `fsync` (elsewhere) of the state file and its directory,
  and, for the database record, on `-unsafesqlitesync=0`. On Windows the directory is not
  flushed. No test detects the loss of these flushes. A flush that the file system refuses or
  does not support (also `EINVAL`, and any error of `F_FULLFSYNC`, for the state file and for its
  directory) fails the write, so no one-time key signs: on such a file system every input is
  signed statelessly, as after any other failed write (by reading
  the code: no test makes a flush fail).
* The wallet notices another holder's SHRINCS signature only for keys it has already derived,
  only at one-time keys at or above its own next, and only for a witness of exactly three items
  (no annex). A signature outside these is never checked again later.
* Where `pq` is active and `pqshrincs` is not, the wallet refuses to hand out addresses with a
  `shrincs()` leaf. Addresses it handed out earlier still receive, `keypoolrefill` still derives
  SHRINCS keys, and `deriveaddresses` and `generatetodescriptor` still make and pay such
  addresses. Until `pqshrincs` activates, anyone can spend an output paid to one of them through
  its SHRINCS leaf (by reading the code, not tested).
* A wallet file for `pqsignet` can be made under a network where nothing is recorded. Run
  `bitcoin-wallet createfromdump`, or `restorewallet` on a node (which also needs
  `-walletcrosschain`), with `-chain=signet -signetchallenge=<the challenge of pqsignet>`, and
  write the wallet into the wallet directory of a `pqsignet` node. That signet is a network where
  `pqshrincs` is never active (`ShrincsCanBeActive()` is false), so no state file and no record is
  written; and its message start is derived from the challenge alone, the same as `pqsignet`'s,
  so the `pqsignet` node loads the file. The wallet then carries no mark: it can opt in with
  `shrincs_stateful`, as can the wallet it was made from, and neither can detect the other unless
  both are loaded in the same process. Two stateful holders can sign two messages with one
  one-time key. It needs that setup done by hand; it is not fixed.
* Where `pqshrincs` can be active, `restorewallet` reads the backup once: it copies it to
  `wallet.dat.restore-<16 hex digits>` in the wallet's directory, a file it creates exclusively
  (a file already there under that name is left as it is and another name is drawn,
  `shrincsstate_tests_wallet/restore_keeps_a_file_at_the_name_it_draws`), with the application id zeroed,
  and decides on the bytes it copied whether the backup is a wallet database of the network (the
  test of `IsSQLiteFile()`). If it is, it writes the mark ("the wallet was restored from a
  backup") into that copy. It puts the application id back, and gives the copy the name
  `wallet.dat` by a hard link (by a copy where the file system has no hard links); both fail if
  a `wallet.dat` is there. A backup that changes while it is restored therefore never gives an
  unmarked wallet database (`shrincsstate_tests_wallet/restore_decides_on_the_bytes_it_copies`),
  and one that cannot be read is an error of the restore ("... cannot copy the backup"), with no
  `wallet.dat` made (`wallet_shrincs_restore.py`). A backup that is not a regular file (a
  directory, a FIFO, a device) is refused before anything is read from it or made, with the error
  that v32.1 gives for it (`fs::copy_file`: "... Operation not supported ..." with libc++, "...
  Invalid argument ..." with libstdc++); a symbolic link to
  a backup is restored (`wallet_shrincs_restore.py` `test_backup_that_is_not_a_file`). A restore
  that loads
  holds the wallet's name as `loadwallet` does, from before it makes its directory or its copy
  until its cleanup is done, and `createwallet` holds it too while it makes the wallet (where
  `pqshrincs` cannot be active, `createwallet` is as in v32.1): a
  `loadwallet` or `createwallet` of that name meanwhile fails with "Wallet already loading.", and
  a restore that finds the name held fails the same way ("... Wallet already loading.") before it
  makes anything, so that a failed restore removes no database that another call has open. A process stopped before the link leaves only that copy, which no call
  loads; one stopped after it leaves the copy beside the marked wallet; delete it by hand (each
  load of the wallet logs it). A
  `restorewallet` that fails removes only the files it made: its copy (and the journal SQLite
  may leave beside it), a state file that its load wrote (a restored database with an instance
  id whose rescan then fails, `wallet_shrincs_restore.py`: the same restore can be tried again),
  and, as in v32.1, the `wallet.dat` and the directory it made; a removal
  that fails is added to its error, after the error that made it fail
  (`shrincsstate_tests_wallet/failed_restore_keeps_what_it_did_not_make`). A restore whose copy
  of the backup or whose mark fails returns `RPC_WALLET_ERROR` ("... cannot copy the backup",
  "... cannot record in the copy of the backup that the wallet was restored";
  `wallet_shrincs_restore.py`, `shrincsstate_tests_wallet/failed_restore_sets_its_status`). A restore into a
  directory that holds a state file (`wallet.dat.shrincs`, another wallet's) is refused before it
  writes anything ("Failed to restore wallet. A SHRINCS state file exists at '<path>'; move it
  away first.", `FAILED_ALREADY_EXISTS`), because loading the restored wallet would rewrite that
  file; the file is left byte for byte (`restore_refused_beside_a_state_file`). Anything at that
  name counts, also a symbolic link that leads nowhere, which is left as it was
  (`restore_refused_beside_a_dangling_link`). Where `pqshrincs`
  cannot be active the restore is not refused, as in v32.1; on regtest with `pqshrincs` off, the
  load of a backup with SHRINCS records then replaces that file (Wallet: SHRINCS keys, the bullet
  "Where `pqshrincs` cannot be active"). A load logs each such copy that a stopped
  restore left beside the database. A backup that is not
  a wallet database of the network (a legacy wallet, which no call loads, or a file of another
  network) gets no mark: `wallet.dat` has its bytes, as in v32.1
  (`shrincsstate_tests_wallet/restore_classifies_the_copied_bytes`). Where `pqshrincs` cannot
  be active, the backup is copied as in v32.1. Where `pqshrincs` can be active, the load of a
  restored database that holds a SHRINCS instance id writes a stateless-only state file with the
  mark as its reason, and the load of one without an instance id writes none.
* The leaf of a coin of the tree of three leaves is chosen per descriptor: an input is sized
  through the SLH-DSA leaf if any descriptor of the wallet with that script gives the SLH-DSA
  private key and not the SHRINCS one, and each descriptor signs through the leaf its own keys
  allow. Two descriptors with the same script and different private keys can therefore size and
  sign through different leaves. A transaction signed in the call that funds it is then refused
  if its signed size is larger than its fee was set for (item 2 of Wallet: spending through
  SHRINCS); one signed later pays the fee of the leaf it was sized for (by reading the code, not
  tested; normal RPCs do not make two such descriptors).
* The error for a leaf of `mr()` that is not allowed says "mr(): only pk() and slh() are allowed as
  leaves", also while `shrincs()` is allowed there: the descriptor parser does not know the state
  of the deployment, and the text is the same with `pqshrincs` off
  (`src/test/p2mr_descriptor_tests.cpp` pins it).
* The marks of Wallet: SHRINCS keys are written only where `pqshrincs` can be active. A restore,
  a migration, a dump, an import of private keys or `addhdkey` with a key made anywhere else
  leaves the wallet without a mark, and it can opt in later as if it were the only copy. On
  regtest: wallet `b` imports the private descriptors of wallet `a` (`listdescriptors true`)
  while the node runs with `-vbparams=pqshrincs:-2:9223372036854775807`, which writes no state
  file and no record; after a restart without that option, `b` runs `createwalletdescriptor
  "p2mr" {"hdkey": <a's master key>, "shrincs_stateful": true}` and `a` runs
  `createwalletdescriptor "p2mr" {"shrincs_stateful": true}`, each while the other is not
  loaded. Both are accepted, both report `{"mode": "stateful"}`, and both hold the same three-leaf
  descriptor (reproduced by hand, not a test). The two then sign with the same one-time keys, and
  anyone who sees two signatures of one one-time key can forge a third. On main, testnet3,
  testnet4 and signet this needs a later release that makes `pqshrincs` active there (H1).
* The state file holds one entry per SHRINCS key that has signed, and each key has 256 one-time
  keys. A key used more often signs statelessly.

### Tests

| What | Where |
|---|---|
| The draft's 6 key generations and 4 signatures, and 6 keys, 37 signatures and 210 verdicts made with the draft's reference implementation; no bit flip of two stateful signatures (with an index of one byte and of two bytes) verifies, nor a stateless one changed in any of its first 640 bits or in one bit of every later byte | `src/test/shrincs_tests.cpp` |
| The opcode: valid stateful and stateless signatures with every hash type, changed bits, other keys and key versions, wrong sizes and hash types, empty signatures; two messages signed with one one-time key both verify; where it is defined; the opcode scan; stack element sizes; validation weight; signature cache; relay policy; each spend the rules reject is valid without the `SHRINCS` flag | `src/test/checkshrincs_tests.cpp` |
| Deployment: bit 1 on every network, shared with no other deployment; always active on regtest and `pqsignet`, never on the other four (`deployment_defaults`); `-vbparams=pqshrincs:...` and a caller that builds the parameters refused outside regtest (`deployment_only_changeable_on_regtest`); on regtest with `pq` off, scheduled or scheduled to fail, `pqshrincs` is off too unless `-vbparams=pqshrincs:...` is given (`deployment_follows_pq`); the `SHRINCS` flag in the flags computed at the genesis block on regtest by default (for an always-active deployment, the same as block 1), not with `pqshrincs` off, and not with `pq` off whether `pqshrincs` is switched on or not (`block_flags_*`) | `src/test/checkshrincs_tests.cpp` |
| Active for block 1 and block 1,000 on `pqsignet` and with another challenge; never active on main, testnet3, testnet4 and signet at heights 0, 1 and 4,033 on a chain where every block signals every bit; `-vbparams=pqshrincs:0:1` refused on `pqsignet` | `src/test/pqsignet_tests.cpp` |
| SHRINCS keys from BIP 32 children: the three vectors above, computed by the Python implementation; signing with a given one-time key, sizes and the stateless path after the last key; the one-time key read back from a signature; children differ, invalid keys | `src/test/shrincskey_tests.cpp` |
| `shrincs()`: ranged private keys and their key origins, the form without private keys shows no extended public key, fixed keys, refusals (an extended public key, a key of `pk()` on the path of the node, `shrincs()` outside `mr()`), sizes by one-time key and with a hash type byte; signing through the leaf that is asked for, stateless without a keeper of the state, one-time keys in the order of the inputs, no signature when the keeper refuses; a PSBT carries the signature and the key origin in its fields, is signed again without a further one-time key, and a finalizer without keys completes it; a signature with another hash type or of a wrong size is not used; with the rule of `OP_CHECKSHRINCS` off, the finalizer does not complete or accept the SHRINCS witness and does not read the signature field; a valid SHRINCS or SLH-DSA witness is kept by a signer that prefers the Schnorr leaf, and a SHRINCS signature that cannot be checked because another spent output is not known says so; a finalizer without keys takes a signature of any permitted kind that is there, in Phase B no Schnorr one, and of an SLH-DSA and a SHRINCS signature the smaller witness unless it is set to the other kind; a one-time key only for `SIGHASH_DEFAULT` and `SIGHASH_ALL` (`one_time_key_only_for_default_and_all`) | `src/test/shrincs_descriptor_tests.cpp` |
| The state file: beside the database; written before a one-time key is given out; the same message gets the same key; the last key; a limit refuses without using a key; a torn write, another instance id, a missing file, a file without an instance id in the database, a restored wallet; stateless-only for good; a signature seen on the chain; two signers in one process; a failed write gives no key; the generation against the database, every write recorded, a switch to stateless-only recorded before the file; the values of `-testshrincscrash`, the crash point `restore` included; a migrated wallet is marked and refuses the opt-in; the first reason is kept; on main nothing is recorded (`shrincsstate_tests_main/nothing_written_where_shrincs_cannot_be_active`), and a restore on signet writes no state file and no mark (`shrincsstate_tests_signet/restore_writes_nothing_where_shrincs_cannot_be_active`); a state file beside a wallet on main is not opened (`stray_state_file_left_alone_where_shrincs_cannot_be_active`); the process remembers every key it has seen (copies after their holders, a stateless-only copy, a file rolled back or moved, the same directory through a link, the bound of 2^20 keys); a claim does not hold up an unrelated one; a link, a FIFO or a directory at the temporary or the state file's name; a failed write gives no key, is logged once per call, also when the record throws; a failed read is not a mark; a restore marks the copied bytes and decides on them, refuses beside a state file or a link that leads nowhere, keeps a file at the name it draws and what it did not make, and sets its status | `src/wallet/test/shrincsstate_tests.cpp` |
| The three-leaf descriptor: its text, the three private keys kept, no key at or above the SHRINCS node, the addresses need both nodes, the SHRINCS key from the hardened child; without the leaf the two-leaf descriptor (`p2mr_wallet_descriptor_with_shrincs_leaf`) | `src/wallet/test/scriptpubkeyman_tests.cpp` |
| The graphical interface's routes (send, fee bump, PSBT) sign statelessly, use no one-time key, and pay at least the fee rate times the signed size, while the node's commands sign the same wallet statefully (`shrincs_gui_signs_stateless`); a fee bump sized for a one-time key and signed statelessly is refused and uses no key (`shrincs_bumpfee_signed_size_checked`); a transaction funded for a one-time key whose wallet turns stateless-only before it is signed is refused and uses no key (`shrincs_switch_after_funding_refused`) | `src/wallet/test/spend_tests.cpp` |
| End to end on regtest, signed by the independent Python implementation: stateful and stateless spends mined and measured, the deepest one-time key and the stateless path after it, a restored signer, invalid signatures refused in the mempool and in blocks by a node with the defaults and accepted in blocks by a node with `pqshrincs` off; `getdeploymentinfo` and `getblocktemplate` with the defaults, with `pqshrincs` off, with `pq` off, scheduled or scheduled to fail, and with both scheduled; the commands of Part 1, Inputs that already have their witness, on both nodes, for a spend through the wallet's SHRINCS leaf and through another leaf with the opcode, final and (the wallet's leaf) as a signature field, and a signature field with another hash type; a wallet that signs through the Schnorr leaf keeps the SHRINCS witness (`test_rpcs_follow_the_chain`); `joinpsbts` with both rules active, with `pqshrincs` off and with `pq` off | `test/functional/feature_shrincs.py` |
| A version 2 PSBT counts an SLH-DSA or SHRINCS signature field as a signature, and no other "bitcoin-pq" field: an input that would change its lock time is refused (`psbt2_addinput_counts_p2mr_signatures`) | `src/test/psbt_tests.cpp` |
| `getdeploymentinfo` lists `pqshrincs` as active and `SHRINCS` in `script_flags`; `getblocktemplate` lists `pqshrincs` in `rules` | `test/functional/rpc_blockchain.py`, `test/functional/mining_basic.py` |
| `pqshrincs` scheduled by signalling on regtest: 107 signalling blocks of 144 leave it started, 108 lock it in; the last block before the boundary and the mempool for it are checked without the rule (a changed SHRINCS signature is mined, a valid spend is refused with `bad-witness-nonstandard`, no `SHRINCS` in `script_flags`), the mempool for the first block of the period and that block with it; with `pq` off and `pqshrincs` always active both RPCs list `pqshrincs` and a block spends through a SHRINCS leaf with a changed signature; with `pq` scheduled and not active and `pqshrincs` and `pqsunset` always active, both are listed as active (`getblocktemplate` rules `pqshrincs` and `!pqsunset`), no `P2MR`, `SLHDSA`, `SHRINCS` or `PQ_SUNSET` in `script_flags`, and a block with a changed SHRINCS signature and a coinbase paying P2WPKH is valid; in Phase B with `pqshrincs` off a wallet started with `-p2mrspend=shrincs` spends a two-leaf coin through its SLH-DSA leaf | `test/functional/feature_shrincs_deployment.py` |
| On `pqsignet`: `pqshrincs` active and in `rules`; `-vbparams=pqshrincs:-2:9223372036854775807` refused at startup; the wallet's SLH-DSA spend has a control block of 65 bytes; a coin of an imported tree of two leaves is found and spent through its SLH-DSA leaf with a control block of 33 bytes (`test_slhdsa_spend`) | `test/functional/feature_pqsignet.py` |
| The wallet with imported SHRINCS descriptors, every signing call through a check that no one-time key signs two messages: payments (W1, W2, W10), `bumpfee` (W7), no SHRINCS address, import or signature while `pqshrincs` is off, one-time keys per call, `migratetop2mr` refuses a tree without an SLH-DSA leaf, the state file put back alone (five ways) or across a switch, `wallet.dat` and then the state file put back, two copies in one node, a copy's signature seen just before signing, a locked wallet, a key derived later, 8 calls at once (W6), backups and rollbacks (W3), copies on a second node (W8), a kill after signing (W4), PSBTs (W9), the process stopped at each crash point (W5), copies loaded after a conflict and the opt-in after one, hash types other than `SIGHASH_DEFAULT` and `SIGHASH_ALL`, the coins that take a one-time key, a state file that cannot be written; at the end every transaction of every block and mempool is read and the only reuses are those of W3 (c2) and W8 (b) | `test/functional/wallet_shrincs.py` |
| The three-leaf descriptors and addresses equal those made in Python from the master key; no extended public key inside `shrincs(`; stateless by default and so reported; the opt-in, kept after a restart, and refused when made a second time; two leaves with `pqshrincs` off and `getwalletinfo` unchanged; a two-leaf wallet gets the three-leaf pair, keeps finding and spends its old coin; with `pqshrincs` off, on, off and on across restarts, `createwalletdescriptor "p2mr"` makes the pair that fits active again, makes no third pair, and every coin on both pairs is spent; a wallet that made its SHRINCS keys statelessly cannot opt in by importing its own descriptors with `shrincs_stateful`, while a blank wallet can, in one call; `encryptwallet` chooses the tree by `pqshrincs`, and keeps a stateful wallet stateful; a backup restored on a second node makes the same keys, refuses the opt-in through both RPCs, also after its state file is deleted; an import of `listdescriptors true`, of another seed, `addhdkey` with a key, and `createfromdump` refuse the opt-in; a stateful wallet that imports a private key turns stateless-only; a locked wallet runs out of addresses and gives none it cannot sign for; a restore on signet writes no state file, logs no SHRINCS line and `getwalletinfo` has the fields of v32.1; `restorewallet` stopped after the marked copy has the wallet's name (`-testshrincscrash=restore:1`) leaves a wallet that signs statelessly and refuses the opt-in; 60 races of two `restorewallet` calls of one name leave no restored wallet that accepts the opt-in, and `-testshrincscrash` is checked at startup also with no wallet; an import that fails its checks changes no SHRINCS state of a stateful or a blank wallet; an opt-in through either RPC that another loaded wallet with the same keys turns stateless-only at once returns the warning | `test/functional/wallet_shrincs_create.py` |
| Spending a three-leaf coin through each leaf, with the sizes of the table above; `sendtoaddress` and `send` from a stateless and a stateful wallet, the estimate within 1 vB, also for `send` with `psbt: true` and with `add_to_wallet: false` (sized from the state); a wallet turned stateless-only between funding and signing (`-testshrincsswitch`) refuses the transaction of `sendtoaddress`, `send` and `bumpfee`, and the mempool and the wallet's transactions stay unchanged (`test_switch_between_funding_and_signing`); one transaction with a two-leaf and a three-leaf coin, each through its own leaf, stateless and stateful; a stateful wallet whose state file is missing, older or held by another wallet signs statelessly and the fee covers it; `bumpfee` takes the next one-time key, signing again gives the same signature, after a reload the next key; a watch-only wallet funds a PSBT that the signer completes statefully; a kill between the two writes of a switch to stateless-only; a wallet that made its own keys spends through each leaf, a second one opts in, `migratetop2mr` moves its coins without a one-time key, it spends statefully, and its backup restored on another node signs statelessly; at the end no one-time key signed two messages; `walletprocesspsbt` of a PSBT with another party's input final through a leaf of its own with `OP_CHECKSHRINCS` is complete, uses one one-time key, and none on a retry (`test_other_party_leaf_with_checkshrincs`); `psbtbumpfee` of a transaction with another party's input signed statefully, signed again statelessly by a copy of its keys, pays at least its fee rate, also in Phase B of `pqsunset` (`test_psbtbumpfee_external_shrincs_input`) | `test/functional/wallet_shrincs_spend.py` |
| Two inputs of one SHRINCS key take two one-time keys: a preset coin and a coin that coin selection adds are sized as one transaction, the preset coins first in the order given, also with a weight the caller gives; `send`, `walletcreatefundedpsbt`, `sendall` and a `bumpfee` that adds a coin pay at least their fee rate; a given weight below the wallet's own signature is refused before signing; an immature coinbase output takes no one-time key, also when funded and signed in one call, and once mature takes one (`test_immature_coinbase`) | `test/functional/wallet_shrincs_samekey.py` |
| `restorewallet` where `pqshrincs` can be active, when it fails: `RPC_WALLET_ERROR` for a failed copy or mark, every time; no `wallet.dat` for a backup that cannot be read; a backup that is not a regular file (a directory, a FIFO, a device) refused at once, and a symbolic link to a backup restored; 200 races with `loadwallet` and 400 with `createwallet` of the same name; the state file that a failed load wrote removed, so that the same restore can be tried again | `test/functional/wallet_shrincs_restore.py` |
| In Phase B of `pqsunset`, a three-leaf coin is signed through its SHRINCS leaf and a two-leaf coin through its SLH-DSA leaf, whatever `-p2mrspend` says, and both are mined; a three-leaf coin whose descriptor gives the SLH-DSA private key and not the SHRINCS one is spent through its SLH-DSA leaf, in Phase B and with `-p2mrspend=shrincs` outside it; a wallet with only two-leaf coins completes a PSBT (`walletcreatefundedpsbt`, `walletprocesspsbt`) and a `sendtoaddress` and its `bumpfee` through the SLH-DSA leaf with a 33-byte control block, at least at the fee rate (`test_shrincs_in_phase_b`; also `test_payment_in_phase_b` and `test_signing_in_phase_b`) | `test/functional/wallet_pqsunset.py` |
| `migratetop2mr` to a three-leaf address shows that it can spend through all three leaves and uses no one-time key, and to a two-leaf address (`test_three_leaf_destination`) | `test/functional/wallet_p2mr_migrate.py` |
| The tree of two leaves with `pqshrincs` off: these tests start their nodes with `-vbparams=pqshrincs:-2:9223372036854775807`; with `-p2mrspend=shrincs`, a P2MR spend finalized elsewhere through the Schnorr or the SLH-DSA leaf is complete for `walletprocesspsbt` and `signrawtransactionwithwallet`, through the SHRINCS leaf it is not (`test_finalized_psbt_where_the_wallet_has_no_leaf`) | `test/functional/wallet_p2mr.py`, `test/functional/feature_pqcompare_slhdsa.py` |
| Parts 1 to 3 with `pqshrincs` off: the test runner runs these tests a second time with the framework option `--pqshrincsoff`, which gives every regtest node `-vbparams=pqshrincs:-2:9223372036854775807` last. With it, the two wallet tests assert the two-leaf tree where they otherwise assert three leaves (SLH-DSA in Phase B, a control block of 33 bytes) and leave out the cases that need a SHRINCS leaf | `test/functional/feature_p2mr.py --pqshrincsoff`, `test/functional/feature_pq_sig.py --pqshrincsoff`, `test/functional/wallet_pqsunset.py --pqshrincsoff`, `test/functional/wallet_p2mr_migrate.py --pqshrincsoff` |
| `createwalletdescriptor` makes P2MR pairs active again, and no other type (`test_imported_other_keys`) | `test/functional/wallet_createwalletdescriptor.py` |
| The Python implementation: sizes, key generation, signing and verifying, the signer's state, keys from BIP 32 children | `test/functional/test_framework/shrincs.py` (run by `feature_framework_unit_tests.py`) |
| Fuzz target `shrincs`: verification of arbitrary keys, contexts, messages and signatures does not crash, gives the same answer twice and never accepts a wrong size; a valid signature that the target makes (stateful at depths 1, 10 and 255, and stateless, each with an empty context) verifies, and with one bit of it, of its key or of its message flipped, with bytes added to its context, or with other changes, it does not. A bit of a non-empty context is flipped only for an input that carries a valid signature made with a context, which random inputs do not reach; no such input is in the repository | `src/test/fuzz/shrincs.cpp` |
| Fuzz target `script_flags`: adding `SCRIPT_VERIFY_SHRINCS` makes a failing spend valid only for a P2MR leaf with the opcode `0x81` (parsed as the interpreter parses, not a byte of pushed data) that failed as `OP_SUCCESS129`, and the opcode flags alone, with the other flags as before, give the same result | `src/test/fuzz/script_flags.cpp` |
| Fuzz target `script_sigcache`: valid SHRINCS signatures and versions changed in one byte; the cache never changes the result, and a SHRINCS entry is never taken for an SLH-DSA check | `src/test/fuzz/script_sigcache.cpp` |
| Fuzz target `signature_checker`: scripts run as P2MR leaves with the opcodes of Parts 2 and 6 defined by their flags, on an initial stack whose elements can have the sizes of SHRINCS and SLH-DSA signatures | `src/test/fuzz/signature_checker.cpp` |
| The flag in every combination of the script assets tests | `src/test/script_assets_tests.cpp`, `src/test/fuzz/script_assets_test_minimizer.cpp` |
| Key generation, signing (stateful at the first, tenth and deepest one-time key, and stateless) and verification, also with portable SHA-256 (benchmarks, not tests: the numbers of Cost) | `src/bench/shrincs.cpp` |

With `pqshrincs` off, these are checked: the six tests of the rows "The tree of two leaves with
`pqshrincs` off" and "Parts 1 to 3 with `pqshrincs` off", run with it off; the cases with it off
in `feature_shrincs.py`, `wallet_shrincs.py` (`test_deployment_off` and
`test_deployment_off_and_on`) and `wallet_shrincs_create.py`; and `checkshrincs_tests.cpp` and
`pqsignet_tests.cpp` for the deployment. `wallet_shrincs_spend.py` (`two_leaf_wallet_of_its_own`)
and `feature_shrincs_deployment.py` (the node in Phase B) also start a node with it off. No other
test runs with it off. Any other functional test can be run so by hand with
`--pqshrincsoff`, but a test that asserts the tree of three leaves then fails at that assertion
and checks nothing after it.
