# Signature comparison on regtest

This document records a measurement: what one payment through a P2MR leaf costs, in bytes and in
time, with each of five signature schemes. It says how each number was obtained and how to obtain
it again. It changes no rule of this fork, and [spec.md](spec.md) stays the description of the
rules. Every number below is labelled **measured** (run here), **computed** (arithmetic or an
estimate) or **published** (taken from someone else's document).

**SHRINCS is now in the main line**, specified in [spec.md](spec.md), Part 6: its deployment
`pqshrincs` is always active on regtest and `pqsignet`, and the wallet signs statelessly unless a
wallet opts in. The SHRINCS rows, sections, column and bullets of this document describe the
comparison branch `feature/pqcompare-shrincs` at `004a6f7785`, and where they differ from Part 6,
Part 6 describes the main line. There the branch's tests are `feature_shrincs.py` (was
`feature_pqcompare_shrincs.py`) and `wallet_shrincs.py` (was `wallet_pqcompare_shrincs.py`), with
`wallet_shrincs_create.py` and `wallet_shrincs_spend.py` added; Part 6, Tests, lists every SHRINCS
test file.

## What was compared and why

1. An SLH-DSA payment costs 2,077 vB, against 129 vB through a Schnorr leaf. Fee cost is the
   reason for this comparison.
2. P2MR outputs (Part 1 of the spec) stay. Every scheme here is a leaf of a P2MR tree.
3. `OP_CHECKSLHDSA` (Part 2) and its tests stay. SLH-DSA-SHA2-128s is the reference.
4. The other three opcodes exist only on experimental branches, each behind a deployment that is
   never active on any network, regtest included. Their tests switch it on with `-vbparams` on
   regtest.
5. This document chooses no scheme. The only order in it is the sort by vB.

## The measurement

### Transaction

Every row has this shape unless it says otherwise:

* Version 2, lock time 0. Rows signed by a wallet carry the wallet's lock time (anti-fee-sniping),
  which is also 4 bytes.
* One input that spends a confirmed P2MR output, with an empty scriptSig and sequence
  `0xfffffffd`.
* One output: a P2MR scriptPubKey of 34 bytes.
* The spent output's tree has 2 leaves at depth 1: leaf A `<32-byte x-only key> OP_CHECKSIG` and
  leaf B, the scheme's leaf `<public key> <opcode>`. The spend goes through leaf B.
* The signature covers the BIP 341/342 signature message with the scheme's own key version, hash
  type `SIGHASH_DEFAULT`, so there is no hash type byte.
* The witness is the signature, the leaf script and the control block (33 bytes: the control byte
  and the hash of the other leaf).

Each row is a transaction that was mined in a regtest block the node accepted. Size, stripped size,
weight and vsize are what the node reported (`getrawtransaction <txid> true <blockhash>`), and the
test asserts each of them. Hand-built transactions pay exactly vsize × 10 sat.

### Weight

weight = 4 × stripped size + witness size. vsize = ⌈weight / 4⌉. Fee at 10 sat/vB = vsize × 10.

Worked example, the SLH-DSA payment:

| Part | Bytes |
|---|---:|
| Version, input count, outpoint, scriptSig length, sequence | 4 + 1 + 36 + 1 + 4 |
| Output count, amount, scriptPubKey length, P2MR scriptPubKey | 1 + 8 + 1 + 34 |
| Lock time | 4 |
| **Stripped size** | **94** |
| Marker and flag, witness item count | 2 + 1 |
| Signature: length `fd b0 1e` and 7,856 bytes | 3 + 7,856 |
| Leaf script: length and `0x20 <32-byte key> 0x7f` | 1 + 34 |
| Control block: length, `0xc1` and the hash of leaf A | 1 + 33 |
| **Witness** | **7,931** |

Size 94 + 7,931 = 8,025. Weight 4 × 94 + 7,931 = **8,307 WU**. vsize ⌈8,307 / 4⌉ = **2,077 vB**.
Fee 20,770 sat. The same arithmetic gives every other weight in this document.

### Machine and build

| | |
|---|---|
| Machine | Apple M5 Max, 18 cores (6 performance, 12 efficiency), 48 GiB RAM, macOS 27.2.1 |
| Compiler and build type | Apple clang 21.0.0, RelWithDebInfo (the default) |
| Configure line | `cmake -B build -G Ninja -DENABLE_IPC=OFF -DBUILD_BENCH=ON`. `-DBUILD_BENCH=ON` is the one addition to the repository's usual configure line: without it `bench_bitcoin` is not built. |
| SHA-256 | ARMv8 SHA-2 instructions. The node logs `Using the 'arm_shani(1way;2way)' SHA256 implementation`. SLH-DSA and SHRINCS hash through it. |
| SHAKE (Keccak) | Portable C++. ML-DSA-44 and Falcon-512 hash through it. |
| secp256k1 | No assembly on arm64: portable C with 128-bit integers. |

The experimental branches were built and tested on this one macOS machine; no result of the
project's CI for them is part of this record.

### Times

* Each time is the median ns per operation that `bench_bitcoin -filter=<regex> -min-time=5000`
  printed, from one run.
* Each branch timed its scheme together with `SLHDSAKeyGen`, `SLHDSASign`, `SLHDSAVerify`,
  `SLHDSAVerifyPortableSHA256` and `SchnorrVerify`, in one run on its own build. Across the
  four runs SLH-DSA verification took 58,512.04 to 60,707.83 ns and Schnorr verification
  13,283.75 to 13,886.63 ns.
* While a benchmark ran, a lock kept every build and test suite on the machine away. Other
  processes were not stopped.
* Verification is timed below the script interpreter, so the signature cache is in no number.
* Falcon-512 signing and key generation were timed in a second run on its branch, at `b32109dd62`,
  with the same SLH-DSA and Schnorr lines: SLH-DSA verification 60,839.08 ns, Schnorr verification
  13,863.26 ns.
* An independent re-run of each branch's benchmarks gave every value within 2.3 % (ML-DSA-44) and
  4.9 % (SHRINCS) of the recorded one. For Falcon-512 the re-run gave 7,319.20 ns against
  7,826.33 ns (−6.5 %) for verification, and 1.1 % (signing) and 2.6 % (key generation) below
  the recorded values at `b32109dd62`. At `b32109dd62` verification took 7,422.79 ns, and
  7,075.34 ns in its re-run. The SLH-DSA branch had no review of its own; its rows were mined again
  for this document with identical sizes.

## Results

### Main table

One P2MR input to one P2MR output. Sizes, weights and fees are **measured** (mined on regtest);
times are **measured** medians on the machine above, from each branch's own run. The ML-DSA-44,
SHRINCS and Falcon-512 rows come from experimental, unmerged branches whose deployments are never
active by default on any network.

| Spend through | Public key (B) | Signature (B) | Weight (WU) | vB | Fee at 10 sat/vB (sat) | Verify median (ns) | Sign median (ns) | Signer state | Standard status | Mined transaction signed by |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|
| Schnorr leaf (reference, not quantum-safe) | 32 | 64 | 513 | 129 | 1,290 | 13,283.75 | not measured | none | BIP 340 | test code |
| SHRINCS, stateful, first signature of a key | 48 | 548 | 1,015 | 254 | 2,540 | 6,720.38 | 4,034,361.00 | one-time keys (256 per key) | draft BIP, `0dc3bf3` of 2026-12-05, no BIP number | test code; wallet |
| Falcon-512 (round 3, padded) | 897 | 666 | 1,986 | 497 | 4,970 | 7,826.33 | 1,839,793.30 (emulated floating point) | none | round 3 specification v1.2; FIPS 206 not published | test code; wallet |
| ML-DSA-44 | 1,312 | 2,420 | 4,155 | 1,039 | 10,390 | 28,907.83 | 121,980.63 (mean over attempts) | none | FIPS 204, final | test code; wallet |
| SHRINCS, stateless | 48 | 5,777 | 6,244 | 1,561 | 15,610 | 43,704.47 | 52,446,731.44 | none | as SHRINCS above | test code; wallet |
| SLH-DSA-SHA2-128s (reference) | 32 | 7,856 | 8,307 | 2,077 | 20,770 | 60,362.34 | 66,501,547.57 | none | FIPS 205, final | test code; wallet |

* Leaf scripts are 34, 50, 901, 1,316, 50 and 34 bytes, in the order of the table.
* "Test code" is a signer in the functional test, written in Python. "Wallet" is the node's wallet,
  through its RPCs; those rows are in the wallet table below.
* Schnorr leaf: a wallet spend through it gave 129 vB, witness 64 / 34 / 33, in an independent
  re-run on the ML-DSA-44 branch. It is not a row of any results file.
* ML-DSA-44 signing takes 1 to 21 attempts, 4.39 on average over the benchmark's 1,024 messages
  (FIPS 204 expects 4.25). The median is over those mixed attempts, not a bound.
* Falcon-512 signing is the `FNDSASign` median of the round 3 reference code with integer-emulated
  floating point, at `b32109dd62`; key generation from a seed (`FNDSAKeyGen`) took 6,247,134.08 ns.
  The wallet regenerates the key for each input: 8,012,476.69 ns per input (`FNDSAKeyDeriveAndSign`).
  The **published** figure of specification v1.2 section 4.5, 168,121 ns per signature on an Intel
  Core i5-8259U at 2.3 GHz, is from another machine and other code, so it is not in the column.
* Every fee in this document was set and paid under one `-p2mrspend` setting. A transaction funded
  under one setting and signed under another pays a short fee; see "Fee when funding and signing use
  different leaves" below.
* SHRINCS stateful signing takes about 4.0 ms whatever the counter, because the signer keeps no
  cache and rebuilds 255 one-time public keys for each signature.

### SHRINCS by the number of signatures a key has made

The size of a stateful signature depends on how many signatures the key made before it. Signature
q of a key has 531 + ⌈min(q, 64) / 8⌉ + 16 q bytes (the draft's formula, matched by every row).
All rows **measured**.

| Signature q of the key | Earlier signatures | Signature (B) | Weight (WU) | vB | Fee (sat) | Verify median (ns) | Sign median (ns) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 548 | 1,015 | 254 | 2,540 | 6,720.38 | 4,034,361.00 |
| 2 | 1 | 564 | 1,031 | 258 | 2,580 | not measured | not measured |
| 5 | 4 | 612 | 1,079 | 270 | 2,700 | not measured | not measured |
| 10 | 9 | 693 | 1,160 | 290 | 2,900 | 6,996.14 | 4,022,113.45 |
| 255 | 254 | 4,619 | 5,086 | 1,272 | 12,720 | 14,056.79 | 4,026,047.46 |
| stateless (after a restore, a lost counter, or all 256 one-time keys) | | 5,777 | 6,244 | 1,561 | 15,610 | 43,704.47 | 52,446,731.44 |

* Rows 2, 5 and 10 are later signatures of the signer of row 1. Row 255 is from a second key pair
  whose signer started at counter 254: the 254 one-time keys before it were skipped, not used.
* With the tree used here (UXMSS of depth 255) a key has 256 one-time keys; signature 256 has
  4,619 bytes too: the last one-time key sits at the depth of the 255th, so the formula holds for q
  up to 255.

### Payment against recovery from a stale backup

The backup is taken before the payment. The original signer then pays; the restored signer, which
knows nothing of that payment, spends another output locked to the same key. All rows **measured**.

| Scheme | Payment (vB) | Recovery, test code (vB) | Recovery, wallet `restorewallet` (vB) | Backup | How the restored signer signs |
|---|---:|---:|---:|---|---|
| Schnorr leaf | 129 | not measured | not measured | | |
| SHRINCS | 254 | 1,561 | 1,561 | the 48-byte seed and the 2-byte tree structure; no counter | through the stateless path, for good. It knows it must because it was restored; nothing computable from the seed says so. |
| Falcon-512 | 497 | 497 | 497 | wallet: the wallet file, restored on a second node (its BIP 32 key and descriptors; no Falcon private key). Test code: the 32-byte seed of the Python signer | the wallet regenerates each Falcon key from its BIP 32 child key with the round 3 key generation, and its rescan found coins on addresses made after the backup; there is no state |
| ML-DSA-44 | 1,039 | 1,039 | 1,039 | test code: the 32-byte seed; wallet: the wallet file, restored on a second node (the key is regenerated from its BIP 32 key) | the key is regenerated; there is no state |
| SLH-DSA | 2,077 | 2,077 | 2,077 | test code: the private key of a hardened BIP 32 child; wallet: a `backupwallet` file restored on a second node | the key is regenerated; there is no state |

### Wallet rows W1 to W10

The three wallets were built for this comparison only: a descriptor `mr(pk(KEY),<scheme>(KEY))`
imported with `importdescriptors`, spending through the scheme's leaf with `-p2mrspend=<scheme>`.
Every row was built, funded and signed through wallet RPCs and mined, and every row paid at least
the rate asked times its actual vsize (ML-DSA-44: 23 rows at `793ea47c89`; SHRINCS: 165 rows at
`004a6f7785`; Falcon-512: 24 rows at `b32109dd62`). Estimate error is the fee divided by the rate,
minus the actual vsize. All numbers **measured**.

Each wallet had an independent review. For SHRINCS it covered every commit up to the final one,
`004a6f7785`, and re-ran the results that each round of fixes changed. For Falcon-512 it re-ran the
wallet test at `b32109dd62` and got all 24 rows identical in size, weight, witness, fee and
estimate error.

| Id | Situation | ML-DSA-44, branch `feature/pqcompare-mldsa` | SHRINCS, branch `feature/pqcompare-shrincs` | Falcon-512, branch `feature/pqcompare-fndsa` |
|---|---|---|---|---|
| W1 | `sendall` of one coin, 1 in, 1 out | 4,155 WU, 1,039 vB, witness 2,420 / 1,316 / 33, fee 10,390 sat, error 0 vB | 1,015 WU, 254 vB, witness 548 / 50 / 33, one-time key 0, error 0 vB | 1,986 WU, 497 vB, witness 666 / 901 / 33, fee 4,970 sat, error 0 vB |
| W2 | 2nd, 5th, 10th payment: separate addresses, then one address | 1,039 vB every time, both ways | separate addresses: 254 vB every time. One address: 258 / 270 / 290 vB (keys 1 / 4 / 9). Two coins of one key in one transaction: 501 vB (keys 0 and 1) | 497 vB every time, both ways |
| W3 | stale backup restored after 3 more payments | 2 payments of 1,039 vB through the ML-DSA leaf; the key is regenerated from the xprv | (a) `restorewallet`: stateless, 1,561 vB. (b) `wallet.dat` rolled back, state file kept: 262 vB, key 2. (c1) wallet directory rolled back, later signatures already mined: stateless, 1,561 vB. (c2) wallet directory rolled back, later signatures not broadcast before it signs: 254 vB, key 0, **reuse** | restored with `restorewallet` on a second node: 2 payments of 497 vB through the Falcon-512 leaf; the keys are regenerated from the backup's BIP 32 key, and the rescan found coins on addresses made after the backup |
| W4 | SIGKILL after a signature was returned, before broadcast | both transactions accepted and mined after restart; re-signed byte for byte; 1,039 vB | both still pass `testmempoolaccept` after restart; next payments take the next keys: 258 and 266 vB (keys 1 and 3) | both transactions valid after restart and mined; signing again gives another valid signature of the same txid; next payment 497 vB |
| W5 | crash inside signing | random SIGKILL during 8 signing threads: 104 signatures returned, 8 calls cut off; all valid, each re-signs byte for byte | `_Exit` injected at 5 points, 20 runs each: after every restart the wallet is stateful and takes the exact next index, no reuse; 254 to 488 vB, error 0 | random SIGKILL with 8 signing calls in flight: 35 signed transactions returned (34 in the independent re-run), 8 calls cut off; all valid; then it pays, 497 vB |
| W6 | 8 concurrent signing calls on one key | all 8 valid and mined, 1,039 vB | keys 0 to 7, each once; 254 to 282 vB | all 8 valid and mined, 497 vB, one leaf key |
| W7 | `bumpfee` twice; last version mined | 1 in, 2 out, 1,082 vB each; fees 10,820 / 16,230 / 21,640 sat; error 0 | mined at 30 sat/vB: 305 vB (key 2); 3 keys for one payment; next payment 266 vB | 1 in, 2 out, 540 vB each; fees 5,400 / 8,100 / 10,800 sat (10 / 15 / 20 sat/vB); error 0 |
| W8 | wallet copied to a second node | both copies give the same next address; spends of different coins both mined; for one coin, the second version with the same fee was refused as a replacement | (a) database copied: original 254 vB, copy stateless 1,561 vB. (b) directory copied, both sign before seeing each other: 254 and 254 vB, key 0 twice, **reuse**. (b') copy sees the original's transaction first: copy stateless, 1,561 vB. A second process on the same directory is refused (SQLite lock) | spends of different coins of one key both mined; for one coin, the clone's version with the same fee was refused as a replacement |
| W9 | PSBT: processed twice; signed, then finalized; watch-only funded | all complete and mined; 1,039 vB, and 1,082 vB (1 in, 2 out) for the watch-only one | 297 / 301 / 297 vB (1 in, 2 out); identical result when processed twice; 3 keys for 3 PSBTs; error +1,308 / +1,304 / +1,308 vB; next payment 262 vB | all complete and mined, error 0; processed twice: the same txid, two different valid signatures; finalized by the node and by the wallet: the same hex; watch-only funded: 540 vB (1 in, 2 out) |
| W10 | fee from `walletcreatefundedpsbt` / `fundrawtransaction` | 10,390 sat for 1,039 vB: error 0 | 16,050 sat (sized as 1,605 vB) for 297 / 301 vB: error +1,308 / +1,304 vB | `walletcreatefundedpsbt`: 4,970 sat for 497 vB, error 0; `fundrawtransaction`: error 0 |

* **SHRINCS reuse.** The test records every signature a wallet RPC returns and fails on two
  different messages under one (key, one-time index) pair, except where reuse is the expected
  result. It does not sweep blocks or mempools, and a stateful signature it cannot decode counts as
  stateless. At `004a6f7785` it saw exactly 2 reuses, both expected: W3 (c2), index 0 from
  `signrawtransactionwithwallet` and `sendall`; W8 (b), index 0 from `sendall` on each copy.
* W7 and the watch-only part of W9 have 2 outputs in every column, and so do all SHRINCS rows of
  W9 and W10; they are not comparable with W1.
* Falcon-512 with more inputs (independent runs, all mined): estimate error 0 / 0 / +1 / +3 / +12 vB
  at 1 / 2 / 3 to 5 / 11 / 50 inputs, and +56 vB at 225 inputs. The estimate counts a hash type
  byte that a `SIGHASH_DEFAULT` signature lacks, 1 WU per input (read), so under one setting it is
  never short.
* Falcon-512, largest standard transaction: 225 inputs, 398,914 WU, 99,729 vB, mined; `sendall`
  took 1.85 s to sign it (1.95 s in the re-run). With 226 inputs the wallet refused ("Transaction
  too large.").
* Falcon-512 signatures are randomized (W4, W6, W9): each takes 88 fresh bytes, a 40-byte salt and
  a 48-byte sampler seed. In an independent run 13 signatures of one transaction had 13 different
  salts and all verified.
* ML-DSA-44 with 2 inputs: in an independent re-run the wallet overpaid by 1 vB (8,268 WU,
  2,067 vB, fee 20,680 sat). All 23 recorded rows have 1 input.
* ML-DSA-44 W9: the watch-only wallet came from `exportwatchonlywallet`, which carries the key
  cache. A watch-only wallet built from the public `mr()` strings fails ("Cannot expand
  descriptor"); SLH-DSA behaves the same.
* ML-DSA-44 W8: the clone's spend paid the same fee. The transactions signal replacement, so a
  clone that paid the replacement increment would replace the original.

Other wallet measurements:

| Measurement | ML-DSA-44 | SHRINCS | Falcon-512 | SLH-DSA |
|---|---:|---:|---:|---:|
| Time to make a key pool of 1,000 per chain (about 2,000 keys) | 0.517 s (`keypoolrefill`) | 30.72 s (import of the two descriptors) | 12.592 s (`keypoolrefill`; 13.0 s in the re-run) | 21.221 s (`keypoolrefill`) |
| Wallet file growth per address | 2,140.3 B | not measured | 1,111.1 B (1,107 B in the re-run) | 190.7 B |
| PSBT of a 1-input payment: unsigned / signed / signed and finalized | 3,155 / 6,938 / 6,845 B | not measured | 2,325 / 3,939 / 3,846 B | not measured |

The SLH-DSA key pool time is from the ML-DSA-44 branch; on the Falcon-512 branch the same
measurement gave 18.051 s.

### Fee when funding and signing use different leaves

Every wallet here signs through the leaf that the signer's `-p2mrspend` setting names. On the
Falcon-512 and SLH-DSA wallets a PSBT does not record which leaf its fee was set for, and the signer
does not check the fee (read). An independent run measured the gap (all **measured**, all mined on
regtest):

| Funded under | Signed under | Rate asked | Rate paid | Actual size | Estimate error |
|---|---|---:|---:|---:|---:|
| `-p2mrspend=schnorr` | `-p2mrspend=fndsa` | 10 sat/vB | 3.19 sat/vB | 540 vB | −368 vB |
| `-p2mrspend=fndsa` | `-p2mrspend=schnorr` | 10 sat/vB | 31.4 sat/vB | | overpaid |
| `-p2mrspend=schnorr` | `-p2mrspend=slhdsa` | 10 sat/vB | 0.81 sat/vB | 2,120 vB | −1,948 vB |

* No coin is lost: the transaction relays, signals replacement and was mined on regtest; it
  confirms slowly at a fraction of the rate asked.
* The common case is a watch-only coordinator left on the default setting, with the signer on a
  post-quantum leaf.
* The ML-DSA-44 and SHRINCS wallets also take the leaf from `-p2mrspend`; the gap was not measured
  for them.
* It is open on every branch.

### What the SHRINCS wallet guarantees, detects, and cannot detect

For the main line this section is superseded by [spec.md](spec.md), Part 6, What the wallet
guarantees, detects and cannot detect.

The wallet keeps a state file beside `wallet.dat` with the next one-time index of each key, and a
generation number that rises with every write of that file. Before each stateful signature it
writes the new state file and flushes it (`F_FULLFSYNC` on the file and the directory), records the
generation in `wallet.dat`, and only then signs; every other write of the state file is recorded in
`wallet.dat` the same way. A state file older than the recorded generation, or one it cannot
trust, makes the wallet sign through the stateless path for good. Crashes were tested as a killed
process only.

| Situation | Class | Rests on | Exercised by a test, or on trust |
|---|---|---|---|
| 8 signing calls at once on one key; signing, importing and unloading wallets at the same time for 60 s | **Guaranteed**: keys 0 to 7, each once; no call hangs | the wallet lock, then the state lock; one lock order for the process-wide registry | tested (W6; an independent 60 s run: 1,202 signatures over 95 import and unload cycles, no key with two signatures). No test fails if the state lock alone is removed |
| Process killed at any of 5 points between deciding to sign and releasing the signature | **Guaranteed**: restarts stateful at the exact next index | write order: file, flush, rename, directory flush, database record, sign; a killed process leaves its written data to the operating system | tested: 100 crash runs, and 5 more in an independent run. No test fails if a flush call is removed: a kill cannot show a missing flush |
| Process killed after a signature was returned, before broadcast | **Guaranteed** | as above | tested (W4) |
| Power cut, operating system crash, a disk that ignores flushes | **Not tested** | the disk honouring a full flush (`F_FULLFSYNC`); for the database record, SQLite's full sync, which holds only with `-unsafesqlitesync=0` (the default) | on trust |
| `-unsafesqlitesync=1` | **Detected** as long as the database survives; a power cut can lose records and weaken the rollback check | SQLite | tested against a rollback (independent run); power loss on trust |
| A state file write or database record fails | **Guaranteed**: no signature, the index counts as used; a record that fails at load makes the wallet stateless | error checks | tested (unit tests) |
| The same message signed again | **Guaranteed**: the same key and identical signature; after a reload a new key, never a reuse | deterministic signing; the memo is keyed by the full signature hash | tested (W9) |
| `bumpfee`; a candidate transaction that `sendtoaddress` drops | **Guaranteed**: one new key per bump; a dropped candidate is not signed | each version is a new message; candidates are built unsigned | tested (W7, one key per input over 1 and 2 inputs) |
| Abandoned transaction; reorg and rescan | **Guaranteed**: the key stays used; the counter does not go back | the counter never goes back | tested (independent runs) |
| The last of the 256 one-time keys | **Guaranteed**: exhaustion is written and recorded before key 255 signs | write-first order | tested (unit test only) |
| Encrypted wallet, locked or unlocked | **Guaranteed**: a locked wallet uses no key | the key is looked up before an index is reserved | tested (independent runs) |
| `restorewallet` of a backup; a descriptor imported without `shrincs_stateful` | **Guaranteed**: stateless for good | a stateless state file is written before the wallet loads; the import rule | tested (W3 a; independent runs) |
| State file missing, torn, bit-flipped, of another wallet, or of the old version 1 | **Detected** at load: stateless for good | checksum, instance id, version | tested (unit tests, W8 a) |
| `wallet.dat` put back to an older copy, state file kept | **Guaranteed**: the state file wins, and its generation is recorded at that load | the state file is the authority | tested (W3 b) |
| State file alone put back to a copy from before a signature, whether or not that signature is among the wallet's transactions (raw transaction or PSBT kept outside, `removeprunedfunds`) | **Detected** at load: stateless for good, 1,561 vB, no reuse | the generation recorded in `wallet.dat`, and the check of the wallet's transactions | tested (5 variants: `loadwallet`, restart, raw transaction, PSBT, `removeprunedfunds`); the record's survival tested against a killed process; power loss on trust |
| A switch to stateless-only (import without the flag, a copy's signature seen, a second holder found in this node), then the state file of before the switch put back alone | **Detected** at load: stateless for good | the generation is recorded after every write, not only before a signature | tested (the import switch); the other two switches in independent runs; the exhaustion write read only |
| `wallet.dat` put back, and later the state file put back, with a load in between | **Detected** at the second load: stateless for good | the first load records the state file's generation | tested |
| The same key stateful in two wallets loaded at the same time in one node (imported twice, or a directory copied to a second name) | **Detected** at load or import: both wallets stateless for good | the process-wide registry of stateful keys | tested |
| The same, when one wallet derives the key only later | **Detected** when the input is sized: both stateless; `sendall` 1,561 vB (1 input) and `sendtoaddress` 3,112 vB (2 inputs), each at 10 sat/vB | the registry is checked when an input is sized | tested |
| The other holder's transaction reached this node before the signing call | **Detected** before reuse on the RPC routes, for keys this wallet has derived, indexes at or above its own next, and witnesses of the plain three-item form: stateless, 1,561 vB. The GUI routes do not wait for it | every RPC signing route waits for the queue of wallet notifications | tested (W8 b', 3 of 3 without draining by hand) |
| Whole wallet directory rolled back; the later signatures were mined or in the mempool before it signs | **Detected** before reuse: stateless | the rescan from the old position | tested (W3 c1) |
| A second process opening the same wallet directory | **Guaranteed**: refused | SQLite's exclusive lock | tested (W8) |
| **The whole wallet directory copied to another node; both sign before either sees the other's transaction, or a PSBT is handed over** | **Not detectable: a one-time key signed twice** | one holder only | tested: reuse of key 0 (W8 b) |
| **A copy loaded in the same node after the original was unloaded; the original's signature not seen** | **Not detectable: a one-time key signed twice** | one holder only | shown in an independent run: reuse of key 0 |
| **The same keys imported with `shrincs_stateful` into a wallet that is not loaded beside this one (in another node, or in this node while this wallet is unloaded)** | **Not detectable: a one-time key signed twice** | one holder only | reasoned: the same mechanism as the copy above |
| **The whole wallet directory rolled back (also by a file-system or VM snapshot); the later signatures never reached this wallet** | **Not detectable: a one-time key signed twice**, caught later only when a signature at a higher index appears | both files never go back | tested: reuse of key 0 (W3 c2); snapshots reasoned, not tested |
| **Both files put back one after the other to different older copies, with no load in between** | **Not detectable: a one-time key signed twice** | both files never go back | shown in an independent run: reuse of key 1 |
| **A kill in the roughly 1 ms between a switch to stateless-only and its database record, then the state file alone put back before the next start** | **Not detected: the switch is undone** | nothing; the fix is known and not made | read only, not run |
| Someone who can write files but has no passphrase puts back both the state file and `wallet.dat` | **Not detectable**: neither file is authenticated by the wallet passphrase | both files never go back | reasoned (same mechanism as W3 c2) |

The limit, for the code at `004a6f7785`. A one-time key signs twice only when:

1. two stateful holders of the same keys exist: the wallet directory copied to another node or
   machine, or loaded in this node after the original was unloaded; both of its files put back
   (together, by a snapshot, or one after the other with no load in between); or the keys imported
   with `shrincs_stateful` into a wallet that is not loaded beside this one; **and**
2. one holder signs before it has processed the other's earlier signature. Processing catches only
   keys the wallet has derived, one-time indexes at or above its own next, and witnesses of the
   plain three-item form; the GUI routes do not wait for it.

Or, as a defect found by reading and not run: a kill in the roughly 1 ms between a switch to
stateless-only and its database record, followed by the state file alone being put back before
the next start, undoes the switch. The fix is known (record such a switch in the database before
the file) and not made.

Crash safety was shown for a killed process only. It rests on the disk honouring full flushes and,
for the database record, on `-unsafesqlitesync=0`.

What a reuse costs, as an earlier independent review counted it (counted, not run): after two
signatures from one one-time key, anyone who sees them can forge with a median of 2^38.5 SHA-256
compressions, about 3.3 hours on one core of this machine, or about 11 minutes if all 18 cores ran
at that speed (12 of them are efficiency cores).

History: after the first version of this wallet passed its own tests, independent testing found
**9 distinct ways** to make a one-time key sign twice. **7 are closed in code.** 2 remain, and both
are limits of the design: a copy loaded after the original was unloaded, and both files put back
one after the other with no load in between. The two cases announced from the start (W3 c2 and
W8 b) are not counted in the 9, nor is the kill-window defect above, which was found by reading.
Crash runs: 100 in the results file and 5 more in the independent run at the final commit; none
reused a key. A process was killed; power was never cut.

### Costs a SHRINCS wallet user would meet

| Cost | Measured number |
|---|---|
| Any fallback to the stateless path (restore, lost or doubtful state, two holders found, 256 keys used) | 1,561 vB per input, against 254 vB for a first stateful signature |
| Two copies of the same keys loaded at once in one node | both wallets stateless for good: 1,561 vB per input from then on, on the original too |
| Funded now, signed later: `send`, `fundrawtransaction`, `walletcreatefundedpsbt`, `psbtbumpfee`, watch-only funding, and `sendall` from a locked wallet or one without private keys | sized as a stateless signature plus a hash type byte: +1,304 to +1,308 vB per input over the actual size (W9, W10, locked `sendall`) |
| One-time keys used up without a payment | one per `bumpfee` (W7: 3 keys for one payment); one per crash at `before_database`, `before_sign` or `before_release` (60 in the 100 crash runs) |
| Time per stateful signature, beyond signing (about 4.0 ms) | state file write with full flushes: 7,981 µs (7 to 8 ms); database record: 1.2 to 1.3 ms (1,212 / 1,303 / 1,275 µs in 3 runs) |
| Time per other state change (a switch to stateless-only, a catch-up at load) | the same state file write and database record |
| Key pool of 1,000 per chain | 30.72 s to import the two descriptors (15.361 ms per key); earlier runs took 29.6 to 29.8 s. This is at the functional test framework's 30 s RPC timeout |
| Before `pqshrincs` is active | the wallet refuses `getnewaddress`, `getrawchangeaddress`, change addresses and `importdescriptors` for SHRINCS trees, so payments that need change fail; `sendall` through the Schnorr leaf still works. Left open: addresses handed out earlier still receive, `keypoolrefill` derives SHRINCS keys, and the node RPCs `deriveaddresses` and `generatetodescriptor` give and pay such trees. In an independent re-run, a coin paid that way was spent with a 1-byte "signature" and mined: until activation `OP_CHECKSHRINCS` is `OP_SUCCESS` |

## What each number does and does not show

### All schemes

* Times are from one machine with hardware SHA-256 and portable Keccak. SLH-DSA and SHRINCS gain
  from the hardware; ML-DSA-44 and Falcon-512 do not. No other CPU was measured.
* Every opcode charges the validation-weight formula of `OP_CHECKSLHDSA`: max(50, signature size)
  units per check. The measured times only show that the charge is conservative; it was not
  derived from them.
* **Computed, not mined:** the worst-case block times below, the cost per weight unit, the
  "hash of the key in the leaf" variants (ML-DSA-44 1,048 vB, Falcon-512 505 vB; the built rules
  refuse both), and the table of candidates at the end.

### Schnorr leaf

* Not quantum-safe. It is in the tables as the size of the same spend with today's signature.

### SHRINCS (draft `0dc3bf3`, with this branch's choices where the draft is silent)

* **254 vB is the first signature of a key.** Each earlier signature from the same key adds 16
  bytes (4 vB). After a restore, a lost counter or 256 signatures, every spend is 1,561 vB.
  A wallet that gives each coin its own address signs mostly first signatures; address reuse,
  several coins on one key and signing again (fee bumps, PSBTs) make later ones.
* **What the draft asks of a stateful signer** (draft and its state guide, as read by an independent review):
  1. A counter per key that never goes back and is never backed up or restored.
  2. No concurrent signing: one stateful signer per key.
  3. The counter is never exported to or imported from other software. Moving a wallet to other
     software counts as a restore.
  4. The new counter is stored before the signature is returned; exhaustion is recorded before
     the last key signs.
  5. The guide (non-normative) says files and SQL databases alone are not enough, and names
     rollback-resistant storage: a secure element, a TPM or a dedicated signer.
* Every signature uses up a one-time key, even one that is never broadcast.
* **Forgery after a reuse, as counted by an independent review (counting, not cryptanalysis; no
  attack was run):** after two signatures from one one-time key, a forger needs a median of 2^38.5 SHA-256
  compressions (range 2^26.1 to 2^51.7 over 300 random pairs); after three, 2^24.7. At this build's
  speed of about 30 ns per compression, the median case is about 3.3 hours on one core. The node
  cannot see a reuse: both signatures verify.
* Stateful signing time is for a signer without a cache on a tree of depth 255. By the draft's own
  counts, depth 31 needs 88 % fewer compressions per signature (32 stateful signatures instead of
  256), and the draft says a cache makes stateful signing "orders of magnitude" faster. Neither
  was measured. No signing time includes the durable write of the counter; the wallet experiment
  measured one such write at 7 to 8 ms on this Mac, plus 1.2 to 1.3 ms for a record in the wallet
  database.
* The draft claims NIST category 1, as SLH-DSA-SHA2-128s. The stateless path allows 2^40
  signatures per key, against 2^64 for SLH-DSA; nothing counts them. Its security analysis calls
  itself a research draft not yet peer reviewed.
* The draft is unfinished and has no negative test vectors; sizes have been stable since
  2026-08-26, hash inputs are not frozen. The branch passes the draft's 10 published vectors and
  253 more cases made with the authors' reference code; the Python signer is a port of that
  reference.
* Worst case of verification per weight unit, with portable SHA-256: 55.73 ns (computed from the
  draft's largest compression count), against 277.73 ns for Schnorr checks (computed from the
  measured time). No block full of `OP_CHECKSHRINCS` was built.

### Falcon-512 (round 3 specification v1.2, padded encoding)

* **FN-DSA may differ.** FIPS 206 is not published. Its encodings, bounds or hash-to-point may
  change, and the sizes and vectors with them. The branch accepts exactly what the round 3
  reference code accepts for the padded format, including the bound |s2ᵢ| ≤ 2047 (specification
  section 3.11.3 gives that range; Algorithm 18 states none). A future standard without the bound
  would accept more signatures than this code.
* **The code is the round 3 reference implementation** (`falcon512int`) **with integer-emulated
  binary64 floating point.** Signing (FFT, ffLDL, ffSampling) and key generation need binary64;
  verification is integer-only. An independent review found no native floating-point arithmetic
  instruction in the branch's objects (read, `objdump`).
  * Why: a wallet derives its keys from a seed and must find the same keys after a restore on
    another machine. A native floating-point build can give another key from the same seed.
  * Cost, **measured** outside the tree with the untouched reference on this Mac (middle of three
    run medians):

    | Build | Key generation | Signing |
    |---|---:|---:|
    | Emulated floating point | 5.48 ms | 1.81 ms |
    | Native `double` | 2.88 ms | 0.119 ms |
    | Native, `-ffp-contract=fast` | 2.71 ms | 0.112 ms |

    About 1.9 times for key generation and 15 times for signing. The independent re-run, with
    another harness, got 6.73 against 3.42 ms and 1.94 against 0.24 ms (2.0 and 8 times): the
    direction confirmed, the factor of 15 not reproduced.
* **Seed to key, compared on 1,000 seeds** (keys that differ, **measured**):

  | Pair | Differ |
  |---|---:|
  | branch against the reference, emulated | 0 / 1,000 |
  | branch against the reference, native `double` | 0 / 1,000 |
  | reference emulated against reference native | 0 / 1,000 |
  | branch against the NIST `falcon512int` build | 0 / 1,000 |
  | native `-ffp-contract=off` against emulated | 0 / 1,000 |
  | native `-ffp-contract=fast` against emulated, a second set of 1,000 | 1 / 1,000 (f, g and F differ) |

  The independent re-run found 0 of 1,000 across 6 builds and 2 compilers (Apple clang 21,
  gcc 16), and again 1 of 1,000 with `-ffp-contract=fast`. Both reproduced the 100 published
  known-answer vectors bit for bit. **One machine cannot show this for others:** every count is
  from one Apple-silicon Mac. That other machines give the same key follows from the integer-only
  code by construction, and was not measured. The objects still hold floating-point sign flips and
  register moves, exact in the default floating-point mode; the alternative mode (`FPCR.AH=1`) was
  not checked (read).
* **The wallet stores no Falcon private key.** It regenerates each key at signing from a hardened
  BIP 32 child key (the seed is the first 48 bytes of `HMAC-SHA512("bitcoin-pq Falcon-512", child
  key)`).
  * Time per input (**measured**): 8.01 ms with regeneration, against 1.85 ms with a key held in
    memory.
  * The wallet file stores the 897-byte public key of each address in the descriptor cache:
    1,111.1 B of file growth per address (one cache record is 964 B, computed). Storing the private
    keys would add 1,281 secret bytes per key (computed), which would need passphrase encryption.
  * The keys of one transaction are held at once in locked memory: 225 × 1,281 B = 288 KB at
    225 inputs (computed), above a 64 KiB `RLIMIT_MEMLOCK` where one applies; not measured.
* **Fresh salt per signature.** Each signature draws 88 bytes from `GetStrongRandBytes`, and a
  sampling retry keeps the salt, as the specification does. Measured in an independent run: 13 signatures
  of one transaction, all with different salts, all valid; 8 concurrent signings, distinct salts.
  ML-DSA-44 and SLH-DSA sign deterministically here.
* **Not hardened against power and fault attacks** (read, not measured: no timing, power or fault
  experiment was run). There is no masking. The emulated arithmetic is constant-time only where a
  32×32→64 multiplication is (not on Cortex-M0, M0+ or M3), and whether the built binary stayed
  branch-free was not checked. The wallet verifies a raw transaction's witness before returning it,
  but a signature enters a PSBT before it is verified, so a fault that needs only the faulty
  signature is not caught. A hardware signer running this code would be open to the published
  attacks below.
* **Published side-channel record** (cited by title; not reproduced here): an electromagnetic
  attack on the floating-point multiplications of the reference signing code on a Cortex-M4
  recovers the key from about 10,000 traces ("Falcon Down", DAC 2021); later work reports
  single-trace key recovery (ePrint 2025/2159). The specification calls masking "a challenging
  next step". NIST cites a fault attack, "Do Not Disturb a Sleeping Falcon" (Eurocrypt 2025).
  None of this affects nodes, which only verify; it concerns every signer that runs this code.
* **The key derivation is tied to the round 3 key generation.** Key generation from a seed depends
  on the implementation (sampler, floating-point rounding, FMA), not only on the specification.
  Restoring the same key needs a byte-for-byte port of the round 3 `keygen`, its Gaussian tables
  and the order in which it consumes `SHAKE256(seed)`; the specification does not fix them, and the
  branch writes them only in header comments (read). The alternative is to back up f and g
  (768 bytes) or (f, g, F) (1,281 bytes). NIST's planned rules say not to use a seed as the private
  key (published, NIST slides). **Inference, not read in any draft:** if FIPS 206 changes key
  generation, the same seed gives another key, and a wallet restored with an FN-DSA implementation
  would not find its coins; if it changes hash-to-point, encodings or bounds, signatures made by
  this code may not verify under FN-DSA, and `OP_CHECKFNDSA` would need a new leaf or opcode.
* Verification measured below Schnorr (7,826.33 against 13,747.08 ns in its run) on this one
  build. A third party published 34 to 37 µs for Falcon-512 against 27 to 34 µs for Schnorr on
  another portable build, the other way round.
* **Worst case (computed):** each check needs its own 897-byte key push
  in the script and its own 666-byte signature in the witness. It adds at least 1,571 units to the
  input's budget and uses 666, so the charge never binds. Block weight limits a block to about
  ⌊4,000,000 / 1,571⌋ = 2,546 checks, about 19.9 ms at 7.83 µs. (A first estimate of 6,006 checks
  and 47.0 ms assumed that the charge binds.)

### ML-DSA-44 (FIPS 204)

* Portable Keccak and `%` reduction, no SHA-3 instructions, no vectorised NTT. With both on
  portable hashing, ML-DSA-44 verification takes 28.9 µs against 245.4 µs for SLH-DSA (8.5 times).
  An optimised implementation was not measured. OpenSSL 3.5.9 on the same machine gave 45 µs
  verify and 235 µs sign in another harness (means, hedged signing); not comparable to the table.
* The wallet stores the 1,312-byte public key of each address in the descriptor cache: 2,140.3 B of
  file growth per address, 11 times SLH-DSA's 190.7 B (measured; 4.3 MB after 1,000 keys per
  chain). Only 2 records fit on a 4 KiB database page.
* The signing median is over 1 to 21 attempts per message (see the main table).
* Signing is deterministic in the node, as for SLH-DSA. FIPS 204's default is hedged; hedged
  signing was not timed and does not change the size.
* FIPS 204 places ML-DSA-44 in category 2.
* Worst-case block (computed): each check needs its own 1,315-byte key push in the leaf and its
  own 2,423-byte signature item, so it adds at least 3,739 units to the input's budget and uses
  2,420; the charge never binds. Block weight limits a block to about ⌊4,000,000 / 3,739⌋ = 1,069
  checks, about 30.9 ms at 28.9 µs, against 80,000 × 13.45 µs = 1.08 s for Schnorr checks
  (13.45 µs in the ML-DSA-44 branch's run). No such block was built.
* The branch matches OpenSSL 3.5.9 byte for byte in key generation, deterministic signing and the
  verdicts on 398 mutated signatures (independent re-run).

### SLH-DSA-SHA2-128s (FIPS 205)

* Verification with portable SHA-256 takes 245,448.82 ns, 4.07 times the hardware figure.
* Signing is deterministic; it takes 66.5 ms here.

## Reproduce it

### Branches

The reference test, `test/functional/feature_pqcompare_slhdsa.py`, is in the main line from the
commit that adds it, `856c76d2ce`; it was written on `feature/pqcompare`, which is based on the main
line at `23e24db588`.

The ML-DSA-44, SHRINCS and Falcon-512 branches are experimental, not merged into the main line, and
never active by default on any network; they were made from `795f35b9bb`. The branches are on the
fork's repository under these names. Each carries a deployment that its tests switch on with
`-vbparams` on regtest.

| Scheme | Branch | Head | Numbers taken at | Opcode | Key version | Deployment |
|---|---|---|---|---|---|---|
| SLH-DSA, Schnorr leaf | `feature/pqcompare` | `856c76d2ce` (the test commit) | `856c76d2ce`; the rows were first recorded at an unpublished earlier version of the same commit on `795f35b9bb`, with the same test file, and mined again at `856c76d2ce` with identical sizes and test-code txids | `OP_CHECKSLHDSA` = `0x7f` (spec, Part 2) | 2 | `pq` |
| ML-DSA-44 | `feature/pqcompare-mldsa` | `793ea47c89` | consensus `fa157f545c` (benchmark binary `82a46b0e6c`), wallet `793ea47c89` | `OP_CHECKMLDSA` = `0x80` | 3 | `pqmldsa`, bit 2 |
| SHRINCS | `feature/pqcompare-shrincs` | `004a6f7785` | consensus `47f6e24cc5`, wallet `004a6f7785` | `OP_CHECKSHRINCS` = `0x81` | 4 | `pqshrincs`, bit 1 |
| Falcon-512 | `feature/pqcompare-fndsa` | `b32109dd62` | consensus `1233d569e4`, wallet and signing `b32109dd62` | `OP_CHECKFNDSA` = `0x83` | 5 | `pqfndsa`, bit 0 |

### Commands

In a checkout of the branch (checking out the commit of the "numbers taken at" column reproduces
the numbers as recorded):

```sh
export CCACHE_BASEDIR="$(git rev-parse --show-toplevel)" CCACHE_NOHASHDIR=1
cmake -B build -G Ninja -DENABLE_IPC=OFF -DBUILD_BENCH=ON
cmake --build build -j18
```

Then, per branch. `PQCOMPARE_RESULTS` names a file that the test writes its rows into; the rows are
the numbers the test asserted.

```sh
# feature/pqcompare
PQCOMPARE_RESULTS=<file> build/test/functional/feature_pqcompare_slhdsa.py
build/bin/bench_bitcoin -filter='SLHDSA.*|SchnorrVerify' -min-time=5000

# feature/pqcompare-mldsa
PQCOMPARE_RESULTS=<file> build/test/functional/feature_pqcompare_mldsa.py
PQCOMPARE_RESULTS=<file> build/test/functional/wallet_pqcompare_mldsa.py
build/bin/bench_bitcoin -filter='MLDSA.*|SLHDSA.*|SchnorrVerify' -min-time=5000

# feature/pqcompare-shrincs (in the main line these two tests are feature_shrincs.py and wallet_shrincs.py)
PQCOMPARE_RESULTS=<file> build/test/functional/feature_pqcompare_shrincs.py
PQCOMPARE_RESULTS=<file> build/test/functional/wallet_pqcompare_shrincs.py --crashruns=20 --keypool1000 --timeout-factor=2
build/bin/bench_bitcoin -filter='SHRINCS.*|SLHDSA.*|SchnorrVerify' -min-time=5000

# feature/pqcompare-fndsa
PQCOMPARE_RESULTS=<file> build/test/functional/feature_pqcompare_fndsa.py
PQCOMPARE_RESULTS=<file> build/test/functional/wallet_pqcompare_fndsa.py
build/bin/bench_bitcoin -filter='FNDSA.*|SLHDSA.*|SchnorrVerify' -min-time=5000
```

* Run each benchmark alone, with nothing else loading the machine. Results differ by machine;
  compare a scheme with the `SLHDSA*` and `SchnorrVerify` lines of the same run.
* The unit tests of each scheme: `build/bin/test_bitcoin --run_test=<suite>` with `mldsa_tests`,
  `checkmldsa_tests`, `pqkey_tests`, `p2mr_mldsa_descriptor_tests`, `p2mr_mldsa_sign_tests`,
  `p2mr_mldsa_psbt_tests`; `shrincs_tests`, `checkshrincs_tests`, `shrincsstate_tests`,
  `shrincs_descriptor_tests`; `fndsa_tests`, `checkfndsa_tests`, `fndsa_sign_tests`, `pqkey_tests`,
  `p2mr_fndsa_descriptor_tests`, `p2mr_fndsa_sign_tests`, `p2mr_fndsa_psbt_tests`.
* The test-code rows have the same txids on every run: signing is deterministic and the keys are
  fixed. Wallet txids change, because the wallets' keys are random; Falcon-512 wallet signatures
  also differ on every run, because each takes a fresh salt.
* With `--nocleanup`, the node's `debug.log` names the SHA-256 implementation it uses.

## What is not integrated

Of the three experimental schemes, only SHRINCS is on the main line now ([spec.md](spec.md), Part
6). The SHRINCS column and bullets below describe its branch at `004a6f7785`; for the main line,
Part 6 (Not provided, Known limits) supersedes them. What each branch lacks:

| | ML-DSA-44 | SHRINCS | Falcon-512 |
|---|---|---|---|
| Signer in the node | wallet, descriptor `mldsa()`, PSBT fields (built for the comparison) | wallet with a state file, descriptor `shrincs()`, PSBT fields (built for the comparison) | wallet, descriptor `fndsa()`, PSBT fields (built for the comparison); keys regenerated at signing |
| Fuzz targets | not extended | not extended | not extended |
| Sanitizer build | not run; one hint check (`end > OMEGA`) is a memory-safety guard that only a sanitizer run would show | not run | not run; the two decoder bounds are covered by deterministic tests |
| `doc/pq/spec.md` | not changed | not changed | not changed |
| Other | timings are for portable code; the hashed-key leaf is refused | the 2^40 stateless limit is not counted; `pqshrincs` with `pqsunset` not tested; worst-case verification computed, not timed; the branch changed the source layout of SLH-DSA (template), with its tests unchanged and passing | FIPS 206 not published; no written specification of the key generation steps; seed-to-key check on one machine only; the `psbt.h` comment says the new PSBT fields are in `doc/pq/spec.md`, which is unchanged |
| Wallet tasks still to do (estimate) | 13 tasks | 21 tasks | not assessed |

The task counts are **estimates from reading the code**, made before the wallet experiments: for
ML-DSA-44, 10 tasks for a regtest demonstration and 3 more before real coins; for SHRINCS, 12 and
9 more. The wallet experiments since then built part of each regtest demonstration; the counts
were not revised.

Open findings of the reviews that matter to a user of these branches:

* **ML-DSA-44:**
  * Before `pqmldsa` is active, node RPCs that take a descriptor still accept `mldsa()`:
    `deriveaddresses` gives the address, and `generatetodescriptor` mined a coinbase to it in a
    re-run. Until activation `OP_CHECKMLDSA` is `OP_SUCCESS`, so anyone can spend such an output.
    The wallet itself refuses such addresses and imports before activation.
  * A wallet that already holds ML-DSA descriptors before activation (from a backup) fails safe,
    but its errors do not name the way out: restart with `-p2mrspend=schnorr`, then `sendall`, or
    set `-changetype=bech32` (both work, tested in a re-run).
  * `analyzepsbt` and `descriptorprocesspsbt` report a final ML-DSA PSBT as not final.
  * `encryptwallet` makes the imported ML-DSA descriptors inactive (upstream behaviour: it makes
    new default descriptors).
  * A malformed ML-DSA signature field in a PSBT stops the key holder from signing that input.
  * A `-p2mrspend` value that does not match the wallet's tree is not reported: the coins show as
    unsolvable, and nothing is lost.
  * A push of exactly 1,312 bytes before `OP_CHECKMLDSA` is allowed in branches that are not
    executed too.
* **SHRINCS:** the cases in the limit above stay open by design of a wallet that sees only its
  own node. The minor findings still open that a user would meet:
  * A kill in the roughly 1 ms between a switch to stateless-only and its database record,
    followed by the state file alone being put back, undoes the switch (found by reading; the fix
    is known and not made).
  * The check of seen signatures skips a copy's signature for a key beyond this wallet's derived
    range, and any witness that is not exactly 3 items.
  * A failed `importdescriptors` still changes the SHRINCS state: it can make the wallet
    stateless-only or create a state file. This errs on the safe side.
  * `restorewallet` writes a `wallet.dat.shrincs` file for every restored wallet, also without
    SHRINCS keys and with `pqshrincs` off. A failed write makes the restore fail, and the failure
    path deletes such a file if it existed in the target directory.
  * Before activation, addresses handed out earlier still receive, `keypoolrefill` derives SHRINCS
    keys, and `deriveaddresses` and `generatetodescriptor` give and pay `shrincs()` trees, which
    anyone can spend until activation.
  * Signing from the GUI does not wait for the wallet's queued notifications, as the RPC routes do.

  Not built on the branch: a PSBT field for a planned one-time index, detection
  of a foreign signature below the stored counter, PSBT output fields for change keys, and reuse
  detection across machines beyond this node's chain and mempool.
* **Falcon-512:**
  * Before `pqfndsa` is active, `deriveaddresses` gives a Falcon-512 address and
    `generatetodescriptor` mined a coinbase to it. In an independent run, a witness of only the
    leaf and the control block, with no signature, was refused by the mempool but mined with
    `generateblock`, and another wallet received the 12.4999 BTC. The wallet itself refuses such
    addresses and imports before activation.
  * A signature enters a PSBT before it is verified, so a faulty signature can leave the process
    that way (see the fault attacks above).
  * A malformed signature field in a PSBT is skipped and the wallet signs again, but the finalized
    PSBT still carries it; a well-formed but wrong one stops the key holder from signing that
    input.
  * `analyzepsbt` and `descriptorprocesspsbt` report a final Falcon-512 PSBT as not final.
  * All Falcon keys of a transaction are held in locked memory at once (288 KB at 225 inputs,
    computed).
  * The descriptor parser's error still names only `pk()` and `slh()` as allowed leaves.
  * Secrets left on the stack after signing are not wiped (about 784 bytes of sampler state); the
    heap work areas are.
  * A test-only function that signs with a fixed salt is a public member.
  * Still to come from outside the branch: FIPS 206, a written specification of the key
    generation steps, and the seed-to-key check on a second machine.
* **All schemes:** a transaction funded under one `-p2mrspend` setting and signed under another pays
  a short fee (measured for Falcon-512 and SLH-DSA, see "Fee when funding and signing use
  different leaves"). No coin is lost; it is open.
* **Merging:** the branches of ML-DSA-44, SHRINCS and Falcon-512 edit the same places (opcode
  table, `ExecuteWitnessScript`, signature cache, `IsWitnessStandard`, deployment tables); merging
  any two of the three conflicts there.
* **PSBT fields:** the ML-DSA-44 and SHRINCS branches give the same "bitcoin-pq" input subtypes to
  different fields: 0x04 is the ML-DSA-44 signature on one and the SHRINCS signature on the other,
  0x05 the derivation of each. Output subtype 0x02 is the ML-DSA-44 derivation; SHRINCS defines no
  output field. The two branches cannot be merged together as they are. The Falcon-512 branch uses
  input subtypes 0x08 and 0x09 and output subtype 0x04, which clash with neither.

## Candidates not measured

Estimates from a review of published sources on 2026-12-06. **Every vB and fee in this table is
computed**: the weight formula above, fed with published key and signature sizes. The formula
reproduces the measured ML-DSA-44 (4,155 WU) and SLH-DSA (8,307 WU) rows, and Falcon-512's 497 vB,
estimated there, was measured later on its branch. Only rows whose verdict was "could change" or
"worth watching" are listed. Rows are sorted by their first vB value.

| Scheme | pk / sig (B) | vB (computed) | Gives up, against SLH-DSA | Verdict | Evidence needed |
|---|---|---:|---|---|---|
| SQIsign v3.0, NIST-I | 83 / 200 | 176 | new assumption (isogenies); NIST round 3; constant-time signing open; verify 7.2 Mcycles on an Apple M4 Pro (published) | worth watching | verify time against a per-block budget; progress on constant-time signing |
| Hybrid leaf: Schnorr + SHRINCS first signature / Falcon-512 / ML-DSA-44 / SHRINCS stateless | 80 / 612; 929 / 730; 1,344 / 2,484; 80 / 5,841 | 279 / 522 / 1,064 / 1,586 | as the post-quantum half | could change, if a hybrid rule is adopted | whether a post-quantum leaf proposal makes hybrids mandatory; mined spends of Schnorr + ML-DSA-44 and Schnorr + Falcon-512 leaves |
| MAYO_one | 1,456 / 464 | 586 | new assumption (multivariate); the wedge attack cost MAYO2 about 30 bits | worth watching | round 3 parameters that survive the wedge attacks |
| SHRIMPS compact path | 32 (assumed) / about 2,564 | 754 | state on each device; a Delving post, no specification or code | could change | a specification and an implementation; the first spend after a seed restore, mined |
| shrincspl.us challenge result | 32? / 2,854? | 827 | no written specification found; not FIPS 205 | worth watching | a written specification and analysis |
| Kudinov-Nick SPHINCS+ variant, budget 2^20 / 2^30 / 2^40 | about 32 / 3,128 / 3,440 / 4,036 | 895 / 973 / 1,122 | non-FIPS parameters; a smaller signature budget per key | could change | sign and verify times on this machine, with and without tree caching; mined spends |
| MAYO_two | 2,928 / 239 | 897 | as MAYO_one | worth watching | as MAYO_one |
| SLH-DSA-SHA2-128-24 (SP 800-230 draft) | 32 / 3,856 | 1,077 | a hard cap of 2^24 signatures per key; very slow signing without a large cache; a draft | worth watching | the final SP 800-230; a C benchmark with caching |
| STARK/SNARK aggregation | | not computable | a new prover role; no benchmark | worth watching | a prover benchmark on a SPHINCS or SHRINCS verifier circuit |
