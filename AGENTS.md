# Notes for coding agents

This is a fork of Bitcoin Core v32.1 that adds post-quantum rules. Work happens on
`feature/pq-32.x`. The rules the fork adds are specified in [doc/pq/spec.md](doc/pq/spec.md).
Upstream's [developer notes](doc/developer-notes.md) and [CONTRIBUTING.md](CONTRIBUTING.md)
apply to all code here; this file only adds what they do not say.

Numbers below were measured on the 18-core, 48 GB Mac this fork is developed on.

## Builds and tests: one full run uses the whole machine

1. **Configure once per checkout, into `build/`, and always build with `-j18`.**
   ```sh
   cmake -B build -G Ninja -DENABLE_IPC=OFF     # IPC needs capnp, which is not installed
   cmake --build build -j18
   ```
   A full build takes 64 s and 1.8 GB. After a one-file change it takes 1-3 s.
2. **In a second checkout or worktree, share the compiler cache before the first build.**
   The first build then takes 2 s instead of 64 s (484 of 484 cache hits). Without the two
   variables a second build tree gets 0 hits.
   ```sh
   export CCACHE_BASEDIR="$(git rev-parse --show-toplevel)" CCACHE_NOHASHDIR=1
   ```
   Set them for every build, in every checkout: entries stored without them are not reused.
   Do not copy a `build/` directory between checkouts; CMake records absolute paths in it.
   The cache holds 5 GB and a full build adds about 1 GB (`ccache -s`).
3. **While working, run only the tests your change can affect.**
   | Run | Command | Time |
   |---|---|---|
   | One unit suite | `build/bin/test_bitcoin --run_test=p2mr_tests` | under 1 s |
   | One functional test | `build/test/functional/feature_p2mr.py` | 2 s |
   | All unit tests (377) | `ctest --test-dir build -j18` | 8 s |
   | All functional tests | `build/test/functional/test_runner.py -j18` | 137 s |
4. **Before every commit, run both full suites.** The expected functional result on this Mac
   is 4 failures and no others: `feature_bind_extra.py` and `rpc_bind.py --ipv4`, `--ipv6`,
   `--nonloopback`. They fail on unmodified v32.1 too, because `lsof` prints a warning.
5. **Run full builds and full test suites one at a time.** Each already uses all 18 cores, and
   functional tests have timeouts. With several agents, queue the heavy commands:
   ```sh
   lockf -k ~/Library/Caches/bitcoin-pq-build.lock build/test/functional/test_runner.py -j18
   ```
   Running two at once has not been measured here.
6. **Build the fuzz binary in its own tree, only when a change touches `src/test/fuzz/` or a
   type the fuzz helpers enumerate** (script flags, destination types). It takes 51 s and 2.2 GB.
   ```sh
   cmake -B build_fuzz -G Ninja -DBUILD_FOR_FUZZING=ON -DENABLE_IPC=OFF
   cmake --build build_fuzz -j18
   FUZZ=slhdsa build_fuzz/bin/fuzz <directory of inputs>
   ```
   A fuzz binary built without `BUILD_FOR_FUZZING` compiles the targets but refuses to run them.
7. **Remove a worktree as soon as its branch is merged**, with its 1.8 GB build tree:
   `git worktree remove <path> && git worktree prune`.
8. **Run the lint scripts before every push; they take 11 s.**
   ```sh
   for f in test/lint/lint-*.py test/lint/check-doc.py; do python3 "$f" > /dev/null || echo "FAILED: $f"; done
   ```
   `check-doc.py` checks that every option is documented. A new wallet option also needs a line
   in `src/dummywallet.cpp`, or a node built without the wallet refuses to start with it.
   `lint-shell.py` always fails on macOS (`shellcheck` cannot follow `/etc/os-release`, SC1091),
   and `lint-python.py` skips itself because `lief` is not installed. Those two, `flake8` and the
   remaining checks only run in the `lint` job of the `PQ CI` workflow (about 3 minutes); check
   it after every push.

## Consensus and policy changes

1. **Write the failing test first, and watch it fail for the right reason.** Use published
   test vectors where they exist (BIP 360 vectors are in `src/test/data/`).
2. **Every new rule is a soft fork, and a test proves it:** each spend that the new rule
   rejects must be valid without the new script flag.
3. **With the `pq` deployment off, behaviour is identical to v32.1,** including mempool reject
   reasons and RPC output. `feature_taproot.py` and `p2p_segwit.py` run with it off for this
   reason; do not rewrite them. The one exception is listed in `doc/pq/spec.md` (the output type
   name `witness_v2_p2mr`); do not add another without listing it there.
4. **The `pq` deployment is never active on main, testnet3, testnet4 or signet,** and
   `-vbparams` cannot change it there. Changing that is the repository owner's decision, not
   part of any other change. On `pqsignet` the `pq` and `pqshrincs` deployments are always active
   and `pqsunset` is never active; `-vbparams` is refused there for `pq`, `pqsunset` and
   `pqshrincs`, and ignored for any other deployment, as on every network outside regtest in v32.1.
5. **Change `doc/pq/spec.md` in the same pull request as the rule.**
6. **Do not rename the client, the programs or the data directory.**

## Commits

- Prefix the title with the area, as upstream does (`consensus:`, `script:`, `test:`, `doc:`).
- Every commit builds and passes the tests on its own.
- Branch names start with `feature/`, `bug/`, `perf/`, `docs/` or `chore/`.

## Never

- Never put anything about AI assistants or sessions in commits, branches, tags, PRs or releases.
- Never commit `context/`.
