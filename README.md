bitcoin-pq: Bitcoin Core with post-quantum signatures (experimental)
=====================================================================

This repository is a fork of Bitcoin Core (base: v32.1) that adds
post-quantum signature support as a soft-fork-style extension. It keeps the
existing chain, transaction history and supply rules unchanged.

- The post-quantum rules are **experimental** and are **not active on mainnet,
  testnet or signet**. They are active on regtest and on the pqsignet test
  network.
- [contrib/pqsignet/README.md](contrib/pqsignet/README.md) describes pqsignet, a
  test network with the post-quantum rules active from block 1. It is not online
  yet.
- The fork also has the sunset rules of BIP 361 for regtest, off by default; their
  Phase B is a freeze of ECDSA and Schnorr spends, without the rescue protocol of
  the BIP.
- SHRINCS signatures (`OP_CHECKSHRINCS`, from a draft BIP) are active on regtest
  and pqsignet. The wallet signs with them when it is started with
  `-p2mrspend=shrincs` or in Phase B of the sunset rules, statelessly unless a
  wallet opts in (doc/pq/spec.md, Part 6).
- This is not a Bitcoin Core release and is not published by the Bitcoin Core
  project. Do not use it to secure real funds.
- Report security issues in the post-quantum code as described in
  [SECURITY.md](SECURITY.md).
- The rules this fork adds are specified in [doc/pq/spec.md](doc/pq/spec.md).

The upstream README follows.

Bitcoin Core integration/staging tree
=====================================

https://bitcoincore.org

For an immediately usable, binary version of the Bitcoin Core software, see
https://bitcoincore.org/en/download/.

What is Bitcoin Core?
---------------------

Bitcoin Core connects to the Bitcoin peer-to-peer network to download and fully
validate blocks and transactions. It also includes a wallet and graphical user
interface, which can be optionally built.

Further information about Bitcoin Core is available in the [doc folder](/doc).

License
-------

Bitcoin Core is released under the terms of the MIT license. See [COPYING](COPYING) for more
information or see https://opensource.org/license/MIT.

Development Process
-------------------

The `master` branch is regularly built (see `doc/build-*.md` for instructions) and tested, but it is not guaranteed to be
completely stable. [Tags](https://github.com/bitcoin/bitcoin/tags) are created
regularly from release branches to indicate new official, stable release versions of Bitcoin Core.

The https://github.com/bitcoin-core/gui repository is used exclusively for the
development of the GUI. Its master branch is identical in all monotree
repositories. Release branches and tags do not exist, so please do not fork
that repository unless it is for development reasons.

The contribution workflow is described in [CONTRIBUTING.md](CONTRIBUTING.md)
and useful hints for developers can be found in [doc/developer-notes.md](doc/developer-notes.md).

Testing
-------

Testing and code review is the bottleneck for development; we get more pull
requests than we can review and test on short notice. Please be patient and help out by testing
other people's pull requests, and remember this is a security-critical project where any mistake might cost people
lots of money.

### Automated Testing

Developers are strongly encouraged to write [unit tests](src/test/README.md) for new code, and to
submit new unit tests for old code. Unit tests can be compiled and run
(assuming they weren't disabled during the generation of the build system) with: `ctest`. Further details on running
and extending unit tests can be found in [/src/test/README.md](/src/test/README.md).

There are also [regression and integration tests](/test), written
in Python.
These tests can be run (if the [test dependencies](/test) are installed) with: `build/test/functional/test_runner.py`
(assuming `build` is your build directory).

The CI (Continuous Integration) systems make sure that every pull request is tested on Windows, Linux, and macOS.
The CI must pass on all commits before merge to avoid unrelated CI failures on new pull requests.

### Manual Quality Assurance (QA) Testing

Changes should be tested by somebody other than the developer who wrote the
code. This is especially important for large or high-risk changes. It is useful
to add a test plan to the pull request description if testing the changes is
not straightforward.

Translations
------------

Changes to translations as well as new translations can be submitted to
[Bitcoin Core's Transifex page](https://explore.transifex.com/bitcoin/bitcoin/).

Translations are periodically pulled from Transifex and merged into the git repository. See the
[translation process](doc/translation_process.md) for details on how this works.

**Important**: We do not accept translation changes as GitHub pull requests because the next
pull from Transifex would automatically overwrite them again.
