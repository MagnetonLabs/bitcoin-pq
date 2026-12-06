#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the sunset rules of BIP 361 (doc/pq/spec.md, Part 4).

Node 0 has the pqsunset deployment active from the genesis block. Node 1 has the post-quantum
deployment ("pq", always active on regtest) but not pqsunset: each block that node 0 rejects is
accepted by node 1, which shows that the rule is a soft fork. The nodes are not connected; the
test builds blocks by hand, or mines them on node 0, and submits each to both.

Nodes 2 to 4 build a chain of their own, which reaches Phase B. Node 2 has pqsunset with a short
Phase B delay, node 3 is like node 1, and node 4 has pqsunset with the same delays but not pq, so
no sunset rule applies on it (E5). Each block that node 2 rejects is accepted by nodes 3 and 4.
"""

from test_framework import slhdsa
from test_framework.address import (
    key_to_p2wpkh,
    program_to_witness,
)
from test_framework.blocktools import (
    COINBASE_MATURITY,
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.descriptors import descsum_create
from test_framework.key import (
    compute_xonly_pubkey,
    generate_privkey,
    sign_schnorr,
    tweak_add_privkey,
)
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    CScript,
    LegacySignatureHash,
    OP_0,
    OP_1,
    OP_3,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSLHDSA,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUAL,
    OP_IF,
    OP_NOT,
    OP_NUMEQUAL,
    OP_RETURN,
    OP_SHA256,
    OP_TRUE,
    SIGHASH_ALL,
    SIGHASH_DEFAULT,
    SLHDSA_KEY_VERSION,
    SegwitV0SignatureHash,
    TaprootSignatureHash,
    hash160,
    p2mr_construct,
    p2mr_control_block,
    sha256,
    sign_input_legacy,
    sign_input_segwitv0,
    taproot_construct,
)
from test_framework.script_util import (
    PAY_TO_ANCHOR,
    key_to_p2pk_script,
    key_to_p2pkh_script,
    key_to_p2wpkh_script,
    keyhash_to_p2pkh_script,
    keys_to_multisig_script,
    output_key_to_p2tr_script,
    script_to_p2sh_script,
    script_to_p2wsh_script,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet_util import generate_keypair

PQSUNSET_ON = "-vbparams=pqsunset:-1:9223372036854775807"
# The first block of Phase A. The coinbase outputs of blocks 1 to 10 are mature from it on, so
# the blocks of Phase A can hold transactions that spend them.
PHASE_A = COINBASE_MATURITY + 10
# Phase B starts 1,000 blocks after Phase A, a height this test never reaches: every block it
# builds is judged by the rules of Phase A alone.
PHASE_B_DELAY = 1000
REJECT_REASON = "bad-txns-pqsunset-output"
# The first block of Phase B on the chain of nodes 2 to 4.
PHASE_B = PHASE_A + 10
PQ_OFF = "-vbparams=pq:-2:9223372036854775807"
SUNSET_ERROR = "ECDSA and Schnorr signatures are no longer accepted"
MEMPOOL_SUNSET_REASON = f"mempool-script-verify-flag-failed ({SUNSET_ERROR})"
BLOCK_SUNSET_REASON = f"block-script-verify-flag-failed ({SUNSET_ERROR})"
AMOUNT = 10 * COIN
FEE = 10_000


class PQSunsetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 6
        self.setup_clean_chain = True
        # The coins of the test are P2MR outputs spent through an OP_TRUE leaf, which the mempool
        # accepts only with -acceptnonstdtxn. The sunset rules apply with it as without it.
        phase_b = [PQSUNSET_ON, f"-pqsunsetphasea={PHASE_A}", f"-pqsunsetphaseb={PHASE_B - PHASE_A}", "-acceptnonstdtxn=1"]
        # Nodes 0 and 2 cross the phase boundaries and log why the mempool removes transactions there.
        self.extra_args = [
            [PQSUNSET_ON, f"-pqsunsetphasea={PHASE_A}", f"-pqsunsetphaseb={PHASE_B_DELAY}", "-acceptnonstdtxn=1", "-debug=validation"],
            ["-acceptnonstdtxn=1"],
            phase_b + ["-debug=validation"],
            ["-acceptnonstdtxn=1"],
            phase_b + [PQ_OFF],
            [PQSUNSET_ON, "-pqsunsetphasea=0", f"-pqsunsetphaseb={PHASE_B_DELAY}"],
        ]

    def setup_network(self):
        # The nodes disagree on the validity of blocks, so they stay unconnected.
        self.setup_nodes()

    def run_test(self):
        # Coinbase outputs pay a P2MR tree with a single leaf, which anyone who knows the leaf can
        # spend without a signature (doc/pq/spec.md, Part 1). Never do this outside a test.
        self.tree = p2mr_construct([("true", CScript([OP_TRUE]))])
        self.coinbases = {}
        self.privkey, self.pubkey = generate_keypair(wif=True)
        # The nodes that share the chain under test. The first enforces the sunset rules, the
        # others accept each block it rejects.
        self.chain_nodes = self.nodes[:2]

        self.test_deployment()
        self.test_phase_a()
        self.test_reorg()
        self.test_mempool_and_mining()
        self.test_template_while_signalled()
        self.test_phase_b()
        self.test_genesis_outside_phases()

    def build_block(self, node, txs=(), *, coinbase_script=None, parent=None):
        """A block on top of the tip of node, or of parent, with a witness commitment. Its coinbase
        pays the P2MR tree unless another script is given."""
        tip = parent or node.getbestblockhash()
        height = node.getblockheader(tip)["height"] + 1
        coinbase = create_coinbase(height, script_pubkey=coinbase_script or self.tree.scriptPubKey)
        block = create_block(int(tip, 16), coinbase, ntime=node.getblockheader(tip)["time"] + 1, txlist=list(txs))
        add_witness_commitment(block)
        block.solve()
        return block

    def spend_coinbase(self, height, outputs):
        """A transaction that spends the coinbase output of the block at this height."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(self.coinbases[height].txid_int, 0))]
        tx.vout = outputs
        leaf = self.tree.leaves["true"]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [leaf.script, p2mr_control_block(leaf)]
        return tx

    def p2mr_output(self):
        return CTxOut(AMOUNT, self.tree.scriptPubKey)

    def accept(self, block):
        """All nodes of the chain accept the block and make it their tip."""
        for node in self.chain_nodes:
            assert_equal(node.submitblock(block.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
        self.coinbases[self.chain_nodes[0].getblockcount()] = block.vtx[0]

    def reject(self, block, reason=REJECT_REASON):
        """The first node of the chain rejects the block. Each other node accepts it, then leaves it
        so all have the same tip."""
        node, *others = self.chain_nodes
        tip = node.getbestblockhash()
        assert_equal(node.submitblock(block.serialize().hex()), reason)
        assert_equal(node.getbestblockhash(), tip)
        for node_off in others:
            assert_equal(node_off.getbestblockhash(), tip)
            assert_equal(node_off.submitblock(block.serialize().hex()), None)
            assert_equal(node_off.getbestblockhash(), block.hash_hex)
            node_off.invalidateblock(block.hash_hex)
            assert_equal(node_off.getbestblockhash(), tip)

    def test_deployment(self):
        self.log.info("A node started with -vbparams=pqsunset lists the deployment as it lists pq")
        node, node_off = self.nodes[:2]
        deployments = node.getdeploymentinfo()["deployments"]
        assert_equal(deployments["pqsunset"]["active"], True)
        assert_equal(deployments["pqsunset"]["bip9"]["status"], "active")
        # Both are always active, so their entries are the same (an active deployment shows no bit).
        assert_equal(deployments["pqsunset"], deployments["pq"])

        self.log.info("getblocktemplate names the rule !pqsunset: a client that does not know it fails")
        # The Phase A rule restricts the coinbase, which the mining client builds itself.
        assert_raises_rpc_error(-8, "Support for 'pqsunset' rule requires explicit client support", node.getblocktemplate, {"rules": ["segwit"]})
        template = node.getblocktemplate({"rules": ["segwit", "pqsunset"]})
        assert "pq" in template["rules"]
        assert "!pqsunset" in template["rules"]
        assert "pqsunset" not in template["rules"]
        assert_equal(template["vbavailable"], {})

        self.log.info("A node started without it lists it nowhere")
        assert "pq" in node_off.getdeploymentinfo()["deployments"]
        assert "pqsunset" not in node_off.getdeploymentinfo()["deployments"]
        for rules in (["segwit"], ["segwit", "pqsunset"]):
            template = node_off.getblocktemplate({"rules": rules})
            assert "pq" in template["rules"]
            assert "pqsunset" not in template["rules"]
            assert "!pqsunset" not in template["rules"]
            assert_equal(template["vbavailable"], {})

    def test_phase_a(self):
        node = self.nodes[0]
        p2wpkh = key_to_p2wpkh_script(self.pubkey)

        self.log.info("Before Phase A, any output is allowed")
        while node.getblockcount() < PHASE_A - 2:
            self.accept(self.build_block(node))
        legacy_tx = self.spend_coinbase(1, [CTxOut(AMOUNT, p2wpkh)])
        self.accept(self.build_block(node, [legacy_tx]))
        assert_equal(node.getblockcount(), PHASE_A - 1)

        self.log.info("In Phase A, a block with an output that is not post-quantum is invalid")
        self.log.info("- a coinbase that pays P2PKH")
        self.reject(self.build_block(node, coinbase_script=keyhash_to_p2pkh_script(hash160(self.pubkey))))
        self.log.info("- one P2TR output among P2MR outputs")
        p2tr = CTxOut(AMOUNT, output_key_to_p2tr_script(bytes([1] * 32)))
        self.reject(self.build_block(node, [self.spend_coinbase(2, [self.p2mr_output(), p2tr, self.p2mr_output()])]))
        self.log.info("- a pay-to-anchor output")
        self.reject(self.build_block(node, [self.spend_coinbase(3, [self.p2mr_output(), CTxOut(0, PAY_TO_ANCHOR)])]))

        self.log.info("In Phase A, P2MR, witness version 3 and OP_RETURN outputs are allowed")
        allowed_tx = self.spend_coinbase(4, [
            self.p2mr_output(),
            CTxOut(AMOUNT, CScript([OP_3, bytes([1] * 32)])),
            CTxOut(0, CScript([OP_RETURN, b"pqsunset"])),
        ])
        block = self.build_block(node, [allowed_tx])
        # The witness commitment is an OP_RETURN output of the coinbase.
        assert_equal(block.vtx[0].vout[-1].scriptPubKey[0], OP_RETURN)
        self.accept(block)
        assert_equal(node.getblockcount(), PHASE_A)

        self.log.info("In Phase A, a coin of an output created before it can be spent into P2MR")
        spend = CTransaction()
        spend.vin = [CTxIn(COutPoint(legacy_tx.txid_int, 0))]
        spend.vout = [CTxOut(AMOUNT - FEE, self.tree.scriptPubKey)]
        prevtxs = [{"txid": legacy_tx.txid_hex, "vout": 0, "scriptPubKey": p2wpkh.hex(), "amount": AMOUNT / COIN}]
        signed = node.signrawtransactionwithkey(spend.serialize().hex(), [self.privkey], prevtxs)
        assert_equal(signed["complete"], True)
        self.accept(self.build_block(node, [signed["hex"]]))
        assert_equal(node.getblockcount(), PHASE_A + 1)
        assert_equal(node.gettxout(legacy_tx.txid_hex, 0), None)

    def test_reorg(self):
        self.log.info("After a reorg below Phase A, a block is judged by the rules of its own height")
        node = self.nodes[0]
        p2wpkh = key_to_p2wpkh_script(self.pubkey)
        last_before = node.getblockhash(PHASE_A - 1)
        for n in self.chain_nodes:
            n.invalidateblock(last_before)
            assert_equal(n.getblockcount(), PHASE_A - 2)
        self.log.info("- the last block before Phase A may have a P2WPKH output")
        self.accept(self.build_block(node, coinbase_script=p2wpkh))
        assert_equal(node.getblockcount(), PHASE_A - 1)
        self.log.info("- the first block of Phase A on top of it may not")
        self.reject(self.build_block(node, coinbase_script=p2wpkh))

    def spend_coinbase_to(self, height, outputs):
        """spend_coinbase with a fee: the last output gets what the others leave of the coinbase
        output, less FEE. Each output is a script, or a CTxOut that keeps its amount."""
        outputs = [o if isinstance(o, CTxOut) else CTxOut(0, o) for o in outputs]
        outputs[-1].nValue = self.coinbases[height].vout[0].nValue - FEE - sum(o.nValue for o in outputs[:-1])
        return self.spend_coinbase(height, outputs)

    def spend_p2wpkh(self, node, parent):
        """A transaction that spends the P2WPKH output 0 of parent into the P2MR tree."""
        spend = CTransaction()
        spend.vin = [CTxIn(COutPoint(parent.txid_int, 0))]
        spend.vout = [CTxOut(parent.vout[0].nValue - FEE, self.tree.scriptPubKey)]
        prevtxs = [{"txid": parent.txid_hex, "vout": 0, "scriptPubKey": parent.vout[0].scriptPubKey.hex(), "amount": parent.vout[0].nValue / COIN}]
        signed = node.signrawtransactionwithkey(spend.serialize().hex(), [self.privkey], prevtxs)
        assert_equal(signed["complete"], True)
        return signed["hex"]

    def submit_to_both(self, block_hash):
        """Give a block that the first node of the chain mined to the others, so that all have the
        same tip."""
        node, *others = self.chain_nodes
        for node_off in others:
            assert_equal(node_off.submitblock(node.getblock(block_hash, 0)), None)
            assert_equal(node_off.getbestblockhash(), block_hash)

    def test_mempool_and_mining(self):
        node, node_off = self.chain_nodes
        p2wpkh = key_to_p2wpkh_script(self.pubkey)
        p2mr_descriptor = descsum_create(f"raw({self.tree.scriptPubKey.hex()})")
        for n in self.chain_nodes:
            n.invalidateblock(n.getblockhash(PHASE_A - 1))
            assert_equal(n.getblockcount(), PHASE_A - 2)

        self.log.info("Before Phase A, the mempool accepts a transaction with a P2WPKH output")
        legacy_tx = self.spend_coinbase_to(5, [p2wpkh])
        node.sendrawtransaction(legacy_tx.serialize().hex())
        child_hex = self.spend_p2wpkh(node, legacy_tx)
        child = node.sendrawtransaction(child_hex)
        kept_tx = self.spend_coinbase_to(6, [self.tree.scriptPubKey])
        node.sendrawtransaction(kept_tx.serialize().hex())
        mempool = node.getrawmempool()
        for txid in (legacy_tx.txid_hex, child, kept_tx.txid_hex):
            assert txid in mempool

        self.log.info("A block that makes the next block Phase A removes it and its descendants from the mempool, with the reason reorg")
        with node.assert_debug_log(self.removed_for_reorg(node, [legacy_tx.txid_hex, child])):
            block_hash = self.generateblock(node, p2mr_descriptor, [], sync_fun=self.no_op)["hash"]
        self.submit_to_both(block_hash)
        assert_equal(node.getblockcount(), PHASE_A - 1)
        mempool = node.getrawmempool()
        assert legacy_tx.txid_hex not in mempool
        assert child not in mempool
        assert kept_tx.txid_hex in mempool
        self.log.info("- and the block template for the first block of Phase A does not list it")
        template_txids = [tx["txid"] for tx in node.getblocktemplate({"rules": ["segwit", "pqsunset"]})["transactions"]]
        assert legacy_tx.txid_hex not in template_txids
        assert child not in template_txids
        assert kept_tx.txid_hex in template_txids

        self.log.info("When the next block is in Phase A, the mempool refuses a transaction with an output that is not post-quantum")
        assert_raises_rpc_error(-26, REJECT_REASON, node.sendrawtransaction, legacy_tx.serialize().hex())
        p2tr_tx = self.spend_coinbase_to(7, [CTxOut(AMOUNT, output_key_to_p2tr_script(bytes([1] * 32))), self.tree.scriptPubKey])
        result = node.testmempoolaccept([p2tr_tx.serialize().hex()])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], REJECT_REASON)
        assert_raises_rpc_error(-26, REJECT_REASON, node.sendrawtransaction, p2tr_tx.serialize().hex())
        self.log.info("- a node without the deployment accepts it")
        assert_equal(node_off.testmempoolaccept([p2tr_tx.serialize().hex()])[0]["allowed"], True)

        self.log.info("A transaction that pays only P2MR and OP_RETURN is accepted")
        allowed_tx = self.spend_coinbase_to(8, [CTxOut(0, CScript([OP_RETURN, b"pqsunset"])), self.tree.scriptPubKey])
        node.sendrawtransaction(allowed_tx.serialize().hex())

        self.log.info("generatetoaddress to a P2WPKH address fails with the reason of the rule and mines nothing")
        tip = node.getbestblockhash()
        assert_raises_rpc_error(-1, REJECT_REASON, self.generatetoaddress, node, 1, key_to_p2wpkh(self.pubkey), sync_fun=self.no_op)
        self.log.info("- and so do generatetodescriptor and generateblock")
        p2wpkh_descriptor = descsum_create(f"raw({p2wpkh.hex()})")
        assert_raises_rpc_error(-1, REJECT_REASON, self.generatetodescriptor, node, 1, p2wpkh_descriptor, sync_fun=self.no_op)
        assert_raises_rpc_error(-1, REJECT_REASON, self.generateblock, node, p2wpkh_descriptor, [], sync_fun=self.no_op)
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("generatetoaddress to a P2MR address mines the first block of Phase A with the transaction")
        p2mr_address = program_to_witness(2, self.tree.scriptPubKey[2:])
        assert p2mr_address.startswith("bcrt1z")
        block_hash = self.generatetoaddress(node, 1, p2mr_address, sync_fun=self.no_op)[0]
        self.submit_to_both(block_hash)
        assert_equal(node.getblockcount(), PHASE_A)
        block_txids = node.getblock(block_hash)["tx"]
        assert allowed_tx.txid_hex in block_txids
        assert kept_tx.txid_hex in block_txids

        self.log.info("After a reorg, a transaction of a disconnected block returns to the mempool only if the next block allows it")
        for n in self.chain_nodes:
            n.invalidateblock(n.getblockhash(PHASE_A - 1))
            assert_equal(n.getblockcount(), PHASE_A - 2)
        fork = node.getbestblockhash()
        # The last block before Phase A may hold the transaction with the P2WPKH output.
        self.accept(self.build_block(node, [legacy_tx, child_hex]))
        assert_equal(node.getblockcount(), PHASE_A - 1)
        # A competing chain one block longer: its tip is the first block of Phase A.
        first = self.build_block(node, parent=fork, coinbase_script=CScript([OP_RETURN, b"competing"]))
        for n in self.chain_nodes:
            assert_equal(n.submitblock(first.serialize().hex()), "inconclusive")
        second = self.build_block(node, parent=first.hash_hex)
        for n in self.chain_nodes:
            assert_equal(n.submitblock(second.serialize().hex()), None)
            assert_equal(n.getbestblockhash(), second.hash_hex)
        assert_equal(node.getblockcount(), PHASE_A)
        mempool = node.getrawmempool()
        assert legacy_tx.txid_hex not in mempool
        assert child not in mempool
        self.log.info("- a node without the deployment takes both back")
        mempool = node_off.getrawmempool()
        assert legacy_tx.txid_hex in mempool
        assert child in mempool

    def removed_for_reorg(self, node, txids):
        """The log lines of the removal of mempool transactions with the reason reorg."""
        return [f"TransactionRemovedFromMempool: txid={txid} wtxid={node.getmempoolentry(txid)['wtxid']} reason=reorg" for txid in txids]

    def test_genesis_outside_phases(self):
        self.log.info("The genesis block is in no phase: with a Phase A delay of 0, -reindex accepts the chain again")
        node = self.nodes[5]
        descriptor = descsum_create(f"raw({self.tree.scriptPubKey.hex()})")
        # Block 1 is the first block of Phase A.
        block = self.build_block(node, coinbase_script=CScript([OP_TRUE]))
        assert_equal(node.submitblock(block.serialize().hex()), REJECT_REASON)
        self.generatetodescriptor(node, 5, descriptor, sync_fun=self.no_op)
        tip = node.getbestblockhash()
        self.restart_node(5, extra_args=self.extra_args[5] + ["-reindex"])
        self.wait_until(lambda: node.getbestblockhash() == tip)
        assert_equal(node.getblockcount(), 5)

    def test_template_while_signalled(self):
        self.log.info("While pqsunset is started or locked in, getblocktemplate lists !pqsunset in vbavailable")
        node = self.nodes[1]
        # Signalling starts at once: the deployment is started from block 144 and locked in from
        # block 288. Phase A is far away, so these blocks may pay any output.
        self.restart_node(1, extra_args=["-vbparams=pqsunset:0:9223372036854775807"])
        descriptor = descsum_create(f"raw({self.tree.scriptPubKey.hex()})")
        for status, last_height in (("started", 143), ("locked_in", 287)):
            self.generatetodescriptor(node, last_height - node.getblockcount(), descriptor, sync_fun=self.no_op)
            assert_equal(node.getdeploymentinfo()["deployments"]["pqsunset"]["bip9"]["status_next"], status)
            # A client that does not know the rule gets a template that does not signal for it;
            # one that knows it gets bit 4 set.
            template = node.getblocktemplate({"rules": ["segwit"]})
            # testdummy is signalled on regtest too, with its own bit.
            assert_equal({name: bit for name, bit in template["vbavailable"].items() if "pqsunset" in name}, {"!pqsunset": 4})
            assert_equal(template["version"] & (1 << 4), 0)
            assert "!pqsunset" not in template["rules"]
            template = node.getblocktemplate({"rules": ["segwit", "pqsunset"]})
            assert_equal({name: bit for name, bit in template["vbavailable"].items() if "pqsunset" in name}, {"!pqsunset": 4})
            assert_equal(template["version"] & (1 << 4), 1 << 4)
            assert "!pqsunset" not in template["rules"]


    def spend_coin(self, coin, sign, sequence=0):
        """A transaction that spends coin, an outpoint and its output, into the P2MR tree.
        sign(tx, prevout) fills in the scriptSig or the witness of the input."""
        outpoint, prevout = coin
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint, nSequence=sequence)]
        tx.vout = [CTxOut(prevout.nValue - FEE, self.tree.scriptPubKey)]
        tx.wit.vtxinwit = [CTxInWitness()]
        sign(tx, prevout)
        return tx

    def phase_b_spends(self):
        """The spends of Phase B, by name: the outputs that they spend and how they sign. The
        first group uses ECDSA or Schnorr signatures, which Phase B refuses; the second does not.
        Each output of the first group, and the first four of the second, are not post-quantum,
        so they are created before Phase A; the P2MR outputs are created in Phase A."""
        ec_keys = [generate_keypair() for _ in range(3)]
        (key, pubkey), (key2, pubkey2) = ec_keys[:2]
        secret, secret2 = generate_privkey(), generate_privkey()
        xonly, xonly2 = compute_xonly_pubkey(secret)[0], compute_xonly_pubkey(secret2)[0]
        slh_secret, slh_public = slhdsa.keygen_internal(bytes([7]) * 16, bytes([8]) * 16, bytes([9]) * 16)

        def ecdsa(k, sighash):
            return k.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])

        def tapscript_sighash(tx, prevout, leaf, key_version=0):
            return TaprootSignatureHash(tx, [prevout], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script,
                                        leaf_ver=leaf.version, codeseparator_pos=0xffffffff, key_version=key_version)

        def control(info, leaf):
            return bytes([leaf.version + info.negflag]) + info.internal_pubkey + leaf.merklebranch

        def set_witness(tx, stack):
            tx.wit.vtxinwit[0].scriptWitness.stack = stack

        p2pk = key_to_p2pk_script(pubkey)
        p2pkh = key_to_p2pkh_script(pubkey)
        multisig_2_of_3 = keys_to_multisig_script([k[1] for k in ec_keys], k=2)
        multisig_1_of_2 = keys_to_multisig_script([pubkey, pubkey2], k=1)
        key_path = taproot_construct(xonly)
        checksig = taproot_construct(xonly, [("leaf", CScript([xonly, OP_CHECKSIG]))])
        checksigadd = taproot_construct(xonly, [("leaf", CScript([xonly, OP_CHECKSIG, xonly2, OP_CHECKSIGADD, OP_1, OP_NUMEQUAL]))])
        empty_checksigadd = taproot_construct(xonly, [("leaf", CScript([OP_0, xonly, OP_CHECKSIGADD, OP_0, OP_NUMEQUAL]))])
        pq_tree = p2mr_construct([("schnorr", CScript([xonly, OP_CHECKSIG])), ("slhdsa", CScript([slh_public, OP_CHECKSLHDSA]))])
        preimage = b"pqsunset"
        hash_lock = CScript([OP_SHA256, sha256(preimage), OP_EQUAL])
        checksig_not = CScript([pubkey, OP_CHECKSIG, OP_NOT])
        multisig_0_of_1 = CScript([OP_0, pubkey, OP_1, OP_CHECKMULTISIG])
        # The OP_IF branch needs a signature; the OP_ELSE branch only a relative timelock of one block.
        timelock = CScript([OP_IF, pubkey, OP_CHECKSIG, OP_ELSE, OP_1, OP_CHECKSEQUENCEVERIFY, OP_ENDIF])

        def sign_p2pk(tx, prevout):
            sign_input_legacy(tx, 0, p2pk, key)

        def sign_p2pkh(tx, prevout):
            tx.vin[0].scriptSig = CScript([pubkey])
            sign_input_legacy(tx, 0, p2pkh, key)

        def sign_p2sh_multisig(tx, prevout):
            sighash = LegacySignatureHash(multisig_2_of_3, tx, 0, SIGHASH_ALL)[0]
            tx.vin[0].scriptSig = CScript([OP_0, ecdsa(key, sighash), ecdsa(key2, sighash), multisig_2_of_3])

        def sign_p2wpkh(tx, prevout):
            set_witness(tx, [pubkey])
            sign_input_segwitv0(tx, 0, p2pkh, prevout.nValue, key)

        def sign_p2wsh_multisig(tx, prevout):
            sighash = SegwitV0SignatureHash(multisig_1_of_2, tx, 0, SIGHASH_ALL, prevout.nValue)
            set_witness(tx, [b"", ecdsa(key, sighash), multisig_1_of_2])

        def sign_key_path(tx, prevout):
            sighash = TaprootSignatureHash(tx, [prevout], SIGHASH_DEFAULT, 0)
            set_witness(tx, [sign_schnorr(tweak_add_privkey(secret, key_path.tweak), sighash)])

        def sign_checksig(tx, prevout):
            leaf = checksig.leaves["leaf"]
            set_witness(tx, [sign_schnorr(secret, tapscript_sighash(tx, prevout, leaf)), leaf.script, control(checksig, leaf)])

        def sign_checksigadd(tx, prevout):
            # One real signature, for the key of OP_CHECKSIGADD; none for the key of OP_CHECKSIG.
            leaf = checksigadd.leaves["leaf"]
            set_witness(tx, [sign_schnorr(secret2, tapscript_sighash(tx, prevout, leaf)), b"", leaf.script, control(checksigadd, leaf)])

        def sign_p2mr_schnorr(tx, prevout):
            leaf = pq_tree.leaves["schnorr"]
            set_witness(tx, [sign_schnorr(secret, tapscript_sighash(tx, prevout, leaf)), leaf.script, p2mr_control_block(leaf)])

        def sign_p2mr_slhdsa(tx, prevout):
            leaf = pq_tree.leaves["slhdsa"]
            sig = slhdsa.sign(tapscript_sighash(tx, prevout, leaf, SLHDSA_KEY_VERSION), slh_secret)
            set_witness(tx, [sig, leaf.script, p2mr_control_block(leaf)])

        def witness_script(script, *stack):
            return lambda tx, prevout: set_witness(tx, [*stack, script])

        def sign_empty_checksigadd(tx, prevout):
            leaf = empty_checksigadd.leaves["leaf"]
            set_witness(tx, [b"", leaf.script, control(empty_checksigadd, leaf)])

        refused = {
            "P2PK": (p2pk, sign_p2pk),
            "P2PKH": (p2pkh, sign_p2pkh),
            "P2SH 2-of-3 multisig": (script_to_p2sh_script(multisig_2_of_3), sign_p2sh_multisig),
            "P2WPKH": (key_to_p2wpkh_script(pubkey), sign_p2wpkh),
            "P2WSH 1-of-2 OP_CHECKMULTISIG with one signature": (script_to_p2wsh_script(multisig_1_of_2), sign_p2wsh_multisig),
            "P2TR key path": (key_path.scriptPubKey, sign_key_path),
            "P2TR script path OP_CHECKSIG": (checksig.scriptPubKey, sign_checksig),
            "P2TR script path 1-of-2 OP_CHECKSIGADD with one signature": (checksigadd.scriptPubKey, sign_checksigadd),
            "P2MR Schnorr leaf": (pq_tree.scriptPubKey, sign_p2mr_schnorr),
        }
        kept = {
            "P2WSH hash lock": (script_to_p2wsh_script(hash_lock), witness_script(hash_lock, preimage)),
            "P2WSH <empty> <key> OP_CHECKSIG OP_NOT": (script_to_p2wsh_script(checksig_not), witness_script(checksig_not, b"")),
            "P2WSH 0-of-1 OP_CHECKMULTISIG": (script_to_p2wsh_script(multisig_0_of_1), witness_script(multisig_0_of_1, b"")),
            "P2WSH timelock branch beside an untaken OP_CHECKSIG branch": (script_to_p2wsh_script(timelock), witness_script(timelock, b"")),
            "P2TR script path <empty> <key> OP_CHECKSIGADD": (empty_checksigadd.scriptPubKey, sign_empty_checksigadd),
            "P2MR SLH-DSA leaf": (pq_tree.scriptPubKey, sign_p2mr_slhdsa),
        }
        return refused, kept

    def test_phase_b(self):
        self.log.info("Phase B: ECDSA and Schnorr signatures are refused, on a new chain that reaches it")
        self.chain_nodes = self.nodes[2:5]
        self.coinbases = {}
        node, node_off, node_pq_off = self.chain_nodes
        p2mr_descriptor = descsum_create(f"raw({self.tree.scriptPubKey.hex()})")
        refused, kept = self.phase_b_spends()
        all_spends = {**refused, **kept}

        self.log.info("Create the coins of each spend: those that are not P2MR before Phase A, the P2MR ones in Phase A")
        pq = ["P2MR Schnorr leaf", "P2MR SLH-DSA leaf"]
        not_pq = [name for name in all_spends if name not in pq]
        coins = {}

        def fund(height, names):
            """A transaction that spends a coinbase output into a coin of 1 BTC for each spend."""
            funding = self.spend_coinbase_to(height, [CTxOut(COIN, all_spends[name][0]) for name in names] + [self.tree.scriptPubKey])
            coins.update({name: (COutPoint(funding.txid_int, n), funding.vout[n]) for n, name in enumerate(names)})
            return funding

        while node.getblockcount() < COINBASE_MATURITY:
            self.accept(self.build_block(node))
        self.accept(self.build_block(node, [fund(1, not_pq)]))
        while node.getblockcount() < PHASE_A - 2:
            self.accept(self.build_block(node))
        # A P2WPKH coin for the spend in the last block before Phase B.
        last_coin = self.spend_coinbase_to(5, [CTxOut(COIN, key_to_p2wpkh_script(self.pubkey)), self.tree.scriptPubKey])
        self.accept(self.build_block(node, [last_coin]))
        self.accept(self.build_block(node, [fund(2, pq)]))
        assert_equal(node.getblockcount(), PHASE_A)
        while node.getblockcount() < PHASE_B - 2:
            self.accept(self.build_block(node))
        txs = {name: self.spend_coin(coins[name], sign, sequence=1 if "timelock" in name else 0) for name, (_, sign) in all_spends.items()}
        hexes = {name: tx.serialize().hex() for name, tx in txs.items()}

        self.log.info("When the next block is the last one before Phase B, the mempool accepts a P2WPKH spend and a P2MR SLH-DSA spend")
        p2wpkh, slhdsa_spend = txs["P2WPKH"], txs["P2MR SLH-DSA leaf"]
        for tx in (p2wpkh, slhdsa_spend):
            node.sendrawtransaction(tx.serialize().hex())
        assert_equal(set(node.getrawmempool()), {p2wpkh.txid_hex, slhdsa_spend.txid_hex})

        self.log.info("A block that makes the next block the first one of Phase B empties the mempool, with the reason reorg")
        self.log.info("- the last block before Phase B holds a spend with an ECDSA signature")
        last_spend = self.spend_p2wpkh(node, last_coin)
        self.last_spend_txid = node.decoderawtransaction(last_spend)["txid"]
        with node.assert_debug_log(self.removed_for_reorg(node, [p2wpkh.txid_hex, slhdsa_spend.txid_hex])):
            block_hash = self.generateblock(node, p2mr_descriptor, [last_spend], sync_fun=self.no_op)["hash"]
        self.submit_to_both(block_hash)
        assert_equal(node.getblockcount(), PHASE_B - 1)
        assert_equal(node.getblock(block_hash)["tx"][1:], [self.last_spend_txid])
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getblocktemplate({"rules": ["segwit", "pqsunset"]})["transactions"], [])
        assert "PQ_SUNSET" not in node.getdeploymentinfo()["script_flags"]

        self.log.info("In Phase B, every spend with an ECDSA or Schnorr signature is refused by the mempool and in a block")
        for name in refused:
            self.log.info(f"- {name}")
            result = node.testmempoolaccept([hexes[name]])[0]
            assert_equal(result["allowed"], False)
            assert_equal(result["reject-reason"], MEMPOOL_SUNSET_REASON)
            assert_raises_rpc_error(-26, MEMPOOL_SUNSET_REASON, node.sendrawtransaction, hexes[name])
            # A node without pqsunset accepts it (nodes 3 and 4 accept the block too, in reject).
            assert_equal(node_off.testmempoolaccept([hexes[name]])[0]["allowed"], True)
            self.reject(self.build_block(node, [txs[name]]), BLOCK_SUNSET_REASON)
        assert_equal(node.getrawmempool(), [])

        self.log.info("In Phase B, spends without such a signature are accepted and mined in the first block of Phase B")
        for name in kept:
            self.log.info(f"- {name}")
            node.sendrawtransaction(hexes[name])
        assert_equal(set(node.getrawmempool()), {txs[name].txid_hex for name in kept})
        block_hash = self.generatetodescriptor(node, 1, p2mr_descriptor, sync_fun=self.no_op)[0]
        self.submit_to_both(block_hash)
        assert_equal(node.getblockcount(), PHASE_B)
        assert_equal(set(node.getblock(block_hash)["tx"][1:]), {txs[name].txid_hex for name in kept})
        self.log.info("- the script flags of the block include PQ_SUNSET, except on the nodes on which no sunset rule applies")
        assert "PQ_SUNSET" in node.getdeploymentinfo()["script_flags"]
        for n in (node_off, node_pq_off):
            assert "PQ_SUNSET" not in n.getdeploymentinfo()["script_flags"]

        self.log.info("After a reorg below Phase B, a block is judged by the rules of its own height")
        # A spend without a signature, in the mempool at the tip of Phase B.
        in_mempool = self.spend_coinbase_to(3, [self.tree.scriptPubKey])
        node.sendrawtransaction(in_mempool.serialize().hex())
        for n in self.chain_nodes:
            n.invalidateblock(n.getblockhash(PHASE_B - 2))
            assert_equal(n.getblockcount(), PHASE_B - 3)
        fork = node.getbestblockhash()
        self.log.info("- the spends of the disconnected blocks return to the mempool, which keeps what it had")
        assert_equal(set(node.getrawmempool()), {txs[name].txid_hex for name in kept} | {in_mempool.txid_hex, self.last_spend_txid})
        self.log.info("- the P2WPKH spend is mined two blocks before Phase B")
        returning = self.spend_coinbase_to(4, [self.tree.scriptPubKey])
        self.accept(self.build_block(node, [p2wpkh, returning]))
        assert_equal(node.getblockcount(), PHASE_B - 2)
        self.log.info("- and the mempool accepts a P2PKH spend for the next block")
        node.sendrawtransaction(hexes["P2PKH"])
        assert_equal(set(node.getrawmempool()), {txs[name].txid_hex for name in kept} | {in_mempool.txid_hex, txs["P2PKH"].txid_hex, self.last_spend_txid})

        self.log.info("After a reorg into Phase B, the mempool is emptied and only valid transactions of disconnected blocks return")
        first = self.build_block(node, parent=fork, coinbase_script=CScript([OP_RETURN, b"competing"]))
        for n in self.chain_nodes:
            assert_equal(n.submitblock(first.serialize().hex()), "inconclusive")
        # A competing chain one block longer: the block after its tip is the first one of Phase B.
        second = self.build_block(node, parent=first.hash_hex)
        for n in self.chain_nodes:
            assert_equal(n.submitblock(second.serialize().hex()), None)
            assert_equal(n.getbestblockhash(), second.hash_hex)
        assert_equal(node.getblockcount(), PHASE_B - 1)
        # The spend without a signature returns; the P2WPKH spend does not; the mempool's own
        # transactions, the P2PKH spend and the spends without a signature alike, are gone.
        assert_equal(node.getrawmempool(), [returning.txid_hex])
        self.log.info("- a node without pqsunset takes the P2WPKH spend back")
        assert p2wpkh.txid_hex in node_off.getrawmempool()
        self.log.info("- the first block of Phase B is mined with the returned transaction")
        block_hash = self.generatetodescriptor(node, 1, p2mr_descriptor, sync_fun=self.no_op)[0]
        self.submit_to_both(block_hash)
        assert_equal(node.getblock(block_hash)["tx"][1:], [returning.txid_hex])

if __name__ == '__main__':
    PQSunsetTest(__file__).main()
