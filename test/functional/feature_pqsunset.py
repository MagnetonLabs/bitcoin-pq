#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the sunset rules of BIP 361 (doc/pq/spec.md, Part 4).

Node 0 has the pqsunset deployment active from the genesis block. Node 1 has the post-quantum
deployment ("pq", always active on regtest) but not pqsunset: each block that node 0 rejects is
accepted by node 1, which shows that the rule is a soft fork. The nodes are not connected; the
test builds blocks by hand, or mines them on node 0, and submits each to both.
"""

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
    OP_3,
    OP_RETURN,
    OP_TRUE,
    hash160,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework.script_util import (
    PAY_TO_ANCHOR,
    key_to_p2wpkh_script,
    keyhash_to_p2pkh_script,
    output_key_to_p2tr_script,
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
AMOUNT = 10 * COIN
FEE = 10_000


class PQSunsetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # The coins of the test are P2MR outputs spent through an OP_TRUE leaf, which the mempool
        # accepts only with -acceptnonstdtxn. The sunset rules apply with it as without it.
        self.extra_args = [
            [PQSUNSET_ON, f"-pqsunsetphasea={PHASE_A}", f"-pqsunsetphaseb={PHASE_B_DELAY}", "-acceptnonstdtxn=1"],
            ["-acceptnonstdtxn=1"],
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

        self.test_deployment()
        self.test_phase_a()
        self.test_reorg()
        self.test_mempool_and_mining()
        self.test_template_while_signalled()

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
        """Both nodes accept the block and make it their tip."""
        for node in self.nodes:
            assert_equal(node.submitblock(block.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
        self.coinbases[self.nodes[0].getblockcount()] = block.vtx[0]

    def reject(self, block):
        """Node 0 rejects the block. Node 1 accepts it, then leaves it so both have the same tip."""
        node, node_off = self.nodes
        tip = node.getbestblockhash()
        assert_equal(node.submitblock(block.serialize().hex()), REJECT_REASON)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node_off.getbestblockhash(), tip)
        assert_equal(node_off.submitblock(block.serialize().hex()), None)
        assert_equal(node_off.getbestblockhash(), block.hash_hex)
        node_off.invalidateblock(block.hash_hex)
        assert_equal(node_off.getbestblockhash(), tip)

    def test_deployment(self):
        self.log.info("A node started with -vbparams=pqsunset lists the deployment as it lists pq")
        node, node_off = self.nodes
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
        for n in self.nodes:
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
        """Give a block that node 0 mined to node 1, so that both have the same tip."""
        assert_equal(self.nodes[1].submitblock(self.nodes[0].getblock(block_hash, 0)), None)
        assert_equal(self.nodes[1].getbestblockhash(), block_hash)

    def test_mempool_and_mining(self):
        node, node_off = self.nodes
        p2wpkh = key_to_p2wpkh_script(self.pubkey)
        p2mr_descriptor = descsum_create(f"raw({self.tree.scriptPubKey.hex()})")
        for n in self.nodes:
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

        self.log.info("A block that makes the next block Phase A removes it and its descendants from the mempool")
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
        for n in self.nodes:
            n.invalidateblock(n.getblockhash(PHASE_A - 1))
            assert_equal(n.getblockcount(), PHASE_A - 2)
        fork = node.getbestblockhash()
        # The last block before Phase A may hold the transaction with the P2WPKH output.
        self.accept(self.build_block(node, [legacy_tx, child_hex]))
        assert_equal(node.getblockcount(), PHASE_A - 1)
        # A competing chain one block longer: its tip is the first block of Phase A.
        first = self.build_block(node, parent=fork, coinbase_script=CScript([OP_RETURN, b"competing"]))
        for n in self.nodes:
            assert_equal(n.submitblock(first.serialize().hex()), "inconclusive")
        second = self.build_block(node, parent=first.hash_hex)
        for n in self.nodes:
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


if __name__ == '__main__':
    PQSunsetTest(__file__).main()
