#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test OP_CHECKSLHDSA, the SLH-DSA signature check in Pay-to-Merkle-Root leaves.

Node 0 enforces the post-quantum deployment ("pq"), which is always active on
regtest. Node 1 has the deployment turned off. The nodes are not connected.

The signatures are made by the Python implementation of SLH-DSA-SHA2-128s in the
test framework, which shares no code with the one the node verifies with.
"""

from test_framework import slhdsa
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import (
    compute_xonly_pubkey,
    sign_schnorr,
)
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ser_string_vector,
)
from test_framework.psbt import (
    PSBT,
    PSBT_IN_FINAL_SCRIPTWITNESS,
    PSBT_IN_WITNESS_UTXO,
)
from test_framework.script import (
    CScript,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_CHECKSLHDSA,
    OP_DROP,
    OP_DUP,
    OP_SHA256,
    OP_TRUE,
    OP_VERIFY,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_DEFAULT,
    SLHDSA_KEY_VERSION,
    TaprootSignatureHash,
    p2mr_construct,
    p2mr_control_block,
    taproot_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

PQ_OFF = "-vbparams=pq:-2:9223372036854775807"
AMOUNT = 100_000
# A spend with one signature has about 2,100 virtual bytes.
FEE = 10_000
SIGNATURE_SIZE = 7856
# The smallest number of checks, in the leaf "many" below, that the witness does not pay for.
MANY_CHECKS = 16

MEMPOOL_SCRIPT_ERROR = "mempool-script-verify-flag-failed"
BLOCK_SCRIPT_ERROR = "block-script-verify-flag-failed"

ERR_SIG = "Invalid SLH-DSA signature"
ERR_SIG_SIZE = "Invalid SLH-DSA signature size"
ERR_SIG_HASHTYPE = "Invalid SLH-DSA signature hash type"
ERR_SCHNORR_SIG = "Invalid Schnorr signature"
ERR_CHECKSIGVERIFY = "Script failed an OP_CHECKSIGVERIFY operation"
ERR_PUSH_SIZE = "Push value size limit exceeded"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_VALIDATION_WEIGHT = "Too much signature validation relative to witness weight"
ERR_PUBKEYTYPE = "Public key version reserved for soft-fork upgrades"
ERR_OP_SUCCESS = "OP_SUCCESSx reserved for soft-fork upgrades"


def flip_bit(data, pos):
    return data[:pos] + bytes([data[pos] ^ 1]) + data[pos + 1:]


class PQSignatureTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.extra_args = [
            ["-acceptnonstdtxn=0"],
            ["-acceptnonstdtxn=0", PQ_OFF],
        ]

    def setup_network(self):
        # The nodes disagree on the validity of blocks, so they stay unconnected.
        self.setup_nodes()

    def fund(self, wallet, node, script_pubkey):
        """Create an output. Returns the outpoint and the output."""
        res = wallet.send_to(from_node=node, scriptPubKey=script_pubkey, amount=AMOUNT)
        return COutPoint(int(res["txid"], 16), res["sent_vout"]), res["tx"].vout[res["sent_vout"]]

    def spend(self, wallet, utxo, witness=None):
        """Create a transaction that spends a single output to the wallet."""
        outpoint, prevout = utxo
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint)]
        tx.vout = [CTxOut(prevout.nValue - FEE, wallet.get_output_script())]
        if witness is not None:
            self.set_witness(tx, witness)
        return tx

    def set_witness(self, tx, witness):
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = witness

    def sighash(self, tx, utxo, leaf, hash_type, key_version):
        return TaprootSignatureHash(tx, [utxo[1]], hash_type, 0, scriptpath=True, leaf_script=leaf.script, leaf_ver=leaf.version, codeseparator_pos=0xffffffff, key_version=key_version)

    def sign_slhdsa(self, tx, utxo, leaf, secret_key, *, hash_type=SIGHASH_DEFAULT, key_version=SLHDSA_KEY_VERSION):
        """Sign the only input of tx for OP_CHECKSLHDSA in the given leaf."""
        sig = slhdsa.sign(self.sighash(tx, utxo, leaf, hash_type, key_version), secret_key)
        assert_equal(len(sig), SIGNATURE_SIZE)
        return sig if hash_type == SIGHASH_DEFAULT else sig + bytes([hash_type])

    def sign_schnorr(self, tx, utxo, leaf, key):
        """Sign the only input of tx for OP_CHECKSIG in the given leaf."""
        return sign_schnorr(key, self.sighash(tx, utxo, leaf, SIGHASH_DEFAULT, 0))

    def submit_block(self, node, txs):
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), ntime=node.getblockheader(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return block, node.submitblock(block.serialize().hex())

    def check_block_accepted(self, node, tx):
        block, res = self.submit_block(node, [tx])
        assert_equal(res, None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        assert_equal(node.gettxout(tx.txid_hex, 0)["confirmations"], 1)

    def check_block_rejected(self, node, tx, error):
        tip = node.getbestblockhash()
        _, res = self.submit_block(node, [tx])
        assert_equal(res, f"{BLOCK_SCRIPT_ERROR} ({error})")
        assert_equal(node.getbestblockhash(), tip)

    def check_mempool_rejected(self, node, tx, reason):
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], reason)
        assert_raises_rpc_error(-26, reason, node.sendrawtransaction, tx.serialize().hex())

    def check_invalid(self, node, tx, error, *, mempool_reason=None):
        """Check that tx is rejected by the mempool and makes a block invalid."""
        self.check_mempool_rejected(node, tx, mempool_reason or f"{MEMPOOL_SCRIPT_ERROR} ({error})")
        self.check_block_rejected(node, tx, error)

    def check_nonstandard(self, node, tx, mempool_reason):
        """Check that tx is rejected by the mempool but valid in a block."""
        self.check_mempool_rejected(node, tx, mempool_reason)
        self.check_block_accepted(node, tx)

    def check_standard(self, node, wallet, tx):
        """Check that tx is accepted by the mempool and mined."""
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], True)
        txid = node.sendrawtransaction(tx.serialize().hex())
        assert_equal(txid, tx.txid_hex)
        assert txid in node.getrawmempool()
        blockhash = self.generate(wallet, 1, sync_fun=self.no_op)[0]
        assert_equal(node.gettxout(txid, 0)["confirmations"], 1)
        assert_equal(node.getrawtransaction(txid, True, blockhash)["confirmations"], 1)
        assert_equal(node.gettxout(tx.vin[0].prevout.hash.to_bytes(32, "big").hex(), tx.vin[0].prevout.n), None)
        return res

    def test_signature(self, node, wallet, tree):
        self.log.info("A P2MR output locked to an SLH-DSA key is spent with a signature for that key")
        leaf = tree.leaves["slhdsa"]
        control = p2mr_control_block(leaf)
        utxo = self.fund(wallet, node, tree.scriptPubKey)
        self.generate(wallet, 1, sync_fun=self.no_op)
        assert_equal(node.decodescript(leaf.script.hex())["asm"], f"{self.public_key.hex()} OP_SUBSTR")

        tx = self.spend(wallet, utxo)
        sig = self.sign_slhdsa(tx, utxo, leaf, self.secret_key)
        assert slhdsa.verify(self.sighash(tx, utxo, leaf, SIGHASH_DEFAULT, SLHDSA_KEY_VERSION), sig, self.public_key)

        self.log.info("- a signature with one bit changed is invalid, in each of its three parts")
        for pos in [0, 16, SIGNATURE_SIZE - 1]:
            self.set_witness(tx, [flip_bit(sig, pos), leaf.script, control])
            self.check_invalid(node, tx, ERR_SIG)

        self.log.info("- so is a signature by another key, and one for the message of a BIP 342 signature")
        self.set_witness(tx, [self.sign_slhdsa(tx, utxo, leaf, self.other_secret_key), leaf.script, control])
        self.check_invalid(node, tx, ERR_SIG)
        self.set_witness(tx, [self.sign_slhdsa(tx, utxo, leaf, self.secret_key, key_version=0), leaf.script, control])
        self.check_invalid(node, tx, ERR_SIG)

        self.log.info("- so are signatures of other sizes and with an invalid hash type")
        self.set_witness(tx, [sig[:64], leaf.script, control])
        self.check_invalid(node, tx, ERR_SIG_SIZE)
        self.set_witness(tx, [sig[:-1], leaf.script, control])
        self.check_invalid(node, tx, ERR_PUSH_SIZE, mempool_reason="bad-witness-nonstandard")
        self.set_witness(tx, [sig + b"\x00\x00", leaf.script, control])
        self.check_invalid(node, tx, ERR_PUSH_SIZE, mempool_reason="bad-witness-nonstandard")
        self.set_witness(tx, [sig + bytes([SIGHASH_DEFAULT]), leaf.script, control])
        self.check_invalid(node, tx, ERR_SIG_HASHTYPE)
        self.set_witness(tx, [sig + bytes([0x04]), leaf.script, control])
        self.check_invalid(node, tx, ERR_SIG_HASHTYPE)

        self.log.info("- so is an empty signature, and a signature for another hash type")
        self.set_witness(tx, [b"", leaf.script, control])
        self.check_invalid(node, tx, ERR_EVAL_FALSE)
        self.set_witness(tx, [sig + bytes([SIGHASH_ALL]), leaf.script, control])
        self.check_invalid(node, tx, ERR_SIG)

        self.log.info("- the signature is accepted by the mempool and mined")
        self.set_witness(tx, [sig, leaf.script, control])
        res = self.check_standard(node, wallet, tx)
        # The signature is in the witness, so its bytes count once and all others four times. The
        # weight the node reports is compared with one counted here from the parts of the witness:
        # marker and flag, the number of elements, and each element with its length.
        base_size = len(tx.serialize_without_witness())
        witness_size = 2 + 1 + (3 + SIGNATURE_SIZE) + (1 + len(leaf.script)) + (1 + len(control))
        assert_equal(node.decoderawtransaction(tx.serialize().hex())["weight"], 4 * base_size + witness_size)
        assert_equal(res["vsize"], (4 * base_size + witness_size + 3) // 4)
        assert 2_000 < res["vsize"] < 2_100, res["vsize"]

        self.log.info("- a signature with a hash type is accepted too")
        utxo = self.fund(wallet, node, tree.scriptPubKey)
        self.generate(wallet, 1, sync_fun=self.no_op)
        tx = self.spend(wallet, utxo)
        sig = self.sign_slhdsa(tx, utxo, leaf, self.secret_key, hash_type=SIGHASH_ALL | SIGHASH_ANYONECANPAY)
        assert_equal(len(sig), SIGNATURE_SIZE + 1)
        self.set_witness(tx, [sig, leaf.script, control])
        self.check_standard(node, wallet, tx)

    def test_psbt(self, node, wallet, tree):
        self.log.info("A finished PSBT input with an SLH-DSA signature is complete only if the signature is valid")
        leaf = tree.leaves["slhdsa"]
        utxo = self.fund(wallet, node, tree.scriptPubKey)
        self.generate(wallet, 1, sync_fun=self.no_op)
        tx = self.spend(wallet, utxo)
        sig = self.sign_slhdsa(tx, utxo, leaf, self.secret_key)
        prevtxs = [{"txid": f"{utxo[0].hash:064x}", "vout": utxo[0].n, "scriptPubKey": utxo[1].scriptPubKey.hex(), "amount": utxo[1].nValue / COIN}]
        for signature, valid in ((sig, True), (flip_bit(sig, 5000), False)):
            self.set_witness(tx, [signature, leaf.script, p2mr_control_block(leaf)])
            assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"], valid)
            psbt = PSBT.from_base64(node.converttopsbt(tx.serialize_without_witness().hex()))
            psbt.i[0].map[PSBT_IN_WITNESS_UTXO] = utxo[1].serialize()
            psbt.i[0].map[PSBT_IN_FINAL_SCRIPTWITNESS] = ser_string_vector(tx.wit.vtxinwit[0].scriptWitness.stack)
            assert_equal(node.finalizepsbt(psbt.to_base64())["complete"], valid)
            assert_equal(node.analyzepsbt(psbt.to_base64())["inputs"][0]["is_final"], valid)
            assert_equal(node.descriptorprocesspsbt(psbt.to_base64(), [])["complete"], valid)
            assert_equal(node.signrawtransactionwithkey(tx.serialize().hex(), [], prevtxs)["complete"], valid)

    def test_hybrid(self, node, wallet, tree):
        self.log.info("A leaf can require a Schnorr signature and an SLH-DSA signature")
        leaf = tree.leaves["hybrid"]
        control = p2mr_control_block(leaf)
        utxo = self.fund(wallet, node, tree.scriptPubKey)
        self.generate(wallet, 1, sync_fun=self.no_op)

        tx = self.spend(wallet, utxo)
        schnorr_sig = self.sign_schnorr(tx, utxo, leaf, self.schnorr_key)
        slhdsa_sig = self.sign_slhdsa(tx, utxo, leaf, self.secret_key)

        self.log.info("- either signature alone is not enough")
        self.set_witness(tx, [slhdsa_sig, b"", leaf.script, control])
        self.check_invalid(node, tx, ERR_CHECKSIGVERIFY)
        self.set_witness(tx, [b"", schnorr_sig, leaf.script, control])
        self.check_invalid(node, tx, ERR_EVAL_FALSE)
        self.set_witness(tx, [slhdsa_sig, flip_bit(schnorr_sig, 0), leaf.script, control])
        self.check_invalid(node, tx, ERR_SCHNORR_SIG)
        self.set_witness(tx, [flip_bit(slhdsa_sig, 5000), schnorr_sig, leaf.script, control])
        self.check_invalid(node, tx, ERR_SIG)

        self.log.info("- both together are")
        self.set_witness(tx, [slhdsa_sig, schnorr_sig, leaf.script, control])
        self.check_standard(node, wallet, tx)

    def test_limits(self, node, wallet, tree):
        self.log.info("Stack elements above 520 bytes are limited to signatures for OP_CHECKSLHDSA")
        utxos = [self.fund(wallet, node, tree.scriptPubKey) for _ in range(7)]
        self.generate(wallet, 1, sync_fun=self.no_op)
        large = bytes([1]) * SIGNATURE_SIZE

        self.log.info("- a leaf without the opcode keeps the limit of 520 bytes")
        leaf = tree.leaves["drop"]
        tx = self.spend(wallet, utxos[0], [large, leaf.script, p2mr_control_block(leaf)])
        self.check_invalid(node, tx, ERR_PUSH_SIZE)

        self.log.info("- a signature cannot be copied or hashed")
        for utxo, name in [(utxos[1], "dup"), (utxos[2], "hash")]:
            leaf = tree.leaves[name]
            tx = self.spend(wallet, utxo, [large, leaf.script, p2mr_control_block(leaf)])
            self.check_invalid(node, tx, ERR_PUSH_SIZE)

        self.log.info("- a script with more checks than its witness pays for is invalid")
        leaf = tree.leaves["many"]
        # Each check costs 50 units, and adds 38 bytes to the witness: 36 of script and 2 for its signature.
        witness = [b"\x01"] * MANY_CHECKS + [leaf.script, p2mr_control_block(leaf)]
        tx = self.spend(wallet, utxos[3], witness)
        assert 50 * MANY_CHECKS > len(tx.wit.vtxinwit[0].serialize()) + 50
        self.check_block_rejected(node, tx, ERR_VALIDATION_WEIGHT)
        self.log.info("- with one check less it is valid")
        leaf = tree.leaves["many_ok"]
        witness = [b"\x01"] * (MANY_CHECKS - 1) + [leaf.script, p2mr_control_block(leaf)]
        tx = self.spend(wallet, utxos[6], witness)
        assert 50 * (MANY_CHECKS - 1) <= len(tx.wit.vtxinwit[0].serialize()) + 50
        self.check_block_accepted(node, tx)

        self.log.info("- a public key of an undefined size accepts any signature, and is not relayed")
        leaf = tree.leaves["unknown_key"]
        tx = self.spend(wallet, utxos[4], [b"\x01", leaf.script, p2mr_control_block(leaf)])
        self.check_nonstandard(node, tx, f"{MEMPOOL_SCRIPT_ERROR} ({ERR_PUBKEYTYPE})")

        self.log.info("- a stack element that is not a signature keeps the limit of 80 bytes for relay")
        leaf = tree.leaves["drop_checked"]
        tx = self.spend(wallet, utxos[5], [bytes([1]) * 81, leaf.script, p2mr_control_block(leaf)])
        tx.vout[0].nValue -= 1  # a different transaction than the next
        sig = self.sign_slhdsa(tx, utxos[5], leaf, self.secret_key)
        self.set_witness(tx, [sig, bytes([1]) * 81, leaf.script, p2mr_control_block(leaf)])
        self.check_nonstandard(node, tx, "bad-witness-nonstandard")

    def test_taproot_unchanged(self, node, wallet):
        self.log.info("In a Taproot leaf the opcode is still OP_SUCCESS127")
        info = taproot_construct(compute_xonly_pubkey(self.schnorr_key)[0], [("leaf", CScript([self.public_key, OP_CHECKSLHDSA]))])
        leaf = info.leaves["leaf"]
        utxo = self.fund(wallet, node, info.scriptPubKey)
        self.generate(wallet, 1, sync_fun=self.no_op)
        control = bytes([leaf.version + info.negflag]) + info.internal_pubkey + leaf.merklebranch
        tx = self.spend(wallet, utxo, [b"\x01", leaf.script, control])
        self.check_mempool_rejected(node, tx, f"{MEMPOOL_SCRIPT_ERROR} ({ERR_OP_SUCCESS})")
        # It makes any spend valid, whatever is on the stack.
        tx = self.spend(wallet, utxo, [bytes([1]) * (SIGNATURE_SIZE + 5), leaf.script, control])
        self.check_nonstandard(node, tx, "bad-witness-nonstandard")

    def test_pq_off(self, node, wallet, tree):
        self.log.info("With the deployment off, the same output is an undefined witness program")
        leaf = tree.leaves["slhdsa"]
        utxo = self.fund(wallet, node, tree.scriptPubKey)
        self.generate(wallet, 1, sync_fun=self.no_op)
        assert "pq" not in node.getdeploymentinfo()["deployments"]
        assert "SLHDSA" not in node.getdeploymentinfo()["script_flags"]
        tx = self.spend(wallet, utxo, [bytes([1]) * SIGNATURE_SIZE, leaf.script, p2mr_control_block(leaf)])
        self.check_nonstandard(node, tx, "bad-txns-nonstandard-inputs")

    def run_test(self):
        wallets = [MiniWallet(node) for node in self.nodes]

        self.secret_key, self.public_key = slhdsa.keygen_internal(bytes([1]) * 16, bytes([2]) * 16, bytes([3]) * 16)
        self.other_secret_key, _ = slhdsa.keygen_internal(bytes([4]) * 16, bytes([5]) * 16, bytes([6]) * 16)
        self.schnorr_key = (1).to_bytes(32, "big")
        schnorr_pubkey = compute_xonly_pubkey(self.schnorr_key)[0]
        unknown_key = bytes([2]) * 33

        many = [unknown_key, OP_CHECKSLHDSA, OP_VERIFY] * MANY_CHECKS
        tree = p2mr_construct([
            [
                ("slhdsa", CScript([self.public_key, OP_CHECKSLHDSA])),
                ("hybrid", CScript([schnorr_pubkey, OP_CHECKSIGVERIFY, self.public_key, OP_CHECKSLHDSA])),
            ],
            [
                [
                    ("drop", CScript([OP_DROP, OP_TRUE])),
                    ("drop_checked", CScript([OP_DROP, self.public_key, OP_CHECKSLHDSA])),
                ],
                [
                    [
                        ("dup", CScript([OP_DUP, self.public_key, OP_CHECKSLHDSA, OP_VERIFY, self.public_key, OP_CHECKSLHDSA])),
                        ("hash", CScript([OP_SHA256, OP_DROP, schnorr_pubkey, OP_CHECKSIG, OP_DROP, self.public_key, OP_CHECKSLHDSA])),
                    ],
                    [
                        ("many", CScript(many + [OP_TRUE])),
                        [
                            ("many_ok", CScript(many[3:] + [OP_TRUE])),
                            ("unknown_key", CScript([unknown_key, OP_CHECKSLHDSA])),
                        ],
                    ],
                ],
            ],
        ])
        assert_equal(self.nodes[0].getdeploymentinfo()["deployments"]["pq"]["active"], True)
        assert "SLHDSA" in self.nodes[0].getdeploymentinfo()["script_flags"]

        self.test_signature(self.nodes[0], wallets[0], tree)
        self.test_psbt(self.nodes[0], wallets[0], tree)
        self.test_hybrid(self.nodes[0], wallets[0], tree)
        self.test_limits(self.nodes[0], wallets[0], tree)
        self.test_taproot_unchanged(self.nodes[0], wallets[0])
        self.test_pq_off(self.nodes[1], wallets[1], tree)


if __name__ == '__main__':
    PQSignatureTest(__file__).main()
