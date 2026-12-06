// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <outputtype.h>
#include <pqkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <memory>
#include <set>
#include <string>
#include <vector>

// The keys, scripts and addresses in this file were computed with test/functional/test_framework
// (extendedkey.py, mldsa.py and p2mr_construct in script.py).
namespace {
//! Master key of BIP 32 test vector 1 (seed 000102030405060708090a0b0c0d0e0f), fingerprint 3442193e.
const std::string XPRV{"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"};
const std::string XPUB{"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"};
//! m/360h/0h/0h, the node above the keys of the pk() leaves.
const std::string ACCOUNT_XPRV{"xprv9yVHuDUH3kuy54UMsBLzePydpRKkcUf7xvwWSoisxEBUmF59Ag6Zb1cMztDYtdwgsrZYoszgjuHMi7iDciEtXVVsuH6zFNudPCSQdxTXTVv"};
const std::string ACCOUNT_XPUB{"xpub6CUeJj1At8UGHYYpyCt11XvNNTAF1wNyL9s7FC8VWZiTe3QHiDQp8ovqr99XLoFyBDeswWE7dRtD5zYkoDmM4464fT98bZCdfTbN2bU7Jar"};
const std::string ACCOUNT_ORIGIN{"[3442193e/360h/0h/0h]"};
//! m/360h/0h/2h, and m/360h/0h/2h/0h: the node that the ML-DSA keys are made from hardened children of.
const std::string MID_XPRV{"xprv9yVHuDUH3kuy9AceprVd4fL3ZQzigMd3izZJ7YxebBsxRwnLsFKbEbEQ5bECRGvMEPaUiXotyq6FQFaLAKLfVtnBqhUpZbjgtYAABGXKpuR"};
const std::string NODE_XPRV{"xprvA1QNXfRTVXcnTdeZZyj2opQKdawxATUBQgzJgsfWoTPg3z71YqQMzJYiGLKAkJpr1wcaugvoVR6hwaP5oPLEEruCGFJqw9cefavJUGvXw7s"};
//! The same node as the descriptor prints it: depth 4, child 0h, parent fingerprint 00000000.
const std::string NODE_XPRV_PRINTED{"xprv9zYYzzUWBwGGdqrmGyzeS4TjPQQYZV1rJp2dXGikjwoRtRT7TSCTvk3aQNqe4iPCEf8Rgkw4Jad4PgXfiUnBi1EgkTTBXNJhBdvCwVF9Amv"};
const std::string NODE_PUBKEY{"03f30a9cb38fe79d9363a2ce9235b2022d31dd53597f8c1b81ded63b6158c7443e"};
const std::string NODE_KEYID{"807fba0686bd8b423609c4c12f64b48506c45ed5"};
const std::string NODE_CHAINCODE{"2ac51c055477f53a500fdfc39b3ce9bfe72e95a885c6073b4b373f75210cd63c"};
const std::string NODE_ORIGIN{"[3442193e/360h/0h/2h/0h]"};
const std::string MLDSA_PUBLIC{"mldsa(" + NODE_ORIGIN + NODE_KEYID + ":" + NODE_CHAINCODE + "/*h)"};

struct Derived {
    std::string digest;  //!< SHA-256 of the ML-DSA-44 public key of m/360h/0h/2h/0h/ih
    std::string script;  //!< scriptPubKey of the tree {pk(m/360h/0h/0h/0/i), mldsa(...)}
    std::string address;
};
const std::vector<Derived> DERIVED{
    {"1860fa219431656160d3c8fee09bbc528a16103de7042f34b43ce953e91e299a", "522041a16a3e7fa5a3a41f3323cceaf493220ba5a2d80291cfad5b18c6e9324e1d6e", "bc1zgxsk50nl5k36g8eny0xw4aynyg96tgkcq2gult2mrrrwjvjwr4hqtt4ucm"},
    {"9dfc8995e8bfc138eb8de2ddcc31b92cf8d325d0b07c1c25df4434304dd2c7c9", "5220207e4a0cbc3adb95dcdfe7792c3bfa97f51ea0033a1c592940fa4c83cf72ea55", "bc1zyply5r9u8tdethxluaujcwl6jl63agqr8gw9j22qlfxg8nmjaf2sfl79t9"},
    {"13234e2a283d465cfa4398c1c85d2764df9e3c9009abc9c06a475e462cb90f78", "52202f7f43b4f58574790974380156bbc111ad5314b011723f043faa86f1a386a749", "bc1z9al58d84s468jzt58qq4dw7pzxk4x99sz9er7ppl42r0rgux5ayspydaz7"},
};
const std::string PK_PRIVATE{"pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPRV + "/0/*)"};
const std::string PK_PUBLIC{"pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPUB + "/0/*)"};
const std::string RANGED_PRIVATE{"mr({" + PK_PRIVATE + ",mldsa(" + XPRV + "/360h/0h/2h/0h/*h)})"};
const std::string RANGED_PUBLIC{"mr({" + PK_PUBLIC + "," + MLDSA_PUBLIC + "})"};

//! A fixed x-only key, and the tree {pk(K), mldsa(the ML-DSA key of m/360h/0h/2h/0h/0h)}.
const std::string K{"a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"};
const std::string K2{"669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0"};
const std::string FIXED_SCRIPT{"5220ff9cb342d305f929cae324ef384bdb4ff0682707e683369b4400c7c1f4afa6f0"};
const std::string FIXED_ADDRESS{"bc1zl7wtxsknqhujnjhrynhnsj7mflcxsfc8u6pndx6yqrrura905mcquhpze5"};
//! A fixed SLH-DSA key, for trees with leaves of all three kinds.
const std::string H{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"};

//! Sizes in the witness: the signature with a hash type byte and its length (3 + 2421), the leaf
//! script with its length (3 + 1316) and the control block of a leaf at depth 1 (1 + 33).
constexpr int64_t MLDSA_SAT{3 + 2421};
constexpr int64_t MLDSA_SCRIPT{3 + 1316};
constexpr int64_t CONTROL{1 + 33};

std::string NoChecksum(const std::string& desc) { return desc.substr(0, desc.find('#')); }

CScript ScriptFromHex(const std::string& hex)
{
    const auto bytes{ParseHex(hex)};
    return CScript{bytes.begin(), bytes.end()};
}

std::unique_ptr<Descriptor> ParseOne(const std::string& desc, FlatSigningProvider& keys)
{
    std::string error;
    auto parsed{Parse(desc, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, desc + ": " + error);
    return std::move(parsed[0]);
}

void CheckUnparsable(const std::string& desc, const std::string& expected_error)
{
    FlatSigningProvider keys;
    std::string error;
    BOOST_CHECK_MESSAGE(Parse(desc, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true).empty(), desc + " was parsed");
    BOOST_CHECK_EQUAL(error, expected_error);
}

std::string ScriptOf(const Descriptor& desc, int pos, const SigningProvider& provider, FlatSigningProvider& out, DescriptorCache* cache = nullptr)
{
    std::vector<CScript> scripts;
    BOOST_REQUIRE(desc.Expand(pos, provider, scripts, out, cache));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    return HexStr(scripts[0]);
}

std::string Digest(const MLDSAPubKey& pubkey)
{
    uint256 digest;
    CSHA256().Write(pubkey.Bytes().data(), pubkey.Bytes().size()).Finalize(digest.begin());
    return HexStr(digest);
}

//! The ML-DSA public key of the tree whose leaves are in out, found by its digest.
std::optional<MLDSAPubKey> KeyWithDigest(const FlatSigningProvider& out, const std::string& digest)
{
    for (const auto& [pubkey, origin] : out.mldsa_origins) {
        if (Digest(pubkey) == digest) return pubkey;
    }
    return std::nullopt;
}

//! Every leaf in the tree proves its place under the Merkle root; the leaf of the ML-DSA key is
//! <1,312 bytes> OP_CHECKMLDSA, pushed with OP_PUSHDATA2.
void CheckTree(const FlatSigningProvider& out, const std::string& script_hex, size_t leaves, size_t mldsa_leaves)
{
    const auto script{ParseHex(script_hex)};
    BOOST_REQUIRE_EQUAL(script.size(), 34U);
    const uint256 root{std::span<const unsigned char>{script}.subspan(2)};
    P2MRSpendData tree;
    BOOST_REQUIRE(out.GetP2MRSpendData(root, tree));
    BOOST_CHECK(tree.merkle_root == root);
    BOOST_CHECK_EQUAL(tree.scripts.size(), leaves);
    size_t found{0};
    for (const auto& [leaf, control] : tree.scripts) {
        BOOST_CHECK_EQUAL(leaf.second, int{TAPROOT_LEAF_TAPSCRIPT});
        BOOST_CHECK(ComputeP2MRMerkleRoot(control, ComputeTapleafHash(leaf.second, leaf.first)) == root);
        if (leaf.first.size() == 1316) {
            BOOST_CHECK_EQUAL(HexStr(std::span{leaf.first}.first(3)), "4d2005");
            BOOST_CHECK_EQUAL(leaf.first.back(), OP_CHECKMLDSA);
            ++found;
        }
    }
    BOOST_CHECK_EQUAL(found, mldsa_leaves);
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_mldsa_descriptor_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(derived_keys)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    BOOST_CHECK(desc->IsRange());
    BOOST_CHECK(desc->IsSolvable());
    BOOST_CHECK(desc->IsSingleType());
    BOOST_CHECK(!desc->CanSelfExpand());
    BOOST_CHECK(desc->GetOutputType() == OutputType::P2MR);
    BOOST_CHECK(desc->HavePrivateKeys(keys));
    // The private key of the node is kept under its key identifier. Without it the private keys
    // are not all there.
    BOOST_CHECK(keys.keys.contains(CKeyID{uint160{ParseHex(NODE_KEYID)}}));
    FlatSigningProvider without_node{keys};
    BOOST_CHECK_EQUAL(without_node.keys.erase(CKeyID{uint160{ParseHex(NODE_KEYID)}}), 1U);
    BOOST_CHECK(!desc->HavePrivateKeys(without_node));

    const std::vector<uint32_t> node_path{360 | 0x80000000, 0x80000000, 2 | 0x80000000, 0x80000000};
    for (int i{0}; i < 3; ++i) {
        FlatSigningProvider out;
        BOOST_CHECK_EQUAL(ScriptOf(*desc, i, keys, out), DERIVED[i].script);
        CheckTree(out, DERIVED[i].script, 2, 1);
        CTxDestination dest;
        BOOST_REQUIRE(ExtractDestination(ScriptFromHex(DERIVED[i].script), dest));
        BOOST_CHECK_EQUAL(EncodeDestination(dest), DERIVED[i].address);

        // The key, its origin: the master fingerprint and the whole path.
        const auto pubkey{KeyWithDigest(out, DERIVED[i].digest)};
        BOOST_REQUIRE(pubkey);
        KeyOriginInfo origin;
        BOOST_REQUIRE(out.GetMLDSAKeyOrigin(*pubkey, origin));
        BOOST_CHECK_EQUAL(HexStr(origin.fingerprint), "3442193e");
        auto path{node_path};
        path.push_back(i | 0x80000000);
        BOOST_CHECK(origin.path == path);
        // Expanding gives no private key; ExpandPrivate does, and so does the variant without
        // SLH-DSA keys (an ML-DSA key takes microseconds to make).
        BOOST_CHECK(out.mldsa_keys.empty());
        desc->ExpandPrivate(i, keys, out);
        MLDSAKey key;
        BOOST_REQUIRE(out.GetMLDSAKey(*pubkey, key));
        BOOST_CHECK(key.GetPubKey() == *pubkey);
        BOOST_CHECK_EQUAL(out.mldsa_keys.size(), 1U);
        FlatSigningProvider without_slh;
        desc->ExpandPrivateWithoutSLHDSA(i, keys, without_slh);
        BOOST_CHECK_EQUAL(without_slh.mldsa_keys.size(), 1U);
        BOOST_CHECK(without_slh.mldsa_keys.contains(*pubkey));
    }

    // A signing provider that answers with another key than the node's gives nothing.
    FlatSigningProvider wrong, out;
    wrong.keys.emplace(CKeyID{uint160{ParseHex(NODE_KEYID)}}, DecodeExtKey(MID_XPRV).key);
    std::vector<CScript> scripts;
    BOOST_CHECK(!desc->Expand(0, wrong, scripts, out));
    desc->ExpandPrivate(0, wrong, out);
    BOOST_CHECK(scripts.empty() && out.mldsa_keys.empty() && out.mldsa_origins.empty());

    // The same keys from a private key further down the path.
    for (const std::string& mldsa : {"mldsa([3442193e/360h/0h/2h]" + MID_XPRV + "/0h/*h)", "mldsa(" + NODE_ORIGIN + NODE_XPRV + "/*h)", "mldsa(" + NODE_ORIGIN + NODE_XPRV_PRINTED + "/*h)", "mldsa(" + XPRV + "/360'/0'/2'/0'/*')"}) {
        FlatSigningProvider other_keys, other_out;
        const auto other{ParseOne("mr({" + PK_PRIVATE + "," + mldsa + "})", other_keys)};
        BOOST_CHECK_EQUAL(NoChecksum(other->ToString()), RANGED_PUBLIC);
        BOOST_CHECK_EQUAL(ScriptOf(*other, 1, other_keys, other_out), DERIVED[1].script);
    }
    {
        // One key, not a range.
        FlatSigningProvider other_keys, other_out;
        const auto single{ParseOne("mr({pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPRV + "/0/2),mldsa(" + XPRV + "/360h/0h/2h/0h/2h)})", other_keys)};
        BOOST_CHECK(!single->IsRange());
        BOOST_CHECK_EQUAL(NoChecksum(single->ToString()), "mr({pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPUB + "/0/2),mldsa(" + NODE_ORIGIN + NODE_KEYID + ":" + NODE_CHAINCODE + "/2h)})");
        BOOST_CHECK_EQUAL(ScriptOf(*single, 0, other_keys, other_out), DERIVED[2].script);
    }
}

BOOST_AUTO_TEST_CASE(fixed_key)
{
    // The public key of m/360h/0h/2h/0h/0h, as the derived form gives it.
    FlatSigningProvider keys, out;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    ScriptOf(*desc, 0, keys, out);
    const auto pubkey{KeyWithDigest(out, DERIVED[0].digest)};
    BOOST_REQUIRE(pubkey);
    const std::string hex{HexStr(pubkey->Bytes())};
    BOOST_REQUIRE_EQUAL(hex.size(), 2624U);

    const std::string fixed{"mr({pk(" + K + "),mldsa(" + hex + ")})"};
    FlatSigningProvider fixed_keys, fixed_out;
    const auto fixed_desc{ParseOne(fixed, fixed_keys)};
    BOOST_CHECK_EQUAL(NoChecksum(fixed_desc->ToString()), fixed);
    BOOST_CHECK(!fixed_desc->IsRange());
    BOOST_CHECK(fixed_desc->CanSelfExpand());
    BOOST_CHECK(!fixed_desc->HavePrivateKeys(fixed_keys));
    BOOST_CHECK_EQUAL(ScriptOf(*fixed_desc, 0, DUMMY_SIGNING_PROVIDER, fixed_out), FIXED_SCRIPT);
    CheckTree(fixed_out, FIXED_SCRIPT, 2, 1);
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(ScriptFromHex(FIXED_SCRIPT), dest));
    BOOST_CHECK_EQUAL(EncodeDestination(dest), FIXED_ADDRESS);
    BOOST_CHECK(fixed_out.mldsa_origins.empty() && fixed_out.mldsa_keys.empty());

    // With the private key of pk() given, the private key of the fixed ML-DSA key is asked for by
    // its public key.
    desc->ExpandPrivate(0, keys, out);
    FlatSigningProvider with_pk_keys;
    const auto with_pk{ParseOne("mr({" + PK_PRIVATE + ",mldsa(" + hex + ")})", with_pk_keys)};
    BOOST_CHECK(!with_pk->HavePrivateKeys(with_pk_keys));
    with_pk_keys.mldsa_keys = out.mldsa_keys;
    BOOST_CHECK(with_pk->HavePrivateKeys(with_pk_keys));

    // A fixed key can carry its origin.
    const std::string with_origin{"mr({pk(" + K + "),mldsa([deadbeef/360h/1h/2h/0h/5h]" + hex + ")})"};
    FlatSigningProvider origin_out;
    const auto desc_origin{ParseOne(with_origin, keys)};
    BOOST_CHECK_EQUAL(NoChecksum(desc_origin->ToString()), with_origin);
    BOOST_CHECK_EQUAL(ScriptOf(*desc_origin, 0, DUMMY_SIGNING_PROVIDER, origin_out), FIXED_SCRIPT);
    KeyOriginInfo origin;
    BOOST_REQUIRE(origin_out.GetMLDSAKeyOrigin(*pubkey, origin));
    BOOST_CHECK_EQUAL(HexStr(origin.fingerprint), "deadbeef");

    // Not 1,312 bytes: not a key.
    CheckUnparsable("mr({pk(" + K + "),mldsa(" + hex.substr(2) + ")})", "mldsa(): '" + hex.substr(2) + "' is not a valid key");
    CheckUnparsable("mr({pk(" + K + "),mldsa(" + hex + "00)})", "mldsa(): '" + hex + "00' is not a valid key");
    CheckUnparsable("mr({pk(" + K + "),mldsa(" + hex + "/0h)})", "mldsa(): a fixed key has no key path");
    // An SLH-DSA key is not an ML-DSA key.
    CheckUnparsable("mr({pk(" + K + "),mldsa(" + H + ")})", "mldsa(): '" + H + "' is not a valid key");
}

BOOST_AUTO_TEST_CASE(strings_show_no_public_key_above_an_mldsa_key)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};

    const std::string pub{NoChecksum(desc->ToString())};
    BOOST_CHECK_EQUAL(pub, RANGED_PUBLIC);
    std::string normalized;
    BOOST_REQUIRE(desc->ToNormalizedString(keys, normalized));
    BOOST_CHECK_EQUAL(NoChecksum(normalized), RANGED_PUBLIC);
    BOOST_CHECK_EQUAL(NoChecksum(desc->ToCanonicalString()), RANGED_PUBLIC);
    for (const std::string& str : {pub, normalized, desc->ToString(/*compat_format=*/true), desc->ToCanonicalString()}) {
        const std::string mldsa{str.substr(str.find("mldsa("))};
        BOOST_CHECK_MESSAGE(mldsa.find("xpub") == std::string::npos && mldsa.find("xprv") == std::string::npos, mldsa);
        BOOST_CHECK(str.find(NODE_PUBKEY) == std::string::npos && str.find(NODE_PUBKEY.substr(2)) == std::string::npos);
        BOOST_CHECK(str.find(XPUB) == std::string::npos);
    }
    std::set<CPubKey> pubkeys;
    std::set<CExtPubKey> ext_pubs;
    desc->GetPubKeys(pubkeys, ext_pubs);
    BOOST_CHECK(pubkeys.empty());
    BOOST_REQUIRE_EQUAL(ext_pubs.size(), 1U);
    BOOST_CHECK_EQUAL(EncodeExtPubKey(*ext_pubs.begin()), ACCOUNT_XPUB);

    // The private form names the node itself, and gives the same descriptor back.
    std::string priv;
    BOOST_REQUIRE(desc->ToPrivateString(keys, priv));
    BOOST_CHECK_EQUAL(NoChecksum(priv), "mr({" + PK_PRIVATE + ",mldsa(" + NODE_ORIGIN + NODE_XPRV_PRINTED + "/*h)})");
    FlatSigningProvider keys_again, out;
    const auto again{ParseOne(priv, keys_again)};
    BOOST_CHECK_EQUAL(NoChecksum(again->ToString()), RANGED_PUBLIC);
    BOOST_CHECK_EQUAL(ScriptOf(*again, 0, keys_again, out), DERIVED[0].script);

    // Without the private keys there is no private form.
    FlatSigningProvider none;
    const auto public_desc{ParseOne(RANGED_PUBLIC, none)};
    BOOST_CHECK(none.keys.empty());
    BOOST_CHECK(!public_desc->HavePrivateKeys(none));
    BOOST_CHECK(!public_desc->ToPrivateString(none, priv));
    BOOST_CHECK_EQUAL(NoChecksum(priv), RANGED_PUBLIC);
    BOOST_CHECK(public_desc->HavePrivateKeys(keys));
    FlatSigningProvider out_public;
    BOOST_CHECK_EQUAL(ScriptOf(*public_desc, 2, keys, out_public), DERIVED[2].script);

    // An extended public key in mldsa() is refused.
    CheckUnparsable("mr({pk(" + K + "),mldsa(" + XPUB + "/0h/*h)})", "mldsa(): an extended public key is not allowed");
    CheckUnparsable("mr({pk(" + K + "),mldsa(" + XPRV + "/0h/*)})", "mldsa(): the key path must end with a hardened step");
    CheckUnparsable("mr({pk(" + K + "),mldsa(" + NODE_KEYID + ":" + NODE_CHAINCODE + "/*h)})", "mldsa(): a key identifier needs a key origin");
    CheckUnparsable("mr({pk(" + K + "),mldsa(" + XPRV + "/<0h;1h>/*h)})", "mldsa(): multipath key expressions are not supported");
    CheckUnparsable("mr({pk(" + K + "),mldsa()})", "mldsa(): no key provided");
    // mldsa() exists only inside mr().
    CheckUnparsable("mldsa(" + NODE_ORIGIN + NODE_KEYID + ":" + NODE_CHAINCODE + "/*h)", "'mldsa(" + NODE_ORIGIN + NODE_KEYID + ":" + NODE_CHAINCODE + "/*h)' is not a valid descriptor function");
    FlatSigningProvider unused;
    std::string error;
    BOOST_CHECK(Parse("tr(" + K + ",mldsa(" + XPRV + "/0h/*h))", unused, error, /*require_checksum=*/false, /*allow_p2mr=*/true).empty());
    // And mr() only where it is allowed.
    BOOST_CHECK(Parse(RANGED_PRIVATE, unused, error).empty());
}

BOOST_AUTO_TEST_CASE(pk_key_above_mldsa_keys_refused)
{
    const std::string error{"mr(): the key in pk() must not be above, at or below the node of the mldsa() keys"};
    for (const std::string& mldsa : {"mldsa(" + XPRV + "/360h/0h/2h/0h/*h)", MLDSA_PUBLIC}) {
        CheckUnparsable("mr({pk(" + XPRV + "/360h/0h/0h/0/*)," + mldsa + "})", error);
        CheckUnparsable("mr({" + mldsa + ",pk(" + XPUB + "/0/*)})", error);
        CheckUnparsable("mr({pk(" + NODE_XPRV + "/0/*)," + mldsa + "})", error);
        CheckUnparsable("mr({pk([3442193e/360h/0h/2h/0h/5h/1]" + K + ")," + mldsa + "})", error);
    }
    // A key beside the node is fine.
    FlatSigningProvider keys;
    ParseOne(RANGED_PRIVATE, keys);
}

BOOST_AUTO_TEST_CASE(public_form_expands_from_the_cache_only)
{
    FlatSigningProvider keys, none;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    const auto public_desc{ParseOne(RANGED_PUBLIC, none)};

    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_CHECK(!public_desc->Expand(0, DUMMY_SIGNING_PROVIDER, scripts, out));
    BOOST_CHECK(scripts.empty() && out.mldsa_origins.empty() && out.mr_trees.empty());

    DescriptorCache cache;
    std::vector<MLDSAPubKey> made;
    for (int i{0}; i < 2; ++i) {
        FlatSigningProvider expanded;
        BOOST_CHECK_EQUAL(ScriptOf(*desc, i, keys, expanded, &cache), DERIVED[i].script);
        made.push_back(*KeyWithDigest(expanded, DERIVED[i].digest));
    }
    MLDSAPubKey cached;
    BOOST_REQUIRE(cache.GetCachedMLDSAPubKey(/*key_exp_pos=*/1, /*der_index=*/1, cached));
    BOOST_CHECK(cached == made[1]);
    BOOST_CHECK(!cache.GetCachedMLDSAPubKey(/*key_exp_pos=*/1, /*der_index=*/2, cached));
    BOOST_CHECK(!cache.GetCachedMLDSAPubKey(/*key_exp_pos=*/0, /*der_index=*/1, cached));
    BOOST_CHECK_EQUAL(cache.GetCachedMLDSAPubKeys().at(1).size(), 2U);
    // Nothing goes into the cache of the SLH-DSA keys.
    BOOST_CHECK(cache.GetCachedSLHDSAPubKeys().empty());

    for (int i{0}; i < 2; ++i) {
        FlatSigningProvider from_cache;
        BOOST_REQUIRE(public_desc->ExpandFromCache(i, cache, scripts, from_cache));
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        BOOST_CHECK_EQUAL(HexStr(scripts[0]), DERIVED[i].script);
        CheckTree(from_cache, DERIVED[i].script, 2, 1);
        BOOST_CHECK(from_cache.mldsa_origins.contains(made[i]));
        BOOST_CHECK(from_cache.mldsa_keys.empty());
    }
    BOOST_CHECK(!public_desc->ExpandFromCache(2, cache, scripts, out));

    DescriptorCache merged;
    DescriptorCache diff{merged.MergeAndDiff(cache)};
    BOOST_CHECK_EQUAL(diff.GetCachedMLDSAPubKeys().at(1).size(), 2U);
    BOOST_REQUIRE(merged.GetCachedMLDSAPubKey(1, 0, cached));
    BOOST_CHECK(cached == made[0]);
    BOOST_CHECK(merged.MergeAndDiff(cache).GetCachedMLDSAPubKeys().empty());
    DescriptorCache conflicting;
    conflicting.CacheMLDSAPubKey(1, 0, made[1]);
    BOOST_CHECK_THROW(merged.MergeAndDiff(conflicting), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(sizes_by_kind_of_leaf)
{
    using common::P2MRLeaf;
    FlatSigningProvider keys;
    const auto desc{ParseOne(RANGED_PUBLIC, keys)};
    BOOST_CHECK_EQUAL(*desc->ScriptSize(), 34);
    BOOST_CHECK_EQUAL(*desc->MaxP2MRSatisfactionWeight(P2MRLeaf::MLDSA), MLDSA_SAT + MLDSA_SCRIPT + CONTROL);
    BOOST_CHECK_EQUAL(*desc->MaxP2MRSatisfactionWeight(P2MRLeaf::MLDSA), 3777);
    BOOST_CHECK_EQUAL(*desc->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR), 66 + 35 + 34);
    BOOST_CHECK(!desc->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA));
    BOOST_CHECK_EQUAL(*desc->MaxSatisfactionWeight(/*use_max_sig=*/true), 3777);
    BOOST_CHECK_EQUAL(*desc->MaxSatisfactionElems(), 3);

    // All three kinds, the ML-DSA leaf one level deeper.
    const auto three{ParseOne("mr({slh(" + H + "),{pk(" + K + ")," + MLDSA_PUBLIC + "}})", keys)};
    BOOST_CHECK_EQUAL(*three->MaxP2MRSatisfactionWeight(P2MRLeaf::MLDSA), MLDSA_SAT + MLDSA_SCRIPT + CONTROL + 32);
    BOOST_CHECK_EQUAL(*three->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA), 7860 + 35 + 34);
    BOOST_CHECK_EQUAL(*three->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR), 66 + 35 + 34 + 32);
    // A tree without an ML-DSA leaf is not spent through one.
    const auto without{ParseOne("mr({pk(" + K + "),slh(" + H + ")})", keys)};
    BOOST_CHECK(!without->MaxP2MRSatisfactionWeight(P2MRLeaf::MLDSA));
    const auto taproot{ParseOne("tr(" + K + ",pk(" + K2 + "))", keys)};
    BOOST_CHECK(!taproot->MaxP2MRSatisfactionWeight(P2MRLeaf::MLDSA));
}

BOOST_AUTO_TEST_CASE(inferred_from_the_tree)
{
    FlatSigningProvider keys, out;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    const CScript script{ScriptFromHex(ScriptOf(*desc, 1, keys, out))};
    const auto pubkey{KeyWithDigest(out, DERIVED[1].digest)};
    BOOST_REQUIRE(pubkey);

    // The ML-DSA leaf is described as mldsa() with the key and its origin; either order.
    const std::string inferred{NoChecksum(InferDescriptor(script, out)->ToString())};
    const std::string mldsa{"mldsa([3442193e/360h/0h/2h/0h/1h]" + HexStr(pubkey->Bytes()) + ")"};
    BOOST_CHECK_MESSAGE(inferred.starts_with("mr({") && inferred.find(mldsa) != std::string::npos, inferred);
    FlatSigningProvider out_again;
    BOOST_CHECK_EQUAL(ScriptOf(*ParseOne(inferred, keys), 0, DUMMY_SIGNING_PROVIDER, out_again), HexStr(script));
    const auto inferred_desc{InferDescriptor(script, out)};
    BOOST_CHECK_EQUAL(*inferred_desc->MaxP2MRSatisfactionWeight(common::P2MRLeaf::MLDSA), 3777);

    // A leaf of 1,312 bytes and OP_CHECKMLDSA, pushed another way, is not mldsa(): an address.
    std::vector<unsigned char> odd_leaf{OP_PUSHDATA4, 0x20, 0x05, 0x00, 0x00};
    odd_leaf.insert(odd_leaf.end(), pubkey->Bytes().begin(), pubkey->Bytes().end());
    odd_leaf.push_back(OP_CHECKMLDSA);
    FlatSigningProvider odd;
    const auto odd_tree{*Assert(BuildP2MRTree({{1, ParseHex("20" + K + "ac"), TAPROOT_LEAF_TAPSCRIPT}, {1, odd_leaf, TAPROOT_LEAF_TAPSCRIPT}}))};
    odd.mr_trees[odd_tree.merkle_root] = odd_tree;
    BOOST_CHECK(NoChecksum(InferDescriptor(GetScriptForDestination(WitnessV2P2MR{odd_tree.merkle_root}), odd)->ToString()).starts_with("addr("));
}

BOOST_AUTO_TEST_CASE(signing_providers)
{
    FlatSigningProvider keys, expanded;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    ScriptOf(*desc, 0, keys, expanded);
    desc->ExpandPrivate(0, keys, expanded);
    const MLDSAPubKey pubkey{*KeyWithDigest(expanded, DERIVED[0].digest)};

    MLDSAKey key;
    KeyOriginInfo origin;
    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetMLDSAKey(pubkey, key));
    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetMLDSAKeyOrigin(pubkey, origin));

    FlatSigningProvider merged;
    merged.Merge(FlatSigningProvider{expanded});
    BOOST_CHECK(merged.GetMLDSAKey(pubkey, key) && key.GetPubKey() == pubkey);
    BOOST_CHECK(merged.GetMLDSAKeyOrigin(pubkey, origin) && origin.path.size() == 5);

    MultiSigningProvider multi;
    multi.AddProvider(std::make_unique<FlatSigningProvider>());
    BOOST_CHECK(!multi.GetMLDSAKey(pubkey, key) && !multi.GetMLDSAKeyOrigin(pubkey, origin));
    multi.AddProvider(std::make_unique<FlatSigningProvider>(merged));
    BOOST_CHECK(multi.GetMLDSAKey(pubkey, key) && multi.GetMLDSAKeyOrigin(pubkey, origin));

    for (const bool hide_secret : {false, true}) {
        for (const bool hide_origin : {false, true}) {
            const HidingSigningProvider hiding{&merged, hide_secret, hide_origin};
            BOOST_CHECK_EQUAL(hiding.GetMLDSAKey(pubkey, key), !hide_secret);
            BOOST_CHECK_EQUAL(hiding.GetMLDSAKeyOrigin(pubkey, origin), !hide_origin);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
