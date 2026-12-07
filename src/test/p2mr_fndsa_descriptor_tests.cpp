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
// (extendedkey.py, fndsa.py and p2mr_construct in script.py).
namespace {
//! Master key of BIP 32 test vector 1 (seed 000102030405060708090a0b0c0d0e0f), fingerprint 3442193e.
const std::string XPRV{"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"};
const std::string XPUB{"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"};
//! m/360h/0h/0h, the node above the keys of the pk() leaves.
const std::string ACCOUNT_XPRV{"xprv9yVHuDUH3kuy54UMsBLzePydpRKkcUf7xvwWSoisxEBUmF59Ag6Zb1cMztDYtdwgsrZYoszgjuHMi7iDciEtXVVsuH6zFNudPCSQdxTXTVv"};
const std::string ACCOUNT_XPUB{"xpub6CUeJj1At8UGHYYpyCt11XvNNTAF1wNyL9s7FC8VWZiTe3QHiDQp8ovqr99XLoFyBDeswWE7dRtD5zYkoDmM4464fT98bZCdfTbN2bU7Jar"};
const std::string ACCOUNT_ORIGIN{"[3442193e/360h/0h/0h]"};
//! m/360h/0h/4h, and m/360h/0h/4h/0h: the node that the Falcon-512 keys are made from hardened children of.
const std::string MID_XPRV{"xprv9yVHuDUH3kuyEbgkmXPAu8iSqoJB8ZJPN4MXStZRHA67i5Y4tG5VLeXLoQ1TuKGnGTwkQYWsLEgEVsnmJv52QripfCJK75ndkvoCQ4mnA5j"};
const std::string NODE_XPRV{"xprv9zwhbidh9gveNoy57qDufdudknzUaMsYke3VcmGgYmAWHbFD2Qk9dBgcR52k1UxmJNPxZd7Ntk9W8GkyhySMvmRYbtjn4ajDZDQ6Mtrk1cb"};
//! The same node as the descriptor prints it: depth 4, child 0h, parent fingerprint 00000000.
const std::string NODE_XPRV_PRINTED{"xprv9zYYzzUWBwGGfJ1sYJrfN5obo2uN8H5aQMejA5oBgYAVHx5JXTxoFEoPfVKHCZtqbExHKZJaABzxqakaG2a2HYnzZ42xdY89CGALn2wVoAH"};
const std::string NODE_PUBKEY{"03d2b946daace3eef22e6a401038777004075ad2eb5d8f14c7c22761aad421c68d"};
const std::string NODE_KEYID{"7ff14d300fcce899fd54022444ff9745984d6f75"};
const std::string NODE_CHAINCODE{"bc8253e4a413d9c37bd7b6b56d74e3c2efd9c0c71b756f8c04486f7a7eae942d"};
const std::string NODE_ORIGIN{"[3442193e/360h/0h/4h/0h]"};
const std::string FNDSA_PUBLIC{"fndsa(" + NODE_ORIGIN + NODE_KEYID + ":" + NODE_CHAINCODE + "/*h)"};

struct Derived {
    std::string digest;  //!< SHA-256 of the Falcon-512 public key of m/360h/0h/4h/0h/ih
    std::string script;  //!< scriptPubKey of the tree {pk(m/360h/0h/0h/0/i), fndsa(...)}
    std::string address;
};
const std::vector<Derived> DERIVED{
    {"22bf9b39013843951f0054cad57c0d26c5a35c561f2d7eed17e6dfcfef238415", "5220db9e0d72e99f8c508a46c3407b243873a9bf2ab78e65216ce5ca9f9b7b2516d2", "bc1zmw0q6uhfn7x9pzjxcdq8kfpcww5m724h3ejjzm89e20ek7e9zmfq5hx2ux"},
    {"4aee7973d78376402bba5332b294fe39bae7d418720d69f037c1f31990dde397", "5220200159f9eef53ea1e925ecfccc696c0ffa5910d42da08c151c624914ffdb53ea", "bc1zyqq4n70w75l2r6f9an7vc6tvpla9jyx59ksgc9guvfy3fl7m204qa3z3hl"},
    {"7f341083321dcfe0fa08e30e4e9b145fb6f24f45482618482a78e3578a8ef70a", "52207667b4a9bc00254d690e734f09875145708b534c7845b711245b19cdcaef1434", "bc1zwenmf2duqqj566gwwd8snp63g4cgk56v0pzmwyfytvvumjh0zs6qqcgpnj"},
};
const std::string PK_PRIVATE{"pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPRV + "/0/*)"};
const std::string PK_PUBLIC{"pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPUB + "/0/*)"};
const std::string RANGED_PRIVATE{"mr({" + PK_PRIVATE + ",fndsa(" + XPRV + "/360h/0h/4h/0h/*h)})"};
const std::string RANGED_PUBLIC{"mr({" + PK_PUBLIC + "," + FNDSA_PUBLIC + "})"};

//! A fixed x-only key, and the tree {pk(K), fndsa(the Falcon-512 key of m/360h/0h/4h/0h/0h)}.
const std::string K{"a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"};
const std::string K2{"669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0"};
const std::string FIXED_SCRIPT{"52200c1ac75d1e26bcd48e69fc6aa842d1ff9f511783b3f40dc09a0dc1149993f5e8"};
const std::string FIXED_ADDRESS{"bc1zpsdvwhg7y67dfrnfl342ssk3l704z9urk06qmsy6phq3fxvn7h5qmztqqg"};
//! A fixed SLH-DSA key, for trees with leaves of all three kinds.
const std::string H{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"};

//! Sizes in the witness: the signature with a hash type byte and its length (3 + 667), the leaf
//! script with its length (3 + 901) and the control block of a leaf at depth 1 (1 + 33).
constexpr int64_t FNDSA_SAT{3 + 667};
constexpr int64_t FNDSA_SCRIPT{3 + 901};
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

std::string Digest(const FNDSAPubKey& pubkey)
{
    uint256 digest;
    CSHA256().Write(pubkey.Bytes().data(), pubkey.Bytes().size()).Finalize(digest.begin());
    return HexStr(digest);
}

//! The Falcon-512 public key of the tree whose leaves are in out, found by its digest.
std::optional<FNDSAPubKey> KeyWithDigest(const FlatSigningProvider& out, const std::string& digest)
{
    for (const auto& [pubkey, origin] : out.fndsa_origins) {
        if (Digest(pubkey) == digest) return pubkey;
    }
    return std::nullopt;
}

//! Every leaf in the tree proves its place under the Merkle root; the leaf of the Falcon-512 key is
//! <897 bytes> OP_CHECKFNDSA, pushed with OP_PUSHDATA2.
void CheckTree(const FlatSigningProvider& out, const std::string& script_hex, size_t leaves, size_t fndsa_leaves)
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
        if (leaf.first.size() == 901) {
            BOOST_CHECK_EQUAL(HexStr(std::span{leaf.first}.first(3)), "4d8103");
            BOOST_CHECK_EQUAL(leaf.first.back(), OP_CHECKFNDSA);
            ++found;
        }
    }
    BOOST_CHECK_EQUAL(found, fndsa_leaves);
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_fndsa_descriptor_tests, BasicTestingSetup)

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

    const std::vector<uint32_t> node_path{360 | 0x80000000, 0x80000000, 4 | 0x80000000, 0x80000000};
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
        BOOST_REQUIRE(out.GetFNDSAKeyOrigin(*pubkey, origin));
        BOOST_CHECK_EQUAL(HexStr(origin.fingerprint), "3442193e");
        auto path{node_path};
        path.push_back(i | 0x80000000);
        BOOST_CHECK(origin.path == path);
        // Expanding gives no private key; ExpandPrivate does, and so does the variant without
        // SLH-DSA keys (a Falcon-512 key takes about 6 ms to make, an SLH-DSA key about 9 ms).
        BOOST_CHECK(out.fndsa_keys.empty());
        desc->ExpandPrivate(i, keys, out);
        FNDSAKey key;
        BOOST_REQUIRE(out.GetFNDSAKey(*pubkey, key));
        BOOST_CHECK(key.GetPubKey() == *pubkey);
        BOOST_CHECK_EQUAL(out.fndsa_keys.size(), 1U);
        FlatSigningProvider without_slh;
        desc->ExpandPrivateWithoutSLHDSA(i, keys, without_slh);
        BOOST_CHECK_EQUAL(without_slh.fndsa_keys.size(), 1U);
        BOOST_CHECK(without_slh.fndsa_keys.contains(*pubkey));
    }

    // A signing provider that answers with another key than the node's gives nothing.
    FlatSigningProvider wrong, out;
    wrong.keys.emplace(CKeyID{uint160{ParseHex(NODE_KEYID)}}, DecodeExtKey(MID_XPRV).key);
    std::vector<CScript> scripts;
    BOOST_CHECK(!desc->Expand(0, wrong, scripts, out));
    desc->ExpandPrivate(0, wrong, out);
    BOOST_CHECK(scripts.empty() && out.fndsa_keys.empty() && out.fndsa_origins.empty());

    // The same keys from a private key further down the path.
    for (const std::string& fndsa : {"fndsa([3442193e/360h/0h/4h]" + MID_XPRV + "/0h/*h)", "fndsa(" + NODE_ORIGIN + NODE_XPRV + "/*h)", "fndsa(" + NODE_ORIGIN + NODE_XPRV_PRINTED + "/*h)", "fndsa(" + XPRV + "/360'/0'/4'/0'/*')"}) {
        FlatSigningProvider other_keys, other_out;
        const auto other{ParseOne("mr({" + PK_PRIVATE + "," + fndsa + "})", other_keys)};
        BOOST_CHECK_EQUAL(NoChecksum(other->ToString()), RANGED_PUBLIC);
        BOOST_CHECK_EQUAL(ScriptOf(*other, 1, other_keys, other_out), DERIVED[1].script);
    }
    {
        // One key, not a range.
        FlatSigningProvider other_keys, other_out;
        const auto single{ParseOne("mr({pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPRV + "/0/2),fndsa(" + XPRV + "/360h/0h/4h/0h/2h)})", other_keys)};
        BOOST_CHECK(!single->IsRange());
        BOOST_CHECK_EQUAL(NoChecksum(single->ToString()), "mr({pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPUB + "/0/2),fndsa(" + NODE_ORIGIN + NODE_KEYID + ":" + NODE_CHAINCODE + "/2h)})");
        BOOST_CHECK_EQUAL(ScriptOf(*single, 0, other_keys, other_out), DERIVED[2].script);
    }
}

BOOST_AUTO_TEST_CASE(fixed_key)
{
    // The public key of m/360h/0h/4h/0h/0h, as the derived form gives it.
    FlatSigningProvider keys, out;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    ScriptOf(*desc, 0, keys, out);
    const auto pubkey{KeyWithDigest(out, DERIVED[0].digest)};
    BOOST_REQUIRE(pubkey);
    const std::string hex{HexStr(pubkey->Bytes())};
    BOOST_REQUIRE_EQUAL(hex.size(), 1794U);

    const std::string fixed{"mr({pk(" + K + "),fndsa(" + hex + ")})"};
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
    BOOST_CHECK(fixed_out.fndsa_origins.empty() && fixed_out.fndsa_keys.empty());

    // With the private key of pk() given, the private key of the fixed Falcon-512 key is asked for by
    // its public key.
    desc->ExpandPrivate(0, keys, out);
    FlatSigningProvider with_pk_keys;
    const auto with_pk{ParseOne("mr({" + PK_PRIVATE + ",fndsa(" + hex + ")})", with_pk_keys)};
    BOOST_CHECK(!with_pk->HavePrivateKeys(with_pk_keys));
    with_pk_keys.fndsa_keys = out.fndsa_keys;
    BOOST_CHECK(with_pk->HavePrivateKeys(with_pk_keys));

    // A fixed key can carry its origin.
    const std::string with_origin{"mr({pk(" + K + "),fndsa([deadbeef/360h/1h/2h/0h/5h]" + hex + ")})"};
    FlatSigningProvider origin_out;
    const auto desc_origin{ParseOne(with_origin, keys)};
    BOOST_CHECK_EQUAL(NoChecksum(desc_origin->ToString()), with_origin);
    BOOST_CHECK_EQUAL(ScriptOf(*desc_origin, 0, DUMMY_SIGNING_PROVIDER, origin_out), FIXED_SCRIPT);
    KeyOriginInfo origin;
    BOOST_REQUIRE(origin_out.GetFNDSAKeyOrigin(*pubkey, origin));
    BOOST_CHECK_EQUAL(HexStr(origin.fingerprint), "deadbeef");

    // Not 897 bytes: not a key.
    CheckUnparsable("mr({pk(" + K + "),fndsa(" + hex.substr(2) + ")})", "fndsa(): '" + hex.substr(2) + "' is not a valid key");
    CheckUnparsable("mr({pk(" + K + "),fndsa(" + hex + "00)})", "fndsa(): '" + hex + "00' is not a valid key");
    CheckUnparsable("mr({pk(" + K + "),fndsa(" + hex + "/0h)})", "fndsa(): a fixed key has no key path");
    // An SLH-DSA key is not a Falcon-512 key.
    CheckUnparsable("mr({pk(" + K + "),fndsa(" + H + ")})", "fndsa(): '" + H + "' is not a valid key");
}

BOOST_AUTO_TEST_CASE(strings_show_no_public_key_above_an_fndsa_key)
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
        const std::string fndsa{str.substr(str.find("fndsa("))};
        BOOST_CHECK_MESSAGE(fndsa.find("xpub") == std::string::npos && fndsa.find("xprv") == std::string::npos, fndsa);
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
    BOOST_CHECK_EQUAL(NoChecksum(priv), "mr({" + PK_PRIVATE + ",fndsa(" + NODE_ORIGIN + NODE_XPRV_PRINTED + "/*h)})");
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

    // An extended public key in fndsa() is refused.
    CheckUnparsable("mr({pk(" + K + "),fndsa(" + XPUB + "/0h/*h)})", "fndsa(): an extended public key is not allowed");
    CheckUnparsable("mr({pk(" + K + "),fndsa(" + XPRV + "/0h/*)})", "fndsa(): the key path must end with a hardened step");
    CheckUnparsable("mr({pk(" + K + "),fndsa(" + NODE_KEYID + ":" + NODE_CHAINCODE + "/*h)})", "fndsa(): a key identifier needs a key origin");
    CheckUnparsable("mr({pk(" + K + "),fndsa(" + XPRV + "/<0h;1h>/*h)})", "fndsa(): multipath key expressions are not supported");
    CheckUnparsable("mr({pk(" + K + "),fndsa()})", "fndsa(): no key provided");
    // fndsa() exists only inside mr().
    CheckUnparsable("fndsa(" + NODE_ORIGIN + NODE_KEYID + ":" + NODE_CHAINCODE + "/*h)", "'fndsa(" + NODE_ORIGIN + NODE_KEYID + ":" + NODE_CHAINCODE + "/*h)' is not a valid descriptor function");
    FlatSigningProvider unused;
    std::string error;
    BOOST_CHECK(Parse("tr(" + K + ",fndsa(" + XPRV + "/0h/*h))", unused, error, /*require_checksum=*/false, /*allow_p2mr=*/true).empty());
    // And mr() only where it is allowed.
    BOOST_CHECK(Parse(RANGED_PRIVATE, unused, error).empty());
}

BOOST_AUTO_TEST_CASE(pk_key_above_fndsa_keys_refused)
{
    const std::string error{"mr(): the key in pk() must not be above, at or below the node of the fndsa() keys"};
    for (const std::string& fndsa : {"fndsa(" + XPRV + "/360h/0h/4h/0h/*h)", FNDSA_PUBLIC}) {
        CheckUnparsable("mr({pk(" + XPRV + "/360h/0h/0h/0/*)," + fndsa + "})", error);
        CheckUnparsable("mr({" + fndsa + ",pk(" + XPUB + "/0/*)})", error);
        CheckUnparsable("mr({pk(" + NODE_XPRV + "/0/*)," + fndsa + "})", error);
        CheckUnparsable("mr({pk([3442193e/360h/0h/4h/0h/5h/1]" + K + ")," + fndsa + "})", error);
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
    BOOST_CHECK(scripts.empty() && out.fndsa_origins.empty() && out.mr_trees.empty());

    DescriptorCache cache;
    std::vector<FNDSAPubKey> made;
    for (int i{0}; i < 2; ++i) {
        FlatSigningProvider expanded;
        BOOST_CHECK_EQUAL(ScriptOf(*desc, i, keys, expanded, &cache), DERIVED[i].script);
        made.push_back(*KeyWithDigest(expanded, DERIVED[i].digest));
    }
    FNDSAPubKey cached;
    BOOST_REQUIRE(cache.GetCachedFNDSAPubKey(/*key_exp_pos=*/1, /*der_index=*/1, cached));
    BOOST_CHECK(cached == made[1]);
    BOOST_CHECK(!cache.GetCachedFNDSAPubKey(/*key_exp_pos=*/1, /*der_index=*/2, cached));
    BOOST_CHECK(!cache.GetCachedFNDSAPubKey(/*key_exp_pos=*/0, /*der_index=*/1, cached));
    BOOST_CHECK_EQUAL(cache.GetCachedFNDSAPubKeys().at(1).size(), 2U);
    // Nothing goes into the cache of the SLH-DSA keys.
    BOOST_CHECK(cache.GetCachedSLHDSAPubKeys().empty());

    for (int i{0}; i < 2; ++i) {
        FlatSigningProvider from_cache;
        BOOST_REQUIRE(public_desc->ExpandFromCache(i, cache, scripts, from_cache));
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        BOOST_CHECK_EQUAL(HexStr(scripts[0]), DERIVED[i].script);
        CheckTree(from_cache, DERIVED[i].script, 2, 1);
        BOOST_CHECK(from_cache.fndsa_origins.contains(made[i]));
        BOOST_CHECK(from_cache.fndsa_keys.empty());
    }
    BOOST_CHECK(!public_desc->ExpandFromCache(2, cache, scripts, out));

    DescriptorCache merged;
    DescriptorCache diff{merged.MergeAndDiff(cache)};
    BOOST_CHECK_EQUAL(diff.GetCachedFNDSAPubKeys().at(1).size(), 2U);
    BOOST_REQUIRE(merged.GetCachedFNDSAPubKey(1, 0, cached));
    BOOST_CHECK(cached == made[0]);
    BOOST_CHECK(merged.MergeAndDiff(cache).GetCachedFNDSAPubKeys().empty());
    DescriptorCache conflicting;
    conflicting.CacheFNDSAPubKey(1, 0, made[1]);
    BOOST_CHECK_THROW(merged.MergeAndDiff(conflicting), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(sizes_by_kind_of_leaf)
{
    using common::P2MRLeaf;
    FlatSigningProvider keys;
    const auto desc{ParseOne(RANGED_PUBLIC, keys)};
    BOOST_CHECK_EQUAL(*desc->ScriptSize(), 34);
    BOOST_CHECK_EQUAL(*desc->MaxP2MRSatisfactionWeight(P2MRLeaf::FNDSA), FNDSA_SAT + FNDSA_SCRIPT + CONTROL);
    BOOST_CHECK_EQUAL(*desc->MaxP2MRSatisfactionWeight(P2MRLeaf::FNDSA), 1608);
    BOOST_CHECK_EQUAL(*desc->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR), 66 + 35 + 34);
    BOOST_CHECK(!desc->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA));
    BOOST_CHECK_EQUAL(*desc->MaxSatisfactionWeight(/*use_max_sig=*/true), 1608);
    BOOST_CHECK_EQUAL(*desc->MaxSatisfactionElems(), 3);

    // All three kinds, the Falcon-512 leaf one level deeper.
    const auto three{ParseOne("mr({slh(" + H + "),{pk(" + K + ")," + FNDSA_PUBLIC + "}})", keys)};
    BOOST_CHECK_EQUAL(*three->MaxP2MRSatisfactionWeight(P2MRLeaf::FNDSA), FNDSA_SAT + FNDSA_SCRIPT + CONTROL + 32);
    BOOST_CHECK_EQUAL(*three->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA), 7860 + 35 + 34);
    BOOST_CHECK_EQUAL(*three->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR), 66 + 35 + 34 + 32);
    // A tree without a Falcon-512 leaf is not spent through one.
    const auto without{ParseOne("mr({pk(" + K + "),slh(" + H + ")})", keys)};
    BOOST_CHECK(!without->MaxP2MRSatisfactionWeight(P2MRLeaf::FNDSA));
    const auto taproot{ParseOne("tr(" + K + ",pk(" + K2 + "))", keys)};
    BOOST_CHECK(!taproot->MaxP2MRSatisfactionWeight(P2MRLeaf::FNDSA));
}

BOOST_AUTO_TEST_CASE(inferred_from_the_tree)
{
    FlatSigningProvider keys, out;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    const CScript script{ScriptFromHex(ScriptOf(*desc, 1, keys, out))};
    const auto pubkey{KeyWithDigest(out, DERIVED[1].digest)};
    BOOST_REQUIRE(pubkey);

    // The Falcon-512 leaf is described as fndsa() with the key and its origin; either order.
    const std::string inferred{NoChecksum(InferDescriptor(script, out)->ToString())};
    const std::string fndsa{"fndsa([3442193e/360h/0h/4h/0h/1h]" + HexStr(pubkey->Bytes()) + ")"};
    BOOST_CHECK_MESSAGE(inferred.starts_with("mr({") && inferred.find(fndsa) != std::string::npos, inferred);
    FlatSigningProvider out_again;
    BOOST_CHECK_EQUAL(ScriptOf(*ParseOne(inferred, keys), 0, DUMMY_SIGNING_PROVIDER, out_again), HexStr(script));
    const auto inferred_desc{InferDescriptor(script, out)};
    BOOST_CHECK_EQUAL(*inferred_desc->MaxP2MRSatisfactionWeight(common::P2MRLeaf::FNDSA), 1608);

    // A leaf of 897 bytes and OP_CHECKFNDSA, pushed another way, is not fndsa(): an address.
    std::vector<unsigned char> odd_leaf{OP_PUSHDATA4, 0x81, 0x03, 0x00, 0x00};
    odd_leaf.insert(odd_leaf.end(), pubkey->Bytes().begin(), pubkey->Bytes().end());
    odd_leaf.push_back(OP_CHECKFNDSA);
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
    const FNDSAPubKey pubkey{*KeyWithDigest(expanded, DERIVED[0].digest)};

    FNDSAKey key;
    KeyOriginInfo origin;
    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetFNDSAKey(pubkey, key));
    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetFNDSAKeyOrigin(pubkey, origin));

    FlatSigningProvider merged;
    merged.Merge(FlatSigningProvider{expanded});
    BOOST_CHECK(merged.GetFNDSAKey(pubkey, key) && key.GetPubKey() == pubkey);
    BOOST_CHECK(merged.GetFNDSAKeyOrigin(pubkey, origin) && origin.path.size() == 5);

    MultiSigningProvider multi;
    multi.AddProvider(std::make_unique<FlatSigningProvider>());
    BOOST_CHECK(!multi.GetFNDSAKey(pubkey, key) && !multi.GetFNDSAKeyOrigin(pubkey, origin));
    multi.AddProvider(std::make_unique<FlatSigningProvider>(merged));
    BOOST_CHECK(multi.GetFNDSAKey(pubkey, key) && multi.GetFNDSAKeyOrigin(pubkey, origin));

    for (const bool hide_secret : {false, true}) {
        for (const bool hide_origin : {false, true}) {
            const HidingSigningProvider hiding{&merged, hide_secret, hide_origin};
            BOOST_CHECK_EQUAL(hiding.GetFNDSAKey(pubkey, key), !hide_secret);
            BOOST_CHECK_EQUAL(hiding.GetFNDSAKeyOrigin(pubkey, origin), !hide_origin);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
