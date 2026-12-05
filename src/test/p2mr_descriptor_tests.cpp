// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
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
// (extendedkey.py, slhdsa.py and p2mr_construct in script.py).
namespace {
//! Master key of BIP 32 test vector 1 (seed 000102030405060708090a0b0c0d0e0f), fingerprint 3442193e.
const std::string XPRV{"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"};
const std::string XPUB{"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"};
//! m/360h/0h/0h, the node above the keys of the pk() leaves.
const std::string ACCOUNT_XPRV{"xprv9yVHuDUH3kuy54UMsBLzePydpRKkcUf7xvwWSoisxEBUmF59Ag6Zb1cMztDYtdwgsrZYoszgjuHMi7iDciEtXVVsuH6zFNudPCSQdxTXTVv"};
const std::string ACCOUNT_XPUB{"xpub6CUeJj1At8UGHYYpyCt11XvNNTAF1wNyL9s7FC8VWZiTe3QHiDQp8ovqr99XLoFyBDeswWE7dRtD5zYkoDmM4464fT98bZCdfTbN2bU7Jar"};
const std::string ACCOUNT_ORIGIN{"[3442193e/360h/0h/0h]"};
//! m/360h/0h, which is above both.
const std::string COIN_XPUB{"xpub6BbsT2qQxnvHmE8BB7vJx1GGFFq1bQrq8KFN8LEkoULHi23BYFDBX7cd2htVbFk6n6HwpSmE2CDtEMB7JeJvp3Gdw7WrAtMxuXoCazbHX2e"};
//! m/360h/0h/1h and m/360h/0h/1h/0h, the node that the SLH-DSA keys are hardened children of.
const std::string MID_XPRV{"xprv9yVHuDUH3kuy7TVU32GQUEPVP1Cxcptn1C7tHUk25wUWuTd4fRtcgVymQk8PLCiKNbmeHodYAXZVrogf6gE3mvaitXhrU8z8qdRiEZJuLiL"};
const std::string MID_XPUB{"xpub6CUeJj1At8UGKwZw93oQqNLDw33T2HcdNR3V5s9deH1VnFxDCyCsEJJFG2s4U2frhhokmd9PjuqJbuLfoUZPyhYnWtKJppoMWkH3gMAghKG"};
const std::string SEED_XPRV{"xprvA1ymxNnFYNwdkM4Ep6Kryctvv2XBjw8BLXvEoDKHKhfSc9wD7eagyzTEQmfgnBGtq9Z3PhQRehdnRUgGc92gXJs6GMyAneLPtaVqyzYDHE6"};
const std::string SEED_XPUB{"xpub6Ey8MtK9NkVvxq8hv7rsLkqfU4Mg9Pr2hkqqbbitt3CRUxGMfBtwXnmiG55YqJbdfsWgTHVan8uXsSVgGnKkw47QnpfjET2Sp31NWYuSDMQ"};
//! The same node as the descriptor prints it: depth 4, child 0h, parent fingerprint 00000000.
const std::string SEED_XPRV_PRINTED{"xprv9zYYzzUWBwGGdxSiWQ4W873C3Bu57kEikY2Xrv4VYoP8vwJ7TixohLakEHEaukNTpCsohhdoeTfJbDqeKf9nmHTAhRqiH4SE1WJAGsAcpVr"};
const std::string SEED_PUBKEY{"03dd25d7405e2ec913bbdfd13fbddc26390332b44e9322e0177d2bf72a71d6efbc"};
const std::string SEED_KEYID{"49bcc858c5010afe1bb0bf6735fe2f05c0aa2420"};
const std::string SEED_CHAINCODE{"362c992a3e52d85dcece454c564ff3264e1d802ad30b7d52bc28031275da81b8"};
const std::string SEED_ORIGIN{"[3442193e/360h/0h/1h/0h]"};
const std::string SLH_PUBLIC{"slh(" + SEED_ORIGIN + SEED_KEYID + ":" + SEED_CHAINCODE + "/*h)"};
//! m/360h/0h/1h/0h/0h, the key that the first SLH-DSA key is made from.
const std::string CHILD0_XPUB{"xpub6FxUVmPwGxaNgF42q86oCKbGRf9oTiHsUBuT2gWPwUr1io4KFdqacJzL6NyyHkd4RTXpoGBWk2GNtNgyY9YgShyjKu9y71fF6s1HZdgaDBJ"};

struct Derived {
    std::string slh;   //!< SLH-DSA public key of m/360h/0h/1h/0h/ih
    std::string script; //!< scriptPubKey of the tree {pk(m/360h/0h/0h/0/i), slh(...)}
    std::string address;
};
const std::vector<Derived> DERIVED{
    {"2ac2f678d870e4a03a9ecd6049150f58adf552823cd5d3004ca7d925eab08914", "522001248f640de9af735859af04dceebb440adffe38c2fe34686fe8957e9a9ad567", "bc1zqyjg7eqdaxhhxkze4uzdem4mgs9dll3cctlrg6r0az2hax5664nscmqy4v"},
    {"371900ad6863e28fc7ee36d866879b1d4227dc34ac24f7a7f176f1914a83410b", "5220d6514d0b9a0adb2d876f708a907884aadc7d53f247b3059dab129694c608b5d2", "bc1z6eg56zu6ptdjmpm0wz9fq7yy4tw865ljg7est8dtz2tff3sgkhfqxjsft3"},
    {"87fac3382ce090d76e167d040582d719758e7727773f04da3f0416facbfc8222", "522004c29cda6eec573195cae7c4a8ca0e7e61e3361de1e83f06b3d1467c22b9c10a", "bc1zqnpfeknwa3tnr9w2ulz23jsw0es7xdsau85r7p4n69r8cg4ecy9qfc6j0j"},
};
const std::string PK_PRIVATE{"pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPRV + "/0/*)"};
const std::string PK_PUBLIC{"pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPUB + "/0/*)"};
const std::string RANGED_PRIVATE{"mr({" + PK_PRIVATE + ",slh(" + XPRV + "/360h/0h/1h/0h/*h)})"};
const std::string RANGED_PUBLIC{"mr({" + PK_PUBLIC + "," + SLH_PUBLIC + "})"};

//! Fixed keys: an x-only secp256k1 key and two SLH-DSA public keys.
const std::string K{"a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"};
const std::string H{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"};
const std::string H2{"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"};
const std::string FIXED{"mr({pk(" + K + "),slh(" + H + ")})"};
const std::string FIXED_SCRIPT{"52205942ee5483cc110e38841d17d046c57d423563caf5a6bd4db73017f0c48fd914"};
const std::string FIXED_ADDRESS{"bc1zt9pwu4yresgsuwyyr5taq3k904pr2c727knt6ndhxqtlp3y0my2qs7y4hz"};
const std::string THREE_LEAVES_SCRIPT{"52208642d55c59e3e910cc3d2f8a512717a052c21b6cad1bd18558ce249f30e1eea5"};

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

SLHDSAPubKey SLHPubKey(const std::string& hex)
{
    const auto bytes{ParseHex(hex)};
    BOOST_REQUIRE_EQUAL(bytes.size(), SLHDSAPubKey::SIZE);
    return SLHDSAPubKey{std::span<const uint8_t, SLHDSAPubKey::SIZE>{bytes}};
}

std::string ScriptOf(const Descriptor& desc, int pos, const SigningProvider& provider, FlatSigningProvider& out, DescriptorCache* cache = nullptr)
{
    std::vector<CScript> scripts;
    BOOST_REQUIRE(desc.Expand(pos, provider, scripts, out, cache));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    return HexStr(scripts[0]);
}

//! Every leaf in the tree proves its place under the Merkle root in the scriptPubKey.
void CheckTree(const FlatSigningProvider& out, const std::string& script_hex, size_t leaves)
{
    const auto script{ParseHex(script_hex)};
    BOOST_REQUIRE_EQUAL(script.size(), 34U);
    const uint256 root{std::span<const unsigned char>{script}.subspan(2)};
    P2MRSpendData tree;
    BOOST_REQUIRE(out.GetP2MRSpendData(root, tree));
    BOOST_CHECK(tree.merkle_root == root);
    BOOST_CHECK_EQUAL(tree.scripts.size(), leaves);
    for (const auto& [leaf, control] : tree.scripts) {
        BOOST_CHECK_EQUAL(leaf.second, int{TAPROOT_LEAF_TAPSCRIPT});
        BOOST_REQUIRE(control.size() >= P2MR_CONTROL_BASE_SIZE && (control.size() - P2MR_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE == 0);
        BOOST_CHECK_EQUAL(control[0], TAPROOT_LEAF_TAPSCRIPT | 1);
        BOOST_CHECK(ComputeP2MRMerkleRoot(control, ComputeTapleafHash(leaf.second, leaf.first)) == root);
    }
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_descriptor_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(fixed_keys)
{
    FlatSigningProvider keys, out;
    const auto desc{ParseOne(FIXED, keys)};
    BOOST_CHECK_EQUAL(NoChecksum(desc->ToString()), FIXED);
    BOOST_CHECK(!desc->IsRange());
    BOOST_CHECK(desc->IsSolvable());
    BOOST_CHECK(desc->IsSingleType());
    BOOST_CHECK(desc->CanSelfExpand());
    BOOST_CHECK(!desc->HavePrivateKeys(keys));
    BOOST_CHECK(keys.keys.empty());

    BOOST_CHECK_EQUAL(ScriptOf(*desc, 0, DUMMY_SIGNING_PROVIDER, out), FIXED_SCRIPT);
    CheckTree(out, FIXED_SCRIPT, 2);
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(ScriptFromHex(FIXED_SCRIPT), dest));
    BOOST_CHECK_EQUAL(EncodeDestination(dest), FIXED_ADDRESS);
    BOOST_CHECK(out.slh_origins.empty() && out.slh_keys.empty());

    // The checksum is accepted, and a wrong one is not.
    FlatSigningProvider unused;
    std::string error;
    BOOST_CHECK_EQUAL(Parse(desc->ToString(), unused, error, /*require_checksum=*/true, /*allow_p2mr=*/true).size(), 1U);
    BOOST_CHECK(Parse(FIXED + "#aaaaaaaa", unused, error, /*require_checksum=*/true, /*allow_p2mr=*/true).empty());

    // Three leaves, the second and third one level deeper.
    const std::string three{"mr({pk(" + K + "),{slh(" + H + "),slh(" + H2 + ")}})"};
    FlatSigningProvider out3;
    const auto desc3{ParseOne(three, keys)};
    BOOST_CHECK_EQUAL(NoChecksum(desc3->ToString()), three);
    BOOST_CHECK_EQUAL(ScriptOf(*desc3, 0, DUMMY_SIGNING_PROVIDER, out3), THREE_LEAVES_SCRIPT);
    CheckTree(out3, THREE_LEAVES_SCRIPT, 3);

    // A fixed SLH-DSA key can carry its origin, which ends up with the signing data.
    const std::string with_origin{"mr({pk(" + K + "),slh([deadbeef/360h/1h/1h/0h/5h]" + H + ")})"};
    FlatSigningProvider out_origin;
    const auto desc_origin{ParseOne(with_origin, keys)};
    BOOST_CHECK_EQUAL(NoChecksum(desc_origin->ToString()), with_origin);
    BOOST_CHECK_EQUAL(ScriptOf(*desc_origin, 0, DUMMY_SIGNING_PROVIDER, out_origin), FIXED_SCRIPT);
    KeyOriginInfo origin;
    BOOST_REQUIRE(out_origin.GetSLHDSAKeyOrigin(SLHPubKey(H), origin));
    BOOST_CHECK_EQUAL(HexStr(origin.fingerprint), "deadbeef");
    const std::vector<uint32_t> path{360 | 0x80000000, 1 | 0x80000000, 1 | 0x80000000, 0x80000000, 5 | 0x80000000};
    BOOST_CHECK(origin.path == path);
    // The apostrophe form of the origin is read too; slh() is always printed with h.
    BOOST_CHECK_EQUAL(NoChecksum(ParseOne("mr({pk(" + K + "),slh([deadbeef/360'/1'/1'/0'/5']" + H + ")})", keys)->ToString()), with_origin);
    BOOST_CHECK_EQUAL(NoChecksum(desc_origin->ToString(/*compat_format=*/true)), with_origin);
}

BOOST_AUTO_TEST_CASE(sizes)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(FIXED, keys)};
    BOOST_CHECK_EQUAL(*desc->ScriptSize(), 34);
    // The larger leaf: the signature with a hash type byte (3 + 7857), the leaf script (1 + 34)
    // and the control block (1 + 33). The number of elements is not counted, as for other types.
    BOOST_CHECK_EQUAL(*desc->MaxSatisfactionWeight(/*use_max_sig=*/true), 7929);
    BOOST_CHECK_EQUAL(*desc->MaxSatisfactionWeight(/*use_max_sig=*/false), 7929);
    BOOST_CHECK_EQUAL(*desc->MaxSatisfactionElems(), 3);
    BOOST_CHECK(desc->GetOutputType() == OutputType::P2MR);

    // With the SLH-DSA leaf one level deeper, its control block is 32 bytes longer.
    const auto deeper{ParseOne("mr({pk(" + K + "),{pk(" + K + "),slh(" + H + ")}})", keys)};
    BOOST_CHECK_EQUAL(*deeper->MaxSatisfactionWeight(/*use_max_sig=*/true), 7929 + 32);
    BOOST_CHECK_EQUAL(*deeper->MaxSatisfactionElems(), 3);
    // Without an SLH-DSA leaf: a Schnorr signature (1 + 65), the script and the control block.
    const std::string k2{"669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0"};
    const auto schnorr_only{ParseOne("mr({pk(" + K + "),pk(" + k2 + ")})", keys)};
    BOOST_CHECK_EQUAL(*schnorr_only->MaxSatisfactionWeight(/*use_max_sig=*/true), 66 + 35 + 34);
}

BOOST_AUTO_TEST_CASE(sizes_by_kind_of_leaf)
{
    using common::P2MRLeaf;
    FlatSigningProvider keys;
    const std::string k2{"669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0"};
    // A Schnorr signature with a hash type byte (1 + 65), or an SLH-DSA signature with one
    // (3 + 7857); the leaf script (1 + 34); the control block (1 + 33).
    const auto desc{ParseOne(FIXED, keys)};
    BOOST_CHECK_EQUAL(*desc->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR), 66 + 35 + 34);
    BOOST_CHECK_EQUAL(*desc->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA), 7860 + 35 + 34);

    // Of several leaves of a kind the deepest one counts: 32 bytes of control block a level.
    const auto deeper{ParseOne("mr({pk(" + K + "),{pk(" + k2 + "),slh(" + H + ")}})", keys)};
    BOOST_CHECK_EQUAL(*deeper->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR), 66 + 35 + 34 + 32);
    BOOST_CHECK_EQUAL(*deeper->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA), 7860 + 35 + 34 + 32);
    const auto schnorr_deeper{ParseOne("mr({slh(" + H + "),{pk(" + K + "),{pk(" + k2 + "),slh(" + k2 + ")}}})", keys)};
    BOOST_CHECK_EQUAL(*schnorr_deeper->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR), 66 + 35 + 34 + 64);
    BOOST_CHECK_EQUAL(*schnorr_deeper->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA), 7860 + 35 + 34 + 64);
    BOOST_CHECK_EQUAL(*schnorr_deeper->MaxSatisfactionWeight(/*use_max_sig=*/true), 7860 + 35 + 34 + 64);

    // A tree without a leaf of the kind is not spent through that kind.
    const auto schnorr_only{ParseOne("mr({pk(" + K + "),pk(" + k2 + ")})", keys)};
    BOOST_CHECK_EQUAL(*schnorr_only->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR), 66 + 35 + 34);
    BOOST_CHECK(!schnorr_only->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA));
    const auto slhdsa_only{ParseOne("mr({slh(" + H + "),slh(" + k2 + ")})", keys)};
    BOOST_CHECK(!slhdsa_only->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR));
    BOOST_CHECK_EQUAL(*slhdsa_only->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA), 7860 + 35 + 34);

    // Other outputs have no leaf of either kind.
    const auto taproot{ParseOne("tr(" + K + ",pk(" + k2 + "))", keys)};
    BOOST_CHECK(taproot->MaxSatisfactionWeight(/*use_max_sig=*/true));
    BOOST_CHECK(!taproot->MaxP2MRSatisfactionWeight(P2MRLeaf::SCHNORR));
    BOOST_CHECK(!taproot->MaxP2MRSatisfactionWeight(P2MRLeaf::SLHDSA));
}

BOOST_AUTO_TEST_CASE(not_parsable)
{
    const std::string xonly2{"669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0"};
    CheckUnparsable("mr(pk(" + K + "))", "mr() needs at least two leaves");
    CheckUnparsable("mr(slh(" + H + "))", "mr() needs at least two leaves");
    CheckUnparsable("mr()", "mr() needs at least two leaves");
    CheckUnparsable("mr({pk(" + K + ")})", "mr(): expected ',' after a leaf");
    CheckUnparsable("mr({pk(" + K + "),slh(" + H + "))", "mr(): expected '}' after a leaf");
    CheckUnparsable("mr(pk(" + K + "),slh(" + H + "))", "mr(): expected ')' after the tree");
    CheckUnparsable("mr({pk(" + K + "),slh(" + H + ")},pk(" + K + "))", "mr(): expected ')' after the tree");
    CheckUnparsable("mr({pk(" + K + "),multi_a(1," + K + "," + xonly2 + ")})", "mr(): only pk() and slh() are allowed as leaves");
    CheckUnparsable("mr({pk(" + K + "),pkh(" + K + ")})", "mr(): only pk() and slh() are allowed as leaves");
    CheckUnparsable("mr({pk(musig(" + K + "," + xonly2 + ")),slh(" + H + ")})", "mr(): musig() is not supported");
    CheckUnparsable("mr({pk(" + XPUB + "/<0;1>/*),slh(" + H + ")})", "mr(): multipath key expressions are not supported");
    CheckUnparsable("mr({pk(" + K + "),slh(" + XPRV + "/<0h;1h>/*h)})", "slh(): multipath key expressions are not supported");

    // An extended public key in slh() would let a quantum computer find the private keys below it.
    CheckUnparsable("mr({pk(" + K + "),slh(" + XPUB + "/0h/*h)})", "slh(): an extended public key is not allowed");
    CheckUnparsable("mr({pk(" + K + "),slh(" + SEED_XPUB + "/*h)})", "slh(): an extended public key is not allowed");
    // The key path has to end with a hardened step.
    CheckUnparsable("mr({pk(" + K + "),slh(" + XPRV + ")})", "slh(): the key path must end with a hardened step");
    CheckUnparsable("mr({pk(" + K + "),slh(" + XPRV + "/0h/*)})", "slh(): the key path must end with a hardened step");
    CheckUnparsable("mr({pk(" + K + "),slh(" + XPRV + "/0h/1)})", "slh(): the key path must end with a hardened step");
    CheckUnparsable("mr({pk(" + K + "),slh(" + SEED_ORIGIN + SEED_KEYID + ":" + SEED_CHAINCODE + "/*)})", "slh(): the key path must end with a hardened step");
    CheckUnparsable("mr({pk(" + K + "),slh(" + SEED_ORIGIN + SEED_KEYID + ":" + SEED_CHAINCODE + ")})", "slh(): the key path must end with a hardened step");
    CheckUnparsable("mr({pk(" + K + "),slh(" + SEED_ORIGIN + SEED_KEYID + ":" + SEED_CHAINCODE + "/1h/*h)})", "slh(): only one step is allowed after the key identifier");
    // The identifier form needs its origin.
    CheckUnparsable("mr({pk(" + K + "),slh(" + SEED_KEYID + ":" + SEED_CHAINCODE + "/*h)})", "slh(): a key identifier needs a key origin");
    // Keys of the wrong size or kind.
    CheckUnparsable("mr({pk(" + K + "),slh()})", "slh(): no key provided");
    CheckUnparsable("mr({pk(" + K + "),slh(" + H.substr(2) + ")})", "slh(): '" + H.substr(2) + "' is not a valid key");
    CheckUnparsable("mr({pk(" + K + "),slh(" + H + "00)})", "slh(): '" + H + "00' is not a valid key");
    CheckUnparsable("mr({pk(" + K + "),slh(" + SEED_ORIGIN + SEED_KEYID + ":" + SEED_CHAINCODE.substr(2) + "/*h)})", "slh(): '" + SEED_KEYID + ":" + SEED_CHAINCODE.substr(2) + "' is not a valid key");
    CheckUnparsable("mr({pk(" + K + "),slh(" + H + "/0h)})", "slh(): a fixed key has no key path");
    CheckUnparsable("mr({pk(" + K + "),slh([deadbeef/0h" + H + ")})", "slh(): key origin: ']' expected");
    CheckUnparsable("mr({pk(" + K + "),slh([deadbe/0h]" + H + ")})", "slh(): Fingerprint is not 4 bytes (6 characters instead of 8 characters)");

    // The deepest tree has 128 levels.
    CheckUnparsable("mr(" + std::string(129, '{') + "pk(" + K + ")" + std::string(129, '}') + ")", "mr() supports at most 128 nesting levels");
    CheckUnparsable("mr({pk(" + K + "),)", "mr(): expected a leaf");
    CheckUnparsable("mr({,slh(" + H + ")})", "mr(): only pk() and slh() are allowed as leaves");
    // Text after the descriptor: refused without a message, as for every other descriptor.
    CheckUnparsable("mr({pk(" + K + "),slh(" + H + ")}))", "");
    CheckUnparsable("mr({pk(" + K + "),slh(" + H + ")}),pk(" + K + ")", "");
    CheckUnparsable("mr({pk(" + K + "),slh(" + H + ")})x", "'mr({pk(" + K + "),slh(" + H + ")})x' is not a valid descriptor function");

    // mr() is a top level function, and slh() exists only inside it.
    for (const std::string& outer : {std::string{"sh("}, std::string{"wsh("}, std::string{"sh(wsh("}, "tr(" + K + ","}) {
        const std::string desc{outer + FIXED + std::string(std::ranges::count(outer, '('), ')')};
        FlatSigningProvider keys;
        std::string error;
        BOOST_CHECK_MESSAGE(Parse(desc, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true).empty(), desc);
    }
    CheckUnparsable("slh(" + H + ")", "'slh(" + H + ")' is not a valid descriptor function");
    for (const std::string& desc : {"wsh(slh(" + H + "))", "sh(slh(" + H + "))", "tr(" + K + ",slh(" + H + "))", "tr(" + K + ",{pk(" + K + "),slh(" + H + ")})"}) {
        FlatSigningProvider keys;
        std::string error;
        BOOST_CHECK_MESSAGE(Parse(desc, keys, error, /*require_checksum=*/false, /*allow_p2mr=*/true).empty(), desc);
    }
}

BOOST_AUTO_TEST_CASE(not_parsed_unless_allowed)
{
    // Without the option, mr() is what it is in Bitcoin Core v32.1: an unknown function.
    FlatSigningProvider keys;
    std::string error, unknown_error;
    BOOST_CHECK(Parse(FIXED, keys, error).empty());
    BOOST_CHECK(Parse("zz" + FIXED.substr(2), keys, unknown_error).empty());
    BOOST_CHECK_EQUAL(error, "'" + FIXED + "' is not a valid descriptor function");
    BOOST_CHECK_EQUAL(unknown_error, "'zz" + FIXED.substr(2) + "' is not a valid descriptor function");
    BOOST_CHECK(Parse(RANGED_PRIVATE, keys, error).empty());
    BOOST_CHECK(keys.keys.empty());
}

BOOST_AUTO_TEST_CASE(derived_keys)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    BOOST_CHECK(desc->IsRange());
    BOOST_CHECK(desc->IsSolvable());
    BOOST_CHECK(!desc->CanSelfExpand());
    BOOST_CHECK(desc->HavePrivateKeys(keys));
    // The private key of the node above the SLH-DSA keys is kept under its key identifier.
    BOOST_CHECK(keys.keys.contains(CKeyID{uint160{ParseHex(SEED_KEYID)}}));
    // Without it the private keys are not all there, although the one of pk() is.
    FlatSigningProvider without_node{keys};
    BOOST_CHECK_EQUAL(without_node.keys.erase(CKeyID{uint160{ParseHex(SEED_KEYID)}}), 1U);
    BOOST_CHECK(!without_node.keys.empty());
    BOOST_CHECK(!desc->HavePrivateKeys(without_node));
    {
        // The same for a fixed SLH-DSA key, whose private key is asked for by its public key.
        FlatSigningProvider fixed_keys, expanded;
        desc->ExpandPrivate(0, keys, expanded);
        BOOST_REQUIRE(expanded.slh_keys.contains(SLHPubKey(DERIVED[0].slh)));
        const auto fixed{ParseOne("mr({" + PK_PRIVATE + ",slh(" + DERIVED[0].slh + ")})", fixed_keys)};
        BOOST_CHECK(!fixed_keys.keys.empty());
        BOOST_CHECK(!fixed->HavePrivateKeys(fixed_keys));
        fixed_keys.slh_keys = expanded.slh_keys;
        BOOST_CHECK(fixed->HavePrivateKeys(fixed_keys));
    }

    const std::vector<uint32_t> seed_path{360 | 0x80000000, 0x80000000, 1 | 0x80000000, 0x80000000};
    for (int i{0}; i < 3; ++i) {
        FlatSigningProvider out;
        BOOST_CHECK_EQUAL(ScriptOf(*desc, i, keys, out), DERIVED[i].script);
        CheckTree(out, DERIVED[i].script, 2);
        CTxDestination dest;
        BOOST_REQUIRE(ExtractDestination(ScriptFromHex(DERIVED[i].script), dest));
        BOOST_CHECK_EQUAL(EncodeDestination(dest), DERIVED[i].address);

        // The origin of the SLH-DSA key: the master fingerprint and the whole path.
        KeyOriginInfo origin;
        BOOST_REQUIRE(out.GetSLHDSAKeyOrigin(SLHPubKey(DERIVED[i].slh), origin));
        BOOST_CHECK_EQUAL(HexStr(origin.fingerprint), "3442193e");
        auto path{seed_path};
        path.push_back(i | 0x80000000);
        BOOST_CHECK(origin.path == path);
        // Expanding gives no private key; ExpandPrivate does.
        BOOST_CHECK(out.slh_keys.empty());
        desc->ExpandPrivate(i, keys, out);
        SLHDSAKey key;
        BOOST_REQUIRE(out.GetSLHDSAKey(SLHPubKey(DERIVED[i].slh), key));
        BOOST_CHECK(key.GetPubKey() == SLHPubKey(DERIVED[i].slh));
        BOOST_CHECK_EQUAL(out.slh_keys.size(), 1U);
        // For a signer that signs through the Schnorr leaf: the private key of pk() alone.
        FlatSigningProvider schnorr_only;
        desc->ExpandPrivateWithoutSLHDSA(i, keys, schnorr_only);
        BOOST_CHECK(schnorr_only.slh_keys.empty());
        BOOST_CHECK_EQUAL(schnorr_only.keys.size(), 1U);
        BOOST_CHECK(schnorr_only.keys == out.keys);
    }

    {
        // A signing provider that answers with another key than the node's gives nothing.
        FlatSigningProvider wrong, out;
        wrong.keys.emplace(CKeyID{uint160{ParseHex(SEED_KEYID)}}, DecodeExtKey(MID_XPRV).key);
        std::vector<CScript> scripts;
        BOOST_CHECK(!desc->Expand(0, wrong, scripts, out));
        desc->ExpandPrivate(0, wrong, out);
        BOOST_CHECK(scripts.empty() && out.slh_keys.empty() && out.slh_origins.empty());
        // And nothing for a position that is not one. (The key in pk() is a fixed one here:
        // an extended key does not take a negative position.)
        FlatSigningProvider fixed_pk_keys;
        const auto fixed_pk{ParseOne("mr({pk(" + K + "),slh(" + XPRV + "/360h/0h/1h/0h/*h)})", fixed_pk_keys)};
        BOOST_CHECK(fixed_pk->Expand(0, fixed_pk_keys, scripts, out));
        scripts.clear();
        out = FlatSigningProvider{};
        BOOST_CHECK(!fixed_pk->Expand(-1, fixed_pk_keys, scripts, out));
        fixed_pk->ExpandPrivate(-1, fixed_pk_keys, out);
        BOOST_CHECK(scripts.empty() && out.slh_keys.empty() && out.slh_origins.empty());
    }

    // The same keys from a private key further down the path, with or without its origin.
    for (const std::string& slh : {"slh([3442193e/360h/0h/1h]" + MID_XPRV + "/0h/*h)", "slh(" + SEED_ORIGIN + SEED_XPRV + "/*h)", "slh(" + SEED_ORIGIN + SEED_XPRV_PRINTED + "/*h)", "slh(" + XPRV + "/360'/0'/1'/0'/*')"}) {
        FlatSigningProvider other_keys, out;
        const auto other{ParseOne("mr({" + PK_PRIVATE + "," + slh + "})", other_keys)};
        BOOST_CHECK_EQUAL(NoChecksum(other->ToString()), RANGED_PUBLIC);
        BOOST_CHECK_EQUAL(ScriptOf(*other, 1, other_keys, out), DERIVED[1].script);
    }
    {
        // Without an origin, the fingerprint is that of the key that was given.
        FlatSigningProvider other_keys, out;
        const auto other{ParseOne("mr({pk(" + K + "),slh(" + MID_XPRV + "/0h/*h)})", other_keys)};
        BOOST_CHECK_EQUAL(NoChecksum(other->ToString()), "mr({pk(" + K + "),slh([c337bbdf/0h]" + SEED_KEYID + ":" + SEED_CHAINCODE + "/*h)})");
        ScriptOf(*other, 2, other_keys, out);
        BOOST_CHECK(out.slh_origins.contains(SLHPubKey(DERIVED[2].slh)));
    }
    {
        // One key, not a range.
        FlatSigningProvider other_keys, out;
        const auto single{ParseOne("mr({pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPRV + "/0/2),slh(" + XPRV + "/360h/0h/1h/0h/2h)})", other_keys)};
        BOOST_CHECK(!single->IsRange());
        BOOST_CHECK_EQUAL(NoChecksum(single->ToString()), "mr({pk(" + ACCOUNT_ORIGIN + ACCOUNT_XPUB + "/0/2),slh(" + SEED_ORIGIN + SEED_KEYID + ":" + SEED_CHAINCODE + "/2h)})");
        BOOST_CHECK_EQUAL(ScriptOf(*single, 0, other_keys, out), DERIVED[2].script);
        BOOST_CHECK(out.slh_origins.contains(SLHPubKey(DERIVED[2].slh)));
    }
}

BOOST_AUTO_TEST_CASE(strings_show_no_public_key_above_an_slhdsa_key)
{
    FlatSigningProvider keys;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};

    const std::string pub{NoChecksum(desc->ToString())};
    BOOST_CHECK_EQUAL(pub, RANGED_PUBLIC);
    std::string normalized;
    BOOST_REQUIRE(desc->ToNormalizedString(keys, normalized));
    BOOST_CHECK_EQUAL(NoChecksum(normalized), RANGED_PUBLIC);
    BOOST_CHECK_EQUAL(NoChecksum(desc->ToCanonicalString()), RANGED_PUBLIC);

    // The slh() part of every public form: no extended key, and not the public key of the node.
    for (const std::string& str : {pub, normalized, desc->ToString(/*compat_format=*/true), desc->ToCanonicalString()}) {
        const std::string slh{str.substr(str.find("slh("))};
        BOOST_CHECK_MESSAGE(slh.find("xpub") == std::string::npos && slh.find("xprv") == std::string::npos, slh);
        BOOST_CHECK(str.find(SEED_PUBKEY) == std::string::npos && str.find(SEED_PUBKEY.substr(2)) == std::string::npos);
        BOOST_CHECK(str.find(SEED_XPUB) == std::string::npos && str.find(XPUB) == std::string::npos);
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
    BOOST_CHECK_EQUAL(NoChecksum(priv), "mr({" + PK_PRIVATE + ",slh(" + SEED_ORIGIN + SEED_XPRV_PRINTED + "/*h)})");
    FlatSigningProvider keys_again, out;
    const auto again{ParseOne(priv, keys_again)};
    BOOST_CHECK_EQUAL(NoChecksum(again->ToString()), RANGED_PUBLIC);
    BOOST_CHECK_EQUAL(ScriptOf(*again, 0, keys_again, out), DERIVED[0].script);

    // Without the private keys there is no private form.
    FlatSigningProvider none;
    const auto public_desc{ParseOne(RANGED_PUBLIC, none)};
    BOOST_CHECK(none.keys.empty());
    BOOST_CHECK_EQUAL(NoChecksum(public_desc->ToString()), RANGED_PUBLIC);
    BOOST_CHECK(!public_desc->HavePrivateKeys(none));
    BOOST_CHECK(!public_desc->ToPrivateString(none, priv));
    BOOST_CHECK_EQUAL(NoChecksum(priv), RANGED_PUBLIC);
    // With them, the public form works like the private one.
    BOOST_CHECK(public_desc->HavePrivateKeys(keys));
    FlatSigningProvider out_public;
    BOOST_CHECK_EQUAL(ScriptOf(*public_desc, 2, keys, out_public), DERIVED[2].script);
}

BOOST_AUTO_TEST_CASE(public_form_expands_from_the_cache_only)
{
    FlatSigningProvider keys, none;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    const auto public_desc{ParseOne(RANGED_PUBLIC, none)};

    // No private key and no cache: the SLH-DSA keys are made from hardened children, so they
    // cannot be derived, although the key of the pk() leaf can.
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_CHECK(!public_desc->Expand(0, DUMMY_SIGNING_PROVIDER, scripts, out));
    BOOST_CHECK(scripts.empty() && out.slh_origins.empty() && out.mr_trees.empty());
    DescriptorCache empty;
    BOOST_CHECK(!public_desc->ExpandFromCache(0, empty, scripts, out));

    DescriptorCache cache;
    for (int i{0}; i < 2; ++i) {
        FlatSigningProvider unused;
        BOOST_CHECK_EQUAL(ScriptOf(*desc, i, keys, unused, &cache), DERIVED[i].script);
    }
    SLHDSAPubKey cached;
    BOOST_REQUIRE(cache.GetCachedSLHDSAPubKey(/*key_exp_pos=*/1, /*der_index=*/1, cached));
    BOOST_CHECK(cached == SLHPubKey(DERIVED[1].slh));
    BOOST_CHECK(!cache.GetCachedSLHDSAPubKey(/*key_exp_pos=*/1, /*der_index=*/2, cached));
    BOOST_CHECK(!cache.GetCachedSLHDSAPubKey(/*key_exp_pos=*/0, /*der_index=*/1, cached));
    BOOST_CHECK_EQUAL(cache.GetCachedSLHDSAPubKeys().at(1).size(), 2U);

    for (int i{0}; i < 2; ++i) {
        FlatSigningProvider from_cache;
        BOOST_REQUIRE(public_desc->ExpandFromCache(i, cache, scripts, from_cache));
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        BOOST_CHECK_EQUAL(HexStr(scripts[0]), DERIVED[i].script);
        CheckTree(from_cache, DERIVED[i].script, 2);
        BOOST_CHECK(from_cache.slh_origins.contains(SLHPubKey(DERIVED[i].slh)));
        BOOST_CHECK(from_cache.slh_keys.empty());
    }
    // An index that was never derived is not in the cache.
    BOOST_CHECK(!public_desc->ExpandFromCache(2, cache, scripts, out));

    // Merging caches: new keys are added and reported, a different key for the same place is refused.
    DescriptorCache merged;
    DescriptorCache diff{merged.MergeAndDiff(cache)};
    BOOST_CHECK_EQUAL(diff.GetCachedSLHDSAPubKeys().at(1).size(), 2U);
    BOOST_REQUIRE(merged.GetCachedSLHDSAPubKey(1, 0, cached));
    BOOST_CHECK(cached == SLHPubKey(DERIVED[0].slh));
    BOOST_CHECK(merged.MergeAndDiff(cache).GetCachedSLHDSAPubKeys().empty());
    DescriptorCache conflicting;
    conflicting.CacheSLHDSAPubKey(1, 0, SLHPubKey(DERIVED[2].slh));
    BOOST_CHECK_THROW(merged.MergeAndDiff(conflicting), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(inferred_from_the_tree)
{
    FlatSigningProvider keys, out;
    const std::string with_origin{"mr({pk(" + K + "),slh([deadbeef/360h/1h/1h/0h/5h]" + H + ")})"};
    const auto desc{ParseOne(with_origin, keys)};
    const CScript script{ScriptFromHex(ScriptOf(*desc, 0, DUMMY_SIGNING_PROVIDER, out))};

    // The order of the two leaves does not change the script, and inference may give either.
    // The key in pk() gets the origin that expanding a fixed key records: its own fingerprint.
    const std::string inferred{NoChecksum(InferDescriptor(script, out)->ToString())};
    const std::string pk{"pk([c6581aca]" + K + ")"}, slh{"slh([deadbeef/360h/1h/1h/0h/5h]" + H + ")"};
    BOOST_CHECK_MESSAGE(inferred == "mr({" + pk + "," + slh + "})" || inferred == "mr({" + slh + "," + pk + "})", inferred);
    FlatSigningProvider out_again;
    BOOST_CHECK_EQUAL(ScriptOf(*ParseOne(inferred, keys), 0, DUMMY_SIGNING_PROVIDER, out_again), HexStr(script));

    // Three leaves at two depths.
    FlatSigningProvider out3, out3_again;
    const auto desc3{ParseOne("mr({pk(" + K + "),{slh(" + H + "),slh(" + H2 + ")}})", keys)};
    const CScript script3{ScriptFromHex(ScriptOf(*desc3, 0, DUMMY_SIGNING_PROVIDER, out3))};
    const std::string inferred3{NoChecksum(InferDescriptor(script3, out3)->ToString())};
    BOOST_CHECK_EQUAL(std::ranges::count(inferred3, '{'), 2);
    BOOST_CHECK_EQUAL(ScriptOf(*ParseOne(inferred3, keys), 0, DUMMY_SIGNING_PROVIDER, out3_again), HexStr(script3));

    // A tree that is not known, or the tree of another output: an address.
    const std::string addr{"addr(" + FIXED_ADDRESS + ")"};
    BOOST_CHECK_EQUAL(NoChecksum(InferDescriptor(script, DUMMY_SIGNING_PROVIDER)->ToString()), addr);
    BOOST_CHECK_EQUAL(NoChecksum(InferDescriptor(script, out3)->ToString()), addr);

    // The tree of another Merkle root under this one, and a tree of one leaf: an address.
    FlatSigningProvider mismatched;
    mismatched.mr_trees[uint256{std::span<const unsigned char>{script}.subspan(2)}] = out3.mr_trees.begin()->second;
    BOOST_CHECK_EQUAL(NoChecksum(InferDescriptor(script, mismatched)->ToString()), addr);
    FlatSigningProvider single;
    const std::vector<unsigned char> single_leaf{ParseHex("20" + K + "ac")};
    const auto single_tree{*Assert(BuildP2MRTree({{0, single_leaf, TAPROOT_LEAF_TAPSCRIPT}}))};
    single.mr_trees[single_tree.merkle_root] = single_tree;
    BOOST_CHECK(NoChecksum(InferDescriptor(GetScriptForDestination(WitnessV2P2MR{single_tree.merkle_root}), single)->ToString()).starts_with("addr("));
    // A script that is in the tree at two depths has one control block, which is not enough to
    // find the tree again.
    FlatSigningProvider twice, out_twice;
    const auto desc_twice{ParseOne("mr({pk(" + K + "),{pk(" + K + "),slh(" + H + ")}})", keys)};
    const CScript script_twice{ScriptFromHex(ScriptOf(*desc_twice, 0, DUMMY_SIGNING_PROVIDER, twice))};
    BOOST_CHECK_EQUAL(twice.mr_trees.begin()->second.scripts.size(), 2U);
    BOOST_CHECK(NoChecksum(InferDescriptor(script_twice, twice)->ToString()).starts_with("addr("));
    // A key in OP_CHECKSIG that is not on the curve: an address.
    FlatSigningProvider off_curve;
    const auto off_curve_tree{*Assert(BuildP2MRTree({{1, ParseHex("20" + std::string(64, '0') + "ac"), TAPROOT_LEAF_TAPSCRIPT}, {1, ParseHex("20" + H + "7f"), TAPROOT_LEAF_TAPSCRIPT}}))};
    off_curve.mr_trees[off_curve_tree.merkle_root] = off_curve_tree;
    const CScript off_curve_script{GetScriptForDestination(WitnessV2P2MR{off_curve_tree.merkle_root})};
    BOOST_CHECK(NoChecksum(InferDescriptor(off_curve_script, off_curve)->ToString()).starts_with("addr("));
    // The same tree with a key that is on the curve is described.
    const auto on_curve_tree{*Assert(BuildP2MRTree({{1, ParseHex("20" + K + "ac"), TAPROOT_LEAF_TAPSCRIPT}, {1, ParseHex("20" + H + "7f"), TAPROOT_LEAF_TAPSCRIPT}}))};
    off_curve.mr_trees[on_curve_tree.merkle_root] = on_curve_tree;
    BOOST_CHECK(NoChecksum(InferDescriptor(GetScriptForDestination(WitnessV2P2MR{on_curve_tree.merkle_root}), off_curve)->ToString()).starts_with("mr({"));

    // The two scripts under another leaf version are not pk() and slh(): an address.
    for (const auto& [pk_version, slh_version] : {std::pair{0xc2, 0xc0}, std::pair{0xc0, 0xc2}}) {
        FlatSigningProvider other_version;
        const auto tree{*Assert(BuildP2MRTree({{1, ParseHex("20" + K + "ac"), pk_version}, {1, ParseHex("20" + H + "7f"), slh_version}}))};
        other_version.mr_trees[tree.merkle_root] = tree;
        BOOST_CHECK(NoChecksum(InferDescriptor(GetScriptForDestination(WitnessV2P2MR{tree.merkle_root}), other_version)->ToString()).starts_with("addr("));
    }

    // A leaf that is neither pk() nor slh(): an address too.
    FlatSigningProvider odd;
    const std::vector<unsigned char> leaf_true{OP_TRUE};
    const std::vector<unsigned char> leaf_pk{ParseHex("20" + K + "ac")};
    const uint256 hash_true{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_true)}, hash_pk{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_pk)};
    std::vector<unsigned char> control_true{TAPROOT_LEAF_TAPSCRIPT | 1}, control_pk{TAPROOT_LEAF_TAPSCRIPT | 1};
    control_true.insert(control_true.end(), hash_pk.begin(), hash_pk.end());
    control_pk.insert(control_pk.end(), hash_true.begin(), hash_true.end());
    P2MRSpendData tree;
    tree.merkle_root = ComputeP2MRMerkleRoot(control_true, hash_true);
    tree.scripts[{leaf_true, TAPROOT_LEAF_TAPSCRIPT}] = control_true;
    tree.scripts[{leaf_pk, TAPROOT_LEAF_TAPSCRIPT}] = control_pk;
    odd.mr_trees[tree.merkle_root] = tree;
    const CScript odd_script{GetScriptForDestination(WitnessV2P2MR{tree.merkle_root})};
    BOOST_CHECK(NoChecksum(InferDescriptor(odd_script, odd)->ToString()).starts_with("addr("));
    // With one of the two leaves missing, the tree is not complete.
    tree.scripts.erase(std::pair<std::vector<unsigned char>, int>{leaf_true, TAPROOT_LEAF_TAPSCRIPT});
    tree.scripts[{ParseHex("20" + H + "7f"), TAPROOT_LEAF_TAPSCRIPT}] = control_true;
    odd.mr_trees[tree.merkle_root] = tree;
    BOOST_CHECK(NoChecksum(InferDescriptor(odd_script, odd)->ToString()).starts_with("addr("));
}

BOOST_AUTO_TEST_CASE(pk_key_above_slh_keys_refused)
{
    // A quantum computer finds the private key of every public key that is shown, and from an
    // extended private key every key below it. So the key in pk(), whose public key is in the
    // script and in the descriptor, must not be the node of the slh() keys or above it; and not
    // below it either, where the keys that the SLH-DSA keys are made from are.
    const std::string error{"mr(): the key in pk() must not be above, at or below the node of the slh() keys"};
    const std::string slh_private{"slh(" + XPRV + "/360h/0h/1h/0h/*h)"};
    for (const std::string& slh : {slh_private, SLH_PUBLIC, "slh(" + XPRV + "/360h/0h/1h/0h/7h)", "slh([3442193e/360h/0h/1h/0h/7h]" + H + ")"}) {
        // The master key, with and without private key, in both orders.
        CheckUnparsable("mr({pk(" + XPRV + "/360h/0h/0h/0/*)," + slh + "})", error);
        CheckUnparsable("mr({pk(" + XPUB + "/360h/0h/0h/0/*)," + slh + "})", error);
        CheckUnparsable("mr({" + slh + ",pk(" + XPUB + "/360h/0h/0h/0/*)})", error);
        CheckUnparsable("mr({pk(" + K + "),{" + slh + ",pk(" + XPUB + "/360h/0h/0h/0/*)}})", error);
        // A key between the master key and the node, known by its origin.
        CheckUnparsable("mr({pk([3442193e/360h/0h]" + COIN_XPUB + "/0h/0/*)," + slh + "})", error);
        CheckUnparsable("mr({pk([3442193e/360h/0h/1h]" + MID_XPUB + "/5/*)," + slh + "})", error);
        // The node itself, and a key below it.
        CheckUnparsable("mr({pk(" + SEED_ORIGIN + SEED_XPUB + "/0/*)," + slh + "})", error);
        CheckUnparsable("mr({pk([3442193e/360h/0h/1h/0h/7h]" + CHILD0_XPUB + ")," + slh + "})", error);
        CheckUnparsable("mr({pk([3442193e/360h/0h/1h/0h/7h/1]" + K + ")," + slh + "})", error);
    }
    // Known by the key and not by an origin: the node of the public form, as an extended key and
    // as the key alone, and every key on the path of the private form.
    CheckUnparsable("mr({pk(" + SEED_XPUB + "/0/*)," + SLH_PUBLIC + "})", error);
    CheckUnparsable("mr({pk(" + SEED_PUBKEY.substr(2) + ")," + SLH_PUBLIC + "})", error);
    CheckUnparsable("mr({pk([aaaaaaaa/1h]" + MID_XPUB + "/5/*),slh([3442193e/360h/0h/1h]" + MID_XPRV + "/0h/*h)})", error);
    CheckUnparsable("mr({pk([aaaaaaaa/1h]" + MID_XPUB + "/5/*),slh(" + MID_XPRV + "/0h/*h)})", error);
    CheckUnparsable("mr({pk([aaaaaaaa/1h]" + SEED_XPUB + "/5/*),slh([bbbbbbbb/2h]" + MID_XPRV + "/0h/*h)})", error);
    // A key between the given private key and the node, with an origin that says nothing.
    CheckUnparsable("mr({pk([aaaaaaaa/1h]" + MID_XPUB + "/5/*)," + slh_private + "})", error);
    CheckUnparsable("mr({pk(" + COIN_XPUB + "/0h/0/*)," + slh_private + "})", error);
    // Known by the origin that the private key of slh() starts, although another one was given.
    CheckUnparsable("mr({pk([c337bbdf/0h/3h]" + K + "),slh([3442193e/360h/0h/1h]" + MID_XPRV + "/0h/*h)})", error);

    // Not refused: a key beside the node (the vectors of this file), a key with another master
    // key, and a key without an origin that is none of the above.
    FlatSigningProvider keys;
    ParseOne(RANGED_PUBLIC, keys);
    ParseOne("mr({pk([3442193f/360h/0h]" + ACCOUNT_XPUB + "/0/*)," + SLH_PUBLIC + "})", keys);
    ParseOne("mr({pk(" + ACCOUNT_XPUB + "/0/*)," + SLH_PUBLIC + "})", keys);
    ParseOne("mr({pk([3442193e/360h/0h/1h/1h]" + K + ")," + SLH_PUBLIC + "})", keys);
    // Two slh() leaves may share a node; only pk() shows a public key.
    ParseOne("mr({" + slh_private + "," + slh_private + "})", keys);
}

BOOST_AUTO_TEST_CASE(pk_key_related_to_slh_keys_through_another_extended_key_refused)
{
    // The same relations, where the two leaves name the keys by different extended keys and no
    // key origin tells. What tells is the key that an extended key gives on its path, and the
    // fingerprint of the key above it that every extended key carries.
    const std::string error{"mr(): the key in pk() must not be above, at or below the node of the slh() keys"};
    const CExtKey a{DecodeExtKey(XPRV)};
    CExtKey b, c, d, e, f;
    BOOST_REQUIRE(a.Derive(b, 0) && b.Derive(c, 5) && b.Derive(d, 1) && a.Derive(e, 0x80000000U) && e.Derive(e, 2) && a.Derive(f, 9));
    const auto pub{[](const CExtKey& key) { return EncodeExtPubKey(key.Neuter()); }};
    const auto prv{[](const CExtKey& key) { return EncodeExtKey(key); }};
    const CKeyID b_id{b.key.GetPubKey().GetID()};
    const std::string b_fingerprint{HexStr(b_id.fingerprint())};
    const std::string b_public{"slh([" + b_fingerprint + "]" + HexStr(b_id) + ":" + HexStr(b.chaincode) + "/*h)"};

    // The key of pk() is the node: the last key on the path of the extended key in pk().
    CheckUnparsable("mr({pk(" + pub(a) + "/0/1),slh(" + prv(d) + "/*h)})", error);
    CheckUnparsable("mr({pk(" + pub(a) + "/0)," + b_public + "})", error);
    CheckUnparsable("mr({slh(" + prv(e) + "/*h),pk(" + prv(a) + "/0h/2)})", error);
    // A key on that path is the node, and the keys of pk() are below it.
    CheckUnparsable("mr({pk(" + pub(a) + "/0/3/*)," + b_public + "})", error);
    // The extended key in pk() is the key above the one given in slh().
    CheckUnparsable("mr({pk(" + pub(a) + "/1/*),slh(" + prv(b) + "/*h)})", error);
    CheckUnparsable("mr({pk(" + pub(a) + "/1/*),slh(" + prv(b) + "/4h/*h)})", error);
    // The extended key in pk() is a key right below the node.
    CheckUnparsable("mr({pk(" + pub(c) + "/*),slh(" + prv(b) + "/*h)})", error);
    CheckUnparsable("mr({pk(" + pub(c) + ")," + b_public + "})", error);
    CheckUnparsable("mr({pk(" + pub(c) + "/*),slh(" + prv(a) + "/0/*h)})", error);
    // A key origin in pk() that starts at the node, where slh() gives the place of the node
    // from the master key.
    const std::string seed_fingerprint{HexStr(DecodeExtPubKey(SEED_XPUB).pubkey.GetID().fingerprint())};
    CheckUnparsable("mr({pk([" + seed_fingerprint + "/5]" + K + ")," + SLH_PUBLIC + "})", error);
    CheckUnparsable("mr({pk([" + seed_fingerprint + "]" + K + ")," + SLH_PUBLIC + "})", error);
    CheckUnparsable("mr({pk([" + b_fingerprint + "/5]" + K + "),slh(" + prv(a) + "/0/*h)})", error);

    // Not refused: a key beside the node. Here it is below the key given in slh(), on another
    // path than the node, as the keys of the wallet are below its master key.
    FlatSigningProvider keys;
    ParseOne("mr({pk(" + pub(f) + "/*),slh(" + prv(a) + "/0/*h)})", keys);
    ParseOne("mr({pk([" + HexStr(a.key.GetPubKey().GetID().fingerprint()) + "/9]" + K + "),slh(" + prv(a) + "/0/*h)})", keys);
    ParseOne("mr({pk(" + pub(a) + "/9/*),slh(" + prv(c) + "/*h)})", keys);
}

BOOST_AUTO_TEST_CASE(signing_providers)
{
    FlatSigningProvider keys, expanded;
    const auto desc{ParseOne(RANGED_PRIVATE, keys)};
    const CScript script{ScriptFromHex(ScriptOf(*desc, 0, keys, expanded))};
    desc->ExpandPrivate(0, keys, expanded);
    const uint256 root{std::span<const unsigned char>{script}.subspan(2)};
    const SLHDSAPubKey pubkey{SLHPubKey(DERIVED[0].slh)};

    P2MRSpendData tree;
    SLHDSAKey key;
    KeyOriginInfo origin;
    // Nothing in a provider that has nothing.
    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetP2MRSpendData(root, tree));
    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetSLHDSAKey(pubkey, key));
    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetSLHDSAKeyOrigin(pubkey, origin));

    // Merge carries all three.
    FlatSigningProvider merged;
    merged.Merge(FlatSigningProvider{expanded});
    BOOST_CHECK(merged.GetP2MRSpendData(root, tree) && tree.scripts.size() == 2);
    BOOST_CHECK(merged.GetSLHDSAKey(pubkey, key) && key.GetPubKey() == pubkey);
    BOOST_CHECK(merged.GetSLHDSAKeyOrigin(pubkey, origin) && origin.path.size() == 5);

    // A provider of several providers asks each of them.
    MultiSigningProvider multi;
    multi.AddProvider(std::make_unique<FlatSigningProvider>());
    BOOST_CHECK(!multi.GetP2MRSpendData(root, tree) && !multi.GetSLHDSAKey(pubkey, key) && !multi.GetSLHDSAKeyOrigin(pubkey, origin));
    multi.AddProvider(std::make_unique<FlatSigningProvider>(merged));
    BOOST_CHECK(multi.GetP2MRSpendData(root, tree) && multi.GetSLHDSAKey(pubkey, key) && multi.GetSLHDSAKeyOrigin(pubkey, origin));

    // The hiding provider hides the key and the origin when asked to, never the tree.
    for (const bool hide_secret : {false, true}) {
        for (const bool hide_origin : {false, true}) {
            const HidingSigningProvider hiding{&merged, hide_secret, hide_origin};
            BOOST_CHECK(hiding.GetP2MRSpendData(root, tree));
            BOOST_CHECK_EQUAL(hiding.GetSLHDSAKey(pubkey, key), !hide_secret);
            BOOST_CHECK_EQUAL(hiding.GetSLHDSAKeyOrigin(pubkey, origin), !hide_origin);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
