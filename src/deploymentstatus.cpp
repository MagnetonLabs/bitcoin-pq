// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <deploymentstatus.h>

#include <consensus/params.h>
#include <util/check.h>
#include <versionbits.h>

#include <cstdint>
#include <type_traits>

/* Basic sanity checking for BuriedDeployment/DeploymentPos enums and
 * ValidDeployment check */

static_assert(ValidDeployment(Consensus::DEPLOYMENT_TESTDUMMY), "sanity check of DeploymentPos failed (TESTDUMMY not valid)");
static_assert(!ValidDeployment(Consensus::MAX_VERSION_BITS_DEPLOYMENTS), "sanity check of DeploymentPos failed (MAX value considered valid)");
static_assert(!ValidDeployment(static_cast<Consensus::BuriedDeployment>(Consensus::DEPLOYMENT_TESTDUMMY)), "sanity check of BuriedDeployment failed (overlaps with DeploymentPos)");

/* ValidDeployment only checks upper bounds for ensuring validity.
 * This checks that the lowest possible value or the type is also a
 * (specific) valid deployment so that lower bounds don't need to be checked.
 */

template<typename T, T x>
static constexpr bool is_minimum()
{
    using U = std::underlying_type_t<T>;
    return x == std::numeric_limits<U>::min();
}

static_assert(is_minimum<Consensus::BuriedDeployment, Consensus::DEPLOYMENT_HEIGHTINCB>(), "heightincb is not minimum value for BuriedDeployment");
static_assert(is_minimum<Consensus::DeploymentPos, Consensus::DEPLOYMENT_TESTDUMMY>(), "testdummy is not minimum value for DeploymentPos");

PQSunsetPhase GetPQSunsetPhase(const CBlockIndex* pindexPrev, const Consensus::Params& params, VersionBitsCache& versionbitscache)
{
    // Where the deployment can never be active, which is the default on every network, the answer
    // needs neither the version bits cache nor its lock.
    if (!DeploymentEnabled(params, Consensus::DEPLOYMENT_PQ_SUNSET)) return PQSunsetPhase::NONE;
    // The genesis block is in no phase. A node checks it when it starts and again when it
    // reindexes, so a rule for it would have to agree in both; with no phase, it does.
    if (pindexPrev == nullptr) return PQSunsetPhase::NONE;
    if (!DeploymentActiveAfter(pindexPrev, params, Consensus::DEPLOYMENT_PQ, versionbitscache) ||
        !DeploymentActiveAfter(pindexPrev, params, Consensus::DEPLOYMENT_PQ_SUNSET, versionbitscache)) {
        return PQSunsetPhase::NONE;
    }
    const int64_t height{int64_t{pindexPrev->nHeight} + 1};
    // The first block for which pqsunset is active (0 for an always active deployment).
    const int active_since{*Assert(versionbitscache.Info(*pindexPrev, params, Consensus::DEPLOYMENT_PQ_SUNSET).active_since)};
    const int64_t blocks_active{height - active_since};
    if (blocks_active >= int64_t{params.pq_sunset_phase_a_delay} + params.pq_sunset_phase_b_delay) return PQSunsetPhase::B;
    if (blocks_active >= params.pq_sunset_phase_a_delay) return PQSunsetPhase::A;
    return PQSunsetPhase::NONE;
}
