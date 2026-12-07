// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The SHAKE256 interface of the Falcon reference code (inner.h), on the SHAKE256 of
// src/crypto/sha3.h. It replaces shake.c of the round 3 package.

#include <crypto/falcon/inner.h>

#include <span>

void Zf(i_shake256_init)(inner_shake256_context* sc)
{
    sc->h.Reset();
}

void Zf(i_shake256_inject)(inner_shake256_context* sc, const uint8_t* in, size_t len)
{
    sc->h.Write(std::span<const unsigned char>{in, len});
}

void Zf(i_shake256_flip)(inner_shake256_context*)
{
    // SHAKE256::Squeeze pads and switches to output on its first call.
}

void Zf(i_shake256_extract)(inner_shake256_context* sc, uint8_t* out, size_t len)
{
    sc->h.Squeeze(std::span<unsigned char>{out, len});
}
