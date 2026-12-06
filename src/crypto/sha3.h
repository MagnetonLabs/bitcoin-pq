// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SHA3_H
#define BITCOIN_CRYPTO_SHA3_H

#include <cstddef>
#include <cstdint>
#include <span>

//! The Keccak-f[1600] transform.
void KeccakF(uint64_t (&st)[25]);

class SHA3_256
{
private:
    uint64_t m_state[25] = {0};
    unsigned char m_buffer[8];
    unsigned m_bufsize = 0;
    unsigned m_pos = 0;

    //! Sponge rate in bits.
    static constexpr unsigned RATE_BITS = 1088;

    //! Sponge rate expressed as a multiple of the buffer size.
    static constexpr unsigned RATE_BUFFERS = RATE_BITS / (8 * sizeof(m_buffer));

    static_assert(RATE_BITS % (8 * sizeof(m_buffer)) == 0, "Rate must be a multiple of 8 bytes");

public:
    static constexpr size_t OUTPUT_SIZE = 32;

    SHA3_256() = default;
    SHA3_256& Write(std::span<const unsigned char> data);
    SHA3_256& Finalize(std::span<unsigned char> output);
    SHA3_256& Reset();
};

/**
 * An extendable-output function of FIPS 202 (Section 6.2) on the Keccak-f[1600] sponge: absorb
 * any number of bytes with Write, then read any number of output bytes with Squeeze. Output read
 * in several calls is the same as output read in one. Write may not be called after Squeeze.
 */
class SHAKE
{
private:
    uint64_t m_state[25] = {0};
    //! Sponge rate in bytes, a multiple of 8.
    unsigned m_rate;
    //! Position in the rate part of the state, in bytes.
    unsigned m_pos = 0;
    bool m_squeezing = false;

protected:
    explicit SHAKE(unsigned rate);

public:
    SHAKE& Write(std::span<const unsigned char> data);
    SHAKE& Squeeze(std::span<unsigned char> output);
    SHAKE& Reset();
};

//! SHAKE128 (FIPS 202): capacity 256 bits, rate 168 bytes.
class SHAKE128 : public SHAKE
{
public:
    static constexpr unsigned RATE = 168;
    SHAKE128() : SHAKE(RATE) {}
};

//! SHAKE256 (FIPS 202): capacity 512 bits, rate 136 bytes.
class SHAKE256 : public SHAKE
{
public:
    static constexpr unsigned RATE = 136;
    SHAKE256() : SHAKE(RATE) {}
};

#endif // BITCOIN_CRYPTO_SHA3_H
