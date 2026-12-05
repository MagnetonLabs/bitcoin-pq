// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// C++ wrapper around ctaes, a constant-time AES implementation

#ifndef BITCOIN_CRYPTO_AES_H
#define BITCOIN_CRYPTO_AES_H

#include <support/allocators/secure.h>
extern "C" {
#include <crypto/ctaes/ctaes.h>
}

inline constexpr int AES_BLOCKSIZE = 16;
inline constexpr int AES256_KEYSIZE = 32;

/** An encryption class for AES-256. */
class AES256Encrypt
{
private:
    secure_allocator<AES256_ctx> allocator;
    AES256_ctx *ctx;

public:
    explicit AES256Encrypt(const unsigned char key[32]);
    ~AES256Encrypt();
    void Encrypt(unsigned char ciphertext[16], const unsigned char plaintext[16]) const;
};

/** A decryption class for AES-256. */
class AES256Decrypt
{
private:
    secure_allocator<AES256_ctx> allocator;
    AES256_ctx *ctx;

public:
    explicit AES256Decrypt(const unsigned char key[32]);
    ~AES256Decrypt();
    void Decrypt(unsigned char plaintext[16], const unsigned char ciphertext[16]) const;
};

class AES256CBCEncrypt
{
public:
    AES256CBCEncrypt(const unsigned char key[AES256_KEYSIZE], const unsigned char ivIn[AES_BLOCKSIZE], bool padIn);
    ~AES256CBCEncrypt();
    /**
     * @return the number of bytes written to out, or 0 on failure.
     *
     * An empty input (size 0) is not supported: nothing is written and 0 is returned, which is also the
     * failure value. With padding enabled, PKCS#7 gives one block of padding for an empty input; this
     * function does not write it.
     */
    int Encrypt(const unsigned char* data, int size, unsigned char* out) const;

private:
    secure_allocator<unsigned char> allocator;
    const AES256Encrypt enc;
    const bool pad;
    unsigned char *iv;
};

class AES256CBCDecrypt
{
public:
    AES256CBCDecrypt(const unsigned char key[AES256_KEYSIZE], const unsigned char ivIn[AES_BLOCKSIZE], bool padIn);
    ~AES256CBCDecrypt();
    /**
     * @return the number of plaintext bytes written to out, or 0 on failure.
     *
     * An empty plaintext is not supported, because 0 is also the failure value: it is returned for an empty
     * input (size 0) and, with padding enabled, for a ciphertext that is one block of PKCS#7 padding and
     * nothing else, which is what other implementations give for an empty plaintext.
     */
    int Decrypt(const unsigned char* data, int size, unsigned char* out) const;

private:
    secure_allocator<unsigned char> allocator;
    const AES256Decrypt dec;
    const bool pad;
    unsigned char *iv;
};

#endif // BITCOIN_CRYPTO_AES_H
