// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_crypto_engines.c
 * @brief The accelerators of the ESP family behind the engine tables of idemIP.
 *
 * idemIP has each hash, cipher and signature. A table has the one step that the silicon does. The steps are the
 * compression of a block, the encryption of blocks, and a product in the form of Montgomery. The register access is in
 * the three HAL headers beside this file.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/esp/esp_aes_hal.h"
#include "ports/esp/esp_crypto_hal.h"
#include "ports/esp/esp_sha_hal.h"
#include "src/aes_engine.h"
#include "src/crypto/asymmetric/modn_engine.h"
#include "src/sha_engine.h"

EMBED_BEGIN_DECLS

#if IDEMIP_SHA_ENGINE

// Compress @p blocks blocks into the state. The lock is for the run. Thus two tasks can hash at the same time.
static void sha_engine_run(embed_u32 mode, embed_u32 *state, unsigned state_words, const embed_u8 *block,
                           unsigned block_words, embed_word blocks)
{
    protocore_sha_hw_acquire();
    protocore_sha_hw_run(mode, state, state_words, block, block_words, blocks);
    protocore_sha_hw_release();
}

static void sha_engine_block1(embed_u32 *state, const embed_u8 *block, embed_size blocks)
{
    sha_engine_run(PROTOCORE_SHA_MODE_1, state, 5u, block, 16u, blocks);
}

static void sha_engine_block256(embed_u32 *state, const embed_u8 *block, embed_size blocks)
{
    sha_engine_run(PROTOCORE_SHA_MODE_256, state, 8u, block, 16u, blocks);
}

static void sha_engine_block512(embed_stored_u64 *state, const embed_u8 *block, embed_size blocks)
{
    // The stored form of a 64-bit word is two words of 32 bits in the order of memory
    sha_engine_run(PROTOCORE_SHA_MODE_512, (embed_u32 *)(void *)state, 16u, block, 32u, blocks);
}

const ShaEngine idemip_sha_engine = {
    .block1 = sha_engine_block1,
    .block256 = sha_engine_block256,
    .block512 = sha_engine_block512,
};

#endif // IDEMIP_SHA_ENGINE

#if IDEMIP_AES_ENGINE

static void aes_engine_encrypt(const embed_u8 *key, embed_size key_len, const embed_u8 *in, embed_u8 *out,
                               embed_size blocks)
{
    protocore_aes_hw_acquire();
    protocore_aes_hw_setkey(key, (unsigned)key_len); // 16 or 32: the cast narrows nothing
    for (embed_word block = 0u; block < blocks; block++)
    {
        protocore_aes_hw_block(in + (block * PROTOCORE_AES_HW_BLOCK_LEN), out + (block * PROTOCORE_AES_HW_BLOCK_LEN));
    }
    protocore_aes_hw_release();
}

const AesEngine idemip_aes_engine = {.encrypt = aes_engine_encrypt};

#endif // IDEMIP_AES_ENGINE

#if IDEMIP_MODN_ENGINE

static void modn_engine_begin(void)
{
    protocore_rsa_hw_acquire();
}

static void modn_engine_end(void)
{
    protocore_rsa_hw_release();
}

static void modn_engine_mul(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus)
{
#ifdef PROTOCORE_RSA_CLASSIC
    const embed_u32 top =
        protocore_rsa_montmul(out, left, right, modulus->value, modulus->inverse, (unsigned)modulus->words);
    idemip_modn_once(out, top, modulus);
#else
    protocore_rsa_montmul(out, left, right, modulus->value, modulus->inverse, (unsigned)modulus->words,
                          (unsigned)modulus->bits);
#endif
}

const ModnEngine idemip_modn_engine = {
    .begin = modn_engine_begin,
    .mul = modn_engine_mul,
    .end = modn_engine_end,
};

#endif // IDEMIP_MODN_ENGINE

EMBED_END_DECLS
