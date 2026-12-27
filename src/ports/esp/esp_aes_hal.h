// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_aes_hal.h
 * @brief Single owner of the ESP32 AES accelerator, by DIRECT register access - a self-contained HAL.
 *
 * The sibling of @ref esp_sha_hal.h, same construction and same reasons. The engine table of
 * esp_crypto_engines.c drives one primitive here: encrypt one 16-byte block under the loaded key. Each mode on that
 * block (CTR, GCM, CCM and CMAC) stays in idemIP.
 *
 * SELF-CONTAINED - no vendor headers or symbols
 * The die is identified in its board profile, which is where PROTOCORE_AES_BASE and the clock and reset
 * bits are stated. This file includes NO `soc/` header, references NO vendor symbol (no `esp_aes_*` /
 * `aes_hal_*` / `aes_ll_*`, no `AES_*_REG`, no `SYSTEM`/`PCR`/`HP_SYS_CLKRST` struct) and tests NO
 * `CONFIG_IDF_TARGET_*`. The block register offsets below are shared by every die carrying the unified
 * AES peripheral; only the base and the clock/reset bits differ, and those come from the profile.
 *
 * EXCLUSIVITY
 * The accelerator is shared state: the key and mode registers persist between blocks. Thus a run of
 * blocks under one key is a critical section. The function protocore_aes_hw_acquire takes the
 * lock that the crypto library of the vendor takes for the SHA and AES blocks. A run of blocks keeps it to its end.
 * Thus two keys do not mix in one key bank.
 */

#ifndef PROTOCORE_ESP_AES_HAL_H
#define PROTOCORE_ESP_AES_HAL_H

#include "protocore_config.h" // the entry point: the board profile's PROTOCORE_AES_* and the widths
#include "src/aes_engine.h"   // IDEMIP_AES_ENGINE

#if IDEMIP_AES_ENGINE

#ifndef PROTOCORE_AES_BASE
#error                                                                                                                 \
    "esp_aes_hal: IDEMIP_AES_ENGINE is on but this die states no AES register map - add its base and clock/reset bits to its board profile"
#endif

#include "proximus_operor/proximus_operor.h" // proto_raw_u32 - the aliasing-permitted word load at any alignment

EMBED_BEGIN_DECLS

// Raw memory-mapped register access - the only primitive; no vendor REG_* macro. A read and a write
// and not one lvalue, because a host build models the bus that carries them and a narrow or
// byte-swapped access cannot be a dereference. On silicon both are the direct volatile access. The
// SHA and RSA HALs state the same pair. Thus a build that pulls in several agrees on it.
#ifndef PROTOCORE_HW_RD
#define PROTOCORE_HW_RD(a) (*(volatile const embed_u32 *)(embed_address)(a))
#endif
#ifndef PROTOCORE_HW_WR
#define PROTOCORE_HW_WR(a, v) ((*(volatile embed_u32 *)(embed_address)(a)) = (embed_u32)(v))
#endif

// -- Block register offsets (identical on every die with the unified AES peripheral) ---------------
#define PROTOCORE_AES_KEY_MEM (PROTOCORE_AES_BASE + 0x00u)  // key, written as words, 4 to 8 of them
#define PROTOCORE_AES_TEXT_IN (PROTOCORE_AES_BASE + 0x20u)  // input block, 4 words
#define PROTOCORE_AES_TEXT_OUT (PROTOCORE_AES_BASE + 0x30u) // output block, 4 words
#define PROTOCORE_AES_MODE (PROTOCORE_AES_BASE + 0x40u)     // direction and key length, values below
#define PROTOCORE_AES_ENDIAN (PROTOCORE_AES_BASE + 0x44u)   // byte order; reset default is what we write words in
#define PROTOCORE_AES_TRIGGER (PROTOCORE_AES_BASE + 0x48u)  // write 1: transform the loaded block
#define PROTOCORE_AES_STATE (PROTOCORE_AES_BASE + 0x4Cu)    // 0 idle, 1 busy, 2 done

// -- AES_MODE values: direction base plus (key_bytes / 8 - 2) --------------------------------------
#define PROTOCORE_AES_MODE_ENCRYPT 0u
#define PROTOCORE_AES_MODE_DECRYPT 4u

/** @brief Bytes in one AES block. */
#define PROTOCORE_AES_HW_BLOCK_LEN 16u

/** @brief Iterations a busy poll takes before it gives up and the block zeroes the output. */
#ifndef PROTOCORE_AES_SPIN_MAX
#define PROTOCORE_AES_SPIN_MAX 100000u
#endif

/**
 * @brief Acquire the AES accelerator for a run of blocks (the lock and the start of the block).
 * @note  Do not take it two times in one task: the lock is not recursive.
 */
void protocore_aes_hw_acquire(void);

/** @brief Release the AES accelerator (give the lock back). */
void protocore_aes_hw_release(void);

/**
 * @brief Load the encryption key and direction. Requires @ref protocore_aes_hw_acquire first.
 *
 * @param key        the key bytes, @p key_bytes of them.
 * @param key_bytes  16 for AES-128, 24 for AES-192, 32 for AES-256.
 */
static inline void protocore_aes_hw_setkey(const embed_u8 *key, unsigned key_bytes)
{
    const unsigned words = key_bytes / 4u;
    for (unsigned i = 0; i < words; i++)
    {
        PROTOCORE_HW_WR(PROTOCORE_AES_KEY_MEM + 4u * i, EMBED_CALL(proxim.load32, ProximusCfg, .at = key + 4u * i));
    }
    PROTOCORE_HW_WR(PROTOCORE_AES_MODE, PROTOCORE_AES_MODE_ENCRYPT + (key_bytes / 8u - 2u));
}

/**
 * @brief Restart the chip: the AES block did not end its work.
 *
 * A key stream of zeros sends the plaintext. Thus no caller gets a wrong block.
 */
void protocore_aes_hw_stuck(void);

/**
 * @brief Encrypt one block under the loaded key. Requires @ref protocore_aes_hw_setkey first.
 *
 * @param in   PROTOCORE_AES_HW_BLOCK_LEN input bytes.
 * @param out  PROTOCORE_AES_HW_BLOCK_LEN output bytes; may alias @p in.
 */
static inline void protocore_aes_hw_block(const embed_u8 *in, embed_u8 *out)
{
    for (unsigned i = 0; i < 4u; i++)
    {
        PROTOCORE_HW_WR(PROTOCORE_AES_TEXT_IN + 4u * i, EMBED_CALL(proxim.load32, ProximusCfg, .at = in + 4u * i));
    }
    PROTOCORE_HW_WR(PROTOCORE_AES_TRIGGER, 1u);
    embed_u32 spins = 0u;
    while (PROTOCORE_HW_RD(PROTOCORE_AES_STATE) != 0u)
    {
        spins++;
        if (spins >= PROTOCORE_AES_SPIN_MAX)
        {
            protocore_aes_hw_stuck();
        }
    }
    for (unsigned i = 0; i < 4u; i++)
    {
        EMBED_CALL(proxim.put32, ProximusCfg, .dst = out + 4u * i,
                   .val = PROTOCORE_HW_RD(PROTOCORE_AES_TEXT_OUT + 4u * i));
    }
}

EMBED_END_DECLS

#endif // IDEMIP_AES_ENGINE

#endif // PROTOCORE_ESP_AES_HAL_H
