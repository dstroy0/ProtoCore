// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_sha_hal.h
 * @brief Single owner of the ESP32 SHA accelerator, by DIRECT register access - a self-contained HAL.
 *
 * The sibling of @ref esp_crypto_hal.h, same construction and same reasons. The engine table of
 * esp_crypto_engines.c drives one primitive here: compress one message block into a hash state. The padding and the
 * partial block stay in idemIP.
 *
 * SELF-CONTAINED - no vendor headers or symbols
 * The die is identified in its board profile, which is where PROTOCORE_SHA_BASE and the clock, reset
 * and hold-clear bits are stated. This file includes NO `soc/` header, references NO vendor symbol
 * (no `esp_sha_*` / `sha_hal_*` / `sha_ll_*`, no `SHA_*_REG`, no `SYSTEM`/`PCR`/`HP_SYS_CLKRST`
 * struct) and tests NO `CONFIG_IDF_TARGET_*`. The block register offsets below are shared by every
 * die carrying the unified SHA peripheral. Only the base and the clock/reset bits differ, and those
 * come from the profile.
 *
 * EXCLUSIVITY
 * All callers share the accelerator. The function protocore_sha_hw_acquire takes the lock that the crypto library
 * of the vendor takes for the SHA and AES blocks, and protocore_sha_hw_release gives it back. Each block writes its
 * state and reads it back under that lock. Thus two digests do not mix.
 */

#ifndef PROTOCORE_ESP_SHA_HAL_H
#define PROTOCORE_ESP_SHA_HAL_H

#include "protocore_config.h" // the entry point: the board profile's PROTOCORE_SHA_* and the widths
#include "src/sha_engine.h"   // IDEMIP_SHA_ENGINE

#if IDEMIP_SHA_ENGINE

#ifndef PROTOCORE_SHA_BASE
#error                                                                                                                 \
    "esp_sha_hal: IDEMIP_SHA_ENGINE is on but this die states no SHA register map - add its base and clock/reset bits to its board profile"
#endif

#include "proximus_operor/proximus_operor.h" // proxim.load32: a word at any alignment

EMBED_BEGIN_DECLS

// Raw memory-mapped register access - the only primitive; no vendor REG_* macro. A read and a write
// and not one lvalue, because a host build models the bus that carries them and a narrow or
// byte-swapped access cannot be a dereference. On silicon both are the direct volatile access. The
// AES and RSA HALs state the same pair. Thus a build that pulls in several agrees on it.
#ifndef PROTOCORE_HW_RD
#define PROTOCORE_HW_RD(a) (*(volatile const embed_u32 *)(embed_address)(a))
#endif
#ifndef PROTOCORE_HW_WR
#define PROTOCORE_HW_WR(a, v) ((*(volatile embed_u32 *)(embed_address)(a)) = (embed_u32)(v))
#endif

// ── Block register offsets (identical on every die with the unified SHA peripheral) ──────────────
#define PROTOCORE_SHA_MODE (PROTOCORE_SHA_BASE + 0x00u)         // hash mode, the values below
#define PROTOCORE_SHA_T_STRING (PROTOCORE_SHA_BASE + 0x04u)     // SHA-512/t only
#define PROTOCORE_SHA_T_LENGTH (PROTOCORE_SHA_BASE + 0x08u)     // SHA-512/t only
#define PROTOCORE_SHA_BLOCK_NUM (PROTOCORE_SHA_BASE + 0x0Cu)    // DMA operation only
#define PROTOCORE_SHA_START (PROTOCORE_SHA_BASE + 0x10u)        // write 1: compress with the standard IV
#define PROTOCORE_SHA_CONTINUE (PROTOCORE_SHA_BASE + 0x14u)     // write 1: compress onto what H holds
#define PROTOCORE_SHA_BUSY (PROTOCORE_SHA_BASE + 0x18u)         // reads 1 while the core is running
#define PROTOCORE_SHA_DMA_START (PROTOCORE_SHA_BASE + 0x1Cu)    // DMA operation only
#define PROTOCORE_SHA_DMA_CONTINUE (PROTOCORE_SHA_BASE + 0x20u) // DMA operation only
#define PROTOCORE_SHA_CLEAR_IRQ (PROTOCORE_SHA_BASE + 0x24u)    // write 1 to clear the completion flag
#define PROTOCORE_SHA_INT_ENA (PROTOCORE_SHA_BASE + 0x28u)      // completion-interrupt enable (we poll: keep 0)
#define PROTOCORE_SHA_H_MEM (PROTOCORE_SHA_BASE + 0x40u)        // digest state, read and written as words
#define PROTOCORE_SHA_M_MEM (PROTOCORE_SHA_BASE + 0x80u)        // message block, written as words

// ── SHA_MODE values ──────────────────────────────────────────────────────────────────────────────
#define PROTOCORE_SHA_MODE_1 0u
#define PROTOCORE_SHA_MODE_224 1u
#define PROTOCORE_SHA_MODE_256 2u
#define PROTOCORE_SHA_MODE_384 3u
#define PROTOCORE_SHA_MODE_512 4u

/** @brief Iterations of a busy poll before protocore_sha_hw_stuck. */
#ifndef PROTOCORE_SHA_SPIN_MAX
#define PROTOCORE_SHA_SPIN_MAX 100000u
#endif

/**
 * @brief Acquire the SHA accelerator for a run of blocks (the lock and the start of the block).
 * @note  Do not take it two times in one task: the lock is not recursive.
 */
void protocore_sha_hw_acquire(void);

/** @brief Release the SHA accelerator (give the lock back). */
void protocore_sha_hw_release(void);

/**
 * @brief Restart the chip: the SHA block did not end its work.
 *
 * A digest of a wrong state can be a key that an attacker knows. Thus no caller gets one.
 */
void protocore_sha_hw_stuck(void);

/**
 * @brief Compress @p blocks message blocks into @p h. Requires @ref protocore_sha_hw_acquire first.
 *
 * @param mode    one of the PROTOCORE_SHA_MODE_* values.
 * @param h       the state, @p hwords words.
 * @param hwords  state words: 5 for SHA-1, 8 for SHA-256, 16 for SHA-512.
 * @param blk     the blocks, one behind the other, at any alignment.
 * @param bwords  block words: 16 for SHA-1 and SHA-256, 32 for SHA-512.
 * @param blocks  the count of blocks.
 */
// The H bank holds the state in the byte order of the digest: each word big-endian, and the high half of a 64-bit
// lane before its low half. The caller holds each word as a number, and each 64-bit lane as two words in the order
// of memory. Thus this gives the register place of word @p i, and the write and the read swap its bytes.
static inline unsigned protocore_sha_hw_h_place(embed_u32 mode, unsigned i)
{
    const embed_bool lanes64 = mode == PROTOCORE_SHA_MODE_384 || mode == PROTOCORE_SHA_MODE_512;
    return lanes64 ? (i ^ 1u) : i;
}

static inline void protocore_sha_hw_run(embed_u32 mode, embed_u32 *h, unsigned hwords, const embed_u8 *blk,
                                        unsigned bwords, embed_word blocks)
{
    PROTOCORE_HW_WR(PROTOCORE_SHA_MODE, mode);
    for (unsigned i = 0; i < hwords; i++)
    {
        // The bank keeps the state from one block to the next, because the lock is for the run.
        PROTOCORE_HW_WR(PROTOCORE_SHA_H_MEM + 4u * protocore_sha_hw_h_place(mode, i), __builtin_bswap32(h[i]));
    }
    const embed_u8 *at = blk;
    for (embed_word block = 0u; block < blocks; block++)
    {
        for (unsigned i = 0; i < bwords; i++)
        {
            PROTOCORE_HW_WR(PROTOCORE_SHA_M_MEM + 4u * i, EMBED_CALL(proxim.load32, ProximusCfg, .at = at + 4u * i));
        }
        PROTOCORE_HW_WR(PROTOCORE_SHA_CLEAR_IRQ, 1u); // clear any stale completion flag before starting
        PROTOCORE_HW_WR(PROTOCORE_SHA_CONTINUE, 1u);
        embed_u32 spins = 0u;
        while (PROTOCORE_HW_RD(PROTOCORE_SHA_BUSY) != 0u)
        {
            spins++;
            if (spins >= PROTOCORE_SHA_SPIN_MAX)
            {
                protocore_sha_hw_stuck();
            }
        }
        at += 4u * bwords;
    }
    for (unsigned i = 0; i < hwords; i++)
    {
        h[i] = __builtin_bswap32(PROTOCORE_HW_RD(PROTOCORE_SHA_H_MEM + 4u * protocore_sha_hw_h_place(mode, i)));
    }
}

EMBED_END_DECLS

#endif // IDEMIP_SHA_ENGINE

#endif // PROTOCORE_ESP_SHA_HAL_H
