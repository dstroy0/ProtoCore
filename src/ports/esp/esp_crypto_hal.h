// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_crypto_hal.h
 * @brief Single owner of the ESP32 RSA/MPI accelerator, by DIRECT register access - a self-contained HAL.
 *
 * A hardware-abstraction layer. It drives one operation of the RSA accelerator, the product of two numbers in the
 * form of Montgomery. The table of engines in esp_crypto_engines.c gives that product to idemIP, which has RSA,
 * group 14 and P-256.
 *
 * ═══════════════════════════════════════════════════════════════════════════
 * SELF-CONTAINED - our own register map, no vendor headers or symbols
 * ═══════════════════════════════════════════════════════════════════════════
 * The objective is a platform-agnostic library that reaches the silicon by DIRECT register access. So this HAL
 * reproduces the accelerator's register map ITSELF (bases, offsets, clock/reset/power bits - values below,
 * cross-checked against each die's TRM) and pokes it with PROTOCORE_HW_RD / PROTOCORE_HW_WR. It includes NO `soc/`
 * header and references NO vendor symbol (no `esp_mpi_*` / `mpi_hal_*` / `mpi_ll_*`, no `RSA_*_REG`, no `SYSTEM`/
 * `HP_SYS_CLKRST` struct). An upstream rename or header reshuffle therefore cannot touch our crypto; only a
 * genuine silicon change would, caught by the per-die `#error`. The one build dependency is `sdkconfig.h`,
 * solely to learn which die we are compiling for (`CONFIG_IDF_TARGET_*`) - that is the build target, not a
 * register.
 *
 * Register generations: S3/S2 = "hw_ver1", ESP32-P4 and newer = "hw_ver3". The RSA block's own register
 * offsets are identical across both; only the peripheral base and the clock/reset/power control registers
 * differ. The classic ESP32 has an older block with a Montgomery multiply, whose length is a multiple of 512 bits.
 *
 * ═══════════════════════════════════════════════════════════════════════════
 * EXCLUSIVITY
 * ═══════════════════════════════════════════════════════════════════════════
 * The accelerator is shared state. The function protocore_rsa_hw_acquire takes the lock that the
 * crypto library of the vendor takes for the RSA block. A run of products keeps it to its end.
 */

#ifndef PROTOCORE_ESP_CRYPTO_HAL_H
#define PROTOCORE_ESP_CRYPTO_HAL_H

#include "protocore_config.h" // the entry point: embed_bool and the widths this HAL is written in

#include "src/crypto/asymmetric/modn_engine.h" // IDEMIP_MODN_ENGINE

#if IDEMIP_MODN_ENGINE

#include "sdkconfig.h" // CONFIG_IDF_TARGET_* : which die we build for (the build target, not a register header)

// The classic ESP32 has the older block, whose one operation is a Montgomery multiply.
#if defined(CONFIG_IDF_TARGET_ESP32)
#define PROTOCORE_RSA_CLASSIC 1
#endif

// Raw memory-mapped register access - the only primitive; no vendor REG_* macro. The AES and SHA HALs have the same
// pair.
#ifndef PROTOCORE_HW_RD
#define PROTOCORE_HW_RD(a) (*(volatile const embed_u32 *)(embed_address)(a))
#endif
#ifndef PROTOCORE_HW_WR
#define PROTOCORE_HW_WR(a, v) ((*(volatile embed_u32 *)(embed_address)(a)) = (embed_u32)(v))
#endif

#ifdef PROTOCORE_RSA_CLASSIC
/** @brief The APB word that the classic die reads just before a read of the DPORT window. */
#define PROTOCORE_DPORT_APB_WORD 0x3FF40078u

/**
 * @brief Read the classic die's DPORT window at @p address.
 * @note The classic die can return a wrong word where both CPUs read the DPORT window at once. The read runs at
 *       interrupt level 5, just after a read of an APB word, and the level goes back after it. This is the sequence
 *       of the vendor's esp_dport_access_reg_read.
 */
static inline embed_u32 protocore_dport_read(embed_u32 address)
{
    embed_u32 level;
    embed_u32 apb;
    embed_u32 value;
    __asm__ __volatile__("rsil %[level], 5\n"
                         "l32i %[apb], %[apb_word], 0\n"
                         "l32i %[value], %[address], 0\n"
                         "wsr %[level], ps\n"
                         "rsync\n"
                         : [level] "=&a"(level), [apb] "=&a"(apb), [value] "=&a"(value)
                         : [apb_word] "a"(PROTOCORE_DPORT_APB_WORD), [address] "a"(address)
                         : "memory");
    (void)apb;
    return value;
}
// Every read of the RSA block and its clock, reset and power registers lies in the DPORT window on this die.
#define PROTOCORE_RSA_RD(a) protocore_dport_read((embed_u32)(a))
#else
#define PROTOCORE_RSA_RD(a) PROTOCORE_HW_RD(a)
#endif

// ── Per-die peripheral base + clock/reset/power control (reproduced from each die's TRM) ──────────────────
// Model (fits every die's quirks): a clock-enable reg+bit, an RSA-reset reg+bit, a "hold-clear" reg+mask (the
// sibling reset bits - DS / parent-crypto / ECDSA - that would otherwise keep RSA held in reset; on some dies
// this is a different register from the RSA reset), and optional RSA-memory power (up-clear mask + a
// down-status bit). Clock/reset live in SYSTEM (hw_ver1), HP_SYS_CLKRST (P4), or PCR (C-series).
#if defined(CONFIG_IDF_TARGET_ESP32S3) && CONFIG_IDF_TARGET_ESP32S3 // hw_ver1, SYSTEM clock/reset
#define PROTOCORE_RSA_BASE 0x6003C000u
#define PROTOCORE_RSA_CLK_REG 0x600C001Cu  // SYSTEM_PERIP_CLK_EN1_REG
#define PROTOCORE_RSA_CLK_BIT (1u << 3)    // SYSTEM_CRYPTO_RSA_CLK_EN
#define PROTOCORE_RSA_RST_REG 0x600C0024u  // SYSTEM_PERIP_RST_EN1_REG
#define PROTOCORE_RSA_RST_BIT (1u << 3)    // SYSTEM_CRYPTO_RSA_RST
#define PROTOCORE_RSA_HOLD_REG 0x600C0024u // SYSTEM_PERIP_RST_EN1_REG (same reg)
#define PROTOCORE_RSA_HOLD_CLEAR (1u << 4) // SYSTEM_CRYPTO_DS_RST
#define PROTOCORE_RSA_HAS_PD 1
#define PROTOCORE_RSA_PD_REG 0x600C0040u                              // SYSTEM_RSA_PD_CTRL_REG
#define PROTOCORE_RSA_PD_UP_CLEAR (1u << 0)                           // clear SYSTEM_RSA_MEM_PD to power up
#define PROTOCORE_RSA_PD_DOWN_BIT (1u << 0)                           // SYSTEM_RSA_MEM_PD reads 1 when powered down
#elif defined(CONFIG_IDF_TARGET_ESP32S2) && CONFIG_IDF_TARGET_ESP32S2 // hw_ver1, DPORT clock/reset
#define PROTOCORE_RSA_BASE 0x6003C000u
#define PROTOCORE_RSA_CLK_REG 0x3F4C0044u  // DPORT_PERIP_CLK_EN1_REG
#define PROTOCORE_RSA_CLK_BIT (1u << 3)    // DPORT_CRYPTO_RSA_CLK_EN
#define PROTOCORE_RSA_RST_REG 0x3F4C004Cu  // DPORT_PERIP_RST_EN1_REG
#define PROTOCORE_RSA_RST_BIT (1u << 3)    // DPORT_CRYPTO_RSA_RST
#define PROTOCORE_RSA_HOLD_REG 0x3F4C004Cu // DPORT_PERIP_RST_EN1_REG (same reg)
#define PROTOCORE_RSA_HOLD_CLEAR (1u << 4) // DPORT_CRYPTO_DS_RST
#define PROTOCORE_RSA_HAS_PD 1
#define PROTOCORE_RSA_PD_REG 0x3F4C0068u                              // DPORT_RSA_PD_CTRL_REG
#define PROTOCORE_RSA_PD_UP_CLEAR (1u << 0)                           // clear DPORT_RSA_MEM_PD to power up
#define PROTOCORE_RSA_PD_DOWN_BIT (1u << 0)                           // DPORT_RSA_MEM_PD reads 1 when powered down
#elif defined(CONFIG_IDF_TARGET_ESP32C3) && CONFIG_IDF_TARGET_ESP32C3 // hw_ver1, SYSTEM clock/reset
#define PROTOCORE_RSA_BASE 0x6003C000u
#define PROTOCORE_RSA_CLK_REG 0x600C0014u  // SYSTEM_PERIP_CLK_EN1_REG
#define PROTOCORE_RSA_CLK_BIT (1u << 3)    // SYSTEM_CRYPTO_RSA_CLK_EN
#define PROTOCORE_RSA_RST_REG 0x600C001Cu  // SYSTEM_PERIP_RST_EN1_REG
#define PROTOCORE_RSA_RST_BIT (1u << 3)    // SYSTEM_CRYPTO_RSA_RST
#define PROTOCORE_RSA_HOLD_REG 0x600C001Cu // SYSTEM_PERIP_RST_EN1_REG (same reg)
#define PROTOCORE_RSA_HOLD_CLEAR (1u << 4) // SYSTEM_CRYPTO_DS_RST
#define PROTOCORE_RSA_HAS_PD 1
#define PROTOCORE_RSA_PD_REG 0x600C0038u                              // SYSTEM_RSA_PD_CTRL_REG
#define PROTOCORE_RSA_PD_UP_CLEAR (1u << 0)                           // clear SYSTEM_RSA_MEM_PD to power up
#define PROTOCORE_RSA_PD_DOWN_BIT (1u << 0)                           // SYSTEM_RSA_MEM_PD reads 1 when powered down
#elif defined(CONFIG_IDF_TARGET_ESP32P4) && CONFIG_IDF_TARGET_ESP32P4 // hw_ver3, HP_SYS_CLKRST clock/reset
#define PROTOCORE_RSA_BASE 0x50092000u
#define PROTOCORE_RSA_CLK_REG 0x500E60A8u                               // HP_SYS_CLKRST_PERI_CLK_CTRL25_REG
#define PROTOCORE_RSA_CLK_BIT (1u << 18)                                // REG_CRYPTO_RSA_CLK_EN
#define PROTOCORE_RSA_RST_REG 0x500E60C8u                               // HP_SYS_CLKRST_HP_RST_EN2_REG
#define PROTOCORE_RSA_RST_BIT (1u << 21)                                // REG_RST_EN_RSA
#define PROTOCORE_RSA_HOLD_REG 0x500E60C8u                              // HP_SYS_CLKRST_HP_RST_EN2_REG (same reg)
#define PROTOCORE_RSA_HOLD_CLEAR ((1u << 14) | (1u << 17) | (1u << 20)) // parent-crypto | DS | ECDSA
#define PROTOCORE_RSA_HAS_PD 0                                          // P4 RSA memory is always powered
#elif defined(CONFIG_IDF_TARGET_ESP32C6) && CONFIG_IDF_TARGET_ESP32C6   // hw_ver3 regs, PCR clock/reset
#define PROTOCORE_RSA_BASE 0x6008A000u
#define PROTOCORE_RSA_CLK_REG 0x600960D0u  // PCR_RSA_CONF_REG
#define PROTOCORE_RSA_CLK_BIT (1u << 0)    // PCR_RSA_CLK_EN
#define PROTOCORE_RSA_RST_REG 0x600960D0u  // PCR_RSA_CONF_REG (same reg)
#define PROTOCORE_RSA_RST_BIT (1u << 1)    // PCR_RSA_RST_EN
#define PROTOCORE_RSA_HOLD_REG 0x600960E0u // PCR_DS_CONF_REG (a DIFFERENT register)
#define PROTOCORE_RSA_HOLD_CLEAR (1u << 1) // PCR_DS_RST_EN
#define PROTOCORE_RSA_HAS_PD 1
#define PROTOCORE_RSA_PD_REG 0x600960D4u                  // PCR_RSA_PD_CTRL_REG
#define PROTOCORE_RSA_PD_UP_CLEAR ((1u << 0) | (1u << 2)) // clear PCR_RSA_MEM_PD + PCR_RSA_MEM_FORCE_PD to power up
#define PROTOCORE_RSA_PD_DOWN_BIT (1u << 0)               // PCR_RSA_MEM_PD reads 1 when powered down
#elif defined(CONFIG_IDF_TARGET_ESP32C5) && CONFIG_IDF_TARGET_ESP32C5 // hw_ver3 regs, PCR (DS + ECDSA resets)
#define PROTOCORE_RSA_BASE 0x6008A000u
#define PROTOCORE_RSA_CLK_REG 0x600960D4u   // PCR_RSA_CONF_REG
#define PROTOCORE_RSA_CLK_BIT (1u << 0)     // PCR_RSA_CLK_EN
#define PROTOCORE_RSA_RST_REG 0x600960D4u   // PCR_RSA_CONF_REG (same reg)
#define PROTOCORE_RSA_RST_BIT (1u << 1)     // PCR_RSA_RST_EN
#define PROTOCORE_RSA_HOLD_REG 0x600960E4u  // PCR_DS_CONF_REG
#define PROTOCORE_RSA_HOLD_CLEAR (1u << 1)  // PCR_DS_RST_EN
#define PROTOCORE_RSA_HOLD2_REG 0x600960ECu // PCR_ECDSA_CONF_REG (a second, separate register)
#define PROTOCORE_RSA_HOLD2_CLEAR (1u << 1) // PCR_ECDSA_RST_EN
#define PROTOCORE_RSA_HAS_PD 1
#define PROTOCORE_RSA_PD_REG 0x600960D8u                  // PCR_RSA_PD_CTRL_REG
#define PROTOCORE_RSA_PD_UP_CLEAR ((1u << 0) | (1u << 2)) // clear PCR_RSA_MEM_PD + PCR_RSA_MEM_FORCE_PD to power up
#define PROTOCORE_RSA_PD_DOWN_BIT (1u << 0)               // PCR_RSA_MEM_PD reads 1 when powered down
#elif defined(CONFIG_IDF_TARGET_ESP32H2) && CONFIG_IDF_TARGET_ESP32H2 // hw_ver3 regs, PCR (DS + ECDSA resets)
#define PROTOCORE_RSA_BASE 0x6008A000u
#define PROTOCORE_RSA_CLK_REG 0x600960CCu   // PCR_RSA_CONF_REG
#define PROTOCORE_RSA_CLK_BIT (1u << 0)     // PCR_RSA_CLK_EN
#define PROTOCORE_RSA_RST_REG 0x600960CCu   // PCR_RSA_CONF_REG (same reg)
#define PROTOCORE_RSA_RST_BIT (1u << 1)     // PCR_RSA_RST_EN
#define PROTOCORE_RSA_HOLD_REG 0x600960DCu  // PCR_DS_CONF_REG
#define PROTOCORE_RSA_HOLD_CLEAR (1u << 1)  // PCR_DS_RST_EN
#define PROTOCORE_RSA_HOLD2_REG 0x600960E4u // PCR_ECDSA_CONF_REG (a second, separate register)
#define PROTOCORE_RSA_HOLD2_CLEAR (1u << 1) // PCR_ECDSA_RST_EN
#define PROTOCORE_RSA_HAS_PD 1
#define PROTOCORE_RSA_PD_REG 0x600960D0u                  // PCR_RSA_PD_CTRL_REG
#define PROTOCORE_RSA_PD_UP_CLEAR ((1u << 0) | (1u << 2)) // clear PCR_RSA_MEM_PD + PCR_RSA_MEM_FORCE_PD to power up
#define PROTOCORE_RSA_PD_DOWN_BIT (1u << 0)               // PCR_RSA_MEM_PD reads 1 when powered down
#elif defined(PROTOCORE_RSA_CLASSIC) // the classic block, DPORT clock/reset; values from the vendor's objects
#define PROTOCORE_RSA_BASE 0x3FF02000u
#define PROTOCORE_RSA_CLK_REG 0x3FF0001Cu  // DPORT_PERI_CLK_EN_REG
#define PROTOCORE_RSA_CLK_BIT (1u << 2)    // DPORT_PERI_EN_RSA
#define PROTOCORE_RSA_RST_REG 0x3FF00020u  // DPORT_PERI_RST_EN_REG
#define PROTOCORE_RSA_RST_BIT (1u << 2)    // DPORT_PERI_EN_RSA
#define PROTOCORE_RSA_HOLD_REG 0x3FF00020u // DPORT_PERI_RST_EN_REG (same reg)
#define PROTOCORE_RSA_HOLD_CLEAR (1u << 4) // DPORT_PERI_EN_DIGITAL_SIGNATURE
#define PROTOCORE_RSA_HAS_PD 1
#define PROTOCORE_RSA_PD_REG 0x3FF00490u    // DPORT_RSA_PD_CTRL_REG
#define PROTOCORE_RSA_PD_UP_CLEAR (1u << 0) // clear DPORT_RSA_PD to power up
#define PROTOCORE_RSA_PD_DOWN_BIT (1u << 0) // DPORT_RSA_PD reads 1 when powered down
#define PROTOCORE_RSA_POWER_FIRST 1         // the vendor powers the memory up before the reset pulse
#else
#error "esp_crypto_hal: IDEMIP_MODN_ENGINE is on but no RSA register map for this die - add its bases/bits"
#endif

// ── RSA block register offsets ──────────────────────────────────────────────────────────────────────────
// The operand blocks and m' sit at the same offsets on every die. The control words differ between the classic block
// and the newer one (hw_ver1 and hw_ver3, which agree).
#define PROTOCORE_RSA_MEM_M (PROTOCORE_RSA_BASE + 0x000u)  // operand M block (words)
#define PROTOCORE_RSA_MEM_Z (PROTOCORE_RSA_BASE + 0x200u)  // result Z block (also seeded with R^2 mod m)
#define PROTOCORE_RSA_MEM_Y (PROTOCORE_RSA_BASE + 0x400u)  // operand Y block
#define PROTOCORE_RSA_MEM_X (PROTOCORE_RSA_BASE + 0x600u)  // operand X block
#define PROTOCORE_RSA_MPRIME (PROTOCORE_RSA_BASE + 0x800u) // Montgomery m' (mod 2^32)
#ifdef PROTOCORE_RSA_CLASSIC
#define PROTOCORE_RSA_MULT_MODE (PROTOCORE_RSA_BASE + 0x80Cu) // Montgomery multiply length: 512-bit units, minus 1
#define PROTOCORE_RSA_START (PROTOCORE_RSA_BASE + 0x810u)     // write 1 to start the Montgomery multiply
#define PROTOCORE_RSA_DONE (PROTOCORE_RSA_BASE + 0x814u)      // reads nonzero once the op is complete
#define PROTOCORE_RSA_INTCLR (PROTOCORE_RSA_BASE + 0x814u)    // write 1 to clear the completion flag (same word)
#define PROTOCORE_RSA_CLEAN (PROTOCORE_RSA_BASE + 0x818u)     // memory-init: reads nonzero when ready
#define PROTOCORE_RSA_CLEAN_READY(value_) ((value_) != 0u)
#else
#define PROTOCORE_RSA_MODE (PROTOCORE_RSA_BASE + 0x804u) // operand length in words, minus 1
#define PROTOCORE_RSA_CLEAN                                                                                            \
    (PROTOCORE_RSA_BASE + 0x808u) // memory-init: reads non-zero while initializing, 0 when ready
#define PROTOCORE_RSA_CLEAN_READY(value_) ((value_) == 0u)
#define PROTOCORE_RSA_START (PROTOCORE_RSA_BASE + 0x810u)  // write 1 to start the modular multiply
#define PROTOCORE_RSA_DONE (PROTOCORE_RSA_BASE + 0x818u)   // reads 1 once the op is complete (interrupt/idle bit)
#define PROTOCORE_RSA_INTCLR (PROTOCORE_RSA_BASE + 0x81Cu) // write 1 to clear the completion flag
#define PROTOCORE_RSA_INTENA (PROTOCORE_RSA_BASE + 0x82Cu) // completion-interrupt enable (we poll: keep 0)
#endif

/** @brief Iterations a hardware status poll takes before it gives up and the modmul zeroes its result. */
#ifndef PROTOCORE_RSA_SPIN_MAX
#define PROTOCORE_RSA_SPIN_MAX 100000u
#endif

/**
 * @brief Acquire the RSA accelerator for a run of modular multiplies (the lock and the start of the block).
 * @note  Do not take it two times in one task: the lock is not recursive.
 */
EMBED_BEGIN_DECLS
void protocore_rsa_hw_acquire(void);

/** @brief Release the RSA accelerator (give the lock back). */
void protocore_rsa_hw_release(void);
EMBED_END_DECLS

// Wait for the end of the operation, and clear its flag. EMBED_FALSE says that the poll passed its bound.
static inline embed_bool protocore_rsa_wait(void)
{
    embed_u32 spins = 0u;
    while (PROTOCORE_RSA_RD(PROTOCORE_RSA_DONE) == 0u)
    {
        spins++;
        if (spins >= PROTOCORE_RSA_SPIN_MAX)
        {
            return EMBED_FALSE;
        }
    }
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTCLR, 1u);
    return EMBED_TRUE;
}

#ifdef PROTOCORE_RSA_CLASSIC
/**
 * @brief `z = x*y*R^-1 mod m`, R = 2^(32 * @p words), on the Montgomery multiply of the classic block. Requires
 *        @ref protocore_rsa_hw_acquire first.
 * @param z      result, @p words little-endian limbs (safe to alias @p x or @p y). It is below 2m with the word that
 *               returns above it, and the caller reduces it.
 * @param x,y    operands, canonical (< m).
 * @param m      the modulus (@p words limbs, odd).
 * @param mprime Montgomery m' = -m^-1 mod 2^32.
 * @param words  limbs per operand, 128 at most.
 * @return the word above z.
 * @note The block takes a multiple of 16 limbs, thus its own R is larger for a shorter modulus. The operand x goes in
 *       with zero limbs below it, one for each limb that the block has more. Their weight takes the larger R away.
 * @note The sequence is the vendor's esp_mont_hw_op: m, m' and the length, then x into X and y into Z, then the
 *       multiply. Every read of the block goes through the DPORT-safe read.
 * @warning A poll that passes PROTOCORE_RSA_SPIN_MAX zeroes z. A zero result fails every downstream check.
 */
static inline embed_u32 protocore_rsa_montmul(embed_u32 *z, const embed_u32 *x, const embed_u32 *y, const embed_u32 *m,
                                              embed_u32 mprime, unsigned words)
{
    const unsigned block_words = (words + 15u) / 16u * 16u;
    const unsigned more = block_words - words;
    PROTOCORE_HW_WR(PROTOCORE_RSA_MULT_MODE, block_words / 16u - 1u);
    PROTOCORE_HW_WR(PROTOCORE_RSA_MPRIME, mprime);
    for (unsigned i = 0; i < block_words; i++)
    {
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_M + 4u * i, i < words ? m[i] : 0u);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_X + 4u * i, i < more ? 0u : x[i - more]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Z + 4u * i, i < words ? y[i] : 0u);
    }
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTCLR, 1u);
    PROTOCORE_HW_WR(PROTOCORE_RSA_START, 1u);
    const embed_bool good = protocore_rsa_wait();
    for (unsigned i = 0; i < words; i++)
    {
        z[i] = good ? PROTOCORE_RSA_RD(PROTOCORE_RSA_MEM_Z + 4u * i) : 0u;
    }
    return good && more != 0u ? PROTOCORE_RSA_RD(PROTOCORE_RSA_MEM_Z + 4u * words) : 0u;
}
#else
/**
 * @brief Put R mod m, R = 2^(32 * @p words), in the result block, for @p m with @p bits bits.
 * @note 2^bits - m is the residue of 2^bits, because m has its top bit. Each turn then doubles it modulo m, in the
 *       block itself. A mask selects the subtract. Thus the time depends on the size of m alone, and not on its value.
 */
static inline void protocore_rsa_put_one(const embed_u32 *m, unsigned words, unsigned bits)
{
    const unsigned spare = 32u * words - bits;
    embed_u32 borrow = 0u;
    for (unsigned i = 0; i < words; i++)
    {
        const embed_u64 v = (embed_u64)0u - m[i] - borrow;
        borrow = (embed_u32)(v >> 32) & 1u; // the bit that the word borrows from the next one
        // Explicit cast keeps the low word. The top word loses the bits above those of m.
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Z + 4u * i,
                        i + 1u == words ? ((embed_u32)v << spare) >> spare : (embed_u32)v);
    }
    for (unsigned turn = 0; turn < spare; turn++)
    {
        embed_u32 carry = 0u;
        borrow = 0u;
        for (unsigned i = 0; i < words; i++)
        {
            const embed_u32 word = PROTOCORE_HW_RD(PROTOCORE_RSA_MEM_Z + 4u * i);
            const embed_u32 twice = (word << 1) | carry;
            carry = word >> 31;
            borrow = (embed_u32)(((embed_u64)twice - m[i] - borrow) >> 32) & 1u; // the borrow of this word
            PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Z + 4u * i, twice);
        }
        const embed_u32 take = borrow - 1u; // all ones where the double is not less than m
        borrow = 0u;
        for (unsigned i = 0; i < words; i++)
        {
            const embed_u64 v = (embed_u64)PROTOCORE_HW_RD(PROTOCORE_RSA_MEM_Z + 4u * i) - (m[i] & take) - borrow;
            borrow = (embed_u32)(v >> 32) & 1u; // the borrow of this word
            PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Z + 4u * i, (embed_u32)v);
        }
    }
}

/**
 * @brief `z = x*y*R^-1 mod m`, R = 2^(32 * @p words), on the modular multiply of the newer block. Requires
 *        @ref protocore_rsa_hw_acquire first.
 * @param z      result, @p words little-endian limbs, canonical (< m) (safe to alias @p x or @p y).
 * @param x,y    operands, canonical (< m).
 * @param m      the modulus (@p words limbs, odd).
 * @param mprime Montgomery m' = -m^-1 mod 2^32.
 * @param words  limbs per operand.
 * @param bits   the bits of m, in the last limb.
 * @note The block does two Montgomery products: x with its result block, and that with y. R^2 mod m in the result
 *       block gives the plain residue. R mod m there leaves x as it is, and z has the form of Montgomery.
 * @warning A poll that passes PROTOCORE_RSA_SPIN_MAX zeroes z. A zero result fails every downstream check.
 */
static inline void protocore_rsa_montmul(embed_u32 *z, const embed_u32 *x, const embed_u32 *y, const embed_u32 *m,
                                         embed_u32 mprime, unsigned words, unsigned bits)
{
    PROTOCORE_HW_WR(PROTOCORE_RSA_MODE, words - 1u); // mode = words - 1
    PROTOCORE_HW_WR(PROTOCORE_RSA_MPRIME, mprime);
    for (unsigned i = 0; i < words; i++)
    {
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_M + 4u * i, m[i]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_X + 4u * i, x[i]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Y + 4u * i, y[i]);
    }
    protocore_rsa_put_one(m, words, bits);
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTCLR, 1u); // clear any stale done flag before starting
    PROTOCORE_HW_WR(PROTOCORE_RSA_START, 1u);
    const embed_bool good = protocore_rsa_wait();
    for (unsigned i = 0; i < words; i++)
    {
        z[i] = good ? PROTOCORE_HW_RD(PROTOCORE_RSA_MEM_Z + 4u * i) : 0u;
    }
}
#endif // PROTOCORE_RSA_CLASSIC

#endif // IDEMIP_MODN_ENGINE
#endif // PROTOCORE_ESP_CRYPTO_HAL_H
