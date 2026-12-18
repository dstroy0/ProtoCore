// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_crypto_hal.h
 * @brief Single owner of the ESP32 RSA/MPI accelerator, by DIRECT register access - a self-contained HAL.
 *
 * A hardware-abstraction layer, deliberately outside `crypto/` (very distinct, register-level code). It drives two
 * operations of the RSA accelerator. The big-field crypto (the GF(2^255-19) layer in @ref fe25519.h for X25519 /
 * Ed25519, the NIST P-256 field/scalar layer in @ref ecdsa.c, and the RSA ladder) takes the single-shot modular
 * multiply `Z = X*Y mod M`. The group-14 bignum backend takes the constant-time modular exponentiation
 * `Z = X^Y mod M`.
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
 * differ. The classic ESP32 has an older block that this HAL does not drive. Thus esp_answers.h leaves
 * PROTOCORE_RSA_MODMUL_HW undefined there, and callers use their software paths.
 *
 * ═══════════════════════════════════════════════════════════════════════════
 * EXCLUSIVITY
 * ═══════════════════════════════════════════════════════════════════════════
 * The accelerator is shared state. This HAL owns a single PC recursive mutex (see esp_crypto_hal.cpp) taken
 * by @ref protocore_rsa_hw_acquire and dropped by @ref protocore_rsa_hw_release; a scalar-mult holds it across its
 * whole run of multiplies.
 */

#ifndef PROTOCORE_ESP_CRYPTO_HAL_H
#define PROTOCORE_ESP_CRYPTO_HAL_H

#include "protocore_config.h" // the entry point: embed_bool and the widths this HAL is written in

#ifdef ARDUINO
#include "sdkconfig.h" // CONFIG_IDF_TARGET_* : which die we build for (the build target, not a register header)
#endif

// src/ports/esp/esp_answers.h states PROTOCORE_RSA_HW for each die whose block this HAL drives, and
// PROTOCORE_RSA_CLASSIC for the classic ESP32.
#ifdef PROTOCORE_RSA_HW

// Raw memory-mapped register access - the only primitive; no vendor REG_* macro. A read and a write
// and not one lvalue, because a host build models the bus that carries them and a narrow or
// byte-swapped access cannot be a dereference. The guard lets a host build, which has no peripheral
// window, keep the modeled accessors from the host arm.
#ifndef PROTOCORE_HW_RD
#define PROTOCORE_HW_RD(a) (*(volatile const uint32_t *)(uintptr_t)(a))
#endif
#ifndef PROTOCORE_HW_WR
#define PROTOCORE_HW_WR(a, v) ((*(volatile uint32_t *)(uintptr_t)(a)) = (uint32_t)(v))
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
static inline uint32_t protocore_dport_read(uint32_t address)
{
    uint32_t level;
    uint32_t apb;
    uint32_t value;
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
#define PROTOCORE_RSA_RD(a) protocore_dport_read((uint32_t)(a))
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
#error "esp_crypto_hal: PROTOCORE_RSA_HW is on but no RSA register map for this die - add its bases/bits"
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
#define PROTOCORE_RSA_MODEXP_START (PROTOCORE_RSA_BASE + 0x80Cu) // write 1 to start the modular exponentiation
#define PROTOCORE_RSA_START (PROTOCORE_RSA_BASE + 0x810u)        // write 1 to start the modular multiply
#define PROTOCORE_RSA_DONE (PROTOCORE_RSA_BASE + 0x818u)         // reads 1 once the op is complete (interrupt/idle bit)
#define PROTOCORE_RSA_INTCLR (PROTOCORE_RSA_BASE + 0x81Cu)       // write 1 to clear the completion flag
#define PROTOCORE_RSA_CONSTANT_TIME (PROTOCORE_RSA_BASE + 0x820u) // 1: no acceleration; thus the time is constant
#define PROTOCORE_RSA_SEARCH_OPEN (PROTOCORE_RSA_BASE + 0x824u)   // 0: no skip of the exponent's top zero bits
#define PROTOCORE_RSA_INTENA (PROTOCORE_RSA_BASE + 0x82Cu)        // completion-interrupt enable (we poll: keep 0)
#endif

/** @brief Iterations a hardware status poll takes before it gives up and the modmul zeroes its result. */
#ifndef PROTOCORE_RSA_SPIN_MAX
#define PROTOCORE_RSA_SPIN_MAX 100000u
#endif

/**
 * @brief Iterations a status poll takes before it gives up and the modexp zeroes its result.
 * @note One constant-time 2048-bit modexp holds the block for some hundreds of milliseconds. The bound sits above
 *       that, and below the task watchdog.
 */
#ifndef PROTOCORE_RSA_MODEXP_SPIN_MAX
#define PROTOCORE_RSA_MODEXP_SPIN_MAX 50000000u
#endif

/**
 * @brief Acquire the RSA accelerator for a run of modular multiplies (PC lock + direct-register bring-up).
 * @note  Bracket every batch of @ref protocore_rsa_modmul with acquire/release. Implemented in esp_crypto_hal.cpp
 *        (the exclusivity mutex must be one global instance. Thus it cannot live in this header). Poll-only.
 */
EMBED_BEGIN_DECLS
void protocore_rsa_hw_acquire(void);

/** @brief Release the RSA accelerator (drop the PC lock). */
void protocore_rsa_hw_release(void);
EMBED_END_DECLS

#ifdef PROTOCORE_RSA_CLASSIC
/**
 * @brief `z = x*y*R^-1 mod m`, R = 2^(32 * @p words), on the Montgomery multiply of the classic block. Requires
 *        @ref protocore_rsa_hw_acquire first.
 * @param z      result, @p words little-endian limbs (safe to alias @p x or @p y). It is below 2m, and the caller
 *               reduces it.
 * @param x,y    operands, canonical (< m).
 * @param m      the modulus (canonical @p words limbs, odd).
 * @param mprime Montgomery m' = -m^-1 mod 2^32.
 * @param words  limbs per operand, a multiple of 16.
 * @note The sequence is the vendor's esp_mont_hw_op: m, m' and the length, then x into X and y into Z, then the
 *       multiply. Every read of the block goes through the DPORT-safe read.
 * @warning A poll that passes PROTOCORE_RSA_SPIN_MAX zeroes z. A zero result fails every downstream check.
 */
static inline void protocore_rsa_montmul(uint32_t *z, const uint32_t *x, const uint32_t *y, const uint32_t *m,
                                         uint32_t mprime, unsigned words)
{
    PROTOCORE_HW_WR(PROTOCORE_RSA_MULT_MODE, words / 16u - 1u);
    PROTOCORE_HW_WR(PROTOCORE_RSA_MPRIME, mprime);
    for (unsigned i = 0; i < words; i++)
    {
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_M + 4u * i, m[i]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_X + 4u * i, x[i]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Z + 4u * i, y[i]);
    }
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTCLR, 1u);
    PROTOCORE_HW_WR(PROTOCORE_RSA_START, 1u);
    uint32_t spins = 0u;
    while (PROTOCORE_RSA_RD(PROTOCORE_RSA_DONE) == 0u)
    {
        spins++;
        if (spins >= PROTOCORE_RSA_SPIN_MAX)
        {
            for (unsigned i = 0; i < words; i++)
            {
                z[i] = 0u;
            }
            return;
        }
    }
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTCLR, 1u);
    for (unsigned i = 0; i < words; i++)
    {
        z[i] = PROTOCORE_RSA_RD(PROTOCORE_RSA_MEM_Z + 4u * i);
    }
}
#else
/**
 * @brief `z = x*y mod m` (@p words limbs) on the RSA accelerator. Requires @ref protocore_rsa_hw_acquire first.
 * @param z      result, @p words little-endian limbs (safe to alias @p x or @p y).
 * @param x,y    operands, canonical (< m).
 * @param m      the modulus (canonical @p words limbs).
 * @param mprime Montgomery m' = -m^-1 mod 2^32.
 * @param rinv   R^2 mod m; preloaded into the result block so MODMULT returns the plain residue x*y mod m
 *               and not a Montgomery form. Output is canonical (< m).
 */
static inline void protocore_rsa_modmul(uint32_t *z, const uint32_t *x, const uint32_t *y, const uint32_t *m,
                                        uint32_t mprime, const uint32_t *rinv, unsigned words)
{
    PROTOCORE_HW_WR(PROTOCORE_RSA_MODE, words - 1u); // mode = words - 1
    PROTOCORE_HW_WR(PROTOCORE_RSA_MPRIME, mprime);
    for (unsigned i = 0; i < words; i++)
    {
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_M + 4u * i, m[i]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_X + 4u * i, x[i]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Y + 4u * i, y[i]);
        // R^2 mod m in the result block -> plain (non-Montgomery) output
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Z + 4u * i, rinv[i]);
    }
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTCLR, 1u); // clear any stale done flag before starting
    PROTOCORE_HW_WR(PROTOCORE_RSA_START, 1u);
    uint32_t spins = 0u;
    while (PROTOCORE_HW_RD(PROTOCORE_RSA_DONE) == 0u) // wait until the done bit reads 1, bounded
    {
        spins++;
        if (spins >= PROTOCORE_RSA_SPIN_MAX)
        {
            for (unsigned i = 0; i < words; i++)
            {
                z[i] = 0u; // a zero result fails every downstream check
            }
            return;
        }
    }
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTCLR, 1u);
    for (unsigned i = 0; i < words; i++)
    {
        z[i] = PROTOCORE_HW_RD(PROTOCORE_RSA_MEM_Z + 4u * i);
    }
}

/**
 * @brief `z = x^y mod m` (@p words limbs) on the RSA accelerator, in constant time. Requires
 *        @ref protocore_rsa_hw_acquire first.
 * @param z      result, @p words little-endian limbs.
 * @param x      the base, canonical (< m).
 * @param y      the exponent, @p words limbs.
 * @param m      the modulus (canonical @p words limbs, odd).
 * @param mprime Montgomery m' = -m^-1 mod 2^32.
 * @param rinv   R^2 mod m, R = 2^(32 * words). It goes into the result block before the start.
 * @note The block runs with its constant-time option on and its search option off. Thus the time does not depend on
 *       the exponent's bits or its length. The exponent is a secret where this runs a DH share.
 * @warning A poll that passes PROTOCORE_RSA_MODEXP_SPIN_MAX zeroes z. A zero result fails every downstream check.
 */
static inline void protocore_rsa_modexp(uint32_t *z, const uint32_t *x, const uint32_t *y, const uint32_t *m,
                                        uint32_t mprime, const uint32_t *rinv, unsigned words)
{
    PROTOCORE_HW_WR(PROTOCORE_RSA_MODE, words - 1u);
    PROTOCORE_HW_WR(PROTOCORE_RSA_MPRIME, mprime);
    for (unsigned i = 0; i < words; i++)
    {
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_M + 4u * i, m[i]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_X + 4u * i, x[i]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Y + 4u * i, y[i]);
        PROTOCORE_HW_WR(PROTOCORE_RSA_MEM_Z + 4u * i, rinv[i]);
    }
    PROTOCORE_HW_WR(PROTOCORE_RSA_CONSTANT_TIME, 1u);
    PROTOCORE_HW_WR(PROTOCORE_RSA_SEARCH_OPEN, 0u);
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTCLR, 1u);
    PROTOCORE_HW_WR(PROTOCORE_RSA_MODEXP_START, 1u);
    uint32_t spins = 0u;
    while (PROTOCORE_HW_RD(PROTOCORE_RSA_DONE) == 0u)
    {
        spins++;
        if (spins >= PROTOCORE_RSA_MODEXP_SPIN_MAX)
        {
            for (unsigned i = 0; i < words; i++)
            {
                z[i] = 0u;
            }
            return;
        }
    }
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTCLR, 1u);
    for (unsigned i = 0; i < words; i++)
    {
        z[i] = PROTOCORE_HW_RD(PROTOCORE_RSA_MEM_Z + 4u * i);
    }
}
#endif // PROTOCORE_RSA_CLASSIC

#endif // PROTOCORE_RSA_HW
#endif // PROTOCORE_ESP_CRYPTO_HAL_H
