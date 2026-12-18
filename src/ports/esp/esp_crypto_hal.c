// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_crypto_hal.c
 * @brief Real-HAL implementation: single-owner RSA/MPI accelerator, brought up by DIRECT register writes.
 *
 * Self-contained: uses only this HAL's own register map (esp_crypto_hal.h) and FreeRTOS for the one shared
 * exclusivity mutex - no `soc/` header, no `esp_mpi_*` / `mpi_hal_*` / `mpi_ll_*` symbol. The exclusivity
 * mutex must be ONE global instance shared by every translation unit that drives the accelerator. Thus
 * acquire/release live here (a header-only `static` would give each TU its own copy - not a lock).
 *
 * Bring-up is ON DEMAND and the peripheral is then LEFT running: a run of MODMULTs is stateless (each reloads
 * all operands). Thus re-resetting/power-cycling between ops is unnecessary - and, measured on-device, a per-op
 * power-cycle is not even deterministic (a re-init right after a teardown can return a wrong first result). We
 * bring up only when the peripheral is not already clocked+powered: at cold boot, or after another RSA-
 * peripheral user powered it down on its own teardown. Detection reads the clock-domain
 * registers (always accessible), never the possibly-unclocked RSA block.
 */

#include "ports/esp/esp_crypto_hal.h"

#ifdef PROTOCORE_RSA_HW

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

// All RSA/MPI-accelerator ownership state in one owned context (internal linkage): the PC exclusivity mutex
// (one global instance, shared across every TU that drives the accelerator) and the spinlock guarding both its
// lazy creation and the clock/reset register-modify-write (those clock-domain registers are shared with other
// peripherals). One named owner, unreachable cross-TU.
typedef struct
{
    SemaphoreHandle_t lock; // PC recursive mutex; held across a whole scalar-mult run
    portMUX_TYPE hw_mux;    // guards lazy mutex creation and the shared clock/reset RMW + memory-init
} HalRsaCtx;
static HalRsaCtx s_rsa = {NULL, portMUX_INITIALIZER_UNLOCKED};

// Is the accelerator already clocked (and, where applicable, powered)? Reads clock-domain registers only,
// which are always accessible even when the RSA block itself is unclocked.
static embed_bool rsa_is_up(void)
{
    const embed_bool clocked = (PROTOCORE_RSA_RD(PROTOCORE_RSA_CLK_REG) & PROTOCORE_RSA_CLK_BIT) != 0u;
#if PROTOCORE_RSA_HAS_PD
    const embed_bool powered = (PROTOCORE_RSA_RD(PROTOCORE_RSA_PD_REG) & PROTOCORE_RSA_PD_DOWN_BIT) == 0u;
    return clocked && powered;
#else
    return clocked;
#endif
}

// Bring the accelerator up by direct register writes: enable the bus clock, pulse the RSA reset (and release
// the sibling resets that would otherwise hold RSA in reset), power up the RSA memory (hw_ver1 only), then
// spin until the memory-init completes. The clock/reset registers are RMW-shared with other peripherals. Thus
// the caller holds s_rsa.hw_mux. Each RMW is an explicit read-modify-write of one bit.
static void rsa_bring_up(void)
{
    uint32_t v = PROTOCORE_RSA_RD(PROTOCORE_RSA_CLK_REG);
    v |= PROTOCORE_RSA_CLK_BIT; // bus clock on
    PROTOCORE_HW_WR(PROTOCORE_RSA_CLK_REG, v);

#ifdef PROTOCORE_RSA_POWER_FIRST
    v = PROTOCORE_RSA_RD(PROTOCORE_RSA_PD_REG);
    v &= ~PROTOCORE_RSA_PD_UP_CLEAR; // power up the RSA memory before the reset pulse, as the vendor does on this die
    PROTOCORE_HW_WR(PROTOCORE_RSA_PD_REG, v);
#endif

    v = PROTOCORE_RSA_RD(PROTOCORE_RSA_RST_REG);
    v |= PROTOCORE_RSA_RST_BIT; // assert RSA reset
    PROTOCORE_HW_WR(PROTOCORE_RSA_RST_REG, v);
    v = PROTOCORE_RSA_RD(PROTOCORE_RSA_RST_REG);
    v &= ~PROTOCORE_RSA_RST_BIT; // deassert RSA reset
    PROTOCORE_HW_WR(PROTOCORE_RSA_RST_REG, v);

    v = PROTOCORE_RSA_RD(PROTOCORE_RSA_HOLD_REG);
    v &= ~PROTOCORE_RSA_HOLD_CLEAR; // release the sibling resets (DS / crypto / ECDSA) that would hold RSA in reset
    PROTOCORE_HW_WR(PROTOCORE_RSA_HOLD_REG, v);

#ifdef PROTOCORE_RSA_HOLD2_REG
    v = PROTOCORE_RSA_RD(PROTOCORE_RSA_HOLD2_REG);
    v &= ~PROTOCORE_RSA_HOLD2_CLEAR; // some dies (C5/H2) hold the ECDSA reset in a second, separate register
    PROTOCORE_HW_WR(PROTOCORE_RSA_HOLD2_REG, v);
#endif

#if PROTOCORE_RSA_HAS_PD && !defined(PROTOCORE_RSA_POWER_FIRST)
    v = PROTOCORE_RSA_RD(PROTOCORE_RSA_PD_REG);
    v &= ~PROTOCORE_RSA_PD_UP_CLEAR; // power up the RSA memory
    PROTOCORE_HW_WR(PROTOCORE_RSA_PD_REG, v);
#endif

    // Bounded: this runs with interrupts off. Thus a clean bit that never clears would leave only the
    // watchdog. On expiry the block is left as it is and the modmul that follows zeroes its result.
    uint32_t spins = 0u;
    while (!PROTOCORE_RSA_CLEAN_READY(PROTOCORE_RSA_RD(PROTOCORE_RSA_CLEAN))) // wait for the memory init to complete
    {
        spins++;
        if (spins >= PROTOCORE_RSA_SPIN_MAX)
        {
            return;
        }
    }
}

void protocore_rsa_hw_acquire(void)
{
    if (s_rsa.lock == NULL)
    {
        portENTER_CRITICAL(&s_rsa.hw_mux);
        if (s_rsa.lock == NULL)
        {
            s_rsa.lock = xSemaphoreCreateRecursiveMutex();
        }
        portEXIT_CRITICAL(&s_rsa.hw_mux);
    }
    xSemaphoreTakeRecursive(s_rsa.lock, portMAX_DELAY);

    if (!rsa_is_up())
    {
        // Bring-up runs interrupts-off: the memory-init must not be preempted, or the idle task can gate the
        // RSA clock mid-init and the clean bit never clears.
        portENTER_CRITICAL(&s_rsa.hw_mux);
        rsa_bring_up();
        portEXIT_CRITICAL(&s_rsa.hw_mux);
    }
#ifndef PROTOCORE_RSA_CLASSIC
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTENA, 0u); // poll only, no completion IRQ
#endif
}

void protocore_rsa_hw_release(void)
{
    // Leave the peripheral clocked+powered for the next op (a MODMULT run is stateless; a per-op power-cycle is
    // both wasteful and, measured, non-deterministic). It is re-brought-up on the next acquire only if some
    // other user powered it down meanwhile.
    (void)xSemaphoreGiveRecursive(s_rsa.lock); // a give on a mutex this task holds has no failure to report
}

#endif // PROTOCORE_RSA_HW
