// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_crypto_hal.c
 * @brief The RSA block: the lock and the direct-register start.
 *
 * The crypto library of the vendor drives the same block, for Wi-Fi among others. It takes one
 * lock for it, and it stops the clock of the block at the end. Thus this file takes that same lock. The start runs
 * again where the clock is off.
 *
 * The lock is not recursive. A task that has it must not take it again.
 *
 * The clock and reset registers have bits of other blocks too. The start takes the lock that each driver of the
 * vendor takes for them.
 */

#include "ports/esp/esp_crypto_hal.h"

#if IDEMIP_MODN_ENGINE

#include "esp_crypto_lock.h"         // the lock that the crypto library of the vendor takes
#include "esp_private/periph_ctrl.h" // the lock of the clock and reset registers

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

// Start the block: its clock, then a pulse of its reset. It ends each other reset that
// keeps the block in reset, starts its memory, and polls until that memory is clean.
// The caller has the lock of periph_rcc_enter, because these registers have bits of other blocks.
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
    esp_crypto_mpi_lock_acquire();
    if (!rsa_is_up())
    {
        periph_rcc_enter();
        rsa_bring_up();
        periph_rcc_exit();
    }
#ifndef PROTOCORE_RSA_CLASSIC
    PROTOCORE_HW_WR(PROTOCORE_RSA_INTENA, 0u); // the end of a product comes from a poll
#endif
}

void protocore_rsa_hw_release(void)
{
    // The clock stays on for the next operation of this library.
    esp_crypto_mpi_lock_release();
}

#endif // IDEMIP_MODN_ENGINE
