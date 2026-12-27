// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_sha_hal.c
 * @brief The SHA block: the lock and the direct-register start.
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

#include "ports/esp/esp_sha_hal.h"

#if IDEMIP_SHA_ENGINE

#include "ports/esp/esp_crypto_reset.h" // the resets of the sibling blocks

#include "esp_crypto_lock.h"         // the lock that the crypto library of the vendor takes
#include "esp_private/periph_ctrl.h" // the lock of the clock and reset registers
#include "esp_system.h"              // esp_system_abort

// Does the accelerator run? It does when its clock is on and no reset has it. A sibling block can also keep it in
// reset. A software restart leaves the clock on and those siblings in reset, and SHA then gives zeros for each digest.
// Thus the clock alone is no answer. The registers are of the clock domain, and a read of them always works.
static embed_bool sha_is_up(void)
{
    const embed_bool clocked = (PROTOCORE_HW_RD(PROTOCORE_SHA_CLK_REG) & PROTOCORE_SHA_CLK_BIT) != 0u;
    const embed_bool in_reset = (PROTOCORE_HW_RD(PROTOCORE_SHA_RST_REG) & PROTOCORE_SHA_RST_BIT) != 0u;
    return (embed_bool)(clocked && !in_reset && !protocore_hw_sha_on_hold());
}

// Start the block: its clock, then a pulse of its reset. It also ends the resets of the
// sibling blocks that keep it in reset.
// The caller has the lock of periph_rcc_enter, because these registers have bits of other blocks.
static void sha_bring_up(void)
{
    embed_u32 v = PROTOCORE_HW_RD(PROTOCORE_SHA_CLK_REG);
    v |= PROTOCORE_SHA_CLK_BIT; // bus clock on
    PROTOCORE_HW_WR(PROTOCORE_SHA_CLK_REG, v);

    v = PROTOCORE_HW_RD(PROTOCORE_SHA_RST_REG);
    v |= PROTOCORE_SHA_RST_BIT; // assert SHA reset
    PROTOCORE_HW_WR(PROTOCORE_SHA_RST_REG, v);
    v = PROTOCORE_HW_RD(PROTOCORE_SHA_RST_REG);
    v &= ~PROTOCORE_SHA_RST_BIT; // deassert SHA reset
    PROTOCORE_HW_WR(PROTOCORE_SHA_RST_REG, v);

    protocore_hw_sha_end_hold();
}

void protocore_sha_hw_acquire(void)
{
    esp_crypto_sha_aes_lock_acquire();
    if (!sha_is_up())
    {
        periph_rcc_enter();
        sha_bring_up();
        periph_rcc_exit();
    }
    PROTOCORE_HW_WR(PROTOCORE_SHA_INT_ENA, 0u); // the end of a block comes from a poll
}

void protocore_sha_hw_release(void)
{
    // The clock stays on for the next operation of this library.
    esp_crypto_sha_aes_lock_release();
}

void protocore_sha_hw_stuck(void)
{
    esp_system_abort("the SHA accelerator did not end a block");
}

#endif // IDEMIP_SHA_ENGINE
