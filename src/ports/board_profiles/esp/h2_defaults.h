// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h2_defaults.h
 * @brief ESP32-H2 die profile - single RISC-V, 320 KB SRAM, BLE 5.0 + 802.15.4, NO Wi-Fi.
 *
 * A Thread/Zigbee/Matter radio part: 802.15.4 + BLE 5.0, no Wi-Fi. 320 KB SRAM, single core. Thus it
 * stays at the conservative floor. Full crypto HW: AES, SHA, RSA/MPI, ECC, ECDSA, HMAC, DS. No
 * PSRAM. classic_defaults.h is the sizing floor; every macro is `#ifndef`-guarded.
 */

#ifndef PROTOCORE_H2_DEFAULTS_H
#define PROTOCORE_H2_DEFAULTS_H

// --- HW crypto accelerators (full suite) ---
#ifndef PROTOCORE_HW_AES
#define PROTOCORE_HW_AES 1
#endif
#ifndef PROTOCORE_HW_SHA
#define PROTOCORE_HW_SHA 1
#endif
#ifndef PROTOCORE_HW_RSA
#define PROTOCORE_HW_RSA 1
#endif
#ifndef PROTOCORE_HW_ECC
#define PROTOCORE_HW_ECC 1
#endif
#ifndef PROTOCORE_HW_ECDSA
#define PROTOCORE_HW_ECDSA 1
#endif
#ifndef PROTOCORE_HW_HMAC
#define PROTOCORE_HW_HMAC 1
#endif
#ifndef PROTOCORE_HW_DS
#define PROTOCORE_HW_DS 1
#endif

// --- SHA accelerator register map --- This file names the die. Thus this file gives the values, and the driver reads
// only these names. Clock and reset share one PCR register.
#ifndef PROTOCORE_SHA_BASE
#define PROTOCORE_SHA_BASE 0x60089000u
#endif
#ifndef PROTOCORE_SHA_CLK_REG
#define PROTOCORE_SHA_CLK_REG 0x600960C8u // PCR_SHA_CONF_REG
#endif
#ifndef PROTOCORE_SHA_CLK_BIT
#define PROTOCORE_SHA_CLK_BIT (1u << 0) // PCR_SHA_CLK_EN
#endif
#ifndef PROTOCORE_SHA_RST_REG
#define PROTOCORE_SHA_RST_REG 0x600960C8u // PCR_SHA_CONF_REG (same reg)
#endif
#ifndef PROTOCORE_SHA_RST_BIT
#define PROTOCORE_SHA_RST_BIT (1u << 1) // PCR_SHA_RST_EN
#endif

// AES accelerator: the block register window and the clock/reset bits that bring it up.
// The AES engine of idemIP drives the block through src/ports/esp/esp_aes_hal.h.
#ifndef PROTOCORE_AES_BASE
#define PROTOCORE_AES_BASE 0x60088000u
#endif
#ifndef PROTOCORE_AES_CLK_REG
#define PROTOCORE_AES_CLK_REG 0x600960C4u // PCR_AES_CONF_REG
#endif
#ifndef PROTOCORE_AES_CLK_BIT
#define PROTOCORE_AES_CLK_BIT (1u << 0) // PCR_AES_CLK_EN
#endif
#ifndef PROTOCORE_AES_RST_REG
#define PROTOCORE_AES_RST_REG 0x600960C4u // PCR_AES_CONF_REG (same reg)
#endif
#ifndef PROTOCORE_AES_RST_BIT
#define PROTOCORE_AES_RST_BIT (1u << 1) // PCR_AES_RST_EN
#endif
// The resets of the blocks that keep SHA and AES in reset too. esp_crypto_reset.h has which block keeps which one.
#ifndef PROTOCORE_DS_RST_REG
#define PROTOCORE_DS_RST_REG 0x600960DCu // PCR_DS_CONF_REG
#endif
#ifndef PROTOCORE_DS_RST_BIT
#define PROTOCORE_DS_RST_BIT (1u << 1) // PCR_DS_RST_EN
#endif
#ifndef PROTOCORE_HMAC_RST_REG
#define PROTOCORE_HMAC_RST_REG 0x600960E0u // PCR_HMAC_CONF_REG
#endif
#ifndef PROTOCORE_HMAC_RST_BIT
#define PROTOCORE_HMAC_RST_BIT (1u << 1) // PCR_HMAC_RST_EN
#endif
#ifndef PROTOCORE_ECDSA_RST_REG
#define PROTOCORE_ECDSA_RST_REG 0x600960E4u // PCR_ECDSA_CONF_REG
#endif
#ifndef PROTOCORE_ECDSA_RST_BIT
#define PROTOCORE_ECDSA_RST_BIT (1u << 1) // PCR_ECDSA_RST_EN
#endif

#include "small_sram_sizing.h"

// The floor comes last. The first definition of a macro stays, and the floor gives each macro that has none.
#include "../classic_defaults.h"

#endif // PROTOCORE_H2_DEFAULTS_H
