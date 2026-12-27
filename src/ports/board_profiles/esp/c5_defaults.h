// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file c5_defaults.h
 * @brief ESP32-C5 die profile - single RISC-V (+LP), 384 KB SRAM, dual-band Wi-Fi 6, PSRAM.
 *
 * First RISC-V part with 2.4 + 5 GHz dual-band Wi-Fi 6 (plus BLE 5.0 and 802.15.4). 384 KB HP SRAM
 * with a roomy usable-DRAM map. Thus a small bump over the floor. Full crypto HW: AES, SHA, RSA/MPI,
 * ECC, ECDSA, HMAC, DS. Supports external PSRAM. classic_defaults.h is the sizing floor; every
 * macro is `#ifndef`-guarded.
 */

#ifndef PROTOCORE_C5_DEFAULTS_H
#define PROTOCORE_C5_DEFAULTS_H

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
#define PROTOCORE_SHA_CLK_REG 0x600960D0u // PCR_SHA_CONF_REG
#endif
#ifndef PROTOCORE_SHA_CLK_BIT
#define PROTOCORE_SHA_CLK_BIT (1u << 0) // PCR_SHA_CLK_EN
#endif
#ifndef PROTOCORE_SHA_RST_REG
#define PROTOCORE_SHA_RST_REG 0x600960D0u // PCR_SHA_CONF_REG (same reg)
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
#define PROTOCORE_AES_CLK_REG 0x600960CCu // PCR_AES_CONF_REG
#endif
#ifndef PROTOCORE_AES_CLK_BIT
#define PROTOCORE_AES_CLK_BIT (1u << 0) // PCR_AES_CLK_EN
#endif
#ifndef PROTOCORE_AES_RST_REG
#define PROTOCORE_AES_RST_REG 0x600960CCu // PCR_AES_CONF_REG (same reg)
#endif
#ifndef PROTOCORE_AES_RST_BIT
#define PROTOCORE_AES_RST_BIT (1u << 1) // PCR_AES_RST_EN
#endif
// The resets of the blocks that keep SHA and AES in reset too. esp_crypto_reset.h has which block keeps which one.
#ifndef PROTOCORE_DS_RST_REG
#define PROTOCORE_DS_RST_REG 0x600960E4u // PCR_DS_CONF_REG
#endif
#ifndef PROTOCORE_DS_RST_BIT
#define PROTOCORE_DS_RST_BIT (1u << 1) // PCR_DS_RST_EN
#endif
#ifndef PROTOCORE_HMAC_RST_REG
#define PROTOCORE_HMAC_RST_REG 0x600960E8u // PCR_HMAC_CONF_REG
#endif
#ifndef PROTOCORE_HMAC_RST_BIT
#define PROTOCORE_HMAC_RST_BIT (1u << 1) // PCR_HMAC_RST_EN
#endif
#ifndef PROTOCORE_ECDSA_RST_REG
#define PROTOCORE_ECDSA_RST_REG 0x600960ECu // PCR_ECDSA_CONF_REG
#endif
#ifndef PROTOCORE_ECDSA_RST_BIT
#define PROTOCORE_ECDSA_RST_BIT (1u << 1) // PCR_ECDSA_RST_EN
#endif

#include "medium_sram_sizing.h"

// The floor comes last. The first definition of a macro stays, and the floor gives each macro that has none.
#include "../classic_defaults.h"

#endif // PROTOCORE_C5_DEFAULTS_H
