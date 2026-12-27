// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file c3_defaults.h
 * @brief ESP32-C3 die profile - single RISC-V, 400 KB SRAM, Wi-Fi 4 + BLE 5.0, no PSRAM.
 *
 * The mainstream single-core RISC-V drop-in for the classic ESP32. 400 KB SRAM with a roomier
 * usable-DRAM map than the classic die. Thus a small bump over the floor; single core keeps the
 * concurrency-bound pools modest. Crypto HW: AES, SHA, RSA/MPI, HMAC, DS (no ECC/ECDSA). No PSRAM.
 * classic_defaults.h is the sizing floor; every macro is `#ifndef`-guarded.
 */

#ifndef PROTOCORE_C3_DEFAULTS_H
#define PROTOCORE_C3_DEFAULTS_H

// --- HW crypto accelerators ---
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
#define PROTOCORE_HW_ECC 0
#endif
#ifndef PROTOCORE_HW_ECDSA
#define PROTOCORE_HW_ECDSA 0
#endif
#ifndef PROTOCORE_HW_HMAC
#define PROTOCORE_HW_HMAC 1
#endif
#ifndef PROTOCORE_HW_DS
#define PROTOCORE_HW_DS 1
#endif

// --- SHA accelerator register map --- This file names the die. Thus this file gives the values, and the driver reads
// only these names. Reset holds SHA while the reset bits of the sibling DS and HMAC are on. Thus both clear.
#ifndef PROTOCORE_SHA_BASE
#define PROTOCORE_SHA_BASE 0x6003B000u
#endif
#ifndef PROTOCORE_SHA_CLK_REG
#define PROTOCORE_SHA_CLK_REG 0x600C0014u // SYSTEM_PERIP_CLK_EN1_REG
#endif
#ifndef PROTOCORE_SHA_CLK_BIT
#define PROTOCORE_SHA_CLK_BIT (1u << 2) // SYSTEM_CRYPTO_SHA_CLK_EN
#endif
#ifndef PROTOCORE_SHA_RST_REG
#define PROTOCORE_SHA_RST_REG 0x600C001Cu // SYSTEM_PERIP_RST_EN1_REG
#endif
#ifndef PROTOCORE_SHA_RST_BIT
#define PROTOCORE_SHA_RST_BIT (1u << 2) // SYSTEM_CRYPTO_SHA_RST
#endif

// AES accelerator: the block register window and the clock/reset bits that bring it up.
// The AES engine of idemIP drives the block through src/ports/esp/esp_aes_hal.h.
#ifndef PROTOCORE_AES_BASE
#define PROTOCORE_AES_BASE 0x6003A000u
#endif
#ifndef PROTOCORE_AES_CLK_REG
#define PROTOCORE_AES_CLK_REG 0x600C0014u // SYSTEM_PERIP_CLK_EN1_REG
#endif
#ifndef PROTOCORE_AES_CLK_BIT
#define PROTOCORE_AES_CLK_BIT (1u << 1) // SYSTEM_CRYPTO_AES_CLK_EN
#endif
#ifndef PROTOCORE_AES_RST_REG
#define PROTOCORE_AES_RST_REG 0x600C001Cu // SYSTEM_PERIP_RST_EN1_REG
#endif
#ifndef PROTOCORE_AES_RST_BIT
#define PROTOCORE_AES_RST_BIT (1u << 1) // SYSTEM_CRYPTO_AES_RST
#endif
// The resets of the blocks that keep SHA and AES in reset too. esp_crypto_reset.h has which block keeps which one.
#ifndef PROTOCORE_DS_RST_REG
#define PROTOCORE_DS_RST_REG 0x600C001Cu // SYSTEM_PERIP_RST_EN1_REG
#endif
#ifndef PROTOCORE_DS_RST_BIT
#define PROTOCORE_DS_RST_BIT (1u << 4) // SYSTEM_CRYPTO_DS_RST
#endif
#ifndef PROTOCORE_HMAC_RST_REG
#define PROTOCORE_HMAC_RST_REG 0x600C001Cu // SYSTEM_PERIP_RST_EN1_REG
#endif
#ifndef PROTOCORE_HMAC_RST_BIT
#define PROTOCORE_HMAC_RST_BIT (1u << 5) // SYSTEM_CRYPTO_HMAC_RST
#endif

#include "medium_sram_sizing.h"

// The floor comes last. The first definition of a macro stays, and the floor gives each macro that has none.
#include "../classic_defaults.h"

#endif // PROTOCORE_C3_DEFAULTS_H
