// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file s3_defaults.h
 * @brief ESP32-S3 die profile - dual Xtensa LX7, 512 KB SRAM, Wi-Fi 4 + BLE 5.0, Octal PSRAM.
 *
 * This die has more usable DRAM than the classic ESP32, and it has vector instructions. Thus the pools in RAM are
 * larger, also with no PSRAM. Its crypto hardware is AES, SHA, RSA/MPI, HMAC and DS, with no ECC and no ECDSA. The
 * includes at the end give the sizes, and each macro has an `#ifndef` guard. Thus a -D value comes first.
 */

#ifndef PROTOCORE_S3_DEFAULTS_H
#define PROTOCORE_S3_DEFAULTS_H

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
// only these names. The register offsets are the same on each die with this SHA peripheral, and the driver has them.
// The base, and the bits for the clock, the reset and the hold, are different on each die. Reset holds SHA while the
// reset bits of the sibling DS and HMAC are on. Thus both clear.
#ifndef PROTOCORE_SHA_BASE
#define PROTOCORE_SHA_BASE 0x6003B000u
#endif
#ifndef PROTOCORE_SHA_CLK_REG
#define PROTOCORE_SHA_CLK_REG 0x600C001Cu // SYSTEM_PERIP_CLK_EN1_REG
#endif
#ifndef PROTOCORE_SHA_CLK_BIT
#define PROTOCORE_SHA_CLK_BIT (1u << 2) // SYSTEM_CRYPTO_SHA_CLK_EN
#endif
#ifndef PROTOCORE_SHA_RST_REG
#define PROTOCORE_SHA_RST_REG 0x600C0024u // SYSTEM_PERIP_RST_EN1_REG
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
#define PROTOCORE_AES_CLK_REG 0x600C001Cu // SYSTEM_PERIP_CLK_EN1_REG
#endif
#ifndef PROTOCORE_AES_CLK_BIT
#define PROTOCORE_AES_CLK_BIT (1u << 1) // SYSTEM_CRYPTO_AES_CLK_EN
#endif
#ifndef PROTOCORE_AES_RST_REG
#define PROTOCORE_AES_RST_REG 0x600C0024u // SYSTEM_PERIP_RST_EN1_REG
#endif
#ifndef PROTOCORE_AES_RST_BIT
#define PROTOCORE_AES_RST_BIT (1u << 1) // SYSTEM_CRYPTO_AES_RST
#endif
// The resets of the blocks that keep SHA and AES in reset too. esp_crypto_reset.h has which block keeps which one.
#ifndef PROTOCORE_DS_RST_REG
#define PROTOCORE_DS_RST_REG 0x600C0024u // SYSTEM_PERIP_RST_EN1_REG
#endif
#ifndef PROTOCORE_DS_RST_BIT
#define PROTOCORE_DS_RST_BIT (1u << 4) // SYSTEM_CRYPTO_DS_RST
#endif
#ifndef PROTOCORE_HMAC_RST_REG
#define PROTOCORE_HMAC_RST_REG 0x600C0024u // SYSTEM_PERIP_RST_EN1_REG
#endif
#ifndef PROTOCORE_HMAC_RST_BIT
#define PROTOCORE_HMAC_RST_BIT (1u << 5) // SYSTEM_CRYPTO_HMAC_RST
#endif

// --- Vector unit ---
// The PIE (Processor Instruction Extensions) of the LX7 has 128-bit vector registers. They have their own path for
// loads and stores, and they compare bytes in lanes. A PIE load needs a pointer with an alignment of 16 bytes. Thus
// the code that reads this flag asserts that alignment itself.
#ifndef PROTOCORE_HW_SIMD
#define PROTOCORE_HW_SIMD 1
#endif
#ifndef PROTOCORE_HW_SIMD_BYTES
#define PROTOCORE_HW_SIMD_BYTES 16
#endif

#include "large_sram_sizing.h"

// The floor comes last. The first definition of a macro stays, and the floor gives each macro that has none.
#include "../classic_defaults.h"

#endif // PROTOCORE_S3_DEFAULTS_H
