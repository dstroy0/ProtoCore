// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file c2_defaults.h
 * @brief ESP32-C2 (ESP8684) die profile - single RISC-V, 272 KB SRAM, Wi-Fi 4 + BLE 5.0, no PSRAM.
 *
 * The smallest die: its 272 KB of SRAM is less than the usable DRAM of the classic ESP32. Its crypto hardware is SHA
 * and ECC alone. It has no AES peripheral for general use, because its AES is the XTS engine for the flash. It has no
 * RSA/MPI, HMAC, DS or PSRAM. Thus secure boot uses ECC. The includes at the end give the sizes, and each
 * macro has an `#ifndef` guard.
 */

#ifndef PROTOCORE_C2_DEFAULTS_H
#define PROTOCORE_C2_DEFAULTS_H

// --- HW crypto accelerators (reduced: SHA + ECC only; no general AES, no RSA/HMAC/DS) ---
#ifndef PROTOCORE_HW_AES
#define PROTOCORE_HW_AES 0
#endif
#ifndef PROTOCORE_HW_SHA
#define PROTOCORE_HW_SHA 1
#endif
#ifndef PROTOCORE_HW_RSA
#define PROTOCORE_HW_RSA 0
#endif
#ifndef PROTOCORE_HW_ECC
#define PROTOCORE_HW_ECC 1
#endif
#ifndef PROTOCORE_HW_ECDSA
#define PROTOCORE_HW_ECDSA 0
#endif
#ifndef PROTOCORE_HW_HMAC
#define PROTOCORE_HW_HMAC 0
#endif
#ifndef PROTOCORE_HW_DS
#define PROTOCORE_HW_DS 0
#endif

#include "small_sram_sizing.h"

// The floor comes last. The first definition of a macro stays, and the floor gives each macro that has none.
#include "../classic_defaults.h"

#endif // PROTOCORE_C2_DEFAULTS_H
