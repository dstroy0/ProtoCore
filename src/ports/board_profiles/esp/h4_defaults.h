// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h4_defaults.h
 * @brief ESP32-H4 die profile (PREVIEW) - dual RISC-V, 384 KB SRAM, BLE 5.4 + 802.15.4, no Wi-Fi.
 *
 * PREVIEW (target present since ESP-IDF v6.0, not a stable release - re-verify at release). The
 * dual-core H2 successor with more RAM and PSRAM support, for wireless-audio / Matter. No Wi-Fi;
 * BLE 5.4 + 802.15.4. Crypto HW: AES, SHA, ECC, ECDSA, HMAC. It has NO RSA/MPI and NO DS. classic_defaults.h is the
 * sizing floor; every macro is `#ifndef`-guarded.
 */

#ifndef PROTOCORE_H4_DEFAULTS_H
#define PROTOCORE_H4_DEFAULTS_H

// --- HW crypto accelerators (no RSA/MPI, no DS) ---
#ifndef PROTOCORE_HW_AES
#define PROTOCORE_HW_AES 1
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
#define PROTOCORE_HW_ECDSA 1
#endif
#ifndef PROTOCORE_HW_HMAC
#define PROTOCORE_HW_HMAC 1
#endif
#ifndef PROTOCORE_HW_DS
#define PROTOCORE_HW_DS 0
#endif

#include "medium_sram_sizing.h"

// The floor comes last. The first definition of a macro stays, and the floor gives each macro that has none.
#include "../classic_defaults.h"

#endif // PROTOCORE_H4_DEFAULTS_H
