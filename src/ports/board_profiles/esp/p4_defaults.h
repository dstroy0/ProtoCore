// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file p4_defaults.h
 * @brief ESP32-P4 die profile - dual RISC-V + FPU up to 400 MHz, 768 KB L2MEM, no radio.
 *
 * The high-performance host MCU: dual RISC-V with FPU/AI, MIPI-CSI/DSI, USB-HS, and the largest
 * internal SRAM (768 KB L2MEM). It has NO built-in radio (pairs with a companion Wi-Fi/BT chip),
 * and is commonly fitted with high-bandwidth PSRAM up to 32 MB (a PSRAM profile, included first,
 * scales further). Full crypto HW: AES, SHA, RSA/MPI (4096-bit), ECC, ECDSA, HMAC, DS.
 * classic_defaults.h is the sizing floor; every macro is `#ifndef`-guarded.
 */

#ifndef PROTOCORE_P4_DEFAULTS_H
#define PROTOCORE_P4_DEFAULTS_H

// --- HW crypto accelerators (full suite, RSA up to 4096-bit) ---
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
// only these names. Clock and reset sit in separate HP_SYS_CLKRST registers and nothing else holds SHA. Thus the
// hold-clear mask is empty.
#ifndef PROTOCORE_SHA_BASE
#define PROTOCORE_SHA_BASE 0x50091000u
#endif
#ifndef PROTOCORE_SHA_CLK_REG
#define PROTOCORE_SHA_CLK_REG 0x500E60A8u // HP_SYS_CLKRST_PERI_CLK_CTRL25_REG
#endif
#ifndef PROTOCORE_SHA_CLK_BIT
#define PROTOCORE_SHA_CLK_BIT (1u << 20) // REG_CRYPTO_SHA_CLK_EN
#endif
#ifndef PROTOCORE_SHA_RST_REG
#define PROTOCORE_SHA_RST_REG 0x500E60C8u // HP_SYS_CLKRST_HP_RST_EN2_REG
#endif
#ifndef PROTOCORE_SHA_RST_BIT
#define PROTOCORE_SHA_RST_BIT (1u << 18) // REG_RST_EN_SHA
#endif

// AES accelerator: the block register window and the clock/reset bits that bring it up.
// The AES engine of idemIP drives the block through src/ports/esp/esp_aes_hal.h.
#ifndef PROTOCORE_AES_BASE
#define PROTOCORE_AES_BASE 0x50090000u
#endif
#ifndef PROTOCORE_AES_CLK_REG
#define PROTOCORE_AES_CLK_REG 0x500E60A8u // HP_SYS_CLKRST_PERI_CLK_CTRL25_REG
#endif
#ifndef PROTOCORE_AES_CLK_BIT
#define PROTOCORE_AES_CLK_BIT (1u << 14) // REG_CRYPTO_AES_CLK_EN
#endif
#ifndef PROTOCORE_AES_RST_REG
#define PROTOCORE_AES_RST_REG 0x500E60C8u // HP_SYS_CLKRST_HP_RST_EN2_REG
#endif
#ifndef PROTOCORE_AES_RST_BIT
#define PROTOCORE_AES_RST_BIT (1u << 16) // REG_RST_EN_AES
#endif
// The resets of the blocks that keep SHA and AES in reset too. esp_crypto_reset.h has which block keeps which one.
#ifndef PROTOCORE_DS_RST_REG
#define PROTOCORE_DS_RST_REG 0x500E60C8u // HP_SYS_CLKRST_HP_RST_EN2_REG
#endif
#ifndef PROTOCORE_DS_RST_BIT
#define PROTOCORE_DS_RST_BIT (1u << 17) // REG_RST_EN_DS
#endif
#ifndef PROTOCORE_HMAC_RST_REG
#define PROTOCORE_HMAC_RST_REG 0x500E60C8u // HP_SYS_CLKRST_HP_RST_EN2_REG
#endif
#ifndef PROTOCORE_HMAC_RST_BIT
#define PROTOCORE_HMAC_RST_BIT (1u << 19) // REG_RST_EN_HMAC
#endif
#ifndef PROTOCORE_ECDSA_RST_REG
#define PROTOCORE_ECDSA_RST_REG 0x500E60C8u // HP_SYS_CLKRST_HP_RST_EN2_REG
#endif
#ifndef PROTOCORE_ECDSA_RST_BIT
#define PROTOCORE_ECDSA_RST_BIT (1u << 20) // REG_RST_EN_ECDSA
#endif
#ifndef PROTOCORE_CRYPTO_RST_REG
#define PROTOCORE_CRYPTO_RST_REG 0x500E60C8u // HP_SYS_CLKRST_HP_RST_EN2_REG
#endif
#ifndef PROTOCORE_CRYPTO_RST_BIT
#define PROTOCORE_CRYPTO_RST_BIT (1u << 14) // REG_RST_EN_CRYPTO
#endif

// --- Sizing (largest no-PSRAM bump: 768 KB L2MEM + fast dual core) ---
// Internal-SRAM-budget values; a PSRAM-size profile (included first) scales the RAM-backed buffers
// further and moves the big TLS / HTTP-2 pools to the (up to 32 MB) high-bandwidth PSRAM.

// The buffers of each connection.
#ifndef RX_BUF_SIZE
#define RX_BUF_SIZE 2048
#endif
#ifndef PROTOCORE_PLAINTEXT_BODY_ROOM
#define PROTOCORE_PLAINTEXT_BODY_ROOM 16384
#endif
#ifndef PROTOCORE_CLIENT_RX_BUF
#define PROTOCORE_CLIENT_RX_BUF 8192
#endif

// HTTP surface.
#ifndef MAX_ROUTES
#define MAX_ROUTES 48
#endif
#ifndef MAX_HEADERS
#define MAX_HEADERS 24
#endif
#ifndef BODY_BUF_SIZE
#define BODY_BUF_SIZE 2048
#endif

// SSH server + reverse-SSH client.
#ifndef PROTOCORE_SSH_MAX_CHANNELS
#define PROTOCORE_SSH_MAX_CHANNELS 6
#endif
#ifndef PROTOCORE_SSH_CLIENT_MAX_CHANNELS
#define PROTOCORE_SSH_CLIENT_MAX_CHANNELS 8
#endif

// Edge cache + mesh (RAM-backed L1).
#ifndef PROTOCORE_EDGE_CACHE_SLOTS
#define PROTOCORE_EDGE_CACHE_SLOTS 12
#endif
#ifndef PROTOCORE_EDGE_BODY_MAX
#define PROTOCORE_EDGE_BODY_MAX 8192
#endif
#ifndef PROTOCORE_EDGE_FETCH_SLOTS
#define PROTOCORE_EDGE_FETCH_SLOTS 4
#endif
#ifndef PROTOCORE_MESH_MAX_PEERS
#define PROTOCORE_MESH_MAX_PEERS 8
#endif
#ifndef PROTOCORE_MESH_MAX_CONNS
#define PROTOCORE_MESH_MAX_CONNS 2
#endif

#include "../classic_defaults.h"
#endif // PROTOCORE_P4_DEFAULTS_H
