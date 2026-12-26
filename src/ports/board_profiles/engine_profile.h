// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file engine_profile.h
 * @brief The accelerators that a die gives to the cryptography of idemIP.
 *
 * The header idemip_capabilities.h reads this file, because idemIP has no software arm where an engine is on. Thus the
 * sources of idemIP and of ProtoCore see the same value. src/ports/esp/esp_crypto_engines.c has the tables.
 *
 * A die is in a list only where a header in src/ports/esp has the register map of its block. Each other die, and each
 * host, takes the software of idemIP.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_ENGINE_PROFILE_H
#define PROTOCORE_ENGINE_PROFILE_H

// sdkconfig.h names the die, and it holds only definitions. A host has no such file.
#if defined(__has_include)
#if __has_include("sdkconfig.h")
#include "sdkconfig.h" // CONFIG_IDF_TARGET_*: the die
#endif
#endif

// The SHA block. The engine table of idemIP has SHA-1, SHA-256 and SHA-512. The C3, the C6 and the H2 have no SHA-512
// in their block, and thus they take the software.
#ifndef IDEMIP_SHA_ENGINE
#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3) || defined(CONFIG_IDF_TARGET_ESP32C5) ||  \
    defined(CONFIG_IDF_TARGET_ESP32P4)
#define IDEMIP_SHA_ENGINE 1
#else
#define IDEMIP_SHA_ENGINE 0
#endif
#endif

// The AES block.
#ifndef IDEMIP_AES_ENGINE
#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3) || defined(CONFIG_IDF_TARGET_ESP32C3) ||  \
    defined(CONFIG_IDF_TARGET_ESP32C5) || defined(CONFIG_IDF_TARGET_ESP32C6) || defined(CONFIG_IDF_TARGET_ESP32H2) ||  \
    defined(CONFIG_IDF_TARGET_ESP32P4)
#define IDEMIP_AES_ENGINE 1
#else
#define IDEMIP_AES_ENGINE 0
#endif
#endif

// The RSA block, for the products of RSA, group 14 and P-256. Only the Arduino core gives it to this library.
#ifndef IDEMIP_MODN_ENGINE
#if defined(ARDUINO) &&                                                                                                \
    (defined(CONFIG_IDF_TARGET_ESP32) || defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3) ||   \
     defined(CONFIG_IDF_TARGET_ESP32C3) || defined(CONFIG_IDF_TARGET_ESP32C5) || defined(CONFIG_IDF_TARGET_ESP32C6) || \
     defined(CONFIG_IDF_TARGET_ESP32H2) || defined(CONFIG_IDF_TARGET_ESP32P4))
#define IDEMIP_MODN_ENGINE 1
#else
#define IDEMIP_MODN_ENGINE 0
#endif
#endif

#endif // PROTOCORE_ENGINE_PROFILE_H
