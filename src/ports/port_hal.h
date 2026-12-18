// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file port_hal.h
 * @brief The accelerator HALs the selected arm answers with.
 *
 * Reached from config/platform/platform.h after the primitive types exist, because a HAL header is
 * declared in them. That is the only reason it is not in the arm's answers header: those resolve the
 * capability axis before any type does.
 *
 * A module calls protocore_sha_hw_block / protocore_aes_hw_block / protocore_rsa_modmul inside its
 * own hardware arm and includes nothing to get them. Thus nothing under src/ names a HAL path. Each
 * include is gated on its own capability, which the arm's answers header stated.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PORT_HAL_H
#define PROTOCORE_PORT_HAL_H

#if PROTOCORE_VENDOR_ESP
#include "ports/esp/esp_aes_hal.h"    // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - gated on PROTOCORE_HAS_HW_AES
#include "ports/esp/esp_crypto_hal.h" // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - gated on PROTOCORE_RSA_HW
#include "ports/esp/esp_sha_hal.h"    // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - gated on PROTOCORE_HAS_HW_SHA
#elif PROTOCORE_HOST
#include "ports/host/host_aes_hal.h"    // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - gated on PROTOCORE_HAS_HW_AES
#include "ports/host/host_crypto_hal.h" // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - gated on PROTOCORE_RSA_MODMUL_HW
#include "ports/host/host_hw_reg.h"     // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - the modelled register bus
#include "ports/host/host_sha_hal.h"    // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - gated on PROTOCORE_HAS_HW_SHA
#endif

#endif // PROTOCORE_PORT_HAL_H
