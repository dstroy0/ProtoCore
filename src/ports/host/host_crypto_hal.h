// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_crypto_hal.h
 * @brief The host arm of the RSA/MPI accelerator: the same functions esp_crypto_hal.h states, in
 *        software.
 *
 * A part carries an RSA/MPI peripheral with a single-shot MODMULT and esp_crypto_hal.h drives it by
 * register. A host has no such window. Thus every arm built on that multiply - the canonical 25519
 * field layer, the P-256 field layer, and the modexp above them - would be uncompilable and
 * untestable off target. This states the SAME function against a software wide multiply and
 * reduction. Thus PROTOCORE_RSA_MODMUL_HW is a real capability on a native build.
 *
 * What this is and is not. It is the peripheral's CONTRACT - z = x*y mod m over @c words limbs,
 * canonical on the way out - answered in software. It is not its TIMING and not its register
 * sequence; those are esp_crypto_hal.h's and are checked on the part. The Montgomery constants the
 * peripheral needs to produce a plain residue are part of that register contract. Thus they are
 * accepted and unused here: an arm that passes the wrong ones is wrong on silicon and this will not
 * say so.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HOST_CRYPTO_HAL_H
#define PROTOCORE_HOST_CRYPTO_HAL_H

#include "protocore_config.h" // the entry point: PROTOCORE_HOST and the widths

// PROTOCORE_RSA_CLASSIC states the classic ESP32 block, whose one operation is a Montgomery multiply.
#if PROTOCORE_HOST && (PROTOCORE_RSA_MODMUL_HW || defined(PROTOCORE_RSA_CLASSIC))

EMBED_BEGIN_DECLS

/** @brief Limbs the widest operand this stand-in accepts: 2048-bit at 32 bits a limb. */
#define PROTOCORE_RSA_HOST_MAX_WORDS 64

/**
 * @brief Acquire the accelerator for a run of multiplies. The host stand-in has no clock, no reset
 *        and no other user. Thus this is the bracket's shape and nothing else.
 */
void protocore_rsa_hw_acquire(void);

/** @brief Release the accelerator. */
void protocore_rsa_hw_release(void);

/**
 * @brief `z = x*y mod m` over @p words little-endian limbs. Requires @ref protocore_rsa_hw_acquire.
 *
 * @param z      result, @p words limbs; safe to alias @p x or @p y.
 * @param x,y    operands, canonical (< m).
 * @param m      the modulus, canonical @p words limbs.
 * @param mprime Montgomery m' = -m^-1 mod 2^32. Part of the register contract; unused here.
 * @param rinv   R^2 mod m. Part of the register contract; unused here.
 * @param words  limbs per operand, at most PROTOCORE_RSA_HOST_MAX_WORDS.
 */
void protocore_rsa_modmul(uint32_t *z, const uint32_t *x, const uint32_t *y, const uint32_t *m, uint32_t mprime,
                          const uint32_t *rinv, unsigned words);

/**
 * @brief `z = x^y mod m` over @p words little-endian limbs. Requires @ref protocore_rsa_hw_acquire.
 *
 * @param z      result, @p words limbs.
 * @param x      the base, canonical (< m).
 * @param y      the exponent, @p words limbs.
 * @param m      the modulus, canonical @p words limbs, odd.
 * @param mprime Montgomery m' = -m^-1 mod 2^32.
 * @param rinv   R^2 mod m, R = 2^(32 * words).
 * @param words  limbs per operand, at most PROTOCORE_RSA_HOST_MAX_WORDS.
 * @note Each exponent bit costs one square and one multiply, and a mask selects the result. Thus the sequence of
 *       work does not depend on the exponent, as on the part.
 */
void protocore_rsa_modexp(uint32_t *z, const uint32_t *x, const uint32_t *y, const uint32_t *m, uint32_t mprime,
                          const uint32_t *rinv, unsigned words);

/**
 * @brief `z = x*y*R^-1 mod m`, R = 2^(32 * @p words), the Montgomery multiply of the classic block. Requires
 *        @ref protocore_rsa_hw_acquire.
 *
 * @param z      result, @p words limbs, below 2m; safe to alias @p x or @p y.
 * @param x,y    operands, canonical (< m).
 * @param m      the modulus, canonical @p words limbs, odd.
 * @param mprime Montgomery m' = -m^-1 mod 2^32.
 * @param words  limbs per operand, at most PROTOCORE_RSA_HOST_MAX_WORDS.
 */
void protocore_rsa_montmul(uint32_t *z, const uint32_t *x, const uint32_t *y, const uint32_t *m, uint32_t mprime,
                           unsigned words);

EMBED_END_DECLS

#endif // PROTOCORE_HOST && (PROTOCORE_RSA_MODMUL_HW || PROTOCORE_RSA_CLASSIC)

#endif // PROTOCORE_HOST_CRYPTO_HAL_H
