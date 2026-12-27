// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file totp.h
 * @brief Time-based one-time passwords, RFC 6238 over RFC 4226 HOTP (PROTOCORE_ENABLE_TOTP).
 *
 * RFC 6238 sec 4.2: "TOTP = HOTP(K, T), where T is an integer and represents the number of time
 * steps between the initial counter time T0 and the current Unix time", with
 * "T = (Current Unix time - T0) / X" under the floor function. X is the time step in seconds and T0
 * the Unix time step counting starts at, both system parameters of RFC 6238 sec 4.1.
 *
 * The value under it is RFC 4226 sec 5.2 "HOTP(K,C) = Truncate(HMAC-SHA-1(K,C))". The hash takes the
 * counter C high-order byte first. The DT function of RFC 4226 sec 5.3 takes a 31-bit window out of
 * the 20-byte MAC, and that number reduces mod 10^Digit. The MAC is RFC 2104 sec 2
 * H(K XOR opad, H(K XOR ipad, C)) over the SHA-1 of the platform.
 *
 * The verifier walks the drift window of RFC 6238 sec 6. It accepts an OTP that matches the time
 * step of the receipt, or a step a set number of steps forward or back from it. The
 * provisioning secret arrives as base32 text (RFC 4648 sec 6). It decodes into the K that keys each
 * other call.
 *
 * A caller sets the members a call takes, invokes it through ::Totp, and reads the outcome off the
 * same handle. The module exports one symbol, @ref Totp; everything in totp.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TOTP_H
#define PROTOCORE_TOTP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_TOTP

EMBED_BEGIN_DECLS

/** @brief X: the time step in seconds a zero @c step.x takes (RFC 6238 sec 4.1). */
#define PROTOCORE_TOTP_X_DEFAULT 30u

/** @brief Digit: the shortest OTP the algorithm extracts, and what a zero @c digit takes (RFC 4226 sec 5.3). */
#define PROTOCORE_TOTP_DIGIT_MIN 6u

/** @brief RFC 4226 sec 5.1 C and RFC 6238 sec 4.1 T0/X: the moving factor of one OTP. */
typedef struct
{
    embed_u64 counter;   ///< C: the counter HOTP hashes, high-order byte first (RFC 4226 sec 5.2)
    embed_u64 unix_time; ///< the current Unix time that gives T (RFC 6238 sec 4.2)
    embed_u64 t0;        ///< T0: the Unix time step counting starts at; 0 is the epoch (RFC 6238 sec 4.1)
    embed_u32 x;         ///< X: the time step in seconds; 0 takes ::PROTOCORE_TOTP_X_DEFAULT (RFC 6238 sec 4.1)
} TotpStepArgs;

/** @brief RFC 6238 sec 6: the OTP a validation judges and the clock drift it accepts around it. */
typedef struct
{
    embed_u32 otp;   ///< the OTP value submitted for validation
    embed_i32 drift; ///< time steps of out-of-synch taken forward and backward; negative matches nothing
} TotpValidateArgs;

/** @brief RFC 4648 sec 6: the base32 provisioning secret and the buffer a decode fills with K. */
typedef struct
{
    const char *b32; ///< the base32 text a decode reads
    embed_u8 *out;   ///< where the decoded K bytes land
    embed_word cap;  ///< how many bytes that buffer holds
} TotpSecretArgs;

/**
 * @brief One-time passwords: HOTP over a counter, TOTP over a time step, and the base32 secret.
 *
 * No storage member: every call reads only the members set on this handle and writes only its
 * results back. The throttling counter of RFC 4226 sec 7.3 and the "MUST NOT accept the second
 * attempt of the OTP after the successful validation" record of RFC 6238 sec 5.2 are the caller's
 * to keep. Thus there is no table, window or counter here to hold them.
 *
 * @var TotpVars::k
 *                        K: the shared secret that keys each OTP (RFC 4226 sec 5.1)
 * @var TotpVars::keylen
 *                        how many bytes K holds; H(K) replaces a K over 64 bytes (RFC 2104 sec 2)
 * @var TotpVars::digit
 *                        Digit: how many digits the OTP carries; 0 takes ::PROTOCORE_TOTP_DIGIT_MIN
 * @var TotpVars::step
 *                        C, and the T0/X/Unix time that fix T: set @c step.counter for a
 *                      counter-based code, @c step.unix_time / @c step.t0 / @c step.x for a
 *                      time-based one
 * @var TotpVars::check
 *                        the submitted OTP and the drift steps a validation walks around T
 * @var TotpVars::secret
 *                        the base32 text a decode reads and the buffer it writes K into
 * @var TotpVars::ok
 *                        the verdict of a validation, or for a generate, TRUE when the secure pool had
 *                      room for each digest. A full pool gives FALSE and a @c u32 of 0.
 * @var TotpVars::u32
 *                        D: the OTP a generate produced, in 0...10^Digit-1 (RFC 4226 sec 5.3)
 * @var TotpVars::i32
 *                        the number of K bytes a decode wrote, or -1 on a rejected character or a
 *                      buffer too small
 * @var TotpNs::hotp
 *                             HOTP(K,C) for @c step.counter (RFC 4226 sec 5.3)
 * @var TotpNs::totp
 *                             HOTP(K,T) for the time step T names (RFC 6238 sec 4.2)
 * @var TotpNs::verify
 *                             match @c check.otp against T and the steps around it (RFC 6238 sec 6)
 * @var TotpNs::base32_decode
 *                             base32 text to the K bytes it stands for (RFC 4648 sec 6)
 */
typedef struct
{
    const embed_u8 *k;      ///< K: the shared secret that keys each OTP (RFC 4226 sec 5.1)
    embed_word keylen;      ///< how many bytes K holds
    embed_u8 digit;         ///< Digit: how many digits the OTP carries (RFC 4226 sec 5.1)
    TotpStepArgs step;      ///< the moving factor of an OTP
    TotpValidateArgs check; ///< what a validation judges, and the drift around it
    TotpSecretArgs secret;  ///< the base32 secret and where a decode writes K
    embed_bool ok;
    embed_u32 u32;
    embed_i32 i32;
} TotpVars;

/** @brief The operands and the outcome. */
extern TotpVars TotpV;

/** @brief The entries. */
typedef struct
{
    void (*const hotp)(const embed_u8 *work);
    void (*const totp)(const embed_u8 *work);
    void (*const verify)(const embed_u8 *work);
    void (*const base32_decode)(const embed_u8 *work);
} TotpNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TotpV, or a region of the borrow at a fixed offset.
void protocore_totp_hotp(const embed_u8 *work);
void protocore_totp_totp(const embed_u8 *work);
void protocore_totp_verify(const embed_u8 *work);
void protocore_totp_base32_decode(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Totp.hotp(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const TotpNs Totp __attribute__((unused)) = {
    .hotp = protocore_totp_hotp,
    .totp = protocore_totp_totp,
    .verify = protocore_totp_verify,
    .base32_decode = protocore_totp_base32_decode,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TOTP

#endif // PROTOCORE_TOTP_H
