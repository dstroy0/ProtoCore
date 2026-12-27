// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file totp.c
 * @brief HOTP (RFC 4226) and TOTP (RFC 6238) over HMAC-SHA-1, and the base32 secret (RFC 4648).
 *
 * The text of the MAC is the 8-byte counter of RFC 4226 sec 5.2. RFC 4226 sec 5.3 truncates the MAC and reduces
 * it mod 10^Digit. RFC 6238 sec 4.2 gives the counter as T = (Current Unix time - T0) / X.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TOTP

#include "memoria_operor/memoria_operor.h"
#include "services/security/totp/totp.h"

#include "server/core/worker/worker.h" // the cellblock guards the temporary borrows go through
#include "src/sha1.h"                  // sha1: HMAC-SHA-1

EMBED_BEGIN_DECLS

/** @brief The counter C occupies 8 bytes, high-order byte first (RFC 4226 sec 5.2). */
#define PROTOCORE_TOTP_C_LEN 8

// 10^n.
static uint32_t pow10u(uint8_t n)
{
    uint32_t v = 1;
    while (n--)
    {
        v *= 10;
    }
    return v;
}

// RFC 4226 sec 5.2 HOTP(K,C) = Truncate(HMAC-SHA-1(K,C)). C goes in high-order byte first. DT takes the low 4 bits
// of the last MAC byte as an offset, reads 4 bytes there and masks the top bit. That 31-bit number reduces mod
// 10^Digit (RFC 4226 sec 5.3). A MAC with no room gives FALSE, and the call writes nothing to @p value.
static embed_bool hotp_value(const uint8_t *key, embed_word keylen, uint64_t counter, uint8_t digit, uint32_t *value)
{
    uint8_t c[PROTOCORE_TOTP_C_LEN];
    for (int i = PROTOCORE_TOTP_C_LEN - 1; i >= 0; i--)
    {
        c[i] = (uint8_t)(counter & 0xFF);
        counter >>= 8;
    }
    const MaxSecurityGuard *const secure_guard = protocore_secure_guard();
    uint8_t *const w = (uint8_t *)secure_guard->temporary_buf_alloc(IDEMIP_SHA1_WORK_BYTES, protocore_secure_owner());
    if (w == NULL)
    {
        return EMBED_FALSE;
    }
    sha1.hmac_begin(w, key, keylen);
    sha1.take(w, c, PROTOCORE_TOTP_C_LEN);
    const uint8_t *const hs = sha1.hmac_finish(w);

    const uint32_t offset = hs[IDEMIP_SHA1_LEN - 1u] & 0x0Fu;
    uint32_t sbits = ((uint32_t)(hs[offset] & 0x7F) << 24) | ((uint32_t)hs[offset + 1] << 16) |
                     ((uint32_t)hs[offset + 2] << 8) | (uint32_t)hs[offset + 3];
    *value = sbits % pow10u(digit);
    secure_guard->buf_release(w, protocore_secure_owner());
    return EMBED_TRUE;
}

// Digit. A Digit of 0 gives the minimum of RFC 4226 sec 5.3.
static uint8_t otp_digit(const uint8_t *work)
{
    (void)work;
    return TotpV.digit ? TotpV.digit : (uint8_t)PROTOCORE_TOTP_DIGIT_MIN;
}

// RFC 6238 sec 4.2 T = (Current Unix time - T0) / X, floored. X of 0 takes the default; a clock
// behind T0 gives step 0.
static uint64_t time_step(const uint8_t *work)
{
    (void)work;
    uint32_t x = TotpV.step.x;
    if (x == 0)
    {
        x = PROTOCORE_TOTP_X_DEFAULT;
    }
    if (TotpV.step.unix_time < TotpV.step.t0)
    {
        return 0;
    }
    return (TotpV.step.unix_time - TotpV.step.t0) / x;
}

// HOTP(K,C) for the counter the caller set (RFC 4226 sec 5.3). A MAC with no room gives ok FALSE and a u32 of 0.
void protocore_totp_hotp(const uint8_t *work)
{
    TotpV.u32 = 0u;
    TotpV.ok = hotp_value(TotpV.k, TotpV.keylen, TotpV.step.counter, otp_digit(work), &TotpV.u32);
}

// RFC 6238 sec 4.2 TOTP = HOTP(K, T). A MAC with no room gives ok FALSE and a u32 of 0.
void protocore_totp_totp(const uint8_t *work)
{
    TotpV.u32 = 0u;
    TotpV.ok = hotp_value(TotpV.k, TotpV.keylen, time_step(work), otp_digit(work), &TotpV.u32);
}

// RFC 6238 sec 6: match the submitted OTP against T and every step within the drift limit forward
// and backward of it. The walk skips each step below the epoch. A negative drift matches nothing.
void protocore_totp_verify(const uint8_t *work)
{
    TotpV.ok = EMBED_FALSE;
    const int32_t drift = TotpV.check.drift;
    if (drift < 0)
    {
        return;
    }
    const uint8_t digit = otp_digit(work);
    const int64_t t = (int64_t)time_step(work);
    for (int32_t w = -drift; w <= drift; w++)
    {
        const int64_t c = t + w;
        if (c < 0)
        {
            continue;
        }
        uint32_t value = 0u;
        if (!hotp_value(TotpV.k, TotpV.keylen, (uint64_t)c, digit, &value))
        {
            return;
        }
        if (value == TotpV.check.otp)
        {
            TotpV.ok = EMBED_TRUE;
            return;
        }
    }
}

// RFC 4648 sec 6 base32 to bytes, 5 bits per character, most significant bit first. A-Z carry 0..25
// and 2-7 carry 26..31; lowercase carries the same values as uppercase. Under RFC 4648 sec 3.3 the decode
// skips '=', ' ' and '-'. Any other character, or a byte past cap, ends the decode at -1.
void protocore_totp_base32_decode(const uint8_t *work)
{
    (void)work;
    const char *b32 = TotpV.secret.b32;
    uint8_t *out = TotpV.secret.out;
    const embed_word cap = TotpV.secret.cap;

    TotpV.i32 = -1;
    if (!b32 || !out)
    {
        return;
    }
    uint32_t buffer = 0;
    int bits = 0;
    embed_word n = 0;
    for (const char *p = b32; *p; p++)
    {
        char ch = *p;
        int val;
        if (ch >= 'A' && ch <= 'Z')
        {
            val = ch - 'A';
        }
        else if (ch >= 'a' && ch <= 'z')
        {
            val = ch - 'a';
        }
        else if (ch >= '2' && ch <= '7')
        {
            val = ch - '2' + 26;
        }
        else if (ch == '=' || ch == ' ' || ch == '-')
        {
            continue;
        }
        else
        {
            return;
        }
        buffer = (buffer << 5) | (uint32_t)val;
        bits += 5;
        if (bits >= 8)
        {
            bits -= 8;
            if (n >= cap)
            {
                return;
            }
            out[n++] = (uint8_t)((buffer >> bits) & 0xFF);
        }
    }
    TotpV.i32 = (int32_t)n;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
TotpVars TotpV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TOTP
