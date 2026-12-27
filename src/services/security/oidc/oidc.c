// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file oidc.c
 * @brief OpenID Connect ID Token validation, RS256 - implementation.
 *
 * The shared base64url decoder Base64.url_decode decodes each part (RFC 7515 sec 2). Bounded scans find the JSON
 * members of the JOSE Header and the JWS Payload. ::ProtocoreRsaNs::verify does the RSASSA-PKCS1-v1_5 SHA-256 check
 * (RFC 7518 sec 3.3). The module reads the Claims only after the signature verifies. OIDC Core sec 3.1.3.7 puts steps 6
 * and 9 in that order.
 */

#include "services/security/oidc/oidc.h"
#include "memoria_operor/memoria_operor.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_OIDC

#include "cellularum_laboro/cellularum_laboro.h" // Uses cellul.len / eq: the bounded walks, in place of <string.h>.
#include "network_drivers/presentation/codec/base64/base64.h" // Shared Base64.url_decode.
#include "server/core/worker/worker.h" // The temporary cells of the plaintext and secure cellblocks.
#include "src/crypto/asymmetric/rsa.h" // The RS256 check (rsa).
#include "src/sha256.h"                // IDEMIP_SHA256_LEN.

EMBED_BEGIN_DECLS

// The three parts of a JWS Compact Serialization (RFC 7515 sec 7.1), each with its count of characters.
typedef struct
{
    const char *header;       ///< BASE64URL(UTF8(JWS Protected Header))
    embed_word header_len;    ///< the characters of the header part
    const char *payload;      ///< BASE64URL(JWS Payload)
    embed_word payload_len;   ///< the characters of the payload part
    const char *signature;    ///< BASE64URL(JWS Signature)
    embed_word signature_len; ///< the characters of the signature part
} OidcCompact;

// The regions of the temporary cell that a find takes. They are the base64url text of `n` or `e`, the octets of `n`,
// the octets of `e`, and the `kid` of one JWK. A Base64urlUInt can have one leading zero octet more than the key.
#define OIDC_JWK_B64_LEN 400u
#define OIDC_JWK_N_LEN (PROTOCORE_OIDC_RSA_BYTES + 8u)
#define OIDC_JWK_E_LEN 8u
#define OIDC_FIND_WORK (OIDC_JWK_B64_LEN + OIDC_JWK_N_LEN + OIDC_JWK_E_LEN + PROTOCORE_OIDC_KID_LEN)

// A string of the payload decodes under the decoded parts. The search of the key set runs alone.
#define OIDC_NEST (PROTOCORE_OIDC_DECODE_LEN + PROTOCORE_OIDC_MAX_LEN + 1u + (2u * PROTOCORE_CELL_COST))
EMBED_STATIC_ASSERT(OIDC_NEST <= PROTOCORE_PLAIN_WORK_OIDC && OIDC_FIND_WORK <= PROTOCORE_OIDC_DECODE_LEN,
                    "PROTOCORE_PLAIN_WORK_OIDC must cover the deepest nest of a token check");

// The longest member name that this module looks for, with its terminator.
#define OIDC_NAME_MAX 8u

// The white space octets of RFC 8259 sec 2. The NUL ends the set.
static const char kJsonSpace[] = " \t\n\r";

// The octets that end a number or a literal name (RFC 8259 sec 2). The NUL ends the set.
static const char kJsonScalarEnd[] = " \t\n\r,]}";

// The octets at which the walk of an object or an array stops: a quotation mark and each bracket. The NUL ends the set.
static const char kJsonNestStop[] = "\"{}[]";

// The octets at which a run of string text stops (RFC 8259 sec 7): the quotation mark and the reverse solidus. The NUL
// ends the set.
static const char kJsonStringStop[] = "\"\\";

// The octets at which a run of decoded string text stops: the reverse solidus and the control octets 0x01 to 0x1F.
// RFC 8259 sec 7 lets a string hold a control octet only as an escape. The scan of string_end() stops at a NUL. The NUL
// ends the set.
static const char kJsonStringRaw[] = "\\\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13"
                                     "\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";

// The octets at which the walk of an array stops: the quotation mark and the end of the array. The NUL ends the set.
static const char kJsonArrayStop[] = "\"]";

// The octets after a reverse solidus that RFC 8259 sec 7 defines, other than 'u', and the octet that each one gives.
// The two tables have the same order.
static const char kJsonEscapeName[] = "\"\\/bfnrt";
static const char kJsonEscapeOctet[] = "\"\\/\b\f\n\r\t";

// The hex digits of a \u escape (RFC 8259 sec 7): the 16 digits in lowercase, then the six letters in uppercase.
static const char kHexDigits[] = "0123456789abcdefABCDEF";

// The lead octet of a UTF-8 sequence of 1 to 4 octets (RFC 3629 sec 3), at the index of its length.
static const embed_u8 kUtf8Lead[5] = {0x00u, 0x00u, 0xC0u, 0xE0u, 0xF0u};

// The digits of a JSON number (RFC 8259 sec 6). The NUL ends the set.
static const char kDigits[] = "0123456789";

// True when the @p vl octets at @p v are the @p wl octets of @p want.
static embed_bool text_is(const char *v, embed_word vl, const char *want, embed_word wl)
{
    return vl == wl && EMBED_CALL(memor.cmp, MemoriaCfg, .src = v, .other = want, .bytes = wl) == 0;
}

// True when [p, e) has an octet, and its first one is @p octet.
static embed_bool octet_is(const char *p, const char *e, char octet)
{
    return p < e && *p == octet;
}

// The first octet of [p, e) that is no white space, or @p e.
static const char *space_skip(const char *p, const char *e)
{
    return p + EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p, .cap = (embed_word)(e - p), .other = kJsonSpace,
                          .other_cap = EMBED_SIZEOF(kJsonSpace));
}

// Find the end of the JSON string whose text starts at @p p, inside [p, e). Give the closing quotation mark, or
// EMBED_NULL when the string does not close. A reverse solidus and the octet after it are one escape (RFC 8259 sec 7).
// JSON does not let a string hold a raw NUL. Thus a NUL ends the scan, and the call gives EMBED_NULL.
static const char *string_end(const char *p, const char *e)
{
    const char *q = p;
    for (;;)
    {
        q += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = q, .cap = (embed_word)(e - q),
                        .other = kJsonStringStop, .other_cap = EMBED_SIZEOF(kJsonStringStop));
        if (octet_is(q, e, '"'))
        {
            return q;
        }
        if (!octet_is(q, e, '\\') || e - q < 2)
        {
            return EMBED_NULL;
        }
        q += 2;
    }
}

// Give the octet after the JSON value at @p p, or EMBED_NULL when the value does not end in [p, e). A bracket inside a
// string is no bracket of the value.
static const char *value_end(const char *p, const char *e)
{
    embed_word depth = 0u;
    do
    {
        if (depth != 0u)
        {
            p += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = p, .cap = (embed_word)(e - p),
                            .other = kJsonNestStop, .other_cap = EMBED_SIZEOF(kJsonNestStop));
        }
        if (octet_is(p, e, '"'))
        {
            const char *const close = string_end(p + 1, e);
            if (!close)
            {
                return EMBED_NULL;
            }
            p = close + 1;
        }
        else if (octet_is(p, e, '{') || octet_is(p, e, '['))
        {
            depth++;
            p++;
        }
        else if (depth != 0u)
        {
            if (!octet_is(p, e, '}') && !octet_is(p, e, ']'))
            {
                return EMBED_NULL; // the range ends inside the value
            }
            depth--;
            p++;
        }
        else
        {
            const embed_word scalar = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = p, .cap = (embed_word)(e - p),
                                                 .other = kJsonScalarEnd, .other_cap = EMBED_SIZEOF(kJsonScalarEnd));
            return scalar != 0u ? p + scalar : EMBED_NULL;
        }
    } while (depth != 0u);
    return p;
}

// Find the member @p name of the JSON object that starts [s, e) (RFC 8259 sec 4). Give the first octet of its value.
// Give EMBED_NULL when the object does not have the member, and when the text up to it is no JSON. The walk steps over
// each other value whole. Thus a member of a nested object and a string with the text of a name are never the member. A
// user can write both of them, for example in the profile that an issuer puts into a token.
static const char *find_member(const char *s, const char *e, const char *name)
{
    const embed_word name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = OIDC_NAME_MAX);
    const char *p = space_skip(s, e);
    char before = '{'; // each member has the opening brace or a comma in front of it
    while (octet_is(p, e, before))
    {
        p = space_skip(p + 1, e);
        const char *const close = octet_is(p, e, '"') ? string_end(p + 1, e) : EMBED_NULL;
        if (!close)
        {
            return EMBED_NULL;
        }
        const embed_bool same = text_is(p + 1, (embed_word)(close - (p + 1)), name, name_len);
        p = space_skip(close + 1, e);
        if (!octet_is(p, e, ':'))
        {
            return EMBED_NULL;
        }
        p = space_skip(p + 1, e);
        if (same)
        {
            return p;
        }
        p = value_end(p, e);
        if (!p)
        {
            return EMBED_NULL;
        }
        p = space_skip(p, e);
        before = ',';
    }
    return EMBED_NULL;
}

// Finds the JSON member @p name in [s, e). Where it finds the member, it sets *vstart and *vlen to the
// extent of the value. The value type in *type is 's' for a string between its quotes, and 'n' for a
// number with its leading '-'. It is 'a' for an array with its brackets.
static embed_bool find_field(const char *s, const char *e, const char *name, const char **vstart, embed_word *vlen,
                             char *type)
{
    // Set before the first guard. Thus every failure path leaves the out-params defined.
    *vstart = EMBED_NULL;
    *vlen = 0;
    *type = '\0';
    const char *p = find_member(s, e, name);
    if (!p || p >= e)
    {
        return EMBED_FALSE;
    }

    if (*p == '"')
    {
        const char *const close = string_end(p + 1, e);
        if (!close)
        {
            return EMBED_FALSE;
        }
        *vstart = p + 1;
        *vlen = (embed_word)(close - (p + 1));
        *type = 's';
        return EMBED_TRUE;
    }
    if (*p == '[')
    {
        // Each step goes to the next quotation mark or ']'. A string can hold a ']'. Thus the walk steps over each
        // string with string_end(). Each step moves forward, and the walk stops at the end of the range.
        const char *q = p + 1;
        for (;;)
        {
            q += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = q, .cap = (embed_word)(e - q),
                            .other = kJsonArrayStop, .other_cap = EMBED_SIZEOF(kJsonArrayStop));
            if (q >= e || *q == '\0')
            {
                return EMBED_FALSE;
            }
            if (*q == ']')
            {
                *vstart = p;
                *vlen = (embed_word)(q - p + 1);
                *type = 'a';
                return EMBED_TRUE;
            }
            const char *const close = string_end(q + 1, e);
            if (!close)
            {
                return EMBED_FALSE;
            }
            q = close + 1;
        }
    }
    if (*p == '-' || (*p >= '0' && *p <= '9'))
    {
        const char *q = p;
        if (*q == '-')
        {
            q++;
        }
        const embed_word digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = q, .cap = (embed_word)(e - q),
                                             .other = kDigits, .other_cap = EMBED_SIZEOF(kDigits));
        if (digits == 0u)
        {
            return EMBED_FALSE; // a '-' alone is no number
        }
        q += digits;
        *vstart = p;
        *vlen = (embed_word)(q - p);
        *type = 'n';
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// The value of the four hex digits at @p p (RFC 8259 sec 7). Give false when one of them is not a hex digit. Each digit
// is a step of the value.
static embed_bool hex4(const char *p, embed_u32 *out)
{
    embed_u32 value = 0u;
    for (embed_word k = 0u; k < 4u; k++)
    {
        const char *const at = (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = kHexDigits,
                                                        .bytes = EMBED_SIZEOF(kHexDigits) - 1u, .val = (embed_u8)p[k]);
        if (!at)
        {
            return EMBED_FALSE;
        }
        embed_word digit = (embed_word)(at - kHexDigits);
        if (digit >= 16u)
        {
            digit -= 6u;
        }
        value = (value << 4) | (embed_u32)digit;
    }
    *out = value;
    return EMBED_TRUE;
}

// Decode the escape at @p p, with @p left octets from p to the end of the string text (RFC 8259 sec 7). Set *cp to the
// code point. A \u escape of a high surrogate and a \u escape of a low surrogate give one code point (RFC 8259 sec 7,
// RFC 2781 sec 2.2). Give the count of octets of the escape, or 0 for an escape that RFC 8259 does not define, a
// surrogate without its pair, or \u0000. A C string cannot hold a NUL. Thus \u0000 is a refusal.
static embed_word json_escape(const char *p, embed_word left, embed_u32 *cp)
{
    if (p[1] != 'u')
    {
        const char *const at =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = kJsonEscapeName,
                                     .bytes = EMBED_SIZEOF(kJsonEscapeName) - 1u, .val = (embed_u8)p[1]);
        if (!at)
        {
            return 0u;
        }
        *cp = (embed_u8)kJsonEscapeOctet[at - kJsonEscapeName];
        return 2u;
    }
    embed_u32 high = 0u;
    if (left < 6u || !hex4(p + 2, &high) || high == 0u || (high >= 0xDC00u && high <= 0xDFFFu))
    {
        return 0u;
    }
    if (high < 0xD800u || high > 0xDBFFu)
    {
        *cp = high;
        return 6u;
    }
    embed_u32 low = 0u;
    if (left < 12u || p[6] != '\\' || p[7] != 'u' || !hex4(p + 8, &low) || low < 0xDC00u || low > 0xDFFFu)
    {
        return 0u;
    }
    *cp = 0x10000u + ((high - 0xD800u) << 10) + (low - 0xDC00u);
    return 12u;
}

// Write the code point @p cp in UTF-8 (RFC 3629 sec 3) at out[*o], and keep one octet for the terminator. Give false
// when the octets do not fit in @p cap. Each continuation octet is a step of the encode, from the last to the first.
static embed_bool utf8_put(char *out, embed_word cap, embed_word *o, embed_u32 cp)
{
    embed_word n = 1u;
    if (cp >= 0x80u)
    {
        n = 2u;
    }
    if (cp >= 0x800u)
    {
        n = 3u;
    }
    if (cp >= 0x10000u)
    {
        n = 4u;
    }
    if (*o + n >= cap)
    {
        return EMBED_FALSE;
    }
    for (embed_word k = n - 1u; k > 0u; k--)
    {
        out[*o + k] = (char)(0x80u | (cp & 0x3Fu));
        cp >>= 6;
    }
    out[*o] = (char)(kUtf8Lead[n] | cp);
    *o += n;
    return EMBED_TRUE;
}

// Decode the JSON string text [v, v + vl) (RFC 8259 sec 7) into @p out with its terminator, and set *out_len. The text
// comes from string_end(). Thus an octet follows each reverse solidus, and the text holds no NUL. Give false for an
// escape that json_escape() refuses, a raw control octet, or a text that does not fit in @p cap. Each step of the loop
// copies the run up to the next stop octet, and then decodes one escape. A decode never makes a text longer.
static embed_bool json_unescape(const char *v, embed_word vl, char *out, embed_word cap, embed_word *out_len)
{
    embed_word o = 0u;
    embed_word i = 0u;
    for (;;)
    {
        const embed_word run = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = v + i, .cap = vl - i,
                                          .other = kJsonStringRaw, .other_cap = EMBED_SIZEOF(kJsonStringRaw));
        if (o + run >= cap)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = v + i, .bytes = run);
        o += run;
        i += run;
        if (i >= vl)
        {
            out[o] = '\0';
            *out_len = o;
            return EMBED_TRUE;
        }
        if (v[i] != '\\')
        {
            return EMBED_FALSE; // a raw control octet
        }
        embed_u32 cp = 0u;
        const embed_word used = json_escape(v + i, vl - i, &cp);
        if (used == 0u || !utf8_put(out, cap, &o, cp))
        {
            return EMBED_FALSE;
        }
        i += used;
    }
}

// Decode a string member into @p out (RFC 8259 sec 7). Give false if the member is absent, is not a string, does not
// decode, or does not fit in @p cap. On false, @p out holds the empty string.
static embed_bool get_str(const char *s, const char *e, const char *name, char *out, embed_word cap)
{
    out[0] = '\0';
    const char *v = EMBED_NULL;
    embed_word vl = 0;
    char t = '\0';
    if (!find_field(s, e, name, &v, &vl, &t) || t != 's')
    {
        return EMBED_FALSE;
    }
    embed_word n = 0u;
    if (!json_unescape(v, vl, out, cap, &n))
    {
        out[0] = '\0';
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Read a numeric member as 64-bit: epoch seconds (RFC 7519 sec 2, NumericDate) exceed 32-bit. False
// if absent, not a number, or past the signed 64-bit range.
static embed_bool get_int64(const char *s, const char *e, const char *name, embed_i64 *out)
{
    const char *v = EMBED_NULL;
    embed_word vl = 0;
    char t = '\0';
    if (!find_field(s, e, name, &v, &vl, &t) || t != 'n')
    {
        return EMBED_FALSE;
    }
    const embed_bool neg = *v == '-';
    embed_word i = 0u;
    if (neg)
    {
        i = 1u;
    }
    // The sum has no sign, and a run of digits past the signed range is a refusal. The sign comes after the sum. Each
    // digit is a step of the sum.
    embed_u64 val = 0U;
    for (; i < vl; i++)
    {
        if (val > (embed_u64)9223372036854775807ll / 10U)
        {
            return EMBED_FALSE;
        }
        val = val * 10U + (embed_u64)(v[i] - '0');
        if (val > (embed_u64)9223372036854775807ll)
        {
            return EMBED_FALSE;
        }
    }
    *out = (embed_i64)val;
    if (neg)
    {
        *out = -(embed_i64)val;
    }
    return EMBED_TRUE;
}

// True when the JSON string text [v, v + vl) decodes to the @p wl octets of @p want (RFC 8259 sec 7). A decode never
// makes a text longer. Thus a temporary cell of vl + 1 octets holds the decode, and the call gives the cell back before
// it returns. A pool with no room gives false, and the token fails closed.
static embed_bool json_text_is(const char *v, embed_word vl, const char *want, embed_word wl)
{
    char *const cell = (char *)protocore_plain_guard()->temporary_buf_alloc(vl + 1u, protocore_plain_owner());
    if (!cell)
    {
        return EMBED_FALSE;
    }
    embed_word n = 0u;
    const embed_bool same = json_unescape(v, vl, cell, vl + 1u, &n) && text_is(cell, n, want, wl);
    protocore_plain_guard()->buf_release(cell, protocore_plain_owner());
    return same;
}

// OIDC Core sec 3.1.3.7 step 3: true when the `aud` Claim equals @p want or, in the array form RFC
// 7519 sec 4.1.3 allows, contains it.
static embed_bool aud_contains(const char *s, const char *e, const char *want)
{
    const char *v = EMBED_NULL;
    embed_word vl = 0;
    char t = '\0';
    if (!find_field(s, e, "aud", &v, &vl, &t))
    {
        return EMBED_FALSE;
    }
    const embed_word wl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = vl + 1u);
    if (t == 's')
    {
        return json_text_is(v, vl, want, wl);
    }
    if (t != 'a')
    {
        return EMBED_FALSE;
    }
    // find_field() found each string of the array and its ']'. Each step of the walk goes to the next string, and the
    // walk stops at the ']'.
    const char *p = v;
    const char *const end = v + vl;
    for (;;)
    {
        const char *const q =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = (embed_word)(end - p), .val = '"');
        if (!q)
        {
            return EMBED_FALSE;
        }
        const char *const close = string_end(q + 1, end);
        if (json_text_is(q + 1, (embed_word)(close - (q + 1)), want, wl))
        {
            return EMBED_TRUE;
        }
        p = close + 1;
    }
}

// True when the string member @p name in [s, e) decodes to the text @p want.
static embed_bool str_member_is(const char *s, const char *e, const char *name, const char *want)
{
    const char *v = EMBED_NULL;
    embed_word vl = 0;
    char t = '\0';
    const embed_word wl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = OIDC_NAME_MAX);
    return find_field(s, e, name, &v, &vl, &t) && t == 's' && json_text_is(v, vl, want, wl);
}

// Split a JWS Compact Serialization (RFC 7515 sec 7.1) into its three parts. False unless there are
// exactly two '.' separators and three non-empty parts.
static embed_bool split_compact(const char *tok, embed_word len, OidcCompact *parts)
{
    const char *d1 = (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = tok, .bytes = len, .val = '.');
    if (!d1)
    {
        return EMBED_FALSE;
    }
    embed_word rem = len - (embed_word)(d1 + 1 - tok);
    const char *d2 = (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = d1 + 1, .bytes = rem, .val = '.');
    if (!d2)
    {
        return EMBED_FALSE;
    }
    embed_word rem2 = len - (embed_word)(d2 + 1 - tok);
    if (EMBED_CALL(memor.chr, MemoriaCfg, .src = d2 + 1, .bytes = rem2, .val = '.'))
    {
        return EMBED_FALSE;
    }
    parts->header = tok;
    parts->header_len = (embed_word)(d1 - tok);
    parts->payload = d1 + 1;
    parts->payload_len = (embed_word)(d2 - d1 - 1);
    parts->signature = d2 + 1;
    parts->signature_len = rem2;
    return parts->header_len && parts->payload_len && parts->signature_len;
}

// Decode the @p len base64url characters at @p src into @p dst, which holds @p cap octets. Give the count of octets,
// or 0 when the text is not base64url or does not fit.
static embed_word url_decode(const embed_u8 *work, const char *src, embed_word len, embed_u8 *dst, embed_word cap)
{
    Base64V.url_decode_args.src = src;
    Base64V.url_decode_args.src_len = len;
    Base64V.url_decode_args.dst = dst;
    Base64V.url_decode_args.dst_cap = cap;
    Base64.url_decode(work);
    return Base64V.n;
}

// Right-align @p len decoded bytes into a fixed @p width big-endian field. A Base64urlUInt (RFC 7518
// sec 2) omits leading zero octets and some encoders emit one. Thus both a short value and a single
// leading zero fit. False if the value does not.
static embed_bool right_align(const embed_u8 *src, embed_word len, embed_u8 *dst, embed_word width)
{
    if (len > width)
    {
        if (len == width + 1 && src[0] == 0)
        {
            src++;
            len--;
        }
        else
        {
            return EMBED_FALSE;
        }
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dst, .val = 0, .bytes = width);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst + (width - len), .src = src, .bytes = len);
    return EMBED_TRUE;
}

// Decode the base64url string member @p name of one JWK into @p width octets of @p field, right-aligned. The
// regions of @p cell hold the text and the octets on the way.
static embed_bool jwk_uint(const embed_u8 *work, const char *s, const char *e, const char *name, embed_u8 *cell,
                           embed_u8 *octets, embed_word octets_cap, embed_u8 *field, embed_word width)
{
    char *const b64 = (char *)cell;
    if (!get_str(s, e, name, b64, OIDC_JWK_B64_LEN))
    {
        return EMBED_FALSE;
    }
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = b64, .cap = OIDC_JWK_B64_LEN);
    const embed_word n = url_decode(work, b64, len, octets, octets_cap);
    return n != 0u && right_align(octets, n, field, width);
}

// The `n` and `e` parameters of one RSA JWK (RFC 7518 sec 6.3.1.1 / 6.3.1.2), base64url-decoded and
// right-aligned into the key.
static embed_bool parse_rsa_jwk(const embed_u8 *work, const char *s, const char *e, protocore_oidc_key *key,
                                embed_u8 *cell)
{
    embed_u8 *const n_octets = cell + OIDC_JWK_B64_LEN;
    embed_u8 *const e_octets = n_octets + OIDC_JWK_N_LEN;
    if (!jwk_uint(work, s, e, "n", cell, n_octets, OIDC_JWK_N_LEN, key->n, PROTOCORE_OIDC_RSA_BYTES) ||
        !jwk_uint(work, s, e, "e", cell, e_octets, OIDC_JWK_E_LEN, key->e, EMBED_SIZEOF(key->e)))
    {
        return EMBED_FALSE;
    }
    key->loaded = EMBED_TRUE;
    return EMBED_TRUE;
}

// Empty every Claim. Thus a failed validation never leaves the previous token's subject readable.
static void claims_clear(protocore_oidc_claims *claims)
{
    claims->sub[0] = '\0';
    claims->email[0] = '\0';
    claims->iat = 0;
    claims->exp = 0;
}

// The `kid` Header Parameter (RFC 7515 sec 4.1.4) out of the JOSE Header: split the Compact
// Serialization, decode the header part, scan it for the member. The decoded header goes into a temporary cell, and
// the call gives the cell back before it returns.
void protocore_oidc_token_kid(const embed_u8 *work)
{
    OidcV.text[0] = '\0';
    OidcV.ok = EMBED_FALSE;
    OidcCompact parts;
    if (!OidcV.token || !split_compact(OidcV.token, OidcV.token_len, &parts))
    {
        return;
    }
    embed_u8 *const hdr =
        (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_OIDC_HDR_LEN, protocore_plain_owner());
    if (!hdr)
    {
        return;
    }
    const embed_word hn = url_decode(work, parts.header, parts.header_len, hdr, PROTOCORE_OIDC_HDR_LEN - 1u);
    if (hn != 0u)
    {
        hdr[hn] = '\0';
        OidcV.ok = get_str((const char *)hdr, (const char *)hdr + hn, "kid", OidcV.text, EMBED_SIZEOF(OidcV.text));
    }
    protocore_plain_guard()->buf_release(hdr, protocore_plain_owner());
}

// Walk the "keys" array of the JWK Set (RFC 7517 sec 5.1) for the JWK that @p want_kid names, and load its key. Each
// element of the array ends where its value ends. An empty @p want_kid takes the first JWK whose `n` and `e`
// parse. The regions of @p cell hold the text of one JWK on the way.
static embed_bool jwks_select(const embed_u8 *work, const char *want_kid, embed_u8 *cell)
{
    const char *const jwks = OidcV.key.jwks;
    const char *const all_end =
        jwks + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = jwks, .cap = PROTOCORE_OIDC_JWKS_MAX);
    const char *p = find_member(jwks, all_end, "keys");
    if (!p)
    {
        return EMBED_FALSE;
    }
    const embed_bool named = want_kid && *want_kid;
    embed_word want_len = 0u;
    if (named)
    {
        want_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want_kid, .cap = PROTOCORE_OIDC_KID_LEN);
    }
    char *const this_kid = (char *)(cell + OIDC_JWK_B64_LEN + OIDC_JWK_N_LEN + OIDC_JWK_E_LEN);
    char before = '['; // each JWK has the opening bracket or a comma in front of it
    while (octet_is(p, all_end, before))
    {
        const char *const obj = space_skip(p + 1, all_end);
        const char *const end = value_end(obj, all_end);
        if (!end)
        {
            return EMBED_FALSE;
        }

        embed_bool want = EMBED_TRUE; // no `kid` requested: the first usable RSA JWK
        if (named)
        {
            // The compare reads the wanted `kid` and its terminator. Thus a `kid` that fills the capture buffer
            // matches nothing.
            want = get_str(obj, end, "kid", this_kid, PROTOCORE_OIDC_KID_LEN) && want_len < PROTOCORE_OIDC_KID_LEN &&
                   EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = this_kid, .other = want_kid, .cap = want_len + 1u,
                              .ci = EMBED_FALSE);
        }
        if (want && parse_rsa_jwk(work, obj, end, &OidcV.key.rsa, cell))
        {
            return EMBED_TRUE;
        }
        if (want && named)
        {
            return EMBED_FALSE; // the `kid` matched but the JWK is unusable
        }
        p = space_skip(end, all_end);
        before = ',';
    }
    return EMBED_FALSE;
}

// The RSA JWK the `kid` names, out of the JWK Set (RFC 7517 sec 5.1). The text of one JWK goes into a temporary cell,
// and the call gives the cell back before it returns.
void protocore_oidc_jwks_find(const embed_u8 *work)
{
    OidcV.ok = EMBED_FALSE;
    OidcV.key.rsa.loaded = EMBED_FALSE;
    if (!OidcV.key.jwks)
    {
        return;
    }
    embed_u8 *const cell =
        (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(OIDC_FIND_WORK, protocore_plain_owner());
    if (!cell)
    {
        return;
    }
    OidcV.ok = jwks_select(work, OidcV.key.kid, cell);
    protocore_plain_guard()->buf_release(cell, protocore_plain_owner());
}

// Step 6 of OIDC Core sec 3.1.3.7: check the signature @p sig over the JWS Signing Input, the header and payload parts
// with their '.' (RFC 7515 sec 2). RS256 is SHA-256, and the check hashes the input.
// A pool with no room gives false, and the token fails closed.
static embed_bool signature_holds(const OidcCompact *parts, const protocore_oidc_key *key, const embed_u8 *sig)
{
    embed_u8 *const cell =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_RSA_VERIFY_BYTES, protocore_secure_owner());
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const RsaKey rsa_key = {.modulus = key->n,
                            .modulus_len = EMBED_SIZEOF(key->n),
                            .exponent = key->e,
                            .exponent_len = EMBED_SIZEOF(key->e)};
    // Explicit casts: the text of the token is octets, and its end comes after its start.
    const RsaMessage message = {.text = (const embed_u8 *)parts->header,
                                .len = (embed_word)(parts->payload + parts->payload_len - parts->header),
                                .digest = IDEMIP_SHA256_LEN};
    const embed_bool verified = rsa.pkcs1_verify(cell, &rsa_key, &message, sig, PROTOCORE_OIDC_RSA_BYTES);
    protocore_secure_guard()->buf_release(cell, protocore_secure_owner());
    return verified;
}

// OIDC Core sec 3.1.3.7 for the token in @p parts against @p key: steps 6 and 7 (signature and `alg`), then 2, 3 and
// 9 (`iss`, `aud`, `exp`), then the Claims. The four decode regions are in @p decode at fixed offsets.
static protocore_oidc_result verify_parts(const embed_u8 *work, const OidcCompact *parts, const protocore_oidc_key *key,
                                          embed_u8 *decode)
{
    embed_u8 *const hdr = decode;
    embed_u8 *const sig = hdr + PROTOCORE_OIDC_HDR_LEN;
    embed_u8 *const pl = sig + PROTOCORE_OIDC_RSA_BYTES;
    char *const iss = (char *)(pl + PROTOCORE_OIDC_MAX_LEN);

    // JOSE Header: require `alg` == RS256 (RFC 7515 sec 4.1.1), which rejects alg:none and the
    // MAC-based algorithms of OIDC Core sec 3.1.3.7 step 8.
    const embed_word hn = url_decode(work, parts->header, parts->header_len, hdr, PROTOCORE_OIDC_HDR_LEN - 1u);
    if (hn == 0u)
    {
        return PROTOCORE_OIDC_ERR_FORMAT;
    }
    hdr[hn] = '\0';
    if (!str_member_is((const char *)hdr, (const char *)hdr + hn, "alg", "RS256"))
    {
        return PROTOCORE_OIDC_ERR_ALG;
    }
    // RFC 7515 sec 4.1.11: `crit` names extensions that the recipient must know. This module knows none.
    if (find_member((const char *)hdr, (const char *)hdr + hn, "crit"))
    {
        return PROTOCORE_OIDC_ERR_FORMAT;
    }

    // JWS Signature: RSA-2048 -> exactly 256 bytes (RFC 7518 sec 3.3).
    if (url_decode(work, parts->signature, parts->signature_len, sig, PROTOCORE_OIDC_RSA_BYTES) !=
        PROTOCORE_OIDC_RSA_BYTES)
    {
        return PROTOCORE_OIDC_ERR_FORMAT;
    }
    if (!signature_holds(parts, key, sig))
    {
        return PROTOCORE_OIDC_ERR_SIGNATURE;
    }

    // JWS Payload: the Claims, trusted only now that the signature verifies.
    const embed_word pn = url_decode(work, parts->payload, parts->payload_len, pl, PROTOCORE_OIDC_MAX_LEN - 1u);
    if (pn == 0u)
    {
        return PROTOCORE_OIDC_ERR_FORMAT;
    }
    pl[pn] = '\0';
    const char *const ps = (const char *)pl;
    const char *const pe = ps + pn;

    // Step 2: `iss` must equal the Issuer Identifier exactly (RFC 7519 sec 4.1.1). The compare reads
    // one byte past the expected string's characters, which is its terminator.
    const char *const want_iss = OidcV.expect.iss;
    if (want_iss && *want_iss)
    {
        const embed_word want_len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want_iss, .cap = PROTOCORE_OIDC_ISS_LEN);
        if (want_len >= PROTOCORE_OIDC_ISS_LEN || !get_str(ps, pe, "iss", iss, PROTOCORE_OIDC_ISS_LEN) ||
            !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = iss, .other = want_iss, .cap = want_len + 1u,
                        .ci = EMBED_FALSE))
        {
            return PROTOCORE_OIDC_ERR_ISS;
        }
    }
    // Step 3: `aud` must contain the client_id.
    const char *const want_aud = OidcV.expect.aud;
    if (want_aud && *want_aud && !aud_contains(ps, pe, want_aud))
    {
        return PROTOCORE_OIDC_ERR_AUD;
    }

    // Step 9: now must be before `exp` (RFC 7519 sec 4.1.4), and at or after `nbf` when the token
    // carries one (RFC 7519 sec 4.1.5). An `nbf` that is there and is no number refuses the token also.
    const embed_i64 now = (embed_i64)OidcV.expect.now_unix;
    embed_i64 exp = 0;
    if (!get_int64(ps, pe, "exp", &exp) || now >= exp)
    {
        return PROTOCORE_OIDC_ERR_EXPIRED;
    }
    embed_i64 nbf = 0;
    if (find_member(ps, pe, "nbf") && (!get_int64(ps, pe, "nbf", &nbf) || now < nbf))
    {
        return PROTOCORE_OIDC_ERR_NOT_YET;
    }

    OidcV.claims.exp = exp;
    get_str(ps, pe, "sub", OidcV.claims.sub, EMBED_SIZEOF(OidcV.claims.sub));
    get_str(ps, pe, "email", OidcV.claims.email, EMBED_SIZEOF(OidcV.claims.email));
    get_int64(ps, pe, "iat", &OidcV.claims.iat);
    return PROTOCORE_OIDC_OK;
}

// OIDC Core sec 3.1.3.7 against the key already in ns->key.rsa. The four decode buffers come from one temporary cell
// of PROTOCORE_OIDC_DECODE_LEN at fixed offsets, because they are live together. The call gives the cell back
// before it returns. A pool with no room fails closed.
void protocore_oidc_verify_with_key(const embed_u8 *work)
{
    claims_clear(&OidcV.claims);
    OidcV.result = PROTOCORE_OIDC_ERR_FORMAT;
    const protocore_oidc_key *const key = &OidcV.key.rsa;
    OidcCompact parts;
    if (!OidcV.token || !key->loaded || OidcV.token_len == 0 || OidcV.token_len > PROTOCORE_OIDC_MAX_LEN ||
        !split_compact(OidcV.token, OidcV.token_len, &parts))
    {
        return;
    }
    embed_u8 *const decode =
        (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_OIDC_DECODE_LEN, protocore_plain_owner());
    if (!decode)
    {
        return;
    }
    OidcV.result = verify_parts(work, &parts, key, decode);
    protocore_plain_guard()->buf_release(decode, protocore_plain_owner());
}

// The whole of OIDC Core sec 3.1.3.7: resolve the signing key from the JWK Set by the token's `kid`,
// then validate against it. A token with no `kid` takes the first usable RSA JWK.
void protocore_oidc_verify(const embed_u8 *work)
{
    claims_clear(&OidcV.claims);
    protocore_oidc_token_kid(work);
    OidcV.key.kid = EMBED_NULL;
    if (OidcV.text[0])
    {
        OidcV.key.kid = OidcV.text;
    }
    protocore_oidc_jwks_find(work);
    if (!OidcV.ok)
    {
        OidcV.result = PROTOCORE_OIDC_ERR_KEY;
        return;
    }
    protocore_oidc_verify_with_key(work);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
OidcVars OidcV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OIDC
