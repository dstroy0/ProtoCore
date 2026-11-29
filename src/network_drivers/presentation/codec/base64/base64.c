// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file base64.c
 * @brief Base64 encoder/decoder implementation.
 *
 * **Encode** is a single portable software codec (RFC 4648) on every target: it is byte-identical to
 * mbedTLS's but ~20x faster on the ESP32-S3 (docs/FEATURE_PERFORMANCE.md section 2), and it only ever
 * encodes public data here (the SHA-1 in the WebSocket accept). Thus a data-dependent table lookup is fine.
 *
 * **Decode** is one portable **constant-time** codec on every target (no mbedTLS delegation, no separate
 * native path). It is the only base64 path that touches a secret - the Basic-auth credential (RFC 7617) and
 * the JWT / JWS segments (RFC 7515, via base64url) - so the character -> value mapping is evaluated with
 * branchless arithmetic range masks: no data-dependent branch and no data-indexed table. Thus neither the
 * timing nor the cache footprint depends on the secret bytes. Padding / length handling may branch (the
 * plaintext length mod 3 is public, not a secret). This both removes the mbedTLS base64 dependency and
 * closes the timing gap on the base64url (JWT) path, which was previously a plain branchy software decoder.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_BASE64

#include "base64.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the bounded-run walk
#include "protocore_config.h"              // PROTOCORE_BASE64_SWAR (scalar vs SWAR constant-time decode; default SWAR)
#include "verbum_scrutor/verbum_scrutor.h" // the lane math; the classification below is base64's own

EMBED_BEGIN_DECLS

static const char B64_TABLE[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_base64_encode(const uint8_t *work);

void protocore_base64_encode(const uint8_t *work)
{
    (void)work;
    const uint8_t *src = Base64V.encode_args.src;
    size_t src_len = Base64V.encode_args.src_len;
    char *dst = Base64V.encode_args.dst;

    size_t i = 0;
    size_t j = 0;

    // Full groups: pack 3 input bytes into a 24-bit value, emit as 4 x 6-bit
    // characters (most-significant 6 bits first).
    while (i + 2 < src_len)
    {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8) | (uint32_t)src[i + 2];
        dst[j++] = B64_TABLE[(v >> 18) & 0x3F];
        dst[j++] = B64_TABLE[(v >> 12) & 0x3F];
        dst[j++] = B64_TABLE[(v >> 6) & 0x3F];
        dst[j++] = B64_TABLE[v & 0x3F];
        i += 3;
    }

    // Tail of 1 or 2 leftover bytes: emit 2 or 3 characters, '='-padded to 4.
    if (i < src_len)
    {
        uint32_t v = (uint32_t)src[i] << 16;
        if (i + 1 < src_len)
        {
            v |= (uint32_t)src[i + 1] << 8;
        }

        dst[j++] = B64_TABLE[(v >> 18) & 0x3F];
        dst[j++] = B64_TABLE[(v >> 12) & 0x3F];
        dst[j++] = (i + 1 < src_len) ? B64_TABLE[(v >> 6) & 0x3F] : '='; // 3rd char only if 2 input bytes
        dst[j++] = '=';
    }

    dst[j] = '\0';
}

// ---------------------------------------------------------------------------
// Constant-time decode (RFC 4648). Decode is the one base64 path that touches a secret - the Basic-auth
// credential (RFC 7617) and, via base64url below, the JWT / JWS segments (RFC 7515) - so the
// character -> value mapping must not leak the bytes through a data-dependent branch or a data-indexed
// table lookup (either makes the timing / cache footprint depend on the secret). Every alphabet range is
// evaluated with branchless arithmetic masks. Thus a given input length always costs the same regardless of
// the byte values. One portable codec on every target (no mbedTLS delegation, no separate native path).
// Padding / length handling may branch: the plaintext length mod 3 is public (visible on the wire), not a
// secret byte value. Verified byte-exact vs RFC 4648 vectors + the reference decoder over a random corpus;
// timing-invariance measured on the ESP32-S3 (CCOUNT does not vary with the input bytes).
// ---------------------------------------------------------------------------

// x, lo, hi are byte values (< 256). Thus a byte-domain subtraction's bit 31 is the borrow flag. Each helper
// returns an all-ones (0xFFFFFFFF) or all-zero mask with no branch and no memory access.
static inline uint32_t ct_ge(uint32_t x, uint32_t lo)
{
    return ((x - lo) >> 31) - 1u; // x >= lo  <=>  no borrow  <=>  bit 31 clear
}
static inline uint32_t ct_le(uint32_t x, uint32_t hi)
{
    return ((hi - x) >> 31) - 1u;
}
static inline uint32_t ct_eq(uint32_t x, uint32_t y)
{
    return ct_ge(x, y) & ct_le(x, y);
}
static inline uint32_t ct_is_zero(uint32_t x)
{
    return 0u - ((x - 1u) >> 31); // x==0 -> (0-1)>>31 == 1 -> all-ones; x>=1 -> 0
}

// Map one character to (6-bit value + 1), or 0 if it is not in the alphabet. The +1 bias distinguishes 'A'
// (value 0) from "no match" (0) without a branch. Exactly one range matches. Thus the ORed masked terms
// collapse to that term. `urlsafe` picks the '-' '_' alphabet (RFC 4648 sec 5) over '+' '/'; it is a public
// per-call constant, never a secret. Thus selecting on it leaks nothing.
static inline uint32_t ct_b64_val_plus1(uint32_t c, int urlsafe)
{
    uint32_t plus = urlsafe ? (uint32_t)'-' : (uint32_t)'+';
    uint32_t slash = urlsafe ? (uint32_t)'_' : (uint32_t)'/';
    uint32_t v = 0;
    v |= ct_ge(c, 'A') & ct_le(c, 'Z') & (c - 'A' + 1u);  // 1..26
    v |= ct_ge(c, 'a') & ct_le(c, 'z') & (c - 'a' + 27u); // 27..52
    v |= ct_ge(c, '0') & ct_le(c, '9') & (c - '0' + 53u); // 53..62
    v |= ct_eq(c, plus) & 63u;                            // value 62 -> +1 = 63
    v |= ct_eq(c, slash) & 64u;                           // value 63 -> +1 = 64
    return v;
}

#if PROTOCORE_BASE64_SWAR
// ---------------------------------------------------------------------------
// SWAR variant: classify 4 characters per 32-bit word instead of one at a time (opt-in, PROTOCORE_BASE64_SWAR).
// The lane math itself is verbum_scrutor; what is base64's own is the classification below.
// Every base64 character is < 0x80. Thus a byte lane never sets its own high bit, which is what lets the
// guard-bit subtraction keep borrows inside their lane and the range masks stay data-independent -
// same constant-time property as the scalar path, four lanes at once. Whether this actually wins is a HW
// measurement, not an assumption (decode is once-per-request); see docs/FEATURE_PERFORMANCE.md.
// ---------------------------------------------------------------------------

// A base64 quad is four characters by definition of the encoding. Thus this path wants at least four
// lanes. The quad rides in the low four. Any lane above them holds zero, matches no range, and is
// dropped when the result is narrowed back to 32 bits.
static_assert(MMGR_SWAR_BYTES >= 4, "base64 SWAR decodes one four-character quad per word");

// The lanes of @p a in [@p lo, @p hi], widened to 0xFF per lane.
static inline embed_word swar_range(embed_word a, uint8_t lo, uint8_t hi)
{
    embed_word m = EMBED_CALL(lane.ge, ScrutLaneCfg, .word = a, .byte = lo) &
                   EMBED_CALL(lane.le, ScrutLaneCfg, .word = a, .byte = hi);
    return EMBED_CALL(mask.spread, ScrutMaskCfg, .mask = m);
}

// Decode 4 packed characters (c0 in the low byte) to 4 packed 6-bit values; *ok gets 0xFF in each valid lane.
static inline uint32_t swar_quad(uint32_t quad, uint32_t *ok)
{
    const embed_word a = quad;
    embed_word mAZ = swar_range(a, 'A', 'Z');
    embed_word maz = swar_range(a, 'a', 'z');
    embed_word m09 = swar_range(a, '0', '9');
    embed_word mpl = swar_range(a, '+', '+');
    embed_word msl = swar_range(a, '/', '/');
    embed_word val = (mAZ & (EMBED_CALL(lane.sub7, ScrutLaneCfg, .word = a, .byte = 'A') + 0u * MMGR_SWAR_ONES)) |
                     (maz & (EMBED_CALL(lane.sub7, ScrutLaneCfg, .word = a, .byte = 'a') + 26u * MMGR_SWAR_ONES)) |
                     (m09 & (EMBED_CALL(lane.sub7, ScrutLaneCfg, .word = a, .byte = '0') + 52u * MMGR_SWAR_ONES)) |
                     (mpl & (62u * MMGR_SWAR_ONES)) | (msl & (63u * MMGR_SWAR_ONES));
    *ok = (uint32_t)(mAZ | maz | m09 | mpl | msl);
    return (uint32_t)val;
}

void protocore_base64_decode(const uint8_t *work)
{
    (void)work;
    const char *src = Base64V.decode_args.src;
    uint8_t *dst = Base64V.decode_args.dst;
    size_t dst_cap = Base64V.decode_args.dst_cap;

    size_t src_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = src, .cap = ((dst_cap + 2) / 3) * 4 + 4);
    if (src_len == 0 || (src_len & 3u) != 0)
    {
        Base64V.n = 0;
        return;
    }
    size_t out = 0;
    uint32_t bad = 0;
    size_t nquads = src_len / 4;
    for (size_t q = 0; q < nquads; q++)
    {
        size_t i = q * 4;
        uint32_t c0 = (uint8_t)src[i];
        uint32_t c1 = (uint8_t)src[i + 1];
        uint32_t c2 = (uint8_t)src[i + 2];
        uint32_t c3 = (uint8_t)src[i + 3];
        int is_last = (q + 1 == nquads);
        int p2 = is_last && (c2 == '=');
        int p3 = is_last && (c3 == '=');
        if (p2 && !p3)
        {
            Base64V.n = 0;
            return;
        }
        // A padded final quad: swap each '=' for 'A' (value 0, always valid) so the lane classifies, then
        // drop the matching output byte. Position is public length info. Thus this branch leaks no secret.
        uint32_t quad_chars = c0 | (c1 << 8) | ((p2 ? (uint32_t)'A' : c2) << 16) | ((p3 ? (uint32_t)'A' : c3) << 24);
        uint32_t ok;
        uint32_t val = swar_quad(quad_chars, &ok);
        bad |= ~ok; // any invalid lane sets high bits here
        uint32_t a = val & 0xFF;
        uint32_t b = (val >> 8) & 0xFF;
        uint32_t c = (val >> 16) & 0xFF;
        uint32_t d = (val >> 24) & 0xFF;
        if (out >= dst_cap)
        {
            Base64V.n = 0;
            return;
        }
        dst[out++] = (uint8_t)((a << 2) | (b >> 4));
        if (!p2)
        {
            if (out >= dst_cap)
            {
                Base64V.n = 0;
                return;
            }
            dst[out++] = (uint8_t)((b << 4) | (c >> 2));
        }
        if (!p3)
        {
            if (out >= dst_cap)
            {
                Base64V.n = 0;
                return;
            }
            dst[out++] = (uint8_t)((c << 6) | d);
        }
    }
    if (bad)
    {
        Base64V.n = 0;
        return;
    }
    Base64V.n = out;
}
#else
void protocore_base64_decode(const uint8_t *work)
{
    (void)work;
    const char *src = Base64V.decode_args.src;
    uint8_t *dst = Base64V.decode_args.dst;
    size_t dst_cap = Base64V.decode_args.dst_cap;

    // Bounded length (a missing NUL cannot run past what dst_cap could ever hold). Canonical base64 is
    // whole 4-character quads.
    size_t src_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = src, .cap = ((dst_cap + 2) / 3) * 4 + 4);
    if (src_len == 0 || (src_len & 3u) != 0)
    {
        Base64V.n = 0;
        return;
    }

    size_t out = 0;
    uint32_t bad = 0; // OR of per-character invalidity masks; a single check at the end (no early leak)

    for (size_t i = 0; i < src_len; i += 4)
    {
        uint32_t c0 = (uint8_t)src[i + 0];
        uint32_t c1 = (uint8_t)src[i + 1];
        uint32_t c2 = (uint8_t)src[i + 2];
        uint32_t c3 = (uint8_t)src[i + 3];

        // '=' padding is legal only as the last 1-2 characters of the final quad. Position is public length
        // information. Thus this branch reveals nothing about the secret bytes.
        int is_last = (i + 4 == src_len);
        int p2 = is_last && (c2 == '=');
        int p3 = is_last && (c3 == '=');
        if (p2 && !p3)
        {
            Base64V.n = 0; // "xx=y" - a lone pad must sit in the 4th position, not the 3rd
            return;
        }

        uint32_t v0 = ct_b64_val_plus1(c0, 0);
        uint32_t v1 = ct_b64_val_plus1(c1, 0);
        uint32_t v2 = ct_b64_val_plus1(c2, 0);
        uint32_t v3 = ct_b64_val_plus1(c3, 0);

        // c0/c1 are always alphabet chars; c2/c3 may be padding (only in the final quad).
        bad |= ct_is_zero(v0);
        bad |= ct_is_zero(v1);
        bad |= p2 ? 0u : ct_is_zero(v2);
        bad |= p3 ? 0u : ct_is_zero(v3);

        uint32_t a = (v0 - 1u) & 0x3Fu;
        uint32_t b = (v1 - 1u) & 0x3Fu;
        uint32_t c = p2 ? 0u : ((v2 - 1u) & 0x3Fu);
        uint32_t d = p3 ? 0u : ((v3 - 1u) & 0x3Fu);

        // Reassemble the 24-bit group; padding trims the tail. Every write is bounded by dst_cap.
        if (out >= dst_cap)
        {
            Base64V.n = 0;
            return;
        }
        dst[out++] = (uint8_t)((a << 2) | (b >> 4));
        if (!p2)
        {
            if (out >= dst_cap)
            {
                Base64V.n = 0;
                return;
            }
            dst[out++] = (uint8_t)((b << 4) | (c >> 2));
        }
        if (!p3)
        {
            if (out >= dst_cap)
            {
                Base64V.n = 0;
                return;
            }
            dst[out++] = (uint8_t)((c << 6) | d);
        }
    }

    if (bad)
    {
        Base64V.n = 0;
        return;
    }
    Base64V.n = out;
}

#endif // PROTOCORE_BASE64_SWAR

// ---------------------------------------------------------------------------
// Base64url (RFC 4648 section 5): '-' / '_' replace '+' / '/', no '=' padding.
// Shared by JWT (HS256) and OIDC (RS256) so the alphabet lives in one place.
// Platform-independent: encode builds on protocore_base64_encode then rewrites the two
// differing characters in place; decode is a direct streaming decoder that
// accepts the URL and standard alphabets and stops at '='. Thus it needs no temp
// buffer or re-padding.
// ---------------------------------------------------------------------------

void protocore_base64_url_encode(const uint8_t *work)
{
    const uint8_t *src = Base64V.url_encode_args.src;
    size_t src_len = Base64V.url_encode_args.src_len;
    char *dst = Base64V.url_encode_args.dst;

    Base64V.encode_args.src = src;
    Base64V.encode_args.src_len = src_len;
    Base64V.encode_args.dst = dst;
    protocore_base64_encode(work); // standard base64, '='-padded, NUL-terminated
    size_t n = 0;
    for (size_t i = 0; dst[i]; i++)
    {
        char c = dst[i];
        if (c == '=')
        {
            break; // base64url carries no padding
        }
        if (c == '+')
        {
            dst[i] = '-';
        }
        else if (c == '/')
        {
            dst[i] = '_';
        }
        n = i + 1;
    }
    dst[n] = '\0';
    Base64V.n = n;
}

// Constant-time base64url decode (RFC 4648 sec 5, '-'/'_'), used by JWT / JWS (RFC 7515) and OIDC - a
// secret path. Thus it shares the branchless classifier above (the standard '+'/'/' are rejected here). The
// only difference from protocore_base64_decode is framing: base64url carries no padding, and the final group may
// be 2 or 3 characters (an unbounded streaming decode and not whole quads).
void protocore_base64_url_decode(const uint8_t *work)
{
    (void)work;
    const char *src = Base64V.url_decode_args.src;
    size_t src_len = Base64V.url_decode_args.src_len;
    uint8_t *dst = Base64V.url_decode_args.dst;
    size_t dst_cap = Base64V.url_decode_args.dst_cap;

    size_t o = 0;
    uint32_t acc = 0;
    int bits = 0;
    uint32_t bad = 0; // branchless invalidity accumulator; one check at the end (no per-character leak)
    for (size_t i = 0; i < src_len; i++)
    {
        uint32_t ch = (uint8_t)src[i];
        if (ch == '=')
        {
            break; // optional padding ends the input (public length information)
        }
        uint32_t vp = ct_b64_val_plus1(ch, 1);
        bad |= ct_is_zero(vp);
        acc = (acc << 6) | ((vp - 1u) & 0x3Fu);
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            if (o >= dst_cap)
            {
                Base64V.n = 0;
                return;
            }
            dst[o++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    if (bad)
    {
        Base64V.n = 0;
        return;
    }
    Base64V.n = o;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
Base64Vars Base64V;

EMBED_END_DECLS

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_BASE64
