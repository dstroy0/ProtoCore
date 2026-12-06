// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file oidc.c
 * @brief OpenID Connect ID Token validation, RS256 - implementation.
 *
 * The shared base64url decoder Base64.url_decode decodes each part (RFC 7515 sec 2). Bounded scans find the JSON
 * members of the JOSE Header and the JWS Payload. ::RsaNs::verify does the RSASSA-PKCS1-v1_5 SHA-256 check (RFC 7518
 * sec 3.3). The module reads the Claims only after the signature verifies. OIDC Core sec 3.1.3.7 puts steps 6 and 9 in
 * that order.
 */

#include "services/security/oidc/oidc.h"
#include "memoria_operor/memoria_operor.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_OIDC

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len / eq: the bounded walks, in place of <string.h>
#include "crypto/asymmetric/rsa/rsa.h"
#include "network_drivers/presentation/codec/base64/base64.h" // shared Base64.url_decode
#include "server/core/worker/worker.h" // the temporary cells of the plaintext and secure cellblocks

EMBED_BEGIN_DECLS

// The three parts of a JWS Compact Serialization (RFC 7515 sec 7.1), each with its count of characters.
typedef struct
{
    const char *header;    ///< BASE64URL(UTF8(JWS Protected Header))
    size_t header_len;     ///< the characters of the header part
    const char *payload;   ///< BASE64URL(JWS Payload)
    size_t payload_len;    ///< the characters of the payload part
    const char *signature; ///< BASE64URL(JWS Signature)
    size_t signature_len;  ///< the characters of the signature part
} OidcCompact;

// The regions of the temporary cell that a find takes. They are the base64url text of `n` or `e`, the octets of `n`,
// the octets of `e`, and the `kid` of one JWK. A Base64urlUInt can have one leading zero octet more than the key.
#define OIDC_JWK_B64_LEN 400u
#define OIDC_JWK_N_LEN (PROTOCORE_OIDC_RSA_BYTES + 8u)
#define OIDC_JWK_E_LEN 8u
#define OIDC_FIND_WORK (OIDC_JWK_B64_LEN + OIDC_JWK_N_LEN + OIDC_JWK_E_LEN + PROTOCORE_OIDC_KID_LEN)

static_assert(OIDC_FIND_WORK <= PROTOCORE_PLAINTEXT_WORK_OIDC, "the cell of a JWK Set find exceeds the OIDC scratch");
static_assert(PROTOCORE_PLAINTEXT_WORK_OIDC <= PROTOCORE_PLAINTEXT_ARENA_SIZE, "OIDC scratch exceeds the arena");

// The longest member name that this module looks for, with its terminator.
#define OIDC_NAME_MAX 8u

// The octets between a member name and its value (RFC 8259 sec 2): the four white space octets and the name separator.
// The NUL ends the set.
static const char kJsonGap[] = " \t\n\r:";

// The octets at which a run of string text stops (RFC 8259 sec 7): the quotation mark and the reverse solidus. The NUL
// ends the set.
static const char kJsonStringStop[] = "\"\\";

// The reverse solidus alone. The NUL ends the set.
static const char kJsonEscape[] = "\\";

// The digits of a JSON number (RFC 8259 sec 6). The NUL ends the set.
static const char kDigits[] = "0123456789";

// Find the member name @p name in [s, e), between its quotation marks (RFC 8259 sec 4). Give the octet after the
// closing quotation mark, or NULL when the range does not hold the name. Each step of the loop goes to the next match
// of the name, and not to the next octet. A match ends at or before @p e. Thus the next search starts at or before
// @p e, and a search of no octets gives NULL.
static const char *find_member(const char *s, const char *e, const char *name)
{
    const size_t name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = OIDC_NAME_MAX);
    const char *p = s;
    for (;;)
    {
        const char *const hit = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = p, .cap = (size_t)(e - p),
                                           .other = name, .other_cap = name_len + 1u, .ci = EMBED_FALSE);
        if (!hit)
        {
            return NULL;
        }
        const char *const after = hit + name_len;
        if (hit > s && hit[-1] == '"' && after < e && *after == '"')
        {
            return after + 1;
        }
        p = hit + 1;
    }
}

// Find the end of the JSON string whose text starts at @p p, inside [p, e). Give the closing quotation mark, or NULL
// when the string does not close. A reverse solidus and the octet after it are one escape (RFC 8259 sec 7). JSON does
// not let a string hold a raw NUL. Thus a NUL ends the scan, and the call gives NULL.
static const char *string_end(const char *p, const char *e)
{
    const char *q = p;
    for (;;)
    {
        q += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = q, .cap = (size_t)(e - q), .other = kJsonStringStop,
                        .other_cap = sizeof(kJsonStringStop));
        if (q >= e || *q == '\0')
        {
            return NULL;
        }
        if (*q == '"')
        {
            return q;
        }
        if (e - q < 2)
        {
            return NULL;
        }
        q += 2;
    }
}

// Finds the JSON member @p name in [s, e). Where it finds the member, it sets *vstart and *vlen to the
// extent of the value. The value type in *type is 's' for a string between its quotes, and 'n' for a
// number with its leading '-'. It is 'a' for an array with its brackets.
static embed_bool find_field(const char *s, const char *e, const char *name, const char **vstart, size_t *vlen,
                             char *type)
{
    // Set before the first guard. Thus every failure path leaves the out-params defined.
    *vstart = NULL;
    *vlen = 0;
    *type = '\0';
    const char *p = find_member(s, e, name);
    if (!p)
    {
        return EMBED_FALSE;
    }
    p += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p, .cap = (size_t)(e - p), .other = kJsonGap,
                    .other_cap = sizeof(kJsonGap));
    if (p >= e)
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
        *vlen = (size_t)(close - (p + 1));
        *type = 's';
        return EMBED_TRUE;
    }
    if (*p == '[')
    {
        const char *const close =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = (size_t)(e - p), .val = ']');
        if (!close)
        {
            return EMBED_FALSE;
        }
        *vstart = p;
        *vlen = (size_t)(close - p + 1);
        *type = 'a';
        return EMBED_TRUE;
    }
    if (*p == '-' || (*p >= '0' && *p <= '9'))
    {
        const char *q = p;
        if (*q == '-')
        {
            q++;
        }
        q += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = q, .cap = (size_t)(e - q), .other = kDigits,
                        .other_cap = sizeof(kDigits));
        *vstart = p;
        *vlen = (size_t)(q - p);
        *type = 'n';
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// Copy a string member into @p out, and take the octet after a backslash literally. Give false if the member is
// absent, is not a string, or does not fit in @p cap. On false, @p out holds the empty string.
static embed_bool get_str(const char *s, const char *e, const char *name, char *out, size_t cap)
{
    out[0] = '\0';
    const char *v = NULL;
    size_t vl = 0;
    char t = '\0';
    if (!find_field(s, e, name, &v, &vl, &t) || t != 's')
    {
        return EMBED_FALSE;
    }
    size_t o = 0;
    size_t i = 0;
    while (i < vl)
    {
        const size_t run = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = v + i, .cap = vl - i,
                                      .other = kJsonEscape, .other_cap = sizeof(kJsonEscape));
        if (o + run >= cap)
        {
            out[0] = '\0';
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = v + i, .bytes = run);
        o += run;
        i += run;
        if (i < vl)
        {
            // A backslash. The scan of string_end() steps over the octet after each backslash. Thus that octet is in
            // the value.
            i++;
            if (o + 1u >= cap)
            {
                out[0] = '\0';
                return EMBED_FALSE;
            }
            out[o] = v[i];
            o++;
            i++;
        }
    }
    out[o] = '\0';
    return EMBED_TRUE;
}

// Read a numeric member as 64-bit: epoch seconds (RFC 7519 sec 2, NumericDate) exceed 32-bit. False
// if absent, not a number, or past the signed 64-bit range.
static embed_bool get_int64(const char *s, const char *e, const char *name, int64_t *out)
{
    const char *v = NULL;
    size_t vl = 0;
    char t = '\0';
    if (!find_field(s, e, name, &v, &vl, &t) || t != 'n' || vl == 0)
    {
        return EMBED_FALSE;
    }
    const embed_bool neg = *v == '-';
    size_t i = 0u;
    if (neg)
    {
        i = 1u;
    }
    // The sum has no sign, and a run of digits past the signed range is a refusal. The sign comes after the sum. Each
    // digit is a step of the sum.
    uint64_t val = 0U;
    for (; i < vl; i++)
    {
        if (val > (uint64_t)INT64_MAX / 10U)
        {
            return EMBED_FALSE;
        }
        val = val * 10U + (uint64_t)(v[i] - '0');
        if (val > (uint64_t)INT64_MAX)
        {
            return EMBED_FALSE;
        }
    }
    *out = (int64_t)val;
    if (neg)
    {
        *out = -(int64_t)val;
    }
    return EMBED_TRUE;
}

// True when the @p vl octets at @p v are the @p wl octets of @p want.
static embed_bool text_is(const char *v, size_t vl, const char *want, size_t wl)
{
    return vl == wl && EMBED_CALL(memor.cmp, MemoriaCfg, .src = v, .other = want, .bytes = wl) == 0;
}

// OIDC Core sec 3.1.3.7 step 3: true when the `aud` Claim equals @p want or, in the array form RFC
// 7519 sec 4.1.3 allows, contains it.
static embed_bool aud_contains(const char *s, const char *e, const char *want)
{
    const char *v = NULL;
    size_t vl = 0;
    char t = '\0';
    if (!find_field(s, e, "aud", &v, &vl, &t))
    {
        return EMBED_FALSE;
    }
    const size_t wl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = vl + 1u);
    if (t == 's')
    {
        return text_is(v, vl, want, wl);
    }
    if (t != 'a')
    {
        return EMBED_FALSE;
    }
    // Each step of the walk goes to the next pair of quotation marks between the brackets. A closing quotation mark is
    // before the ']'. Thus each step starts before the end, and the walk stops only at a return.
    const char *p = v;
    const char *const end = v + vl;
    for (;;)
    {
        const char *q =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = (size_t)(end - p), .val = '"');
        if (!q)
        {
            return EMBED_FALSE;
        }
        q++;
        const char *const r =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = q, .bytes = (size_t)(end - q), .val = '"');
        if (!r)
        {
            return EMBED_FALSE;
        }
        if (text_is(q, (size_t)(r - q), want, wl))
        {
            return EMBED_TRUE;
        }
        p = r + 1;
    }
}

// True when the string member @p name in [s, e) is the text @p want, with no escape.
static embed_bool str_member_is(const char *s, const char *e, const char *name, const char *want)
{
    const char *v = NULL;
    size_t vl = 0;
    char t = '\0';
    const size_t wl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = OIDC_NAME_MAX);
    return find_field(s, e, name, &v, &vl, &t) && t == 's' && text_is(v, vl, want, wl);
}

// Split a JWS Compact Serialization (RFC 7515 sec 7.1) into its three parts. False unless there are
// exactly two '.' separators and three non-empty parts.
static embed_bool split_compact(const char *tok, size_t len, OidcCompact *parts)
{
    const char *d1 = (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = tok, .bytes = len, .val = '.');
    if (!d1)
    {
        return EMBED_FALSE;
    }
    size_t rem = len - (size_t)(d1 + 1 - tok);
    const char *d2 = (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = d1 + 1, .bytes = rem, .val = '.');
    if (!d2)
    {
        return EMBED_FALSE;
    }
    size_t rem2 = len - (size_t)(d2 + 1 - tok);
    if (EMBED_CALL(memor.chr, MemoriaCfg, .src = d2 + 1, .bytes = rem2, .val = '.'))
    {
        return EMBED_FALSE;
    }
    parts->header = tok;
    parts->header_len = (size_t)(d1 - tok);
    parts->payload = d1 + 1;
    parts->payload_len = (size_t)(d2 - d1 - 1);
    parts->signature = d2 + 1;
    parts->signature_len = rem2;
    return parts->header_len && parts->payload_len && parts->signature_len;
}

// Decode the @p len base64url characters at @p src into @p dst, which holds @p cap octets. Give the count of octets,
// or 0 when the text is not base64url or does not fit.
static size_t url_decode(const uint8_t *work, const char *src, size_t len, uint8_t *dst, size_t cap)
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
static embed_bool right_align(const uint8_t *src, size_t len, uint8_t *dst, size_t width)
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
static embed_bool jwk_uint(const uint8_t *work, const char *s, const char *e, const char *name, uint8_t *cell,
                           uint8_t *octets, size_t octets_cap, uint8_t *field, size_t width)
{
    char *const b64 = (char *)cell;
    if (!get_str(s, e, name, b64, OIDC_JWK_B64_LEN))
    {
        return EMBED_FALSE;
    }
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = b64, .cap = OIDC_JWK_B64_LEN);
    const size_t n = url_decode(work, b64, len, octets, octets_cap);
    return n != 0u && right_align(octets, n, field, width);
}

// The `n` and `e` parameters of one RSA JWK (RFC 7518 sec 6.3.1.1 / 6.3.1.2), base64url-decoded and
// right-aligned into the key.
static embed_bool parse_rsa_jwk(const uint8_t *work, const char *s, const char *e, protocore_oidc_key *key,
                                uint8_t *cell)
{
    uint8_t *const n_octets = cell + OIDC_JWK_B64_LEN;
    uint8_t *const e_octets = n_octets + OIDC_JWK_N_LEN;
    if (!jwk_uint(work, s, e, "n", cell, n_octets, OIDC_JWK_N_LEN, key->n, PROTOCORE_OIDC_RSA_BYTES) ||
        !jwk_uint(work, s, e, "e", cell, e_octets, OIDC_JWK_E_LEN, key->e, sizeof(key->e)))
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
void protocore_oidc_token_kid(const uint8_t *work)
{
    OidcV.text[0] = '\0';
    OidcV.ok = EMBED_FALSE;
    OidcCompact parts;
    if (!OidcV.token || !split_compact(OidcV.token, OidcV.token_len, &parts))
    {
        return;
    }
    uint8_t *const hdr =
        (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_OIDC_HDR_LEN, protocore_plain_owner());
    if (!hdr)
    {
        return;
    }
    const size_t hn = url_decode(work, parts.header, parts.header_len, hdr, PROTOCORE_OIDC_HDR_LEN - 1u);
    if (hn != 0u)
    {
        hdr[hn] = '\0';
        OidcV.ok = get_str((const char *)hdr, (const char *)hdr + hn, "kid", OidcV.text, sizeof(OidcV.text));
    }
    protocore_plain_guard()->buf_release(hdr, protocore_plain_owner());
}

// Walk the "keys" array of the JWK Set (RFC 7517 sec 5.1) for the JWK that @p want_kid names, and load its key. Each
// member of the array is the text between its braces. An empty @p want_kid takes the first JWK whose `n` and `e`
// parse. The regions of @p cell hold the text of one JWK on the way.
static embed_bool jwks_select(const uint8_t *work, const char *want_kid, uint8_t *cell)
{
    const char *const jwks = OidcV.key.jwks;
    const char *const all_end =
        jwks + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = jwks, .cap = PROTOCORE_OIDC_JWKS_MAX);
    const char *p = find_member(jwks, all_end, "keys");
    if (!p)
    {
        return EMBED_FALSE;
    }
    p = (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = (size_t)(all_end - p), .val = '[');
    if (!p)
    {
        return EMBED_FALSE;
    }
    p++;
    const embed_bool named = want_kid && *want_kid;
    size_t want_len = 0u;
    if (named)
    {
        want_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want_kid, .cap = PROTOCORE_OIDC_KID_LEN);
    }
    char *const this_kid = (char *)(cell + OIDC_JWK_B64_LEN + OIDC_JWK_N_LEN + OIDC_JWK_E_LEN);
    while (p < all_end)
    {
        // The walk stops when no further object opens, or when the open one does not close.
        const char *const obj =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = (size_t)(all_end - p), .val = '{');
        if (!obj)
        {
            return EMBED_FALSE;
        }
        const char *end =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = obj, .bytes = (size_t)(all_end - obj), .val = '}');
        if (!end)
        {
            return EMBED_FALSE;
        }
        end++; // include '}'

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
        p = end;
    }
    return EMBED_FALSE;
}

// The RSA JWK the `kid` names, out of the JWK Set (RFC 7517 sec 5.1). The text of one JWK goes into a temporary cell,
// and the call gives the cell back before it returns.
void protocore_oidc_jwks_find(const uint8_t *work)
{
    OidcV.ok = EMBED_FALSE;
    OidcV.key.rsa.loaded = EMBED_FALSE;
    if (!OidcV.key.jwks)
    {
        return;
    }
    uint8_t *const cell =
        (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(OIDC_FIND_WORK, protocore_plain_owner());
    if (!cell)
    {
        return;
    }
    OidcV.ok = jwks_select(work, OidcV.key.kid, cell);
    protocore_plain_guard()->buf_release(cell, protocore_plain_owner());
}

// Step 6 of OIDC Core sec 3.1.3.7: check the signature @p sig over the JWS Signing Input, the header and payload parts
// with their '.' (RFC 7515 sec 2). RS256 is SHA-256, and Rsa.verify hashes the input. Rsa.verify runs the digest and
// the modular arithmetic out of one borrow of PROTOCORE_RSA_BORROW bytes. The borrow goes back before the call returns.
// A pool with no room gives false, and the token fails closed.
static embed_bool signature_holds(const OidcCompact *parts, const protocore_oidc_key *key, const uint8_t *sig)
{
    mmgr_span vws = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_RSA_BORROW, protocore_secure_owner()),
        .cap = PROTOCORE_RSA_BORROW);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = vws))
    {
        return EMBED_FALSE;
    }
    RsaV.verify_args.n = key->n;
    RsaV.verify_args.e = key->e;
    RsaV.verify_args.msg = (const uint8_t *)parts->header;
    RsaV.verify_args.msg_len = (size_t)(parts->payload + parts->payload_len - parts->header);
    RsaV.verify_args.sig = sig;
    RsaV.verify_args.sig_len = PROTOCORE_OIDC_RSA_BYTES;
    RsaV.verify_args.hash = PROTOCORE_RSA_HASH_SHA256;
    Rsa.verify(vws.buf);
    const embed_bool verified = RsaV.ok;
    protocore_secure_guard()->buf_release(vws.buf, protocore_secure_owner());
    return verified;
}

// OIDC Core sec 3.1.3.7 for the token in @p parts against @p key: steps 6 and 7 (signature and `alg`), then 2, 3 and
// 9 (`iss`, `aud`, `exp`), then the Claims. The four decode regions are in @p decode at fixed offsets.
static protocore_oidc_result verify_parts(const uint8_t *work, const OidcCompact *parts, const protocore_oidc_key *key,
                                          uint8_t *decode)
{
    uint8_t *const hdr = decode;
    uint8_t *const sig = hdr + PROTOCORE_OIDC_HDR_LEN;
    uint8_t *const pl = sig + PROTOCORE_OIDC_RSA_BYTES;
    char *const iss = (char *)(pl + PROTOCORE_OIDC_MAX_LEN);

    // JOSE Header: require `alg` == RS256 (RFC 7515 sec 4.1.1), which rejects alg:none and the
    // MAC-based algorithms of OIDC Core sec 3.1.3.7 step 8.
    const size_t hn = url_decode(work, parts->header, parts->header_len, hdr, PROTOCORE_OIDC_HDR_LEN - 1u);
    if (hn == 0u)
    {
        return PROTOCORE_OIDC_ERR_FORMAT;
    }
    hdr[hn] = '\0';
    if (!str_member_is((const char *)hdr, (const char *)hdr + hn, "alg", "RS256"))
    {
        return PROTOCORE_OIDC_ERR_ALG;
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
    const size_t pn = url_decode(work, parts->payload, parts->payload_len, pl, PROTOCORE_OIDC_MAX_LEN - 1u);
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
        const size_t want_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want_iss, .cap = PROTOCORE_OIDC_ISS_LEN);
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
    // carries one (RFC 7519 sec 4.1.5).
    const int64_t now = (int64_t)OidcV.expect.now_unix;
    int64_t exp = 0;
    if (!get_int64(ps, pe, "exp", &exp) || now >= exp)
    {
        return PROTOCORE_OIDC_ERR_EXPIRED;
    }
    int64_t nbf = 0;
    if (get_int64(ps, pe, "nbf", &nbf) && now < nbf)
    {
        return PROTOCORE_OIDC_ERR_NOT_YET;
    }

    OidcV.claims.exp = exp;
    get_str(ps, pe, "sub", OidcV.claims.sub, sizeof(OidcV.claims.sub));
    get_str(ps, pe, "email", OidcV.claims.email, sizeof(OidcV.claims.email));
    get_int64(ps, pe, "iat", &OidcV.claims.iat);
    return PROTOCORE_OIDC_OK;
}

// OIDC Core sec 3.1.3.7 against the key already in ns->key.rsa. The four decode buffers come from one temporary cell
// of PROTOCORE_PLAINTEXT_WORK_OIDC at fixed offsets, because they are live together. The call gives the cell back
// before it returns. A pool with no room fails closed.
void protocore_oidc_verify_with_key(const uint8_t *work)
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
    uint8_t *const decode =
        (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_PLAINTEXT_WORK_OIDC, protocore_plain_owner());
    if (!decode)
    {
        return;
    }
    OidcV.result = verify_parts(work, &parts, key, decode);
    protocore_plain_guard()->buf_release(decode, protocore_plain_owner());
}

// The whole of OIDC Core sec 3.1.3.7: resolve the signing key from the JWK Set by the token's `kid`,
// then validate against it. A token with no `kid` takes the first usable RSA JWK.
void protocore_oidc_verify(const uint8_t *work)
{
    claims_clear(&OidcV.claims);
    protocore_oidc_token_kid(work);
    OidcV.key.kid = NULL;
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
