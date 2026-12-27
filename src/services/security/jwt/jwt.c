// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file jwt.c
 * @brief The HS256 JWT verifier.
 *
 * It splits the JWS Compact Serialization (RFC 7515 sec 7.1) and requires the `alg` of HS256 (RFC 7515 sec 4.1.1).
 * It then checks the MAC (RFC 7518 sec 3.2). Other calls read the claims of the JWS Payload (RFC 7519 sec 4).
 */

#include "services/security/jwt/jwt.h"
#include "memoria_operor/memoria_operor.h"

#if PROTOCORE_ENABLE_JWT

#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/presentation/codec/base64/base64.h"
#include "network_drivers/presentation/codec/json/json.h"
#include "server/core/worker/worker.h"
#include "src/common.h" // span.eq: the compare in constant time
#include "src/sha256.h" // sha256: HMAC-SHA-256

EMBED_BEGIN_DECLS

// HS256 emits a 32-byte MAC, and 32 bytes in base64url with the padding skipped are 43 characters
// (RFC 4648 sec 5).
#define JWT_SIG_B64_LEN 43u

// The 43 characters plus the terminator the encoder writes, rounded up.
#define JWT_SIG_B64_CAP 48u

// The JOSE header carries `alg`, `typ` and `kid`; 96 bytes decode all three.
#define JWT_JOSE_HDR_CAP 96u

// The octets of the value of `alg` that the verifier reads: HS256 and the NUL. A longer value does not fit.
#define JWT_ALG_CAP EMBED_SIZEOF("HS256")

// The octets of the working set of one MAC: the borrow of HMAC, the MAC, and its base64url text.
#define JWT_MAC_WORK (IDEMIP_SHA256_STREAM_BYTES + JWT_SIG_B64_CAP)
EMBED_STATIC_ASSERT(PROTOCORE_SECURE_WORK_JWT >= JWT_MAC_WORK,
                    "PROTOCORE_SECURE_WORK_JWT must cover the MAC check: raise it in protocore_config.h");
EMBED_STATIC_ASSERT(PROTOCORE_JWT_MAX_LEN + JWT_JOSE_HDR_CAP + JWT_ALG_CAP + (2u * PROTOCORE_CELL_COST) <=
                        PROTOCORE_PLAIN_WORK_JWT,
                    "PROTOCORE_PLAIN_WORK_JWT must cover the claims and the header of a token");

/**
 * @brief RFC 7515 sec 7.1: the three segments of a compact serialization, and the signing input.
 *
 * @var JwsParts::header         BASE64URL(UTF8(JWS Protected Header))
 * @var JwsParts::header_len     its length
 * @var JwsParts::payload        BASE64URL(JWS Payload)
 * @var JwsParts::payload_len    its length
 * @var JwsParts::signature      BASE64URL(JWS Signature)
 * @var JwsParts::signature_len  its length
 * @var JwsParts::signing_len    header '.' payload: the JWS Signing Input (RFC 7515 sec 2)
 */
typedef struct
{
    const char *header;
    embed_word header_len;
    const char *payload;
    embed_word payload_len;
    const char *signature;
    embed_word signature_len;
    embed_word signing_len;
} JwsParts;

// Split on the two periods of the compact serialization (RFC 7515 sec 7.1). A third period is a
// different serialization and fails here.
static embed_bool jws_split(const char *jws, embed_word jws_len, JwsParts *parts)
{
    const char *d1 =
        (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = jws, .bytes = jws_len, .val = (embed_u8)'.');
    if (!d1)
    {
        return EMBED_FALSE;
    }
    const embed_word rem1 = jws_len - (embed_word)(d1 + 1 - jws);
    const char *d2 =
        (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = d1 + 1, .bytes = rem1, .val = (embed_u8)'.');
    if (!d2)
    {
        return EMBED_FALSE;
    }
    const embed_word rem2 = jws_len - (embed_word)(d2 + 1 - jws);
    if (EMBED_CALL(memor.chr, MemoriaCfg, .src = d2 + 1, .bytes = rem2, .val = (embed_u8)'.'))
    {
        return EMBED_FALSE;
    }
    parts->header = jws;
    parts->header_len = (embed_word)(d1 - jws);
    parts->payload = d1 + 1;
    parts->payload_len = (embed_word)(d2 - (d1 + 1));
    parts->signature = d2 + 1;
    parts->signature_len = rem2;
    parts->signing_len = (embed_word)(d2 - jws);
    return EMBED_TRUE;
}

// Decode the @p len base64url characters at @p src into a new temporary cell, with a NUL behind them. The text gets
// @p cap octets, and the caller gets @p more octets behind it. Give the cell, which the caller releases. Give
// EMBED_NULL for a text that is empty, that is not base64url or that does not fit, and for a pool with no room.
static char *part_open(const embed_u8 *work, const char *src, embed_word len, embed_word cap, embed_word more)
{
    embed_u8 *const cell =
        (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(cap + more, protocore_plain_owner());
    if (cell == EMBED_NULL)
    {
        return EMBED_NULL;
    }
    Base64V.url_decode_args.src = src;
    Base64V.url_decode_args.src_len = len;
    Base64V.url_decode_args.dst = cell;
    Base64V.url_decode_args.dst_cap = cap - 1u;
    Base64.url_decode(work);
    if (Base64V.n == 0u)
    {
        protocore_plain_guard()->buf_release(cell, protocore_plain_owner());
        return EMBED_NULL;
    }
    cell[Base64V.n] = '\0';
    // Explicit cast gives the JSON reader characters, of the same size
    return (char *)cell;
}

// RFC 7515 sec 4.1.1: `alg` names the algorithm that secures the JWS. RFC 8725 sec 3.1 requires a verifier to use that
// algorithm. The call decodes the header and accepts HS256 only (RFC 7518 sec 3.1). Thus `none`, RS256 and each other
// name fail before the MAC runs.
// RFC 7515 sec 4.1.11: `crit` names extensions that the recipient must know, and this module knows none.
static embed_bool alg_is_hs256(const embed_u8 *work, const char *header, embed_word header_len)
{
    // The cell has the header, and then the value of `alg`.
    char *const cell = part_open(work, header, header_len, JWT_JOSE_HDR_CAP, JWT_ALG_CAP);
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    char *const alg = cell + JWT_JOSE_HDR_CAP;
    JsonV.get_str_args = (JsonGetStrArgs){.json = cell, .key = "alg", .out = alg, .out_cap = JWT_ALG_CAP};
    Json.get_str(work);
    embed_bool same = JsonV.ok && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = alg, .cap = JWT_ALG_CAP,
                                             .other = "HS256", .other_cap = EMBED_SIZEOF("HS256"), .ci = EMBED_FALSE);
    JsonV.lacks_args = (JsonLacksArgs){.json = cell, .key = "crit"};
    Json.lacks(work);
    same = same && JsonV.ok;
    protocore_plain_guard()->buf_release(cell, protocore_plain_owner());
    return same;
}

// RFC 6750 sec 2.1: credentials = "Bearer" 1*SP b64token. The scheme name is a case-insensitive
// token (RFC 7235 sec 2.1). Thus the compare folds case. The call takes the length first. Thus the compare does not
// read past the end of the value.
static const char *bearer_token(const char *credentials)
{
    if (!credentials || EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = credentials, .cap = EMBED_SIZEOF("Bearer ")) <
                            EMBED_SIZEOF("Bearer ") - 1u)
    {
        return EMBED_NULL;
    }
    if (!EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = credentials, .other = "Bearer ",
                    .cap = EMBED_SIZEOF("Bearer "), .ci = EMBED_TRUE))
    {
        return EMBED_NULL;
    }
    const char *const tok = credentials + EMBED_SIZEOF("Bearer ") - 1u;
    return tok + EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = tok, .cap = PROTOCORE_JWT_MAX_LEN, .other = " ");
}

// Decode the JWS Payload of the token into a cell: the JSON object whose members are the claims (RFC 7519 sec 4). Give
// EMBED_NULL when the token is malformed. The caller releases the cell.
static char *claims_open(const embed_u8 *work)
{
    JwsParts parts;
    if (!JwtV.token.jws || !jws_split(JwtV.token.jws, JwtV.token.jws_len, &parts))
    {
        return EMBED_NULL;
    }
    return part_open(work, parts.payload, parts.payload_len, PROTOCORE_JWT_MAX_LEN, 0u);
}

// True when the outer object of @p claims has no member @p name. False for a text that is no JSON object.
static embed_bool claim_absent(const embed_u8 *work, const char *claims, const char *name)
{
    JsonV.lacks_args = (JsonLacksArgs){.json = claims, .key = name};
    Json.lacks(work);
    return JsonV.ok;
}

// Read the NumericDate claim @p name into @p date (RFC 7519 sec 2: seconds, with or without a fraction). A claim that
// is absent leaves @p date as it is. False when the claim is there and is no number, and when the payload is no JSON
// object. The token then fails closed.
static embed_bool claim_date(const embed_u8 *work, const char *claims, const char *name, double *date)
{
    JsonV.get_double_args = (JsonGetDoubleArgs){.json = claims, .key = name, .out = date};
    Json.get_double(work);
    if (JsonV.ok)
    {
        return EMBED_TRUE;
    }
    return claim_absent(work, claims, name);
}

// RFC 7515 sec 5.2: the call checks the JWS Signature over the JWS Signing Input, with the algorithm of `alg`. RFC 7518
// sec 3.2: the MAC is HMAC-SHA-256 of the signing input under the shared key. The compare takes constant time.
void protocore_jwt_verify_mac(const embed_u8 *work)
{
    (void)work;
    const char *jws = JwtV.token.jws;
    const embed_word jws_len = JwtV.token.jws_len;
    JwtV.ok = EMBED_FALSE;
    if (!jws || jws_len < 5u || jws_len > PROTOCORE_JWT_MAX_LEN)
    {
        return;
    }
    // RFC 7518 sec 3.2: the key has the size of the hash or more. Each person can compute the MAC of a key with no
    // octets.
    if (!JwtV.key.secret || JwtV.key.secret_len == 0u)
    {
        return;
    }

    JwsParts parts;
    if (!jws_split(jws, jws_len, &parts))
    {
        return;
    }
    if (!alg_is_hs256(work, parts.header, parts.header_len))
    {
        return;
    }
    if (parts.signature_len != JWT_SIG_B64_LEN)
    {
        return;
    }

    // One borrow for the MAC of this token and its text. The pool wipes it on release.
    embed_u8 *const borrow =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(JWT_MAC_WORK, protocore_secure_owner());
    if (borrow == EMBED_NULL)
    {
        return;
    }
    // Explicit cast gives the encoder characters, of the same size
    char *const computed = (char *)(borrow + IDEMIP_SHA256_STREAM_BYTES);
    sha256.hmac_begin(borrow, JwtV.key.secret, JwtV.key.secret_len);
    sha256.take(borrow, (const embed_u8 *)jws, parts.signing_len); // the octets of the text
    // A 32-byte MAC always gives JWT_SIG_B64_LEN base64url characters.
    Base64V.url_encode_args.src = sha256.hmac_finish(borrow);
    Base64V.url_encode_args.src_len = IDEMIP_SHA256_LEN;
    Base64V.url_encode_args.dst = computed;
    Base64.url_encode(work);
    JwtV.ok = span.eq((const embed_u8 *)computed, (const embed_u8 *)parts.signature,
                      JWT_SIG_B64_LEN); // the octets of the texts
    protocore_secure_guard()->buf_release(borrow, protocore_secure_owner());
}

// The same validation on the b64token inside the Authorization field value (RFC 6750 sec 2.1).
void protocore_jwt_verify_bearer(const embed_u8 *work)
{
    const char *tok = bearer_token(JwtV.token.credentials);
    if (!tok)
    {
        JwtV.ok = EMBED_FALSE;
        return;
    }
    JwtV.token.jws = tok;
    JwtV.token.jws_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = tok, .cap = PROTOCORE_JWT_MAX_LEN + 1u);
    protocore_jwt_verify_mac(work);
}

// RFC 7519 sec 4.1.4: a verifier MUST NOT accept a token at or after its `exp`. Sec 4.1.5: it MUST NOT accept one
// before its `nbf`. Both are OPTIONAL. Thus an absent claim has no effect. Both get the small leeway that those
// sections give for the skew of a clock. A double has each second of the calendar with no error.
//
// With no wall clock, the call cannot check a claim that the token has. Thus it refuses that token.
void protocore_jwt_time_claims_valid(const embed_u8 *work)
{
    // Explicit casts widen a long, and a date in seconds keeps its value
    const double now = (double)JwtV.time.now;
    const double leeway_s = (double)JwtV.time.leeway_s;
    JwtV.ok = EMBED_FALSE;
    if (!JwtV.token.jws)
    {
        return;
    }
    char *const claims = claims_open(work);
    if (claims == EMBED_NULL)
    {
        return;
    }
    if (JwtV.time.now <= 0)
    {
        JwtV.ok = claim_absent(work, claims, "exp") && claim_absent(work, claims, "nbf");
    }
    else
    {
        double exp = now + 1.0; // an absent `exp` is still to come, and an absent `nbf` is here
        double nbf = now;
        JwtV.ok = claim_date(work, claims, "exp", &exp) && claim_date(work, claims, "nbf", &nbf) &&
                  now - leeway_s < exp && nbf <= now + leeway_s;
    }
    protocore_plain_guard()->buf_release(claims, protocore_plain_owner());
}

// The MAC first, then the time claims. A token must pass both.
void protocore_jwt_verify_mac_at(const embed_u8 *work)
{
    protocore_jwt_verify_mac(work);
    if (!JwtV.ok)
    {
        return;
    }
    protocore_jwt_time_claims_valid(work);
}

void protocore_jwt_verify_bearer_at(const embed_u8 *work)
{
    protocore_jwt_verify_bearer(work);
    if (!JwtV.ok)
    {
        return;
    }
    protocore_jwt_time_claims_valid(work);
}

void protocore_jwt_claim_int(const embed_u8 *work)
{
    long v = 0;
    JwtV.ok = EMBED_FALSE;
    char *const claims = claims_open(work);
    if (claims == EMBED_NULL)
    {
        return;
    }
    JsonV.get_int_args = (JsonGetIntArgs){.json = claims, .key = JwtV.claim.name, .out = &v};
    Json.get_int(work);
    if (JsonV.ok)
    {
        JwtV.num = v;
        JwtV.ok = EMBED_TRUE;
    }
    protocore_plain_guard()->buf_release(claims, protocore_plain_owner());
}

// The claim's value copied out as text, with each escape of RFC 8259 sec 7 decoded.
void protocore_jwt_claim_str(const embed_u8 *work)
{
    char *out = JwtV.claim.out;
    const embed_word out_cap = JwtV.claim.out_cap;
    JwtV.ok = EMBED_FALSE;
    if (!out || out_cap == 0)
    {
        return;
    }
    out[0] = '\0';

    char *const claims = claims_open(work);
    if (claims == EMBED_NULL)
    {
        return;
    }
    JsonV.get_str_args = (JsonGetStrArgs){.json = claims, .key = JwtV.claim.name, .out = out, .out_cap = out_cap};
    Json.get_str(work);
    JwtV.ok = JsonV.ok;
    protocore_plain_guard()->buf_release(claims, protocore_plain_owner());
}

// RFC 6749 sec 3.3: a scope is a list of strings with a space between them, and case counts. RFC 8693 sec 4.2 gives the
// `scope` claim the same syntax. The match is on a whole string. Thus a prefix of one never passes.
void protocore_jwt_scope_allows(const embed_u8 *work)
{
    (void)work;
    const char *claim = JwtV.scope.claim;
    const char *required = JwtV.scope.required;
    JwtV.ok = EMBED_FALSE;
    if (!claim || !required || !*required)
    {
        return;
    }
    const embed_word rlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = required, .cap = PROTOCORE_JWT_MAX_LEN + 1u);
    const char *p = claim;
    embed_word left = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = claim, .cap = PROTOCORE_JWT_MAX_LEN);
    while (left != 0u)
    {
        const embed_word gap = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p, .cap = left, .other = " ");
        p += gap;
        left -= gap;
        const embed_word token = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = p, .cap = left, .other = " ");
        if (token == rlen && EMBED_CALL(memor.cmp, MemoriaCfg, .src = p, .other = required, .bytes = rlen) == 0)
        {
            JwtV.ok = EMBED_TRUE;
            return;
        }
        p += token;
        left -= token;
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
JwtVars JwtV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_JWT
