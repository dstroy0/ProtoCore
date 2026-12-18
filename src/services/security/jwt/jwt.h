// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file jwt.h
 * @brief JSON Web Token verification, HS256: RFC 7519 claims carried in an RFC 7515 JWS.
 *
 * A token arrives in the JWS Compact Serialization (RFC 7515 sec 7.1),
 * `BASE64URL(UTF8(JWS Protected Header)) || '.' || BASE64URL(JWS Payload) || '.' ||
 * BASE64URL(JWS Signature)`, normally inside `Authorization: Bearer <token>` (RFC 6750 sec 2.1).
 * The verifier recomputes the MAC over the JWS Signing Input (RFC 7515 sec 2), compares it against
 * the signature segment in constant time (RFC 7518 sec 3.2), and reads claims out of the payload
 * (RFC 7519 sec 4).
 *
 * Only HS256 is served: that `alg` value is HMAC using SHA-256 (RFC 7518 sec 3.1), and the JOSE
 * header's `alg` is required to name it before any MAC is computed (RFC 7515 sec 4.1.1, RFC 8725
 * sec 3.1), which rejects `none` and every other algorithm substitution. RS256 ID tokens belong to
 * the OIDC module. Every segment decodes with the URL and filename safe alphabet, padding skipped
 * (RFC 4648 sec 5).
 *
 * The base calls judge the signature alone. The `_at` calls also judge `exp` (RFC 7519 sec 4.1.4)
 * and `nbf` (sec 4.1.5) against a caller-supplied NumericDate (sec 2) with a skew leeway; `iat`
 * (sec 4.1.6) is read like any other integer claim. Nothing here allocates: every buffer is a local
 * of the call that fills it, and the whole path runs on a host build.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_JWT_H
#define PROTOCORE_JWT_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

#if PROTOCORE_ENABLE_JWT

EMBED_BEGIN_DECLS

/** @brief RFC 7515 sec 7.1: the compact serialization a call reads, bare or inside Bearer credentials. */
typedef struct
{
    const char *jws;         ///< BASE64URL(header) '.' BASE64URL(payload) '.' BASE64URL(signature)
    size_t jws_len;          ///< readable characters of @c jws, at most PROTOCORE_JWT_MAX_LEN
    const char *credentials; ///< an Authorization field value: "Bearer" 1*SP b64token (RFC 6750 sec 2.1)
} JwtTokenArgs;

/** @brief RFC 7518 sec 3.2: the shared key the HMAC-SHA-256 runs under, 256 bits or larger. */
typedef struct
{
    const uint8_t *secret; ///< the key octets
    size_t secret_len;     ///< how many of them there are
} JwtKeyArgs;

/** @brief RFC 7519 sec 4.1.4 / 4.1.5: the clock `exp` and `nbf` are judged against. */
typedef struct
{
    long now;      ///< NumericDate now (RFC 7519 sec 2); 0 or less states there is no wall clock
    long leeway_s; ///< seconds of clock skew both claims are given
} JwtTimeArgs;

/** @brief RFC 7519 sec 4: the claim a read names, and where a string claim lands. */
typedef struct
{
    const char *name; ///< the claim's member name inside the JWS Payload, unquoted
    char *out;        ///< where a string claim is written, NUL-terminated
    size_t out_cap;   ///< how many bytes @c out holds
} JwtClaimArgs;

/** @brief RFC 8693 sec 4.2: the `scope` claim's value and the scope a check demands. */
typedef struct
{
    const char *claim;    ///< the claim value: space-delimited, case-sensitive tokens (RFC 6749 sec 3.3)
    const char *required; ///< the one scope token being looked for
} JwtScopeArgs;

/**
 * @brief The HS256 JWT verifier.
 *
 * A caller sets the members a call takes, invokes it through ::Jwt, and reads the outcome off the
 * same handle. No slot member: the verifier owns no table. Thus a call names its own inputs and
 * nothing else. No storage member: nothing survives a call. Thus every buffer is a local of the call
 * that fills it.
 *
 * @var JwtVars::token
 *                      how the token arrives: the compact serialization, or the Bearer credentials
 *                    carrying it
 * @var JwtVars::key
 *                      the HS256 shared key (RFC 7518 sec 3.2)
 * @var JwtVars::time
 *                      the NumericDate an `_at` call judges the time claims against
 * @var JwtVars::claim
 *                      the claim a read names and the buffer a string claim is copied into
 * @var JwtVars::scope
 *                      the `scope` claim value and the scope a check demands
 * @var JwtVars::ok
 *                      a call's true/false outcome
 * @var JwtVars::num
 *                      the integer a claim read returns; a NumericDate for `exp` / `nbf` / `iat`
 *
 * @var JwtNs::verify_mac
 * Validate the JWS Signature over the JWS Signing Input (RFC 7515 sec 5.2). The JOSE header's `alg`
 * must be HS256, the signature segment must be the 43 characters an unpadded base64url 256-bit MAC
 * takes, and the compare is constant time (RFC 7518 sec 3.2). Claims are not read.
 *
 * @var JwtNs::verify_bearer
 * ::JwtNs::verify_mac on the b64token inside @c token.credentials (RFC 6750 sec 2.1). The scheme
 * name is matched without regard to case (RFC 7235 sec 2.1) and @c token.jws is left pointing at
 * the token that was found.
 *
 * @var JwtNs::time_claims_valid
 * True when the token is inside its validity window: not at or after `exp` (RFC 7519 sec 4.1.4) and
 * not before `nbf` (sec 4.1.5), each given @c time.leeway_s of skew. An absent claim is not
 * enforced; a @c time.now of 0 or less states there is no wall clock. Thus neither claim can be judged
 * and the answer is true. The signature is not checked here. Thus pair this with ::JwtNs::verify_mac.
 *
 * @var JwtNs::verify_mac_at
 * ::JwtNs::verify_mac and then ::JwtNs::time_claims_valid.
 *
 * @var JwtNs::verify_bearer_at
 * ::JwtNs::verify_bearer and then ::JwtNs::time_claims_valid.
 *
 * @var JwtNs::claim_int
 * Read the integer claim @c claim.name out of the JWS Payload into @c num. The signature is not
 * checked. Thus a verify call comes first.
 *
 * @var JwtNs::claim_str
 * Copy the string claim @c claim.name into @c claim.out, bounded by @c claim.out_cap. A backslash is
 * dropped and the character after it taken literally, which carries a quoted or backslashed
 * character through a `sub`, `role` or `scope` value. The signature is not checked.
 *
 * @var JwtNs::scope_allows
 * True when @c scope.required is one whole token of the space-delimited @c scope.claim (RFC 6749
 * sec 3.3, the syntax RFC 8693 sec 4.2 gives the claim). A prefix of a token never passes.
 *
 */
typedef struct
{
    JwtTokenArgs token; ///< how the token arrives
    JwtKeyArgs key;     ///< the HS256 shared key
    JwtTimeArgs time;   ///< the clock the time claims are judged against
    JwtClaimArgs claim; ///< the claim a read names
    JwtScopeArgs scope; ///< the scope claim and the scope demanded of it
    embed_bool ok;
    long num;
} JwtVars;

/** @brief The operands and the outcome. */
extern JwtVars JwtV;

/** @brief The entries. */
typedef struct
{
    void (*const verify_mac)(const uint8_t *work);
    void (*const verify_bearer)(const uint8_t *work);
    void (*const time_claims_valid)(const uint8_t *work);
    void (*const verify_mac_at)(const uint8_t *work);
    void (*const verify_bearer_at)(const uint8_t *work);
    void (*const claim_int)(const uint8_t *work);
    void (*const claim_str)(const uint8_t *work);
    void (*const scope_allows)(const uint8_t *work);
} JwtNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in JwtV, or a region of the borrow at a fixed offset.
void protocore_jwt_verify_mac(const uint8_t *work);
void protocore_jwt_verify_bearer(const uint8_t *work);
void protocore_jwt_time_claims_valid(const uint8_t *work);
void protocore_jwt_verify_mac_at(const uint8_t *work);
void protocore_jwt_verify_bearer_at(const uint8_t *work);
void protocore_jwt_claim_int(const uint8_t *work);
void protocore_jwt_claim_str(const uint8_t *work);
void protocore_jwt_scope_allows(const uint8_t *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Jwt.verify_mac(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const JwtNs Jwt __attribute__((unused)) = {
    .verify_mac = protocore_jwt_verify_mac,
    .verify_bearer = protocore_jwt_verify_bearer,
    .time_claims_valid = protocore_jwt_time_claims_valid,
    .verify_mac_at = protocore_jwt_verify_mac_at,
    .verify_bearer_at = protocore_jwt_verify_bearer_at,
    .claim_int = protocore_jwt_claim_int,
    .claim_str = protocore_jwt_claim_str,
    .scope_allows = protocore_jwt_scope_allows,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_JWT

#endif // PROTOCORE_JWT_H
