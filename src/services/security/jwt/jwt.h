// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file jwt.h
 * @brief JSON Web Token verification, HS256: RFC 7519 claims carried in an RFC 7515 JWS.
 *
 * A token arrives in the JWS Compact Serialization (RFC 7515 sec 7.1). It has three base64url parts with a '.'
 * between them: the JWS Protected Header, the JWS Payload and the JWS Signature. It usually comes in the field
 * `Authorization: Bearer <token>` (RFC 6750 sec 2.1). The verifier computes the MAC over the JWS Signing Input
 * (RFC 7515 sec 2). It compares the MAC with the signature in constant time (RFC 7518 sec 3.2). Other calls read
 * the claims of the payload (RFC 7519 sec 4).
 *
 * The module has HS256 only, the HMAC with SHA-256 (RFC 7518 sec 3.1). The `alg` of the JOSE header must name it
 * before the MAC runs (RFC 7515 sec 4.1.1, RFC 8725 sec 3.1). Thus the verifier refuses `none` and each other
 * algorithm. The OIDC module takes the RS256 ID tokens. Each part decodes with the URL and filename safe alphabet
 * of base64, without padding (RFC 4648 sec 5).
 *
 * The base calls check the signature alone. The `_at` calls also check `exp` (RFC 7519 sec 4.1.4) and `nbf` (sec
 * 4.1.5). They compare them with a NumericDate (sec 2) of the caller, with a leeway for skew. A caller reads `iat`
 * (sec 4.1.6) as an integer claim. Each call takes its buffers from the pools and gives them back before it returns.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_JWT_H
#define PROTOCORE_JWT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_JWT

EMBED_BEGIN_DECLS

/** @brief RFC 7515 sec 7.1: the compact serialization a call reads, bare or inside Bearer credentials. */
typedef struct
{
    const char *jws;         ///< BASE64URL(header) '.' BASE64URL(payload) '.' BASE64URL(signature)
    embed_word jws_len;      ///< readable characters of @c jws, at most PROTOCORE_JWT_MAX_LEN
    const char *credentials; ///< an Authorization field value: "Bearer" 1*SP b64token (RFC 6750 sec 2.1)
} JwtTokenArgs;

/** @brief RFC 7518 sec 3.2: the shared key the HMAC-SHA-256 runs under, 256 bits or larger. */
typedef struct
{
    const embed_u8 *secret; ///< the key octets
    embed_word secret_len;  ///< how many of them there are; 0 refuses each token
} JwtKeyArgs;

/** @brief RFC 7519 sec 4.1.4 / 4.1.5: the clock for `exp` and `nbf`. */
typedef struct
{
    long now;      ///< NumericDate now (RFC 7519 sec 2); 0 or less states there is no wall clock
    long leeway_s; ///< seconds of clock skew that both claims get
} JwtTimeArgs;

/** @brief RFC 7519 sec 4: the claim a read names, and where a string claim lands. */
typedef struct
{
    const char *name;   ///< the claim's member name inside the JWS Payload, unquoted
    char *out;          ///< where a string claim goes, with a NUL at its end
    embed_word out_cap; ///< how many bytes @c out holds
} JwtClaimArgs;

/** @brief RFC 8693 sec 4.2: the `scope` claim's value and the scope a check demands. */
typedef struct
{
    const char *claim;    ///< the claim value: space-delimited, case-sensitive tokens (RFC 6749 sec 3.3)
    const char *required; ///< the one scope token that the check looks for
} JwtScopeArgs;

/**
 * @brief The HS256 JWT verifier.
 *
 * A caller sets the members that a call takes, and starts it through ::Jwt. The outcome is in the same handle. The
 * verifier owns no table and no storage, and nothing stays after a call.
 *
 * @var JwtVars::token
 *                      how the token arrives: the compact serialization, or the Bearer credentials
 *                      that have it
 * @var JwtVars::key
 *                      the HS256 shared key (RFC 7518 sec 3.2)
 * @var JwtVars::time
 *                      the NumericDate that an `_at` call compares the time claims with
 * @var JwtVars::claim
 *                      the claim that a read names, and the buffer for a string claim
 * @var JwtVars::scope
 *                      the `scope` claim value and the scope a check demands
 * @var JwtVars::ok
 *                      a call's true/false outcome
 * @var JwtVars::num
 *                      the integer a claim read returns; a NumericDate for `exp` / `nbf` / `iat`
 *
 * @var JwtNs::verify_mac
 * Validate the JWS Signature over the JWS Signing Input (RFC 7515 sec 5.2). The JOSE header's `alg`
 * must be HS256. The signature must have 43 characters, the base64url text of a 256-bit MAC. The compare
 * takes constant time (RFC 7518 sec 3.2). The call does not read the claims.
 *
 * @var JwtNs::verify_bearer
 * ::JwtNs::verify_mac on the b64token inside @c token.credentials (RFC 6750 sec 2.1). The scheme
 * name has no case (RFC 7235 sec 2.1). The call puts the address of the token into @c token.jws.
 *
 * @var JwtNs::time_claims_valid
 * True for a time before `exp` (RFC 7519 sec 4.1.4) that is not before `nbf` (sec 4.1.5). Both get
 * @c time.leeway_s of skew. An absent claim has no effect. A claim that is there and is no number refuses the token.
 * A payload that is no JSON object does also.
 *
 * A @c time.now of 0 or less tells the call that there is no wall clock. The answer is then true only for a token with
 * no `exp` and no `nbf`. The call does not check the signature. Thus use it with ::JwtNs::verify_mac.
 *
 * @var JwtNs::verify_mac_at
 * ::JwtNs::verify_mac and then ::JwtNs::time_claims_valid.
 *
 * @var JwtNs::verify_bearer_at
 * ::JwtNs::verify_bearer and then ::JwtNs::time_claims_valid.
 *
 * @var JwtNs::claim_int
 * Read the integer claim @c claim.name out of the JWS Payload into @c num. The call does not check the
 * signature. Thus a verify call comes first.
 *
 * @var JwtNs::claim_str
 * Copy the string claim @c claim.name into @c claim.out, bounded by @c claim.out_cap. Each escape of
 * RFC 8259 sec 7 gives its character. A claim is a member of the outer object of the payload, and a
 * member of a nested object is none. The call does not check the signature.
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
    JwtTimeArgs time;   ///< the clock for the time claims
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
    void (*const verify_mac)(const embed_u8 *work);
    void (*const verify_bearer)(const embed_u8 *work);
    void (*const time_claims_valid)(const embed_u8 *work);
    void (*const verify_mac_at)(const embed_u8 *work);
    void (*const verify_bearer_at)(const embed_u8 *work);
    void (*const claim_int)(const embed_u8 *work);
    void (*const claim_str)(const embed_u8 *work);
    void (*const scope_allows)(const embed_u8 *work);
} JwtNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in JwtV, or a region of the borrow at a fixed offset.
void protocore_jwt_verify_mac(const embed_u8 *work);
void protocore_jwt_verify_bearer(const embed_u8 *work);
void protocore_jwt_time_claims_valid(const embed_u8 *work);
void protocore_jwt_verify_mac_at(const embed_u8 *work);
void protocore_jwt_verify_bearer_at(const embed_u8 *work);
void protocore_jwt_claim_int(const embed_u8 *work);
void protocore_jwt_claim_str(const embed_u8 *work);
void protocore_jwt_scope_allows(const embed_u8 *work);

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
