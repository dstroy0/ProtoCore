// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file oidc.h
 * @brief OpenID Connect ID Token validation, RS256 (PROTOCORE_ENABLE_OIDC).
 *
 * This is the client side of OpenID Connect Core 1.0 sec 3.1.3.7, "ID Token Validation". The OpenID Foundation
 * publishes that document. The token is a JWS in the Compact Serialization (RFC 7515 sec 7.1) with the `alg` RS256.
 * RFC 7518 sec 3.3 defines RS256 as RSASSA-PKCS1-v1_5 with SHA-256, over the JWS Signing Input (RFC 7515 sec 2).
 *
 * A verify takes an ID Token and the JWK Set of the provider (RFC 7517 sec 5). Its steps have this order:
 *
 *   1. Split the Compact Serialization, and require the `alg` RS256 (RFC 7515 sec 4.1.1).
 *   2. Select the key with the `kid` of the JOSE Header (RFC 7515 sec 4.1.4), or the first RSA key with no `kid`.
 *   3. Check the signature with protocore_rsa_verify() (OIDC Core sec 3.1.3.7 step 6, RFC 7515 sec 5.2).
 *   4. Compare `iss` (step 2) and `aud`, a string or an array (step 3).
 *   5. Compare `exp` (step 9) and `nbf` with the clock of the caller.
 *   6. Report `sub`, `email` and the times in ::protocore_oidc_claims.
 *
 * The decode buffers come from the arena of the dispatch, and there is no heap. The module makes no request. The
 * caller gets the JWK Set from the `jwks_uri` of the provider (OpenID Connect Discovery 1.0 sec 3) over HTTPS. Thus
 * the application owns the change of keys and the trust in TLS.
 *
 * The module verifies RS256 only. The JWT module (services/security/jwt) has the `alg` with a MAC (OIDC Core sec
 * 3.1.3.7 step 8). No module here has ES256.
 *
 * The module exports one symbol, @ref Oidc. Everything in oidc.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_OIDC_H
#define PROTOCORE_OIDC_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_OIDC

EMBED_BEGIN_DECLS

/** @brief RSA modulus and signature size in bytes; RFC 7518 sec 3.3 requires at least 2048 bits. */
#define PROTOCORE_OIDC_RSA_BYTES 256

/** @brief Decode cap for the JOSE Header (RFC 7515 sec 4); it carries only `alg`, `typ` and `kid`. */
#define PROTOCORE_OIDC_HDR_LEN 512

/** @brief Decode cap for the `iss` Claim (RFC 7519 sec 4.1.1), compared against the Issuer Identifier. */
#define PROTOCORE_OIDC_ISS_LEN 256

/**
 * @brief Scratch this module borrows at once: JOSE Header + signature + JWS Payload + `iss`.
 *
 * All four are live together across one verify. Thus the term is their sum.
 */
#define PROTOCORE_OIDC_DECODE_LEN                                                                                      \
    (PROTOCORE_OIDC_HDR_LEN + PROTOCORE_OIDC_RSA_BYTES + PROTOCORE_OIDC_MAX_LEN + PROTOCORE_OIDC_ISS_LEN)

/** @brief Validation result codes (0 = the ID Token passes every step of OIDC Core sec 3.1.3.7). */
EMBED_ENUM_BYTE(
    protocore_oidc_result,
    PROTOCORE_OIDC_OK = 0,             ///< Signature and Claims all pass.
    PROTOCORE_OIDC_ERR_FORMAT = -1,    ///< Not a 3-part Compact Serialization / bad base64url / oversized / `crit`.
    PROTOCORE_OIDC_ERR_ALG = -2,       ///< JOSE Header `alg` is not RS256 (RFC 7515 sec 4.1.1).
    PROTOCORE_OIDC_ERR_KEY = -3,       ///< No usable RSA JWK (`kid` not found / malformed `n` or `e`).
    PROTOCORE_OIDC_ERR_SIGNATURE = -4, ///< The RSASSA-PKCS1-v1_5 check failed (RFC 7518 sec 3.3).
    PROTOCORE_OIDC_ERR_ISS = -5,       ///< `iss` is not the Issuer Identifier (sec 3.1.3.7 step 2).
    PROTOCORE_OIDC_ERR_AUD = -6,       ///< `aud` does not contain the client_id (sec 3.1.3.7 step 3).
    PROTOCORE_OIDC_ERR_EXPIRED = -7,   ///< `exp` is absent or not after now (sec 3.1.3.7 step 9).
    PROTOCORE_OIDC_ERR_NOT_YET = -8,   ///< `nbf` is in the future or no number (RFC 7519 sec 4.1.5).
);

/** @brief An RSA public key from one JWK (RFC 7518 sec 6.3.1). */
typedef struct
{
    embed_u8 n[PROTOCORE_OIDC_RSA_BYTES]; ///< `n` (Modulus), big-endian, right-aligned (RFC 7518 sec 6.3.1.1).
    embed_u8 e[4];                        ///< `e` (Exponent), big-endian, right-aligned (RFC 7518 sec 6.3.1.2).
    embed_bool loaded;                    ///< True when `n` and `e` have a key.
} protocore_oidc_key;

/** @brief The Claims a validated ID Token carries (OIDC Core sec 2). */
typedef struct
{
    char sub[PROTOCORE_OIDC_SUB_LEN];     ///< `sub` (Subject) Claim, RFC 7519 sec 4.1.2.
    char email[PROTOCORE_OIDC_EMAIL_LEN]; ///< `email` Standard Claim (OIDC Core sec 5.1); empty when absent.
    embed_i64 iat;                        ///< `iat` (Issued At), RFC 7519 sec 4.1.6; 0 when absent. 64-bit: past 2038.
    embed_i64 exp;                        ///< `exp` (Expiration Time), RFC 7519 sec 4.1.4. 64-bit.
} protocore_oidc_claims;

/** @brief RFC 7517 sec 5: the JWK Set a find scans, and the RSA public key it yields. */
typedef struct
{
    const char *jwks; ///< the JWK Set document, `{"keys":[ ... ]}` (RFC 7517 sec 5.1)
    const char *kid;  ///< the `kid` a find selects on (RFC 7517 sec 4.5); EMBED_NULL or "" takes the first RSA JWK,
                      ///< and a full verify sets it from the token's JOSE Header
    // C keeps the names of members apart from the globals
    protocore_oidc_key rsa; // NOSONAR(c:S1117)
                            ///< the key: written by a find, read by a verify (RFC 7518 sec 6.3.1)
} OidcKeyArgs;

/** @brief OIDC Core sec 3.1.3.7: the values that the Claims of the ID Token must match. */
typedef struct
{
    const char *iss; ///< the Issuer Identifier `iss` must equal (step 2, RFC 7519 sec 4.1.1); EMBED_NULL or "" skips it
    const char *aud; ///< the client_id `aud` must contain (step 3, RFC 7519 sec 4.1.3); EMBED_NULL or "" skips it
    embed_u32 now_unix; ///< the current time for `exp` and `nbf` (step 9, RFC 7519 sec 4.1.4 / 4.1.5)
} OidcExpectArgs;

/**
 * @brief The verifier: one ID Token, one JWK Set, one verdict.
 *
 * A caller sets the members a call takes, invokes it through ::Oidc, and reads the outcome off
 * the same handle. The validation steps are OIDC Core sec 3.1.3.7's.
 *
 * @var OidcVars::token
 *                           the ID Token as a JWS Compact Serialization (RFC 7515 sec 7.1)
 * @var OidcVars::token_len
 *                           how many characters of it there are
 * @var OidcVars::key
 *                           the JWK Set a find scans and the RSA public key it yields
 * @var OidcVars::expect
 *                           the Issuer Identifier, the client_id and the clock a validation uses
 * @var OidcVars::ok
 *                           a find's or a header read's true/false outcome
 * @var OidcVars::result
 *                           a validation's ::protocore_oidc_result
 * @var OidcVars::text
 *                           the `kid` a header read reports, empty when the JOSE Header carries none
 * @var OidcVars::claims
 *                           the Claims a validated ID Token carries, cleared before every validation
 * @var OidcNs::token_kid
 *                               read `kid` out of the JOSE Header (RFC 7515 sec 4.1.4)
 * @var OidcNs::jwks_find
 *                               take the RSA JWK the `kid` names out of the JWK Set (RFC 7517 sec 5.1)
 * @var OidcNs::verify_with_key
 *                               validate the ID Token against the key already in @c key.rsa
 * @var OidcNs::verify
 *                               the two above in order: resolve the key by the token's `kid`, then validate
 */
typedef struct
{
    const char *token;     ///< the ID Token every call but a find names
    embed_word token_len;  ///< how many characters of it there are
    OidcKeyArgs key;       ///< the JWK Set and the key it yields (RFC 7517 sec 5)
    OidcExpectArgs expect; ///< what the Claims must match (OIDC Core sec 3.1.3.7)
    embed_bool ok;
    protocore_oidc_result result;
    char text[PROTOCORE_OIDC_KID_LEN];
    protocore_oidc_claims claims;
} OidcVars;

/** @brief The operands and the outcome. */
extern OidcVars OidcV;

/** @brief The entries. */
typedef struct
{
    void (*const token_kid)(const embed_u8 *work);
    void (*const jwks_find)(const embed_u8 *work);
    void (*const verify_with_key)(const embed_u8 *work);
    void (*const verify)(const embed_u8 *work);
} OidcNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in OidcV, or a region of the borrow at a fixed offset.
void protocore_oidc_token_kid(const embed_u8 *work);
void protocore_oidc_jwks_find(const embed_u8 *work);
void protocore_oidc_verify_with_key(const embed_u8 *work);
void protocore_oidc_verify(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Oidc.token_kid(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const OidcNs Oidc EMBED_UNUSED = {
    .token_kid = protocore_oidc_token_kid,
    .jwks_find = protocore_oidc_jwks_find,
    .verify_with_key = protocore_oidc_verify_with_key,
    .verify = protocore_oidc_verify,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OIDC

#endif // PROTOCORE_OIDC_H
