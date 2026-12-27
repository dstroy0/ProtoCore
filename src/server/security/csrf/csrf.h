// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file csrf.h
 * @brief Stateless HMAC-signed CSRF token (PROTOCORE_ENABLE_CSRF).
 *
 * A token is `<nonce_hex>.<sig_hex>` where sig is the first CSRF_SIG_BYTES of
 * HMAC-SHA256(secret, nonce). The secret is seeded once from the platform's randomness. The nonce is
 * a per-issue counter and need not be secret, because the security is the HMAC. A verify recomputes
 * the HMAC over the embedded nonce and compares the signature in constant time. Thus no server-side
 * session state is kept.
 *
 * The token is sized to fit a single MAX_VAL_LEN header value and a `csrf=` cookie. Nothing here
 * touches a platform. Thus it runs on the host with PROTOCORE_ENABLE_CSRF set and a fixed secret.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_CSRF_H
#define PROTOCORE_CSRF_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_CSRF

EMBED_BEGIN_DECLS

/** @brief Nonce length in bytes (hex-encoded in the token). */
#define CSRF_NONCE_BYTES 6
/** @brief Signature length in bytes (truncated HMAC, hex-encoded in the token). */
#define CSRF_SIG_BYTES 14
/** @brief Buffer size for a token string: 2*nonce + '.' + 2*sig + NUL = 42, rounded up. */
#define CSRF_TOKEN_BUF 48

// PROTOCORE_CSRF_BORROW - the bytes the issuer runs out of - is stated in protocore_config.h, which
// sums it into the secure arena. The secret lives in those bytes. Thus a caller takes them once for
// the life of the program and every call runs out of the same span. How they are carved is this
// module's and is never named here.

/** @brief The secret an issuer signs with. */
typedef struct
{
    const embed_u8 *secret; ///< key bytes; EMBED_NULL clears the secret
    embed_word len;         ///< how many; past 32 the key is truncated
} CsrfSecretArgs;

/** @brief Where a fresh token lands. */
typedef struct
{
    char *out;      ///< destination, at least CSRF_TOKEN_BUF
    embed_word cap; ///< its size
} CsrfIssueArgs;

/** @brief The token a verify checks. */
typedef struct
{
    const char *token; ///< the `<nonce_hex>.<sig_hex>` string
} CsrfVerifyArgs;

/**
 * @brief Stateless HMAC-signed CSRF tokens.
 *
 * A caller sets the members a call takes, invokes it through ::Csrf with the bytes it runs out of,
 * and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Csrf.secret_args.secret = seed;
 *   Csrf.secret_args.len = EMBED_SIZEOF(seed);
 *   Csrf.set_secret(work);
 *   Csrf.issue_args.out = buf;
 *   Csrf.issue_args.cap = EMBED_SIZEOF(buf);
 *   Csrf.issue(work);
 *   // Csrf.n is the token length, 0 when no secret is set or the buffer is short
 * @endcode
 *
 * @var CsrfVars::secret_args
 *                             the secret an issuer signs with
 * @var CsrfVars::issue_args
 *                             where a fresh token lands
 * @var CsrfVars::verify_args
 *                             the token a verify checks
 * @var CsrfVars::ok
 *                             a call's true/false outcome
 * @var CsrfVars::n
 *                             the issued token's length in characters
 * @var CsrfVars::valid
 *                             whether the last @ref CsrfNs::verify accepted the token
 * @var CsrfNs::set_secret
 *                           seed the HMAC secret; call once with platform randomness
 * @var CsrfNs::issue
 *                           write a fresh signed token out
 * @var CsrfNs::verify
 *                           recompute the HMAC over the embedded nonce and compare in constant time
 * @var CsrfNs::reset
 *                           clear the secret and the nonce counter
 *
 * @c work is PROTOCORE_CSRF_BORROW secure bytes the CALLER took, at an address it knows. It is not held past the call,
 * so nothing here aliases it. The secret is in those bytes and not in this module. Thus a caller takes them once for
 * the life of the program and every call runs out of the same span. The caller releases it, and the pool wipes on
 * release; this module neither takes it, holds it, nor releases it.
 *
 * No storage member and no context: a caller sets operands and reads @ref CsrfVars::ok, and that is
 * all the surface there is.
 */
typedef struct
{
    CsrfSecretArgs secret_args;
    CsrfIssueArgs issue_args;
    CsrfVerifyArgs verify_args;
    embed_bool ok;
    embed_word n;
    embed_bool valid;
} CsrfVars;

/** @brief The operands and the outcome. */
extern CsrfVars CsrfV;

/** @brief The entries. */
typedef struct
{
    void (*const set_secret)(embed_u8 *work);
    void (*const issue)(embed_u8 *work);
    void (*const verify)(embed_u8 *work);
    void (*const reset)(embed_u8 *work);
} CsrfNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in CsrfV, or a region of the borrow at a fixed offset.
void protocore_csrf_set_secret(embed_u8 *work);
void protocore_csrf_issue(embed_u8 *work);
void protocore_csrf_verify(embed_u8 *work);
void protocore_csrf_reset(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Csrf.set_secret(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const CsrfNs Csrf __attribute__((unused)) = {
    .set_secret = protocore_csrf_set_secret,
    .issue = protocore_csrf_issue,
    .verify = protocore_csrf_verify,
    .reset = protocore_csrf_reset,
};

/**
 * @brief The PROTOCORE_CSRF_BORROW bytes the program's issuer runs out of.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the secure pool, which no mark and no release walks, so the secret and the nonce counter
 * last the life of the program.
 *
 * @return the span.
 */
embed_u8 *protocore_csrf_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CSRF

#endif // PROTOCORE_CSRF_H
