// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file auth.h
 * @brief HTTP authentication: Basic (RFC 7617) and stateless Digest (RFC 7616, SHA-256, qop=auth).
 *
 * Digest carries no per-nonce server state. A nonce is `<issue_ms_hex>.<mac_hex>`, where the MAC is SHA-256(secret ||
 * issue_ms) truncated to 128 bits. Thus the server computes the MAC again to authenticate a returned nonce, and reads
 * the issue time out of it to get its age. That makes the scheme safe under the worker model, where workers share
 * nothing. The begin() call sets the key secret once, and it is read-only after that. No worker owns a nonce table that
 * another worker must see.
 *
 * The module exports one symbol, @ref Auth. Everything in auth.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_AUTH_H
#define PROTOCORE_AUTH_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_AUTH

EMBED_BEGIN_DECLS

// This header names these types, and does not define them. The request belongs to the parser and the route belongs to
// the table, and this module only reads them. A declaration here, without an include of their headers, keeps auth.h
// includable from protocore.h. Both of those types come from protocore.h.
struct HttpReq;

/** @brief The id a route carries when it needs no credentials. */
#define PROTOCORE_AUTH_NONE 0xFFu

/**
 * @brief The authentication module.
 *
 * @var AuthNs::add
 * Record one credential set and return the id that names it, or @ref PROTOCORE_AUTH_NONE when the table is full. A
 * route stores that id; it never stores the credential. Thus no route entry carries key material, and the same set can
 * serve several routes.
 *
 * @var AuthNs::check
 * True when the request carries credentials matching the set @c id names. Which scheme applies is
 * the set's own property. Thus the caller does not choose between Basic and Digest.
 *
 * For Basic, the call splits the decoded credential on its first colon. It compares BOTH halves in constant time at
 * their stated lengths, and never as strings. An embedded NUL must not truncate a submitted password into a shorter one
 * that happens to match.
 *
 * For Digest, @c stale is true for good credentials on an expired nonce from this server. Expired means that the issue
 * time is outside the nonce lifetime. That result is a reissue, and not a refusal. Thus the caller challenges again
 * with `stale=true`, and the client retries and does not ask the user again (RFC 7616 3.3). The call does not change @c
 * stale on a credential mismatch or a forged nonce, where the only correct answer is no.
 *
 * @var AuthNs::challenge
 * Write the 401 and its `WWW-Authenticate` header for the set @c id names, Basic or Digest as that
 * set says. @c stale marks the transparent-retry case above.
 *
 * @var AuthNs::rekey
 * Seed the Digest key secret from the CSPRNG again. Runs once per begin(). Every nonce that the server mints after that
 * uses it as its key, and it never leaves this module.
 *
 * @var AuthNs::mint_nonce
 * Mint a fresh nonce into @c out, which needs a capacity of at least 48.
 *
 * @var AuthNs::verify_nonce
 * True when @c nonce carries a MAC that this server can produce. The call sets @c expired when the MAC is authentic,
 * but the issue time is outside the nonce lifetime. Authentic and fresh are separate answers. Only the pair of them
 * makes the credential that came with the nonce trustworthy.
 *
 * @var AuthNs::reset
 * Empty the credential table. An id names a row by index and a route holds that id. Thus the table empties with the
 * routes that give its indexes: protocore_server_reset() calls both. A table that kept its rows across a reset would
 * reach @ref PROTOCORE_AUTH_NONE after MAX_ROUTES registrations. It would then hand every later route an id that guards
 * nothing.
 *
 * The key secret is the module's own storage, and not a member. Only @ref AuthNs::rekey writes it, and nothing outside
 * auth.c reads it. Thus a handle to it widens the surface, and gives no caller anything of use.
 */
/** @brief RFC 7616 sec 3.3 / RFC 7617: one credential row, with its `realm` and its secret. */
typedef struct
{
    const char *realm; ///< the `realm` of the row
    const char *user;  ///< its username
    const char *pass;  ///< its password
    embed_bool digest; ///< the row is Digest and not Basic
} AuthCredArgs;

/** @brief RFC 7616 sec 3.3: the nonce a challenge carries, and where a mint writes one. */
typedef struct
{
    embed_bool stale;  ///< in: the challenge marks a transparent retry; out: the check found one
    const char *nonce; ///< the nonce a verify judges
    char *out;         ///< where a mint writes
    embed_word cap;    ///< how much room it has; at least 48
} AuthNonceArgs;

/**
 * A caller sets the members a call takes, invokes it through ::Auth, and reads the outcome off the
 * same handle.
 *
 * @var AuthVars::slot
 *                         the connection a challenge or a check acts on
 * @var AuthVars::req
 *                         the parsed request a check reads its credential from
 * @var AuthVars::id
 *                         the credential set a call names
 * @var AuthVars::cred
 *                           one credential row: `realm`, user, pass, and whether it is Digest
 * @var AuthVars::nonce_args
 *                           the nonce a mint writes and a verify judges, and the stale flag
 * @var AuthVars::ok
 *                         a call's true/false outcome
 * @var AuthVars::expired
 *                         the MAC is authentic but the issue time falls outside the nonce lifetime
 * @var AuthVars::u8
 *                         the id an add reports, or ::PROTOCORE_AUTH_NONE when the table is full
 */
typedef struct
{
    embed_u8 slot;            ///< the connection a challenge or a check acts on
    struct HttpReq *req;      ///< the parsed request a check reads its credential from
    embed_u8 id;              ///< the credential set a call names
    AuthCredArgs cred;        ///< one credential row
    AuthNonceArgs nonce_args; ///< the nonce a mint writes and a verify judges
    embed_bool ok;
    embed_bool expired;
    embed_u8 u8;
} AuthVars;

/** @brief The operands and the outcome. */
extern AuthVars AuthV;

/** @brief The entries. */
typedef struct
{
    void (*const add)(embed_u8 *work);
    void (*const check)(embed_u8 *work);
    void (*const challenge)(embed_u8 *work);
    void (*const rekey)(embed_u8 *work);
    void (*const mint_nonce)(embed_u8 *work);
    void (*const verify_nonce)(embed_u8 *work);
    void (*const reset)(embed_u8 *work);
} AuthNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in AuthV, or a region of the borrow at a fixed offset.
void protocore_auth_add(embed_u8 *work);
void protocore_auth_check(embed_u8 *work);
void protocore_auth_challenge(embed_u8 *work);
void protocore_auth_rekey(embed_u8 *work);
void protocore_auth_mint_nonce(embed_u8 *work);
void protocore_auth_verify_nonce(embed_u8 *work);
void protocore_auth_reset(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Auth.add(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const AuthNs Auth __attribute__((unused)) = {
    .add = protocore_auth_add,
    .check = protocore_auth_check,
    .challenge = protocore_auth_challenge,
    .rekey = protocore_auth_rekey,
    .mint_nonce = protocore_auth_mint_nonce,
    .verify_nonce = protocore_auth_verify_nonce,
    .reset = protocore_auth_reset,
};

/**
 * @brief The bytes every entry here runs out of: the credential table and the SHA-256 behind it.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * One table serves every route and every connection. Thus the bytes belong to this module and not to any one caller.
 * The hash scratch that a Digest nonce needs is a second region of the same span. Taken once from the end of the secure
 * pool, which no mark and no release walks.
 *
 * @return the span.
 */
embed_u8 *protocore_http_auth_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_AUTH

#endif // PROTOCORE_AUTH_H
