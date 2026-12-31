// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file auth_lockout.h
 * @brief Per-source-address authentication lockout (PROTOCORE_ENABLE_AUTH_LOCKOUT).
 *
 * A small fixed table of buckets, one per recently-seen source address: consecutive failures
 * escalate a lockout, a success clears it, and the least recently used bucket is evicted when the
 * table is full. The window arithmetic is unsigned throughout. Thus a millisecond-counter rollover
 * cannot unlock an address early or lock one out forever.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_AUTH_LOCKOUT_H
#define PROTOCORE_AUTH_LOCKOUT_H

#include "protocore_config.h" // the entry point: protocore_ip, and the widths

#if PROTOCORE_ENABLE_AUTH_LOCKOUT

EMBED_BEGIN_DECLS

// PROTOCORE_AUTH_LOCKOUT_BORROW - the bytes the table lives in - is stated in protocore_config.h,
// which sums it into the secure arena. A caller takes them once for the life of the program and
// passes the pointer to every call. How they are carved is this module's and is never named here.

/** @brief The source address a call is about; see shared/ip/ip.h. */
struct protocore_ip;

/** @brief The address a call is about, and the clock it is asked at. */
typedef struct
{
    const struct protocore_ip *ip; ///< the source address; unspecified addresses are untrackable
    embed_u32 now_ms;              ///< the caller's monotonic clock. Thus this module keeps none
} AuthLockoutArgs;

/**
 * @brief Per-source-address authentication lockout.
 *
 * A caller sets the members a call takes, invokes it through ::AuthLockout with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   AuthLockout.args.ip = &peer;
 *   AuthLockout.args.now_ms = Clock.ms;
 *   AuthLockout.remaining(work);
 *   // AuthLockout.ms is 0 when the address may try again
 * @endcode
 *
 * @var AuthLockoutVars::args
 *                                  the address a call is about, and the clock it is asked at
 * @var AuthLockoutVars::ok
 *                                  a call's true/false outcome
 * @var AuthLockoutVars::ms
 *                                  milliseconds until the lockout expires; 0 when not locked out
 * @var AuthLockoutNs::remaining
 *                                read the remaining lockout for the address
 * @var AuthLockoutNs::fail
 *                                record a failed authentication; may start or escalate a lockout
 * @var AuthLockoutNs::succeed
 *                                clear the address's failure and lockout state
 * @var AuthLockoutNs::reset
 *                                empty the whole table
 *
 * @c work is PROTOCORE_AUTH_LOCKOUT_BORROW secure bytes the CALLER took, at an address it knows. It
 * is not held past the call. Thus nothing here aliases it. The table is in
 * those bytes and not in this module. Thus a caller takes them once for the life of the program
 * and every call runs out of the same span. The caller releases it, and the pool wipes on release;
 * this module neither takes it, holds it, nor releases it.
 *
 * No storage member and no context: a caller sets operands and reads @ref AuthLockoutVars::ok, and
 * that is all the surface there is.
 */
typedef struct
{
    AuthLockoutArgs args;
    embed_bool ok;
    embed_u32 ms; // NOSONAR(c:S1117): C keeps the names of members apart from the globals
} AuthLockoutVars;

/** @brief The operands and the outcome. */
extern AuthLockoutVars AuthLockoutV;

/** @brief The entries. */
typedef struct
{
    void (*const remaining)(embed_u8 *work);
    void (*const fail)(embed_u8 *work);
    void (*const succeed)(embed_u8 *work);
    void (*const reset)(embed_u8 *work);
} AuthLockoutNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in AuthLockoutV, or a region of the borrow at a fixed offset.
void protocore_auth_lockout_remaining(embed_u8 *work);
void protocore_auth_lockout_fail(embed_u8 *work);
void protocore_auth_lockout_succeed(embed_u8 *work);
void protocore_auth_lockout_reset(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `AuthLockout.remaining(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const AuthLockoutNs AuthLockout EMBED_UNUSED = {
    .remaining = protocore_auth_lockout_remaining,
    .fail = protocore_auth_lockout_fail,
    .succeed = protocore_auth_lockout_succeed,
    .reset = protocore_auth_lockout_reset,
};

/**
 * @brief The PROTOCORE_AUTH_LOCKOUT_BORROW bytes the program's table lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the secure pool, which no mark and no release walks, so the table lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_auth_lockout_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_AUTH_LOCKOUT

#endif // PROTOCORE_AUTH_LOCKOUT_H
