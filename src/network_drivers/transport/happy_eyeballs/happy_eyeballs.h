// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file happy_eyeballs.h
 * @brief Dual-stack destination selection + Happy Eyeballs fallback (PROTOCORE_ENABLE_HAPPY_EYEBALLS).
 *
 * On a dual-stack device (PROTOCORE_ENABLE_IPV6), an outbound connection often has both IPv6 and IPv4
 * candidate addresses for the same host. RFC 8305 (Happy Eyeballs v2) gives the steps. Sort them by
 * RFC 6724 preference. Interleave the families, and do not try every IPv6 before any IPv4. Then start
 * connection attempts a short "Connection Attempt Delay" apart, and take the first that connects.
 * That gives fast IPv6 when it works, and a quick fallback to IPv4 when it does not.
 *
 * This is the pure decision layer on top of `protocore_ip`: a preference score, the order + family
 * interleave over a candidate list, and the attempt-delay gate. The app owns the sockets and the
 * DNS. This module owns *which address to try next, and when*. No heap, no stdlib, host-testable.
 */

#ifndef PROTOCORE_HAPPY_EYEBALLS_H
#define PROTOCORE_HAPPY_EYEBALLS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_HAPPY_EYEBALLS

EMBED_BEGIN_DECLS

// PROTOCORE_HAPPY_EYEBALLS_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

#ifndef PROTOCORE_HE_MAX
#define PROTOCORE_HE_MAX 16 ///< candidate list size the interleave step handles (larger lists are only sorted).
#endif

/** @brief RFC 8305 recommended Connection Attempt Delay (ms); the spec floor is 100, default 250. */
#define PROTOCORE_HE_ATTEMPT_DELAY_MS 250

#include "shared/ip/ip.h" // protocore_ip: the type a parameter points at

/** @brief What pref takes: ip. */
typedef struct
{
    const protocore_ip *ip;
} HappyEyeballsPrefArgs;

/** @brief What order takes: list, n. */
typedef struct
{
    protocore_ip *list;
    embed_word n;
} HappyEyeballsOrderArgs;

/** @brief What attempt_due takes: last_start_ms, now_ms, ... */
typedef struct
{
    embed_u32 last_start_ms;
    embed_u32 now_ms;
    embed_u32 attempt_delay_ms;
} HappyEyeballsAttemptDueArgs;

/**
 * @brief Dual-stack destination selection + Happy Eyeballs fallback (PROTOCORE_ENABLE_HAPPY_EYEBALLS).
 *
 * A caller sets the members that a call takes, and calls it through ::HappyEyeballs with the bytes
 * that it runs out of. The caller then reads the outcome off the same handle.
 *
 * @code{.c}
 *   HappyEyeballs.pref_args.ip = ...;
 *   HappyEyeballs.pref(work);
 *   // Result: HappyEyeballs.n
 * @endcode
 *
 * @var HappyEyeballsVars::pref_args
 *                                    what pref takes: ip
 * @var HappyEyeballsVars::order_args
 *                                     what order takes: list, n
 * @var HappyEyeballsVars::attempt_due_args
 *                                           what attempt_due takes: last_start_ms, now_ms,
 * @var HappyEyeballsVars::ok
 *                             true when now_ms - last_start_ms >= attempt_delay_ms (wrap-safe)
 * @var HappyEyeballsVars::n
 *                            the count a call reports
 * @var HappyEyeballsNs::pref
 *                             RFC 6724-style preference score for a destination address (higher ...
 * @var HappyEyeballsNs::order
 *                              order a candidate list for Happy Eyeballs: stable-sort by ...
 * @var HappyEyeballsNs::attempt_due
 *                                    connection Attempt Delay gate (RFC 8305 sec 5): may the next ...
 *
 * @c work is PROTOCORE_HAPPY_EYEBALLS_BORROW bytes that the CALLER took, at an address it knows. No call keeps it
 * after it returns. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never
 * names it.
 */
typedef struct
{
    HappyEyeballsPrefArgs pref_args;
    HappyEyeballsOrderArgs order_args;
    HappyEyeballsAttemptDueArgs attempt_due_args;
    embed_bool ok;
    int n;
} HappyEyeballsVars;

/** @brief The operands and the outcome. */
extern HappyEyeballsVars HappyEyeballsV;

/** @brief The entries. */
typedef struct
{
    void (*const pref)(embed_u8 *work);
    void (*const order)(embed_u8 *work);
    void (*const attempt_due)(const embed_u8 *work);
} HappyEyeballsNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HappyEyeballsV, or a region of the borrow at a fixed offset.
void protocore_happy_eyeballs_pref(embed_u8 *work);
void protocore_happy_eyeballs_order(embed_u8 *work);
void protocore_happy_eyeballs_attempt_due(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `HappyEyeballs.pref(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const HappyEyeballsNs HappyEyeballs __attribute__((unused)) = {
    .pref = protocore_happy_eyeballs_pref,
    .order = protocore_happy_eyeballs_order,
    .attempt_due = protocore_happy_eyeballs_attempt_due,
};

/**
 * @brief The PROTOCORE_HAPPY_EYEBALLS_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_happy_eyeballs_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HAPPY_EYEBALLS

#endif // PROTOCORE_HAPPY_EYEBALLS_H
