// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file forward.h
 * @brief Layer 3 (Network) - the interface forwarding plane (PROTOCORE_ENABLE_FORWARD).
 *
 * RFC 1812 sec 5 "INTERNET LAYER - FORWARDING". A frame that arrives on one interface runs the
 * forwarding walk-through (sec 5.2). It leaves on every interface that the rules permit. This plane
 * runs these steps over opaque bytes:
 *   - the access list (sec 5.3.9 "Packet Filtering and Access Lists")
 *   - the next hop (sec 5.2.4.3 "Next Hop Address")
 *   - the controls on forwarding (sec 5.3.11 "Controls on Forwarding")
 *   - the drop under load (sec 5.3.6 "Congestion Control").
 *
 * The interfaces are layer 1's, over PROTOCORE_PHY_MAX_IFACES rows; this plane reads that registry
 * and calls its send. A (src, dst) pair forwards when an ALLOW control matches and no DENY does; a
 * frame never leaves on the interface it arrived on. An exceeded rate cap, or an interface that
 * refuses the bytes, drops the frame for that next hop and counts it. Storage is static:
 * PROTOCORE_FWD_MAX_RULES controls, PROTOCORE_FWD_MAX_ACL access-list entries,
 * PROTOCORE_FWD_MAX_ROUTES policy routes.
 *
 * A policy route matches a frame by the same byte pattern as the access list. The pattern can be any
 * field at a known offset, an EtherType, an IP protocol, a port or an address prefix. The route binds
 * the frame to one egress interface before the (src, dst) fan-out, and the first route that matches
 * wins. The access list runs first. The rate cap, the never-reflect step and the counted drop apply to
 * the selected next hop.
 *
 * The inspection hook (PROTOCORE_FWD_INSPECT) runs an application callback on every frame after the
 * access list and before the route lookup. The callback returns a verdict that passes or drops it.
 *
 * The rate cap reads Clock.millis (server/clock/clock.h), the library's one time source; Clock.set_ms
 * moves the window for every module at once.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_FORWARD_H
#define PROTOCORE_FORWARD_H

#include "network_drivers/physical/physical/physical.h"

#include "protocore_config.h"
// An interface is a physical thing: its id, its kind, and how bytes reach the wire all live at L1.
// This plane picks the interface a frame leaves on and asks L1 to put it there.

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_FORWARD

/**
 * @brief What an access-list entry or a control on forwarding does to a frame.
 *        RFC 1812 sec 5.3.9, sec 5.3.11.
 */
EMBED_ENUM_BYTE(protocore_fwd_action, PROTOCORE_FWD_DENY = 0, PROTOCORE_FWD_ALLOW = 1, );

/** @brief Wildcard source interface: an entry with it matches a frame from any interface. */
#define PROTOCORE_FWD_IF_ANY 0xFF

/** @brief Forwarding counters, monotonic since the last reset. */
typedef struct
{
    embed_u32 frames_in;       ///< frames offered to the forwarding algorithm (RFC 1812 sec 5.2.1)
    embed_u32 forwarded;       ///< next hops that took the frame (RFC 1812 sec 5.2.4.3)
    embed_u32 blocked;         ///< next hops refused by a DENY or by default-deny (RFC 1812 sec 5.3.11)
    embed_u32 rate_dropped;    ///< frames dropped at a rate cap (RFC 1812 sec 5.3.6)
    embed_u32 send_fail;       ///< next hops whose interface refused the bytes
    embed_u32 acl_denied;      ///< frames dropped by the access list (RFC 1812 sec 5.3.9)
    embed_u32 policy_routed;   ///< frames a policy route bound to one next hop
    embed_u32 inspect_dropped; ///< frames dropped by the inspection hook (PROTOCORE_FWD_INSPECT)
} protocore_forward_stats;

#if PROTOCORE_FWD_INSPECT
/** @brief The verdict an inspection hook returns for a frame. */
EMBED_ENUM_BYTE(protocore_fwd_verdict,
                PROTOCORE_FWD_INSPECT_PASS = 0, ///< the frame continues to the route lookup and the fan-out
                PROTOCORE_FWD_INSPECT_DROP = 1, ///< the plane drops the frame, and counts it as inspect_dropped
);

/**
 * @brief Ingress inspection hook: it reads the @p len bytes at @p data from @p src_if, and returns a
 *        ::protocore_fwd_verdict. It runs after the access list and before the route lookup.
 */
typedef protocore_fwd_verdict (*protocore_fwd_inspect_fn)(embed_u8 src_if, const embed_u8 *data, embed_u16 len,
                                                          void *ctx);
#endif

/** @brief One control on forwarding: the destination of a (src, dst) pair. RFC 1812 sec 5.3.11. */
typedef struct
{
    embed_u8 dst_if;             ///< the destination interface the pair names
    protocore_fwd_action action; ///< ALLOW forwards the pair, DENY blocks it
    embed_u16 rate_cap_per_sec;  ///< frames per second the pair takes; 0 is no cap (RFC 1812 sec 5.3.6)
} FwdRuleArgs;

/**
 * @brief The byte pattern an access-list entry or a policy route matches on: @c patlen bytes at
 *        @c offset, compared under @c pattern_mask. RFC 1812 sec 5.3.9.
 */
typedef struct
{
    const embed_u8 *pattern;      ///< the bytes to match, read only during the call that stores them
    const embed_u8 *pattern_mask; ///< the bits of each pattern byte that the match compares
    embed_u16 offset;             ///< byte offset into the frame where the pattern starts
    embed_u8 patlen;              ///< pattern length, up to PROTOCORE_FWD_ACL_PATLEN; 0 matches any content
} FwdMatchArgs;

/** @brief The access list's two verdicts: one entry's, and the one a frame matching none takes. */
typedef struct
{
    protocore_fwd_action action;   ///< what the new entry does to a frame that matches it
    protocore_fwd_action fallback; ///< what a frame matching no entry takes
} FwdAclArgs;

/** @brief The next hop a policy route binds a matched frame to. RFC 1812 sec 5.2.4.3. */
typedef struct
{
    embed_u8 egress_if;         ///< the one interface a matched frame leaves on
    embed_u16 rate_cap_per_sec; ///< frames per second to that next hop; 0 is no cap
} FwdRouteArgs;

/** @brief The received frame the forwarding algorithm runs on. RFC 1812 sec 5.2.1. */
typedef struct
{
    const embed_u8 *data; ///< the frame bytes, valid for the duration of the call
    embed_u16 len;        ///< how many of them there are
} FwdFrameArgs;

#if PROTOCORE_FWD_INSPECT
/** @brief The inspection hook, and the pointer that it gets back. */
typedef struct
{
    protocore_fwd_inspect_fn fn; ///< what runs on every frame; EMBED_NULL leaves the hook off
    void *ctx;                   ///< passed to @c fn unread by this module
} FwdInspectArgs;
#endif

/** @brief The plane's own tables and the calls that reach them, described only in forward.c. */

/**
 * @brief The interface forwarding plane. RFC 1812 sec 5.2 "FORWARDING WALK-THROUGH".
 *
 * A caller sets the members a call takes, invokes it through ::Forward, and reads the outcome off
 * the same handle. The tables are internal.
 *
 * @var ForwardVars::src_if
 *                                    the interface a frame arrives on, and the one an entry scopes to;
 *                                  PROTOCORE_FWD_IF_ANY on an entry matches every interface
 * @var ForwardVars::rule
 *                                    the destination of a (src, dst) pair (RFC 1812 sec 5.3.11)
 * @var ForwardVars::match
 *                                    the byte pattern an entry or a route matches on (RFC 1812 sec 5.3.9)
 * @var ForwardVars::acl
 *                                    the access list's entry verdict and its fallback (RFC 1812 sec 5.3.9)
 * @var ForwardVars::route
 *                                    the next hop a policy route binds to (RFC 1812 sec 5.2.4.3)
 * @var ForwardVars::frame
 *                                    the received frame the forwarding algorithm runs on
 * @var ForwardVars::ok
 *                                    a call's true/false outcome
 * @var ForwardVars::n
 *                                    next hops a frame reached
 * @var ForwardVars::stats
 *                                    the counters a read reports
 * @var ForwardNs::reset
 *                                  empty every control, entry and route, and zero the counters
 * @var ForwardNs::add_rule
 *                                  add a control on forwarding for one (src, dst) pair
 * @var ForwardNs::acl_set_default
 *                                  set what a frame matching no access-list entry takes
 * @var ForwardNs::acl_add
 *                                  add an access-list entry; the first match decides
 * @var ForwardNs::route_add
 *                                  add a policy route, taken ahead of the (src, dst) fan-out
 * @var ForwardNs::set_inspector
 *                                  install the ingress inspection hook
 * @var ForwardNs::ingress
 *                                  run one received frame through the forwarding walk-through
 * @var ForwardNs::get_stats
 *                                  copy the counters onto the handle
 */
typedef struct
{
    embed_u8 src_if;    ///< the source interface a forwarding call names
    FwdRuleArgs rule;   ///< the (src, dst) pair a control governs
    FwdMatchArgs match; ///< the byte pattern an entry or a route matches on
    FwdAclArgs acl;     ///< the access list's verdicts
    FwdRouteArgs route; ///< the next hop a policy route binds to
    FwdFrameArgs frame; ///< the frame the forwarding algorithm runs on
#if PROTOCORE_FWD_INSPECT
    FwdInspectArgs inspect; ///< the inspection hook, and the pointer that it gets back
#endif
    embed_bool ok;
    embed_u8 n;
    protocore_forward_stats stats;
#if PROTOCORE_FWD_INSPECT
#endif
} ForwardVars;

/** @brief The operands and the outcome. */
extern ForwardVars ForwardV;

/** @brief The entries. */
typedef struct
{
    void (*const reset)(embed_u8 *work);
    void (*const add_rule)(embed_u8 *work);
    void (*const acl_set_default)(embed_u8 *work);
    void (*const acl_add)(embed_u8 *work);
    void (*const route_add)(embed_u8 *work);
    void (*const set_inspector)(embed_u8 *work);
    void (*const ingress)(embed_u8 *work);
    void (*const get_stats)(embed_u8 *work);
} ForwardNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ForwardV, or a region of the borrow at a fixed offset.
void protocore_forward_reset(embed_u8 *work);
void protocore_forward_add_rule(embed_u8 *work);
void protocore_forward_acl_set_default(embed_u8 *work);
void protocore_forward_acl_add(embed_u8 *work);
void protocore_forward_route_add(embed_u8 *work);
#if PROTOCORE_FWD_INSPECT
void protocore_forward_set_inspector(embed_u8 *work);
#endif
void protocore_forward_ingress(embed_u8 *work);
void protocore_forward_get_stats(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Forward.reset(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
//
// The initializer names each member. A feature flag splits the table, and a positional list would move every member
// below that arm.
static const ForwardNs Forward __attribute__((unused)) = {
    .reset = protocore_forward_reset,
    .add_rule = protocore_forward_add_rule,
    .acl_set_default = protocore_forward_acl_set_default,
    .acl_add = protocore_forward_acl_add,
    .route_add = protocore_forward_route_add,
#if PROTOCORE_FWD_INSPECT
    .set_inspector = protocore_forward_set_inspector,
#else
    .set_inspector = EMBED_NULL,
#endif
    .ingress = protocore_forward_ingress,
    .get_stats = protocore_forward_get_stats,
};

/**
 * @brief The PROTOCORE_FORWARD_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_forward_span(void);

#endif // PROTOCORE_ENABLE_FORWARD

EMBED_END_DECLS

#endif // PROTOCORE_FORWARD_H
