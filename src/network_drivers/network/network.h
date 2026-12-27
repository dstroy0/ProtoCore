// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file network.h
 * @brief Layer 3 (Network) - the internet layer: the modules it carries, and its bring-up call.
 *
 * RFC 1122 sec 3 "INTERNET LAYER PROTOCOLS" sits here: IP (RFC 791) for v4 and RFC 8200 for v6,
 * with address assignment and ICMP beside them. The TCP/IP stack of the platform holds the route
 * table. It does RFC 1122 sec 3.3.1 "Routing Outbound Datagrams" itself, with the Local/Remote
 * Decision (sec 3.3.1.1) and Gateway Selection (sec 3.3.1.2). Thus ::NetworkNs::init runs no routing
 * of its own. The layer names the modules that a caller gets through it.
 *
 * The module exports one symbol, @ref network. Everything in network.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NETWORK_H
#define PROTOCORE_NETWORK_H

#include "shared/ip/ip.h"

#include "protocore_config.h" // first: the feature flags of the includes below
#if PROTOCORE_ENABLE_FORWARD
#include "network_drivers/network/forward/forward.h" // ForwardNs: carried below as network.forward
#endif

EMBED_BEGIN_DECLS

/**
 * @brief The internet layer (RFC 1122 sec 3), and the modules it carries.
 *
 * A caller makes a call through ::network with its borrow. It gets a carried module by its member of
 * ::networkV: `networkV.ip->parse(work)`.
 *
 * @var networkVars::ip
 *                           an internet address as a value: parse, format, classify, compare
 *                           (RFC 791 sec 1.4 addresses, RFC 8200 for v6)
 * @var NetworkNs::init
 *                           bring the layer up. It runs no work: the platform stack holds the route
 *                           table and selects the path (RFC 791 sec 1.4 "Operation")
 *
 * The layer names each carried module by pointer. It declares a module behind a feature flag under
 * that flag. Thus the layer names only what the image contains.
 *
 * No argument members: init reads nothing. No result members: init reports nothing.
 * No storage member: the layer holds nothing of its own, each carried module owns its state.
 */
typedef struct
{
#if PROTOCORE_ENABLE_FORWARD
    /**
     * the forwarding plane: the ingress ACL, the policy routes, the fan-out (RFC 1812 sec 5.2.1
     * "Forwarding Algorithm")
     */
    const ForwardNs *forward;
#endif
    const IpNs *ip; ///< an internet address as a value (RFC 791, RFC 8200)
} networkVars;

/** @brief The operands and the outcome. */
extern networkVars networkV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(const embed_u8 *work);
} NetworkNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in networkV, or a region of the borrow at a fixed offset.
void protocore_network_init(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `network.init(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const NetworkNs network __attribute__((unused)) = {
    .init = protocore_network_init,
};

EMBED_END_DECLS

#endif
