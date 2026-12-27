// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dial.h
 * @brief Layer 7 (Application) - the dial by name: resolve a host name, then open a TCP client to the address.
 *
 * The transport opens a connection to an address, and never to a name (client.h). This module is the step above it.
 * Each call of Dial.open asks the resolver once. The resolver answers a dotted quad at once, and a name after its
 * query (RFC 1034 sec 5).
 *
 * While the query is out, the call reports ::PROTOCORE_DNS_BUSY and opens nothing. Thus a caller calls it again on a
 * later pass, with the same name. When the name resolves, the same call opens the TCP client to the address, and
 * reports the connection entry.
 *
 * The resolver ends the query after PROTOCORE_DNS_TRIES questions with no answer. The timeout_ms of a dial bounds the
 * connect after it.
 *
 * The module holds no state. Its entry takes the borrow of the TCP client, because the open claims a connection entry
 * there.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DIAL_H
#define PROTOCORE_DIAL_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TCP_CLIENT

#include "network_drivers/application/dns/dns_resolver/dns_resolver.h" // protocore_dns_state: what a step reports

EMBED_BEGIN_DECLS

/** @brief What a dial names: the host, the port, and the time for the connect. */
typedef struct
{
    const char *host;     ///< the name it dials, or a dotted quad. Each call reads it, until the name resolves
    embed_u16 port;       ///< the port it dials
    embed_u32 timeout_ms; ///< the time for the connect, after the name resolves
    embed_bool secure;    ///< asks for TLS, and @c host is the name that the peer must prove. The text of @c host
                          ///< must then live until the connection is up. Each call sets this member back to false
} DialArgs;

/**
 * @brief The dial by name.
 *
 * A caller sets the members that a call takes, invokes it through ::Dial, and reads the outcome off the same handle.
 *
 * @var DialVars::dial
 *                       what a dial names
 * @var DialVars::state
 *                       ::PROTOCORE_DNS_BUSY: call again. ::PROTOCORE_DNS_FAILED: the name did not resolve.
 *                       ::PROTOCORE_DNS_READY: the open ran, and i32 tells its outcome
 * @var DialVars::ipv4
 *                       when READY: the IPv4 address that the name resolved to, in host order
 * @var DialVars::i32
 *                       the connection entry that the open took, as TcpClientV.i32 reports it. Below zero, the dial
 *                       opened nothing
 * @var DialNs::open
 *                       ask the resolver once. When the name resolves, open the TCP client to the address
 */
typedef struct
{
    DialArgs dial;
    protocore_dns_state state;
    embed_u32 ipv4;
    embed_i32 i32;
} DialVars;

/** @brief The operands and the outcome. */
extern DialVars DialV;

/** @brief The entries. */
typedef struct
{
    void (*const open)(embed_u8 *work);
} DialNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs is an
// operand in DialV.
void protocore_dial_open(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Dial.open(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const DialNs Dial __attribute__((unused)) = {
    .open = protocore_dial_open,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TCP_CLIENT

#endif // PROTOCORE_DIAL_H
