// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dial.c
 * @brief Layer 7 (Application) - the dial by name. See dial.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TCP_CLIENT

#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h" // TcpClient.open: the connect to the address

EMBED_BEGIN_DECLS

void protocore_dial_open(embed_u8 *work)
{
    const embed_bool secure = DialV.dial.secure;
    DialV.dial.secure = EMBED_FALSE;
    DialV.i32 = -2;
    if (DialV.dial.host == EMBED_NULL)
    {
        DialV.state = PROTOCORE_DNS_FAILED;
        return;
    }
    ResolverV.query.host = DialV.dial.host;
    Resolver.resolve(protocore_dns_resolver_span());
    DialV.state = ResolverV.state;
    if (DialV.state != PROTOCORE_DNS_READY)
    {
        return; // the query is out, or the name did not resolve. The dial takes no connection entry
    }
    DialV.ipv4 = ResolverV.u32;
    TcpClientV.dial.ipv4 = DialV.ipv4;
    TcpClientV.dial.port = DialV.dial.port;
    TcpClientV.dial.timeout_ms = DialV.dial.timeout_ms;
    TcpClientV.dial.secure_name = secure ? DialV.dial.host : EMBED_NULL;
    TcpClient.open(work);
    DialV.i32 = TcpClientV.i32;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
DialVars DialV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TCP_CLIENT
