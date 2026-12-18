// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp.c
 * @brief The two sides of UDP, joined. See udp.h.
 *
 * Nothing runs here. The file holds only the table that names the listener and the client. Thus a
 * caller gets to both through @ref Udp, and neither half needs to know the other.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_UDP

#include "network_drivers/transport/udp/udp.h"

#include "network_drivers/transport/udp/client/client.h"
#include "network_drivers/transport/udp/server/server.h"

EMBED_BEGIN_DECLS

// RFC 768 gives the datagram a source port and a destination port. A bound port that receives is
// the listener, and a send to a destination is the client. The initializer names each member. Thus
// the position of a member in the struct does not decide what it binds to.
UdpNs Udp = {.listener = &UdpListener, .client = &UdpClient};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_UDP
