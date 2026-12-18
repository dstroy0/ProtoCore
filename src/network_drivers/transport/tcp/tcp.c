// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp.c
 * @brief The three sides of TCP, joined. See tcp.h.
 *
 * Nothing runs here. The file holds only the table that names the pool, the listener and the
 * client. Thus a caller gets to all three through @ref Tcp, and no part needs to know the others.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TCP

#include "network_drivers/transport/tcp/tcp.h"

#include "network_drivers/transport/tcp/client/client.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"

EMBED_BEGIN_DECLS

// Designated. Thus a member's position in the struct does not decide what it binds to.
TcpNs Tcp = {
    .conn = &ConnPool,
    .listener = &TcpListener,
#if PROTOCORE_ENABLE_TCP_CLIENT
    .client = &TcpClient,
#endif
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TCP
