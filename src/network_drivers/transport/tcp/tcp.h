// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp.h
 * @brief Layer 4 (Transport), connection oriented: the three sides of TCP, joined.
 *
 * One module with three parts, because there are three ways to a connection. The listener binds a
 * port and accepts on it. The pool holds the accepted connections. The client dials out. All three
 * use the same stack, and give out connection indices and rings. Thus no stack type gets to a layer
 * above this one.
 *
 * Each part has its own handle: ::ConnPool, ::TcpListener, ::TcpClient. The parts are pointers
 * and not values, because a table in one translation unit is not a constant expression in another.
 * Thus this file cannot initialize a by-value member.
 *
 * The ring accessors of a connection stay inline in common.h, and are not members. A member is an
 * indirect call through rodata. Those accessors are a load and a compare on the request path.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TCP_H
#define PROTOCORE_TCP_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TCP

#if PROTOCORE_ENABLE_TCP_CLIENT
#include "network_drivers/transport/tcp/client/client.h" // TcpClientNs: the dial side
#endif
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPoolNs: the accepted connections
#include "network_drivers/transport/tcp/server/server.h"     // TcpListenerNs: the bound ports
EMBED_BEGIN_DECLS

/**
 * @brief The connection oriented transport.
 *
 * @var TcpNs::conn
 *                       the pool of accepted connections
 * @var TcpNs::listener
 *                       bound ports, their worker queues, and the accept-time gates
 * @var TcpNs::client
 *                       the dial side; present only with a client transport
 *
 * Pointers and not values, because a table in one translation unit is not a constant expression
 * in another. Thus tcp.c cannot initialize a by-value member.
 */
typedef struct
{
    const ConnPoolNs *const conn;
    const TcpListenerNs *const listener;
#if PROTOCORE_ENABLE_TCP_CLIENT
    const TcpClientNs *const client;
#endif
} TcpNs;

/** @brief The one symbol this module exports. */
extern TcpNs Tcp;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TCP

#endif // PROTOCORE_TCP_H
