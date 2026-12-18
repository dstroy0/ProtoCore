// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp.h
 * @brief Layer 4 (Transport), connectionless: the two sides of UDP, joined.
 *
 * One module with two halves. The listener binds a port, receives on it, and answers from it. The
 * client sends from an ephemeral port and receives nothing. They are the same datagram service, seen
 * from the two ends. Thus they sit together, and a caller gets the half that it needs through
 * @ref Udp. The caller does not need to know two modules.
 *
 * Both halves own their stack parts (`udp_pcb`, `pbuf`), and give out framed rings. Thus no stack
 * type gets to a layer above this one.
 *
 * Every send here takes a `protocore_ip`, never a name or its text. A caller that starts from a name
 * or a text changes it into an address one time, where it enters, and keeps that address. A
 * resolution or a parse for each datagram puts that work on the send path of every call.
 *
 * Each half has its own handle: ::UdpListener and ::UdpClient. The halves are pointers and not
 * values, because a table in one translation unit is not a constant expression in another. Thus
 * this file cannot initialize a by-value member.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_UDP_H
#define PROTOCORE_UDP_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_UDP

#include "network_drivers/transport/udp/client/client.h" // UdpClientNs: the send half.
#include "network_drivers/transport/udp/server/server.h" // UdpListenerNs: the receive half.

EMBED_BEGIN_DECLS

/**
 * @brief The datagram service.
 *
 * @var UdpNs::listener
 *                       bound ports: receive, reply, and send from the bound endpoint
 * @var UdpNs::client
 *                       an ephemeral source port: send only
 */
typedef struct
{
    const UdpListenerNs *const listener;
    const UdpClientNs *const client;
} UdpNs;

/** @brief The one symbol this module exports. */
extern UdpNs Udp;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_UDP

#endif // PROTOCORE_UDP_H
