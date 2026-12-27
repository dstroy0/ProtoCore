// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file client.h
 * @brief Layer 4 UDP, the send side: datagrams to an arbitrary destination.
 *
 * One shared outbound control block, which the first send creates.
 *
 * sendto() takes the buffer of the caller to the stack thread inside one marshaled call, and reports
 * what the stack did with it. The send has no queue and no copy.
 *
 * This side binds nothing. Thus the source port is ephemeral, and this side receives nothing. A
 * service whose peer replies to the source endpoint binds a port on the listener side. It then sends
 * with the sendto of ::UdpListener.
 *
 * Reached through ::UdpClient.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_UDP_CLIENT_H
#define PROTOCORE_UDP_CLIENT_H

#include "shared/ip/ip.h" // protocore_ip: the destination, already an address

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief The send side of UDP.
 *
 * RFC 768 "User Interface": an operation that sends a datagram, with the data and the destination
 * port and address. A caller sets the members that the call takes, and calls it through ::UdpClient.
 * The caller then reads the outcome off the same handle.
 *
 * @var UdpClientVars::dst
 *                               where the datagram goes
 * @var UdpClientVars::dst_port
 *                               its port
 * @var UdpClientVars::data
 *                               the octets to send
 * @var UdpClientVars::len
 *                               how many
 * @var UdpClientVars::ok
 *                               whether the stack took them
 * @var UdpClientNs::sendto
 *                             send a datagram to an address and port
 *
 * sendto() sends the caller's bytes from where they already are, and reports whether the stack took
 * them. There is nothing between the caller and the wire. A refusal means that the datagram did not
 * leave, and the buffer of the caller has no change. The caller sends it again. The send has no
 * queue. Thus there is no drain to poll and no room to read.
 */
typedef struct
{
    const protocore_ip *dst;
    embed_u16 dst_port;
    const embed_u8 *data;
    embed_word len;
    embed_bool ok;
} UdpClientVars;

/** @brief The operands and the outcome. */
extern UdpClientVars UdpClientV;

/** @brief The entries. */
typedef struct
{
    void (*const sendto)(const embed_u8 *work);
} UdpClientNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in UdpClientV, or a region of the borrow at a fixed offset.
void protocore_udp_client_sendto(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `UdpClient.sendto(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const UdpClientNs UdpClient __attribute__((unused)) = {
    .sendto = protocore_udp_client_sendto,
};

/**
 * @brief The PROTOCORE_UDP_CLIENT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_udp_client_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_UDP_CLIENT_H
