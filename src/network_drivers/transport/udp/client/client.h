// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file client.h
 * @brief Layer 4 UDP, the sending side: datagrams to an arbitrary destination.
 *
 * One shared outbound control block, created on first send.
 *
 * sendto() carries the caller's buffer to the stack's thread inside one marshaled call and reports
 * what the stack did with it. Nothing is queued and nothing is copied on the way out.
 *
 * Nothing is bound here. Thus the source port is ephemeral and nothing is received. A service whose
 * peer replies to the source endpoint binds a port on the listener side and sends with
 * ::UdpListener sendto instead.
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
 * @brief The sending side of UDP.
 *
 * RFC 768 "User Interface": an operation that allows a datagram to be sent, specifying the data and
 * the destination port and address. A caller sets the members the call takes, invokes it through
 * ::UdpClient, and reads the outcome off the same handle.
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
 * them. There is nothing between the caller and the wire: a refusal means the datagram did not
 * leave, the caller's buffer is untouched, and the caller sends it again. Nothing is queued. Thus
 * there is no drain to poll and no room to read.
 */
typedef struct
{
    const protocore_ip *dst;
    uint16_t dst_port;
    const uint8_t *data;
    size_t len;
    embed_bool ok;
} UdpClientVars;

/** @brief The operands and the outcome. */
extern UdpClientVars UdpClientV;

/** @brief The entries. */
typedef struct
{
    void (*const sendto)(const uint8_t *work);
} UdpClientNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in UdpClientV, or a region of the borrow at a fixed offset.
void protocore_udp_client_sendto(const uint8_t *work);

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
uint8_t *protocore_udp_client_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_UDP_CLIENT_H
