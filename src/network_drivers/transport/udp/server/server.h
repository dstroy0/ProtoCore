// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file server.h
 * @brief Layer 4 UDP, the receive side: bound ports, their receive rings, and the drain.
 *
 * One entry for each bound port, and one receive ring for each entry. The receive trampoline of the
 * stack is the only producer of a ring. `poll()` is its only consumer, and calls the handler one time
 * for each datagram. Thus the handler runs in the task that calls poll(), not in the stack thread.
 *
 * The ring holds framed entries: address, port and length before the payload. The trampoline puts a
 * frame in the ring one time, whole. Thus the consumer never sees a partial frame. The trampoline
 * drops a datagram that does not fit the free space.
 *
 * A send has no queue. `reply()` and `sendto()` take the buffer of the caller to the wire inside one
 * marshaled call, and report what the stack did with it.
 *
 * Reached through ::UdpListener.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_UDP_SERVER_H
#define PROTOCORE_UDP_SERVER_H

#include "shared/ip/ip.h" // protocore_ip: the destination, already an address

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief The sender of a received datagram.
 *
 * Address and port by value, which poll() copies out of the ring frame. It also has the entry where
 * the datagram arrived. Thus a reply leaves from the same endpoint. It is valid while the handler
 * runs. The layout is in server.c. Thus no stack type goes out of the transport.
 */
struct protocore_udp_peer;

/**
 * @brief Datagram handler, invoked once per received datagram by poll().
 *
 * @param data  contiguous payload, copied out of the receive ring of the port.
 * @param len   payload length in bytes.
 * @param peer  reply token, valid only during this call.
 * @param ctx   the opaque context passed to listen().
 */
typedef void (*protocore_udp_handler)(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer,
                                      void *ctx);

/** @brief RFC 768 "the creation of new receive ports": what binding one takes. */
typedef struct
{
    protocore_udp_handler handler; ///< the handler that gets each received datagram
    void *handler_ctx;             ///< the opaque context that the handler gets back
    const char *group_ip;          ///< the group to join, as text: an IPv4 group joins by IGMP, an IPv6 one by MLD
    embed_u8 multicast_ttl;        ///< the TTL or Hop Limit of a send to a group, 0 for 1 (RFC 1112 sec 6.1)
} UdpBindArgs;

/** @brief RFC 768 "an operation that allows a datagram to be sent": where it goes and what it carries. */
typedef struct
{
    const protocore_ip *dst; ///< where a send goes
    embed_u16 dst_port;      ///< its port
    const embed_u8 *data;    ///< the octets to send
    embed_word len;          ///< how many
} UdpSendArgs;

/** @brief RFC 768 "an indication of source port and source address": the sender a reply answers. */
typedef struct
{
    const struct protocore_udp_peer *peer; ///< the sender a reply answers
    char *ip_out;                          ///< where the call writes its address as text
    embed_word ip_cap;                     ///< how much room that has
    embed_u16 *port_out;                   ///< where the call writes its port
} UdpPeerArgs;

/**
 * @brief The receive side of UDP.
 *
 * RFC 768 "User Interface": the creation of new receive ports, and receive operations on them that
 * return the data octets and an indication of source port and source address. A caller sets the members
 * that a call takes, and calls it through ::UdpListener. The caller then reads the outcome off the
 * same handle.
 *
 * @var UdpListenerVars::port
 *                                     the receive port a call acts on
 * @var UdpListenerVars::bind
 *                                     what the creation of a receive port takes
 * @var UdpListenerVars::send_args
 *                                     what the send of a datagram takes
 * @var UdpListenerVars::peer_args
 *                                     what a sender lookup reads and writes
 * @var UdpListenerVars::ok
 *                                     a call's true/false outcome
 * @var UdpListenerVars::text
 *                                     the group a lookup reports, or EMBED_NULL
 * @var UdpListenerNs::listen
 *                                       bind a port and route its datagrams to a handler
 * @var UdpListenerNs::listen_multicast
 *                                       bind a port and join an IPv4 or IPv6 group on every interface
 * @var UdpListenerNs::leave_multicast
 *                                       leave the group bound on a port and free its entry
 * @var UdpListenerNs::poll
 *                                       deliver received datagrams to their handlers
 * @var UdpListenerNs::reply
 *                                       answer the peer that a handler got
 * @var UdpListenerNs::peer_addr
 *                                       copy a peer's address and port out
 * @var UdpListenerNs::sendto
 *                                       send from a bound port to an arbitrary destination
 * @var UdpListenerNs::close
 *                                       leave any group, then unbind a port and free its entry
 * @var UdpListenerNs::joined_group
 *                                       the group a port joined, formatted, or EMBED_NULL
 *
 * reply() and sendto() send the caller's bytes from where they already are, and report whether the
 * stack took them. There is nothing between the caller and the wire. A refusal means that the
 * datagram did not leave, and the buffer of the caller has no change. The caller sends it again.
 * The send refuses a datagram longer than ::PROTOCORE_UDP_RX_BUF_SIZE.
 */
typedef struct
{
    embed_u16 port;        ///< the receive port every call names
    UdpBindArgs bind;      ///< what the creation of a receive port takes (RFC 768 User Interface)
    UdpSendArgs send_args; ///< what the send of a datagram takes
    UdpPeerArgs peer_args; ///< what a sender lookup reads and writes
    embed_bool ok;
    const char *text;
} UdpListenerVars;

/** @brief The operands and the outcome. */
extern UdpListenerVars UdpListenerV;

/** @brief The entries. */
typedef struct
{
    void (*const listen)(embed_u8 *work);
    void (*const listen_multicast)(embed_u8 *work);
    void (*const leave_multicast)(embed_u8 *work);
    void (*const poll)(embed_u8 *work);
    void (*const reply)(embed_u8 *work);
    void (*const peer_addr)(const embed_u8 *work);
    void (*const sendto)(embed_u8 *work);
    void (*const close)(embed_u8 *work);
    void (*const joined_group)(embed_u8 *work);
} UdpListenerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in UdpListenerV, or a region of the borrow at a fixed offset.
void protocore_udp_listener_listen(embed_u8 *work);
void protocore_udp_listener_listen_multicast(embed_u8 *work);
void protocore_udp_listener_leave_multicast(embed_u8 *work);
void protocore_udp_listener_poll(embed_u8 *work);
void protocore_udp_listener_reply(embed_u8 *work);
void protocore_udp_listener_peer_addr(const embed_u8 *work);
void protocore_udp_listener_sendto(embed_u8 *work);
void protocore_udp_listener_close(embed_u8 *work);
void protocore_udp_listener_joined_group(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `UdpListener.listen(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const UdpListenerNs UdpListener __attribute__((unused)) = {
    .listen = protocore_udp_listener_listen,
    .listen_multicast = protocore_udp_listener_listen_multicast,
    .leave_multicast = protocore_udp_listener_leave_multicast,
    .poll = protocore_udp_listener_poll,
    .reply = protocore_udp_listener_reply,
    .peer_addr = protocore_udp_listener_peer_addr,
    .sendto = protocore_udp_listener_sendto,
    .close = protocore_udp_listener_close,
    .joined_group = protocore_udp_listener_joined_group,
};

/**
 * @brief The PROTOCORE_UDP_LISTENER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_udp_listener_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_UDP_SERVER_H
