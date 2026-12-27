// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_RELAY_LISTENER_H
#define PROTOCORE_RELAY_LISTENER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file relay_listener.h
 * @brief Server-side TCP relay / DNAT listener (PROTOCORE_ENABLE_RELAY) - publish an internal
`host:port` on a server port.
 *
 * Wires the pure relay engine (relay.h) into the server: an inbound connection accepted on a
 * published port is bridged to an origin (an outbound `protocore_client` connection to the internal
 * service). A ProtoConn::PROTO_RELAY connection handler opens the origin on accept, pumps bytes both ways each
 * poll (via protocore_relay_step), and tears both down on close - the DNAT return path is automatic.
 *
 * Usage (opt-in twice: compiled out by default, and inert until you publish a port):
 * @code
 * embed_i32 li = server.listen(8080, ProtoConn::PROTO_RELAY);   // front port 8080
 * protocore_relay_publish((embed_u8)li, "192.168.1.60", 80);  // -> internal 192.168.1.60:80
 * @endcode
 *
 * Security: this is an open forward to whatever origin you publish - only publish trusted internal
 * targets, and do not expose the front port to an untrusted network without an upstream ACL.
 *
 * @c work is PROTOCORE_RELAY_LISTENER_BORROW bytes the CALLER took, at an address it knows. It is not held past the
call. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*publish)(embed_u8 *, embed_u8, const char *, embed_u16);
    void (*reset)(embed_u8 *);
} RelayListenerNs;
PROTOCORE_NS_LAYOUT(RelayListenerNs, publish, reset);

/**
 * @brief Bind a published listener to an origin. Call after .
 * @param work PROTOCORE_RELAY_LISTENER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param listener_id the id returned by `server.listen(...)`
 * @param origin_host the internal host to forward to (dotted-quad or a name; copied)
 * @param origin_port the internal port
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_relay_listener_publish(embed_u8 *work, embed_u8 listener_id, const char *origin_host,
                                            embed_u16 origin_port);
/**
 * @brief Clear all published binds and active bridges (start from empty).
 * @param work PROTOCORE_RELAY_LISTENER_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_relay_listener_reset(embed_u8 *work);

/**
 * @brief The PROTOCORE_RELAY_LISTENER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_relay_listener_span(void);

/** @brief Module namespace. */
PROTOCORE_NS RelayListenerNs RelayListener PROTOCORE_UNUSED = {.publish = protocore_relay_listener_publish,
                                                               .reset = protocore_relay_listener_reset};

EMBED_END_DECLS

#endif // PROTOCORE_RELAY_LISTENER_H
