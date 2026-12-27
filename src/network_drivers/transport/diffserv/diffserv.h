// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file diffserv.h
 * @brief Layer 4 (Transport) - DiffServ QoS marking (RFC 2474) for outbound traffic.
 *
 * This module puts the 6-bit DSCP into the DS field of outbound TCP connections and UDP datagrams. The
 * DS field is the high 6 bits of the IPv4 TOS / IPv6 Traffic-Class byte. Thus a QoS-aware network, and
 * the 802.11e WMM access-category map of the Wi-Fi driver, can put real-time / safety packets before
 * best-effort packets.
 *
 * The mark goes on in the stack thread, where the stack creates the pcb (accept / connect / udp
 * create). Thus the send hot path has no added work. This module owns the two server-wide DSCP
 * defaults. The override of a listener is with its control block (tcp/server/server.c), but it reads
 * the defaults through here.
 *
 * Two levels of control, coarse to fine, each set through the object that it marks:
 *   - DiffServ.set_default: every outbound TCP connection, accepted and client, starts here.
 *   - TcpListener.set_dscp: every connection accepted on one port. It overrides that default.
 * A live connection has no third level. RFC 9293 sec 3.9.2 SHLD-23: an application should not change
 * the Diffserv field during a connection. Thus the port is the finest granularity.
 *
 * DiffServ.set_udp is the same default for outbound datagrams. A DSCP of 0 is best-effort: no
 * marking, TOS left 0.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DIFFSERV_H
#define PROTOCORE_DIFFSERV_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DIFFSERV

EMBED_BEGIN_DECLS

// Common RFC 2474 / RFC 4594 code points. The module accepts any value from 0 to 63.
#define PROTOCORE_DSCP_CS0 0   ///< default / best effort
#define PROTOCORE_DSCP_CS6 48  ///< network control
#define PROTOCORE_DSCP_EF 46   ///< expedited forwarding (low-latency real-time)
#define PROTOCORE_DSCP_AF41 34 ///< assured forwarding, class 4 low drop (interactive)
#define PROTOCORE_DSCP_AF31 26 ///< assured forwarding, class 3 low drop (multimedia streaming).
// PROTOCORE_DSCP_UNSET is the "no code point" sentinel of a listener. It is a value of Listener::dscp,
// and network_drivers/transport/tcp/common.h gives it with that field.

/** @brief DSCP (0-63) -> the 8-bit DS field. The low 2 bits are ECN (left 0); TOS = DSCP << 2. */
static inline embed_u8 protocore_dscp_to_tos(embed_u8 dscp)
{
    return (embed_u8)((dscp & 0x3F) << 2);
}

/**
 * @brief Put a DSCP into a DS field that has a value.
 *
 * RFC 3168 sec 5 gives the low 2 bits of the octet to ECN. RFC 2474 sec 3 gives the high 6 bits to the DSCP. Thus the
 * write of a DSCP keeps the two bits of ECN.
 * @param tos  the octet as it is
 * @param dscp the code point, 0 to 63
 * @return The octet with the new code point.
 */
static inline embed_u8 protocore_tos_with_dscp(embed_u8 tos, embed_u8 dscp)
{
    // Explicit cast keeps the octet, which the two masks bound
    return (embed_u8)(protocore_dscp_to_tos(dscp) | (tos & 0x03u));
}

/**
 * @brief The DSCP marks this server sets on what it sends.
 *
 * A caller sets the mark it wants, invokes the call through ::DiffServ, and reads a mark back off
 * the same handle.
 *
 * @var DiffServVars::dscp
 *                                  the code point a setter installs
 * @var DiffServVars::u8
 *                                  the code point a getter reports
 * @var DiffServNs::set_default
 *                                the mark new TCP connections take
 * @var DiffServNs::default_dscp
 *                                that mark
 * @var DiffServNs::set_udp
 *                                the mark UDP sends take
 * @var DiffServNs::udp_dscp
 *                                that mark
 *
 * The connection and the listener own their marks, and a caller sets each mark through its owner.
 * This table holds only the defaults that they start from.
 */
typedef struct
{
    embed_u8 dscp;
    embed_u8 u8;
} DiffServVars;

/** @brief The operands and the outcome. */
extern DiffServVars DiffServV;

/** @brief The entries. */
typedef struct
{
    void (*const set_default)(embed_u8 *work);
    void (*const default_dscp)(embed_u8 *work);
    void (*const set_udp)(embed_u8 *work);
    void (*const udp_dscp)(embed_u8 *work);
} DiffServNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in DiffServV, or a region of the borrow at a fixed offset.
void protocore_diff_serv_set_default(embed_u8 *work);
void protocore_diff_serv_default_dscp(embed_u8 *work);
void protocore_diff_serv_set_udp(embed_u8 *work);
void protocore_diff_serv_udp_dscp(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `DiffServ.set_default(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const DiffServNs DiffServ __attribute__((unused)) = {
    .set_default = protocore_diff_serv_set_default,
    .default_dscp = protocore_diff_serv_default_dscp,
    .set_udp = protocore_diff_serv_set_udp,
    .udp_dscp = protocore_diff_serv_udp_dscp,
};

/**
 * @brief The PROTOCORE_DIFFSERV_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_diffserv_span(void);

/** @brief The server-wide default DSCP outbound TCP connections start from. */
embed_u8 protocore_diffserv_default_dscp(void);

/** @brief The default DSCP mark of outbound UDP datagrams. */
embed_u8 protocore_diffserv_udp_dscp(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DIFFSERV

#endif // PROTOCORE_DIFFSERV_H
