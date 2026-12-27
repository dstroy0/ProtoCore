// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file net_addr.h
 * @brief Layer 4 (Transport) - the address of idemIP, as the library's ::protocore_ip.
 *
 * The stack hands an address out as a ::protocore_net_ip, which is a ::protocore_ip: the IP version and 16 octets in
 * network order, the form of idemIP. Version 4 reads the first four octets, and version 6 reads all sixteen. Thus
 * these two calls copy the address, and refuse one that carries no family.
 *
 * RFC 9293 sec 3.9.2: "Any lower-level protocol will have to provide the source address,
 * destination address, and protocol fields." These two calls change between the form of the lower-level
 * module and the family-tagged form that every layer above reads.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NET_ADDR_H
#define PROTOCORE_NET_ADDR_H

#include "shared/ip/ip.h" // protocore_ip: the address everything above carries

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/** @brief Inbound: the address of the stack, and the library address it lands in. */
typedef struct
{
    const protocore_net_ip *addr; ///< the address a read starts from
    protocore_ip *out_ip;         ///< where a read lands
} NetAddrInArgs;

/** @brief Outbound: the library address, and the address of the stack that it lands in. */
typedef struct
{
    const protocore_ip *ip;     ///< the library address a write starts from
    protocore_net_ip *out_addr; ///< where a write lands
} NetAddrOutArgs;

/**
 * @brief The address of idemIP, as the library's address.
 *
 * A caller sets the members a call takes, invokes it through ::NetAddr, and reads the outcome off
 * the same handle.
 *
 * @var NetAddrNs::in
 *                          what a read carries across
 * @var NetAddrNs::out
 *                          what a write carries across
 * @var NetAddrNs::ok
 *                           true when the other form can hold the address
 * @var NetAddrNs::to_ip
 *                           read @c in.addr into @c in.out_ip, network-order bytes preserved
 * @var NetAddrNs::from_ip
 *                           write @c out.ip into @c out.out_addr, ready to hand to the stack. False when the
 *                           address carries no family
 *
 * No storage member: the conversions read their operands and hold nothing.
 */
typedef struct
{
    NetAddrInArgs in;   ///< what a read carries across
    NetAddrOutArgs out; ///< what a write carries across

    embed_bool ok;

    void (*const to_ip)(const embed_u8 *work);
    void (*const from_ip)(const embed_u8 *work);
} NetAddrNs;

/** @brief The one symbol this module exports. */
extern NetAddrNs NetAddr;

/** @brief Read the address @p a of the stack into @p out, network-order bytes preserved. */
void protocore_net_addr_to_ip(const protocore_net_ip *a, protocore_ip *out);

/**
 * @brief Write @p a into the address @p out of the stack.
 *
 * @return false when @p a carries no family
 */
embed_bool protocore_net_addr_from_ip(const protocore_ip *a, protocore_net_ip *out);

EMBED_END_DECLS

#endif // PROTOCORE_NET_ADDR_H
