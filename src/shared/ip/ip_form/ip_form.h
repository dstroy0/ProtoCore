// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip_form.h
 * @brief Layer 3 (Network) - the form of an IP address: the family and 16 octets in network order.
 *
 * This is the form of idemIP: the IP version and the address octets in the order of the RFC 791 and RFC 8200
 * headers. An IPv4 address is in the first four octets. The platform answer reads this header before the
 * configuration is complete. Thus it includes nothing of the configuration. ip.h holds the calls on the form.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_IP_FORM_H
#define PROTOCORE_IP_FORM_H

#include "embed_compiler_directives.h" // EMBED_ENUM_BYTE, EMBED_BEGIN_DECLS
#include "embed_types.h"               // the widths of the values

EMBED_BEGIN_DECLS

/** @brief Address family tag. The value is the IP version. */
EMBED_ENUM_BYTE(IpFamily,
                PROTOCORE_IP_NONE = 0, ///< empty / unparsed
                PROTOCORE_IP_V4 = 4,   ///< IPv4 (bytes[0..3])
                PROTOCORE_IP_V6 = 6,   ///< IPv6 (bytes[0..15])
);

/** @brief A v4 or v6 address in network (big-endian) byte order. */
typedef struct protocore_ip
{
    IpFamily family;    ///< address family tag
    embed_u8 bytes[16]; ///< network order; v4 uses the first 4
} protocore_ip;

EMBED_END_DECLS

#endif // PROTOCORE_IP_FORM_H
