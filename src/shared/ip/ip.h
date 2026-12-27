// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip.h
 * @brief Layer 3 (Network) - a family-tagged IP address (IPv4 or IPv6) with RFC-faithful
 *        text parsing, canonical formatting, and scope classification.
 *
 * One type has the addresses of both families. Thus the rest of the stack can use the address of a peer of each family.
 * The octets are in network order: an IPv4 address has bytes[0..3], and an IPv6 address has bytes[0..15].
 *
 * The parser reads the text forms of RFC 4291 sec 2.2, with one "::" and with an IPv4 address at the end. The formatter
 * writes the form of RFC 5952. It has small letters, no zero in front, and "::" for the longest zero run. A mapped
 * address ends with its IPv4 text. The module allocates nothing.
 *
 * PROTOCORE_ENABLE_IPV6 starts IPv6 on the interface. A listener binds the address of any. Thus the server takes IPv6
 * connections when the interface has an IPv6 address.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_IP_H
#define PROTOCORE_IP_H

#include "protocore_config.h"          // the entry point; it sets the widths and reaches embed_types.h for embed_bool
#include "shared/ip/ip_form/ip_form.h" // protocore_ip and its family: the form of idemIP

EMBED_BEGIN_DECLS

EMBED_STATIC_ASSERT(EMBED_SIZEOF(IpFamily) == 1, "IpFamily must stay one byte (EMBED_ENUM_BYTE); "
                                                 "protocore_ip is embedded wherever an address is stored");

/** @brief The scope of an address, from the smallest reach to the largest. */
EMBED_ENUM_BYTE(protocore_ip_scope,
                PROTOCORE_IP_SCOPE_UNSPECIFIED = 0, ///< 0.0.0.0 / ::
                PROTOCORE_IP_SCOPE_LOOPBACK,        ///< 127.0.0.0/8 / ::1
                PROTOCORE_IP_SCOPE_LINK_LOCAL,      ///< 169.254.0.0/16 / fe80::/10
                PROTOCORE_IP_SCOPE_PRIVATE,         ///< RFC1918 (10/8, 172.16/12, 192.168/16) / ULA fc00::/7
                PROTOCORE_IP_SCOPE_MULTICAST,       ///< 224.0.0.0/4 / ff00::/8
                PROTOCORE_IP_SCOPE_GLOBAL,          ///< globally routable unicast
);
EMBED_STATIC_ASSERT(EMBED_SIZEOF(protocore_ip_scope) == 1, "protocore_ip_scope must stay one byte (EMBED_ENUM_BYTE)");

/** @brief The octets of the longest address text of RFC 4291, with its NUL. */
#define PROTOCORE_IP_STR_MAX 46

/** @brief True if @p a and @p b are the same family and address. */
embed_bool protocore_ip_equal_at(const protocore_ip *a, const protocore_ip *b);

/** @brief True if @p ip is an IPv4-mapped IPv6 address (::ffff:a.b.c.d, RFC 4291 §2.5.5.2). */
embed_bool protocore_ip_is_v4_mapped(const protocore_ip *ip);

/**
 * @brief Build a v4 ::protocore_ip from four octets (a.b.c.d).
 */
protocore_ip protocore_ip_from_v4_octets(embed_u8 a, embed_u8 b, embed_u8 c, embed_u8 d);

/**
 * @brief Build a v6 ::protocore_ip from 16 address bytes in network (big-endian) order.
 */
protocore_ip protocore_ip_from_v6_bytes(const embed_u8 bytes[16]);

/**
 * @brief The v4 address as a big-endian (network-order) uint32 (a<<24 | b<<16 | c<<8 | d).
 * @return 0 if @p ip is not a v4 (or v4-mapped) address.
 */
embed_u32 protocore_ip_to_v4_be(const protocore_ip *ip);

/** @brief True if @p ip is empty (PROTOCORE_IP_NONE) or the all-zero unspecified address (0.0.0.0 / ::). */
embed_bool protocore_ip_unspecified_at(const protocore_ip *ip);

/**
 * @brief CIDR containment: is @p addr inside the @p net / @p prefix_len block?
 *
 * The two must be the same family. @p prefix_len is 0..32 for v4, 0..128 for v6. The top
 * @p prefix_len bits of the address bytes must match @p net (a prefix of 0 matches everything).
 * This is the standard v4/v6 allowlist match.
 * @return true when the block has @p addr. False for two families, and for a prefix that is too long.
 */
embed_bool protocore_ip_prefix_match_at(const protocore_ip *addr, const protocore_ip *net, embed_u8 prefix_len);

/** @brief The address, or pair of addresses, one call acts on. */
typedef struct
{
    const char *text;       ///< the textual address a parse reads
    const protocore_ip *ip; ///< the address a call reads
    const protocore_ip *b;  ///< the second address a compare or a prefix test reads
    protocore_ip *out;      ///< where a parse lands its result
    char *buf;              ///< where a format writes
    embed_word cap;         ///< how much room that has
    embed_u8 prefix_len;    ///< the prefix length a match tests to
} IpArgs;

/**
 * @brief An IP address, as a value.
 *
 * @var IpNs::parse
 *                            read the address in @c text, v4 or v6 (RFC 4291 sec 2.2), into @c out. When the text is
 *                            malformed, ok is false and @c out stays as it is.
 * @var IpNs::format
 *                            write @c ip as its RFC 5952 text into the @c cap octets at @c buf. The result n is the
 *                            length with no terminator, or 0 for an empty address and for a buffer that is too short.
 * @var IpNs::classify
 *                            what scope the address names
 * @var IpNs::equal
 *                            whether two addresses are the same address
 * @var IpNs::is_unspecified
 *                            whether the address names nothing
 * @var IpNs::prefix_match
 *                            whether @c addr falls inside @c net at @c prefix_len bits
 *
 * No storage member: every operation reads its operands and holds nothing. Reached as @ref Ip,
 * or through network.ip, which points at it: set @c args, invoke the call with @c Ip.internal,
 * then read the result member.
 */
typedef struct
{
    IpArgs args;
    embed_bool ok;
    embed_word n;
    protocore_ip_scope scope;
} IpVars;

/** @brief The operands and the outcome. */
extern IpVars IpV;

/** @brief The entries. */
typedef struct
{
    void (*const parse)(const embed_u8 *work);
    void (*const format)(const embed_u8 *work);
    void (*const classify)(const embed_u8 *work);
    void (*const equal)(const embed_u8 *work);
    void (*const is_unspecified)(const embed_u8 *work);
    void (*const prefix_match)(const embed_u8 *work);
} IpNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in IpV, or a region of the borrow at a fixed offset.
void protocore_ip_parse(const embed_u8 *work);
void protocore_ip_format(const embed_u8 *work);
void protocore_ip_classify(const embed_u8 *work);
void protocore_ip_equal(const embed_u8 *work);
void protocore_ip_is_unspecified(const embed_u8 *work);
void protocore_ip_prefix_match(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Ip.parse(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const IpNs Ip __attribute__((unused)) = {
    .parse = protocore_ip_parse,
    .format = protocore_ip_format,
    .classify = protocore_ip_classify,
    .equal = protocore_ip_equal,
    .is_unspecified = protocore_ip_is_unspecified,
    .prefix_match = protocore_ip_prefix_match,
};

EMBED_END_DECLS

#endif // PROTOCORE_IP_H
