// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dns_wire.h
 * @brief The DNS name on the wire (RFC 1035 sec 3.1, sec 4.1.4): labels in, dotted string out.
 *
 * RFC 1035 sec 3.1: a domain name is a sequence of labels. Each label is a length octet, then that
 * many octets. The name ends in the null label of the root, which is a zero length octet. The high
 * order two bits of a length octet are 00 for a label.
 *
 * RFC 1035 sec 4.1.4 gives 11 to a pointer, a two octet sequence. Its other fourteen bits are the
 * OFFSET of an earlier copy of the same name in the message. The RFC keeps 10 and 01 as reserved.
 *
 * Every DNS-shaped protocol carries that encoding. Thus this file has the one copy of it. The unicast
 * server that answers a query, and the multicast responder that announces a service, read and write
 * names through this handle.
 *
 * Names compare without regard to case (RFC 1035 sec 2.3.3). That is a property of the encoding, and
 * not of a caller. Thus the comparison sits here too.
 *
 * Pure: no state, no allocation, no I/O.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DNS_WIRE_H
#define PROTOCORE_DNS_WIRE_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/** @brief Longest label a name may carry, the six bits a length octet leaves (RFC 1035 sec 2.3.4). */
#define PROTOCORE_DNS_LABEL_MAX 63u

/** @brief Pointers that one name can follow before the decode calls it a loop (RFC 1035 sec 4.1.4). */
#define PROTOCORE_DNS_PTR_HOPS 8u

/**
 * @brief The message of a name, and where its dotted text goes (RFC 1035 sec 4.1).
 */
typedef struct
{
    const embed_u8 *pkt;  ///< the message the name sits in
    embed_word len;       ///< octets in that message
    embed_word off;       ///< where the name's first length octet sits
    char *out;            ///< where the decode writes the dotted, NUL-terminated name
    embed_word out_cap;   ///< octets that buffer holds
    embed_bool allow_ptr; ///< follow a pointer (RFC 1035 sec 4.1.4); false makes one a decode failure
} DnsWireMsgArgs;

/**
 * @brief The dotted name to write, and where its label sequence lands (RFC 1035 sec 3.1).
 */
typedef struct
{
    const char *dotted; ///< the name as text: labels with dots between them, and an optional root dot at the end
    embed_u8 *out;      ///< where the encode writes the labels and the root octet
    embed_word out_cap; ///< octets that buffer holds
} DnsWireTextArgs;

/** @brief The pair a case-insensitive compare judges (RFC 1035 sec 2.3.3). */
typedef struct
{
    const char *a; ///< the left dotted name
    const char *b; ///< the right dotted name
} DnsWireCmpArgs;

/**
 * @brief The DNS name codec: labels to a dotted string, a dotted string to labels, and the compare.
 *
 * A caller sets the members that a call takes, and calls it through ::DnsWire. The caller then reads
 * the outcome off the same handle.
 *
 * @var DnsWireVars::msg
 *                             the message a decode reads, and where its dotted text lands
 * @var DnsWireVars::text
 *                             the dotted name an encode writes, and where its labels land
 * @var DnsWireVars::cmp
 *                             the pair a compare judges
 * @var DnsWireVars::ok
 *                             a decode's or a compare's true/false outcome
 * @var DnsWireVars::next
 *                             offset just past the name as it sits at @c msg.off, 0 on a failed decode
 * @var DnsWireVars::n
 *                             octets an encode wrote, 0 when it wrote none
 * @var DnsWireNs::decode
 *                           read the name at @c msg.off into @c msg.out as a dotted string
 * @var DnsWireNs::encode
 *                           write @c text.dotted into @c text.out as labels plus the root octet
 * @var DnsWireNs::eq
 *                           compare two dotted names, with no regard to ASCII case (RFC 1035 sec 2.3.3)
 *
 * The decode follows pointers only with @c msg.allow_ptr, and ::PROTOCORE_DNS_PTR_HOPS of them at
 * most. Thus a message that points at itself ends. The first name in a message has nothing earlier to
 * point at. Thus a pointer in a question is always malformed. The unicast server clears the flag, and
 * the responder sets it to read answers.
 *
 * @c next is where the name ends at @c msg.off. Thus a name that ends in a pointer reports two octets
 * past the pointer, and not the end of its target. The caller then continues the walk of the record of
 * the name.
 *
 * The decode reports false on a truncated name, a reserved label type, or a label over
 * ::PROTOCORE_DNS_LABEL_MAX. It also reports false on a name that does not fit @c msg.out_cap, or
 * on more than ::PROTOCORE_DNS_PTR_HOPS pointers.
 *
 * The encode writes no pointer, because an OFFSET is valid only in one message. Thus the code that
 * lays out that message makes any pointer. An empty name is the root octet alone. The encode reports 0
 * when the name does not fit @c text.out_cap, has an empty label, or has a label over
 * ::PROTOCORE_DNS_LABEL_MAX.
 *
 * No storage member: every octet a call touches belongs to the caller. Thus nothing survives a call.
 */
typedef struct
{
    DnsWireMsgArgs msg;   ///< what a decode reads (RFC 1035 sec 4.1.4)
    DnsWireTextArgs text; ///< what an encode writes (RFC 1035 sec 3.1)
    DnsWireCmpArgs cmp;   ///< what a compare judges (RFC 1035 sec 2.3.3)
    embed_bool ok;
    embed_word next;
    embed_word n;
} DnsWireVars;

/** @brief The operands and the outcome. */
extern DnsWireVars DnsWireV;

/** @brief The entries. */
typedef struct
{
    void (*const decode)(const embed_u8 *work);
    void (*const encode)(const embed_u8 *work);
    void (*const eq)(const embed_u8 *work);
} DnsWireNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in DnsWireV, or a region of the borrow at a fixed offset.
void protocore_dns_wire_decode(const embed_u8 *work);
void protocore_dns_wire_encode(const embed_u8 *work);
void protocore_dns_wire_eq(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `DnsWire.decode(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const DnsWireNs DnsWire __attribute__((unused)) = {
    .decode = protocore_dns_wire_decode,
    .encode = protocore_dns_wire_encode,
    .eq = protocore_dns_wire_eq,
};

EMBED_END_DECLS

#endif // PROTOCORE_DNS_WIRE_H
