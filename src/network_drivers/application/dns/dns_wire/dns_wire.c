// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dns_wire.c
 * @brief The DNS name codec (RFC 1035 sec 3.1, sec 4.1.4). See dns_wire.h.
 */

#include "network_drivers/application/dns/dns_wire/dns_wire.h"

#include "proximus_operor/proximus_operor.h" // proxim.read: the label octets move whole

EMBED_BEGIN_DECLS

// RFC 1035 sec 2.3.4: a name has 255 octets or less, with its length octets and the null label of the root. The dotted
// text of the longest name has 253 characters. It has no first length octet and no null label.
#define DNS_NAME_MAX 255u
#define DNS_DOTTED_MAX (DNS_NAME_MAX - 2u)

// RFC 1035 sec 4.1.4: the high order two bits of a length octet. 00 is a label, 11 is a pointer,
// and the RFC keeps 10 and 01 for future use.
#define PROTOCORE_DNS_LABEL_TYPE 0xC0u
#define PROTOCORE_DNS_LABEL_PTR 0xC0u

// RFC 1035 sec 4.1.4: the low six bits of a pointer's first octet, the high half of its OFFSET.
#define PROTOCORE_DNS_OFFSET_MASK 0x3Fu

// Walk the labels at msg.off, and write each one into msg.out with a dot between them. Follow the
// OFFSET of a pointer when msg.allow_ptr is true.
void protocore_dns_wire_decode(const embed_u8 *work)
{
    (void)work;
    DnsWireV.ok = EMBED_FALSE;
    DnsWireV.next = 0;

    const embed_u8 *pkt = DnsWireV.msg.pkt;
    const embed_word len = DnsWireV.msg.len;
    char *out = DnsWireV.msg.out;
    const embed_word out_cap = DnsWireV.msg.out_cap;
    if (pkt == EMBED_NULL || out == EMBED_NULL || out_cap == 0)
    {
        return;
    }

    embed_word n = 0;                  // Dotted octets written.
    embed_word cur = DnsWireV.msg.off; // The place of the next length octet.
    embed_word after = 0;              // The offset past the name at msg.off.
    // The labels that the loop reads now start here. A pointer must go back past this place.
    embed_word run = cur;
    embed_word hops = 0; // Pointers followed.
    embed_bool jumped = EMBED_FALSE;
    for (;;)
    {
        if (cur >= len)
        {
            return;
        }
        embed_u8 b = pkt[cur];
        if ((b & PROTOCORE_DNS_LABEL_TYPE) == PROTOCORE_DNS_LABEL_PTR)
        {
            if (!DnsWireV.msg.allow_ptr || cur + 1 >= len || hops >= PROTOCORE_DNS_PTR_HOPS)
            {
                return;
            }
            // The first pointer is where this name ends; the rest are inside what it pointed at.
            if (!jumped)
            {
                after = cur + 2;
                jumped = EMBED_TRUE;
            }
            hops++;
            // OFFSET: the pointer's low six bits over the whole second octet.
            cur = (embed_word)(((embed_u16)(b & PROTOCORE_DNS_OFFSET_MASK) << 8) | pkt[cur + 1]);
            // A pointer names a prior occurrence. Thus it goes back, to a place before the labels that end in it.
            if (cur >= run)
            {
                return;
            }
            run = cur;
            continue;
        }
        if ((b & PROTOCORE_DNS_LABEL_TYPE) != 0)
        {
            return; // RFC 1035 sec 4.1.4 keeps 10 and 01 for future use
        }
        cur++;
        if (b == 0)
        {
            if (!jumped)
            {
                after = cur; // the null label of the root ends the name
            }
            break;
        }
        if (b > PROTOCORE_DNS_LABEL_MAX || cur + b > len)
        {
            return;
        }
        if (n != 0)
        {
            if (n + 1 >= out_cap)
            {
                return;
            }
            out[n] = '.';
            n++;
        }
        if (n + b >= out_cap || n + b > DNS_DOTTED_MAX)
        {
            return;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + n, .at = pkt + cur, .size = b);
        n += b;
        cur += b;
    }
    out[n] = '\0';
    DnsWireV.next = after;
    DnsWireV.ok = EMBED_TRUE;
}

// Splits text.dotted at each dot and writes every run as a length octet followed by its octets,
// then the null label of the root.
void protocore_dns_wire_encode(const embed_u8 *work)
{
    (void)work;
    DnsWireV.n = 0;

    embed_u8 *out = DnsWireV.text.out;
    const embed_word cap = DnsWireV.text.out_cap;
    const char *dotted = DnsWireV.text.dotted;
    if (out == EMBED_NULL || dotted == EMBED_NULL)
    {
        return;
    }

    embed_word w = 0; // octets written
    embed_word i = 0; // read cursor
    embed_bool more = EMBED_TRUE;
    while (more)
    {
        const embed_word start = i;
        while (dotted[i] != '\0' && dotted[i] != '.')
        {
            i++;
        }
        const embed_word label = i - start;
        // The name ends at its terminator, with or without the root dot before it.
        more = dotted[i] != '\0';
        if (label == 0 && more)
        {
            return; // an empty label inside a name has no valid encoding
        }
        if (label > PROTOCORE_DNS_LABEL_MAX)
        {
            return;
        }
        if (label > 0 && w + 1 + label >= cap) // the root octet still has to fit after this label
        {
            return;
        }
        if (label > 0)
        {
            out[w] = (embed_u8)label;
            w++;
            EMBED_CALL(proxim.read, ProximusCfg, .dst = out + w, .at = dotted + start, .size = label);
            w += label;
        }
        i++; // step over the dot. After the last label the loop stops, and nothing reads i again.
    }
    if (w >= cap)
    {
        return;
    }
    out[w] = 0; // the null label of the root
    w++;
    if (w > DNS_NAME_MAX)
    {
        return;
    }
    DnsWireV.n = w;
}

// Folds each A-Z to lower case and compares octet by octet, ends included.
void protocore_dns_wire_eq(const embed_u8 *work)
{
    (void)work;
    DnsWireV.ok = EMBED_FALSE;

    const char *a = DnsWireV.cmp.a;
    const char *b = DnsWireV.cmp.b;
    if (a == EMBED_NULL || b == EMBED_NULL)
    {
        return;
    }
    embed_word i = 0;
    while (a[i] != '\0' && b[i] != '\0')
    {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
        {
            ca += 32;
        }
        if (cb >= 'A' && cb <= 'Z')
        {
            cb += 32;
        }
        if (ca != cb)
        {
            return;
        }
        i++;
    }
    DnsWireV.ok = (a[i] == b[i]) ? EMBED_TRUE : EMBED_FALSE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
DnsWireVars DnsWireV;

EMBED_END_DECLS
