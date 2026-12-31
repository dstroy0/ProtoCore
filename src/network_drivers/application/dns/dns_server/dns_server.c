// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dns_server.c
 * @brief The answer side of DNS (RFC 1035) - implementation. See dns_server.h.
 */

#include "network_drivers/application/dns/dns_server/dns_server.h"
#include "cellularum_laboro/cellularum_laboro.h" // cellul.len
#include "protocore_config.h"
#include "proximus_operor/proximus_operor.h" // proxim.read: the exact mover, for a destination inside a buffer
#include "server/core/worker/worker.h"       // The persistent end that holds the state of this module.

#if PROTOCORE_ENABLE_DNS_SERVER

#include "network_drivers/application/dns/dns_wire/dns_wire.h" // the name codec both DNS halves read and write
#include "network_drivers/transport/udp/server/server.h"       // UdpListener: the port 53 bind and the reply

EMBED_BEGIN_DECLS

/**
 * @brief The name table's compile-time storage: the A records and the response stage.
 *
 * All of it BSS. Thus a record costs no heap and no response lands on a task stack. The stage holds
 * one response for the length of one handler call, and poll() runs the handler. Thus no two calls
 * reach it at once.
 *
 * @var DnsServerStorage::names  the owner names, NUL-terminated (RFC 1035 sec 3.4.1)
 * @var DnsServerStorage::ips    their ADDRESS values, host order, index-parallel to names
 * @var DnsServerStorage::count  the count of records in the table
 * @var DnsServerStorage::tx     header + question + one A answer (RFC 1035 sec 4.1)
 */
struct DnsServerStorage
{
    char names[PROTOCORE_DNS_SERVER_MAX_RECORDS][PROTOCORE_DNS_NAME_MAX];
    embed_u32 ips[PROTOCORE_DNS_SERVER_MAX_RECORDS];
    embed_word count;
    embed_u8 tx[PROTOCORE_DNS_NAME_MAX + 32];
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define DNS_SERVER_OFF_CTX 0u
EMBED_STATIC_ASSERT(DNS_SERVER_OFF_CTX + EMBED_SIZEOF(struct DnsServerStorage) <= PROTOCORE_DNS_SERVER_BORROW,
                    "PROTOCORE_DNS_SERVER_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define DNS_SERVER_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct DnsServerStorage *)(const void *)((w) + DNS_SERVER_OFF_CTX),                   \
        default: (struct DnsServerStorage *)(void *)((w) + DNS_SERVER_OFF_CTX))

// Parse the first question (RFC 1035 sec 4.1.2). Write QNAME into @p name as a dotted string. Set
// *qtype to QTYPE, and *qend to the offset just past QTYPE and QCLASS. Return false on a malformed
// or over-long question. The decode of the name refuses pointers, because a question carries the
// first name in its message. Thus it has nothing earlier to point at (sec 4.1.4).
static embed_bool parse_question(const embed_u8 *q, embed_word qlen, char *name, embed_word name_cap, embed_u16 *qtype,
                                 embed_word *qend)
{
    if (qlen < 12)
    {
        return EMBED_FALSE;
    }
    DnsWireV.msg.pkt = q;
    DnsWireV.msg.len = qlen;
    DnsWireV.msg.off = 12;
    DnsWireV.msg.out = name;
    DnsWireV.msg.out_cap = name_cap;
    DnsWireV.msg.allow_ptr = EMBED_FALSE;
    DnsWire.decode(protocore_dns_server_span());
    if (!DnsWireV.ok)
    {
        return EMBED_FALSE;
    }
    embed_word i = DnsWireV.next;
    if (i + 4 > qlen)
    {
        return EMBED_FALSE;
    }
    *qtype = (embed_u16)((q[i] << 8) | q[i + 1]);
    *qend = i + 4;
    return EMBED_TRUE;
}

// The ADDRESS of @p name, host order, 0 when the table has no such name. Names compare with no regard
// to ASCII case (RFC 1035 sec 2.3.3) through DnsWire.eq. This reads the table, and sets no member of
// DnsServer. Thus it serves the lookup call, and the resolver callback inside a response build.
static embed_u32 table_find(embed_u8 *work, const char *name)
{
    if (!name)
    {
        return 0;
    }
    for (embed_word i = 0; i < DNS_SERVER_CTX(work)->count; i++)
    {
        DnsWireV.cmp.a = DNS_SERVER_CTX(work)->names[i];
        DnsWireV.cmp.b = name;
        DnsWire.eq(work);
        if (DnsWireV.ok)
        {
            return DNS_SERVER_CTX(work)->ips[i];
        }
    }
    return 0;
}

// Frame a response to msg.query in msg.out and report its length in ns->n. Header fields are
// RFC 1035 sec 4.1.1, the question sec 4.1.2, the answer RR sec 4.1.3, the name pointer sec 4.1.4.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_DNS_SERVER_BORROW persistent bytes
} DnsServerOwnCtx;
static DnsServerOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(dns_server_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_SERVER_BORROW));
LocusCarcerum(dns_server_span_site, MMGR_MINIMUM_SECURITY(dns_server_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_dns_server_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&dns_server_span_site.dns_server_span_cells,
                                                                PROTOCORE_DNS_SERVER_BORROW);
    }
    return s_own.borrow;
}

void protocore_dns_server_build_response(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *query = DnsServerV.msg.query;
    const embed_word qlen = DnsServerV.msg.qlen;
    embed_u8 *out = DnsServerV.msg.out;
    const embed_word out_cap = DnsServerV.msg.out_cap;

    DnsServerV.n = 0;
    if (!query || !out || !DnsServerV.ans.resolve || qlen < 12)
    {
        return;
    }

    // A valid header with an OPCODE other than 0 QUERY (IQUERY, STATUS, ...): answer RCODE 4
    // Not Implemented, header only.
    embed_u8 opcode = (embed_u8)((query[2] >> 3) & 0xF);
    if (opcode != 0)
    {
        if (out_cap < 12)
        {
            return;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = query, .size = 12);
        out[2] = (embed_u8)(0x84 | (query[2] & 0x01)); // QR=1, AA=1, RD copied
        out[3] = 0x04;                                 // RCODE = 4 Not Implemented
        out[6] = 0;                                    // ANCOUNT 0
        out[7] = 0;
        out[8] = 0; // NSCOUNT / ARCOUNT 0
        out[9] = 0;
        out[10] = 0;
        out[11] = 0;
        DnsServerV.n = 12;
        return;
    }

    char name[PROTOCORE_DNS_NAME_MAX];
    embed_u16 qtype = 0;
    embed_word qend = 0;
    if (!parse_question(query, qlen, name, EMBED_SIZEOF(name), &qtype, &qend))
    {
        return; // malformed question - drop it and not echo garbage back
    }

    if (qend > out_cap)
    {
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = query,
               .size = qend);                      // header + question (preserves ID and the question octets)
    out[2] = (embed_u8)(0x84 | (query[2] & 0x01)); // QR=1, OPCODE=0, AA=1, RD copied
    out[3] = 0x00;                                 // RA=0, RCODE=0 No Error
    out[4] = 0x00;
    out[5] = 0x01; // QDCOUNT = 1
    out[8] = 0;    // NSCOUNT / ARCOUNT = 0
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;

    embed_u32 ip = (qtype == 1) ? DnsServerV.ans.resolve(name) : 0; // QTYPE 1 = A (RFC 1035 sec 3.2.2)
    if (!ip)
    {
        out[6] = 0x00;
        out[7] = 0x00;                    // ANCOUNT = 0
        out[3] = (qtype == 1) ? 0x03 : 0; // an A miss -> RCODE 3 Name Error; another QTYPE -> no error, no answer
        DnsServerV.n = qend;
        return;
    }

    if (qend + 16 > out_cap)
    {
        return;
    }
    out[6] = 0x00;
    out[7] = 0x01; // ANCOUNT = 1
    embed_word n = qend;
    out[n++] = 0xC0; // NAME: pointer to the question at offset 0x000C (RFC 1035 sec 4.1.4)
    out[n++] = 0x0C;
    out[n++] = 0x00;
    out[n++] = 0x01; // TYPE = A
    out[n++] = 0x00;
    out[n++] = 0x01; // CLASS = IN
    out[n++] = (embed_u8)(DnsServerV.ans.ttl >> 24);
    out[n++] = (embed_u8)(DnsServerV.ans.ttl >> 16);
    out[n++] = (embed_u8)(DnsServerV.ans.ttl >> 8);
    out[n++] = (embed_u8)DnsServerV.ans.ttl;
    out[n++] = 0x00;
    out[n++] = 0x04; // RDLENGTH = 4
    out[n++] = (embed_u8)(ip >> 24);
    out[n++] = (embed_u8)(ip >> 16);
    out[n++] = (embed_u8)(ip >> 8);
    out[n++] = (embed_u8)ip; // RDATA: the ADDRESS (RFC 1035 sec 3.4.1)
    DnsServerV.n = n;
}

// Record rec.name with the ADDRESS rec.a.rec.b.rec.c.rec.d. The flag `ok` is false for an empty,
// absent or over-long name, and for a full table.
void protocore_dns_server_add(embed_u8 *work)
{
    const char *name = DnsServerV.rec.name;

    DnsServerV.ok = EMBED_FALSE;
    if (!name || !name[0])
    {
        return;
    }
    embed_word nlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = PROTOCORE_DNS_NAME_MAX);
    if (nlen >= PROTOCORE_DNS_NAME_MAX)
    {
        return;
    }
    if (DNS_SERVER_CTX(work)->count >= PROTOCORE_DNS_SERVER_MAX_RECORDS)
    {
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = DNS_SERVER_CTX(work)->names[DNS_SERVER_CTX(work)->count], .at = name,
               .size = nlen + 1);
    DNS_SERVER_CTX(work)->ips[DNS_SERVER_CTX(work)->count] =
        ((embed_u32)DnsServerV.rec.a << 24) | ((embed_u32)DnsServerV.rec.b << 16) | ((embed_u32)DnsServerV.rec.c << 8) |
        (embed_u32)DnsServerV.rec.d;
    DNS_SERVER_CTX(work)->count++;
    DnsServerV.ok = EMBED_TRUE;
}

void protocore_dns_server_lookup(embed_u8 *work)
{
    DnsServerV.ip = table_find(work, DnsServerV.rec.name);
}

void protocore_dns_server_clear(embed_u8 *work)
{
    DNS_SERVER_CTX(work)->count = 0;
}

embed_u32 protocore_dns_server_resolve(const char *name)
{
    return table_find(protocore_dns_server_span(), name);
}

// One received datagram: build the response on the stage, and give it back to the sender
// (RFC 1035 sec 4.2.1). A build that reports 0 octets gets no answer.
static void dns_udp_handler(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *arg)
{
    (void)arg;
    embed_u8 *work = protocore_dns_server_span();

    DnsServerV.msg.query = data;
    DnsServerV.msg.qlen = len;
    DnsServerV.msg.out = DNS_SERVER_CTX(work)->tx;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(DNS_SERVER_CTX(work)->tx);
    DnsServerV.ans.ttl = PROTOCORE_DNS_SERVER_TTL;
    DnsServerV.ans.resolve = protocore_dns_server_resolve;
    protocore_dns_server_build_response(work);
    if (DnsServerV.n == 0)
    {
        return;
    }
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.send_args.data = DNS_SERVER_CTX(work)->tx;
    UdpListenerV.send_args.len = DnsServerV.n;
    UdpListener.reply(protocore_udp_listener_span());
}

// Bind UDP port 53, the port of a DNS message (RFC 1035 sec 4.2.1).
void protocore_dns_server_begin(const embed_u8 *work)
{
    (void)work;
    UdpListenerV.port = 53;
    UdpListenerV.bind.handler = dns_udp_handler;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());
    DnsServerV.ok = UdpListenerV.ok;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
DnsServerVars DnsServerV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNS_SERVER
