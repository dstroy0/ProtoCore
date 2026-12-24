// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dns_resolver.c
 * @brief The IPv4 classifier, the RFC 1035 query and answer codecs, and the resolve.
 *        See dns_resolver.h.
 */

#include "network_drivers/application/dns/dns_resolver/dns_resolver.h"
#include "memoria_operor/memoria_operor.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_DNS_RESOLVER

#include "network_drivers/application/dns/dns_wire/dns_wire.h" // the name codec both DNS halves share
#include "server/clock/clock.h"                                // Clock.millis: the deadline the resolve waits to
#include "server/core/worker/worker.h"                         // protocore_secure_persist: this module's storage

#if PROTOCORE_HAS_VENDOR_DNS_RESOLVER
#include "config/platform/platform.h" // the platform's own resolver, under our names
#else
#include "config/platform/platform.h"                    // protocore_net_dns_server_*: the nameserver the stack holds
#include "network_drivers/transport/udp/server/server.h" // UdpListener: the query port and the ask
#include "shared/ip/ip.h"                                // Ip.parse: the server, and the dotted-quad fast path
#endif

// --- the program's shared state, beside the namespace not on it -------------

EMBED_BEGIN_DECLS

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_DNS_RESOLVER_BORROW persistent bytes
} ResolverOwnCtx;
static ResolverOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(dns_resolver_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_RESOLVER_BORROW));
LocusCarcerum(dns_resolver_span_site, MMGR_MAXIMUM_SECURITY(dns_resolver_span_cells));

// The texts of the resolver: the owner name, and on the portable arm the query.
#if PROTOCORE_HAS_VENDOR_DNS_RESOLVER
#define DNS_RESOLVER_TEXT_BYTES (PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX))
#else
#define DNS_RESOLVER_TEXT_BYTES                                                                                        \
    (PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX) + PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX + 32))
#endif
// The cellblock of the secure texts, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(dns_resolver_text_cells, DNS_RESOLVER_TEXT_BYTES);
LocusCarcerum(dns_resolver_text_site, MMGR_MAXIMUM_SECURITY(dns_resolver_text_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_dns_resolver_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_secure_persist_from(&dns_resolver_span_site.dns_resolver_span_cells,
                                                              PROTOCORE_DNS_RESOLVER_BORROW);
    }
    return s_own.span;
}

// ---------------------------------------------------------------------------
// The wire constants
// ---------------------------------------------------------------------------

/** @brief Header length and the QTYPE / QCLASS an A query names (RFC 1035 sec 4.1.1, sec 4.1.2). */
#define PROTOCORE_DNS_HDR_LEN 12u
#define PROTOCORE_DNS_T_A 1u
#define PROTOCORE_DNS_C_IN 1u
#define PROTOCORE_DNS_FLAG_RD 0x0100u    ///< RD: recursion desired (RFC 1035 sec 4.1.1)
#define PROTOCORE_DNS_FLAG_QR 0x8000u    ///< QR: this message is a response (RFC 1035 sec 4.1.1)
#define PROTOCORE_DNS_RCODE_MASK 0x000Fu ///< RCODE: 0 is no error (RFC 1035 sec 4.1.1)
#define PROTOCORE_DNS_RR_FIXED 10u       ///< TYPE, CLASS, TTL, RDLENGTH ahead of RDATA (RFC 1035 sec 4.1.3)
#define PROTOCORE_DNS_A_RDLEN 4u         ///< the A RDATA is four octets (RFC 1035 sec 3.4.1)
#define PROTOCORE_DNS_PORT 53u           ///< the server port of a query (RFC 1035 sec 4.2.1)

// ---------------------------------------------------------------------------
// The resolver's state, and the handle that reaches it
// ---------------------------------------------------------------------------

/**
 * @brief The resolver's compile-time storage: the borrowed spans, the query in flight, its timer.
 *
 * The spans come one time from the secure pool. Its release wipes, and its region does not overlap
 * plaintext. The module keeps the spans for the life of the program.
 */
struct ResolverStorage
{
    mmgr_span name; ///< where a record's owner name lands while the walk steps over it
#if PROTOCORE_HAS_VENDOR_DNS_RESOLVER
    protocore_net_ip addr; ///< the address the stack's callback reported
    embed_atomic_u32 done; ///< the callback ran
    embed_atomic_u32 ok;   ///< and it carried an address
#else
    mmgr_span tx;    ///< the query message in flight
    uint16_t id;     ///< the ID of the query in flight (RFC 1035 sec 4.1.1)
    uint32_t answer; ///< host order, 0 until a response parses
    embed_bool done; ///< a response parsed
#endif
    uint32_t timer;  ///< the millisecond the query in flight left at
    embed_bool busy; ///< a query is out; a second host waits for it
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define DNS_RESOLVER_OFF_CTX 0u
static_assert(DNS_RESOLVER_OFF_CTX + sizeof(struct ResolverStorage) <= PROTOCORE_DNS_RESOLVER_BORROW,
              "PROTOCORE_DNS_RESOLVER_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define DNS_RESOLVER_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct ResolverStorage *)(const void *)((w) + DNS_RESOLVER_OFF_CTX),                   \
        default: (struct ResolverStorage *)(void *)((w) + DNS_RESOLVER_OFF_CTX))

// ---------------------------------------------------------------------------
// Pure: what an address is, and whether it is a plausible answer
// ---------------------------------------------------------------------------

// The registry entry a host-order word falls in (RFC 6890 sec 2.2.2, RFC 1112 sec 4).
static protocore_ip_class ip_class(uint32_t ip)
{
    if (ip == 0u)
    {
        return PROTOCORE_IP_UNSPECIFIED;
    }
    if (ip == 0xFFFFFFFFu)
    {
        return PROTOCORE_IP_BROADCAST;
    }
    uint8_t a = (uint8_t)((ip >> 24) & 0xFF);
    uint8_t b = (uint8_t)((ip >> 16) & 0xFF);
    if (a == 127)
    {
        return PROTOCORE_IP_LOOPBACK;
    }
    if (a == 10)
    {
        return PROTOCORE_IP_PRIVATE;
    }
    if (a == 172 && b >= 16 && b <= 31)
    {
        return PROTOCORE_IP_PRIVATE;
    }
    if (a == 192 && b == 168)
    {
        return PROTOCORE_IP_PRIVATE;
    }
    if (a == 169 && b == 254)
    {
        return PROTOCORE_IP_LINKLOCAL;
    }
    if (a >= 224 && a <= 239)
    {
        return PROTOCORE_IP_MULTICAST;
    }
    return PROTOCORE_IP_PUBLIC;
}

// Whether that word is a plausible A record for a remote host.
static embed_bool ip_plausible(uint32_t ip)
{
    switch (ip_class(ip))
    {
    case PROTOCORE_IP_UNSPECIFIED: // 0.0.0.0 - blocked / no answer
    case PROTOCORE_IP_BROADCAST:   // 255.255.255.255 - never a host
    case PROTOCORE_IP_LOOPBACK:    // 127.x - a name that resolves back to this host
    case PROTOCORE_IP_MULTICAST:   // 224-239 - never an A record host
        return EMBED_FALSE;
    default:
        return EMBED_TRUE; // private / link-local / public are plausible
    }
}

// ---------------------------------------------------------------------------
// The wire: one question out, one address back
// ---------------------------------------------------------------------------

// Write a header with @p id, RD set and QDCOUNT 1, then the name, QTYPE A, QCLASS IN.
// Returns the octets written, or 0 when the name does not encode or does not fit @p cap.
static size_t question_build(uint8_t *out, size_t cap, uint16_t id, const char *host)
{
    if (out == NULL || host == NULL || cap < PROTOCORE_DNS_HDR_LEN)
    {
        return 0;
    }
    for (size_t i = 0; i < PROTOCORE_DNS_HDR_LEN; i++)
    {
        out[i] = 0;
    }
    out[0] = (uint8_t)(id >> 8);
    out[1] = (uint8_t)id;
    out[2] = (uint8_t)(PROTOCORE_DNS_FLAG_RD >> 8);
    out[5] = 1; // QDCOUNT = 1
    size_t n = PROTOCORE_DNS_HDR_LEN;
    DnsWireV.text.dotted = host;
    DnsWireV.text.out = out + n;
    DnsWireV.text.out_cap = cap - n;
    DnsWire.encode(protocore_dns_resolver_span());
    size_t w = DnsWireV.n;
    if (w == 0)
    {
        return 0;
    }
    n += w;
    if (n + 4 > cap)
    {
        return 0;
    }
    out[n] = 0;
    n++;
    out[n] = PROTOCORE_DNS_T_A;
    n++;
    out[n] = 0;
    n++;
    out[n] = PROTOCORE_DNS_C_IN;
    n++;
    return n;
}

// Take the name borrow on first use. False when the pool cannot cover it, and every caller fails
// closed.
static embed_bool name_bind(uint8_t *work)
{
    if (EMBED_CALL(spat.has_storage, SpatiumCfg, .span = DNS_RESOLVER_CTX(work)->name))
    {
        return EMBED_TRUE;
    }
    DNS_RESOLVER_CTX(work)->name =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&dns_resolver_text_site.dns_resolver_text_cells,
                                                                   PROTOCORE_DNS_NAME_MAX),
                   .cap = PROTOCORE_DNS_NAME_MAX);
    return EMBED_CALL(spat.has_storage, SpatiumCfg, .span = DNS_RESOLVER_CTX(work)->name);
}

// Read the first A record out of @p pkt into @p out_ip, host order. Accept the message only when
// its ID is @p id, its QR bit is 1, and its RCODE is 0 (RFC 1035 sec 4.1.1, RFC 5452 sec 9.1).
static embed_bool answer_read(uint8_t *work, const uint8_t *pkt, size_t len, uint16_t id, uint32_t *out_ip)
{
    if (pkt == NULL || out_ip == NULL || len < PROTOCORE_DNS_HDR_LEN || !name_bind(work))
    {
        return EMBED_FALSE;
    }
    uint16_t got_id = (uint16_t)(((uint16_t)pkt[0] << 8) | pkt[1]);
    uint16_t flags = (uint16_t)(((uint16_t)pkt[2] << 8) | pkt[3]);
    if (got_id != id || (flags & PROTOCORE_DNS_FLAG_QR) == 0 || (flags & PROTOCORE_DNS_RCODE_MASK) != 0)
    {
        return EMBED_FALSE; // not our answer, not an answer, or the server said no
    }
    uint16_t qd = (uint16_t)(((uint16_t)pkt[4] << 8) | pkt[5]); // QDCOUNT
    uint16_t an = (uint16_t)(((uint16_t)pkt[6] << 8) | pkt[7]); // ANCOUNT
    if (an == 0)
    {
        return EMBED_FALSE;
    }

    // Step over the question section: each entry is a QNAME then QTYPE + QCLASS. The name goes into
    // the borrow, and the walk drops it. The walk needs only the start of the fields from the decode.
    size_t off = PROTOCORE_DNS_HDR_LEN;
    char *name = (char *)DNS_RESOLVER_CTX(work)->name.buf;
    for (uint16_t q = 0; q < qd; q++)
    {
        DnsWireV.msg.pkt = pkt;
        DnsWireV.msg.len = len;
        DnsWireV.msg.off = off;
        DnsWireV.msg.out = name;
        DnsWireV.msg.out_cap = DNS_RESOLVER_CTX(work)->name.cap;
        DnsWireV.msg.allow_ptr = EMBED_TRUE;
        DnsWire.decode(work);
        if (!DnsWireV.ok)
        {
            return EMBED_FALSE;
        }
        off = DnsWireV.next;
        if (off + 4 > len)
        {
            return EMBED_FALSE;
        }
        off += 4;
    }

    // The first A record wins. A name with a CNAME to another name answers with both records, and the
    // address is the answer to the question of this resolver. Thus the walk steps over any other TYPE.
    for (uint16_t r = 0; r < an; r++)
    {
        DnsWireV.msg.pkt = pkt;
        DnsWireV.msg.len = len;
        DnsWireV.msg.off = off;
        DnsWireV.msg.out = name;
        DnsWireV.msg.out_cap = DNS_RESOLVER_CTX(work)->name.cap;
        DnsWireV.msg.allow_ptr = EMBED_TRUE;
        DnsWire.decode(work);
        if (!DnsWireV.ok)
        {
            return EMBED_FALSE;
        }
        off = DnsWireV.next;
        if (off + PROTOCORE_DNS_RR_FIXED > len)
        {
            return EMBED_FALSE;
        }
        uint16_t type = (uint16_t)(((uint16_t)pkt[off] << 8) | pkt[off + 1]);
        uint16_t cls = (uint16_t)(((uint16_t)pkt[off + 2] << 8) | pkt[off + 3]);
        uint16_t rdlen = (uint16_t)(((uint16_t)pkt[off + 8] << 8) | pkt[off + 9]);
        off += PROTOCORE_DNS_RR_FIXED;
        if (off + rdlen > len)
        {
            return EMBED_FALSE;
        }
        if (type == PROTOCORE_DNS_T_A && cls == PROTOCORE_DNS_C_IN && rdlen == PROTOCORE_DNS_A_RDLEN)
        {
            *out_ip = ((uint32_t)pkt[off] << 24) | ((uint32_t)pkt[off + 1] << 16) | ((uint32_t)pkt[off + 2] << 8) |
                      (uint32_t)pkt[off + 3];
            return EMBED_TRUE;
        }
        off += rdlen;
    }
    return EMBED_FALSE;
}

// ---------------------------------------------------------------------------
// The resolve
// ---------------------------------------------------------------------------

// The one time source (server/clock/clock.h). Clock.ms is where the last reading landed. Thus a
// caller that only reads it measures against whichever instant something else stamped. Take the
// reading, then report it. Above the split: both arms wait to a deadline.
static uint32_t dns_now(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms;
}

// Write the reported address: the host-order word, and its four octets in wire order (RFC 791 app. B).
// Every report goes through here. Thus ResolverV.u32 and ResolverV.ip always name one address.
static void resolved_store(uint32_t host_order)
{
    ResolverV.u32 = host_order;
    ResolverV.ip[0] = (uint8_t)(host_order >> 24); // cast: the top octet
    ResolverV.ip[1] = (uint8_t)(host_order >> 16); // cast: the second octet
    ResolverV.ip[2] = (uint8_t)(host_order >> 8);  // cast: the third octet
    ResolverV.ip[3] = (uint8_t)host_order;         // cast: the low octet
}

#if PROTOCORE_HAS_VENDOR_DNS_RESOLVER

// The marshal record: the name to resolve and the borrow its outcome lands in, carried onto the
// stack's own thread.
typedef struct
{
    protocore_net_call base;
    uint8_t *work; ///< the borrow this ask reads its region out of
    const char *host;
} DnsMarshal;

// The stack thread writes the two flags and the tick reads them. Thus each access is atomic.
static void flag_set(embed_atomic_u32 *flag, uint32_t value)
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = flag, .value = value);
}

static embed_bool flag_is_set(const embed_atomic_u32 *flag)
{
    return EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = flag) != 0u;
}

// The four network-order octets, read in wire order into a host-order word.
static uint32_t addr_host_order(const protocore_net_ip *a)
{
    const uint32_t net = protocore_net_ip4_u32(protocore_net_ip_as_v4(a));
    const uint8_t *b = (const uint8_t *)&net;
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

// The completion of the stack, on its own thread: it writes the address, then the flags that the tick
// of the caller reads. The flags are atomic. Thus the address write comes before them across that seam.
static void dns_found(const char *name, const protocore_net_ip *addr, void *arg)
{
    (void)name;
    // The stack fixes this signature. Thus the borrow rides across as the callback's argument.
    uint8_t *work = (uint8_t *)arg;
    if (addr != NULL)
    {
        DNS_RESOLVER_CTX(work)->addr = *addr;
        flag_set(&DNS_RESOLVER_CTX(work)->ok, 1u);
    }
    flag_set(&DNS_RESOLVER_CTX(work)->done, 1u);
}

// The ask, on the stack's own thread. A name the stack already holds completes inside this call.
static protocore_net_err dns_ask(protocore_net_call *c)
{
    DnsMarshal *m = (DnsMarshal *)c;
    protocore_net_err e = protocore_net_dns_resolve(m->host, &DNS_RESOLVER_CTX(m->work)->addr, dns_found, m->work);
    if (e == PROTOCORE_NET_OK) // the cache of the stack has it
    {
        flag_set(&DNS_RESOLVER_CTX(m->work)->ok, 1u);
        flag_set(&DNS_RESOLVER_CTX(m->work)->done, 1u);
    }
    else if (e != PROTOCORE_NET_ERR_INPROGRESS) // hard failure
    {
        flag_set(&DNS_RESOLVER_CTX(m->work)->done, 1u);
    }
    return PROTOCORE_NET_OK;
}

void protocore_resolver_resolve(uint8_t *work)
{
    resolved_store(0u);
    ResolverV.state = PROTOCORE_DNS_FAILED;
    const char *host = ResolverV.query.host;
    if (host == NULL)
    {
        return;
    }

    protocore_net_ip literal;
    if (protocore_net_ip_parse(host, &literal)) // dotted-quad fast path, no query
    {
        resolved_store(addr_host_order(&literal));
        ResolverV.state = PROTOCORE_DNS_READY;
        return;
    }

    // The query already out: the stack's callback ran, or the timer ran out.
    if (DNS_RESOLVER_CTX(work)->busy)
    {
        if (flag_is_set(&DNS_RESOLVER_CTX(work)->done))
        {
            DNS_RESOLVER_CTX(work)->busy = EMBED_FALSE;
            if (!flag_is_set(&DNS_RESOLVER_CTX(work)->ok))
            {
                return;
            }
            resolved_store(addr_host_order(&DNS_RESOLVER_CTX(work)->addr));
            ResolverV.state = PROTOCORE_DNS_READY;
            return;
        }
        if ((uint32_t)(dns_now() - DNS_RESOLVER_CTX(work)->timer) >= PROTOCORE_DNS_TIMEOUT_MS)
        {
            DNS_RESOLVER_CTX(work)->busy = EMBED_FALSE;
            return;
        }
        ResolverV.state = PROTOCORE_DNS_BUSY;
        return;
    }

    flag_set(&DNS_RESOLVER_CTX(work)->done, 0u);
    flag_set(&DNS_RESOLVER_CTX(work)->ok, 0u);
    DnsMarshal m;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &m, .val = 0, .bytes = sizeof(m));
    m.work = work;
    m.host = host;
    (void)protocore_net_call_marshal(dns_ask, &m.base);

    // The cache of the stack had it. Thus the callback ran inside the marshal, and there is nothing to wait for.
    if (flag_is_set(&DNS_RESOLVER_CTX(work)->done))
    {
        if (!flag_is_set(&DNS_RESOLVER_CTX(work)->ok))
        {
            return;
        }
        resolved_store(addr_host_order(&DNS_RESOLVER_CTX(work)->addr));
        ResolverV.state = PROTOCORE_DNS_READY;
        return;
    }
    DNS_RESOLVER_CTX(work)->busy = EMBED_TRUE;
    DNS_RESOLVER_CTX(work)->timer = dns_now();
    ResolverV.state = PROTOCORE_DNS_BUSY;
}

// Reports false and changes nothing. The nameserver list is the stack's, learned from DHCP.
void protocore_resolver_set_server(const uint8_t *work)
{
    (void)work;
    ResolverV.ok = EMBED_FALSE;
}

#else // the portable resolver

// Take the query borrow on first use.
static embed_bool client_bind(uint8_t *work)
{
    if (EMBED_CALL(spat.has_storage, SpatiumCfg, .span = DNS_RESOLVER_CTX(work)->tx))
    {
        return EMBED_TRUE;
    }
    if (!name_bind(work))
    {
        return EMBED_FALSE;
    }
    DNS_RESOLVER_CTX(work)->tx =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&dns_resolver_text_site.dns_resolver_text_cells,
                                                                   PROTOCORE_DNS_NAME_MAX + 32),
                   .cap = PROTOCORE_DNS_NAME_MAX + 32);
    return EMBED_CALL(spat.has_storage, SpatiumCfg, .span = DNS_RESOLVER_CTX(work)->tx);
}

// The nameserver to ask: the one that the stack holds, from a DHCPACK or from set_server. Where the stack holds none,
// PROTOCORE_DNS_SERVER. False where neither gives an address.
static embed_bool server_find(const uint8_t *work, protocore_ip *server)
{
    if (protocore_net_dns_server_get(server))
    {
        return EMBED_TRUE;
    }
    IpV.args.text = PROTOCORE_DNS_SERVER;
    IpV.args.out = server;
    Ip.parse(work);
    return IpV.ok;
}

// Take a response, on the drain of the listener. It is always armed, because busy applies only to the
// send side. Thus this runs with or without a query out. It ignores anything that does not parse as an
// answer to the query in flight. That query then continues to wait, and does not fail on it.
static void dns_reply(const uint8_t *data, size_t len, const struct protocore_udp_peer *peer, void *arg)
{
    (void)peer;
    // UdpListener sets this signature, and gives back the context of the listen. That context is
    // the borrow of the query in flight.
    uint8_t *work = (uint8_t *)arg;
    uint32_t ip = 0;
    if (answer_read(work, data, len, DNS_RESOLVER_CTX(work)->id, &ip))
    {
        DNS_RESOLVER_CTX(work)->answer = ip;
        DNS_RESOLVER_CTX(work)->done = EMBED_TRUE;
    }
}

// Drain the UDP rings. The tick of worker 0 does this where it runs. A client that blocks in a handler of worker 0
// stops that tick. A sketch that starts no server has no tick. In both cases the answer stays in its ring until this
// call takes it out.
static void answer_drain(void)
{
    Workers.running(protocore_worker_span());
    if (!WorkersV.ok || protocore_worker_is_bound(0))
    {
        UdpListener.poll(protocore_udp_listener_span());
    }
}

// The stack holds the nameserver. Thus the first server of the next DHCPACK takes its
// place again (RFC 2132 sec 3.8).
void protocore_resolver_set_server(const uint8_t *work)
{
    ResolverV.ok = EMBED_FALSE;
    const char *ip = ResolverV.server.ip;
    if (ip == NULL)
    {
        return;
    }
    protocore_ip server = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = ip;
    IpV.args.out = &server;
    Ip.parse(work);
    if (!IpV.ok)
    {
        return;
    }
    ResolverV.ok = (embed_bool)(protocore_net_dns_server_set(&server) == PROTOCORE_NET_OK);
}

void protocore_resolver_resolve(uint8_t *work)
{
    resolved_store(0u);
    ResolverV.state = PROTOCORE_DNS_FAILED;
    const char *host = ResolverV.query.host;
    if (host == NULL)
    {
        return;
    }

    protocore_ip literal = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = host;
    IpV.args.out = &literal;
    Ip.parse(work);
    if (IpV.ok) // a dotted quad answers itself, no query
    {
        resolved_store(((uint32_t)literal.bytes[0] << 24) | ((uint32_t)literal.bytes[1] << 16) |
                       ((uint32_t)literal.bytes[2] << 8) | (uint32_t)literal.bytes[3]);
        ResolverV.state = PROTOCORE_DNS_READY;
        return;
    }

    // The query already out: the response landed on the listener's drain, or the timer ran out.
    if (DNS_RESOLVER_CTX(work)->busy)
    {
        answer_drain();
        if (DNS_RESOLVER_CTX(work)->done)
        {
            DNS_RESOLVER_CTX(work)->busy = EMBED_FALSE;
            resolved_store(DNS_RESOLVER_CTX(work)->answer);
            ResolverV.state = PROTOCORE_DNS_READY;
            return;
        }
        if ((dns_now() - DNS_RESOLVER_CTX(work)->timer) >= PROTOCORE_DNS_TIMEOUT_MS)
        {
            DNS_RESOLVER_CTX(work)->busy = EMBED_FALSE;
            return;
        }
        ResolverV.state = PROTOCORE_DNS_BUSY;
        return;
    }

    protocore_ip server = {PROTOCORE_IP_NONE, {0}};
    if (!client_bind(work) || !server_find(work, &server))
    {
        return;
    }

    // The handler gets these bytes back. Thus the drain gets to the query of its answer.
    UdpListenerV.port = PROTOCORE_DNS_CLIENT_PORT;
    UdpListenerV.bind.handler = dns_reply;
    UdpListenerV.bind.handler_ctx = work;
    UdpListener.listen(protocore_udp_listener_span());
    if (!UdpListenerV.ok)
    {
        return;
    }

    // The ID ties the response to this query. It ticks. Thus two resolves in a row do not share one.
    DNS_RESOLVER_CTX(work)->id = (uint16_t)(dns_now() | 1u);
    DNS_RESOLVER_CTX(work)->answer = 0;
    DNS_RESOLVER_CTX(work)->done = EMBED_FALSE;
    size_t n = question_build(DNS_RESOLVER_CTX(work)->tx.buf, DNS_RESOLVER_CTX(work)->tx.cap,
                              DNS_RESOLVER_CTX(work)->id, host);
    if (n == 0)
    {
        return;
    }

    UdpListenerV.port = PROTOCORE_DNS_CLIENT_PORT;
    UdpListenerV.send_args.dst = &server;
    UdpListenerV.send_args.dst_port = PROTOCORE_DNS_PORT;
    UdpListenerV.send_args.data = DNS_RESOLVER_CTX(work)->tx.buf;
    UdpListenerV.send_args.len = n;
    UdpListener.sendto(protocore_udp_listener_span());
    if (!UdpListenerV.ok)
    {
        return;
    }
    DNS_RESOLVER_CTX(work)->busy = EMBED_TRUE;
    DNS_RESOLVER_CTX(work)->timer = dns_now();
    ResolverV.state = PROTOCORE_DNS_BUSY;
}

#endif // PROTOCORE_HAS_VENDOR_DNS_RESOLVER

// ---------------------------------------------------------------------------
// The bodies behind the table
// ---------------------------------------------------------------------------

void protocore_resolver_classify(const uint8_t *work)
{
    (void)work;
    ResolverV.cls = ip_class(ResolverV.addr.ip);
}

void protocore_resolver_verify(const uint8_t *work)
{
    (void)work;
    ResolverV.ok = ip_plausible(ResolverV.addr.ip);
}

void protocore_resolver_query_build(const uint8_t *work)
{
    (void)work;
    ResolverV.n = question_build(ResolverV.query.out, ResolverV.query.cap, ResolverV.query.id, ResolverV.query.host);
}

void protocore_resolver_answer_parse(uint8_t *work)
{
    uint32_t host_order = 0u;
    ResolverV.ok = answer_read(work, ResolverV.answer.pkt, ResolverV.answer.len, ResolverV.query.id, &host_order);
    resolved_store(host_order);
}

void protocore_resolver_resolve_verified(uint8_t *work)
{
    protocore_resolver_resolve(work);
    if (ResolverV.state != PROTOCORE_DNS_READY)
    {
        return;
    }
    if (!ip_plausible(ResolverV.u32))
    {
        resolved_store(0u);
        ResolverV.state = PROTOCORE_DNS_FAILED;
    }
}

void protocore_resolver_busy(uint8_t *work)
{
    ResolverV.ok = DNS_RESOLVER_CTX(work)->busy;
}

// Designated initializers: the position of a member in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
ResolverVars ResolverV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNS_RESOLVER
