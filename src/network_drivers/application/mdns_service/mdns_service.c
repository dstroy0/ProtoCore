// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mdns_service.c
 * @brief mDNS / DNS-SD advertisement implementation (PROTOCORE_ENABLE_MDNS).
 *
 * PROTOCORE_HAS_VENDOR_MDNS selects one of two backends. Where the SDK has a responder, this file drives it.
 * The other backend is the portable responder below, which answers over the UDP listener.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_MDNS

#include "mdns_service.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

EMBED_BEGIN_DECLS

// The includes of the two backends.
#if PROTOCORE_HAS_VENDOR_MDNS
#include "mdns.h" // the vendor's responder, driven through its own component API
#else
#include "cellularum_laboro/cellularum_laboro.h"               // cellul: the bounded text walks.
#include "network_drivers/application/dns/dns_wire/dns_wire.h" // The name codec.
#include "network_drivers/physical/physical/physical.h"        // Physical.egress_ip: the address of the A record.
#include "network_drivers/transport/udp/server/server.h"       // UdpListener: the bind of the group and the reply.
#include "proximus_operor/proximus_operor.h"                   // proxim.read: each field moves whole.
#endif

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_MDNS_SERVICE_BORROW persistent bytes
} MdnsServiceOwnCtx;
static MdnsServiceOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(mdns_service_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MDNS_SERVICE_BORROW));
LocusCarcerum(mdns_service_span_site, MMGR_MINIMUM_SECURITY(mdns_service_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_mdns_service_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&mdns_service_span_site.mdns_service_span_cells,
                                                                PROTOCORE_MDNS_SERVICE_BORROW);
    }
    return s_own.borrow;
}

#if PROTOCORE_HAS_VENDOR_MDNS

// The entries that this file calls before their definitions.

void protocore_mdns_service_add_service(embed_u8 *work);

void protocore_mdns_service_begin(embed_u8 *work)
{
    (void)work;
    const char *hostname = MdnsServiceV.begin_args.hostname;
    embed_u16 http_port = MdnsServiceV.begin_args.http_port;

    if (hostname == EMBED_NULL || hostname[0] == '\0')
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    if (mdns_init() != ESP_OK)
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    if (mdns_hostname_set(hostname) != ESP_OK)
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    // Advertise an HTTP service so browsers / DNS-SD tools discover the device.
    mdns_service_add(EMBED_NULL, "_http", "_tcp", http_port, EMBED_NULL, 0);
    MdnsServiceV.ok = EMBED_TRUE;
}

void protocore_mdns_service_txt(embed_u8 *work)
{
    (void)work;
    const char *key = MdnsServiceV.txt_args.key;
    const char *value = MdnsServiceV.txt_args.value;

    if (key == EMBED_NULL || value == EMBED_NULL)
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    // Attach a TXT key/value to the _http._tcp service (Bonjour browsers show it).
    MdnsServiceV.ok = mdns_service_txt_item_set("_http", "_tcp", key, value) == ESP_OK;
}

void protocore_mdns_service_add_service(embed_u8 *work)
{
    (void)work;
    const char *service_type = MdnsServiceV.add_service_args.service_type;
    const char *proto = MdnsServiceV.add_service_args.proto;
    embed_u16 port = MdnsServiceV.add_service_args.port;

    if (service_type == EMBED_NULL || proto == EMBED_NULL)
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    // Advertise an additional service, e.g. ("_https", "_tcp", 443).
    MdnsServiceV.ok = mdns_service_add(EMBED_NULL, service_type, proto, port, EMBED_NULL, 0) == ESP_OK;
}

#else // the portable responder

/** @brief The link-local multicast group and port every mDNS message uses (RFC 6762 sec 3). */
#define PROTOCORE_MDNS_GROUP "224.0.0.251"
#define PROTOCORE_MDNS_PORT 5353u

/** @brief RFC 6762 sec 11: the IP TTL of each mDNS response, multicast or unicast. */
#define PROTOCORE_MDNS_IP_TTL 255u

// The record types of DNS-SD (RFC 1035 sec 3.2.2, RFC 2782), and the QTYPE that asks for all of them.
#define PROTOCORE_MDNS_T_A 1u
#define PROTOCORE_MDNS_T_PTR 12u
#define PROTOCORE_MDNS_T_TXT 16u
#define PROTOCORE_MDNS_T_SRV 33u
#define PROTOCORE_MDNS_T_ANY 255u

// Class IN, and IN with the cache-flush bit a responder sets on a record it alone owns (RFC 6762
// sec 10.2). The shared PTRs never carry it; the host's A, SRV and TXT always do.
#define PROTOCORE_MDNS_C_IN 0x0001u
#define PROTOCORE_MDNS_C_FLUSH 0x8001u

/** @brief The QCLASS that asks for each class (RFC 1035 sec 3.2.5). */
#define PROTOCORE_MDNS_C_ANY 0x00FFu

// Seconds a resolver may cache each kind (RFC 6762 sec 10): a host record follows the address, a
// service record outlives it.
#define PROTOCORE_MDNS_TTL_HOST 120u
#define PROTOCORE_MDNS_TTL_SVC 4500u

/** @brief The longest TTL in the answer to a simple resolver, in seconds (RFC 6762 sec 6.7). */
#define MDNS_LEGACY_TTL_S 10u

/** @brief The octets of a DNS message header (RFC 1035 sec 4.1.1). */
#define MDNS_HEADER_LEN 12u

/** @brief The name every DNS-SD browser walks to enumerate what a host offers (RFC 6763 sec 9). */
#define PROTOCORE_MDNS_ENUM_NAME "_services._dns-sd._udp.local"

/** @brief The parent of every name this responder owns. */
#define PROTOCORE_MDNS_DOMAIN "local"

/** @brief One advertised service: its DNS-SD type, its transport, and the port it answers on. */
typedef struct
{
    char type[PROTOCORE_MDNS_LABEL_MAX];  ///< "_http"
    char proto[PROTOCORE_MDNS_LABEL_MAX]; ///< "_tcp" / "_udp"
    embed_u16 port;
    embed_bool used;
} MdnsSvc;

// The cellblock of the secure texts, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(
    mdns_service_text_cells,
    (PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MDNS_LABEL_MAX) + PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX) +
     PROTOCORE_CELLBLOCK_BYTES(EMBED_SIZEOF(MdnsSvc) * PROTOCORE_MDNS_MAX_SERVICES) +
     PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MDNS_TXT_MAX) + PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MDNS_TX_MAX) +
     PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX + 8) + PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX) +
     PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX) + PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX)));
LocusCarcerum(mdns_service_text_site, MMGR_MAXIMUM_SECURITY(mdns_service_text_cells));

// All mDNS responder state, owned by one instance (internal linkage): the borrows the responder
// works in, and how much TXT it holds. One named owner, unreachable cross-TU.
// The composition borrows are live only for the length of one handler call, and poll() runs the
// handler. Thus no two calls reach them at once.
typedef struct
{
    mmgr_span host; ///< the label alone, no domain
    mmgr_span fqdn; ///< "<host>.local", composed once by begin()
    mmgr_span svc;  ///< the MdnsSvc table
    mmgr_span txt;  ///< packed length-prefixed "key=value" strings
    embed_word txt_len;
    mmgr_span tx;        ///< the response
    mmgr_span rd;        ///< the data of one record
    mmgr_span qname;     ///< the name of the question
    mmgr_span svc_name;  ///< "<type>.<proto>.local"
    mmgr_span inst_name; ///< "<host>.<type>.<proto>.local"
    embed_bool legacy;   ///< the answer goes to a simple resolver (RFC 6762 sec 6.7)
    embed_bool cut;      ///< a record did not fit the answer
} MdnsCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define MDNS_SERVICE_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    MDNS_SERVICE_OFF_CTX + EMBED_SIZEOF(MdnsCtx) <= PROTOCORE_MDNS_SERVICE_BORROW,
    "PROTOCORE_MDNS_SERVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    MDNS_SERVICE_OFF_CTX % EMBED_ALIGNOF(MdnsCtx) == 0,
    "MDNS_SERVICE_OFF_CTX is not a multiple of alignof(MdnsCtx) - MDNS_SERVICE_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define MDNS_SERVICE_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const MdnsCtx *)(const void *)((w) + MDNS_SERVICE_OFF_CTX),                                 \
        default: (MdnsCtx *)(void *)((w) + MDNS_SERVICE_OFF_CTX))

// Take every borrow once and hold it for the life of the program. The table and the replies have the names of the
// device. Thus they come from the secure pool, whose release wipes. mdns_service_text_cells has the room of each of
// them, and only this function takes from it.
static void mdns_mem_bind(embed_u8 *work)
{
    if (EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->tx))
    {
        return;
    }
    MDNS_SERVICE_CTX(work)->host =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (embed_u8 *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                    PROTOCORE_MDNS_LABEL_MAX),
                   .cap = PROTOCORE_MDNS_LABEL_MAX);
    MDNS_SERVICE_CTX(work)->fqdn =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (embed_u8 *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                    PROTOCORE_DNS_NAME_MAX),
                   .cap = PROTOCORE_DNS_NAME_MAX);
    MDNS_SERVICE_CTX(work)->svc = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (embed_u8 *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                         EMBED_SIZEOF(MdnsSvc) * PROTOCORE_MDNS_MAX_SERVICES),
        .cap = EMBED_SIZEOF(MdnsSvc) * PROTOCORE_MDNS_MAX_SERVICES);
    MDNS_SERVICE_CTX(work)->txt =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (embed_u8 *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                    PROTOCORE_MDNS_TXT_MAX),
                   .cap = PROTOCORE_MDNS_TXT_MAX);
    MDNS_SERVICE_CTX(work)->tx = EMBED_CALL(spat.from, SpatiumCfg,
                                            .buf = (embed_u8 *)protocore_secure_persist_from(
                                                &mdns_service_text_site.mdns_service_text_cells, PROTOCORE_MDNS_TX_MAX),
                                            .cap = PROTOCORE_MDNS_TX_MAX);
    MDNS_SERVICE_CTX(work)->rd =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (embed_u8 *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                    PROTOCORE_DNS_NAME_MAX + 8),
                   .cap = PROTOCORE_DNS_NAME_MAX + 8);
    MDNS_SERVICE_CTX(work)->qname =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (embed_u8 *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                    PROTOCORE_DNS_NAME_MAX),
                   .cap = PROTOCORE_DNS_NAME_MAX);
    MDNS_SERVICE_CTX(work)->svc_name =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (embed_u8 *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                    PROTOCORE_DNS_NAME_MAX),
                   .cap = PROTOCORE_DNS_NAME_MAX);
    MDNS_SERVICE_CTX(work)->inst_name =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (embed_u8 *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                    PROTOCORE_DNS_NAME_MAX),
                   .cap = PROTOCORE_DNS_NAME_MAX);
}

/** @brief Service @p i, over the borrow that holds the table. */
static MdnsSvc *mdns_svc(embed_u8 *work, embed_word i)
{
    return &((MdnsSvc *)(void *)MDNS_SERVICE_CTX(work)->svc.buf)[i]; // the pool aligns the cell
}

/** @brief A borrowed span read as the dotted name it holds. */
static char *mdns_str(mmgr_span s)
{
    return (char *)s.buf;
}

EMBED_STATIC_ASSERT(3u * PROTOCORE_MDNS_LABEL_MAX + EMBED_SIZEOF(PROTOCORE_MDNS_DOMAIN) <= PROTOCORE_DNS_NAME_MAX,
                    "PROTOCORE_DNS_NAME_MAX is short of <host>.<type>.<proto>.local - raise it, or lower"
                    " PROTOCORE_MDNS_LABEL_MAX");

// Append @p s to the dotted name in @p out as one more label, and report the new length. The assert above proves the
// room.
static embed_word name_append(char *out, embed_word n, const char *s)
{
    if (s == EMBED_NULL)
    {
        return n; // a part the caller left out is simply not a label
    }
    if (n != 0)
    {
        out[n] = '.';
        n++;
    }
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = PROTOCORE_MDNS_LABEL_MAX);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + n, .at = s, .size = len);
    n += len;
    out[n] = '\0';
    return n;
}

// Compose "<a>.<b>.<c>.local" into @p out, which has PROTOCORE_DNS_NAME_MAX octets. It skips a null part.
static void name_of(char *out, const char *a, const char *b, const char *c)
{
    embed_word n = name_append(out, 0, a);
    n = name_append(out, n, b);
    n = name_append(out, n, c);
    (void)name_append(out, n, PROTOCORE_MDNS_DOMAIN);
}

// True when "<a>.<b>.local" can go on the wire. Each part has a length that its field holds, and no label of the name
// is empty (RFC 1035 sec 3.1). @p b can be EMBED_NULL.
static embed_bool name_is_sound(embed_u8 *work, const char *a, const char *b)
{
    const char *const parts[2] = {a, b != EMBED_NULL ? b : a};
    for (embed_word i = 0; i < 2u; i++)
    {
        const embed_word len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = parts[i], .cap = PROTOCORE_MDNS_LABEL_MAX);
        if (len == 0 || len >= PROTOCORE_MDNS_LABEL_MAX)
        {
            return EMBED_FALSE;
        }
    }
    name_of(mdns_str(MDNS_SERVICE_CTX(work)->svc_name), a, b, EMBED_NULL);
    DnsWireV.text.dotted = mdns_str(MDNS_SERVICE_CTX(work)->svc_name);
    DnsWireV.text.out = MDNS_SERVICE_CTX(work)->rd.buf;
    DnsWireV.text.out_cap = MDNS_SERVICE_CTX(work)->rd.cap;
    DnsWire.encode(work);
    return (embed_bool)(DnsWireV.n != 0);
}

// RFC 6762 sec 6.7: "the cache-flush bit described in Section 10.2, "Announcements to Flush Outdated Cache Entries",
// MUST NOT be set in legacy unicast responses."
static embed_u16 class_of(const embed_u8 *work, embed_u16 cls)
{
    return MDNS_SERVICE_CTX(work)->legacy ? PROTOCORE_MDNS_C_IN : cls;
}

// RFC 6762 sec 6.7: "The resource record TTL given in a legacy unicast response SHOULD NOT be greater than ten
// seconds".
static embed_u32 ttl_of(const embed_u8 *work, embed_u32 ttl)
{
    return (MDNS_SERVICE_CTX(work)->legacy && ttl > MDNS_LEGACY_TTL_S) ? MDNS_LEGACY_TTL_S : ttl;
}

// Write one resource record: the owner name, then type / class / ttl / rdlength / rdata. False when
// the record does not fit the rest of the buffer.
static embed_bool rr_write(embed_u8 *out, embed_word cap, embed_word *n, const char *owner, embed_u16 type,
                           embed_u16 cls, embed_u32 ttl, const embed_u8 *rdata, embed_word rdlen)
{
    embed_word p = *n;
    DnsWireV.text.dotted = owner;
    DnsWireV.text.out = out + p;
    DnsWireV.text.out_cap = cap - p;
    DnsWire.encode(protocore_mdns_service_span());
    embed_word w = DnsWireV.n;
    if (w == 0)
    {
        return EMBED_FALSE;
    }
    p += w;
    if (p + 10 + rdlen > cap)
    {
        return EMBED_FALSE;
    }
    out[p] = (embed_u8)(type >> 8);
    p++;
    out[p] = (embed_u8)type;
    p++;
    out[p] = (embed_u8)(cls >> 8);
    p++;
    out[p] = (embed_u8)cls;
    p++;
    out[p] = (embed_u8)(ttl >> 24);
    p++;
    out[p] = (embed_u8)(ttl >> 16);
    p++;
    out[p] = (embed_u8)(ttl >> 8);
    p++;
    out[p] = (embed_u8)ttl;
    p++;
    out[p] = (embed_u8)(rdlen >> 8);
    p++;
    out[p] = (embed_u8)rdlen;
    p++;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + p, .at = rdata, .size = rdlen);
    p += rdlen;
    *n = p;
    return EMBED_TRUE;
}

// Append one record to the answer, in the form that its reader needs. The result is the count of the records.
static embed_u16 rr_put(embed_u8 *work, embed_word *n, const char *owner, embed_u16 type, embed_u16 cls, embed_u32 ttl,
                        const embed_u8 *rdata, embed_word rdlen)
{
    MdnsCtx *const ctx = MDNS_SERVICE_CTX(work);
    if (!rr_write(ctx->tx.buf, ctx->tx.cap, n, owner, type, class_of(work, cls), ttl_of(work, ttl), rdata, rdlen))
    {
        ctx->cut = EMBED_TRUE;
        return 0u;
    }
    return 1u;
}

// The A record for this host, when the interface has an address to advertise. A responder with no
// address does not answer, because 0.0.0.0 names no host.
static embed_u16 put_a(embed_u8 *work, embed_word *n)
{
    Physical.egress_ip(protocore_physical_span());
    embed_u32 ip = PhysicalV.u32;
    if (ip == 0)
    {
        return 0;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = MDNS_SERVICE_CTX(work)->rd.buf, .at = &ip,
               .size = 4); // network order already, as the stack keeps it
    return rr_put(work, n, mdns_str(MDNS_SERVICE_CTX(work)->fqdn), PROTOCORE_MDNS_T_A, PROTOCORE_MDNS_C_FLUSH,
                  PROTOCORE_MDNS_TTL_HOST, MDNS_SERVICE_CTX(work)->rd.buf, 4);
}

// SRV: priority, weight, port, then the target host name (RFC 2782).
static embed_u16 put_srv(embed_u8 *work, const MdnsSvc *s, embed_word *n)
{
    embed_u8 *rd = MDNS_SERVICE_CTX(work)->rd.buf;
    rd[0] = 0;
    rd[1] = 0;
    rd[2] = 0;
    rd[3] = 0;
    rd[4] = (embed_u8)(s->port >> 8);
    rd[5] = (embed_u8)s->port;
    DnsWireV.text.dotted = mdns_str(MDNS_SERVICE_CTX(work)->fqdn);
    DnsWireV.text.out = rd + 6;
    DnsWireV.text.out_cap = MDNS_SERVICE_CTX(work)->rd.cap - 6;
    DnsWire.encode(work); // begin() proved that this name goes on the wire
    embed_word w = DnsWireV.n;
    return rr_put(work, n, mdns_str(MDNS_SERVICE_CTX(work)->inst_name), PROTOCORE_MDNS_T_SRV, PROTOCORE_MDNS_C_FLUSH,
                  PROTOCORE_MDNS_TTL_HOST, rd, 6 + w);
}

// TXT: the packed key=value strings, or one empty string where the service has none. The data of a DNS-SD TXT always
// has one octet or more (RFC 6763 sec 6.1).
static embed_u16 put_txt(embed_u8 *work, embed_word *n)
{
    const embed_u8 *rd = MDNS_SERVICE_CTX(work)->txt.buf;
    embed_word rdlen = MDNS_SERVICE_CTX(work)->txt_len;
    if (rdlen == 0)
    {
        MDNS_SERVICE_CTX(work)->rd.buf[0] = 0;
        rd = MDNS_SERVICE_CTX(work)->rd.buf;
        rdlen = 1;
    }
    return rr_put(work, n, mdns_str(MDNS_SERVICE_CTX(work)->inst_name), PROTOCORE_MDNS_T_TXT, PROTOCORE_MDNS_C_FLUSH,
                  PROTOCORE_MDNS_TTL_SVC, rd, rdlen);
}

// A PTR whose rdata is one name.
static embed_u16 put_ptr(embed_u8 *work, const char *owner, const char *target, embed_word *n)
{
    DnsWireV.text.dotted = target;
    DnsWireV.text.out = MDNS_SERVICE_CTX(work)->rd.buf;
    DnsWireV.text.out_cap = MDNS_SERVICE_CTX(work)->rd.cap;
    DnsWire.encode(work); // begin() and add_service() proved each part of this name
    embed_word w = DnsWireV.n;
    return rr_put(work, n, owner, PROTOCORE_MDNS_T_PTR, PROTOCORE_MDNS_C_IN, PROTOCORE_MDNS_TTL_SVC,
                  MDNS_SERVICE_CTX(work)->rd.buf, w);
}

// True when a question of @p qtype asks for @p want.
static embed_bool wants(embed_u16 qtype, embed_u16 want)
{
    return qtype == want || qtype == PROTOCORE_MDNS_T_ANY;
}

// Append every record this responder owns that answers @p qname / @p qtype, and report how many.
static embed_u16 answer_for(embed_u8 *work, const char *qname, embed_u16 qtype, embed_word *n)
{
    embed_u16 added = 0;

    DnsWireV.cmp.a = qname;
    DnsWireV.cmp.b = mdns_str(MDNS_SERVICE_CTX(work)->fqdn);
    DnsWire.eq(work);
    if (DnsWireV.ok && wants(qtype, PROTOCORE_MDNS_T_A))
    {
        added += put_a(work, n);
    }

    for (embed_word i = 0; i < PROTOCORE_MDNS_MAX_SERVICES; i++)
    {
        const MdnsSvc *s = mdns_svc(work, i);
        if (!s->used)
        {
            continue;
        }
        name_of(mdns_str(MDNS_SERVICE_CTX(work)->svc_name), s->type, s->proto, EMBED_NULL);
        name_of(mdns_str(MDNS_SERVICE_CTX(work)->inst_name), mdns_str(MDNS_SERVICE_CTX(work)->host), s->type, s->proto);
        // The enumeration name gives the types, and it does not give the instances.
        DnsWireV.cmp.a = qname;
        DnsWireV.cmp.b = PROTOCORE_MDNS_ENUM_NAME;
        DnsWire.eq(work);
        if (DnsWireV.ok && wants(qtype, PROTOCORE_MDNS_T_PTR))
        {
            added += put_ptr(work, PROTOCORE_MDNS_ENUM_NAME, mdns_str(MDNS_SERVICE_CTX(work)->svc_name), n);
        }
        DnsWireV.cmp.a = qname;
        DnsWireV.cmp.b = mdns_str(MDNS_SERVICE_CTX(work)->svc_name);
        DnsWire.eq(work);
        if (DnsWireV.ok && wants(qtype, PROTOCORE_MDNS_T_PTR))
        {
            added += put_ptr(work, mdns_str(MDNS_SERVICE_CTX(work)->svc_name),
                             mdns_str(MDNS_SERVICE_CTX(work)->inst_name), n);
        }
        DnsWireV.cmp.a = qname;
        DnsWireV.cmp.b = mdns_str(MDNS_SERVICE_CTX(work)->inst_name);
        DnsWire.eq(work);
        if (DnsWireV.ok)
        {
            if (wants(qtype, PROTOCORE_MDNS_T_SRV))
            {
                added += put_srv(work, s, n);
            }
            if (wants(qtype, PROTOCORE_MDNS_T_TXT))
            {
                added += put_txt(work, n);
            }
        }
    }
    return added;
}

// Read the question at @p off into the qname buffer. The result is the offset of the next question, or 0 for a question
// that is not whole. After a malformed question, nothing tells where the next one starts.
static embed_word question_read(embed_u8 *work, const embed_u8 *data, embed_word len, embed_word off, embed_u16 *qtype,
                                embed_u16 *qclass)
{
    DnsWireV.msg.pkt = data;
    DnsWireV.msg.len = len;
    DnsWireV.msg.off = off;
    DnsWireV.msg.out = mdns_str(MDNS_SERVICE_CTX(work)->qname);
    DnsWireV.msg.out_cap = MDNS_SERVICE_CTX(work)->qname.cap;
    DnsWireV.msg.allow_ptr = EMBED_TRUE;
    DnsWire.decode(work);
    const embed_word at = DnsWireV.next;
    if (!DnsWireV.ok || at + 4 > len)
    {
        return 0u;
    }
    *qtype = (embed_u16)(((embed_u16)data[at] << 8) | data[at + 1]);
    // RFC 6762 sec 5.4: the top bit of the class asks for a unicast answer, and it is not a part of the class.
    *qclass = (embed_u16)((((embed_u32)data[at + 2] << 8) | data[at + 3]) & 0x7FFFu);
    return at + 4u;
}

// The offset behind the @p count questions of the query, or 0 when one of them is malformed.
static embed_word questions_end(embed_u8 *work, const embed_u8 *data, embed_word len, embed_u16 count)
{
    embed_word off = MDNS_HEADER_LEN;
    for (embed_u16 q = 0; q < count; q++)
    {
        embed_u16 qtype = 0u;
        embed_u16 qclass = 0u;
        off = question_read(work, data, len, off, &qtype, &qclass);
        if (off == 0u)
        {
            return 0u;
        }
    }
    return off;
}

// Write the head of the answer. The result is its length, or 0 when the answer has no room for it. A multicast answer
// has no id and repeats no question. It sets QR and AA (RFC 6762 sec 18).
//
// RFC 6762 sec 6.7: "This unicast response MUST be a conventional unicast response as would be generated by a
// conventional Unicast DNS server; for example, it MUST repeat the query ID and the question given in the query
// message." The question stays at its offset. Thus a compression pointer in it is still right.
static embed_word response_head(embed_u8 *work, const embed_u8 *data, embed_word questions)
{
    embed_u8 *const tx = MDNS_SERVICE_CTX(work)->tx.buf;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = tx, .val = 0u, .bytes = MDNS_HEADER_LEN);
    tx[2] = 0x84u;
    if (!MDNS_SERVICE_CTX(work)->legacy)
    {
        return MDNS_HEADER_LEN;
    }
    if (questions > MDNS_SERVICE_CTX(work)->tx.cap)
    {
        return 0u;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = tx, .at = data, .size = questions);
    tx[2] = (embed_u8)(0x84u | (data[2] & 0x01u)); // QR and AA, and the RD of the query (RFC 1035 sec 4.1.1)
    tx[3] = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = tx + 6, .val = 0u, .bytes = MDNS_HEADER_LEN - 6u);
    return questions;
}

// Send the answer. It goes to the group. Thus every resolver on the link updates its cache from it (RFC 6762 sec 6).
//
// RFC 6762 sec 6.7: "In this case, the Multicast DNS responder MUST send a UDP response directly back to the querier,
// via unicast, to the query packet's source IP address and port."
static void response_send(embed_u8 *work, const struct protocore_udp_peer *peer, embed_word n)
{
    UdpListenerV.send_args.data = MDNS_SERVICE_CTX(work)->tx.buf;
    UdpListenerV.send_args.len = n;
    if (MDNS_SERVICE_CTX(work)->legacy)
    {
        UdpListenerV.peer_args.peer = peer;
        UdpListener.reply(protocore_udp_listener_span());
        return;
    }
    protocore_ip group = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = PROTOCORE_MDNS_GROUP;
    IpV.args.out = &group;
    Ip.parse(work);
    UdpListenerV.port = PROTOCORE_MDNS_PORT;
    UdpListenerV.send_args.dst = &group;
    UdpListenerV.send_args.dst_port = PROTOCORE_MDNS_PORT;
    UdpListener.sendto(protocore_udp_listener_span());
}

// Answer each question the query carries. RFC 6762 sec 6.7: a query from a port other than 5353 comes from a simple
// resolver, which does not read the group.
static void mdns_udp_handler(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *ctx)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_mdns_service_span();

    (void)ctx;
    if (len < MDNS_HEADER_LEN)
    {
        return;
    }
    if ((data[2] & 0x80u) != 0)
    {
        return; // This is a response, and this responder has no cache.
    }
    const embed_u16 qd = (embed_u16)(((embed_u16)data[4] << 8) | data[5]);
    embed_u16 port = 0u;
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.peer_args.ip_out = (char *)MDNS_SERVICE_CTX(work)->rd.buf; // the text has no use here
    UdpListenerV.peer_args.ip_cap = MDNS_SERVICE_CTX(work)->rd.cap;
    UdpListenerV.peer_args.port_out = &port;
    UdpListener.peer_addr(protocore_udp_listener_span());
    MDNS_SERVICE_CTX(work)->legacy = (embed_bool)(port != PROTOCORE_MDNS_PORT);
    MDNS_SERVICE_CTX(work)->cut = EMBED_FALSE;
    const embed_word questions = questions_end(work, data, len, qd);
    embed_word n = questions != 0u ? response_head(work, data, questions) : 0u;
    if (n == 0u)
    {
        return;
    }

    embed_u16 an = 0;
    embed_word off = MDNS_HEADER_LEN;
    for (embed_u16 q = 0; q < qd; q++)
    {
        embed_u16 qtype = 0u;
        embed_u16 qclass = 0u;
        off = question_read(work, data, len, off, &qtype, &qclass);
        if (qclass == PROTOCORE_MDNS_C_IN || qclass == PROTOCORE_MDNS_C_ANY)
        {
            an += answer_for(work, mdns_str(MDNS_SERVICE_CTX(work)->qname), qtype, &n);
        }
    }
    if (an == 0)
    {
        return; // No question names a record of this host.
    }
    embed_u8 *const tx = MDNS_SERVICE_CTX(work)->tx.buf;
    tx[6] = (embed_u8)(an >> 8);
    tx[7] = (embed_u8)an;
    if (MDNS_SERVICE_CTX(work)->legacy && MDNS_SERVICE_CTX(work)->cut)
    {
        tx[2] |= 0x02u; // TC: a conventional server tells that records are absent (RFC 1035 sec 4.1.1)
    }
    response_send(work, peer, n);
}

// Copy @p src into the field @p dst of PROTOCORE_MDNS_LABEL_MAX octets. name_is_sound() proved that it fits whole.
static void label_set(char *dst, const char *src)
{
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = dst, .src = src, .cap = PROTOCORE_MDNS_LABEL_MAX);
}

void protocore_mdns_service_add_service(embed_u8 *work)
{
    const char *service_type = MdnsServiceV.add_service_args.service_type;
    const char *proto = MdnsServiceV.add_service_args.proto;
    embed_u16 port = MdnsServiceV.add_service_args.port;

    MdnsServiceV.ok = EMBED_FALSE;
    if (service_type == EMBED_NULL || proto == EMBED_NULL)
    {
        return;
    }
    mdns_mem_bind(work);
    if (!name_is_sound(work, service_type, proto))
    {
        return; // a cut or an empty label would advertise a name that nothing resolves
    }
    for (embed_word i = 0; i < PROTOCORE_MDNS_MAX_SERVICES; i++)
    {
        MdnsSvc *s = mdns_svc(work, i);
        if (s->used)
        {
            continue;
        }
        label_set(s->type, service_type);
        label_set(s->proto, proto);
        s->port = port;
        s->used = EMBED_TRUE;
        MdnsServiceV.ok = EMBED_TRUE;
        return;
    }
    // The table is full.
}

void protocore_mdns_service_txt(embed_u8 *work)
{
    const char *key = MdnsServiceV.txt_args.key;
    const char *value = MdnsServiceV.txt_args.value;

    MdnsServiceV.ok = EMBED_FALSE;
    if (key == EMBED_NULL || value == EMBED_NULL)
    {
        return;
    }
    mdns_mem_bind(work);
    embed_u8 *txt = MDNS_SERVICE_CTX(work)->txt.buf;
    embed_word kl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = MDNS_SERVICE_CTX(work)->txt.cap);
    embed_word vl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = MDNS_SERVICE_CTX(work)->txt.cap);
    embed_word entry = kl + 1 + vl; // "key=value"
    if (kl == 0 || entry > 255 || MDNS_SERVICE_CTX(work)->txt_len + 1 + entry > MDNS_SERVICE_CTX(work)->txt.cap ||
        EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = key, .cap = kl, .byte = (embed_u8)'=') != EMBED_NULL)
    {
        return; // RFC 6763 sec 6.4: the first '=' ends the key, and no key is empty
    }
    embed_word n = MDNS_SERVICE_CTX(work)->txt_len;
    txt[n] = (embed_u8)entry; // each string carries its own length (RFC 6763 sec 6.1)
    n++;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = txt + n, .at = key, .size = kl);
    n += kl;
    txt[n] = '=';
    n++;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = txt + n, .at = value, .size = vl);
    n += vl;
    MDNS_SERVICE_CTX(work)->txt_len = n;
    MdnsServiceV.ok = EMBED_TRUE;
}

void protocore_mdns_service_begin(embed_u8 *work)
{
    const char *hostname = MdnsServiceV.begin_args.hostname;
    embed_u16 http_port = MdnsServiceV.begin_args.http_port;

    MdnsServiceV.ok = EMBED_FALSE;
    if (hostname == EMBED_NULL)
    {
        return;
    }
    mdns_mem_bind(work);
    if (!name_is_sound(work, hostname, EMBED_NULL))
    {
        return;
    }
    label_set(mdns_str(MDNS_SERVICE_CTX(work)->host), hostname);
    name_of(mdns_str(MDNS_SERVICE_CTX(work)->fqdn), mdns_str(MDNS_SERVICE_CTX(work)->host), EMBED_NULL, EMBED_NULL);
    for (embed_word i = 0; i < PROTOCORE_MDNS_MAX_SERVICES; i++)
    {
        mdns_svc(work, i)->used = EMBED_FALSE;
    }
    MDNS_SERVICE_CTX(work)->txt_len = 0;
    MdnsServiceV.add_service_args.service_type = "_http";
    MdnsServiceV.add_service_args.proto = "_tcp";
    MdnsServiceV.add_service_args.port = http_port;
    protocore_mdns_service_add_service(work); // the table is empty, and thus it takes this service
    UdpListenerV.port = PROTOCORE_MDNS_PORT;
    UdpListenerV.bind.handler = mdns_udp_handler;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListenerV.bind.group_ip = PROTOCORE_MDNS_GROUP;
    UdpListenerV.bind.multicast_ttl = PROTOCORE_MDNS_IP_TTL;
    UdpListener.listen_multicast(protocore_udp_listener_span());
    MdnsServiceV.ok = UdpListenerV.ok;
}

#endif // PROTOCORE_HAS_VENDOR_MDNS

/** @brief The operands and the outcome. */
MdnsServiceVars MdnsServiceV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MDNS
