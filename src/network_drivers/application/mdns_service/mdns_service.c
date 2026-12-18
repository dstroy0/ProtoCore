// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mdns_service.c
 * @brief mDNS / DNS-SD advertisement implementation (PROTOCORE_ENABLE_MDNS).
 *
 * Two backends behind one API, picked by PROTOCORE_HAS_VENDOR_MDNS: the vendor's own responder where the
 * SDK ships one, and otherwise the portable responder below, which answers over the UDP listener
 * like every other datagram service in the tree.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_MDNS

#include "mdns_service.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

EMBED_BEGIN_DECLS

// Both backends' includes, ahead of either backend's code: what a translation unit reaches for is
// stated once at its top, whichever arm the capability selects.
#if PROTOCORE_HAS_VENDOR_MDNS
#include "mdns.h" // the vendor's responder, driven through its own component API
#else
#include "cellularum_laboro/cellularum_laboro.h"               // str: the bounded-run walks
#include "network_drivers/application/dns/dns_wire/dns_wire.h" // the name codec both DNS halves share
#include "network_drivers/physical/physical/physical.h"        // Physical.egress_ip: the address the A record carries
#include "network_drivers/transport/udp/server/server.h"       // UdpListener: the 5353 group bind and the reply
#include "proximus_operor/proximus_operor.h"                   // proxim.read: every field moves whole
#endif

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_MDNS_SERVICE_BORROW persistent bytes
} MdnsServiceOwnCtx;
static MdnsServiceOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(mdns_service_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MDNS_SERVICE_BORROW));
LocusCarcerum(mdns_service_span_site, MMGR_MINIMUM_SECURITY(mdns_service_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_mdns_service_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&mdns_service_span_site.mdns_service_span_cells,
                                                             PROTOCORE_MDNS_SERVICE_BORROW);
    }
    return s_own.span;
}

#if PROTOCORE_HAS_VENDOR_MDNS

// The entries that this file calls before their definitions.

void protocore_mdns_service_add_service(uint8_t *work);

void protocore_mdns_service_begin(uint8_t *work)
{
    (void)work;
    const char *hostname = MdnsServiceV.begin_args.hostname;
    uint16_t http_port = MdnsServiceV.begin_args.http_port;

    if (hostname == NULL || hostname[0] == '\0')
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
    mdns_service_add(NULL, "_http", "_tcp", http_port, NULL, 0);
    MdnsServiceV.ok = EMBED_TRUE;
}

void protocore_mdns_service_txt(uint8_t *work)
{
    (void)work;
    const char *key = MdnsServiceV.txt_args.key;
    const char *value = MdnsServiceV.txt_args.value;

    if (key == NULL || value == NULL)
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    // Attach a TXT key/value to the _http._tcp service (Bonjour browsers show it).
    MdnsServiceV.ok = mdns_service_txt_item_set("_http", "_tcp", key, value) == ESP_OK;
}

void protocore_mdns_service_add_service(uint8_t *work)
{
    (void)work;
    const char *service_type = MdnsServiceV.add_service_args.service_type;
    const char *proto = MdnsServiceV.add_service_args.proto;
    uint16_t port = MdnsServiceV.add_service_args.port;

    if (service_type == NULL || proto == NULL)
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    // Advertise an additional service, e.g. ("_https", "_tcp", 443).
    MdnsServiceV.ok = mdns_service_add(NULL, service_type, proto, port, NULL, 0) == ESP_OK;
}

#else // the portable responder

/** @brief The link-local multicast group and port every mDNS message uses (RFC 6762 sec 3). */
#define PROTOCORE_MDNS_GROUP "224.0.0.251"
#define PROTOCORE_MDNS_PORT 5353u

/** @brief RFC 6762 sec 11: the IP TTL of each mDNS response, multicast or unicast. */
#define PROTOCORE_MDNS_IP_TTL 255u

// The record types DNS-SD is built from (RFC 1035 sec 3.2.2, RFC 2782), and the QTYPE that asks for
// all of them.
#define PROTOCORE_MDNS_T_A 1u
#define PROTOCORE_MDNS_T_PTR 12u
#define PROTOCORE_MDNS_T_TXT 16u
#define PROTOCORE_MDNS_T_SRV 33u
#define PROTOCORE_MDNS_T_ANY 255u

// Class IN, and IN with the cache-flush bit a responder sets on a record it alone owns (RFC 6762
// sec 10.2). The shared PTRs never carry it; the host's A, SRV and TXT always do.
#define PROTOCORE_MDNS_C_IN 0x0001u
#define PROTOCORE_MDNS_C_FLUSH 0x8001u

// Seconds a resolver may cache each kind (RFC 6762 sec 10): a host record follows the address, a
// service record outlives it.
#define PROTOCORE_MDNS_TTL_HOST 120u
#define PROTOCORE_MDNS_TTL_SVC 4500u

/** @brief The name every DNS-SD browser walks to enumerate what a host offers (RFC 6763 sec 9). */
#define PROTOCORE_MDNS_ENUM_NAME "_services._dns-sd._udp.local"

/** @brief The parent of every name this responder owns. */
#define PROTOCORE_MDNS_DOMAIN "local"

/** @brief One advertised service: its DNS-SD type, its transport, and the port it answers on. */
typedef struct
{
    char type[PROTOCORE_MDNS_LABEL_MAX];  ///< "_http"
    char proto[PROTOCORE_MDNS_LABEL_MAX]; ///< "_tcp" / "_udp"
    uint16_t port;
    embed_bool used;
} MdnsSvc;

// The cellblock of the secure texts, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(
    mdns_service_text_cells,
    (PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MDNS_LABEL_MAX) + PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX) +
     PROTOCORE_CELLBLOCK_BYTES(sizeof(MdnsSvc) * PROTOCORE_MDNS_MAX_SERVICES) +
     PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MDNS_TXT_MAX) + PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MDNS_TX_MAX) +
     PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX + 8) + PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX) +
     PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX) + PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_NAME_MAX)));
LocusCarcerum(mdns_service_text_site, MMGR_MAXIMUM_SECURITY(mdns_service_text_cells));

// All mDNS responder state, owned by one instance (internal linkage): the borrows the responder
// works in, how much TXT it holds, and whether it is bound. One named owner, unreachable cross-TU.
// The composition borrows are live only for the length of one handler call, and poll() runs the
// handler. Thus no two calls reach them at once.
typedef struct
{
    mmgr_span host; ///< the label alone, no domain
    mmgr_span fqdn; ///< "<host>.local", composed once by begin()
    mmgr_span svc;  ///< the MdnsSvc table
    mmgr_span txt;  ///< packed length-prefixed "key=value" strings
    size_t txt_len;
    mmgr_span tx;        ///< the response being composed
    mmgr_span rd;        ///< rdata staged for the record being written
    mmgr_span qname;     ///< the question being answered
    mmgr_span svc_name;  ///< "<type>.<proto>.local"
    mmgr_span inst_name; ///< "<host>.<type>.<proto>.local"
    embed_bool running;
} MdnsCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define MDNS_SERVICE_OFF_CTX 0u
static_assert(MDNS_SERVICE_OFF_CTX + sizeof(MdnsCtx) <= PROTOCORE_MDNS_SERVICE_BORROW,
              "PROTOCORE_MDNS_SERVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(
    MDNS_SERVICE_OFF_CTX % _Alignof(MdnsCtx) == 0,
    "MDNS_SERVICE_OFF_CTX is not a multiple of alignof(MdnsCtx) - MDNS_SERVICE_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define MDNS_SERVICE_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const MdnsCtx *)(const void *)((w) + MDNS_SERVICE_OFF_CTX),                                  \
        default: (MdnsCtx *)(void *)((w) + MDNS_SERVICE_OFF_CTX))

// Take every borrow once and hold it for the life of the program. A responder answers for the names
// the device is reached by. Thus its table and the replies it composes come from the secure pool,
// whose release wipes. False when the pool cannot cover them; begin() fails closed on that.
static embed_bool mdns_mem_bind(uint8_t *work)
{
    if (EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->tx))
    {
        return EMBED_TRUE;
    }
    MDNS_SERVICE_CTX(work)->host =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                   PROTOCORE_MDNS_LABEL_MAX),
                   .cap = PROTOCORE_MDNS_LABEL_MAX);
    MDNS_SERVICE_CTX(work)->fqdn =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                   PROTOCORE_DNS_NAME_MAX),
                   .cap = PROTOCORE_DNS_NAME_MAX);
    MDNS_SERVICE_CTX(work)->svc =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                   sizeof(MdnsSvc) * PROTOCORE_MDNS_MAX_SERVICES),
                   .cap = sizeof(MdnsSvc) * PROTOCORE_MDNS_MAX_SERVICES);
    MDNS_SERVICE_CTX(work)->txt =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                   PROTOCORE_MDNS_TXT_MAX),
                   .cap = PROTOCORE_MDNS_TXT_MAX);
    MDNS_SERVICE_CTX(work)->tx = EMBED_CALL(spat.from, SpatiumCfg,
                                            .buf = (uint8_t *)protocore_secure_persist_from(
                                                &mdns_service_text_site.mdns_service_text_cells, PROTOCORE_MDNS_TX_MAX),
                                            .cap = PROTOCORE_MDNS_TX_MAX);
    MDNS_SERVICE_CTX(work)->rd =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                   PROTOCORE_DNS_NAME_MAX + 8),
                   .cap = PROTOCORE_DNS_NAME_MAX + 8);
    MDNS_SERVICE_CTX(work)->qname =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                   PROTOCORE_DNS_NAME_MAX),
                   .cap = PROTOCORE_DNS_NAME_MAX);
    MDNS_SERVICE_CTX(work)->svc_name =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                   PROTOCORE_DNS_NAME_MAX),
                   .cap = PROTOCORE_DNS_NAME_MAX);
    MDNS_SERVICE_CTX(work)->inst_name =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_persist_from(&mdns_service_text_site.mdns_service_text_cells,
                                                                   PROTOCORE_DNS_NAME_MAX),
                   .cap = PROTOCORE_DNS_NAME_MAX);
    return EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->host) &&
           EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->fqdn) &&
           EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->svc) &&
           EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->txt) &&
           EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->tx) &&
           EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->rd) &&
           EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->qname) &&
           EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->svc_name) &&
           EMBED_CALL(spat.has_storage, SpatiumCfg, .span = MDNS_SERVICE_CTX(work)->inst_name);
}

/** @brief Service @p i, over the borrow that holds the table. */
static MdnsSvc *mdns_svc(uint8_t *work, size_t i)
{
    return &((MdnsSvc *)MDNS_SERVICE_CTX(work)->svc.buf)[i];
}

/** @brief A borrowed span read as the dotted name it holds. */
static char *mdns_str(mmgr_span s)
{
    return (char *)s.buf;
}

// Append @p s to the dotted name in @p out as one more label, and report the new length. Returns
// @p cap when it will not fit, which every caller treats as "compose failed".
static size_t name_append(char *out, size_t cap, size_t n, const char *s)
{
    if (s == NULL)
    {
        return n; // a part the caller left out is simply not a label
    }
    if (n >= cap)
    {
        return cap;
    }
    if (n != 0)
    {
        if (n + 1 >= cap)
        {
            return cap;
        }
        out[n] = '.';
        n++;
    }
    size_t l = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = cap - n);
    if (n + l >= cap)
    {
        return cap;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + n, .at = s, .size = l);
    n += l;
    out[n] = '\0';
    return n;
}

// Compose "<a>.<b>.<c>.local" into @p out, skipping a null part. False when it does not fit.
static embed_bool name_of(char *out, size_t cap, const char *a, const char *b, const char *c)
{
    size_t n = 0;
    out[0] = '\0';
    n = name_append(out, cap, n, a);
    n = name_append(out, cap, n, b);
    n = name_append(out, cap, n, c);
    n = name_append(out, cap, n, PROTOCORE_MDNS_DOMAIN);
    return n < cap;
}

// Write one resource record: the owner name, then type / class / ttl / rdlength / rdata. False when
// the record does not fit what is left of the stage.
static embed_bool rr_put(uint8_t *out, size_t cap, size_t *n, const char *owner, uint16_t type, uint16_t cls,
                         uint32_t ttl, const uint8_t *rdata, size_t rdlen)
{
    size_t p = *n;
    if (p >= cap)
    {
        return EMBED_FALSE;
    }
    DnsWireV.text.dotted = owner;
    DnsWireV.text.out = out + p;
    DnsWireV.text.out_cap = cap - p;
    DnsWire.encode(protocore_mdns_service_span());
    size_t w = DnsWireV.n;
    if (w == 0)
    {
        return EMBED_FALSE;
    }
    p += w;
    if (p + 10 + rdlen > cap)
    {
        return EMBED_FALSE;
    }
    out[p] = (uint8_t)(type >> 8);
    p++;
    out[p] = (uint8_t)type;
    p++;
    out[p] = (uint8_t)(cls >> 8);
    p++;
    out[p] = (uint8_t)cls;
    p++;
    out[p] = (uint8_t)(ttl >> 24);
    p++;
    out[p] = (uint8_t)(ttl >> 16);
    p++;
    out[p] = (uint8_t)(ttl >> 8);
    p++;
    out[p] = (uint8_t)ttl;
    p++;
    out[p] = (uint8_t)(rdlen >> 8);
    p++;
    out[p] = (uint8_t)rdlen;
    p++;
    if (rdlen != 0)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + p, .at = rdata, .size = rdlen);
        p += rdlen;
    }
    *n = p;
    return EMBED_TRUE;
}

// The A record for this host, when the interface has an address to advertise. A responder with no
// address says nothing and not claiming 0.0.0.0.
static uint16_t put_a(uint8_t *work, size_t *n)
{
    Physical.egress_ip(protocore_physical_span());
    uint32_t ip = PhysicalV.u32;
    if (ip == 0)
    {
        return 0;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = MDNS_SERVICE_CTX(work)->rd.buf, .at = &ip,
               .size = 4); // network order already, as the stack keeps it
    if (!rr_put(MDNS_SERVICE_CTX(work)->tx.buf, MDNS_SERVICE_CTX(work)->tx.cap, n,
                mdns_str(MDNS_SERVICE_CTX(work)->fqdn), PROTOCORE_MDNS_T_A, PROTOCORE_MDNS_C_FLUSH,
                PROTOCORE_MDNS_TTL_HOST, MDNS_SERVICE_CTX(work)->rd.buf, 4))
    {
        return 0;
    }
    return 1;
}

// SRV: priority, weight, port, then the target host name (RFC 2782).
static uint16_t put_srv(uint8_t *work, const MdnsSvc *s, size_t *n)
{
    uint8_t *rd = MDNS_SERVICE_CTX(work)->rd.buf;
    rd[0] = 0;
    rd[1] = 0;
    rd[2] = 0;
    rd[3] = 0;
    rd[4] = (uint8_t)(s->port >> 8);
    rd[5] = (uint8_t)s->port;
    DnsWireV.text.dotted = mdns_str(MDNS_SERVICE_CTX(work)->fqdn);
    DnsWireV.text.out = rd + 6;
    DnsWireV.text.out_cap = MDNS_SERVICE_CTX(work)->rd.cap - 6;
    DnsWire.encode(work);
    size_t w = DnsWireV.n;
    if (w == 0)
    {
        return 0;
    }
    if (!rr_put(MDNS_SERVICE_CTX(work)->tx.buf, MDNS_SERVICE_CTX(work)->tx.cap, n,
                mdns_str(MDNS_SERVICE_CTX(work)->inst_name), PROTOCORE_MDNS_T_SRV, PROTOCORE_MDNS_C_FLUSH,
                PROTOCORE_MDNS_TTL_HOST, rd, 6 + w))
    {
        return 0;
    }
    return 1;
}

// TXT: the packed key=value strings, or one empty string when none were added - a DNS-SD TXT is
// never zero-length (RFC 6763 sec 6.1).
static uint16_t put_txt(uint8_t *work, size_t *n)
{
    const uint8_t *rd = MDNS_SERVICE_CTX(work)->txt.buf;
    size_t rdlen = MDNS_SERVICE_CTX(work)->txt_len;
    if (rdlen == 0)
    {
        MDNS_SERVICE_CTX(work)->rd.buf[0] = 0;
        rd = MDNS_SERVICE_CTX(work)->rd.buf;
        rdlen = 1;
    }
    if (!rr_put(MDNS_SERVICE_CTX(work)->tx.buf, MDNS_SERVICE_CTX(work)->tx.cap, n,
                mdns_str(MDNS_SERVICE_CTX(work)->inst_name), PROTOCORE_MDNS_T_TXT, PROTOCORE_MDNS_C_FLUSH,
                PROTOCORE_MDNS_TTL_SVC, rd, rdlen))
    {
        return 0;
    }
    return 1;
}

// A PTR whose rdata is one name.
static uint16_t put_ptr(uint8_t *work, const char *owner, const char *target, size_t *n)
{
    DnsWireV.text.dotted = target;
    DnsWireV.text.out = MDNS_SERVICE_CTX(work)->rd.buf;
    DnsWireV.text.out_cap = MDNS_SERVICE_CTX(work)->rd.cap;
    DnsWire.encode(work);
    size_t w = DnsWireV.n;
    if (w == 0)
    {
        return 0;
    }
    if (!rr_put(MDNS_SERVICE_CTX(work)->tx.buf, MDNS_SERVICE_CTX(work)->tx.cap, n, owner, PROTOCORE_MDNS_T_PTR,
                PROTOCORE_MDNS_C_IN, PROTOCORE_MDNS_TTL_SVC, MDNS_SERVICE_CTX(work)->rd.buf, w))
    {
        return 0;
    }
    return 1;
}

// True when a question of @p qtype is asking for @p want.
static embed_bool wants(uint16_t qtype, uint16_t want)
{
    return qtype == want || qtype == PROTOCORE_MDNS_T_ANY;
}

// Append every record this responder owns that answers @p qname / @p qtype, and report how many.
static uint16_t answer_for(uint8_t *work, const char *qname, uint16_t qtype, size_t *n)
{
    uint16_t added = 0;

    DnsWireV.cmp.a = qname;
    DnsWireV.cmp.b = mdns_str(MDNS_SERVICE_CTX(work)->fqdn);
    DnsWire.eq(work);
    if (DnsWireV.ok && wants(qtype, PROTOCORE_MDNS_T_A))
    {
        added += put_a(work, n);
    }

    for (size_t i = 0; i < PROTOCORE_MDNS_MAX_SERVICES; i++)
    {
        const MdnsSvc *s = mdns_svc(work, i);
        if (!s->used)
        {
            continue;
        }
        if (!name_of(mdns_str(MDNS_SERVICE_CTX(work)->svc_name), MDNS_SERVICE_CTX(work)->svc_name.cap, s->type,
                     s->proto, NULL) ||
            !name_of(mdns_str(MDNS_SERVICE_CTX(work)->inst_name), MDNS_SERVICE_CTX(work)->inst_name.cap,
                     mdns_str(MDNS_SERVICE_CTX(work)->host), s->type, s->proto))
        {
            continue;
        }
        // The enumeration name lists the types on offer, not the instances.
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

// Answer each question the query carries. A response goes back to the group and not to the
// sender. Thus every resolver on the link updates its cache from it (RFC 6762 sec 6).
static void mdns_udp_handler(const uint8_t *data, size_t len, const struct protocore_udp_peer *peer, void *ctx)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    uint8_t *work = protocore_mdns_service_span();

    (void)ctx;
    (void)peer;
    if (!MDNS_SERVICE_CTX(work)->running || len < 12)
    {
        return;
    }
    if ((data[2] & 0x80u) != 0)
    {
        return; // a response, not a query: this responder does not cache
    }
    uint16_t qd = (uint16_t)(((uint16_t)data[4] << 8) | data[5]);
    if (qd == 0)
    {
        return;
    }

    // The response header: no id to echo, no questions repeated, QR and AA set (RFC 6762 sec 18).
    uint8_t *tx = MDNS_SERVICE_CTX(work)->tx.buf;
    for (size_t i = 0; i < 12; i++)
    {
        tx[i] = 0;
    }
    tx[2] = 0x84;
    size_t n = 12;

    uint16_t an = 0;
    size_t off = 12;
    for (uint16_t q = 0; q < qd; q++)
    {
        DnsWireV.msg.pkt = data;
        DnsWireV.msg.len = len;
        DnsWireV.msg.off = off;
        DnsWireV.msg.out = mdns_str(MDNS_SERVICE_CTX(work)->qname);
        DnsWireV.msg.out_cap = MDNS_SERVICE_CTX(work)->qname.cap;
        DnsWireV.msg.allow_ptr = EMBED_TRUE;
        DnsWire.decode(protocore_mdns_service_span());
        if (!DnsWireV.ok)
        {
            return; // a malformed question: the rest of the message cannot be located
        }
        off = DnsWireV.next;
        if (off + 4 > len)
        {
            return;
        }
        uint16_t qtype = (uint16_t)(((uint16_t)data[off] << 8) | data[off + 1]);
        off += 4;
        an += answer_for(work, mdns_str(MDNS_SERVICE_CTX(work)->qname), qtype, &n);
    }
    if (an == 0)
    {
        return; // nothing of ours was asked for. Thus nothing is said
    }
    tx[6] = (uint8_t)(an >> 8);
    tx[7] = (uint8_t)an;

    protocore_ip group = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = PROTOCORE_MDNS_GROUP;
    IpV.args.out = &group;
    Ip.parse(protocore_mdns_service_span());
    if (IpV.ok)
    {
        UdpListenerV.port = PROTOCORE_MDNS_PORT;
        UdpListenerV.send_args.dst = &group;
        UdpListenerV.send_args.dst_port = PROTOCORE_MDNS_PORT;
        UdpListenerV.send_args.data = tx;
        UdpListenerV.send_args.len = n;
        UdpListener.sendto(protocore_udp_listener_span());
    }
}

// Copy @p src into @p dst, bounded by @p cap. False when it does not fit whole: a truncated service
// type would advertise a name nothing resolves.
static embed_bool label_set(char *dst, size_t cap, const char *src)
{
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = src, .cap = cap);
    if (n == 0 || n >= cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = dst, .at = src, .size = n);
    dst[n] = '\0';
    return EMBED_TRUE;
}

void protocore_mdns_service_add_service(uint8_t *work)
{
    const char *service_type = MdnsServiceV.add_service_args.service_type;
    const char *proto = MdnsServiceV.add_service_args.proto;
    uint16_t port = MdnsServiceV.add_service_args.port;

    if (service_type == NULL || proto == NULL || !mdns_mem_bind(work))
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    for (size_t i = 0; i < PROTOCORE_MDNS_MAX_SERVICES; i++)
    {
        MdnsSvc *s = mdns_svc(work, i);
        if (s->used)
        {
            continue;
        }
        if (!label_set(s->type, sizeof s->type, service_type) || !label_set(s->proto, sizeof s->proto, proto))
        {
            MdnsServiceV.ok = EMBED_FALSE;
            return;
        }
        s->port = port;
        s->used = EMBED_TRUE;
        MdnsServiceV.ok = EMBED_TRUE;
        return;
    }
    MdnsServiceV.ok = EMBED_FALSE; // the table is full
}

void protocore_mdns_service_txt(uint8_t *work)
{
    const char *key = MdnsServiceV.txt_args.key;
    const char *value = MdnsServiceV.txt_args.value;

    if (key == NULL || value == NULL || !mdns_mem_bind(work))
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    uint8_t *txt = MDNS_SERVICE_CTX(work)->txt.buf;
    size_t kl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = MDNS_SERVICE_CTX(work)->txt.cap);
    size_t vl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = MDNS_SERVICE_CTX(work)->txt.cap);
    size_t entry = kl + 1 + vl; // "key=value"
    if (kl == 0 || entry > 255 || MDNS_SERVICE_CTX(work)->txt_len + 1 + entry > MDNS_SERVICE_CTX(work)->txt.cap)
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    size_t n = MDNS_SERVICE_CTX(work)->txt_len;
    txt[n] = (uint8_t)entry; // each string carries its own length (RFC 6763 sec 6.1)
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

void protocore_mdns_service_begin(uint8_t *work)
{
    const char *hostname = MdnsServiceV.begin_args.hostname;
    uint16_t http_port = MdnsServiceV.begin_args.http_port;

    if (hostname == NULL || hostname[0] == '\0' || !mdns_mem_bind(work))
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    if (!label_set(mdns_str(MDNS_SERVICE_CTX(work)->host), MDNS_SERVICE_CTX(work)->host.cap, hostname))
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    if (!name_of(mdns_str(MDNS_SERVICE_CTX(work)->fqdn), MDNS_SERVICE_CTX(work)->fqdn.cap,
                 mdns_str(MDNS_SERVICE_CTX(work)->host), NULL, NULL))
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    for (size_t i = 0; i < PROTOCORE_MDNS_MAX_SERVICES; i++)
    {
        mdns_svc(work, i)->used = EMBED_FALSE;
    }
    MDNS_SERVICE_CTX(work)->txt_len = 0;
    MdnsServiceV.add_service_args.service_type = "_http";
    MdnsServiceV.add_service_args.proto = "_tcp";
    MdnsServiceV.add_service_args.port = http_port;
    protocore_mdns_service_add_service(work);
    if (!MdnsServiceV.ok)
    {
        MdnsServiceV.ok = EMBED_FALSE;
        return;
    }
    UdpListenerV.port = PROTOCORE_MDNS_PORT;
    UdpListenerV.bind.handler = mdns_udp_handler;
    UdpListenerV.bind.handler_ctx = NULL;
    UdpListenerV.bind.group_ip = PROTOCORE_MDNS_GROUP;
    UdpListenerV.bind.multicast_ttl = PROTOCORE_MDNS_IP_TTL;
    UdpListener.listen_multicast(protocore_udp_listener_span());
    MDNS_SERVICE_CTX(work)->running = UdpListenerV.ok;
    MdnsServiceV.ok = MDNS_SERVICE_CTX(work)->running;
}

#endif // PROTOCORE_HAS_VENDOR_MDNS

/** @brief The operands and the outcome. */
MdnsServiceVars MdnsServiceV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MDNS
