// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dns_resolver.c
 * @brief The IPv4 classifier, and the resolve over the DNS client of the stack.
 *        See dns_resolver.h.
 */

#include "network_drivers/application/dns/dns_resolver/dns_resolver.h"

#if PROTOCORE_ENABLE_DNS_RESOLVER

#include "config/platform/platform.h"  // protocore_net_dns_*: the lookup, and the name server that the stack holds
#include "server/core/worker/worker.h" // protocore_secure_persist_from: this module's storage
#include "shared/ip/ip.h"              // Ip.parse: the text of an address

// --- the program's shared state, beside the namespace not on it -------------

EMBED_BEGIN_DECLS

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_DNS_RESOLVER_BORROW persistent bytes
} ResolverOwnCtx;
static ResolverOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(dns_resolver_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DNS_RESOLVER_BORROW));
LocusCarcerum(dns_resolver_span_site, MMGR_MAXIMUM_SECURITY(dns_resolver_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_dns_resolver_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&dns_resolver_span_site.dns_resolver_span_cells,
                                                                 PROTOCORE_DNS_RESOLVER_BORROW);
    }
    return s_own.borrow;
}

// ---------------------------------------------------------------------------
// The resolver's state, and the handle that reaches it
// ---------------------------------------------------------------------------

/** @brief The resolver's compile-time storage. The stack holds each question and each answer. */
struct ResolverStorage
{
    embed_bool busy; ///< the last resolve reported PROTOCORE_DNS_BUSY
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define DNS_RESOLVER_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    DNS_RESOLVER_OFF_CTX + EMBED_SIZEOF(struct ResolverStorage) <= PROTOCORE_DNS_RESOLVER_BORROW,
    "PROTOCORE_DNS_RESOLVER_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define DNS_RESOLVER_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct ResolverStorage *)(const void *)((w) + DNS_RESOLVER_OFF_CTX),                  \
        default: (struct ResolverStorage *)(void *)((w) + DNS_RESOLVER_OFF_CTX))

// ---------------------------------------------------------------------------
// Pure: what an address is, and whether it is a plausible answer
// ---------------------------------------------------------------------------

// The registry entry a host-order word falls in (RFC 6890 sec 2.2.2, RFC 1112 sec 4).
static protocore_ip_class ip_class(embed_u32 ip)
{
    if (ip == 0u)
    {
        return PROTOCORE_IP_UNSPECIFIED;
    }
    if (ip == 0xFFFFFFFFu)
    {
        return PROTOCORE_IP_BROADCAST;
    }
    embed_u8 a = (embed_u8)((ip >> 24) & 0xFF);
    embed_u8 b = (embed_u8)((ip >> 16) & 0xFF);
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
static embed_bool ip_plausible(embed_u32 ip)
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
// The resolve
// ---------------------------------------------------------------------------

// Write the reported address: the host-order word, and its four octets in wire order (RFC 791 app. B).
// Every report goes through here. Thus ResolverV.u32 and ResolverV.ip always name one address.
static void resolved_store(embed_u32 host_order)
{
    ResolverV.u32 = host_order;
    ResolverV.ip[0] = (embed_u8)(host_order >> 24); // cast: the top octet
    ResolverV.ip[1] = (embed_u8)(host_order >> 16); // cast: the second octet
    ResolverV.ip[2] = (embed_u8)(host_order >> 8);  // cast: the third octet
    ResolverV.ip[3] = (embed_u8)host_order;         // cast: the low octet
}

// The stack holds the name server. Thus the first server of the next DHCPACK takes its place again (RFC 2132 sec 3.8).
void protocore_resolver_set_server(const embed_u8 *work)
{
    ResolverV.ok = EMBED_FALSE;
    if (ResolverV.server.ip == EMBED_NULL)
    {
        return;
    }
    protocore_ip server = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = ResolverV.server.ip;
    IpV.args.out = &server;
    Ip.parse(work);
    if (!IpV.ok)
    {
        return;
    }
    ResolverV.ok = (embed_bool)(protocore_net_dns_server_set(&server) == PROTOCORE_NET_OK);
}

void protocore_resolver_resolve(embed_u8 *work)
{
    resolved_store(0u);
    ResolverV.state = PROTOCORE_DNS_FAILED;
    DNS_RESOLVER_CTX(work)->busy = EMBED_FALSE;
    const char *const host = ResolverV.query.host;
    if (host == EMBED_NULL)
    {
        return;
    }
    protocore_ip address = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = host;
    IpV.args.out = &address;
    Ip.parse(work);
    // The text of an address answers itself, with no question
    const protocore_net_err result = IpV.ok ? PROTOCORE_NET_OK : protocore_net_dns_lookup(host, &address);
    if (result == PROTOCORE_NET_ERR_INPROGRESS)
    {
        DNS_RESOLVER_CTX(work)->busy = EMBED_TRUE;
        ResolverV.state = PROTOCORE_DNS_BUSY;
        return;
    }
    if (result != PROTOCORE_NET_OK || address.family != PROTOCORE_IP_V4)
    {
        return;
    }
    resolved_store(((embed_u32)address.bytes[0] << 24) | ((embed_u32)address.bytes[1] << 16) |
                   ((embed_u32)address.bytes[2] << 8) | (embed_u32)address.bytes[3]);
    ResolverV.state = PROTOCORE_DNS_READY;
}

// ---------------------------------------------------------------------------
// The bodies behind the table
// ---------------------------------------------------------------------------

void protocore_resolver_classify(const embed_u8 *work)
{
    (void)work;
    ResolverV.cls = ip_class(ResolverV.addr.ip);
}

void protocore_resolver_verify(const embed_u8 *work)
{
    (void)work;
    ResolverV.ok = ip_plausible(ResolverV.addr.ip);
}

void protocore_resolver_resolve_verified(embed_u8 *work)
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

void protocore_resolver_busy(embed_u8 *work)
{
    ResolverV.ok = DNS_RESOLVER_CTX(work)->busy;
}

// Designated initializers: the position of a member in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
ResolverVars ResolverV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNS_RESOLVER
