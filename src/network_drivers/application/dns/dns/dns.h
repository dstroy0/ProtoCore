// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file dns.h
 * @brief Layer 7 (Application) - name resolution, both directions: asking and answering.
 *
 * RFC 1034 sec 2.4 names two of the DNS's three major components as programs: RESOLVERS, "programs
 * that extract information from name servers in response to client requests", described in sec 5,
 * and NAME SERVERS, "server programs which hold information about the domain tree's structure and
 * set information", described in sec 4. This module holds one of each and nothing else.
 *
 * Each component is reached through its own handle: ::Resolver and ::DnsServer. As members of @ref
 * DnsNs they are pointers and not values, because a table in one translation unit is
 * not a constant expression in another. Thus a by-value member could not be initialized from here.
 *
 * A component its feature flag leaves out is not a member at all. Thus dns.c names only what the
 * image already contains.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DNS_H
#define PROTOCORE_DNS_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DNS

#if PROTOCORE_ENABLE_DNS_RESOLVER
#include "network_drivers/application/dns/dns_resolver/dns_resolver.h" // ResolverNs: the RESOLVER (RFC 1034 sec 5)
#endif
#if PROTOCORE_ENABLE_DNS_SERVER
#include "network_drivers/application/dns/dns_server/dns_server.h" // DnsServerNs: the NAME SERVER (RFC 1034 sec 4)
#endif
EMBED_BEGIN_DECLS

/**
 * @brief Name resolution (RFC 1034 sec 2.4).
 *
 * The handle carries no arguments and no results. It takes no call of its own, and each component
 * takes its own arguments off its own handle.
 *
 * No storage member: the RESOLVER's timer and in-flight query belong to dns_resolver.c and the NAME
 * SERVER's record table to dns_server.c. Thus this module owns no pool.
 *
 * @var DnsNs::resolver
 *                       extracts information from name servers in response to client requests
 *                       (RFC 1034 sec 5)
 * @var DnsNs::server
 *                       holds the domain tree's structure and set information (RFC 1034 sec 4)
 *
 * Pointers and not values because a table in one translation unit is not a constant expression
 * in another. Thus a by-value member could not be initialized from dns.c. A struct with no members is
 * not valid C. Thus @c present stands in when both flags are off.
 */
typedef struct
{
#if PROTOCORE_ENABLE_DNS_RESOLVER
    const ResolverNs *const resolver;
#endif
#if PROTOCORE_ENABLE_DNS_SERVER
    DnsServerNs *const server;
#endif
#if !PROTOCORE_ENABLE_DNS_RESOLVER && !PROTOCORE_ENABLE_DNS_SERVER
    embed_bool present; ///< what the table holds when both components are gated out: nothing
#endif
} DnsNs;

/** @brief The one symbol this module exports. */
extern DnsNs Dns;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNS

#endif // PROTOCORE_DNS_H
