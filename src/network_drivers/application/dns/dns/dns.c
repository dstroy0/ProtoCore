// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dns.c
 * @brief The RESOLVER and the NAME SERVER, joined. See dns.h.
 *
 * Nothing runs here. The file holds only the table that names the two components that RFC 1034
 * sec 2.4 defines as programs. Thus a caller gets to both through @ref Dns, and neither component
 * needs to know the other.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DNS

#include "network_drivers/application/dns/dns/dns.h"

EMBED_BEGIN_DECLS

// The two components RFC 1034 sec 2.4 defines as programs. Designated. Thus a member's position in
// the struct does not decide what it binds to.
DnsNs Dns = {
#if PROTOCORE_ENABLE_DNS_RESOLVER
    .resolver = &Resolver,
#endif
#if PROTOCORE_ENABLE_DNS_SERVER
    .server = &DnsServer,
#endif
#if !PROTOCORE_ENABLE_DNS_RESOLVER && !PROTOCORE_ENABLE_DNS_SERVER
    .present = EMBED_FALSE,
#endif
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNS
