// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dns_resolver.h
 * @brief Layer 7 (Application) - the client side of DNS: a host name in, an IPv4 address out
 *        (PROTOCORE_ENABLE_DNS_RESOLVER).
 *
 * The stack resolves the name (RFC 1035), and ::protocore_net_dns_lookup reaches it. Each name has a question of its
 * own, with an unpredictable ID and an unpredictable source port (RFC 5452 sec 9.2). The stack takes an answer only
 * where each attribute of RFC 5452 sec 9.1 matches the question. It holds each address for the TTL of its record. It
 * sends a question again where no answer comes, and it goes on over TCP after a truncated answer (RFC 7766 sec 5).
 *
 * The resolver then checks the address against the IPv4 Special-Purpose Address Registry (RFC 6890 sec 2.2.2) and the
 * host group range (RFC 1112 sec 4). The verified resolve refuses an answer of "This host on this network", Limited
 * Broadcast, Loopback, or a host group address.
 *
 * Nothing here blocks. ::ResolverNs::resolve reports ::PROTOCORE_DNS_BUSY while the question is out, and the caller
 * asks again on its own tick. The stack takes the answer on its own pass.
 *
 * The stack asks the name server that it holds. That is the first server of the last DHCPACK (RFC 2132 sec 3.8), or
 * the last address from ::ResolverNs::set_server, the more recent of the two. Where the stack holds none, it asks
 * PROTOCORE_DNS_SERVER.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DNS_RESOLVER_H
#define PROTOCORE_DNS_RESOLVER_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_DNS_RESOLVER

EMBED_BEGIN_DECLS

/** @brief IPv4 address category: RFC 6890 sec 2.2.2 registry entries, plus RFC 1112 sec 4. */
EMBED_ENUM_BYTE(protocore_ip_class,
                PROTOCORE_IP_UNSPECIFIED = 0, ///< 0.0.0.0/8 "This host on this network" (RFC 6890 sec 2.2.2)
                PROTOCORE_IP_LOOPBACK,        ///< 127.0.0.0/8 Loopback (RFC 6890 sec 2.2.2)
                PROTOCORE_IP_PRIVATE,         ///< 10/8, 172.16/12, 192.168/16 Private-Use (RFC 6890 sec 2.2.2)
                PROTOCORE_IP_LINKLOCAL,       ///< 169.254.0.0/16 Link Local (RFC 6890 sec 2.2.2)
                PROTOCORE_IP_MULTICAST,       ///< 224.0.0.0 to 239.255.255.255 host group (RFC 1112 sec 4)
                PROTOCORE_IP_BROADCAST,       ///< 255.255.255.255/32 Limited Broadcast (RFC 6890 sec 2.2.2)
                PROTOCORE_IP_PUBLIC,          ///< globally-routable unicast
);

/** @brief Where a resolve stands. */
EMBED_ENUM_BYTE(protocore_dns_state,
                PROTOCORE_DNS_READY = 0, ///< u32 holds the address
                PROTOCORE_DNS_BUSY,      ///< the question is out; ask again on the next tick
                PROTOCORE_DNS_FAILED,    ///< the name has no IPv4 address, or no server answered
);

/** @brief The address a classify or a verify judges, as a host-order word. */
typedef struct
{
    embed_u32 ip; ///< the IPv4 address, host order (e.g. (10u << 24) | (0u << 16) | (0u << 8) | 1u)
} DnsAddrArgs;

/** @brief The name that a resolve asks for. */
typedef struct
{
    const char *host; ///< the host name, dotted (RFC 1035 sec 2.3.1), or an IPv4 address as text
} DnsQueryArgs;

/** @brief The name server that the stack asks (RFC 1035 sec 4.2.1). */
typedef struct
{
    const char *ip; ///< its address as text, IPv4 or IPv6
} DnsServerArgs;

/**
 * @brief The DNS resolver.
 *
 * A caller sets the members a call takes, invokes it through ::Resolver, and reads the outcome off
 * the same handle.
 *
 * @var ResolverVars::addr
 *                            the address a classify or a verify judges
 * @var ResolverVars::query
 *                            the name that a resolve asks for
 * @var ResolverVars::server
 *                            the name server that set_server gives the stack (RFC 1035 sec 4.2.1)
 * @var ResolverVars::ok
 *                            a call's true/false outcome
 * @var ResolverVars::u32
 *                            the address a resolve reports, host order; 0 when it has none
 * @var ResolverVars::ip
 *                            the same address as octets: ip[0] is the first octet of a.b.c.d (RFC 791 app. B)
 * @var ResolverVars::cls
 *                            the category a classify reports
 * @var ResolverVars::state
 *                            where a resolve stands
 * @var ResolverNs::classify
 *                                what kind of address a host-order IPv4 word names
 * @var ResolverNs::verify
 *                                whether that word is a plausible A record for a remote host
 * @var ResolverNs::resolve
 *                                ask for a host's IPv4 address, host order
 * @var ResolverNs::resolve_verified
 *                                    as resolve, and require the answer to pass @ref verify
 * @var ResolverNs::busy
 *                            the last resolve reported ::PROTOCORE_DNS_BUSY
 * @var ResolverNs::set_server
 *                              give the stack the name server to ask, as the text of its address
 *
 * The resolve answers the text of an IPv4 address from the text itself, and reports ::PROTOCORE_DNS_READY. The text of
 * an IPv6 address reports ::PROTOCORE_DNS_FAILED, because the module reports IPv4 addresses. Any other name goes to the
 * stack. The caller asks again with the same host on its next tick. It gets ::PROTOCORE_DNS_READY with the address, or
 * ::PROTOCORE_DNS_FAILED where the name has none or PROTOCORE_DNS_TRIES questions got no answer. Two hosts can be out
 * at one time, each with its own question.
 *
 * The name server from set_server stands until the next DHCPACK gives one. The call reports false when the text is not
 * an address, and the previous server stands.
 */
typedef struct
{
    DnsAddrArgs addr;     ///< what a classify or a verify judges (RFC 6890 sec 2.2.2)
    DnsQueryArgs query;   ///< the name that a resolve asks for
    DnsServerArgs server; ///< the name server that set_server gives the stack (RFC 1035 sec 4.2.1)
    embed_bool ok;
    embed_u32 u32;
    embed_u8 ip[4];
    protocore_ip_class cls;
    protocore_dns_state state;
} ResolverVars;

/** @brief The operands and the outcome. */
extern ResolverVars ResolverV;

/** @brief The entries. */
typedef struct
{
    void (*const classify)(const embed_u8 *work);
    void (*const verify)(const embed_u8 *work);
    void (*const resolve)(embed_u8 *work);
    void (*const resolve_verified)(embed_u8 *work);
    void (*const busy)(embed_u8 *work);
    void (*const set_server)(const embed_u8 *work);
} ResolverNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ResolverV, or a region of the borrow at a fixed offset.
void protocore_resolver_classify(const embed_u8 *work);
void protocore_resolver_verify(const embed_u8 *work);
void protocore_resolver_resolve(embed_u8 *work);
void protocore_resolver_resolve_verified(embed_u8 *work);
void protocore_resolver_busy(embed_u8 *work);
void protocore_resolver_set_server(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Resolver.classify(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const ResolverNs Resolver __attribute__((unused)) = {
    .classify = protocore_resolver_classify,
    .verify = protocore_resolver_verify,
    .resolve = protocore_resolver_resolve,
    .resolve_verified = protocore_resolver_resolve_verified,
    .busy = protocore_resolver_busy,
    .set_server = protocore_resolver_set_server,
};

/**
 * @brief The PROTOCORE_DNS_RESOLVER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_dns_resolver_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNS_RESOLVER
#endif // PROTOCORE_DNS_RESOLVER_H
