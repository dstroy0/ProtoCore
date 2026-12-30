// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file stack_profile.h
 * @brief The counts of the idemIP stack, which the sources of idemIP and of ProtoCore
 *        both read.
 *
 * The board profile reads this header through classic_defaults.h. The header idemip_capabilities.h reads it
 * alone, because the rest of the board profile reaches the vendor headers. Set a count here or with a compile
 * definition. Do not set it in a chip, PSRAM or flash file, because idemIP does not read those files.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_STACK_PROFILE_H
#define PROTOCORE_STACK_PROFILE_H

// sdkconfig.h names the die, and it holds only definitions. Its absence on the host leaves each count below at
// its default.
#if defined(__has_include)
#if __has_include("sdkconfig.h")
#include "sdkconfig.h" // CONFIG_IDF_TARGET: a die
#endif
#endif

/**
 * @def MAX_CONNS
 * @brief The TCP connections that the sketch serves at one time. The sketch gives it.
 *
 * -DMAX_CONNS=N goes in the build_opt.h of the sketch, or in build_flags. A build for a die stops where it is not
 * there. No die has a number of its own.
 *
 * Each count below that grows with the connections comes from this number, and idemIP and ProtoCore both read it here.
 * The receive buffers are two more than the frames that the stack can hold back. Those are the IPv4 and IPv6
 * fragments, and one segment out of order for each connection. Of the two, the application reads one and the engine
 * fills one. Two fragments hold a packet of 1500 octets, which a node must accept (RFC 8200 sec 4.5).
 */
#if defined(CONFIG_IDF_TARGET)
#ifndef MAX_CONNS
#error "ProtoCore: the sketch sets its number of TCP connections. Put -DMAX_CONNS=2 in its build_opt.h or build_flags."
#endif

// A client of the sketch and a server of it can each have one connection at the same time.
#ifndef IDEMIP_TCP_PCBS
#if MAX_CONNS < 2
#define IDEMIP_TCP_PCBS 2u
#else
#define IDEMIP_TCP_PCBS MAX_CONNS
#endif
#endif
#ifndef PROTOCORE_RX_BUFFERS
#if MAX_CONNS <= 2
#define PROTOCORE_RX_BUFFERS 8u
#elif MAX_CONNS <= 8
#define PROTOCORE_RX_BUFFERS 16u
#else
#define PROTOCORE_RX_BUFFERS 32u
#endif
#endif
#ifndef IDEMIP_TX_DESCRIPTORS
#if MAX_CONNS <= 2
#define IDEMIP_TX_DESCRIPTORS 2u
#elif MAX_CONNS <= 8
#define IDEMIP_TX_DESCRIPTORS 4u
#else
#define IDEMIP_TX_DESCRIPTORS 8u
#endif
#endif

// The send storage of each connection holds 2 segments of the Ethernet MSS of 1460 octets.
#ifndef PROTOCORE_NET_SND_BYTES
#define PROTOCORE_NET_SND_BYTES 2920u
#endif
#ifndef IDEMIP_IP4_REASS_FRAGS
#define IDEMIP_IP4_REASS_FRAGS 2u
#endif
#ifndef IDEMIP_IP6_REASS_FRAGS
#define IDEMIP_IP6_REASS_FRAGS 2u
#endif
#ifndef IDEMIP_TCP_OOSEQ_SEGS
#define IDEMIP_TCP_OOSEQ_SEGS 1u
#endif

// The adapter queues no frame behind an ARP REQUEST. Thus the table of those frames has no row.
#ifndef IDEMIP_ARP_PENDING
#define IDEMIP_ARP_PENDING 0u
#endif

// The adapter copies a frame that waits on ND into a buffer of its own.
#ifndef IDEMIP_ND6_PENDING
#define IDEMIP_ND6_PENDING 0u
#endif

// Each DNS question and each DNS answer of the cache holds a name of 256 octets.
#ifndef IDEMIP_DNS_QUERIES
#define IDEMIP_DNS_QUERIES 2u
#endif
#ifndef IDEMIP_DNS_ENTRIES
#define IDEMIP_DNS_ENTRIES 2u
#endif
#endif

/**
 * @brief The receive buffers of each interface, each one frame of IDEMIP_DMA_BUF_STRIDE bytes. A power of two.
 *
 * @note Each buffer is one loculus of an MMgr ring. The count is thus MMGR_RING_LOCULI at most.
 * @note The count is above IDEMIP_MAX_PINNED_FRAMES. src/idemip_capabilities.h sets the pin budget below it.
 */
#ifndef PROTOCORE_RX_BUFFERS
#define PROTOCORE_RX_BUFFERS 32u
#endif

/**
 * @brief The rows of the IPv4 route table.
 *
 * One row is for the connected network, one for the default gateway, and one for each TCB.
 *
 * RFC 1191 sec 6.2 keeps the path MTU of a destination on its per-host row. The adapter removes that row when the last
 * TCB to the destination closes. Thus each open connection has a row for its estimate.
 */
#ifndef IDEMIP_IP4_ROUTES
#define IDEMIP_IP4_ROUTES (2u + IDEMIP_TCP_PCBS)
#endif

/**
 * @brief RFC 8985 RACK-TLP loss detection of idemIP: off.
 *
 * The segment table of RACK-TLP doubles the entry of each TCB in static RAM. With it off, a connection with SACK finds
 * its losses by RFC 6675, and a connection with no SACK finds them by RFC 5681 and RFC 6582.
 */
#ifndef IDEMIP_ENABLE_TCP_RACK
#define IDEMIP_ENABLE_TCP_RACK 0
#endif

/**
 * @brief RFC 7413 TCP Fast Open of idemIP: off.
 *
 * The adapter opens no connection with Fast Open and accepts none. Thus no connection reads the cookie cache, and the
 * cache takes static RAM.
 */
#ifndef IDEMIP_ENABLE_TCP_FASTOPEN
#define IDEMIP_ENABLE_TCP_FASTOPEN 0
#endif

/**
 * @brief Entries of the Destination Cache of idemIP (RFC 4861 sec 5.1): the minimum.
 *
 * The adapter chooses the next hop of each packet, and each TCB keeps the estimate of its path. Thus no code reads the
 * cache, and each entry takes static RAM.
 */
#ifndef IDEMIP_ND6_NUM_DESTINATIONS
#define IDEMIP_ND6_NUM_DESTINATIONS 1u
#endif

/**
 * @brief The router part of RFC 1256, ICMP Router Discovery of idemIP: off.
 *
 * The adapter forwards no IPv4 datagram. Thus it must not advertise itself as a router.
 */
#ifndef IDEMIP_ENABLE_IRDP_ROUTER
#define IDEMIP_ENABLE_IRDP_ROUTER 0
#endif

/**
 * @brief The host part of RFC 1256, ICMP Router Discovery of idemIP: off.
 *
 * RFC 1256 sec 7: the messages have no authentication, thus each node on the link can become the default router. The
 * adapter takes its gateway from DHCP or from the user.
 */
#ifndef IDEMIP_ENABLE_IRDP_HOST
#define IDEMIP_ENABLE_IRDP_HOST 0
#endif

/**
 * @brief RFC 4702 Client FQDN option of idemIP for DHCPv4: off.
 *
 * The adapter has no host name to send. The option adds the longest name of a reply to the block of each interface,
 * thus it takes RAM that no code reads.
 */
#ifndef IDEMIP_ENABLE_DHCP4_FQDN
#define IDEMIP_ENABLE_DHCP4_FQDN 0
#endif

/**
 * @brief RFC 3203 DHCPFORCERENEW of idemIP, with the RFC 6704 authentication: off.
 *
 * The adapter does not ask a server for the key of this message. The key and its hash state take RAM in the block of
 * each interface, and no code reads them.
 */
#ifndef IDEMIP_ENABLE_DHCP4_FORCERENEW
#define IDEMIP_ENABLE_DHCP4_FORCERENEW 0
#endif

/**
 * @brief RFC 8415 prefix delegation of idemIP for DHCPv6: off.
 *
 * The adapter has no downstream interface, thus it asks for an address and for no prefix. The table of delegated
 * prefixes takes RAM in the block of each interface, and no code reads it.
 */
#ifndef IDEMIP_ENABLE_DHCP6_PD
#define IDEMIP_ENABLE_DHCP6_PD 0
#endif

/**
 * @brief The prefixes with the P flag that idemIP keeps for each interface (RFC 9762 sec 7.1): 1.
 *
 * A client with no prefix delegation ignores the flag, and no code reads the list. IDEMIP_ENABLE_PD_PREFERRED must stay
 * at 1. The Arduino build and the PlatformIO build compile each source of idemIP, and pd_preferred.c does not compile
 * with 0. Thus the list keeps its smallest size.
 */
#ifndef IDEMIP_PD_PREFERRED_PREFIXES
#define IDEMIP_PD_PREFERRED_PREFIXES 1u
#endif

/**
 * @brief The 64-bit counters of idemIP (RFC 4293 sec 5): off.
 *
 * The adapter reports no counter, and no code reads one. With 0, each counter has 32 bits, and the counter set takes
 * half of the memory.
 */
#ifndef IDEMIP_ENABLE_STATS_HC
#define IDEMIP_ENABLE_STATS_HC 0
#endif

/**
 * @brief The rows of the policy table of idemIP (RFC 6724 sec 2.1): 9, the default rows.
 *
 * The adapter adds no row of its own. RFC 10076 sec 3.3 gives the unique local prefix of each address of this host its
 * own label, and that takes no row.
 */
#ifndef IDEMIP_IP6_SELECT_POLICIES
#define IDEMIP_IP6_SELECT_POLICIES 9u
#endif

/**
 * @brief The NAT64 prefixes that idemIP keeps for each interface (RFC 8781, RFC 7050): 1.
 *
 * The adapter makes no IPv6 address from an IPv4 address (RFC 6052), and no code reads the table. IDEMIP_ENABLE_NAT64
 * must stay at 1. The Arduino build and the PlatformIO build compile each source of idemIP, and nat64.c does not
 * compile with 0. Thus the table keeps its smallest size.
 */
#ifndef IDEMIP_NAT64_PREFIXES
#define IDEMIP_NAT64_PREFIXES 1u
#endif

/**
 * @brief The items that idemIP keeps for the Router Advertisements of each interface (RFC 4861 sec 6.2): 1.
 *
 * The adapter is a host. It does not start the router, and no advertisement goes out. IDEMIP_ENABLE_ND6_ROUTER must
 * stay at 1. The Arduino build and the PlatformIO build compile each source of idemIP, and ra.c does not compile with
 * 0. Thus the table keeps its smallest size.
 */
#ifndef IDEMIP_RA_ITEMS
#define IDEMIP_RA_ITEMS 1u
#endif

/**
 * @brief The octets of the options that a caller adds to a Router Advertisement of idemIP: 0.
 *
 * The adapter is a host, and no advertisement goes out. Thus each interface saves 128 octets.
 */
#ifndef IDEMIP_RA_OPTIONS_BYTES
#define IDEMIP_RA_OPTIONS_BYTES 0u
#endif

/**
 * @brief The forwarding path of idemIP (RFC 1812 sec 5.2.1, RFC 8200 sec 3): off.
 *
 * The adapter is a host. RFC 1122 sec 3.2.1.3 has a host discard each datagram that is for another host. With 0,
 * idemIP does that, and the code of a router takes no space.
 */
#ifndef IDEMIP_ENABLE_FORWARD
#define IDEMIP_ENABLE_FORWARD 0
#endif

/**
 * @brief The multicast router part of idemIP (RFC 9776 sec 6, RFC 9777 sec 7): off.
 *
 * The adapter is a host, and it runs the host part of IGMP and MLD. Only a router asks each link for its listeners.
 */
#ifndef IDEMIP_ENABLE_QUERIER
#define IDEMIP_ENABLE_QUERIER 0
#endif

/**
 * @brief More than one IPv4 address for each interface of idemIP (RFC 791 sec 3.2): off.
 *
 * The adapter gives each interface one IPv4 address, from DHCP or from its user. Thus each interface saves 16 octets.
 */
#ifndef IDEMIP_ENABLE_IP4_SECONDARY
#define IDEMIP_ENABLE_IP4_SECONDARY 0
#endif

/**
 * @brief The unicast answer of idemIP to a Router Solicitation (RFC 7772 sec 5.1): off.
 *
 * Only a router answers a Router Solicitation, and the adapter is a host. Thus each interface saves 128 octets.
 */
#ifndef IDEMIP_ENABLE_RA_UNICAST
#define IDEMIP_ENABLE_RA_UNICAST 0
#endif

/**
 * @brief The RFC 7844 anonymity profiles of idemIP for DHCPv4 and DHCPv6: off.
 *
 * The adapter asks for no profile. Each profile adds 8 octets to the block of each interface, and no code reads them.
 */
#ifndef IDEMIP_ENABLE_DHCP_ANONYMITY
#define IDEMIP_ENABLE_DHCP_ANONYMITY 0
#endif

/**
 * @brief The RFC 5925 TCP Authentication Option of idemIP: off.
 *
 * The adapter adds no key, and thus no connection signs its segments. The state of the option takes RAM in each
 * connection, and no code reads it.
 */
#ifndef IDEMIP_ENABLE_TCP_AO
#define IDEMIP_ENABLE_TCP_AO 0
#endif

/**
 * @brief The IPv4 source routes of idemIP (RFC 791 sec 3.1): off.
 *
 * A source route lets a host give the address of another host as its source, and still get the answers. Thus a filter
 * on the address of a peer proves nothing while the option works. RFC 6274 sec 3.13.2.3 asks a host to drop each
 * datagram that has one by default. With 0, idemIP drops them, and the adapter writes no route in a header.
 */
#ifndef IDEMIP_ENABLE_IP4_SOURCE_ROUTE
#define IDEMIP_ENABLE_IP4_SOURCE_ROUTE 0
#endif

/**
 * @brief The IPv4 options of a datagram that idemIP forwards (RFC 1812 sec 5.3.13): off.
 *
 * A router records itself in these options. The adapter is a host, and it forwards no datagram. Thus the code has no
 * caller.
 */
#ifndef IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
#define IDEMIP_ENABLE_IP4_FORWARD_OPTIONS 0
#endif

/**
 * @brief The ICMP counters of idemIP for each message type (RFC 4293 sec 5): off.
 *
 * The table has 256 types each way for each IP version, and takes 4096 bytes of RAM. The adapter gives no counter to
 * its user. Thus no code reads the table.
 */
#ifndef IDEMIP_ENABLE_ICMP_MSG_STATS
#define IDEMIP_ENABLE_ICMP_MSG_STATS 0
#endif

/**
 * @brief The ICMP Extended Echo of idemIP (RFC 8335): off.
 *
 * An answer tells the peer which interfaces and neighbors a device has. RFC 8335 sec 8 keeps the function off by
 * default. The adapter permits no peer, and thus the code has no caller.
 */
#ifndef IDEMIP_ENABLE_ICMP_PROBE
#define IDEMIP_ENABLE_ICMP_PROBE 0
#endif

/**
 * @brief The Accurate ECN feedback of idemIP (RFC 9768): off.
 *
 * Only a connection with ECN uses it, and the adapter opens each connection without ECN. The state of the option takes
 * RAM in each connection, and no code reads it.
 */
#ifndef IDEMIP_ENABLE_TCP_ACCECN
#define IDEMIP_ENABLE_TCP_ACCECN 0
#endif

#endif // PROTOCORE_STACK_PROFILE_H
