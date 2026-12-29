// ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_peer.h
 * @brief The peer of a host suite: the far end of the host link, which speaks ARP, TCP and UDP to the stack.
 *
 * A suite drives the stack of idemIP through this peer. The peer answers ARP for its own address and for the gateway.
 * It opens TCP connections to the stack, and sends data on them. It takes and acknowledges each segment that the stack
 * sends, and keeps each octet of TCP data and each UDP datagram that the stack sent.
 *
 * The capture calls that the suites name read what the peer kept: tcp_captured() and the protocore_net_host_*
 * calls. Each one runs the stack and the peer until the wire is quiet before it reads.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HOST_PEER_H
#define PROTOCORE_HOST_PEER_H

// The host answers read this header while vendor detection runs, before the configuration is whole. Thus it reads
// only the widths, the macros of embedded_types and the answer of idemIP, and not protocore_config.h.

#include "embed_compiler_directives.h"   // EMBED_BEGIN_DECLS
#include "embed_types.h"                 // embed_bool
#include "ports/idemip/idemip_answers.h" // protocore_pcb, protocore_net_ip, protocore_net_err

EMBED_BEGIN_DECLS

/**
 * @brief The address of interface 0 of the stack, host order: 192.0.2.200 (RFC 5737).
 *
 * @note The suites name the low addresses of the network as remote hosts, 192.0.2.1 most of all. The stack takes an
 *       address that no suite names. Thus a datagram from a remote host never carries the address of the stack.
 */
#define HOST_PEER_STACK_IP 0xC00002C8u
/** @brief The address of the peer, host order: 192.0.2.2. */
#define HOST_PEER_IP 0xC0000202u
/** @brief The gateway of the stack, host order: 192.0.2.254. The peer answers ARP for it. */
#define HOST_PEER_GATEWAY 0xC00002FEu
/** @brief The mask of the network of the stack. */
#define HOST_PEER_MASK 0xFFFFFF00u
/** @brief The port of the listener that gives each connection of protocore_net_host_pcb(). */
#define HOST_PEER_TEST_PORT 7u

/**
 * @brief The IPv6 addresses of the peer, network order. The peer is also the router of the link: its link-local
 *        address sends each Router Advertisement, which gives the prefix HOST_PEER_PREFIX6 (RFC 3849, 2001:db8::/32).
 */
#define HOST_PEER_IP6 {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u}
/** @brief fe80::ff:fe00:2, the link-local address that RFC 4862 sec 5.3 forms from the MAC of the peer. */
#define HOST_PEER_LL6 {0xFEu, 0x80u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0xFFu, 0xFEu, 0u, 0u, 0x02u}
/** @brief The prefix of the link, 64 bits: 2001:db8::/64. */
#define HOST_PEER_PREFIX6 {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}
/** @brief fe80::ff:fe00:3, the link-local address of the second router of the link, from its MAC. */
#define HOST_PEER_ROUTER2_LL6 {0xFEu, 0x80u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0xFFu, 0xFEu, 0u, 0u, 0x03u}
/** @brief The prefix that the second router advertises, 64 bits: 2001:db8:1::/64. */
#define HOST_PEER_ROUTER2_PREFIX6 {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x01u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}

/** @brief The connections that the peer holds at one time. */
#define HOST_PEER_CONNS 8u

/** @brief Start the stack once, reset it, give interface 0 its address, and seed its ARP table with the peer. */
void host_peer_begin(void);

/** @brief Run the stack and the peer until the wire is quiet. */
void host_peer_pump(void);

/**
 * @brief Open a connection from the peer to @p port of the stack, with a whole three-way handshake.
 *
 * @return the connection of the peer, or -1 when the stack did not answer the SYN
 */
int host_peer_connect(embed_u16 port);

/**
 * @brief Open a connection again from the port of @p conn, which both sides closed, to the same port of the stack. The
 *        sequence number of the SYN is @p ahead past the last one of @p conn (RFC 6191 sec 2).
 *
 * @param refuse the peer answers the SYN,ACK with a RST, as for an old duplicate SYN (RFC 9293 sec 3.6.1)
 * @return the connection of the peer, or -1 when none is open
 */
int host_peer_connect_again(int conn, embed_u32 ahead, embed_bool refuse);

/**
 * @brief Send a SYN from the peer to @p port of the stack, and answer the SYN,ACK of the stack with a RST. The kernel
 * of a host that sent no SYN answers one the same way.
 *
 * @return true where the stack answered the SYN with a SYN,ACK
 */
embed_bool host_peer_syn_refused(embed_u16 port);

/**
 * @brief Open a connection from the global IPv6 address of the peer to @p port of the stack, at the global address of
 *        the stack. The case brings IPv6 up with host_peer_ipv6_up first.
 *
 * @return the connection of the peer, or -1 when the stack holds no global address or did not answer the SYN
 */
int host_peer_connect6(embed_u16 port);

/**
 * @brief Send a SYN to @p port of the stack, and hold back the ACK of its SYN,ACK.
 *
 * @return the connection, or -1 where the stack sent no SYN,ACK
 */
int host_peer_syn_held(embed_u16 port);

/** @brief Send the ACK that host_peer_syn_held() kept back on connection @p conn. */
void host_peer_handshake_finish(int conn);

/** @brief Send @p len octets of data on connection @p conn. The octets that the window of the stack takes go out. */
embed_word host_peer_send(int conn, const void *data, embed_word len);

/** @brief Send a FIN on connection @p conn. */
void host_peer_close(int conn);

/** @brief Send a RST on connection @p conn, and drop it. */
void host_peer_reset(int conn);

/**
 * @brief The receive window that the stack has now on connection @p conn. The peer sends a probe below RCV.NXT, and the
 *        stack answers it with an ACK of its window.
 *
 * @return the window, or 0 where @p conn holds no connection
 */
embed_u32 host_peer_window(int conn);

/**
 * @brief Hold back the acknowledgment of the data of the stack on connection @p conn, or stop that.
 *
 * While the peer holds, it acknowledges no new octet, and the data of the stack stays in its retransmission queue. The
 * stop sends one ACK of each octet that the peer took.
 */
void host_peer_hold(int conn, embed_bool hold);

/** @brief Acknowledge @p octets more of the data that the peer holds back on connection @p conn. */
void host_peer_ack(int conn, embed_u32 octets);

/**
 * @brief Stop the reads of the peer on connection @p conn, or start them again.
 *
 * A stalled peer advertises a zero window, and the stack holds each octet that it writes. The start sends a window
 * update, and the data that waits goes out.
 */
void host_peer_stall(int conn, embed_bool stall);

/**
 * @brief Leave @p room octets of send storage on the connection of @p pcb. The call writes filler, and the peer holds
 *        its ACK of it back, until host_peer_hold() stops the hold. The capture does not take the filler.
 *
 * @return EMBED_TRUE where the storage of the stack has @p room octets free now
 */
embed_bool host_peer_room(protocore_pcb *pcb, embed_u16 room);

/** @brief The octets of data and of SYN and FIN that the peer sent on connection @p conn and the stack did not ACK. */
embed_u32 host_peer_unacked(int conn);

/**
 * @brief The octets of data that the stack sent on connection @p conn, and that the peer holds its ACK of.
 *
 * @return the octets, or 0 where the peer does not hold its ACKs back on @p conn
 */
embed_u32 host_peer_held(int conn);

/** @brief The next sequence number that the peer expects on @p conn. Its steps count the octets that the peer took. */
embed_u32 host_peer_rcv_nxt(int conn);

/** @brief EMBED_TRUE when the stack sent a FIN on connection @p conn. */
embed_bool host_peer_fin_seen(int conn);

/** @brief What the peer does with a SYN that the stack sends to one port of the peer. */
typedef enum
{
    HOST_PEER_SYN_ACCEPT = 0, ///< SYN,ACK: the peer listens on the port, as on each other port
    HOST_PEER_SYN_REFUSE,     ///< RST,ACK: nothing listens on the port (RFC 9293 sec 3.10.7.1)
    HOST_PEER_SYN_DROP,       ///< no answer: the peer is silent
} HostPeerSynAnswer;

/** @brief Answer each SYN to @p port of the peer with @p answer. One port holds a rule at a time. */
void host_peer_syn_answer(embed_u16 port, HostPeerSynAnswer answer);

/**
 * @brief Make the gateway drop each IPv4 TCP segment of the stack to @p port. It answers each one with a Destination
 *        Unreachable of @p code (RFC 792). A @p port of 0 ends it.
 *
 * @note The quote_shift of host_peer_path_mtu moves the quoted sequence number here too.
 */
void host_peer_unreachable(embed_u16 port, embed_u8 code);

/** @brief The Destination Unreachable messages that host_peer_unreachable made the gateway send. */
unsigned host_peer_gateway_refusals(void);

/** @brief The connection that the stack opened to @p peer_port of the peer, or -1. */
int host_peer_conn_to(embed_u16 peer_port);

/** @brief The control block of the stack end of connection @p conn, or EMBED_NULL. */
protocore_pcb *host_peer_stack_pcb(int conn);

/** @brief The connection of the peer whose stack end is control block @p pcb, or -1. */
int host_peer_conn_of(const protocore_pcb *pcb);

/**
 * @brief Take the link between the peer and the stack down, or bring it up. A link that is down carries no frame, and
 *        the stack refuses each send on it.
 */
void host_peer_link_set(embed_bool up);

/**
 * @brief EMBED_TRUE where the stack has a UDP binding on @p port. A datagram to a port with no binding draws ICMP Port
 *        Unreachable (RFC 1122 sec 4.1.3.1), and the peer sends an empty one to find out.
 */
embed_bool host_peer_udp_bound(embed_u16 port);

/** @brief Send one UDP datagram from the peer, from @p src_port to @p dst_port of the stack. */
void host_peer_udp_send(embed_u16 src_port, embed_u16 dst_port, const void *data, embed_word len);

/**
 * @brief Send the UDP datagram "opts" from the peer to @p dst_port of the stack, with IPv4 options (RFC 791 sec 3.1).
 * @param dst_port the port of the stack
 * @param options  the options, with their padding
 * @param len      the octets of the options: a multiple of 4, and 40 at most
 */
void host_peer_ip4_options_send(embed_u16 dst_port, const embed_u8 *options, embed_u8 len);

/**
 * @brief Give the stack one lease, as the DHCP server at the gateway does (RFC 2131 sec 4.3). The static address of
 *        the stack goes, and its client starts. The virtual clock moves over the startup delay of the client.
 *
 * @param address the address of the lease, host order
 * @param dns     the name server of option 6, host order, 0 for a lease with no option 6
 * @return        EMBED_TRUE when interface 0 holds @p address
 */
embed_bool host_peer_dhcp_lease(embed_u32 address, embed_u32 dns);

/** @brief The DHCP server of the peer gives @p address in each later answer. The clock does not move. */
void host_peer_dhcp_serve(embed_u32 address);

/** @brief Stop the DHCP server of the peer. It answers no later message, and the lease of the stack runs on. */
void host_peer_dhcp_off(void);

/** @brief Answer each of the next @p count DHCPREQUEST messages with a DHCPNAK (RFC 2131 sec 4.3.2). */
void host_peer_dhcp_nak(unsigned count);

/** @brief The route of option 121 has a width of 0. RFC 3442 makes it the default route. */
#define HOST_PEER_ROUTE_DEFAULT 0xFFu

/**
 * @brief Add two options to each later DHCPOFFER and DHCPACK of the peer. The call comes before host_peer_dhcp_lease.
 *
 * @param ntp          the time server of option 42 (RFC 2132 sec 8.3), host order, 0 for no option 42
 * @param route_dest   the subnet of one RFC 3442 option 121 route, host order
 * @param route_bits   the width of that route, 0 for no option 121, HOST_PEER_ROUTE_DEFAULT for a width of 0
 * @param route_router the router of that route, host order, 0 for a subnet on the link
 */
void host_peer_dhcp_options(embed_u32 ntp, embed_u32 route_dest, embed_u8 route_bits, embed_u32 route_router);

/**
 * @brief Set the subnet mask and the router of each later DHCPOFFER and DHCPACK of the peer (RFC 2132 sec 3.3 and
 *        sec 3.5).
 *
 * @param mask   the mask of option 1, host order, 0 for HOST_PEER_MASK
 * @param router the router of option 3, host order, 0 for HOST_PEER_GATEWAY
 */
void host_peer_dhcp_network(embed_u32 mask, embed_u32 router);

/** @brief The target address of the last ARP REQUEST that the stack sent to resolve an address (RFC 826). */
embed_u32 host_peer_arp_target(void);

/** @brief The DHCPDECLINE messages that the stack sent (RFC 2131 sec 4.4.1). */
unsigned host_peer_dhcp_declines(void);

/** @brief Send one ARP Announcement of @p address from the peer (RFC 5227 sec 1.1), as a second host that uses it. */
void host_peer_arp_announce(embed_u32 address);

/** @brief The ARP Probes that the stack sent (RFC 5227 sec 1.1): REQUESTs with a sender IP address of zero. */
unsigned host_peer_arp_probes(void);

/** @brief The ARP Announcements that the stack sent (RFC 5227 sec 1.1): REQUESTs with the same sender and target. */
unsigned host_peer_arp_announcements(void);

/** @brief The other ARP REQUESTs that the stack sent (RFC 826): those that resolve an address. */
unsigned host_peer_arp_requests(void);

/** @brief An address behind the gateway of the stack, host order: 198.51.100.2 (RFC 5737). */
#define HOST_PEER_FAR_IP 0xC6336402u

/** @brief With @p on, each later IPv4 connection of the peer comes from HOST_PEER_FAR_IP, through the gateway. */
void host_peer_far(embed_bool on);

/**
 * @brief The MTU of the path behind the gateway (RFC 1191 sec 2, RFC 8201 sec 3). 0 is no limit.
 *
 * The gateway drops each IPv4 datagram of the stack that has DF set and passes @p mtu. It answers each one with a
 * Datagram Too Big. It drops each IPv6 packet that passes @p mtu too, and answers with a Packet Too Big. For TCP,
 * @p quote_shift moves the quoted sequence number, as a forged message does (RFC 5927 sec 7.2).
 */
void host_peer_path_mtu(embed_u16 mtu, embed_u32 quote_shift);

/** @brief The forms of a Datagram Too Big that the gateway sends (RFC 4884 sec 4). */
typedef enum
{
    HOST_PEER_TOO_BIG_PLAIN = 0,     ///< length attribute 0, and the quote runs to the end of the message
    HOST_PEER_TOO_BIG_EXTENSION = 1, ///< a quote of IDEMIP_ICMP_EXT_QUOTE_MIN octets, then an ICMP Extension Structure
    HOST_PEER_TOO_BIG_PAST_END = 2,  ///< a length attribute past the end of the message (RFC 4884 sec 9)
} HostPeerTooBigForm;

/** @brief The form of each later Datagram Too Big. host_peer_begin sets HOST_PEER_TOO_BIG_PLAIN. */
void host_peer_too_big_form(HostPeerTooBigForm form);

/** @brief The ICMPv4 messages that the stack sent, and what the last one had. */
typedef struct
{
    unsigned count; ///< the messages
    embed_u32 dst;  ///< the destination address
    embed_word len; ///< the octets of the message, with its header
    embed_u8 type;  ///< the Type (RFC 792)
    embed_u8 code;  ///< the Code
    embed_u8 tos;   ///< the TOS octet of the IPv4 header
} HostPeerIcmp4;

/** @brief The ICMP errors of the stack about a packet, over IPv4 and IPv6, and what the last one had. */
typedef struct
{
    unsigned count;          ///< the Destination Unreachable and the Time Exceeded messages
    embed_u8 type;           ///< the Type (RFC 792, RFC 4443)
    embed_u8 code;           ///< the Code
    embed_u8 quoted_traffic; ///< the TOS octet or the Traffic Class of the packet that the message quotes
    embed_u16 quoted_len;    ///< the octets of that packet, with its IP header
} HostPeerIpError;

/** @brief The ICMP errors of the stack, over IPv4 and IPv6. */
HostPeerIpError host_peer_ip_error(void);

/** @brief The most octets of data that host_peer_fragments_send takes. */
#define HOST_PEER_FRAGMENTS_MAX 2048u

/** @brief One fragment of a datagram. */
typedef struct
{
    embed_u16 offset;   ///< the octets before it: a multiple of 8
    embed_u16 len;      ///< its octets
    embed_bool more;    ///< the More Fragments flag
    embed_u8 codepoint; ///< its ECN codepoint (RFC 3168 sec 5)
} HostPeerFragment;

/** @brief A UDP datagram that the peer sends in fragments. */
typedef struct
{
    const embed_u8 *dst;           ///< the IPv6 address of the stack, or EMBED_NULL for its IPv4 address
    embed_u16 port;                ///< the port of the stack
    const embed_u8 *data;          ///< the data behind the UDP header
    embed_u16 len;                 ///< the octets of the data: HOST_PEER_FRAGMENTS_MAX at most
    const HostPeerFragment *parts; ///< the fragments, in the order that they go out. The offsets count the UDP header
    embed_word count;              ///< the fragments
    embed_bool options;            ///< a Destination Options header goes before each Fragment header (RFC 8200 sec 4.5)
} HostPeerFragments;

/** @brief Send the fragments of @p datagram, each with one Identification that no earlier datagram had. */
void host_peer_fragments_send(const HostPeerFragments *datagram);

/** @brief Sends the stack an ICMP Echo Request of @p len octets with the TOS octet @p tos (RFC 792). */
void host_peer_ping(embed_u8 tos, embed_word len);

/** @brief The ICMPv4 messages of the stack. */
HostPeerIcmp4 host_peer_icmp4(void);

/** @brief The Datagram Too Big messages that the gateway sent (RFC 1191 sec 2). */
unsigned host_peer_too_bigs(void);

/** @brief The longest TCP text of the stack that the path carried since the last call. The call sets it to 0. */
embed_u16 host_peer_tcp_text_max(void);

/** @brief The marks of one TCP segment of the stack in its IP header. */
typedef struct
{
    embed_u8 tos; ///< the TOS octet of IPv4, or the Traffic Class of IPv6
    embed_u8 ttl; ///< the TTL of IPv4, or the Hop Limit of IPv6
} HostPeerMarks;

/** @brief The marks of the last TCP segment of the stack with no data: an acknowledgment, a FIN or a reset. */
HostPeerMarks host_peer_control_marks(void);

/** @brief The last IPv4 TCP segment of the stack had DF set (RFC 1191 sec 3). */
embed_bool host_peer_tcp_df(void);

/**
 * @brief Bring IPv6 up on the link, as the router of the link does. The peer advertises the prefix HOST_PEER_PREFIX6
 *        (RFC 4861 sec 6.2), and answers each Router Solicitation after this call. The virtual clock moves over the
 *        Duplicate Address Detection of the stack (RFC 4862 sec 5.4).
 *
 * @return EMBED_TRUE when the stack holds a preferred global address, which @p global takes where it is not EMBED_NULL
 */
embed_bool host_peer_ipv6_up(protocore_net_ip *global);

/**
 * @brief Send one Neighbor Solicitation for @p target to @p dst (RFC 4861 sec 4.3). It comes from the unspecified
 *        address when @p from_unspecified is true, and from the link-local address of the peer otherwise. It carries
 *        a Source Link-Layer Address option when @p sllao is true.
 *
 * @return the Neighbor Advertisements that the stack sent in answer
 */
unsigned host_peer_ns_answers(const embed_u8 target[16], const embed_u8 dst[16], embed_bool from_unspecified,
                              embed_bool sllao);

/**
 * @brief Send one Neighbor Advertisement for @p target to @p dst, with the flags @p flags (RFC 4861 sec 4.4). It comes
 *        from the link-local address of the peer, with a Target Link-Layer Address option.
 */
void host_peer_na_inject(const embed_u8 target[16], const embed_u8 dst[16], embed_u8 flags);

/** @brief Move the virtual clock @p ms forward, in steps of a tenth of a second, and pump after each step. */
void host_peer_advance(embed_u32 ms);

/**
 * @brief Send one Router Advertisement of the prefix HOST_PEER_PREFIX6, with the Retrans Timer @p retrans_ms (RFC 4861
 *        sec 4.2, 0 for unspecified). Each later answer to a Router Solicitation carries the same field.
 */
void host_peer_ra_send(embed_u32 retrans_ms);

/**
 * @brief Send one Router Advertisement with a Router Lifetime of 0, so that the peer is no default router. It carries
 *        an RFC 4191 sec 2.3 Route Information option for @p prefix of @p prefix_bits bits. Each later advertisement
 *        of the peer is the same.
 */
void host_peer_ra_route_send(const embed_u8 prefix[16], embed_u8 prefix_bits);

/**
 * @brief Send one Router Advertisement of the prefix HOST_PEER_PREFIX6 with the name server @p server in a Recursive
 *        DNS Server option (RFC 8106 sec 5.1). Each later advertisement of the peer has the option too.
 *
 * @param lifetime_s the Lifetime of the server in seconds, 0 for a server that hosts must not use any more
 */
void host_peer_ra_dns_send(const embed_u8 server[16], embed_u32 lifetime_s);

/**
 * @brief Send one Router Advertisement of the gateway that gives the 64-bit prefix @p prefix with the L and A flags.
 */
void host_peer_ra_prefix_send(const embed_u8 prefix[16]);

/**
 * @brief Make the peer the DHCPv6 server of the link (RFC 8415 sec 18.3). Each Reply carries @p dns in option 23
 *        (RFC 3646 sec 3) and @p ntp in option 56 (RFC 5908 sec 4.1).
 *
 * @param address the address of each IA_NA of the server, EMBED_NULL for no IA_NA
 * @param dns     the name server of each Reply, EMBED_NULL for none
 * @param ntp     the time server of each Reply, EMBED_NULL for none
 */
void host_peer_dhcp6_server(const embed_u8 address[16], const embed_u8 dns[16], const embed_u8 ntp[16]);

/** @brief The DHCPv6 server of the link answers no message after this call. */
void host_peer_dhcp6_off(void);

/** @brief Send each later DHCPv6 message of the peer to All_Nodes where @p on is EMBED_TRUE. */
void host_peer_dhcp6_reply_multicast(embed_bool on);

/**
 * @brief Send one Router Advertisement with the M and O flags @p flags (RFC 4861 sec 4.2). Each later advertisement
 *        of the peer is the same.
 */
void host_peer_ra_flags_send(embed_u8 flags);

/**
 * @brief Option 61 of the last DHCP message of the stack (RFC 2132 sec 9.14), into @p out.
 *
 * @return the octets of the option, 0 for no option 61 or for an option longer than @p cap
 */
embed_word host_peer_dhcp_client_id(embed_u8 *out, embed_word cap);

/** @brief The Router Solicitations (RFC 4861 sec 6.3.7) that the stack sent since the case began. */
unsigned host_peer_router_solicits(void);

/**
 * @brief The unsolicited Neighbor Advertisements to the all-routers group (RFC 9131 sec 6.1.2) that the stack sent
 *        since the case began. The flags octet of the last one goes into @p flags.
 */
unsigned host_peer_unsolicited_nas(embed_u8 *flags);

/**
 * @brief The solicitations of Duplicate Address Detection that the stack sent since the case began.
 *
 * The count of those with an RFC 7527 Nonce option goes into @p with_nonce. The IDEMIP_DAD_NONCE_LEN octets of the
 * last nonce go into @p nonce.
 */
unsigned host_peer_dad_solicits(embed_u8 *nonce, unsigned *with_nonce);

/**
 * @brief Send one Router Advertisement from the second router of the link. It gives the prefix
 *        HOST_PEER_ROUTER2_PREFIX6 with the L and A flags.
 * @param prf The preference of RFC 4191 sec 2.2, such as IDEMIP_ICMP6_PRF_HIGH. The first router has the Medium one.
 */
void host_peer_router2_advertise(embed_u8 prf);

/**
 * @brief Send one Router Advertisement that gives the prefix HOST_PEER_PREFIX6 with the L and A flags. Its Valid and
 *        Preferred Lifetimes are zero (RFC 4861 sec 4.6.2).
 * @param second The second router of the link sends it. If not, the first one does.
 */
void host_peer_prefix_withdraw(embed_bool second);

/**
 * @brief The source address of the last IPv6 datagram of the stack goes into @p src.
 *
 * @return EMBED_TRUE where that datagram went to the Ethernet address of the second router
 */
embed_bool host_peer_udp6_last(embed_u8 *src);

/** @brief The peer sends the next @p count solicitations of DAD of the stack back to it, as a link that loops does. */
void host_peer_dad_echo(unsigned count);

/**
 * @brief The peer answers the next @p count solicitations of DAD of the stack with one of its own for the same
 *        address, with another nonce. That is another node that tries the same address (RFC 4862 sec 5.4.3).
 */
void host_peer_dad_contend(unsigned count);

/** @brief With @p silent true, the peer answers no Neighbor Solicitation for an address of the link. */
void host_peer_ns_silent(embed_bool silent);

/**
 * @brief The Neighbor Solicitations to a solicited-node group that the stack sent since the case began, but those of
 *        Duplicate Address Detection.
 */
unsigned host_peer_ns_multicasts(void);

/** @brief The time of the solicitation @p index of host_peer_ns_multicasts, for the first HOST_PEER_NS_LOG of them. */
embed_u32 host_peer_ns_multicast_ms(unsigned index);

/** @brief The Neighbor Solicitations to a solicited-node group whose time the peer keeps. */
#define HOST_PEER_NS_LOG 8u

/** @brief The Router Solicitations whose time the peer keeps. */
#define HOST_PEER_RS_LOG 8u

/** @brief The time of Router Solicitation @p index of the case, 0 past the first HOST_PEER_RS_LOG. */
embed_u32 host_peer_router_solicit_ms(unsigned index);

/** @brief The DHCPv6 Request messages (RFC 8415 sec 18.2.2) that the stack sent since the case began. */
unsigned host_peer_dhcp6_requests(void);

/** @brief The DHCPv6 Information-request messages (RFC 8415 sec 18.2.6) that the stack sent since the case began. */
unsigned host_peer_dhcp6_info_requests(void);

/** @brief The DHCPv6 Decline messages (RFC 8415 sec 18.2.8) that the stack sent since the case began. */
unsigned host_peer_dhcp6_declines(void);

/** @brief The Multicast Listener Reports that the peer keeps a record of. */
#define HOST_PEER_MLD_LOG 8u

/**
 * @brief EMBED_TRUE where the stack sent a report for @p group since the case began. That is an MLDv1 Report (RFC
 *        2710 sec 4), or a record of an MLDv2 Report (RFC 3810 sec 5.2).
 */
embed_bool host_peer_mld_reported(const embed_u8 group[16]);

/**
 * @brief The IPv6 source of the first Multicast Listener Report for @p group, into @p source.
 *
 * @return EMBED_FALSE where the stack sent no report for @p group since the case began
 */
embed_bool host_peer_mld_report_source(const embed_u8 group[16], embed_u8 source[16]);

/**
 * @brief The leaves of a group that the stack sent since the case began. Each MLDv1 Done (RFC 2710 sec 4) is one, and
 *        each MLDv2 TO_IN({}) record (RFC 3810 sec 6.1) is one.
 */
unsigned host_peer_mld_leaves(void);

/** @brief The IGMPv3 Reports (RFC 3376 sec 4.2) that the stack sent since the case began. */
unsigned host_peer_igmp_reports(void);

/**
 * @brief The IGMP messages since the case began whose IPv4 header or checksum breaks RFC 3376 sec 4. Each message has a
 *        TTL of 1, the Type of Service 0xc0, the Router Alert option, and a Report goes to 224.0.0.22.
 */
unsigned host_peer_igmp_malformed(void);

/**
 * @brief The Record Type (RFC 3376 sec 4.2.12) of the last record of the last IGMPv3 Report, with its Multicast Address
 *        in host order into @p group. 0 where no Report came.
 */
embed_u8 host_peer_igmp_record(embed_u32 *group);

/**
 * @brief Send one IGMPv3 General Query (RFC 3376 sec 4.1) from the gateway to 224.0.0.1, with the Router Alert option
 *        and a Max Resp Time of one second.
 */
void host_peer_igmp_query(void);

/**
 * @brief Send one UDP datagram from the global IPv6 address of the peer to the IPv6 address @p dst, at @p dst_port.
 *        The address @p dst is a group or a unicast address.
 */
void host_peer_udp6_send(const embed_u8 dst[16], embed_u16 src_port, embed_u16 dst_port, const void *data,
                         embed_word len);

/**
 * @brief Send the UDP datagram "opts" from the peer to @p dst_port of the IPv6 address @p dst, behind a Destination
 *        Options header (RFC 8200 sec 4.6).
 * @param dst      a unicast address of the stack
 * @param dst_port the port of the stack
 * @param options  the options, with their padding
 * @param len      the octets of the options: 6 more than a multiple of 8
 */
void host_peer_ip6_options_send(const embed_u8 dst[16], embed_u16 dst_port, const embed_u8 *options, embed_u8 len);

/**
 * @brief Each later IPv6 UDP datagram of the peer carries a zero Checksum where @p zero is EMBED_TRUE (RFC 6936 sec
 *        4). host_peer_begin sets EMBED_FALSE.
 */
void host_peer_udp6_zero_cksum(embed_bool zero);

// ---------------------------------------------------------------------------
// The capture calls that the suites name
// ---------------------------------------------------------------------------

#ifndef PROTOCORE_NET_HOST_TXCAP
#define PROTOCORE_NET_HOST_TXCAP 65536
#endif
#ifndef PROTOCORE_NET_HOST_DGRAM_LEN
#define PROTOCORE_NET_HOST_DGRAM_LEN 1472
#endif
#ifndef PROTOCORE_NET_HOST_DGRAMS
#define PROTOCORE_NET_HOST_DGRAMS 64
#endif

/** @brief One UDP datagram that the stack sent. */
typedef struct
{
    embed_u8 type;     ///< PROTOCORE_NET_TYPE_V4
    embed_u8 addr[16]; ///< the destination, network order, in the first four octets
    embed_u16 src_port;
    embed_u16 dst_port;
    embed_u8 tos;
    embed_u8 ttl;              ///< the TTL of IPv4, or the Hop Limit of IPv6
    embed_bool link_broadcast; ///< the frame went to the Ethernet broadcast address
    embed_bool df;             ///< the IPv4 header had DF set (RFC 791 sec 3.1)
    embed_u16 ip_id;           ///< the Identification field of the IPv4 header (RFC 791 sec 3.1)
    embed_u32 ms;              ///< the virtual clock when the peer took it
    embed_u16 len;
    embed_u8 data[PROTOCORE_NET_HOST_DGRAM_LEN];
} protocore_net_host_dgram;

extern embed_u8 protocore_net_host_tx[PROTOCORE_NET_HOST_TXCAP];
extern embed_word protocore_net_host_tx_len;
extern protocore_net_host_dgram protocore_net_host_dgrams[PROTOCORE_NET_HOST_DGRAMS];
extern embed_word protocore_net_host_dgram_n;
extern embed_word protocore_net_host_dgram_sent;

/** @brief The TCP data that the stack sent since the last reset, with a terminator after it. */
const char *tcp_captured(void);
embed_word tcp_captured_len(void);
void tcp_capture_reset(void);
void tcp_capture_disable(void);

/** @brief The TCP data that the stack sent, and its length. */
const embed_u8 *protocore_net_host_sent(embed_word *len);

/** @brief Open a connection from the peer to the test listener of the stack. The block of the stack, or EMBED_NULL. */
protocore_pcb *host_peer_test_open(void);

/** @brief As host_peer_test_open, over IPv6. The case brings IPv6 up with host_peer_ipv6_up first. */
protocore_pcb *host_peer_test_open6(void);

/**
 * @brief The block that a case binds to each entry of the connection pool that it sets up by hand.
 *
 * @note host_peer_conn.c gives it, and only an env that builds the TCP transport takes that file.
 */
protocore_pcb *protocore_net_host_pcb(void);

/**
 * @brief Arm the response that the peer sends as a server. The first request of the stack on a connection to the peer
 *        draws the response, and a FIN after it. @p data stays the caller's [BORROWS].
 */
void protocore_net_host_arm_reply(const void *data, embed_word len);

/** @brief Drop the armed response. */
void protocore_net_host_reply_reset(void);

/** @brief Data from the peer on the connection of @p p. */
protocore_net_err protocore_net_host_deliver(protocore_pcb *p, const void *data, embed_u16 n);

/** @brief A FIN from the peer on the connection of @p p. */
protocore_net_err protocore_net_host_close_peer(protocore_pcb *p);

/** @brief The UDP datagrams that the stack sent. */
embed_word protocore_net_host_udp_count(void);
embed_word protocore_net_host_udp_sent(void);
const protocore_net_host_dgram *protocore_net_host_udp_at(embed_word i);
void protocore_net_host_udp_reset(void);

/**
 * @brief One datagram from the peer to @p port of the stack, from @p src_ip : @p src_port.
 *
 * @return 1 when the stack has a binding on @p port, 0 when it has none
 */
int protocore_net_host_udp_deliver(embed_u16 port, const char *src_ip, embed_u16 src_port, const void *data,
                                   embed_u16 n);

/** @brief Drop the captures, the connections of the peer, and each connection and binding of the stack. */
void protocore_net_host_reset(void);

/** @brief The resets that the stack sent since the last reset of the count. Each abort of a connection sends one. */
int mock_abort_call_count(void);
void mock_abort_call_reset(void);

EMBED_END_DECLS

#endif // PROTOCORE_HOST_PEER_H
