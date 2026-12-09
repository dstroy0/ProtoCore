// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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
#include <stddef.h>
#include <stdint.h>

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
int host_peer_connect(uint16_t port);

/**
 * @brief Send a SYN from the peer to @p port of the stack, and answer the SYN,ACK of the stack with a RST. The kernel
 * of a host that sent no SYN answers one the same way.
 *
 * @return true where the stack answered the SYN with a SYN,ACK
 */
embed_bool host_peer_syn_refused(uint16_t port);

/**
 * @brief Open a connection from the global IPv6 address of the peer to @p port of the stack, at the global address of
 *        the stack. The case brings IPv6 up with host_peer_ipv6_up first.
 *
 * @return the connection of the peer, or -1 when the stack holds no global address or did not answer the SYN
 */
int host_peer_connect6(uint16_t port);

/**
 * @brief Send a SYN to @p port of the stack, and hold back the ACK of its SYN,ACK.
 *
 * @return the connection, or -1 where the stack sent no SYN,ACK
 */
int host_peer_syn_held(uint16_t port);

/** @brief Send the ACK that host_peer_syn_held() kept back on connection @p conn. */
void host_peer_handshake_finish(int conn);

/** @brief Send @p len octets of data on connection @p conn. The octets that the window of the stack takes go out. */
size_t host_peer_send(int conn, const void *data, size_t len);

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
uint32_t host_peer_window(int conn);

/**
 * @brief Hold back the acknowledgment of the data of the stack on connection @p conn, or stop that.
 *
 * While the peer holds, it acknowledges no new octet, and the data of the stack stays in its retransmission queue. The
 * stop sends one ACK of each octet that the peer took.
 */
void host_peer_hold(int conn, embed_bool hold);

/** @brief Acknowledge @p octets more of the data that the peer holds back on connection @p conn. */
void host_peer_ack(int conn, uint32_t octets);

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
embed_bool host_peer_room(protocore_pcb *pcb, uint16_t room);

/**
 * @brief Leave @p left segments free in the TCB of @p pcb. The call takes the others with one-octet writes, and the
 * peer holds its ACK of them back, until host_peer_hold() stops the hold. The capture does not take the writes.
 *
 * @return EMBED_TRUE where the TCB has @p left segments free now
 */
embed_bool host_peer_segments(protocore_pcb *pcb, uint16_t left);

/** @brief The octets of data and of SYN and FIN that the peer sent on connection @p conn and the stack did not ACK. */
uint32_t host_peer_unacked(int conn);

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
void host_peer_syn_answer(uint16_t port, HostPeerSynAnswer answer);

/** @brief The connection that the stack opened to @p peer_port of the peer, or -1. */
int host_peer_conn_to(uint16_t peer_port);

/** @brief The control block of the stack end of connection @p conn, or NULL. */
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
embed_bool host_peer_udp_bound(uint16_t port);

/** @brief Send one UDP datagram from the peer, from @p src_port to @p dst_port of the stack. */
void host_peer_udp_send(uint16_t src_port, uint16_t dst_port, const void *data, size_t len);

/**
 * @brief Give the stack one lease, as the DHCP server at the gateway does (RFC 2131 sec 4.3). The static address of
 *        the stack goes, and its client starts. The virtual clock moves over the startup delay of the client.
 *
 * @param address the address of the lease, host order
 * @param dns     the name server of option 6, host order, 0 for a lease with no option 6
 * @return        EMBED_TRUE when interface 0 holds @p address
 */
embed_bool host_peer_dhcp_lease(uint32_t address, uint32_t dns);

/** @brief Answer each of the next @p count DHCPREQUEST messages with a DHCPNAK (RFC 2131 sec 4.3.2). */
void host_peer_dhcp_nak(unsigned count);

/** @brief The DHCPDECLINE messages that the stack sent (RFC 2131 sec 4.4.1). */
unsigned host_peer_dhcp_declines(void);

/** @brief Send one ARP Announcement of @p address from the peer (RFC 5227 sec 1.1), as a second host that uses it. */
void host_peer_arp_announce(uint32_t address);

/** @brief The ARP Probes that the stack sent (RFC 5227 sec 1.1): REQUESTs with a sender IP address of zero. */
unsigned host_peer_arp_probes(void);

/** @brief The ARP Announcements that the stack sent (RFC 5227 sec 1.1): REQUESTs with the same sender and target. */
unsigned host_peer_arp_announcements(void);

/** @brief The other ARP REQUESTs that the stack sent (RFC 826): those that resolve an address. */
unsigned host_peer_arp_requests(void);

/**
 * @brief The MTU of the path behind the gateway (RFC 1191 sec 2). 0 is no limit.
 *
 * The gateway drops each IPv4 datagram of the stack that has DF set and passes @p mtu. It answers each one with a
 * Datagram Too Big. @p quote_shift moves the quoted TCP sequence number, as a forged message does (RFC 5927 sec 7.2).
 */
void host_peer_path_mtu(uint16_t mtu, uint32_t quote_shift);

/** @brief The Datagram Too Big messages that the gateway sent (RFC 1191 sec 2). */
unsigned host_peer_too_bigs(void);

/** @brief The longest TCP text of the stack that the path carried since the last call. The call sets it to 0. */
uint16_t host_peer_tcp_text_max(void);

/** @brief The last IPv4 TCP segment of the stack had DF set (RFC 1191 sec 3). */
embed_bool host_peer_tcp_df(void);

/**
 * @brief Bring IPv6 up on the link, as the router of the link does. The peer advertises the prefix HOST_PEER_PREFIX6
 *        (RFC 4861 sec 6.2), and answers each Router Solicitation after this call. The virtual clock moves over the
 *        Duplicate Address Detection of the stack (RFC 4862 sec 5.4).
 *
 * @return EMBED_TRUE when the stack holds a preferred global address, which @p global takes where it is not NULL
 */
embed_bool host_peer_ipv6_up(protocore_net_ip *global);

/**
 * @brief Send one Neighbor Solicitation for @p target to @p dst (RFC 4861 sec 4.3). It comes from the unspecified
 *        address when @p from_unspecified is true, and from the link-local address of the peer otherwise. It carries
 *        a Source Link-Layer Address option when @p sllao is true.
 *
 * @return the Neighbor Advertisements that the stack sent in answer
 */
unsigned host_peer_ns_answers(const uint8_t target[16], const uint8_t dst[16], embed_bool from_unspecified,
                              embed_bool sllao);

/**
 * @brief Send one Neighbor Advertisement for @p target to @p dst, with the flags @p flags (RFC 4861 sec 4.4). It comes
 *        from the link-local address of the peer, with a Target Link-Layer Address option.
 */
void host_peer_na_inject(const uint8_t target[16], const uint8_t dst[16], uint8_t flags);

/** @brief Move the virtual clock @p ms forward, in steps of a tenth of a second, and pump after each step. */
void host_peer_advance(uint32_t ms);

/**
 * @brief Send one Router Advertisement of the prefix HOST_PEER_PREFIX6, with the Retrans Timer @p retrans_ms (RFC 4861
 *        sec 4.2, 0 for unspecified). Each later answer to a Router Solicitation carries the same field.
 */
void host_peer_ra_send(uint32_t retrans_ms);

/** @brief The Multicast Listener Reports that the peer keeps a record of. */
#define HOST_PEER_MLD_LOG 8u

/**
 * @brief EMBED_TRUE where the stack sent a Multicast Listener Report for @p group (RFC 2710 sec 4) since the case
 *        began.
 */
embed_bool host_peer_mld_reported(const uint8_t group[16]);

/**
 * @brief The IPv6 source of the first Multicast Listener Report for @p group, into @p source.
 *
 * @return EMBED_FALSE where the stack sent no report for @p group since the case began
 */
embed_bool host_peer_mld_report_source(const uint8_t group[16], uint8_t source[16]);

/** @brief The Multicast Listener Done messages (RFC 2710 sec 4) that the stack sent since the case began. */
unsigned host_peer_mld_dones(void);

/**
 * @brief Send one UDP datagram from the global IPv6 address of the peer to the IPv6 address @p dst, at @p dst_port.
 *        The address @p dst is a group or a unicast address.
 */
void host_peer_udp6_send(const uint8_t dst[16], uint16_t src_port, uint16_t dst_port, const void *data, size_t len);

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
    uint8_t type;     ///< PROTOCORE_NET_TYPE_V4
    uint8_t addr[16]; ///< the destination, network order, in the first four octets
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t tos;
    uint8_t ttl;               ///< the TTL of IPv4, or the Hop Limit of IPv6
    embed_bool link_broadcast; ///< the frame went to the Ethernet broadcast address
    embed_bool df;             ///< the IPv4 header had DF set (RFC 791 sec 3.1)
    uint16_t ip_id;            ///< the Identification field of the IPv4 header (RFC 791 sec 3.1)
    uint32_t ms;               ///< the virtual clock when the peer took it
    uint16_t len;
    uint8_t data[PROTOCORE_NET_HOST_DGRAM_LEN];
} protocore_net_host_dgram;

extern uint8_t protocore_net_host_tx[PROTOCORE_NET_HOST_TXCAP];
extern size_t protocore_net_host_tx_len;
extern protocore_net_host_dgram protocore_net_host_dgrams[PROTOCORE_NET_HOST_DGRAMS];
extern size_t protocore_net_host_dgram_n;
extern size_t protocore_net_host_dgram_sent;

/** @brief The TCP data that the stack sent since the last reset, with a terminator after it. */
const char *tcp_captured(void);
size_t tcp_captured_len(void);
void tcp_capture_reset(void);
void tcp_capture_disable(void);

/** @brief The TCP data that the stack sent, and its length. */
const uint8_t *protocore_net_host_sent(size_t *len);

/** @brief Open a connection from the peer to the test listener of the stack. The block of the stack, or NULL. */
protocore_pcb *host_peer_test_open(void);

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
void protocore_net_host_arm_reply(const void *data, size_t len);

/** @brief Drop the armed response. */
void protocore_net_host_reply_reset(void);

/** @brief Data from the peer on the connection of @p p. */
protocore_net_err protocore_net_host_deliver(protocore_pcb *p, const void *data, uint16_t n);

/** @brief A FIN from the peer on the connection of @p p. */
protocore_net_err protocore_net_host_close_peer(protocore_pcb *p);

/** @brief The UDP datagrams that the stack sent. */
size_t protocore_net_host_udp_count(void);
size_t protocore_net_host_udp_sent(void);
const protocore_net_host_dgram *protocore_net_host_udp_at(size_t i);
void protocore_net_host_udp_reset(void);

/**
 * @brief One datagram from the peer to @p port of the stack, from @p src_ip : @p src_port.
 *
 * @return 1 when the stack has a binding on @p port, 0 when it has none
 */
int protocore_net_host_udp_deliver(uint16_t port, const char *src_ip, uint16_t src_port, const void *data, uint16_t n);

/** @brief Drop the captures, the connections of the peer, and each connection and binding of the stack. */
void protocore_net_host_reset(void);

/** @brief The resets that the stack sent since the last reset of the count. Each abort of a connection sends one. */
int mock_abort_call_count(void);
void mock_abort_call_reset(void);

EMBED_END_DECLS

#endif // PROTOCORE_HOST_PEER_H
