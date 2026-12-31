// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_peer.c
 * @brief The peer of a host suite, over the host link. See host_peer.h.
 *
 * The peer builds each frame it sends with the header calls of idemIP, and reads each frame the stack sent with them.
 * It keeps one record per TCP connection. The record holds the two ports, the next sequence number that the peer
 * sends, and the next one that it expects. It also holds the window of the stack.
 */

#include "test/core_setup/hal/host/host_peer.h"

#include "ports/idemip/idemip_net.h"
#include "test/core_setup/hal/host/host_link.h"

#include "endian/endian.h"                 // magna_extremitas: the octets of a number
#include "memoria_operor/memoria_operor.h" // memor: the copies into each frame and each record
#include "shared/octets/octets.h"
#include "src/idemip.h" // the header calls of ARP, Ethernet, IPv4, TCP and UDP

// The numbers of a frame, the high octet first. Explicit casts keep the bits that each call reads.
static embed_u16 peer_rd16(const embed_u8 *from)
{
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = from, .width = MMGR_ENDIAN_16);
}

static embed_u32 peer_rd32(const embed_u8 *from)
{
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = from, .width = MMGR_ENDIAN_32);
}

static void peer_wr16(embed_u8 *dest, embed_u16 value)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = dest, .val = value, .width = MMGR_ENDIAN_16);
}

static void peer_wr32(embed_u8 *dest, embed_u32 value)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = dest, .val = value, .width = MMGR_ENDIAN_32);
}

// The peer is the far end of the host link, and a target has no host link.
#if !PROTOCORE_VENDOR_ESP

EMBED_BEGIN_DECLS

static const embed_u8 PEER_MAC[IDEMIP_MAC_LEN] = {0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u};
/** @brief The Ethernet address of the second router of the link. */
static const embed_u8 PEER_ROUTER2_MAC[IDEMIP_MAC_LEN] = {0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u};

/** @brief One TCP connection of the peer. */
typedef struct
{
    embed_bool used;
    embed_u32 peer_ip;    ///< the address of the peer end, host order: the one that the stack sent its SYN to
    embed_u16 peer_port;  ///< the port of the peer
    embed_u16 stack_port; ///< the port of the stack
    embed_u32 snd_nxt;    ///< the next sequence number that the peer sends
    embed_u32 snd_una;    ///< the oldest sequence number of the peer that the stack did not acknowledge
    embed_u32 rcv_nxt;    ///< the next sequence number that the peer expects from the stack
    embed_u32 rcv_acked;  ///< the acknowledgment that the peer sends while it holds its ACKs back
    embed_u32 stack_wnd;  ///< the window that the stack advertised last
    embed_bool hold;      ///< the peer holds back its acknowledgment of the data of the stack
    embed_bool stalled;   ///< the peer reads nothing, and advertises a zero window
    embed_bool served;    ///< the peer took the connection as a server, from a SYN of the stack
    embed_bool established;
    embed_bool fin_seen;     ///< the stack sent a FIN
    embed_bool fin_sent;     ///< the peer sent a FIN
    embed_bool rst_seen;     ///< the stack sent a RST
    embed_bool refuse;       ///< the peer answers the SYN,ACK of the stack with a RST, and drops the connection
    embed_bool hold_syn_ack; ///< the peer holds back its ACK of the SYN,ACK of the stack
    embed_bool syn_acked;    ///< the stack answered the SYN of the peer with a SYN,ACK
    embed_bool v6;           ///< the connection runs over IPv6, between peer_ip6 and stack_ip6
    embed_u8 peer_ip6[16];   ///< the IPv6 address of the peer end
    embed_u8 stack_ip6[16];  ///< the IPv6 address of the stack end
} PeerConn;

/** @brief The state of the peer. */
typedef struct
{
    PeerConn conn[HOST_PEER_CONNS];
    embed_u16 next_port;          ///< the next ephemeral port that the peer opens from
    embed_u32 next_iss;           ///< the sequence number of the next SYN, 0 for one from the place of its record
    embed_bool next_refuse;       ///< the peer answers the SYN,ACK of the next connection with a RST
    int resets;                   ///< the RST segments that the stack sent
    int unreachables;             ///< the ICMP Destination Unreachable messages that the stack sent
    protocore_pcb *accepted;      ///< the control block that the test listener took last
    protocore_pcb *listener;      ///< the test listener of the stack
    const embed_u8 *reply;        ///< the response that the peer sends as a server [BORROWS], EMBED_NULL for none
    embed_word reply_len;         ///< the octets of the response
    embed_word reply_at;          ///< the octets of the response that went out
    int reply_conn;               ///< the connection that the response goes out on, -1 before the request
    embed_bool pumping;           ///< a pump runs: a wait inside a pass does not start a second one
    embed_u16 syn_port;           ///< the port of the peer that the SYN rule names, 0 for none
    embed_u8 syn_answer;          ///< what the peer does with a SYN to syn_port: a HostPeerSynAnswer
    embed_u32 dhcp_address;       ///< the address of the lease that the peer serves, 0 for no DHCP server
    embed_u32 dhcp_dns;           ///< the name server of option 6 of the lease, 0 for no option 6
    embed_u32 dhcp_ntp;           ///< the time server of option 42 of the lease, 0 for no option 42
    embed_u32 dhcp_mask;          ///< the subnet mask of the lease, 0 for HOST_PEER_MASK
    embed_u32 dhcp_router;        ///< the router of the lease, 0 for HOST_PEER_GATEWAY
    embed_u32 dhcp_route_dest;    ///< the subnet of the option 121 route of the lease
    embed_u32 dhcp_route_router;  ///< the router of that route, 0 for a subnet on the link
    embed_u8 dhcp_route_bits;     ///< the width of that route, 0 for no option 121
    embed_u32 arp_target;         ///< the target of the last ARP REQUEST that the stack sent
    embed_u8 dhcp_client_id[255]; ///< option 61 of the last DHCP message of the stack (RFC 2132 sec 9.14)
    embed_u8 dhcp_client_id_len;  ///< the octets of that option, 0 for no option 61
    unsigned router_solicits;     ///< the Router Solicitations that the stack sent (RFC 4861 sec 6.3.7)
    embed_u32 router_solicit_ms[HOST_PEER_RS_LOG]; ///< the time of each of the first HOST_PEER_RS_LOG of them
    unsigned dhcp_naks;                     ///< the DHCPREQUEST messages that the peer still answers with a DHCPNAK
    unsigned dhcp_declines;                 ///< the DHCPDECLINE messages that the stack sent
    unsigned arp_probes;                    ///< the ARP Probes that the stack sent (RFC 5227 sec 1.1)
    unsigned arp_announcements;             ///< the ARP Announcements that the stack sent (RFC 5227 sec 1.1)
    unsigned arp_requests;                  ///< the other ARP REQUESTs that the stack sent (RFC 826)
    embed_bool router6;                     ///< the peer is the IPv6 router of the link, and answers each solicitation
    unsigned mld_reports;                   ///< the MLDv1 Reports and the MLDv2 records that the stack sent
    unsigned na_seen;                       ///< the Neighbor Advertisements that the stack sent
    unsigned na_unsolicited;                ///< those of them to the all-routers group (RFC 9131 sec 6.1.2)
    embed_u8 na_unsolicited_flags;          ///< the R, S and O flags of the last of those
    embed_bool ns_silent;                   ///< the peer answers no solicitation for an address of the link
    embed_u8 udp6_src[IDEMIP_IP6_ADDR_LEN]; ///< the source of the last IPv6 datagram of the stack
    embed_bool udp6_router2;                ///< that datagram went to the Ethernet address of the second router
    unsigned dad_solicits;                  ///< the solicitations of Duplicate Address Detection that the stack sent
    unsigned dad_nonces;                    ///< those of them with a Nonce option (RFC 7527 sec 4.1)
    embed_u8 dad_nonce[IDEMIP_DAD_NONCE_LEN]; ///< the nonce of the last of those
    unsigned dad_echoes;                      ///< the next solicitations of DAD that the peer sends back to the stack
    unsigned dad_contends;  ///< the next solicitations of DAD that the peer answers with one of its own
    unsigned ns_multicasts; ///< the solicitations of the stack to a solicited-node group, but those of DAD
    embed_u32 ns_multicast_ms[HOST_PEER_NS_LOG]; ///< the time of each of the first of those
    embed_u32 ra_retrans_ms;      ///< the Retrans Timer of each advertisement of the peer, 0 for unspecified
    embed_bool ra_no_default;     ///< each advertisement has a Router Lifetime of 0 (RFC 4861 sec 4.2)
    embed_u8 ra_route_bits;       ///< the Prefix Length of the Route Information option, 0 for no option
    embed_bool ra_has_dns;        ///< each Router Advertisement has a Recursive DNS Server option
    embed_u32 ra_dns_lifetime_s;  ///< the Lifetime of that option
    embed_u8 ra_dns[16];          ///< the server in that option
    embed_u8 ra_route[16];        ///< the Prefix of that option (RFC 4191 sec 2.3)
    embed_u8 ra_flags;            ///< the M and O flags of each advertisement (RFC 4861 sec 4.2)
    embed_bool dhcp6_on;          ///< the peer is the DHCPv6 server of the link (RFC 8415)
    embed_bool dhcp6_assigns;     ///< the server gives the address dhcp6_address in an IA_NA
    embed_bool dhcp6_has_dns;     ///< each Reply has option 23
    embed_bool dhcp6_has_ntp;     ///< each Reply has option 56
    embed_bool dhcp6_multicast;   ///< each message goes to All_Nodes
    embed_u8 dhcp6_address[16];   ///< the address of the IA_NA (RFC 8415 sec 21.6)
    embed_u8 dhcp6_dns[16];       ///< the name server of option 23 (RFC 3646 sec 3)
    embed_u8 dhcp6_ntp[16];       ///< the time server of option 56 (RFC 5908 sec 4.1)
    unsigned dhcp6_requests;      ///< the Request messages that the stack sent
    unsigned dhcp6_info_requests; ///< the Information-request messages that the stack sent
    unsigned dhcp6_declines;      ///< the Decline messages that the stack sent
    embed_u8 mld_groups[HOST_PEER_MLD_LOG][16];  ///< the group of each of the first HOST_PEER_MLD_LOG reports
    embed_u8 mld_sources[HOST_PEER_MLD_LOG][16]; ///< the IPv6 source of each of those reports
    unsigned mld_leaves;             ///< the MLDv1 Done messages and the MLDv2 TO_IN({}) records that the stack sent
    unsigned igmp_reports;           ///< the IGMPv3 Reports that the stack sent (RFC 3376 sec 4.2)
    unsigned igmp_malformed;         ///< the IGMP messages whose IPv4 header or checksum breaks RFC 3376 sec 4
    embed_u8 igmp_record;            ///< the Record Type of the last record of the last IGMPv3 Report
    embed_u32 igmp_group;            ///< the Multicast Address of that record, in host order
    embed_bool distant;              ///< each new IPv4 connection of the peer comes from HOST_PEER_FAR_IP
    embed_u16 path_mtu;              ///< the MTU of the path behind the gateway (RFC 1191 sec 2), 0 for no limit
    embed_u32 too_big_seq;           ///< what each Datagram Too Big adds to the quoted sequence number
    HostPeerTooBigForm too_big_form; ///< the RFC 4884 form of each Datagram Too Big
    embed_bool udp6_zero_cksum;      ///< each IPv6 UDP datagram of the peer carries a zero Checksum (RFC 6936 sec 4)
    unsigned too_bigs;               ///< the Datagram Too Big messages that the peer sent
    embed_u16 unreachable_port;      ///< the gateway refuses each TCP segment to this port, 0 for none
    embed_u8 unreachable_code;       ///< the code of each Destination Unreachable that it answers with
    unsigned gateway_refusals;       ///< those Destination Unreachable messages
    HostPeerIcmp4 icmp4;             ///< the ICMPv4 messages of the stack, and the last one
    HostPeerIpError ip_error;        ///< the ICMP errors of the stack over IPv4 and IPv6, and the last one
    embed_u16 fragment_id;           ///< the Identification of the last datagram that went out in fragments
    embed_u16 tcp_text_max;          ///< the longest TCP text of the stack that the path carried, since the last read
    embed_bool tcp_df;               ///< the last IPv4 TCP segment of the stack had DF set
    HostPeerMarks control;           ///< the marks of the last TCP segment of the stack with no data
    embed_bool capture_on;
    embed_bool started;
} Peer;

static Peer s_peer;

static void peer_ensure(void);

embed_u8 protocore_net_host_tx[PROTOCORE_NET_HOST_TXCAP];
embed_word protocore_net_host_tx_len;
protocore_net_host_dgram protocore_net_host_dgrams[PROTOCORE_NET_HOST_DGRAMS];
embed_word protocore_net_host_dgram_n;
embed_word protocore_net_host_dgram_sent;

// ---------------------------------------------------------------------------
// The frames that the peer sends
// ---------------------------------------------------------------------------

static void peer_ip4_frame(embed_u8 *frame, embed_u32 src, embed_u32 dst, embed_u8 proto, embed_word upper_len)
{
    IdemIpIp4Fields fields = {0};
    fields.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + upper_len);
    fields.ttl = 64u;
    fields.proto = proto;
    fields.src = src;
    fields.dst = dst;
    idemip_ip4_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    idemip_eth_build(frame, protocore_host_link_mac(), PEER_MAC, IDEMIP_ETHERTYPE_IPV4);
}

static void peer_put(embed_u8 *frame, embed_word payload_len)
{
    const embed_word len = IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, payload_len);
    (void)protocore_host_link_put(frame, len);
}

static void peer6_put(embed_u8 *frame, const embed_u8 *src, const embed_u8 *dst, embed_u8 nh, embed_u8 hop_limit,
                      embed_word upper_len, const embed_u8 *mac);

// One TCP segment from the peer on connection @p c.
static void peer_tcp_send(PeerConn *c, embed_u8 flags, const embed_u8 *data, embed_word len)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const seg = frame + IDEMIP_ETH_HDR_LEN + (c->v6 ? IDEMIP_IPV6_HDR_LEN : IDEMIP_IPV4_HDR_LEN);
    const embed_word hdr = (flags & IDEMIP_TCP_SYN) != 0u ? IDEMIP_TCP_HDR_LEN + 4u : IDEMIP_TCP_HDR_LEN;
    seg[0] = (embed_u8)(c->peer_port >> 8);
    seg[1] = (embed_u8)c->peer_port;
    seg[2] = (embed_u8)(c->stack_port >> 8);
    seg[3] = (embed_u8)c->stack_port;
    const embed_u32 ack_to = c->hold ? c->rcv_acked : c->rcv_nxt;
    const embed_u32 ack = (flags & IDEMIP_TCP_ACK) != 0u ? ack_to : 0u;
    for (unsigned i = 0u; i < 4u; i++)
    {
        seg[4u + i] = (embed_u8)(c->snd_nxt >> (24u - 8u * i));
        seg[8u + i] = (embed_u8)(ack >> (24u - 8u * i));
    }
    seg[12] = (embed_u8)((hdr / 4u) << 4);
    seg[13] = flags;
    const embed_u16 wnd = c->stalled ? 0u : 0xFFFFu;
    seg[14] = (embed_u8)(wnd >> 8);
    seg[15] = (embed_u8)wnd;
    if ((flags & IDEMIP_TCP_SYN) != 0u)
    {
        (void)idemip_tcp_opt_put_mss(seg + IDEMIP_TCP_HDR_LEN, 1460u);
    }
    if (len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seg + hdr, .src = data, .bytes = len);
    }
    if (c->v6)
    {
        // RFC 8200 sec 8.1: the checksum covers the pseudo-header of IPv6.
        const embed_u32 pseudo =
            idemip_ip6_pseudo_accum(0u, c->peer_ip6, c->stack_ip6, (embed_u32)(hdr + len), IDEMIP_IP6_NH_TCP);
        const embed_u16 sum6 = idemip_cksum_final(idemip_cksum_accum(pseudo, seg, hdr + len));
        seg[16] = (embed_u8)(sum6 >> 8);
        seg[17] = (embed_u8)sum6;
        peer6_put(frame, c->peer_ip6, c->stack_ip6, IDEMIP_IP6_NH_TCP, 64u, hdr + len, protocore_host_link_mac());
        c->snd_nxt += (embed_u32)len + ((flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_FIN)) != 0u ? 1u : 0u);
        return;
    }
    const embed_u32 src = c->peer_ip != 0u ? c->peer_ip : HOST_PEER_IP;
    const embed_u16 sum = idemip_tcp_cksum_compute(seg, hdr + len, src, HOST_PEER_STACK_IP);
    seg[16] = (embed_u8)(sum >> 8);
    seg[17] = (embed_u8)sum;
    peer_ip4_frame(frame, src, HOST_PEER_STACK_IP, IDEMIP_IP4_PROTO_TCP, hdr + len);
    peer_put(frame, IDEMIP_IPV4_HDR_LEN + hdr + len);
    c->snd_nxt += (embed_u32)len + ((flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_FIN)) != 0u ? 1u : 0u);
}

// One ARP packet from the peer: a REQUEST for the stack from @p sender, or a REPLY to the stack.
static void peer_arp(embed_u16 op, embed_u32 sender, const embed_u8 *target_mac, embed_u32 target)
{
    embed_u8 frame[IDEMIP_ETH_FRAME_MIN + 4u] = {0};
    static const embed_u8 broadcast[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    if (op == IDEMIP_ARP_OP_REQUEST)
    {
        idemip_arp_build_request(frame + IDEMIP_ETH_HDR_LEN, PEER_MAC, sender, target);
        idemip_eth_build(frame, broadcast, PEER_MAC, IDEMIP_ETHERTYPE_ARP);
    }
    else
    {
        idemip_arp_build_reply(frame + IDEMIP_ETH_HDR_LEN, PEER_MAC, sender, target_mac, target);
        idemip_eth_build(frame, target_mac, PEER_MAC, IDEMIP_ETHERTYPE_ARP);
    }
    peer_put(frame, IDEMIP_ARP_LEN);
}

// ---------------------------------------------------------------------------
// The frames that the stack sends
// ---------------------------------------------------------------------------

// EMBED_TRUE where a new connection may take the record: it holds none, or both sides closed the one it holds. A test
// peer keeps no TIME-WAIT, and a closed record stays as it was until a new connection takes it. Thus a case reads its
// state after the close.
static embed_bool peer_record_free(const PeerConn *c)
{
    return (embed_bool)(!c->used || (c->fin_seen && c->fin_sent));
}

static PeerConn *peer_find(embed_u16 peer_port, embed_u16 stack_port)
{
    for (unsigned i = 0u; i < HOST_PEER_CONNS; i++)
    {
        PeerConn *const c = &s_peer.conn[i];
        if (c->used && c->peer_port == peer_port && c->stack_port == stack_port)
        {
            return c;
        }
    }
    return EMBED_NULL;
}

static void peer_capture(const embed_u8 *data, embed_word len)
{
    if (!s_peer.capture_on)
    {
        return;
    }
    const embed_word room = EMBED_SIZEOF(protocore_net_host_tx) - 1u - protocore_net_host_tx_len;
    const embed_word take = len < room ? len : room;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = protocore_net_host_tx + protocore_net_host_tx_len, .src = data,
               .bytes = take);
    protocore_net_host_tx_len += take;
    protocore_net_host_tx[protocore_net_host_tx_len] = '\0';
}

// A SYN from the stack that no connection of the peer matches. The peer listens on each port, as a server does for the
// connections that a suite opens from the stack. RFC 9293 sec 3.10.7.2: the peer takes the sequence number of the SYN,
// and answers with its own SYN and the ACK of it. A SYN that finds each record taken gets no answer.
static void peer_tcp_accept(const embed_u8 *seg, embed_u32 dst, const embed_u8 *src6, const embed_u8 *dst6)
{
    for (unsigned i = 0u; i < HOST_PEER_CONNS; i++)
    {
        PeerConn *const c = &s_peer.conn[i];
        if (!peer_record_free(c))
        {
            continue;
        }
        *c = (PeerConn){0};
        c->used = EMBED_TRUE;
        c->peer_ip = dst;
        c->peer_port = idemip_tcp_dst_port(seg);
        c->stack_port = idemip_tcp_src_port(seg);
        c->rcv_nxt = idemip_tcp_seq(seg) + 1u;
        c->stack_wnd = idemip_tcp_window(seg);
        c->snd_nxt = 0x20000000u + ((embed_u32)i << 20);
        c->snd_una = c->snd_nxt;
        c->served = EMBED_TRUE;
        c->established = EMBED_TRUE;
        if (dst6 != EMBED_NULL)
        {
            // The peer answers from the address that the SYN of the stack went to.
            c->v6 = EMBED_TRUE;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->peer_ip6, .src = dst6, .bytes = 16u);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->stack_ip6, .src = src6, .bytes = 16u);
        }
        peer_tcp_send(c, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, EMBED_NULL, 0u);
        return;
    }
}

// The next part of the armed response on connection @p c, as far as the window of the stack takes it. A FIN follows the
// last octet: it ends a body that the close delimits (RFC 9112 sec 6.3 item 8).
static void peer_reply_more(PeerConn *c)
{
    while (s_peer.reply_at < s_peer.reply_len)
    {
        const embed_u32 in_flight = c->snd_nxt - c->snd_una;
        const embed_word room = c->stack_wnd > in_flight ? (embed_word)(c->stack_wnd - in_flight) : 0u;
        embed_word take = s_peer.reply_len - s_peer.reply_at;
        take = take < 1400u ? take : 1400u;
        take = take < room ? take : room;
        if (take == 0u)
        {
            return;
        }
        peer_tcp_send(c, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH, s_peer.reply + s_peer.reply_at, take);
        s_peer.reply_at += take;
    }
    peer_tcp_send(c, IDEMIP_TCP_FIN | IDEMIP_TCP_ACK, EMBED_NULL, 0u);
    c->fin_sent = EMBED_TRUE;
    s_peer.reply = EMBED_NULL;
}

// One TCP segment from the stack, of @p seg_len octets. Over IPv4, @p dst4 is the address that it went to, and @p src6
// and @p dst6 are EMBED_NULL. Over IPv6, they are its two addresses.
static void peer_tcp_seg(const embed_u8 *seg, embed_word seg_len, embed_u32 dst4, const embed_u8 *src6,
                         const embed_u8 *dst6)
{
    const embed_word hdr = idemip_tcp_hdr_len(seg);
    const embed_u8 flags = idemip_tcp_flags(seg);
    PeerConn *c = peer_find(idemip_tcp_dst_port(seg), idemip_tcp_src_port(seg));
    if (c != EMBED_NULL && flags == IDEMIP_TCP_SYN && peer_record_free(c))
    {
        // Both sides closed the connection of the record. The SYN opens a new one on the same ports.
        c->used = EMBED_FALSE;
        c = EMBED_NULL;
    }
    if ((flags & IDEMIP_TCP_RST) != 0u)
    {
        s_peer.resets++;
        if (c != EMBED_NULL)
        {
            c->rst_seen = EMBED_TRUE;
            c->used = EMBED_FALSE;
        }
        return;
    }
    if (c == EMBED_NULL && flags == IDEMIP_TCP_SYN && s_peer.syn_port != 0u &&
        idemip_tcp_dst_port(seg) == s_peer.syn_port)
    {
        if (s_peer.syn_answer == HOST_PEER_SYN_REFUSE)
        {
            // RFC 9293 sec 3.10.7.1: a SYN to a closed port draws <SEQ=0><ACK=SEG.SEQ+1><CTL=RST,ACK>.
            PeerConn closed = {.peer_ip = dst4,
                               .peer_port = idemip_tcp_dst_port(seg),
                               .stack_port = idemip_tcp_src_port(seg),
                               .rcv_nxt = idemip_tcp_seq(seg) + 1u};
            if (dst6 != EMBED_NULL)
            {
                closed.v6 = EMBED_TRUE;
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = closed.peer_ip6, .src = dst6, .bytes = 16u);
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = closed.stack_ip6, .src = src6, .bytes = 16u);
            }
            peer_tcp_send(&closed, IDEMIP_TCP_RST | IDEMIP_TCP_ACK, EMBED_NULL, 0u);
        }
        return;
    }
    if (c == EMBED_NULL && flags == IDEMIP_TCP_SYN)
    {
        peer_tcp_accept(seg, dst4, src6, dst6);
        return;
    }
    if (c == EMBED_NULL)
    {
        return;
    }
    c->stack_wnd = idemip_tcp_window(seg);
    const embed_u32 seq = idemip_tcp_seq(seg);
    // RFC 9293 sec 3.10.7.4 fifth: an ACK in the range from SND.UNA to SND.NXT moves SND.UNA.
    const embed_u32 acked = idemip_tcp_ack(seg);
    if ((flags & IDEMIP_TCP_ACK) != 0u && (acked - c->snd_una) <= (c->snd_nxt - c->snd_una))
    {
        c->snd_una = acked;
    }
    if ((flags & IDEMIP_TCP_SYN) != 0u && (flags & IDEMIP_TCP_ACK) != 0u)
    {
        c->rcv_nxt = seq + 1u;
        c->syn_acked = EMBED_TRUE;
        // In a hold, the peer sends its ACK later, from host_peer_handshake_finish().
        if (c->hold_syn_ack)
        {
            return;
        }
        if (c->refuse)
        {
            // RFC 9293 sec 3.10.7.4 second check: a RST in the window of the stack, at the ACK that the SYN,ACK
            // carries.
            c->snd_nxt = acked;
            peer_tcp_send(c, IDEMIP_TCP_RST | IDEMIP_TCP_ACK, EMBED_NULL, 0u);
            c->used = EMBED_FALSE;
            return;
        }
        c->established = EMBED_TRUE;
        peer_tcp_send(c, IDEMIP_TCP_ACK, EMBED_NULL, 0u);
        return;
    }
    const embed_word text = seg_len - hdr;
    embed_bool answer = EMBED_FALSE;
    if (text != 0u)
    {
        if (seq == c->rcv_nxt)
        {
            peer_capture(seg + hdr, text);
            c->rcv_nxt += (embed_u32)text;
        }
        answer = EMBED_TRUE;
    }
    if ((flags & IDEMIP_TCP_FIN) != 0u && seq + (embed_u32)text == c->rcv_nxt)
    {
        c->rcv_nxt += 1u;
        c->fin_seen = EMBED_TRUE;
        answer = EMBED_TRUE;
    }
    // A peer that holds its ACKs back sends none, and the data of the stack stays in its retransmission queue.
    if (answer && !c->hold)
    {
        peer_tcp_send(c, IDEMIP_TCP_ACK, EMBED_NULL, 0u);
    }
    // A server answers the request of the stack. The response that a case armed goes out, as far as the window of the
    // stack takes it. Each later segment of the stack lets more go.
    const int index = (int)(c - s_peer.conn);
    if (s_peer.reply != EMBED_NULL && c->served && !c->fin_sent &&
        (s_peer.reply_conn == index || (s_peer.reply_conn < 0 && text != 0u)))
    {
        s_peer.reply_conn = index;
        peer_reply_more(c);
    }
    // The stack closed its side. The peer closes its own, as a client does when its read ends. Thus the stack passes
    // through TIME-WAIT and does not hold the TCB in FIN-WAIT-2.
    if (c->fin_seen && !c->fin_sent)
    {
        peer_tcp_send(c, IDEMIP_TCP_FIN | IDEMIP_TCP_ACK, EMBED_NULL, 0u);
        c->fin_sent = EMBED_TRUE;
    }
}

// One UDP datagram from the peer at @p src to @p dst of the stack.
static void peer_udp_put(embed_u32 src, embed_u32 dst, embed_u16 src_port, embed_u16 dst_port, const embed_u8 *data,
                         embed_word len)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const dgram = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    const embed_u16 udp_len = (embed_u16)(IDEMIP_UDP_HDR_LEN + len);
    idemip_udp_build(dgram, src_port, dst_port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = data, .bytes = len);
    idemip_udp_cksum_write(dgram, udp_len, src, dst);
    peer_ip4_frame(frame, src, dst, IDEMIP_IP4_PROTO_UDP, udp_len);
    peer_put(frame, IDEMIP_IPV4_HDR_LEN + udp_len);
}

// The data of option @p code of the DHCP message @p msg (RFC 2132 sec 2), and its length into @p option_len. EMBED_NULL
// where the message has no such option, or the option runs past the message.
static const embed_u8 *peer_dhcp_option(const embed_u8 *msg, embed_word len, embed_u8 code, embed_u8 *option_len)
{
    embed_word at = IDEMIP_DHCP4_MSG_OFF_OPTIONS;
    while (at < len && msg[at] != IDEMIP_DHCP4_OPT_END)
    {
        if (msg[at] == IDEMIP_DHCP4_OPT_PAD)
        {
            at++;
            continue;
        }
        if (at + 2u >= len || at + 2u + msg[at + 1u] > len)
        {
            return EMBED_NULL;
        }
        if (msg[at] == code)
        {
            *option_len = msg[at + 1u];
            return msg + at + 2u;
        }
        at += 2u + msg[at + 1u];
    }
    return EMBED_NULL;
}

// The value of option 53 of the DHCP message @p msg (RFC 2132 sec 9.6), 0 where it has none.
static embed_u8 peer_dhcp_type(const embed_u8 *msg, embed_word len)
{
    embed_u8 option_len = 0u;
    const embed_u8 *const type = peer_dhcp_option(msg, len, IDEMIP_DHCP4_OPT_MSG_TYPE, &option_len);
    return (type != EMBED_NULL && option_len != 0u) ? type[0] : 0u;
}

// Writes the option @p code with the four octets of @p value at @p at, and gives the octet after it.
static embed_word peer_dhcp_opt32(embed_u8 *out, embed_word at, embed_u8 code, embed_u32 value)
{
    out[at] = code;
    out[at + 1u] = 4u;
    peer_wr32(out + at + 2u, value);
    return at + 6u;
}

// The answer of the DHCP server at the gateway to a message of the client (RFC 2131 sec 4.3.1 and sec 4.3.2). It is a
// DHCPOFFER for a DHCPDISCOVER, and a DHCPACK for a DHCPREQUEST. While dhcp_naks is above 0, a DHCPREQUEST draws a
// DHCPNAK. The client sets the BROADCAST bit. Thus each answer goes to the limited broadcast address (sec 4.1).
static void peer_dhcp_answer(const embed_u8 *msg, embed_word len)
{
    if (len < IDEMIP_DHCP4_MSG_OFF_OPTIONS || msg[IDEMIP_DHCP4_MSG_OFF_OP] != IDEMIP_DHCP4_OP_BOOTREQUEST ||
        peer_rd32(msg + IDEMIP_DHCP4_MSG_OFF_COOKIE) != IDEMIP_DHCP4_MAGIC_COOKIE)
    {
        return;
    }
    const embed_u8 type = peer_dhcp_type(msg, len);
    // RFC 2132 sec 9.14: the peer keeps the client identifier of the last message, for host_peer_dhcp_client_id.
    embed_u8 client_id_len = 0u;
    const embed_u8 *const client_id = peer_dhcp_option(msg, len, IDEMIP_DHCP4_OPT_CLIENT_ID, &client_id_len);
    s_peer.dhcp_client_id_len = client_id != EMBED_NULL ? client_id_len : 0u;
    if (client_id != EMBED_NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.dhcp_client_id, .src = client_id, .bytes = client_id_len);
    }
    embed_u8 answer = 0u;
    if (type == IDEMIP_DHCP4_DISCOVER)
    {
        answer = IDEMIP_DHCP4_OFFER;
    }
    else if (type == IDEMIP_DHCP4_REQUEST && s_peer.dhcp_naks != 0u)
    {
        s_peer.dhcp_naks--;
        answer = IDEMIP_DHCP4_NAK;
    }
    else if (type == IDEMIP_DHCP4_REQUEST)
    {
        answer = IDEMIP_DHCP4_ACK;
    }
    else
    {
        // Sec 4.3.3: a DHCPDECLINE draws no answer.
        if (type == IDEMIP_DHCP4_DECLINE)
        {
            s_peer.dhcp_declines++;
        }
        return;
    }
    const embed_bool nak = (embed_bool)(answer == IDEMIP_DHCP4_NAK);
    embed_u8 out[IDEMIP_DHCP4_MSG_BOOTP_MIN] = {0};
    out[IDEMIP_DHCP4_MSG_OFF_OP] = IDEMIP_DHCP4_OP_BOOTREPLY;
    out[IDEMIP_DHCP4_MSG_OFF_HTYPE] = msg[IDEMIP_DHCP4_MSG_OFF_HTYPE];
    out[IDEMIP_DHCP4_MSG_OFF_HLEN] = msg[IDEMIP_DHCP4_MSG_OFF_HLEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + IDEMIP_DHCP4_MSG_OFF_XID, .src = msg + IDEMIP_DHCP4_MSG_OFF_XID,
               .bytes = 4u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + IDEMIP_DHCP4_MSG_OFF_FLAGS, .src = msg + IDEMIP_DHCP4_MSG_OFF_FLAGS,
               .bytes = 2u);
    // Table 3: the 'yiaddr' of a DHCPNAK is 0, and it carries no lease time, mask, router or name server.
    peer_wr32(out + IDEMIP_DHCP4_MSG_OFF_YIADDR, nak ? 0u : s_peer.dhcp_address);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + IDEMIP_DHCP4_MSG_OFF_CHADDR,
               .src = msg + IDEMIP_DHCP4_MSG_OFF_CHADDR, .bytes = IDEMIP_DHCP4_CHADDR_LEN);
    peer_wr32(out + IDEMIP_DHCP4_MSG_OFF_COOKIE, IDEMIP_DHCP4_MAGIC_COOKIE);
    embed_word at = IDEMIP_DHCP4_MSG_OFF_OPTIONS;
    out[at] = IDEMIP_DHCP4_OPT_MSG_TYPE;
    out[at + 1u] = 1u;
    out[at + 2u] = answer;
    at += 3u;
    at = peer_dhcp_opt32(out, at, IDEMIP_DHCP4_OPT_SERVER_ID, HOST_PEER_GATEWAY);
    if (!nak)
    {
        at = peer_dhcp_opt32(out, at, IDEMIP_DHCP4_OPT_LEASE_TIME, 3600u);
        at = peer_dhcp_opt32(out, at, IDEMIP_DHCP4_OPT_SUBNET_MASK,
                             s_peer.dhcp_mask != 0u ? s_peer.dhcp_mask : HOST_PEER_MASK);
        at = peer_dhcp_opt32(out, at, IDEMIP_DHCP4_OPT_ROUTER,
                             s_peer.dhcp_router != 0u ? s_peer.dhcp_router : HOST_PEER_GATEWAY);
    }
    if (!nak && s_peer.dhcp_dns != 0u)
    {
        at = peer_dhcp_opt32(out, at, IDEMIP_DHCP4_OPT_DNS_SERVER, s_peer.dhcp_dns);
    }
    if (!nak && s_peer.dhcp_ntp != 0u)
    {
        at = peer_dhcp_opt32(out, at, IDEMIP_DHCP4_OPT_NTP_SERVER, s_peer.dhcp_ntp);
    }
    if (!nak && s_peer.dhcp_route_bits != 0u)
    {
        const embed_u8 bits = s_peer.dhcp_route_bits == HOST_PEER_ROUTE_DEFAULT ? 0u : s_peer.dhcp_route_bits;
        // RFC 3442: the width, the significant octets of the subnet number, then the router.
        // Explicit casts narrow counts that are at most 9 octets
        const embed_u8 octets = (embed_u8)((bits + 7u) / 8u);
        embed_u8 dest[4];
        peer_wr32(dest, s_peer.dhcp_route_dest);
        out[at] = IDEMIP_DHCP4_OPT_ROUTES;
        out[at + 1u] = (embed_u8)(1u + octets + 4u);
        out[at + 2u] = bits;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + at + 3u, .src = dest, .bytes = octets);
        peer_wr32(out + at + 3u + octets, s_peer.dhcp_route_router);
        at += 3u + octets + 4u;
    }
    out[at] = IDEMIP_DHCP4_OPT_END;
    peer_udp_put(HOST_PEER_GATEWAY, 0xFFFFFFFFu, IDEMIP_DHCP4_PORT_SERVER, IDEMIP_DHCP4_PORT_CLIENT, out,
                 EMBED_SIZEOF(out));
}

static void peer_udp_in(const embed_u8 *frame, const embed_u8 *ip, embed_word ip_len)
{
    const embed_word ihl = idemip_ip4_hdr_len(ip);
    const embed_u8 *const dgram = ip + ihl;
    (void)ip_len;
    if (s_peer.dhcp_address != 0u && idemip_udp_dst_port(dgram) == IDEMIP_DHCP4_PORT_SERVER)
    {
        peer_dhcp_answer(dgram + IDEMIP_UDP_HDR_LEN, idemip_udp_payload_len(dgram));
    }
    protocore_net_host_dgram_sent++;
    if (protocore_net_host_dgram_n >= PROTOCORE_NET_HOST_DGRAMS)
    {
        return;
    }
    protocore_net_host_dgram *const d = &protocore_net_host_dgrams[protocore_net_host_dgram_n++];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = d, .val = 0, .bytes = EMBED_SIZEOF(*d));
    d->type = PROTOCORE_NET_TYPE_V4;
    const embed_u32 dst = idemip_ip4_dst(ip);
    d->addr[0] = (embed_u8)(dst >> 24);
    d->addr[1] = (embed_u8)(dst >> 16);
    d->addr[2] = (embed_u8)(dst >> 8);
    d->addr[3] = (embed_u8)dst;
    d->src_port = idemip_udp_src_port(dgram);
    d->dst_port = idemip_udp_dst_port(dgram);
    d->tos = idemip_ip4_tos(ip);
    d->ttl = idemip_ip4_ttl(ip);
    d->df = idemip_ip4_df(ip);
    d->ip_id = idemip_ip4_id(ip);
    // The destination address is the first field of the Ethernet header (RFC 894).
    static const embed_u8 broadcast[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    d->link_broadcast = (embed_bool)(protocore_octets_eq(frame, broadcast, IDEMIP_MAC_LEN));
    d->ms = (embed_u32)protocore_platform_millis();
    const embed_u16 len = idemip_udp_payload_len(dgram);
    d->len = len < EMBED_SIZEOF(d->data) ? len : (embed_u16)EMBED_SIZEOF(d->data);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = d->data, .src = dgram + IDEMIP_UDP_HDR_LEN, .bytes = d->len);
}

// ---------------------------------------------------------------------------
// IPv6: the peer is a host on the link, and the router of the link (RFC 4861)
// ---------------------------------------------------------------------------

static const embed_u8 s_peer_ip6[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_IP6;
static const embed_u8 s_peer_ll6[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_LL6;
static const embed_u8 s_peer_prefix6[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_PREFIX6;
static const embed_u8 s_peer_router2_ll6[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_ROUTER2_LL6;
static const embed_u8 s_peer_router2_prefix6[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_ROUTER2_PREFIX6;
static const embed_u8 s_peer_all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                               0u,    0u,    0u, 0u, 0u, 0u, 0u, 0x01u};

static embed_bool peer6_same(const embed_u8 *a, const embed_u8 *b)
{
    return (embed_bool)(protocore_octets_eq(a, b, IDEMIP_IP6_ADDR_LEN));
}

// RFC 2464 sec 7: the Ethernet address of a multicast group, 33:33 and the last four octets of the group.
static void peer6_group_mac(const embed_u8 *group, embed_u8 *mac)
{
    mac[0] = 0x33u;
    mac[1] = 0x33u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac + 2u, .src = group + 12u, .bytes = 4u);
}

// One IPv6 packet from the peer at @p src to @p dst, with the @p upper_len octets at the upper layer of @p frame. It
// goes to the Ethernet address @p mac.
static void peer6_put(embed_u8 *frame, const embed_u8 *src, const embed_u8 *dst, embed_u8 nh, embed_u8 hop_limit,
                      embed_word upper_len, const embed_u8 *mac)
{
    const IdemIpIp6BuildArgs fields = {.src = src,
                                       .dst = dst,
                                       .flow_label = 0u,
                                       .payload_len = (embed_u16)upper_len,
                                       .traffic_class = 0u,
                                       .next_hdr = nh,
                                       .hop_limit = hop_limit};
    idemip_ip6_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    // The second router of the link sends from its own Ethernet address, and each other packet from that of the peer.
    idemip_eth_build(frame, mac, peer6_same(src, s_peer_router2_ll6) ? PEER_ROUTER2_MAC : PEER_MAC,
                     IDEMIP_ETHERTYPE_IPV6);
    peer_put(frame, IDEMIP_IPV6_HDR_LEN + upper_len);
}

// The ICMPv6 checksum of the @p len octets at @p msg (RFC 4443 sec 2.3), written into its field.
static void peer6_icmp_sum(embed_u8 *msg, embed_word len, const embed_u8 *src, const embed_u8 *dst)
{
    msg[2] = 0u;
    msg[3] = 0u;
    const embed_u16 sum = idemip_icmp6_cksum_compute(msg, len, src, dst);
    msg[2] = (embed_u8)(sum >> 8);
    msg[3] = (embed_u8)sum;
}

// RFC 4862 sec 5.4.2 and RFC 7527 sec 4.1: one solicitation of Duplicate Address Detection for @p target, from the
// unspecified address to the solicited-node group of the target. It carries @p nonce in a Nonce option.
static void peer6_dad_ns_send(const embed_u8 *target, const embed_u8 *nonce)
{
    static const embed_u8 unspecified[IDEMIP_IP6_ADDR_LEN] = {0u};
    // RFC 4291 sec 2.7.1: the solicited-node group is ff02::1:ff00:0/104 and the low 24 bits of the address.
    embed_u8 group[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u, 0xFFu};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = group + 13u, .src = target + 13u, .bytes = 3u);
    embed_u8 mac[IDEMIP_MAC_LEN];
    peer6_group_mac(group, mac);
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const msg = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    idemip_icmp6_hdr_write(msg, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, 0u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + 8u, .src = target, .bytes = IDEMIP_IP6_ADDR_LEN);
    msg[IDEMIP_ICMP6_NS_HDR_LEN] = (embed_u8)IDEMIP_ICMP6_ND_OPT_NONCE;
    msg[IDEMIP_ICMP6_NS_HDR_LEN + 1u] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + IDEMIP_ICMP6_NS_HDR_LEN + 2u, .src = nonce,
               .bytes = IDEMIP_DAD_NONCE_LEN);
    const embed_word len = IDEMIP_ICMP6_NS_HDR_LEN + 8u;
    peer6_icmp_sum(msg, len, unspecified, group);
    peer6_put(frame, unspecified, group, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, len, mac);
}

// RFC 4861 sec 6.2.3: one Router Advertisement from the link-local address of the peer to the all-nodes group. It
// carries the Source Link-Layer Address option, and the prefix of the link with the L and A flags (sec 4.6.2). Where
// ra_route_bits is not 0, an RFC 4191 sec 2.3 Route Information option follows.
static void peer6_ra_from(const embed_u8 *router, const embed_u8 *router_mac, const embed_u8 *prefix, embed_u8 flags,
                          embed_bool withdrawn);

static void peer6_ra_send(void)
{
    peer6_ra_from(s_peer_ll6, PEER_MAC, s_peer_prefix6, s_peer.ra_flags, EMBED_FALSE);
}

// RFC 4861 sec 6.2.3: one Router Advertisement from the router at @p router and @p router_mac, to all-nodes. It gives
// the prefix @p prefix, and has the flags octet @p flags. The two lifetimes of a @p withdrawn prefix are zero.
static void peer6_ra_from(const embed_u8 *router, const embed_u8 *router_mac, const embed_u8 *prefix, embed_u8 flags,
                          embed_bool withdrawn)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const msg = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    idemip_icmp6_hdr_write(msg, (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, 0u);
    msg[4] = 64u; // Cur Hop Limit
    msg[5] = flags;
    const embed_u16 lifetime = s_peer.ra_no_default ? 0u : 1800u;
    msg[6] = (embed_u8)(lifetime >> 8); // Router Lifetime, seconds
    msg[7] = (embed_u8)lifetime;
    peer_wr32(msg + 12u, s_peer.ra_retrans_ms); // Retrans Timer, milliseconds (sec 4.2)
    embed_word at = IDEMIP_ICMP6_RA_HDR_LEN;
    msg[at] = IDEMIP_ICMP6_ND_OPT_SLLA;
    msg[at + 1u] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + at + 2u, .src = router_mac, .bytes = IDEMIP_MAC_LEN);
    at += 8u;
    embed_u8 *const pio = msg + at;
    pio[0] = IDEMIP_ICMP6_ND_OPT_PREFIX;
    pio[1] = IDEMIP_ICMP6_ND_OPT_PREFIX_LEN;
    pio[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN] = 64u;
    pio[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS] =
        (embed_u8)(IDEMIP_ICMP6_ND_PREFIX_FLAG_L | IDEMIP_ICMP6_ND_PREFIX_FLAG_A);
    peer_wr32(pio + IDEMIP_ICMP6_ND_OPT_OFF_VALID, withdrawn ? 0u : 86400u);
    peer_wr32(pio + IDEMIP_ICMP6_ND_OPT_OFF_PREFERRED, withdrawn ? 0u : 14400u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pio + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX, .src = prefix,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    at += 32u;
    if (s_peer.ra_route_bits != 0u)
    {
        // RFC 4191 sec 2.3: Length 3 holds a Prefix of each length. The preference is Medium, 00.
        embed_u8 *const rio = msg + at;
        rio[0] = IDEMIP_ICMP6_ND_OPT_ROUTE_INFO;
        rio[1] = IDEMIP_ICMP6_ND_OPT_ROUTE_LEN_MAX;
        rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN] = s_peer.ra_route_bits;
        peer_wr32(rio + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME, 1800u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rio + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX, .src = s_peer.ra_route,
                   .bytes = IDEMIP_IP6_ADDR_LEN);
        at += (embed_word)IDEMIP_ICMP6_ND_OPT_ROUTE_LEN_MAX * 8u;
    }
    if (s_peer.ra_has_dns)
    {
        // RFC 8106 sec 5.1: one server gives the Length 3.
        embed_u8 *const dns = msg + at;
        dns[IDEMIP_RDNSS_OPT_OFF_TYPE] = IDEMIP_RDNSS_OPT_TYPE;
        dns[IDEMIP_RDNSS_OPT_OFF_LEN] = IDEMIP_RDNSS_OPT_LEN_MIN;
        peer_wr32(dns + IDEMIP_RDNSS_OPT_OFF_LIFETIME, s_peer.ra_dns_lifetime_s);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dns + IDEMIP_RDNSS_OPT_OFF_ADDRS, .src = s_peer.ra_dns,
                   .bytes = IDEMIP_IP6_ADDR_LEN);
        at += (embed_word)IDEMIP_RDNSS_OPT_LEN_MIN * IDEMIP_RDNSS_OPT_UNIT;
    }
    peer6_icmp_sum(msg, at, router, s_peer_all_nodes);
    embed_u8 mac[IDEMIP_MAC_LEN];
    peer6_group_mac(s_peer_all_nodes, mac);
    peer6_put(frame, router, s_peer_all_nodes, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, at, mac);
}

// RFC 4861 sec 7.2.4: the Neighbor Advertisement of the peer for its address @p target, to @p dst at @p mac. The
// peer is a router. Thus it sets the R flag (sec 4.4). The S flag is @p solicited. An answer to a solicitation from
// the unspecified address clears it.
static void peer6_na_send(const embed_u8 *target, const embed_u8 *dst, const embed_u8 *mac, embed_bool solicited)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const msg = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    idemip_icmp6_hdr_write(msg, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, 0u);
    msg[4] = (embed_u8)(IDEMIP_ICMP6_NA_FLAG_R | (solicited ? IDEMIP_ICMP6_NA_FLAG_S : 0u) | IDEMIP_ICMP6_NA_FLAG_O);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + 8u, .src = target, .bytes = IDEMIP_IP6_ADDR_LEN);
    msg[IDEMIP_ICMP6_NA_HDR_LEN] = IDEMIP_ICMP6_ND_OPT_TLLA;
    msg[IDEMIP_ICMP6_NA_HDR_LEN + 1u] = 1u;
    // The second router of the link gives its own Ethernet address for its link-local address.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + IDEMIP_ICMP6_NA_HDR_LEN + 2u,
               .src = peer6_same(target, s_peer_router2_ll6) ? PEER_ROUTER2_MAC : PEER_MAC, .bytes = IDEMIP_MAC_LEN);
    const embed_word len = IDEMIP_ICMP6_NA_HDR_LEN + 8u;
    peer6_icmp_sum(msg, len, target, dst);
    peer6_put(frame, target, dst, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, len, mac);
}

// One UDP datagram from the peer at @p src to @p dst of the stack (RFC 8200 sec 8.1).
static void peer6_udp_put(const embed_u8 *src, const embed_u8 *dst, embed_u16 src_port, embed_u16 dst_port,
                          const embed_u8 *data, embed_word len)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const dgram = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    const embed_u16 udp_len = (embed_u16)(IDEMIP_UDP_HDR_LEN + len);
    idemip_udp_build(dgram, src_port, dst_port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = data, .bytes = len);
    const embed_u32 sum = idemip_ip6_pseudo_accum(0u, src, dst, udp_len, IDEMIP_IP6_NH_UDP);
    const embed_u16 c = idemip_cksum_final(idemip_cksum_accum(sum, dgram, udp_len));
    // RFC 768: a sum of zero goes as all ones, so that zero stays the mark of no checksum
    idemip_udp_set_cksum(dgram, s_peer.udp6_zero_cksum ? 0u : (c == 0u ? 0xFFFFu : c));
    // A group takes the Ethernet address of the group (RFC 2464 sec 7), and a unicast address that of the stack.
    embed_u8 mac[IDEMIP_MAC_LEN];
    if (dst[0] == 0xFFu)
    {
        peer6_group_mac(dst, mac);
    }
    else
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = protocore_host_link_mac(), .bytes = IDEMIP_MAC_LEN);
    }
    peer6_put(frame, src, dst, IDEMIP_IP6_NH_UDP, 64u, udp_len, mac);
}

// The report for @p group from the IPv6 source @p src, into the log of the first HOST_PEER_MLD_LOG reports.
static void peer6_mld_log(const embed_u8 *group, const embed_u8 *src)
{
    if (s_peer.mld_reports >= HOST_PEER_MLD_LOG)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.mld_groups[s_peer.mld_reports], .src = group, .bytes = 16u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.mld_sources[s_peer.mld_reports], .src = src, .bytes = 16u);
    s_peer.mld_reports++;
}

// RFC 3810 sec 5.2: one Version 2 Multicast Listener Report of @p len octets from @p src. Each Multicast Address
// Record goes into the log of reports. Sec 6.1 states a leave of a group as TO_IN({}), a CHANGE_TO_INCLUDE_MODE record
// with no sources.
static void peer6_mld2_in(const embed_u8 *msg, embed_word len, const embed_u8 *src)
{
    const embed_u16 records = peer_rd16(msg + IDEMIP_ICMP6_OFF_MLD2_NREC);
    embed_word at = IDEMIP_ICMP6_MLD2_REPORT_HDR;
    for (embed_u16 k = 0u; k < records && at + IDEMIP_ICMP6_MLD2_REC_HDR <= len; k++)
    {
        const embed_u8 *const record = msg + at;
        const embed_u16 nsrc = peer_rd16(record + IDEMIP_ICMP6_OFF_MLD2_REC_NSRC);
        if (record[IDEMIP_ICMP6_OFF_MLD2_REC_TYPE] == (embed_u8)IDEMIP_ICMP6_MLD2_TO_IN && nsrc == 0u)
        {
            s_peer.mld_leaves++;
        }
        peer6_mld_log(record + IDEMIP_ICMP6_OFF_MLD2_REC_ADDR, src);
        // Sec 5.2.6: the Aux Data Len counts units of 32 bits.
        at += IDEMIP_ICMP6_MLD2_REC_HDR + ((embed_word)nsrc * 16u) +
              ((embed_word)record[IDEMIP_ICMP6_OFF_MLD2_REC_AUX] * 4u);
    }
}

// RFC 8415 sec 21.1: one option of @p len octets at @p at in @p out. It gives the octet after the option.
static embed_word peer6_dhcp6_option(embed_u8 *out, embed_word at, embed_u16 code, const embed_u8 *data, embed_u16 len)
{
    peer_wr16(out + at + IDEMIP_DHCP6_OPT_OFF_CODE, code);
    peer_wr16(out + at + IDEMIP_DHCP6_OPT_OFF_LEN, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + at + IDEMIP_DHCP6_OPT_OFF_DATA, .src = data, .bytes = len);
    return at + IDEMIP_DHCP6_OPT_HDR_LEN + len;
}

// RFC 8415 sec 18.3: the peer as the DHCPv6 server of the link. A Solicit draws an Advertise with a Preference of
// 255, thus the client sends its Request at once (sec 18.2.1). A Request, a Renew, a Rebind, a Decline or an
// Information-request draws a Reply. The Reply holds the name server of RFC 3646 sec 3 and the time server of RFC 5908
// sec 4.1. Each message of the peer goes from its link-local address to port 546 of @p src.
static void peer6_dhcp6_in(const embed_u8 *src, const embed_u8 *msg, embed_word len)
{
    if (!s_peer.dhcp6_on || len < IDEMIP_DHCP6_FIXED_LEN)
    {
        return;
    }
    const embed_u8 type = msg[IDEMIP_DHCP6_MSG_OFF_TYPE];
    // Sec 18.3.8: the server marks a declined address as not available, and answers the Decline with a Reply.
    if (type == (embed_u8)IDEMIP_DHCP6_DECLINE)
    {
        s_peer.dhcp6_declines++;
        s_peer.dhcp6_assigns = EMBED_FALSE;
    }
    if (type == (embed_u8)IDEMIP_DHCP6_REQUEST)
    {
        s_peer.dhcp6_requests++;
    }
    if (type == (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST)
    {
        s_peer.dhcp6_info_requests++;
    }
    if (type != (embed_u8)IDEMIP_DHCP6_SOLICIT && type != (embed_u8)IDEMIP_DHCP6_REQUEST &&
        type != (embed_u8)IDEMIP_DHCP6_RENEW && type != (embed_u8)IDEMIP_DHCP6_REBIND &&
        type != (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST && type != (embed_u8)IDEMIP_DHCP6_DECLINE)
    {
        return;
    }
    const embed_u8 *client = EMBED_NULL;
    embed_u16 client_len = 0u;
    embed_u32 iaid = 0u;
    embed_bool has_ia = EMBED_FALSE;
    embed_word at = IDEMIP_DHCP6_MSG_OFF_OPTIONS;
    while (at + IDEMIP_DHCP6_OPT_HDR_LEN <= len)
    {
        const embed_u16 code = peer_rd16(msg + at + IDEMIP_DHCP6_OPT_OFF_CODE);
        const embed_u16 option_len = peer_rd16(msg + at + IDEMIP_DHCP6_OPT_OFF_LEN);
        if (at + IDEMIP_DHCP6_OPT_HDR_LEN + option_len > len)
        {
            return;
        }
        if (code == IDEMIP_DHCP6_OPT_CLIENTID)
        {
            client = msg + at + IDEMIP_DHCP6_OPT_OFF_DATA;
            client_len = option_len;
        }
        if (code == IDEMIP_DHCP6_OPT_IA_NA && option_len >= 4u)
        {
            iaid = peer_rd32(msg + at + IDEMIP_DHCP6_OPT_OFF_DATA);
            has_ia = EMBED_TRUE;
        }
        at += IDEMIP_DHCP6_OPT_HDR_LEN + option_len;
    }
    if (client == EMBED_NULL || client_len > IDEMIP_DHCP6_DUID_MAX)
    {
        return;
    }
    embed_u8 out[IDEMIP_DHCP6_FIXED_LEN + 4u * 6u + 10u + IDEMIP_DHCP6_DUID_MAX + 40u + 1u + 16u + 20u] = {0};
    out[IDEMIP_DHCP6_MSG_OFF_TYPE] =
        (embed_u8)(type == (embed_u8)IDEMIP_DHCP6_SOLICIT ? IDEMIP_DHCP6_ADVERTISE : IDEMIP_DHCP6_REPLY);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + IDEMIP_DHCP6_MSG_OFF_XID, .src = msg + IDEMIP_DHCP6_MSG_OFF_XID,
               .bytes = 3u);
    // RFC 8415 sec 11.4: the DUID-LL of the peer, type 3 and hardware type 1, then its link-layer address.
    embed_u8 server[4u + IDEMIP_MAC_LEN] = {0u, 3u, 0u, 1u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = server + 4u, .src = PEER_MAC, .bytes = IDEMIP_MAC_LEN);
    embed_word put = peer6_dhcp6_option(out, IDEMIP_DHCP6_MSG_OFF_OPTIONS, IDEMIP_DHCP6_OPT_SERVERID, server,
                                        (embed_u16)EMBED_SIZEOF(server));
    put = peer6_dhcp6_option(out, put, IDEMIP_DHCP6_OPT_CLIENTID, client, client_len);
    if (has_ia && s_peer.dhcp6_assigns)
    {
        // Sec 21.4: the IAID, then T1 and T2 of 0, thus the client chooses the times. Sec 21.6: one IA Address
        // option follows, with a preferred lifetime of 3600 s and a valid lifetime of 7200 s.
        embed_u8 ia[IDEMIP_DHCP6_IA_NA_FIXED_LEN + IDEMIP_DHCP6_OPT_HDR_LEN + IDEMIP_DHCP6_IAADDR_FIXED_LEN] = {0};
        peer_wr32(ia, iaid);
        peer_wr16(ia + IDEMIP_DHCP6_IA_NA_FIXED_LEN, IDEMIP_DHCP6_OPT_IAADDR);
        peer_wr16(ia + IDEMIP_DHCP6_IA_NA_FIXED_LEN + 2u, IDEMIP_DHCP6_IAADDR_FIXED_LEN);
        embed_u8 *const address = ia + IDEMIP_DHCP6_IA_NA_FIXED_LEN + IDEMIP_DHCP6_OPT_HDR_LEN;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = address, .src = s_peer.dhcp6_address, .bytes = 16u);
        peer_wr32(address + 16u, 3600u);
        peer_wr32(address + 20u, 7200u);
        put = peer6_dhcp6_option(out, put, IDEMIP_DHCP6_OPT_IA_NA, ia, (embed_u16)EMBED_SIZEOF(ia));
    }
    if (type == (embed_u8)IDEMIP_DHCP6_SOLICIT)
    {
        const embed_u8 preference = 255u;
        put = peer6_dhcp6_option(out, put, IDEMIP_DHCP6_OPT_PREFERENCE, &preference, 1u);
    }
    if (type != (embed_u8)IDEMIP_DHCP6_SOLICIT && s_peer.dhcp6_has_dns)
    {
        put = peer6_dhcp6_option(out, put, IDEMIP_DHCP6_OPT_DNS_SERVERS, s_peer.dhcp6_dns, 16u);
    }
    if (type != (embed_u8)IDEMIP_DHCP6_SOLICIT && s_peer.dhcp6_has_ntp)
    {
        embed_u8 ntp[IDEMIP_DHCP6_OPT_HDR_LEN + 16u] = {0};
        peer_wr16(ntp + IDEMIP_DHCP6_OPT_OFF_CODE, IDEMIP_DHCP6_NTP_SRV_ADDR);
        peer_wr16(ntp + IDEMIP_DHCP6_OPT_OFF_LEN, 16u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ntp + IDEMIP_DHCP6_OPT_OFF_DATA, .src = s_peer.dhcp6_ntp,
                   .bytes = 16u);
        put = peer6_dhcp6_option(out, put, IDEMIP_DHCP6_OPT_NTP_SERVER, ntp, (embed_u16)EMBED_SIZEOF(ntp));
    }
    static const embed_u8 ALL_NODES[16] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u};
    embed_u8 to[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to, .src = s_peer.dhcp6_multicast ? ALL_NODES : src, .bytes = 16u);
    peer6_udp_put(s_peer_ll6, to, IDEMIP_DHCP6_PORT_SERVER, IDEMIP_DHCP6_PORT_CLIENT, out, put);
}

// RFC 8201 sec 3 and RFC 4443 sec 3.2: the router drops the packet at @p ip6, which does not fit the path. It answers
// with a Packet Too Big that has the MTU of the path and quotes the packet.
static void peer6_too_big(const embed_u8 *ip6)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const message = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    const embed_word len = icmp6_build.packet_too_big(message, s_peer.path_mtu, ip6,
                                                      IDEMIP_IPV6_HDR_LEN + (embed_word)idemip_ip6_payload_len(ip6));
    if (idemip_ip6_next_hdr(ip6) == IDEMIP_IP6_NH_TCP)
    {
        embed_u8 *const quoted = message + IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
        const embed_u32 seq = idemip_tcp_seq(quoted) + s_peer.too_big_seq;
        for (unsigned i = 0u; i < 4u; i++)
        {
            // Explicit cast takes one octet of the sequence number
            quoted[4u + i] = (embed_u8)(seq >> (24u - 8u * i));
        }
    }
    peer6_icmp_sum(message, len, s_peer_ip6, idemip_ip6_src(ip6));
    peer6_put(frame, s_peer_ip6, idemip_ip6_src(ip6), IDEMIP_IP6_NH_ICMPV6, 64u, len, protocore_host_link_mac());
    s_peer.too_bigs++;
}

// One IPv6 packet from the stack. The peer answers a solicitation for one of its two addresses and, as the router,
// each Router Solicitation. It takes each UDP datagram, as it takes one over IPv4. A datagram to port 547 goes to
// the DHCPv6 server of the peer. A packet that the path cannot carry stops at the router.
static void peer6_in(const embed_u8 *frame, const embed_u8 *ip6)
{
    if (s_peer.path_mtu != 0u && IDEMIP_IPV6_HDR_LEN + (embed_word)idemip_ip6_payload_len(ip6) > s_peer.path_mtu)
    {
        peer6_too_big(ip6);
        return;
    }
    embed_u8 nh = idemip_ip6_next_hdr(ip6);
    const embed_u8 *upper = ip6 + IDEMIP_IPV6_HDR_LEN;
    const embed_u8 *const src = idemip_ip6_src(ip6);
    // RFC 8200 sec 4.3: a Hop-by-Hop Options header comes first where it is present, as it is in front of each MLD
    // message (RFC 2710 sec 3). Its length counts 8 octets past the first 8.
    if (nh == IDEMIP_IP6_NH_HOPOPT)
    {
        nh = upper[0];
        upper += ((embed_word)upper[1] + 1u) * 8u;
    }
    if (nh == IDEMIP_IP6_NH_TCP)
    {
        embed_u8 from[16];
        embed_u8 to[16];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = from, .src = src, .bytes = 16u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to, .src = idemip_ip6_dst(ip6), .bytes = 16u);
        const embed_word text = idemip_ip6_payload_len(ip6) - idemip_tcp_hdr_len(upper);
        if (text > s_peer.tcp_text_max)
        {
            // Explicit cast narrows the length, which the frame holds below IDEMIP_DMA_FRAME_MAX
            s_peer.tcp_text_max = (embed_u16)text;
        }
        if (text == 0u)
        {
            s_peer.control = (HostPeerMarks){.tos = idemip_ip6_traffic_class(ip6), .ttl = idemip_ip6_hop_limit(ip6)};
        }
        peer_tcp_seg(upper, idemip_ip6_payload_len(ip6), 0u, from, to);
        return;
    }
    if (nh == IDEMIP_IP6_NH_UDP && idemip_udp_dst_port(upper) == IDEMIP_DHCP6_PORT_SERVER)
    {
        peer6_dhcp6_in(src, upper + IDEMIP_UDP_HDR_LEN, idemip_udp_payload_len(upper));
        return;
    }
    if (nh == IDEMIP_IP6_NH_UDP)
    {
        protocore_net_host_dgram_sent++;
        // RFC 8028 sec 3: the source of the last datagram, and whether it went to the second router of the link.
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.udp6_src, .src = src, .bytes = IDEMIP_IP6_ADDR_LEN);
        s_peer.udp6_router2 =
            (embed_bool)(protocore_octets_eq(idemip_eth_dst(frame), PEER_ROUTER2_MAC, IDEMIP_MAC_LEN));
        if (protocore_net_host_dgram_n >= PROTOCORE_NET_HOST_DGRAMS)
        {
            return;
        }
        protocore_net_host_dgram *const d = &protocore_net_host_dgrams[protocore_net_host_dgram_n++];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = d, .val = 0, .bytes = EMBED_SIZEOF(*d));
        d->type = PROTOCORE_NET_TYPE_V6;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = d->addr, .src = idemip_ip6_dst(ip6), .bytes = IDEMIP_IP6_ADDR_LEN);
        d->src_port = idemip_udp_src_port(upper);
        d->dst_port = idemip_udp_dst_port(upper);
        d->tos = idemip_ip6_traffic_class(ip6);
        d->ttl = idemip_ip6_hop_limit(ip6);
        d->ms = (embed_u32)protocore_platform_millis();
        const embed_u16 len = idemip_udp_payload_len(upper);
        d->len = len < EMBED_SIZEOF(d->data) ? len : (embed_u16)EMBED_SIZEOF(d->data);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = d->data, .src = upper + IDEMIP_UDP_HDR_LEN, .bytes = d->len);
        return;
    }
    if (nh != IDEMIP_IP6_NH_ICMPV6)
    {
        return;
    }
    const embed_u8 type = idemip_icmp6_type(upper);
    if (type == (embed_u8)IDEMIP_ICMP6_MLD_REPORT)
    {
        peer6_mld_log(idemip_icmp6_mld_group(upper), src);
        return;
    }
    if (type == (embed_u8)IDEMIP_ICMP6_MLD2_REPORT)
    {
        // The octets of the ICMPv6 message: the Payload Length less the Hop-by-Hop Options header.
        const embed_word len =
            (embed_word)idemip_ip6_payload_len(ip6) - (embed_word)(upper - (ip6 + IDEMIP_IPV6_HDR_LEN));
        peer6_mld2_in(upper, len, src);
        return;
    }
    if (type == (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE || type == (embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED)
    {
        const embed_u8 *const quote = upper + IDEMIP_ICMP6_ERR_HDR_LEN;
        s_peer.unreachables += type == (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE ? 1u : 0u;
        // Explicit cast narrows the length of a packet that the peer sent
        s_peer.ip_error =
            (HostPeerIpError){.count = s_peer.ip_error.count + 1u,
                              .type = type,
                              .code = upper[1],
                              .quoted_traffic = idemip_ip6_traffic_class(quote),
                              .quoted_len = (embed_u16)(IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(quote))};
        return;
    }
    if (type == (embed_u8)IDEMIP_ICMP6_MLD_DONE)
    {
        s_peer.mld_leaves++;
        return;
    }
    if (type == (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT)
    {
        s_peer.na_seen++;
        // RFC 9131 sec 6.1.2: an unsolicited advertisement of a new address goes to the all-routers group.
        static const embed_u8 all_routers[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                                  0u,    0u,    0u, 0u, 0u, 0u, 0u, 0x02u};
        if (peer6_same(idemip_ip6_dst(ip6), all_routers))
        {
            s_peer.na_unsolicited++;
            s_peer.na_unsolicited_flags = upper[4];
        }
        return;
    }
    if (type == (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT)
    {
        if (s_peer.router_solicits < HOST_PEER_RS_LOG)
        {
            s_peer.router_solicit_ms[s_peer.router_solicits] = (embed_u32)millis();
        }
        s_peer.router_solicits++;
        if (s_peer.router6)
        {
            peer6_ra_send();
        }
        return;
    }
    if (type != (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT)
    {
        return;
    }
    const embed_u8 *const target = idemip_icmp6_nd_target(upper);
    static const embed_u8 unspecified[IDEMIP_IP6_ADDR_LEN] = {0u};
    // A solicitation of Duplicate Address Detection comes from the unspecified address. RFC 4862 sec 5.4.3: the peer
    // defends its own two addresses with an advertisement to all-nodes, and lets the stack keep each other address.
    if (peer6_same(src, unspecified))
    {
        s_peer.dad_solicits++;
        // RFC 7527 sec 4.1: the solicitation carries its nonce in a Nonce option, the one option it has.
        const embed_bool has_nonce = (embed_bool)(idemip_ip6_payload_len(ip6) >= IDEMIP_ICMP6_NS_HDR_LEN + 8u &&
                                                  upper[IDEMIP_ICMP6_NS_HDR_LEN] == IDEMIP_ICMP6_ND_OPT_NONCE);
        if (has_nonce)
        {
            s_peer.dad_nonces++;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.dad_nonce, .src = upper + IDEMIP_ICMP6_NS_HDR_LEN + 2u,
                       .bytes = IDEMIP_DAD_NONCE_LEN);
        }
        embed_u8 tentative[IDEMIP_IP6_ADDR_LEN];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tentative, .src = target, .bytes = IDEMIP_IP6_ADDR_LEN);
        // A link that loops gives the stack its own solicitation back, with the same nonce.
        if (has_nonce && s_peer.dad_echoes > 0u)
        {
            s_peer.dad_echoes--;
            peer6_dad_ns_send(tentative, s_peer.dad_nonce);
        }
        // Another node that tries the same address sends a solicitation of its own, with another nonce.
        if (s_peer.dad_contends > 0u)
        {
            s_peer.dad_contends--;
            embed_u8 other[IDEMIP_DAD_NONCE_LEN];
            EMBED_CALL(memor.set, MemoriaCfg, .dst = other, .val = 0xA5u, .bytes = EMBED_SIZEOF(other));
            peer6_dad_ns_send(tentative, other);
        }
        if (peer6_same(target, s_peer_ip6) || peer6_same(target, s_peer_ll6))
        {
            embed_u8 own[IDEMIP_IP6_ADDR_LEN];
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = own, .src = target, .bytes = IDEMIP_IP6_ADDR_LEN);
            embed_u8 mac[IDEMIP_MAC_LEN];
            peer6_group_mac(s_peer_all_nodes, mac);
            peer6_na_send(own, s_peer_all_nodes, mac, EMBED_FALSE);
        }
        return;
    }
    // The peer answers for each address of the link but an address of the stack, as it answers ARP. That is its own two
    // addresses, and each other host that a suite names.
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        protocore_net_ip held;
        embed_u8 state = 0u;
        if (protocore_net_get_addr6(slot, &held, &state) && peer6_same(held.bytes, target))
        {
            return;
        }
    }
    // RFC 4861 sec 7.2.2 sends a solicitation of address resolution to the solicited-node group. RFC 7048 sec 3 sends
    // the solicitations of an UNREACHABLE entry there too. The peer keeps the time of each one.
    if (idemip_ip6_dst(ip6)[0] == 0xFFu)
    {
        if (s_peer.ns_multicasts < HOST_PEER_NS_LOG)
        {
            s_peer.ns_multicast_ms[s_peer.ns_multicasts] = (embed_u32)millis();
        }
        s_peer.ns_multicasts++;
    }
    if (s_peer.ns_silent)
    {
        return;
    }
    // The answer goes to the link source of the solicitation (RFC 4861 sec 7.2.4).
    embed_u8 to[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to, .src = src, .bytes = IDEMIP_IP6_ADDR_LEN);
    embed_u8 own[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = own, .src = target, .bytes = IDEMIP_IP6_ADDR_LEN);
    peer6_na_send(own, to, idemip_eth_src(frame), EMBED_TRUE);
}

static embed_bool peer6_stack_addr(const embed_u8 *peer, protocore_net_ip *out);

/** @brief RFC 792: the Type of a Destination Unreachable message. */
#define PEER_ICMP_DEST_UNREACHABLE 3u

/** @brief The octets of the one ICMP extension object of the gateway: its header and one 32-bit word. */
#define PEER_EXT_OBJECT_LEN 8u

/** @brief RFC 4950 sec 7: Class-Num 1 and C-Type 1, the MPLS Label Stack object. */
#define PEER_EXT_CLASS_MPLS 1u

// RFC 4884 sec 4.1 and sec 7: the ICMP Extension Structure behind the "original datagram" field of the message at
// @p message. The field is IDEMIP_ICMP_EXT_QUOTE_MIN octets, and the frame holds zero in its padding. The structure
// holds one MPLS Label Stack object of zero. The length of the message, or 0 where the form adds no structure.
static embed_word peer_too_big_extension(embed_u8 *message)
{
    if (s_peer.too_big_form != HOST_PEER_TOO_BIG_EXTENSION)
    {
        return 0u;
    }
    embed_u8 *const ext = message + IDEMIP_ICMP_ERR_HDR_LEN + IDEMIP_ICMP_EXT_QUOTE_MIN;
    const embed_word ext_len = (embed_word)IDEMIP_ICMP_EXT_HDR_LEN + PEER_EXT_OBJECT_LEN;
    ext[0] = (embed_u8)(IDEMIP_ICMP_EXT_VERSION << IDEMIP_ICMP_EXT_VERSION_SHIFT);
    embed_u8 *const object = ext + IDEMIP_ICMP_EXT_HDR_LEN;
    object[1] = (embed_u8)PEER_EXT_OBJECT_LEN;
    object[2] = (embed_u8)PEER_EXT_CLASS_MPLS;
    object[3] = (embed_u8)PEER_EXT_CLASS_MPLS;
    const embed_u16 sum = idemip_cksum(ext, ext_len);
    // Explicit casts take one octet each out of the checksum
    ext[IDEMIP_ICMP_EXT_OFF_CKSUM] = (embed_u8)(sum >> 8);
    ext[IDEMIP_ICMP_EXT_OFF_CKSUM + 1u] = (embed_u8)sum;
    return (embed_word)IDEMIP_ICMP_ERR_HDR_LEN + IDEMIP_ICMP_EXT_QUOTE_MIN + ext_len;
}

// Quotes the datagram at @p ip in the ICMP error at @p message (RFC 792), and gives the length of the message. A suite
// can move the quoted sequence number of a TCP segment out of the window, as a forged message does (RFC 5927 sec 7.2).
static embed_word peer_quote(embed_u8 *message, const embed_u8 *ip)
{
    const embed_word len = icmp_build.err_len(ip);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message + IDEMIP_ICMP_ERR_HDR_LEN, .src = ip,
               .bytes = len - IDEMIP_ICMP_ERR_HDR_LEN);
    if (idemip_ip4_proto(ip) == IDEMIP_IP4_PROTO_TCP)
    {
        embed_u8 *const quoted = message + IDEMIP_ICMP_ERR_HDR_LEN + idemip_ip4_hdr_len(ip);
        const embed_u32 seq = idemip_tcp_seq(quoted) + s_peer.too_big_seq;
        for (unsigned i = 0u; i < 4u; i++)
        {
            // Explicit cast takes one octet of the sequence number
            quoted[4u + i] = (embed_u8)(seq >> (24u - 8u * i));
        }
    }
    return len;
}

// Keeps what the ICMPv4 message of the stack at @p ip had.
static void peer_icmp4_in(const embed_u8 *ip, embed_word ip_len)
{
    const embed_u8 *const message = ip + idemip_ip4_hdr_len(ip);
    s_peer.icmp4 = (HostPeerIcmp4){.count = s_peer.icmp4.count + 1u,
                                   .dst = idemip_ip4_dst(ip),
                                   .len = ip_len - idemip_ip4_hdr_len(ip),
                                   .type = message[IDEMIP_ICMP_OFF_TYPE],
                                   .code = message[IDEMIP_ICMP_OFF_CODE],
                                   .tos = idemip_ip4_tos(ip)};
    if (s_peer.icmp4.type == PEER_ICMP_DEST_UNREACHABLE || s_peer.icmp4.type == (embed_u8)IDEMIP_ICMP_TIME_EXCEEDED)
    {
        const embed_u8 *const quote = message + IDEMIP_ICMP_ERR_HDR_LEN;
        s_peer.unreachables += s_peer.icmp4.type == PEER_ICMP_DEST_UNREACHABLE ? 1u : 0u;
        s_peer.ip_error = (HostPeerIpError){.count = s_peer.ip_error.count + 1u,
                                            .type = s_peer.icmp4.type,
                                            .code = s_peer.icmp4.code,
                                            .quoted_traffic = idemip_ip4_tos(quote),
                                            .quoted_len = idemip_ip4_total_len(quote)};
    }
}

// RFC 792: the gateway cannot deliver the datagram at @p ip. It answers with a Destination Unreachable of the code
// that the suite gave.
static void peer_unreachable(const embed_u8 *ip)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const message = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    const embed_word len = peer_quote(message, ip);
    icmp_build.error(message, PEER_ICMP_DEST_UNREACHABLE, s_peer.unreachable_code, 0u, len);
    peer_ip4_frame(frame, HOST_PEER_GATEWAY, HOST_PEER_STACK_IP, IDEMIP_IP4_PROTO_ICMP, len);
    peer_put(frame, IDEMIP_IPV4_HDR_LEN + len);
    s_peer.gateway_refusals++;
}

// RFC 1191 sec 2 and sec 4: the gateway drops the datagram at @p ip, which has DF set and does not fit the path. It
// answers with a Datagram Too Big that carries the MTU of the path, and quotes the datagram.
static void peer_too_big(const embed_u8 *ip)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const message = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    const embed_word len = peer_quote(message, ip);
    const embed_word sent = peer_too_big_extension(message);
    // RFC 4884 sec 4: the length attribute is the octet at IDEMIP_ICMP_OFF_LENGTH, above the 16-bit Next-Hop MTU
    const embed_u32 field_words = s_peer.too_big_form == HOST_PEER_TOO_BIG_PLAIN
                                      ? 0u
                                      : (embed_u32)(IDEMIP_ICMP_EXT_QUOTE_MIN / IDEMIP_ICMP_LENGTH_UNIT);
    const embed_word message_len = sent != 0u ? sent : len;
    icmp_build.error(message, PEER_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_FRAG_NEEDED,
                     (field_words << 16) | s_peer.path_mtu, message_len);
    peer_ip4_frame(frame, HOST_PEER_GATEWAY, HOST_PEER_STACK_IP, IDEMIP_IP4_PROTO_ICMP, message_len);
    peer_put(frame, IDEMIP_IPV4_HDR_LEN + message_len);
    s_peer.too_bigs++;
}

// RFC 3376 sec 4: one IGMP message of the stack, in the IPv4 datagram at @p ip of @p ip_len octets. Each message has a
// TTL of 1, the Type of Service 0xc0, the Router Alert option and a valid checksum. A Version 3 Report goes to
// 224.0.0.22, and the peer keeps the type and the group of its last record (RFC 3376 sec 4.2).
static void peer_igmp_in(const embed_u8 *ip, embed_word ip_len)
{
    const embed_word ihl = idemip_ip4_hdr_len(ip);
    const embed_u8 *const options = ip + IDEMIP_IPV4_HDR_LEN;
    const embed_u8 *const msg = ip + ihl;
    const embed_word len = ip_len - ihl;
    const embed_bool header_ok =
        (embed_bool)(idemip_ip4_ttl(ip) == IDEMIP_IGMP_TTL && idemip_ip4_tos(ip) == IDEMIP_IGMP_TOS &&
                     ihl == IDEMIP_IPV4_HDR_LEN + IDEMIP_IGMP_RA_LEN && options[0] == IDEMIP_IGMP_RA_TYPE &&
                     options[1] == IDEMIP_IGMP_RA_LEN);
    if (!header_ok || len < IDEMIP_IGMP_MSG_LEN || idemip_cksum(msg, len) != 0u)
    {
        s_peer.igmp_malformed++;
        return;
    }
    if (msg[IDEMIP_IGMP_OFF_TYPE] != IDEMIP_IGMP_TYPE_REPORT_V3)
    {
        return;
    }
    if (idemip_ip4_dst(ip) != IDEMIP_IGMP_V3_ROUTERS)
    {
        s_peer.igmp_malformed++;
        return;
    }
    s_peer.igmp_reports++;
    const embed_u16 records = peer_rd16(msg + IDEMIP_IGMP_OFF_V3_NREC);
    embed_word at = IDEMIP_IGMP_V3_REPORT_HDR;
    for (embed_u16 index = 0u; index < records && at + IDEMIP_IGMP_REC_HDR <= len; index++)
    {
        const embed_u8 *const record = msg + at;
        s_peer.igmp_record = record[IDEMIP_IGMP_OFF_REC_TYPE];
        s_peer.igmp_group = peer_rd32(record + IDEMIP_IGMP_OFF_REC_ADDR);
        // RFC 3376 sec 4.2.6: the Aux Data Len counts 32-bit words.
        at += IDEMIP_IGMP_REC_HDR + (embed_word)peer_rd16(record + IDEMIP_IGMP_OFF_REC_NSRC) * IDEMIP_IGMP_ADDR_LEN +
              (embed_word)record[IDEMIP_IGMP_OFF_REC_AUX] * 4u;
    }
}

// One frame from the stack. False where it was not a frame the peer acts on.
static void peer_frame_in(const embed_u8 *frame, embed_word len)
{
    if (len < IDEMIP_ETH_HDR_LEN)
    {
        return;
    }
    const embed_u16 type = idemip_eth_type(frame);
    const embed_u8 *const payload = frame + IDEMIP_ETH_HDR_LEN;
    if (type == IDEMIP_ETHERTYPE_ARP)
    {
        // RFC 5227 sec 1.1: an ARP Probe is a REQUEST with a sender IP address of zero. An ARP Announcement is a
        // REQUEST with the same address in the sender and target IP address fields.
        const embed_bool request = (embed_bool)(idemip_arp_op(payload) == IDEMIP_ARP_OP_REQUEST);
        if (request && idemip_arp_spa(payload) == 0u)
        {
            s_peer.arp_probes++;
        }
        else if (request && idemip_arp_spa(payload) == idemip_arp_tpa(payload))
        {
            s_peer.arp_announcements++;
        }
        else if (request)
        {
            s_peer.arp_requests++;
            s_peer.arp_target = idemip_arp_tpa(payload);
        }
        // The peer answers for each address of the network but the address of the stack. That is its own, the gateway,
        // and each other host that a suite names. Thus a probe for any other address draws a conflict.
        if (request && idemip_arp_tpa(payload) != HOST_PEER_STACK_IP)
        {
            peer_arp(IDEMIP_ARP_OP_REPLY, idemip_arp_tpa(payload), idemip_arp_sha(payload), idemip_arp_spa(payload));
        }
        return;
    }
    if (type == IDEMIP_ETHERTYPE_IPV6)
    {
        peer6_in(frame, payload);
        return;
    }
    if (type != IDEMIP_ETHERTYPE_IPV4)
    {
        return;
    }
    const embed_word ip_len = idemip_ip4_total_len(payload);
    const embed_u8 proto = idemip_ip4_proto(payload);
    // RFC 1191 sec 2: a datagram with DF set that the path cannot carry stops at the gateway. A datagram without DF
    // goes on in fragments, which the peer takes whole.
    if (s_peer.path_mtu != 0u && ip_len > s_peer.path_mtu && idemip_ip4_df(payload))
    {
        peer_too_big(payload);
        return;
    }
    if (proto == IDEMIP_IP4_PROTO_TCP)
    {
        const embed_word ihl = idemip_ip4_hdr_len(payload);
        const embed_u8 *const seg = payload + ihl;
        if (s_peer.unreachable_port != 0u && idemip_tcp_dst_port(seg) == s_peer.unreachable_port)
        {
            peer_unreachable(payload);
            return;
        }
        s_peer.tcp_df = idemip_ip4_df(payload);
        const embed_word text = ip_len - ihl - idemip_tcp_hdr_len(seg);
        if (text > s_peer.tcp_text_max)
        {
            // Explicit cast narrows the length, which the frame holds below IDEMIP_DMA_FRAME_MAX
            s_peer.tcp_text_max = (embed_u16)text;
        }
        if (text == 0u)
        {
            s_peer.control = (HostPeerMarks){.tos = idemip_ip4_tos(payload), .ttl = idemip_ip4_ttl(payload)};
        }
        peer_tcp_seg(seg, ip_len - ihl, idemip_ip4_dst(payload), EMBED_NULL, EMBED_NULL);
    }
    else if (proto == IDEMIP_IP4_PROTO_UDP)
    {
        peer_udp_in(frame, payload, ip_len);
    }
    else if (proto == IDEMIP_IP4_PROTO_ICMP)
    {
        peer_icmp4_in(payload, ip_len);
    }
    else if (proto == IDEMIP_IGMP_IP_PROTO)
    {
        peer_igmp_in(payload, ip_len);
    }
}

// The wait of the stack between two passes when nothing is due.
#define PEER_PASS_MS 10u

void host_peer_pump(void)
{
    // A callback of the stack can wait, and the wait pumps. The pass that runs the callback has not ended. Thus the
    // wait starts no second one.
    if (s_peer.pumping)
    {
        return;
    }
    s_peer.pumping = EMBED_TRUE;
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX];
    for (unsigned round = 0u; round < 256u; round++)
    {
        protocore_net_pass();
        embed_bool any = EMBED_FALSE;
        embed_word len = protocore_host_link_take(frame, EMBED_SIZEOF(frame));
        while (len != 0u)
        {
            any = EMBED_TRUE;
            peer_frame_in(frame, len);
            len = protocore_host_link_take(frame, EMBED_SIZEOF(frame));
        }
        if (!any)
        {
            // The stack paces its segments. As its task does, the pump waits for one that is due before the next pass
            const embed_u32 wait = protocore_net_pass_wait();
            if (wait >= PEER_PASS_MS)
            {
                break;
            }
            set_millis(millis() + wait);
        }
    }
    s_peer.pumping = EMBED_FALSE;
}

void protocore_net_host_arm_reply(const void *data, embed_word len)
{
    peer_ensure();
    s_peer.reply = (const embed_u8 *)data;
    s_peer.reply_len = len;
    s_peer.reply_at = 0u;
    s_peer.reply_conn = -1;
}

void protocore_net_host_reply_reset(void)
{
    s_peer.reply = EMBED_NULL;
    s_peer.reply_len = 0u;
    s_peer.reply_at = 0u;
    s_peer.reply_conn = -1;
}

// ---------------------------------------------------------------------------
// The connections
// ---------------------------------------------------------------------------

static int peer_connect(embed_u16 port, const embed_u8 *stack6);

int host_peer_connect(embed_u16 port)
{
    return peer_connect(port, EMBED_NULL);
}

embed_bool host_peer_syn_refused(embed_u16 port)
{
    peer_ensure();
    for (unsigned i = 0u; i < HOST_PEER_CONNS; i++)
    {
        PeerConn *const c = &s_peer.conn[i];
        if (!peer_record_free(c))
        {
            continue;
        }
        *c = (PeerConn){0};
        c->used = EMBED_TRUE;
        c->refuse = EMBED_TRUE;
        c->peer_ip = HOST_PEER_IP;
        c->peer_port = s_peer.next_port++;
        c->stack_port = port;
        c->snd_nxt = 0x30000000u + ((embed_u32)i << 20);
        c->snd_una = c->snd_nxt;
        peer_tcp_send(c, IDEMIP_TCP_SYN, EMBED_NULL, 0u);
        host_peer_pump();
        // The SYN,ACK of the stack drew the RST, and the RST dropped the record.
        const embed_bool answered = (embed_bool)!c->used;
        c->used = EMBED_FALSE;
        return answered;
    }
    return EMBED_FALSE;
}

int host_peer_syn_held(embed_u16 port)
{
    peer_ensure();
    for (unsigned i = 0u; i < HOST_PEER_CONNS; i++)
    {
        PeerConn *const c = &s_peer.conn[i];
        if (!peer_record_free(c))
        {
            continue;
        }
        *c = (PeerConn){0};
        c->used = EMBED_TRUE;
        c->hold_syn_ack = EMBED_TRUE;
        c->peer_ip = HOST_PEER_IP;
        c->peer_port = s_peer.next_port++;
        c->stack_port = port;
        c->snd_nxt = 0x50000000u + ((embed_u32)i << 20);
        c->snd_una = c->snd_nxt;
        peer_tcp_send(c, IDEMIP_TCP_SYN, EMBED_NULL, 0u);
        host_peer_pump();
        if (!c->syn_acked)
        {
            c->used = EMBED_FALSE;
            return -1;
        }
        return (int)i;
    }
    return -1;
}

void host_peer_handshake_finish(int conn)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS || !s_peer.conn[conn].used || !s_peer.conn[conn].syn_acked)
    {
        return;
    }
    PeerConn *const c = &s_peer.conn[conn];
    c->hold_syn_ack = EMBED_FALSE;
    c->established = EMBED_TRUE;
    peer_tcp_send(c, IDEMIP_TCP_ACK, EMBED_NULL, 0u);
    host_peer_pump();
}

int host_peer_connect6(embed_u16 port)
{
    peer_ensure();
    static const embed_u8 own[16] = HOST_PEER_IP6;
    protocore_net_ip stack;
    if (!peer6_stack_addr(own, &stack))
    {
        return -1;
    }
    return peer_connect(port, stack.bytes);
}

// Opens a connection from the peer to @p port of the stack. It goes over IPv4, or over IPv6 to the address @p stack6
// from the global address of the peer.
static int peer_connect(embed_u16 port, const embed_u8 *stack6)
{
    for (unsigned i = 0u; i < HOST_PEER_CONNS; i++)
    {
        PeerConn *const c = &s_peer.conn[i];
        if (!peer_record_free(c))
        {
            continue;
        }
        *c = (PeerConn){0};
        c->used = EMBED_TRUE;
        c->peer_ip = s_peer.distant ? HOST_PEER_FAR_IP : HOST_PEER_IP;
        if (stack6 != EMBED_NULL)
        {
            static const embed_u8 own[16] = HOST_PEER_IP6;
            c->v6 = EMBED_TRUE;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->peer_ip6, .src = own, .bytes = 16u);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->stack_ip6, .src = stack6, .bytes = 16u);
        }
        c->peer_port = s_peer.next_port++;
        c->stack_port = port;
        c->snd_nxt = s_peer.next_iss != 0u ? s_peer.next_iss : 0x10000000u + ((embed_u32)i << 20);
        c->snd_una = c->snd_nxt;
        c->refuse = s_peer.next_refuse;
        // A SYN that finds each TCB taken gets no answer, and the stack frees the oldest TCB in TIME-WAIT on its next
        // pass. Thus the peer sends the SYN again, as RFC 6298 has a client do on its retransmission timer.
        // The RST of a refused connection drops its record, and no other SYN goes then.
        for (unsigned attempt = 0u; attempt < 3u && !c->established && c->used; attempt++)
        {
            const embed_u32 iss = c->snd_nxt;
            peer_tcp_send(c, IDEMIP_TCP_SYN, EMBED_NULL, 0u);
            host_peer_pump();
            if (!c->established && c->used)
            {
                c->snd_nxt = iss;
            }
        }
        if (!c->established)
        {
            c->used = EMBED_FALSE;
            return -1;
        }
        return (int)i;
    }
    return -1;
}

int host_peer_connect_again(int conn, embed_u32 ahead, embed_bool refuse)
{
    PeerConn *const old = &s_peer.conn[conn];
    const embed_u16 next_port = s_peer.next_port;
    s_peer.next_port = old->peer_port;
    s_peer.next_iss = old->snd_nxt + ahead;
    s_peer.next_refuse = refuse;
    // The record of the old connection goes, so that each segment of the port finds the new one.
    old->used = EMBED_FALSE;
    const int opened = peer_connect(old->stack_port, EMBED_NULL);
    s_peer.next_port = next_port;
    s_peer.next_iss = 0u;
    s_peer.next_refuse = EMBED_FALSE;
    return opened;
}

embed_word host_peer_send(int conn, const void *data, embed_word len)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS || !s_peer.conn[conn].used)
    {
        return 0u;
    }
    PeerConn *const c = &s_peer.conn[conn];
    const embed_u8 *at = (const embed_u8 *)data;
    embed_word sent = 0u;
    while (sent < len && c->used)
    {
        // RFC 9293 sec 3.8.6.2.1: the usable window is SND.UNA + SND.WND - SND.NXT.
        const embed_u32 in_flight = c->snd_nxt - c->snd_una;
        const embed_word usable = c->stack_wnd > in_flight ? (embed_word)(c->stack_wnd - in_flight) : 0u;
        embed_word take = len - sent;
        take = take < 1400u ? take : 1400u;
        take = take < usable ? take : usable;
        if (take == 0u)
        {
            break;
        }
        peer_tcp_send(c, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH, at + sent, take);
        sent += take;
        host_peer_pump();
    }
    return sent;
}

void host_peer_close(int conn)
{
    if (conn >= 0 && conn < (int)HOST_PEER_CONNS && s_peer.conn[conn].used && !s_peer.conn[conn].fin_sent)
    {
        peer_tcp_send(&s_peer.conn[conn], IDEMIP_TCP_FIN | IDEMIP_TCP_ACK, EMBED_NULL, 0u);
        s_peer.conn[conn].fin_sent = EMBED_TRUE;
        host_peer_pump();
    }
}

void host_peer_reset(int conn)
{
    if (conn >= 0 && conn < (int)HOST_PEER_CONNS && s_peer.conn[conn].used)
    {
        peer_tcp_send(&s_peer.conn[conn], IDEMIP_TCP_RST | IDEMIP_TCP_ACK, EMBED_NULL, 0u);
        s_peer.conn[conn].used = EMBED_FALSE;
        host_peer_pump();
    }
}

embed_u32 host_peer_window(int conn)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS || !s_peer.conn[conn].used)
    {
        return 0u;
    }
    PeerConn *const c = &s_peer.conn[conn];
    host_peer_pump();
    // RFC 9293 sec 3.10.7.4 first: a segment below RCV.NXT is not acceptable, and the receiver answers it with an ACK
    // of its current window. The probe of RFC 9293 sec 3.8.4 has this form. The empty probe moves no sequence number.
    c->snd_nxt -= 1u;
    peer_tcp_send(c, IDEMIP_TCP_ACK, EMBED_NULL, 0u);
    c->snd_nxt += 1u;
    host_peer_pump();
    return c->stack_wnd;
}

void host_peer_hold(int conn, embed_bool hold)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS || !s_peer.conn[conn].used)
    {
        return;
    }
    PeerConn *const c = &s_peer.conn[conn];
    host_peer_pump();
    if (hold)
    {
        c->rcv_acked = c->rcv_nxt;
        c->hold = EMBED_TRUE;
        return;
    }
    c->hold = EMBED_FALSE;
    peer_tcp_send(c, IDEMIP_TCP_ACK, EMBED_NULL, 0u);
    host_peer_pump();
}

void host_peer_ack(int conn, embed_u32 octets)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS || !s_peer.conn[conn].used || !s_peer.conn[conn].hold)
    {
        return;
    }
    PeerConn *const c = &s_peer.conn[conn];
    host_peer_pump();
    const embed_u32 held = c->rcv_nxt - c->rcv_acked;
    c->rcv_acked += octets < held ? octets : held;
    peer_tcp_send(c, IDEMIP_TCP_ACK, EMBED_NULL, 0u);
    host_peer_pump();
}

void host_peer_stall(int conn, embed_bool stall)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS || !s_peer.conn[conn].used)
    {
        return;
    }
    PeerConn *const c = &s_peer.conn[conn];
    host_peer_pump();
    // RFC 9293 sec 3.8.6: the window of an ACK tells the stack how much the peer takes. A zero window stops each send,
    // and the window update after it lets the data that waits go out.
    c->stalled = stall;
    peer_tcp_send(c, IDEMIP_TCP_ACK, EMBED_NULL, 0u);
    host_peer_pump();
}

// The octets that fill the send storage of the stack.
static const embed_u8 s_peer_filler[1024] = {0};

// Writes to @p pcb until its send storage has @p room octets free. False where a write fails.
static embed_bool peer_fill(protocore_pcb *pcb, embed_u16 room)
{
    embed_u16 now = protocore_net_sndbuf(pcb);
    embed_bool written = EMBED_TRUE;
    while (written && now > room)
    {
        const embed_u16 want = (embed_u16)(now - room);
        const embed_u16 chunk = want < EMBED_SIZEOF(s_peer_filler) ? want : (embed_u16)EMBED_SIZEOF(s_peer_filler);
        written = (embed_bool)(protocore_net_write(pcb, s_peer_filler, chunk, 0u) == PROTOCORE_NET_OK);
        now = protocore_net_sndbuf(pcb);
    }
    (void)protocore_net_output(pcb);
    host_peer_pump();
    return written;
}

// Opens the congestion window of the stack past its send storage, as on a connection that carried data already. RFC
// 5681 sec 3.1: each ACK in slow start opens the window by up to one SMSS. The window opens only while the stack fills
// it. Thus each round fills the storage, and the peer acknowledges one segment at a time.
static void peer_warm(protocore_pcb *pcb, int conn)
{
    const embed_bool capture = s_peer.capture_on;
    s_peer.capture_on = EMBED_FALSE;
    // The stack reads a clock of 0 as an idle connection, and an idle connection starts its window again.
    if (protocore_platform_millis() == 0u)
    {
        host_peer_advance(1u);
    }
    for (unsigned round = 0u; round < 3u; round++)
    {
        host_peer_hold(conn, EMBED_TRUE);
        (void)peer_fill(pcb, 0u);
        while (host_peer_held(conn) != 0u)
        {
            host_peer_ack(conn, 1460u);
        }
        host_peer_hold(conn, EMBED_FALSE);
    }
    s_peer.capture_on = capture;
}

embed_bool host_peer_room(protocore_pcb *pcb, embed_u16 room)
{
    const int conn = host_peer_conn_of(pcb);
    if (conn < 0)
    {
        return EMBED_FALSE;
    }
    peer_warm(pcb, conn);
    // The filler goes out, and the peer holds its ACK of it back. Thus the octets stay in the storage of the stack, and
    // each later write still reaches the wire. The capture does not take the filler. With the Nagle algorithm on, the
    // last short segment stays until the next write, and the capture takes it.
    protocore_net_nagle_disable(pcb);
    const embed_bool capture = s_peer.capture_on;
    host_peer_hold(conn, EMBED_TRUE);
    s_peer.capture_on = EMBED_FALSE;
    const embed_bool written = peer_fill(pcb, room);
    s_peer.capture_on = capture;
    return (embed_bool)(written && protocore_net_sndbuf(pcb) == room);
}

embed_u32 host_peer_unacked(int conn)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS)
    {
        return 0u;
    }
    host_peer_pump();
    // The record of a connection that the stack reset stays as it was until a new connection takes it.
    return s_peer.conn[conn].snd_nxt - s_peer.conn[conn].snd_una;
}

embed_u32 host_peer_held(int conn)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS || !s_peer.conn[conn].used || !s_peer.conn[conn].hold)
    {
        return 0u;
    }
    host_peer_pump();
    const PeerConn *const c = &s_peer.conn[conn];
    return c->rcv_nxt - c->rcv_acked;
}

embed_u32 host_peer_rcv_nxt(int conn)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS)
    {
        return 0u;
    }
    host_peer_pump();
    return s_peer.conn[conn].rcv_nxt;
}

embed_bool host_peer_fin_seen(int conn)
{
    host_peer_pump();
    return conn >= 0 && conn < (int)HOST_PEER_CONNS && s_peer.conn[conn].fin_seen;
}

void host_peer_syn_answer(embed_u16 port, HostPeerSynAnswer answer)
{
    // The start of the peer clears the rule. Thus the peer starts first.
    peer_ensure();
    s_peer.syn_port = answer == HOST_PEER_SYN_ACCEPT ? 0u : port;
    s_peer.syn_answer = (embed_u8)answer;
}

void host_peer_unreachable(embed_u16 port, embed_u8 code)
{
    // The start of the peer clears the rule. Thus the peer starts first.
    peer_ensure();
    s_peer.unreachable_port = port;
    s_peer.unreachable_code = code;
}

unsigned host_peer_gateway_refusals(void)
{
    host_peer_pump();
    return s_peer.gateway_refusals;
}

int host_peer_conn_to(embed_u16 peer_port)
{
    host_peer_pump();
    int found = -1;
    for (unsigned i = 0u; i < HOST_PEER_CONNS; i++)
    {
        const PeerConn *const c = &s_peer.conn[i];
        // The last record that holds a connection to the port.
        if (c->used && c->peer_port == peer_port)
        {
            found = (int)i;
        }
    }
    return found;
}

protocore_pcb *host_peer_stack_pcb(int conn)
{
    if (conn < 0 || conn >= (int)HOST_PEER_CONNS || !s_peer.conn[conn].used)
    {
        return EMBED_NULL;
    }
    return protocore_net_tcp_find(s_peer.conn[conn].stack_port, s_peer.conn[conn].peer_port);
}

int host_peer_conn_of(const protocore_pcb *pcb)
{
    if (pcb == EMBED_NULL)
    {
        return -1;
    }
    for (unsigned i = 0u; i < HOST_PEER_CONNS; i++)
    {
        const PeerConn *const c = &s_peer.conn[i];
        if (c->used && c->peer_port == pcb->remote_port && c->stack_port == pcb->local_port)
        {
            return (int)i;
        }
    }
    return -1;
}

void host_peer_udp_send(embed_u16 src_port, embed_u16 dst_port, const void *data, embed_word len)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    if (len > PROTOCORE_NET_HOST_DGRAM_LEN)
    {
        return;
    }
    embed_u8 *const dgram = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    const embed_u16 udp_len = (embed_u16)(IDEMIP_UDP_HDR_LEN + len);
    idemip_udp_build(dgram, src_port, dst_port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = data, .bytes = len);
    idemip_udp_cksum_write(dgram, udp_len, HOST_PEER_IP, HOST_PEER_STACK_IP);
    peer_ip4_frame(frame, HOST_PEER_IP, HOST_PEER_STACK_IP, IDEMIP_IP4_PROTO_UDP, udp_len);
    peer_put(frame, IDEMIP_IPV4_HDR_LEN + udp_len);
    host_peer_pump();
}

void host_peer_ip4_options_send(embed_u16 dst_port, const embed_u8 *options, embed_u8 len)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const header = frame + IDEMIP_ETH_HDR_LEN;
    const embed_word header_len = IDEMIP_IPV4_HDR_LEN + len;
    embed_u8 *const dgram = header + header_len;
    const embed_u16 udp_len = IDEMIP_UDP_HDR_LEN + 4u;
    idemip_udp_build(dgram, 40000u, dst_port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = "opts", .bytes = 4u);
    idemip_udp_cksum_write(dgram, udp_len, HOST_PEER_IP, HOST_PEER_STACK_IP);
    peer_ip4_frame(frame, HOST_PEER_IP, HOST_PEER_STACK_IP, IDEMIP_IP4_PROTO_UDP, len + udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = header + IDEMIP_IPV4_HDR_LEN, .src = options, .bytes = len);
    // RFC 791 sec 3.1: IHL counts words of 4 octets. The cast is safe, because the header is 60 octets at most.
    header[0] = (embed_u8)(0x40u | (header_len / 4u));
    header[10] = 0u;
    header[11] = 0u;
    const embed_u16 sum = idemip_cksum(header, header_len);
    // Explicit casts take one octet each out of the checksum
    header[10] = (embed_u8)(sum >> 8);
    header[11] = (embed_u8)sum;
    peer_put(frame, header_len + udp_len);
    host_peer_pump();
}

// ---------------------------------------------------------------------------
// The start of a case
// ---------------------------------------------------------------------------

// The test listener takes each connection to HOST_PEER_TEST_PORT, and gives its block to protocore_net_host_pcb().
static protocore_net_err peer_accept(void *arg, protocore_pcb *newpcb, protocore_net_err err)
{
    (void)arg;
    (void)err;
    s_peer.accepted = newpcb;
    return PROTOCORE_NET_OK;
}

/** @brief RFC 5227 sec 2.1.1 and sec 2.3: the longest wait from the claim of an address to its first announcement. */
#define PEER_CLAIM_MS                                                                                                  \
    (IDEMIP_ACD_PROBE_WAIT_MS + (IDEMIP_ACD_PROBE_NUM * IDEMIP_ACD_PROBE_MAX_MS) + IDEMIP_ACD_ANNOUNCE_WAIT_MS)

// The static address of the stack. RFC 5227 sec 2.1 probes it, and the interface takes it at the first announcement.
// The clock moves in steps of a tenth of a second until then, and then through the other announcements. The counts of
// probes, announcements and requests then start again at 0. The clock goes back to its value before the claim. Thus a
// case measures time from the clock that it set.
static void peer_claim_static(void)
{
    const embed_u32 begun = (embed_u32)millis();
    (void)protocore_net_set_addr4(HOST_PEER_STACK_IP, HOST_PEER_MASK, HOST_PEER_GATEWAY);
    embed_u32 held = 0u;
    for (embed_u32 elapsed = 0u; elapsed < PEER_CLAIM_MS; elapsed += 100u)
    {
        if (protocore_net_get_addr4(&held, EMBED_NULL, EMBED_NULL) && held == HOST_PEER_STACK_IP)
        {
            break;
        }
        set_millis(millis() + 100u);
        host_peer_pump();
    }
    for (embed_u32 elapsed = 0u; elapsed < (IDEMIP_ACD_ANNOUNCE_NUM - 1u) * IDEMIP_ACD_ANNOUNCE_INTERVAL_MS;
         elapsed += 100u)
    {
        set_millis(millis() + 100u);
        host_peer_pump();
    }
    s_peer.arp_probes = 0u;
    s_peer.arp_announcements = 0u;
    s_peer.arp_requests = 0u;
    set_millis(begun);
}

// Starts the peer over interface 0 of the stack. @p wipe resets the stack first, and so drops each connection,
// listener and binding of it.
static void peer_start(embed_bool wipe)
{
    (void)protocore_net_start();
    if (wipe)
    {
        (void)protocore_net_reset();
    }
    protocore_host_link_reset();
    s_peer = (Peer){.next_port = 40000u, .reply_conn = -1, .capture_on = EMBED_TRUE, .started = EMBED_TRUE};
    // The host starts no stack task. Thus the stack and the peer run while the code under test waits, as the stack
    // task of a target runs while its caller waits.
    protocore_net_host_on_wait = host_peer_pump;
    protocore_net_host_tx_len = 0u;
    protocore_net_host_tx[0] = 0u;
    protocore_net_host_dgram_n = 0u;
    protocore_net_host_dgram_sent = 0u;
    peer_claim_static();
    // RFC 826: the stack takes the pair of a REQUEST that names its own address. Thus two REQUESTs seed its table with
    // the peer and with the gateway. Its first frame to either then goes out with no REQUEST of its own.
    peer_arp(IDEMIP_ARP_OP_REQUEST, HOST_PEER_IP, EMBED_NULL, HOST_PEER_STACK_IP);
    peer_arp(IDEMIP_ARP_OP_REQUEST, HOST_PEER_GATEWAY, EMBED_NULL, HOST_PEER_STACK_IP);
    host_peer_pump();
    protocore_pcb *const listen = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    if (listen == EMBED_NULL)
    {
        return;
    }
    const protocore_net_err bound = protocore_net_bind(listen, PROTOCORE_NET_ADDR_ANY, HOST_PEER_TEST_PORT);
    s_peer.listener = (bound == PROTOCORE_NET_OK) ? protocore_net_listen(listen, 8u) : EMBED_NULL;
    if (s_peer.listener == EMBED_NULL)
    {
        // A refused bind or listen leaves the block with its TCB, and the close gives the TCB back.
        protocore_net_close(listen);
        return;
    }
    protocore_net_on_accept(s_peer.listener, peer_accept);
}

void host_peer_begin(void)
{
    peer_start(EMBED_TRUE);
}

// The first call of the peer in a run starts it. The stack keeps what the suite built in it before that call.
static void peer_ensure(void)
{
    if (!s_peer.started)
    {
        peer_start(EMBED_FALSE);
    }
}

// ---------------------------------------------------------------------------
// The capture calls that the suites name
// ---------------------------------------------------------------------------

const char *tcp_captured(void)
{
    peer_ensure();
    host_peer_pump();
    protocore_net_host_tx[protocore_net_host_tx_len] = 0u;
    return (const char *)protocore_net_host_tx;
}

embed_word tcp_captured_len(void)
{
    peer_ensure();
    host_peer_pump();
    return protocore_net_host_tx_len;
}

void tcp_capture_reset(void)
{
    peer_ensure();
    host_peer_pump();
    protocore_net_host_tx_len = 0u;
    protocore_net_host_tx[0] = 0u;
    s_peer.capture_on = EMBED_TRUE;
}

void tcp_capture_disable(void)
{
    // The stack sent each octet of the writes before this call. The pump takes them, and the capture keeps them.
    peer_ensure();
    host_peer_pump();
    s_peer.capture_on = EMBED_FALSE;
}

const embed_u8 *protocore_net_host_sent(embed_word *len)
{
    (void)tcp_captured();
    if (len != EMBED_NULL)
    {
        *len = protocore_net_host_tx_len;
    }
    return protocore_net_host_tx;
}

protocore_pcb *host_peer_test_open(void)
{
    peer_ensure();
    s_peer.accepted = EMBED_NULL;
    if (host_peer_connect(HOST_PEER_TEST_PORT) < 0)
    {
        return EMBED_NULL;
    }
    return s_peer.accepted;
}

protocore_pcb *host_peer_test_open6(void)
{
    peer_ensure();
    s_peer.accepted = EMBED_NULL;
    if (host_peer_connect6(HOST_PEER_TEST_PORT) < 0)
    {
        return EMBED_NULL;
    }
    return s_peer.accepted;
}

protocore_net_err protocore_net_host_deliver(protocore_pcb *p, const void *data, embed_u16 n)
{
    const int conn = host_peer_conn_of(p);
    if (conn < 0)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    return host_peer_send(conn, data, n) == n ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_MEM;
}

protocore_net_err protocore_net_host_close_peer(protocore_pcb *p)
{
    const int conn = host_peer_conn_of(p);
    if (conn < 0)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    host_peer_close(conn);
    return PROTOCORE_NET_OK;
}

embed_word protocore_net_host_udp_count(void)
{
    peer_ensure();
    host_peer_pump();
    return protocore_net_host_dgram_n;
}

embed_word protocore_net_host_udp_sent(void)
{
    peer_ensure();
    host_peer_pump();
    return protocore_net_host_dgram_sent;
}

const protocore_net_host_dgram *protocore_net_host_udp_at(embed_word i)
{
    peer_ensure();
    host_peer_pump();
    return i < protocore_net_host_dgram_n ? &protocore_net_host_dgrams[i] : EMBED_NULL;
}

void protocore_net_host_udp_reset(void)
{
    peer_ensure();
    host_peer_pump();
    protocore_net_host_dgram_n = 0u;
    protocore_net_host_dgram_sent = 0u;
}

int protocore_net_host_udp_deliver(embed_u16 port, const char *src_ip, embed_u16 src_port, const void *data,
                                   embed_u16 n)
{
    peer_ensure();
    embed_u32 src = HOST_PEER_IP;
    protocore_net_ip parsed;
    if (src_ip != EMBED_NULL && protocore_net_ip_parse(src_ip, &parsed) && protocore_net_ip_is_v6(&parsed))
    {
        // An IPv6 source sends to the address of the stack in its scope. The stack holds one after host_peer_ipv6_up.
        protocore_net_ip dst;
        if (n > PROTOCORE_NET_HOST_DGRAM_LEN || !peer6_stack_addr(parsed.bytes, &dst))
        {
            return 0;
        }
        const int before = s_peer.unreachables;
        peer6_udp_put(parsed.bytes, dst.bytes, src_port, port, (const embed_u8 *)data, n);
        host_peer_pump();
        // RFC 4443 sec 3.1: a datagram to a port with no binding draws Destination Unreachable.
        return s_peer.unreachables == before ? 1 : 0;
    }
    if (src_ip != EMBED_NULL && protocore_net_ip_parse(src_ip, &parsed) && protocore_net_ip_is_v4(&parsed))
    {
        src = ((embed_u32)parsed.bytes[0] << 24) | ((embed_u32)parsed.bytes[1] << 16) |
              ((embed_u32)parsed.bytes[2] << 8) | parsed.bytes[3];
    }
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    if (n > PROTOCORE_NET_HOST_DGRAM_LEN)
    {
        return 0;
    }
    embed_u8 *const dgram = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    const embed_u16 udp_len = (embed_u16)(IDEMIP_UDP_HDR_LEN + n);
    idemip_udp_build(dgram, src_port, port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = data, .bytes = n);
    idemip_udp_cksum_write(dgram, udp_len, src, HOST_PEER_STACK_IP);
    peer_ip4_frame(frame, src, HOST_PEER_STACK_IP, IDEMIP_IP4_PROTO_UDP, udp_len);
    const int before = s_peer.unreachables;
    peer_put(frame, IDEMIP_IPV4_HDR_LEN + udp_len);
    host_peer_pump();
    // RFC 1122 sec 4.1.3.1: a datagram to a port with no binding draws ICMP Port Unreachable.
    return s_peer.unreachables == before ? 1 : 0;
}

void host_peer_link_set(embed_bool up)
{
    peer_ensure();
    host_peer_pump();
    protocore_host_link_set_up(up);
    host_peer_pump();
}

embed_bool host_peer_udp_bound(embed_u16 port)
{
    static const embed_u8 empty[1] = {0u};
    return (embed_bool)(protocore_net_host_udp_deliver(port, EMBED_NULL, 40999u, empty, 0u) == 1);
}

// The preferred address of the stack in the scope of @p peer: link-local for a link-local peer, global otherwise.
static embed_bool peer6_stack_addr(const embed_u8 *peer, protocore_net_ip *out)
{
    const embed_bool want_local = (embed_bool)(idemip_ip6_addr_type(peer) == IDEMIP_IP6_TYPE_LINK_LOCAL);
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        protocore_net_ip a;
        embed_u8 state = 0u;
        if (!protocore_net_get_addr6(slot, &a, &state) || state != PROTOCORE_NET_ADDR6_PREFERRED)
        {
            continue;
        }
        const embed_bool local = (embed_bool)(idemip_ip6_addr_type(a.bytes) == IDEMIP_IP6_TYPE_LINK_LOCAL);
        if (local == want_local)
        {
            *out = a;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

embed_bool host_peer_mld_reported(const embed_u8 group[16])
{
    peer_ensure();
    host_peer_pump();
    for (unsigned i = 0u; i < s_peer.mld_reports && i < HOST_PEER_MLD_LOG; i++)
    {
        if (peer6_same(s_peer.mld_groups[i], group))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

unsigned host_peer_mld_leaves(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.mld_leaves;
}

void host_peer_dhcp6_server(const embed_u8 address[16], const embed_u8 dns[16], const embed_u8 ntp[16])
{
    peer_ensure();
    s_peer.dhcp6_on = EMBED_TRUE;
    s_peer.dhcp6_assigns = (embed_bool)(address != EMBED_NULL);
    if (address != EMBED_NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.dhcp6_address, .src = address, .bytes = 16u);
    }
    s_peer.dhcp6_has_dns = (embed_bool)(dns != EMBED_NULL);
    if (dns != EMBED_NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.dhcp6_dns, .src = dns, .bytes = 16u);
    }
    s_peer.dhcp6_has_ntp = (embed_bool)(ntp != EMBED_NULL);
    if (ntp != EMBED_NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.dhcp6_ntp, .src = ntp, .bytes = 16u);
    }
}

void host_peer_dhcp6_off(void)
{
    peer_ensure();
    s_peer.dhcp6_on = EMBED_FALSE;
}

void host_peer_dhcp6_reply_multicast(embed_bool on)
{
    peer_ensure();
    s_peer.dhcp6_multicast = on;
}

void host_peer_ra_flags_send(embed_u8 flags)
{
    peer_ensure();
    s_peer.router6 = EMBED_TRUE;
    s_peer.ra_flags = flags;
    host_peer_pump();
    peer6_ra_send();
    host_peer_pump();
}

embed_word host_peer_dhcp_client_id(embed_u8 *out, embed_word cap)
{
    peer_ensure();
    host_peer_pump();
    if (s_peer.dhcp_client_id_len > cap)
    {
        return 0u;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = s_peer.dhcp_client_id, .bytes = s_peer.dhcp_client_id_len);
    return s_peer.dhcp_client_id_len;
}

unsigned host_peer_router_solicits(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.router_solicits;
}

unsigned host_peer_dad_solicits(embed_u8 *nonce, unsigned *with_nonce)
{
    peer_ensure();
    host_peer_pump();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce, .src = s_peer.dad_nonce, .bytes = IDEMIP_DAD_NONCE_LEN);
    *with_nonce = s_peer.dad_nonces;
    return s_peer.dad_solicits;
}

void host_peer_router2_advertise(embed_u8 prf)
{
    peer_ensure();
    // Explicit cast keeps the octet of the flags, where the two bits of the preference go
    const embed_u8 flags = (embed_u8)(prf << IDEMIP_ICMP6_RA_PRF_SHIFT);
    peer6_ra_from(s_peer_router2_ll6, PEER_ROUTER2_MAC, s_peer_router2_prefix6, flags, EMBED_FALSE);
    host_peer_pump();
}

void host_peer_prefix_withdraw(embed_bool second)
{
    peer_ensure();
    peer6_ra_from(second ? s_peer_router2_ll6 : s_peer_ll6, second ? PEER_ROUTER2_MAC : PEER_MAC, s_peer_prefix6, 0u,
                  EMBED_TRUE);
    host_peer_pump();
}

embed_bool host_peer_udp6_last(embed_u8 *src)
{
    peer_ensure();
    host_peer_pump();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = src, .src = s_peer.udp6_src, .bytes = IDEMIP_IP6_ADDR_LEN);
    return s_peer.udp6_router2;
}

void host_peer_dad_echo(unsigned count)
{
    peer_ensure();
    s_peer.dad_echoes = count;
}

void host_peer_dad_contend(unsigned count)
{
    peer_ensure();
    s_peer.dad_contends = count;
}

void host_peer_ns_silent(embed_bool silent)
{
    peer_ensure();
    s_peer.ns_silent = silent;
}

unsigned host_peer_ns_multicasts(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.ns_multicasts;
}

embed_u32 host_peer_ns_multicast_ms(unsigned index)
{
    peer_ensure();
    return (index < HOST_PEER_NS_LOG) ? s_peer.ns_multicast_ms[index] : 0u;
}

unsigned host_peer_unsolicited_nas(embed_u8 *flags)
{
    peer_ensure();
    host_peer_pump();
    *flags = s_peer.na_unsolicited_flags;
    return s_peer.na_unsolicited;
}

embed_u32 host_peer_router_solicit_ms(unsigned index)
{
    peer_ensure();
    return index < HOST_PEER_RS_LOG ? s_peer.router_solicit_ms[index] : 0u;
}

unsigned host_peer_dhcp6_requests(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.dhcp6_requests;
}

unsigned host_peer_dhcp6_info_requests(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.dhcp6_info_requests;
}

unsigned host_peer_dhcp6_declines(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.dhcp6_declines;
}

unsigned host_peer_igmp_reports(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.igmp_reports;
}

unsigned host_peer_igmp_malformed(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.igmp_malformed;
}

embed_u8 host_peer_igmp_record(embed_u32 *group)
{
    peer_ensure();
    host_peer_pump();
    *group = s_peer.igmp_group;
    return s_peer.igmp_record;
}

void host_peer_igmp_query(void)
{
    peer_ensure();
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const msg = ip + IDEMIP_IPV4_HDR_LEN + IDEMIP_IGMP_RA_LEN;
    // RFC 3376 sec 4.1: a General Query has a Group Address of zero and no sources. A Max Resp Code of 10 is one
    // second, the QRV is 2, and a QQIC of 125 is 125 seconds.
    msg[IDEMIP_IGMP_OFF_TYPE] = IDEMIP_IGMP_TYPE_QUERY;
    msg[IDEMIP_IGMP_OFF_MAX_RESP] = 10u;
    msg[IDEMIP_IGMP_OFF_QRV] = 2u;
    msg[IDEMIP_IGMP_OFF_QQIC] = 125u;
    peer_wr16(msg + IDEMIP_IGMP_OFF_CKSUM, idemip_cksum(msg, IDEMIP_IGMP_V3_QUERY_LEN));
    const embed_word ip_len = IDEMIP_IPV4_HDR_LEN + IDEMIP_IGMP_RA_LEN + IDEMIP_IGMP_V3_QUERY_LEN;
    IdemIpIp4Fields fields = {0};
    fields.tos = IDEMIP_IGMP_TOS;
    // Explicit cast narrows the length, which is 36 octets
    fields.total_len = (embed_u16)ip_len;
    fields.ttl = IDEMIP_IGMP_TTL;
    fields.proto = IDEMIP_IGMP_IP_PROTO;
    fields.src = HOST_PEER_GATEWAY;
    fields.dst = IDEMIP_IGMP_ALL_SYSTEMS;
    idemip_ip4_build(ip, &fields);
    // RFC 3376 sec 4: the Query carries the Router Alert option of RFC 2113, one 32-bit word.
    idemip_ip4_set_ver_ihl(ip, (embed_u8)(IDEMIP_IP4_IHL_MIN + 1u));
    ip[IDEMIP_IPV4_HDR_LEN] = IDEMIP_IGMP_RA_TYPE;
    ip[IDEMIP_IPV4_HDR_LEN + 1u] = IDEMIP_IGMP_RA_LEN;
    idemip_ip4_recksum(ip);
    embed_u8 mac[IDEMIP_MAC_LEN];
    idemip_ip4_addr_mcast_mac(mac, IDEMIP_IGMP_ALL_SYSTEMS);
    idemip_eth_build(frame, mac, PEER_MAC, IDEMIP_ETHERTYPE_IPV4);
    peer_put(frame, ip_len);
    host_peer_pump();
}

embed_bool host_peer_mld_report_source(const embed_u8 group[16], embed_u8 source[16])
{
    peer_ensure();
    host_peer_pump();
    for (unsigned i = 0u; i < s_peer.mld_reports && i < HOST_PEER_MLD_LOG; i++)
    {
        if (peer6_same(s_peer.mld_groups[i], group))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = source, .src = s_peer.mld_sources[i], .bytes = 16u);
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The Ethernet address of the IPv6 destination @p dst: the address of a group (RFC 2464 sec 7), or that of the stack.
static void peer6_dst_mac(const embed_u8 *dst, embed_u8 *mac)
{
    if (dst[0] == 0xFFu)
    {
        peer6_group_mac(dst, mac);
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = protocore_host_link_mac(), .bytes = IDEMIP_MAC_LEN);
}

unsigned host_peer_ns_answers(const embed_u8 target[16], const embed_u8 dst[16], embed_bool from_unspecified,
                              embed_bool sllao)
{
    peer_ensure();
    host_peer_pump();
    const unsigned before = s_peer.na_seen;
    static const embed_u8 unspecified[IDEMIP_IP6_ADDR_LEN] = {0u};
    const embed_u8 *const src = from_unspecified ? unspecified : s_peer_ll6;
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const msg = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    idemip_icmp6_hdr_write(msg, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, 0u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + 8u, .src = target, .bytes = IDEMIP_IP6_ADDR_LEN);
    embed_word len = IDEMIP_ICMP6_NS_HDR_LEN;
    if (sllao)
    {
        msg[len] = IDEMIP_ICMP6_ND_OPT_SLLA;
        msg[len + 1u] = 1u;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + len + 2u, .src = PEER_MAC, .bytes = IDEMIP_MAC_LEN);
        len += 8u;
    }
    peer6_icmp_sum(msg, len, src, dst);
    embed_u8 mac[IDEMIP_MAC_LEN];
    peer6_dst_mac(dst, mac);
    peer6_put(frame, src, dst, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, len, mac);
    host_peer_pump();
    return s_peer.na_seen - before;
}

void host_peer_na_inject(const embed_u8 target[16], const embed_u8 dst[16], embed_u8 flags)
{
    peer_ensure();
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const msg = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    idemip_icmp6_hdr_write(msg, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, 0u);
    msg[4] = flags;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + 8u, .src = target, .bytes = IDEMIP_IP6_ADDR_LEN);
    msg[IDEMIP_ICMP6_NA_HDR_LEN] = IDEMIP_ICMP6_ND_OPT_TLLA;
    msg[IDEMIP_ICMP6_NA_HDR_LEN + 1u] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + IDEMIP_ICMP6_NA_HDR_LEN + 2u, .src = PEER_MAC,
               .bytes = IDEMIP_MAC_LEN);
    const embed_word len = IDEMIP_ICMP6_NA_HDR_LEN + 8u;
    peer6_icmp_sum(msg, len, s_peer_ll6, dst);
    embed_u8 mac[IDEMIP_MAC_LEN];
    peer6_dst_mac(dst, mac);
    peer6_put(frame, s_peer_ll6, dst, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, len, mac);
    host_peer_pump();
}

void host_peer_advance(embed_u32 ms)
{
    peer_ensure();
    // Steps of a tenth of a second. Thus each deadline in the span fires in its own pass.
    for (embed_u32 elapsed = 0u; elapsed < ms; elapsed += 100u)
    {
        set_millis(millis() + 100u);
        host_peer_pump();
    }
}

void host_peer_ra_send(embed_u32 retrans_ms)
{
    peer_ensure();
    s_peer.router6 = EMBED_TRUE;
    s_peer.ra_retrans_ms = retrans_ms;
    // The first pass brings IPv6 up on the link (RFC 4862 sec 5.3), and the host then takes the advertisement.
    host_peer_pump();
    peer6_ra_send();
    host_peer_pump();
}

void host_peer_ra_route_send(const embed_u8 prefix[16], embed_u8 prefix_bits)
{
    peer_ensure();
    s_peer.router6 = EMBED_TRUE;
    s_peer.ra_no_default = EMBED_TRUE;
    s_peer.ra_route_bits = prefix_bits;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.ra_route, .src = prefix, .bytes = IDEMIP_IP6_ADDR_LEN);
    host_peer_pump();
    peer6_ra_send();
    host_peer_pump();
}

void host_peer_ra_dns_send(const embed_u8 server[16], embed_u32 lifetime_s)
{
    peer_ensure();
    s_peer.router6 = EMBED_TRUE;
    s_peer.ra_has_dns = EMBED_TRUE;
    s_peer.ra_dns_lifetime_s = lifetime_s;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_peer.ra_dns, .src = server, .bytes = IDEMIP_IP6_ADDR_LEN);
    host_peer_pump();
    peer6_ra_send();
    host_peer_pump();
}

void host_peer_ra_prefix_send(const embed_u8 prefix[16])
{
    peer_ensure();
    s_peer.router6 = EMBED_TRUE;
    host_peer_pump();
    peer6_ra_from(s_peer_ll6, PEER_MAC, prefix, 0u, EMBED_FALSE);
    host_peer_pump();
}

// One IPv4 fragment of @p datagram, whose octets are at @p octets.
static void peer4_fragment_put(const HostPeerFragment *part, const embed_u8 *octets)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    // RFC 791 sec 3.1: the offset counts units of 8 octets. The casts are safe, because a part is shorter than a frame.
    const IdemIpIp4Fields fields = {.tos = part->codepoint,
                                    .total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + part->len),
                                    .id = s_peer.fragment_id,
                                    .flags_frag =
                                        (embed_u16)((part->more ? IDEMIP_IP4_FLAG_MF : 0u) | (part->offset / 8u)),
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_UDP,
                                    .src = HOST_PEER_IP,
                                    .dst = HOST_PEER_STACK_IP};
    idemip_ip4_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    idemip_eth_build(frame, protocore_host_link_mac(), PEER_MAC, IDEMIP_ETHERTYPE_IPV4);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN,
               .src = octets + part->offset, .bytes = part->len);
    peer_put(frame, IDEMIP_IPV4_HDR_LEN + (embed_word)part->len);
}

// The same over IPv6 to @p dst, with a Destination Options header of one PadN before the Fragment header where @p
// options is EMBED_TRUE.
static void peer6_fragment_put(const HostPeerFragment *part, const embed_u8 *octets, const embed_u8 *dst,
                               embed_bool options)
{
    static const embed_u8 PADDED[8] = {IDEMIP_IP6_NH_FRAGMENT, 0u, 1u, 4u, 0u, 0u, 0u, 0u};
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    const embed_word before = options ? EMBED_SIZEOF(PADDED) : 0u;
    embed_u8 *const chain = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = chain, .src = PADDED, .bytes = before);
    idemip_ip6_frag_build(chain + before, IDEMIP_IP6_NH_UDP, part->offset, part->more, s_peer.fragment_id);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = chain + before + IDEMIP_IP6_FRAG_HDR_LEN, .src = octets + part->offset,
               .bytes = part->len);
    const embed_word upper = before + IDEMIP_IP6_FRAG_HDR_LEN + part->len;
    const IdemIpIp6BuildArgs fields = {.src = s_peer_ip6,
                                       .dst = dst,
                                       .payload_len = (embed_u16)upper,
                                       .traffic_class = part->codepoint,
                                       .next_hdr = options ? IDEMIP_IP6_NH_DSTOPTS : IDEMIP_IP6_NH_FRAGMENT,
                                       .hop_limit = 64u};
    idemip_ip6_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    idemip_eth_build(frame, protocore_host_link_mac(), PEER_MAC, IDEMIP_ETHERTYPE_IPV6);
    peer_put(frame, IDEMIP_IPV6_HDR_LEN + upper);
}

void host_peer_fragments_send(const HostPeerFragments *datagram)
{
    static embed_u8 s_octets[IDEMIP_UDP_HDR_LEN + HOST_PEER_FRAGMENTS_MAX];
    peer_ensure();
    // Explicit cast: HOST_PEER_FRAGMENTS_MAX holds the length below 65536
    const embed_u16 len = (embed_u16)(IDEMIP_UDP_HDR_LEN + datagram->len);
    if (len > EMBED_SIZEOF(s_octets))
    {
        return;
    }
    s_peer.fragment_id++;
    idemip_udp_build(s_octets, 40000u, datagram->port, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_octets + IDEMIP_UDP_HDR_LEN, .src = datagram->data,
               .bytes = datagram->len);
    if (datagram->dst == EMBED_NULL)
    {
        idemip_udp_cksum_write(s_octets, len, HOST_PEER_IP, HOST_PEER_STACK_IP);
    }
    else
    {
        const embed_u32 sum = idemip_ip6_pseudo_accum(0u, s_peer_ip6, datagram->dst, len, IDEMIP_IP6_NH_UDP);
        idemip_udp_set_cksum(s_octets, idemip_cksum_final(idemip_cksum_accum(sum, s_octets, len)));
    }
    for (embed_word i = 0u; i < datagram->count; i++)
    {
        if (datagram->dst == EMBED_NULL)
        {
            peer4_fragment_put(&datagram->parts[i], s_octets);
        }
        else
        {
            peer6_fragment_put(&datagram->parts[i], s_octets, datagram->dst, datagram->options);
        }
        host_peer_pump();
    }
}

HostPeerIpError host_peer_ip_error(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.ip_error;
}

void host_peer_ip6_options_send(const embed_u8 dst[16], embed_u16 dst_port, const embed_u8 *options, embed_u8 len)
{
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const header = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    const embed_word header_len = 2u + len;
    embed_u8 *const dgram = header + header_len;
    const embed_u16 udp_len = IDEMIP_UDP_HDR_LEN + 4u;
    header[0] = IDEMIP_IP6_NH_UDP;
    // RFC 8200 sec 4.6: the length counts units of 8 octets past the first one. The cast is safe, because len is an
    // octet.
    header[1] = (embed_u8)(header_len / 8u - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = header + 2u, .src = options, .bytes = len);
    idemip_udp_build(dgram, 40000u, dst_port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = "opts", .bytes = 4u);
    const embed_u32 sum = idemip_ip6_pseudo_accum(0u, s_peer_ip6, dst, udp_len, IDEMIP_IP6_NH_UDP);
    idemip_udp_set_cksum(dgram, idemip_cksum_final(idemip_cksum_accum(sum, dgram, udp_len)));
    peer6_put(frame, s_peer_ip6, dst, IDEMIP_IP6_NH_DSTOPTS, 64u, header_len + udp_len, protocore_host_link_mac());
    host_peer_pump();
}

void host_peer_udp6_send(const embed_u8 dst[16], embed_u16 src_port, embed_u16 dst_port, const void *data,
                         embed_word len)
{
    peer_ensure();
    if (len > PROTOCORE_NET_HOST_DGRAM_LEN)
    {
        return;
    }
    peer6_udp_put(s_peer_ip6, dst, src_port, dst_port, (const embed_u8 *)data, len);
    host_peer_pump();
}

void host_peer_udp6_zero_cksum(embed_bool zero)
{
    peer_ensure();
    s_peer.udp6_zero_cksum = zero;
}

embed_bool host_peer_ipv6_up(protocore_net_ip *global)
{
    peer_ensure();
    s_peer.router6 = EMBED_TRUE;
    host_peer_pump();
    peer6_ra_send();
    // RFC 4862 sec 5.4.2: the first solicitation waits up to MAX_RTR_SOLICITATION_DELAY, and the address is
    // tentative for RetransTimer after the last one. The clock moves in steps of a tenth of a second, over five
    // seconds at most.
    protocore_net_ip held;
    for (unsigned step = 0u; step < 50u; step++)
    {
        if (peer6_stack_addr(s_peer_ip6, &held))
        {
            if (global != EMBED_NULL)
            {
                *global = held;
            }
            return EMBED_TRUE;
        }
        set_millis(millis() + 100u);
        host_peer_pump();
    }
    return EMBED_FALSE;
}

embed_bool host_peer_dhcp_lease(embed_u32 address, embed_u32 dns)
{
    peer_ensure();
    s_peer.dhcp_address = address;
    s_peer.dhcp_dns = dns;
    // An address of 0 is no static address. Thus the next pass starts the client.
    (void)protocore_net_set_addr4(0u, 0u, 0u);
    // RFC 2131 sec 4.4.1: the first DHCPDISCOVER waits up to ten seconds. RFC 5227 sec 2.1.1 then probes the address
    // for up to seven seconds before the interface takes it. The clock moves in steps of a quarter second, over four
    // of those waits, which a restart after one DHCPNAK fits in.
    embed_u32 held = 0u;
    for (unsigned step = 0u; step < 160u; step++)
    {
        set_millis(millis() + 250u);
        host_peer_pump();
        if (protocore_net_get_addr4(&held, EMBED_NULL, EMBED_NULL) && held == address)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

void host_peer_dhcp_serve(embed_u32 address)
{
    peer_ensure();
    s_peer.dhcp_address = address;
}

void host_peer_dhcp_off(void)
{
    host_peer_dhcp_serve(0u);
}

void host_peer_dhcp_nak(unsigned count)
{
    peer_ensure();
    s_peer.dhcp_naks = count;
}

void host_peer_dhcp_options(embed_u32 ntp, embed_u32 route_dest, embed_u8 route_bits, embed_u32 route_router)
{
    peer_ensure();
    s_peer.dhcp_ntp = ntp;
    s_peer.dhcp_route_dest = route_dest;
    s_peer.dhcp_route_bits = route_bits;
    s_peer.dhcp_route_router = route_router;
}

void host_peer_dhcp_network(embed_u32 mask, embed_u32 router)
{
    peer_ensure();
    s_peer.dhcp_mask = mask;
    s_peer.dhcp_router = router;
}

embed_u32 host_peer_arp_target(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.arp_target;
}

unsigned host_peer_dhcp_declines(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.dhcp_declines;
}

void host_peer_arp_announce(embed_u32 address)
{
    peer_ensure();
    peer_arp(IDEMIP_ARP_OP_REQUEST, address, EMBED_NULL, address);
    host_peer_pump();
}

unsigned host_peer_arp_probes(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.arp_probes;
}

unsigned host_peer_arp_announcements(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.arp_announcements;
}

unsigned host_peer_arp_requests(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.arp_requests;
}

void host_peer_far(embed_bool on)
{
    peer_ensure();
    s_peer.distant = on;
}

void host_peer_path_mtu(embed_u16 mtu, embed_u32 quote_shift)
{
    peer_ensure();
    s_peer.path_mtu = mtu;
    s_peer.too_big_seq = quote_shift;
}

void host_peer_too_big_form(HostPeerTooBigForm form)
{
    peer_ensure();
    s_peer.too_big_form = form;
}

void host_peer_ping(embed_u8 tos, embed_word len)
{
    peer_ensure();
    embed_u8 frame[IDEMIP_DMA_FRAME_MAX] = {0};
    embed_u8 *const message = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    icmp_build.echo(message, (embed_u8)IDEMIP_ICMP_ECHO, 0x1234u, 1u, len);
    peer_ip4_frame(frame, HOST_PEER_IP, HOST_PEER_STACK_IP, IDEMIP_IP4_PROTO_ICMP, len);
    idemip_ip4_set_tos(frame + IDEMIP_ETH_HDR_LEN, tos);
    idemip_ip4_recksum(frame + IDEMIP_ETH_HDR_LEN);
    peer_put(frame, IDEMIP_IPV4_HDR_LEN + len);
    host_peer_pump();
}

HostPeerIcmp4 host_peer_icmp4(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.icmp4;
}

unsigned host_peer_too_bigs(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.too_bigs;
}

embed_u16 host_peer_tcp_text_max(void)
{
    peer_ensure();
    host_peer_pump();
    const embed_u16 longest = s_peer.tcp_text_max;
    s_peer.tcp_text_max = 0u;
    return longest;
}

HostPeerMarks host_peer_control_marks(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.control;
}

embed_bool host_peer_tcp_df(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.tcp_df;
}

void protocore_net_host_reset(void)
{
    host_peer_begin();
}

int mock_abort_call_count(void)
{
    peer_ensure();
    host_peer_pump();
    return s_peer.resets;
}

void mock_abort_call_reset(void)
{
    peer_ensure();
    host_peer_pump();
    s_peer.resets = 0;
}

EMBED_END_DECLS

#endif // !PROTOCORE_VENDOR_ESP
