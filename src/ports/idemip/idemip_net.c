// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip_net.c
 * @brief The stack task of idemIP and the protocore_net_* calls over it. See idemip_answers.h.
 *
 * idemIP decides, and this file acts. Dispatch reads each received frame and reports what it decided. The stack
 * task sends the reply, calls the callback of the control block, and gives the descriptor back. The send path
 * takes the octets of a write into the send storage of the TCB and queues them on TcpPcb. TcpOut decides when a
 * segment goes out and builds it. This file puts the IPv4 and Ethernet headers in front of it and posts the frame.
 *
 * Only the stack task touches a cell of idemIP. A call from another task goes through protocore_net_call_marshal.
 */

#include "protocore_config.h"

#include "ports/idemip/idemip_net.h"

#include "src/idemip.h" // each unit of idemIP, its borrow and its operand block

#include "embed_atomic.h"                      // The done word of a marshaled call, and the grantor of the call ring.
#include "embed_ticket_ring.h"                 // The call ring and its turnstiles.
#include "memoria_operor/memoria_operor.h"     // The copies into the send storage and the frame buffers (memor).
#include "ports/board_profiles/dram2_layout.h" // PROTOCORE_DRAM2_TOP: the end of the run of pools of the stack
#include "server/core/worker/worker.h"         // mmgr_buf_zero, and the owners of the units.

#include "server/storage/mnt/mnt.h" // Mnt.active: the store that keeps the RFC 7217 secret key.
#include "shared/ip/ip.h"           // Ip: the text of an address

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// The bounds
// ---------------------------------------------------------------------------

/** @brief The send storage of each TCB: the octets that wait to go out and the octets the peer did not acknowledge. */
#ifndef PROTOCORE_NET_SND_BYTES
#define PROTOCORE_NET_SND_BYTES 5840u
#endif

/**
 * @brief The receive window of each connection: what the empty ring of the transport takes. The ring keeps one octet
 *        apart to tell full from empty. Thus it takes one octet less than RX_BUF_SIZE. A larger window lets the peer
 *        send a segment that the ring refuses.
 */
#ifndef PROTOCORE_NET_RCV_WND
#define PROTOCORE_NET_RCV_WND (RX_BUF_SIZE - 1u)
#endif

/** @brief The marshaled calls that wait at one time: two for each worker, and four for the other tasks. */
#ifndef PROTOCORE_NET_CALL_DEPTH
#define PROTOCORE_NET_CALL_DEPTH ((PROTOCORE_WORKER_COUNT * 2u) + 4u)
#endif

/**
 * @brief The entries of the call ring as a power of two: the least 2^shift above PROTOCORE_NET_CALL_DEPTH. A call that
 *        finds its entry still kept waits for the release. Thus a deeper burst is slower and not wrong.
 */
#ifndef PROTOCORE_NET_CALL_SHIFT
#if PROTOCORE_NET_CALL_DEPTH < 8u
#define PROTOCORE_NET_CALL_SHIFT 3u
#elif PROTOCORE_NET_CALL_DEPTH < 16u
#define PROTOCORE_NET_CALL_SHIFT 4u
#elif PROTOCORE_NET_CALL_DEPTH < 32u
#define PROTOCORE_NET_CALL_SHIFT 5u
#elif PROTOCORE_NET_CALL_DEPTH < 64u
#define PROTOCORE_NET_CALL_SHIFT 6u
#else
#define PROTOCORE_NET_CALL_SHIFT 7u
#endif
#endif

/** @brief The stack of the stack task, in octets. */
#ifndef PROTOCORE_NET_TASK_STACK
#define PROTOCORE_NET_TASK_STACK 8192u
#endif

/** @brief The priority of the stack task. It is above the workers. */
#ifndef PROTOCORE_NET_TASK_PRIO
#define PROTOCORE_NET_TASK_PRIO 18
#endif

/** @brief The core of the stack task. It is the core of the radio. */
#ifndef PROTOCORE_NET_TASK_CORE
#define PROTOCORE_NET_TASK_CORE 0
#endif

/**
 * @brief 1 where a task of its own runs the stack. A platform with no task for it, as a host suite is, sets 0, and the
 *        caller then runs ::protocore_net_pass in its own loop.
 */
#ifndef PROTOCORE_NET_STACK_TASK
#define PROTOCORE_NET_STACK_TASK PROTOCORE_HAS_SCHEDULER
#endif

/** @brief The longest wait of the stack task between two passes, in scheduler ticks. */
#ifndef PROTOCORE_NET_PASS_TICKS
#define PROTOCORE_NET_PASS_TICKS 10u
#endif

/** @brief The octets of each buffer that protocore_net_pbuf_alloc gives out. idemip_net.h holds their count. */
#define PROTOCORE_NET_PBUF_BYTES (IDEMIP_ETH_MAX_PAYLOAD - IDEMIP_IPV4_HDR_LEN - IDEMIP_UDP_HDR_LEN)

/** @brief The MSS that a SYN of this end announces: the Ethernet payload less the IPv4 and TCP headers. */
#define NET_MSS ((uint16_t)(IDEMIP_ETH_MAX_PAYLOAD - IDEMIP_IPV4_HDR_LEN - IDEMIP_TCP_HDR_LEN))

/** @brief The octets of the IPv6 and TCP headers, which the MSS over IPv6 leaves out (RFC 8200 sec 8.3). */
#define NET_TCP6_HDRS ((uint16_t)(IDEMIP_IPV6_HDR_LEN + IDEMIP_TCP_HDR_LEN))

/** @brief The octets in front of a TCP segment or a UDP datagram in a transmit buffer that carries IPv6. */
#define NET_IP6_OFF (IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN)

/** @brief The MSS that RFC 9293 sec 3.7.1 assumes when the peer announces none. */
#define NET_MSS_DEFAULT 536u

/** @brief The octets of one DHCP message: the 576 octets of RFC 2131 sec 2, less the IPv4 and UDP headers. */
#define NET_DHCP_MSG_BYTES (576u - IDEMIP_IPV4_HDR_LEN - IDEMIP_UDP_HDR_LEN)

/** @brief RFC 8415 sec 11.4: a DUID-LL is the type 3, the hardware type, and the link-layer address. */
#define NET_DHCP6_DUID_LEN (4u + IDEMIP_MAC_LEN)

// RFC 8415 sec 18.2.2: a Request holds the Server Identifier, the longest option that a server gives. The message of
// one DHCPv6 client fits the DHCPv4 buffer with that option at its longest.
EMBED_STATIC_ASSERT(NET_DHCP_MSG_BYTES >= IDEMIP_DHCP6_FIXED_LEN + 4u * 8u + NET_DHCP6_DUID_LEN +
                                              IDEMIP_DHCP6_DUID_MAX + IDEMIP_DHCP6_IA_NA_FIXED_LEN +
                                              IDEMIP_DHCP6_IAADDR_FIXED_LEN + 64u,
                    "a DHCPv6 Request must fit NET_DHCP_MSG_BYTES");

/** @brief The octets in front of a TCP segment or a UDP datagram in a transmit buffer. */
#define NET_IP4_OFF (IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN)

/**
 * @brief The loopback interface: interface 1, and its IPv4 address 127.0.0.1 in host order (RFC 1122 sec 3.2.1.3 case
 *        (g)). The loopif unit of idemIP is its link.
 */
#define NET_LOOP_IF 1u
#define NET_LOOP_ADDR4 0x7F000001u
/** @brief The most frames that one pass takes from the loopback interface. A reply of a frame can add a frame. */
#define NET_LOOP_TURNS (4u * IDEMIP_LOOPIF_FRAMES)
static_assert(NET_LOOP_IF < IDEMIP_NETIF_COUNT, "the loopback interface needs a second entry of the interface table");

// The hardware address of the loopback interface. No wire reaches it. Thus each frame on it carries this address in
// both places of its Ethernet header, and Dispatch reads the frame as one to this interface.
static const uint8_t s_net_loop_mac[IDEMIP_MAC_LEN] = {0u};
#if IDEMIP_ENABLE_IPV6
// RFC 4291 sec 2.5.3: the loopback address ::1, which the loopif owns.
static const uint8_t s_net_loop6[IDEMIP_IP6_ADDR_LEN] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                         0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};
#endif

static_assert(PROTOCORE_NET_SND_BYTES <= 0xFFFFu, "a send storage offset is 16 bits");
static_assert(PROTOCORE_NET_RCV_WND <= 0xFFFFu, "the window of a connection fits the 16-bit Window field");
static_assert(PROTOCORE_NET_CALL_SHIFT <= EMBED_TICKET_RING_SHIFT_MAX,
              "PROTOCORE_NET_CALL_SHIFT: the slot count of the call ring stays below the ticket width");

// ---------------------------------------------------------------------------
// The context
// ---------------------------------------------------------------------------

/** @brief What a control block is now. */
enum
{
    NET_PCB_FREE = 0, ///< the block names nothing
    NET_PCB_NEW,      ///< protocore_net_new gave it out, and it names no TCB yet
    NET_PCB_LISTEN,   ///< it names a listener
    NET_PCB_CONN,     ///< it names a TCB that the transport holds
    NET_PCB_CLOSED,   ///< the transport closed it. The TCB finishes the close, and no callback runs.
};

/**
 * @brief The frames that wait on the address of their next hop: IDEMIP_ARP_PENDING of them. ARP (RFC 826) and Neighbor
 *        Discovery (RFC 4861 sec 7.2.2) share the table, one frame for each unresolved hop.
 */
#define NET_HOP_WAITS IDEMIP_ARP_PENDING

/** @brief One frame that waits on the address of its next hop. net_hop_frame gives its octets. */
typedef struct
{
    embed_bool waiting;                ///< the record holds a frame
    embed_bool v6;                     ///< the hop is an IPv6 address, which Neighbor Discovery resolves
    uint8_t tries;                     ///< the Neighbor Solicitations sent for an IPv6 hop
    uint16_t len;                      ///< the octets of the frame
    uint32_t hop;                      ///< the IPv4 next hop that the frame waits on, host order
    uint32_t deadline;                 ///< the time past which a frame that waits on ARP drops
    uint32_t asked;                    ///< the time of the last REQUEST or solicitation for the hop
    uint8_t hop6[IDEMIP_IP6_ADDR_LEN]; ///< the IPv6 next hop that the frame waits on
} NetHopWait;

/** @brief The shortest time between two reports of one connection that its IPv4 gateway works. */
#define NET_GATEWAY_ADVICE_MS 1000u

/** @brief The send storage of one TCB. The segments of its queue name octets in it. */
typedef struct
{
    uint8_t octets[PROTOCORE_NET_SND_BYTES];
    uint16_t used;          ///< the octets written since the storage went empty
    uint16_t acked;         ///< the octets of those that the peer acknowledged
    uint32_t write_seq;     ///< the sequence number of the next octet a write queues
    uint32_t rtt_start_ms;  ///< the time that the timed segment went out (RFC 6298 sec 2)
    embed_bool rtt_timing;  ///< the TCB times a segment for a round-trip sample, at TcpPcbCtl::rtseq
    embed_bool nodelay;     ///< the Nagle algorithm is off (RFC 9293 sec 3.7.4 MUST-17)
    embed_bool fin_wait;    ///< CLOSE came in ESTABLISHED or SYN-RECEIVED: FIN-WAIT-1 of RFC 9293 sec 3.10.4
    embed_bool pmtu_resend; ///< the oldest segment does not fit the path MTU, and each ACK sends a part again
    uint16_t unread;        ///< RCV.USER: the octets that the user got and did not take yet (RFC 9293 sec 3.8.6.2.2)
    uint16_t path_mtu6;     ///< the estimate of the IPv6 path (RFC 8201 sec 4), 0 for the MTU of the link
    uint32_t path_mtu6_ms;  ///< the time that a Packet Too Big set it
    uint32_t gateway_ms;    ///< the last time that an ACK showed that the IPv4 gateway works
} NetSend;

/** @brief One buffer that protocore_net_pbuf_alloc gave out. */
typedef struct
{
    protocore_pbuf pbuf;
    uint8_t octets[PROTOCORE_NET_PBUF_BYTES];
    embed_bool taken;
} NetPbuf;

/** @brief The cells of the units of idemIP. */
typedef struct
{
    uint8_t *netif;
    uint8_t *loopif;
    uint8_t *arp;
    uint8_t *vlan;
    uint8_t *ethip6;
    uint8_t *iid;
    uint8_t *ip4_route;
    uint8_t *ip4_forward;
    uint8_t *ip6_forward;
    uint8_t *ip4_reass;
    uint8_t *ip4_frag;
    uint8_t *ip4_ident;
    uint8_t *ip6_reass;
    uint8_t *ip6_frag;
    uint8_t *igmp;
    uint8_t *mld6;
    uint8_t *icmp_in;
    uint8_t *icmp6_in;
    uint8_t *ip4_addr;
    uint8_t *ip6_addr;
    uint8_t *ip6_select;
    uint8_t *pmtu4;
    uint8_t *raw_pcb;
    uint8_t *udp_pcb;
    uint8_t *udplite;
    uint8_t *tcp_pcb;
    uint8_t *tcp_in;
    uint8_t *tcp_out;
    uint8_t *tcp_isn;
    uint8_t *dns;
    uint8_t *timeouts;
    uint8_t *tick;
    uint8_t *dispatch;
    uint8_t *stats;
    uint8_t *phy[IDEMIP_NETIF_COUNT];
    uint8_t *dma[IDEMIP_NETIF_COUNT];
    uint8_t *nd6[IDEMIP_NETIF_COUNT];
    uint8_t *acd[IDEMIP_NETIF_COUNT];
    uint8_t *autoip[IDEMIP_NETIF_COUNT];
    uint8_t *pmtu6[IDEMIP_NETIF_COUNT];
    uint8_t *dhcp4[IDEMIP_NETIF_COUNT];
    uint8_t *dhcp6[IDEMIP_NETIF_COUNT];
    uint8_t *dad[IDEMIP_NETIF_COUNT];
    uint8_t *slaac[IDEMIP_NETIF_COUNT];
    uint8_t *rdnss[IDEMIP_NETIF_COUNT];
} NetUnits;

#if !PROTOCORE_NET_IID_EUI64
/**
 * @brief RFC 7217 sec 5: the DAD_Counter of the address of interface 0 in one prefix. Only a prefix where DAD found a
 *        duplicate has a row. Each other prefix has the counter 0.
 */
typedef struct
{
    uint8_t prefix[IDEMIP_IP6_ADDR_LEN]; ///< the prefix, its bits past prefix_len not read
    uint8_t prefix_len;                  ///< its length in bits
    uint8_t dad_counter;                 ///< the DAD_Counter that formed the current address in it
} NetIidTry;
#endif

/** @brief The stack task: the units, the control blocks, the send storage and the ticket of the next call. */
struct IdemipNetStorage
{
    NetUnits u;
    protocore_pcb pcb[IDEMIP_TCP_PCBS + IDEMIP_TCP_LISTEN_PCBS]; ///< a TCB at its index, a listener after them
    NetSend *send; ///< the send storage of each TCB, IDEMIP_TCP_PCBS of them, in a cellblock of its own
    protocore_udp_pcb udp[IDEMIP_UDP_PCBS];
    NetPbuf pbufs[PROTOCORE_NET_PBUFS];
    protocore_pbuf rx;                          ///< the run that a receive callback gets
    uint8_t *transmit;                          ///< the transmit buffer that interface 0 holds, NULL for none
    uint8_t transmit_index;                     ///< its descriptor
    uint8_t kept_ip_off[IDEMIP_RX_DESCRIPTORS]; ///< octets before the IP header of a frame that a reassembler keeps
    NetHopWait hop_wait[NET_HOP_WAITS];         ///< the frames that wait on the address of their next hop
    IdemIpDadCfg dad_cfg;                       ///< the configuration that Dad.bind takes
#if PROTOCORE_NET_IID_EUI64
    uint8_t iid[IDEMIP_ETHIP6_IID_LEN]; ///< the interface identifier of interface 0 (RFC 2464 sec 4)
#else
    NetIidTry iid_tries[IDEMIP_IP6_ADDRESSES]; ///< the prefixes where DAD found a duplicate (RFC 7217 sec 6)
    uint8_t iid_try_count;                     ///< rows in iid_tries
    uint8_t *iid_key;      ///< a key of this boot only, in the secure pool, until a store keeps it. NULL for none
    embed_bool iid_seeded; ///< Iid took its two keys (RFC 7217 sec 5, RFC 8981 sec 3.3.2)
#endif
    uint8_t hop_limit6;                         ///< CurHopLimit (RFC 4861 sec 6.3.4), 0 for the default of 64
    uint32_t retrans6_ms;                       ///< RetransTimer (RFC 4861 sec 6.3.4), 0 for the default of sec 10
    uint16_t link_mtu6;                         ///< LinkMTU (RFC 4861 sec 6.3.4), 0 for the Ethernet payload
    uint8_t router_probe6[IDEMIP_IP6_ADDR_LEN]; ///< the router that RFC 4191 sec 3.5 probes in the next pass
    embed_bool router_probe6_due;               ///< router_probe6 holds a router to probe
    uint32_t gateway_probe4;    ///< the IPv4 gateway that the next pass probes, 0 for none (RFC 1122 sec 3.3.1.4)
    uint32_t gateway_probed4;   ///< the gateway of the last probe, 0 for none
    uint16_t gateway_probe4_id; ///< the Identifier of that probe
    uint32_t redirect4;         ///< the destination of the last Redirect that has a row, 0 for none
    uint32_t router_share_key;  ///< the random word of the router choice (RFC 4311 sec 2)
    embed_bool v6_up;           ///< interface 0 formed its link-local address for this link
    embed_word call_read;       ///< the ticket of the next call that the stack task runs
    protocore_platform_task task;
    const IdemIpPhyDriver *driver;           ///< the link driver of interface 0
    IdemIpDhcp4Cfg dhcp_cfg;                 ///< the configuration that Dhcp4.bind takes
    uint8_t dhcp_chaddr[IDEMIP_MAC_LEN];     ///< 'chaddr', the hardware address of interface 0
    uint8_t dhcp_msg[NET_DHCP_MSG_BYTES];    ///< the message that Dhcp4.build or Dhcp6.build writes, and sends at once
    IdemIpDhcp6Cfg dhcp6_cfg;                ///< the configuration that Dhcp6.bind takes
    uint8_t duid[NET_DHCP6_DUID_LEN];        ///< the DUID-LL of the host (RFC 8415 sec 11.4), for DHCPv4 and DHCPv6
    uint32_t iaid;                           ///< the IAID of interface 0 (RFC 8415 sec 12), for DHCPv4 and DHCPv6
    protocore_udp_pcb *dhcp6_udp;            ///< the binding of port 546
    uint8_t dhcp6_addr[IDEMIP_IP6_ADDR_LEN]; ///< the address that interface 0 took from the IA_NA
    embed_bool dhcp6_addr_held;              ///< dhcp6_addr is on interface 0
    embed_bool dhcp6_started;                ///< the DHCPv6 client runs on this link
    embed_bool dhcp6_stateless;              ///< it runs Information-request (RFC 8415 sec 18.2.6)
    protocore_udp_pcb *dhcp_udp;             ///< the binding of port 68
    uint32_t lease_address;                  ///< the address that interface 0 took from the lease, 0 for none
    uint32_t static_address;                 ///< the address that the caller set, 0 for none
    uint32_t static_mask;                    ///< the mask of static_address
    uint32_t static_gateway;                 ///< the gateway of static_address, 0 for none
    uint8_t acd_mac[IDEMIP_MAC_LEN];         ///< the hardware address of interface 0, which the ACD unit reads
    protocore_net_ip dns_server;             ///< the name server that the resolver asks, PROTOCORE_IP_NONE for none
    protocore_net_ip ntp_server;             ///< the time server of the last lease, PROTOCORE_IP_NONE for none
    protocore_net_ip dhcp4_dns;              ///< the name server of the DHCPv4 lease, PROTOCORE_IP_NONE for none
    protocore_net_ip dhcp4_ntp;              ///< the time server of the DHCPv4 lease, PROTOCORE_IP_NONE for none
    embed_bool dns_of_dhcp6;                 ///< dns_server came from a DHCPv6 Reply
    embed_bool ntp_of_dhcp6;                 ///< ntp_server came from a DHCPv6 Reply
    embed_bool rx_multicast;                 ///< the datagram in rx came to a multicast address
    Dhcp4Route dhcp_routes[IDEMIP_DHCP4_ROUTE_MAX]; ///< the RFC 3442 routes of the last DHCPACK
    uint16_t dhcp_route_count;                      ///< routes in dhcp_routes
    uint32_t now_ms;
    embed_bool dhcp_started; ///< the DHCPv4 client runs on this link
    embed_bool acd_conflict; ///< RFC 5227 found another host on the address of the lease
    embed_bool static_addr;  ///< the caller set the address of interface 0, and DHCPv4 does not run
    embed_bool started;
    embed_bool task_runs;
};

// The cellblock of the units, and the cellblock of this context. Nothing else holds the lifetime of either:
// the stack runs from its start to the end of the program.
// The cells that net_take_all takes, each with the cost of its cell.
#define NET_UNIT_CELL(borrow_) PROTOCORE_CELLBLOCK_BYTES(borrow_)
// The RFC 7217 generator only where the identifiers do not come from the EUI-64
#if PROTOCORE_NET_IID_EUI64
#define NET_IID_CELL 0u
#else
#define NET_IID_CELL NET_UNIT_CELL(IDEMIP_IID_BORROW)
#endif
#define NET_UNIT_BYTES                                                                                                 \
    (NET_UNIT_CELL(IDEMIP_NETIF_BORROW) + NET_UNIT_CELL(IDEMIP_ARP_BORROW) + NET_UNIT_CELL(IDEMIP_VLAN_BORROW) +       \
     NET_UNIT_CELL(IDEMIP_IP4_REASS_BORROW) + NET_UNIT_CELL(IDEMIP_IGMP_BORROW) +                                      \
     NET_UNIT_CELL(IDEMIP_ICMP_IN_BORROW) + NET_UNIT_CELL(IDEMIP_IP4_ADDR_BORROW) +                                    \
     NET_UNIT_CELL(IDEMIP_UDP_PCB_BORROW) + NET_UNIT_CELL(IDEMIP_TCP_PCB_BORROW) +                                     \
     NET_UNIT_CELL(IDEMIP_TCP_IN_BORROW) + NET_UNIT_CELL(IDEMIP_TCP_OUT_BORROW) +                                      \
     NET_UNIT_CELL(IDEMIP_TCP_ISN_BORROW) + NET_UNIT_CELL(IDEMIP_TIMEOUTS_BORROW) +                                    \
     NET_UNIT_CELL(IDEMIP_TICK_BORROW) + NET_UNIT_CELL(IDEMIP_DISPATCH_BORROW) + NET_UNIT_CELL(IDEMIP_STATS_BORROW) +  \
     NET_UNIT_CELL(IDEMIP_PHY_BORROW) + NET_UNIT_CELL(IDEMIP_DMA_BORROW) + NET_UNIT_CELL(IDEMIP_DHCP4_BORROW) +        \
     NET_UNIT_CELL(IDEMIP_DHCP6_BORROW) + NET_UNIT_CELL(IDEMIP_ACD_BORROW) + NET_UNIT_CELL(IDEMIP_IP4_ROUTE_BORROW) +  \
     NET_UNIT_CELL(IDEMIP_PMTU4_BORROW) + NET_UNIT_CELL(IDEMIP_PMTU6_BORROW) + NET_UNIT_CELL(IDEMIP_ETHIP6_BORROW) +   \
     NET_UNIT_CELL(IDEMIP_IP6_ADDR_BORROW) + NET_UNIT_CELL(IDEMIP_IP6_REASS_BORROW) +                                  \
     NET_UNIT_CELL(IDEMIP_ICMP6_IN_BORROW) + NET_UNIT_CELL(IDEMIP_MLD6_BORROW) + NET_UNIT_CELL(IDEMIP_ND6_BORROW) +    \
     NET_UNIT_CELL(IDEMIP_DAD_BORROW) + NET_UNIT_CELL(IDEMIP_SLAAC_BORROW) + NET_UNIT_CELL(IDEMIP_LOOPIF_BORROW) +     \
     NET_UNIT_CELL(IDEMIP_IP4_IDENT_BORROW) + NET_UNIT_CELL(IDEMIP_IP6_SELECT_BORROW) + NET_IID_CELL)
#define NET_CTX_CELLS_BYTES PROTOCORE_CELLBLOCK_BYTES(sizeof(struct IdemipNetStorage))
#define NET_SEND_CELLS_BYTES PROTOCORE_CELLBLOCK_BYTES(sizeof(NetSend) * IDEMIP_TCP_PCBS)
// The frame storage of interface 0, apart from each borrow: each pool starts on a cache line (dma.h).
#define NET_RX_FRAMES_BYTES (IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE)
#define NET_TX_FRAMES_BYTES (IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE)
// The octets of the frames that wait on their next hop, one buffer for each record of hop_wait.
#define NET_HOP_FRAMES_BYTES (NET_HOP_WAITS * IDEMIP_DMA_BUF_STRIDE)

// Where the die has a second segment of DRAM (pool_placement.h), pools of the stack go there.
// ESP32-S3: the receive frames take the first segment, and the send cells take the second. These are the two
// largest pools there. The frames that wait on their next hop follow the receive frames.
//
// Classic ESP32: the six pools take the segment in a row from its base. The three frame pools come first, and each
// frame pool is a whole number of cache lines. Thus each pool after them starts on a cache line too. The run ends at
// or below the pools of other modules at the top of the segment (dram2_layout.h).
#if PROTOCORE_HAS_DRAM2 && PROTOCORE_HAS_DRAM3
PROTOCORE_POOL_STORAGE(net_unit_cells, NET_UNIT_BYTES);
PROTOCORE_POOL_STORAGE(net_ctx_cells, NET_CTX_CELLS_BYTES);
PROTOCORE_POOL_PLACED(net_send_cells, NET_SEND_CELLS_BYTES, PROTOCORE_DRAM3_BASE, PROTOCORE_DRAM3_END);
PROTOCORE_POOL_PLACED(net_rx_frames, NET_RX_FRAMES_BYTES, PROTOCORE_DRAM2_BASE, PROTOCORE_DRAM2_END);
PROTOCORE_POOL_PLACED(net_hop_frames, NET_HOP_FRAMES_BYTES, PROTOCORE_DRAM2_BASE + NET_RX_FRAMES_BYTES,
                      PROTOCORE_DRAM2_END);
ParsMemoriaeInternae(net_tx_frames, NET_TX_FRAMES_BYTES);
#elif PROTOCORE_HAS_DRAM2
#define NET_TX_FRAMES_AT (PROTOCORE_DRAM2_BASE + NET_RX_FRAMES_BYTES)
#define NET_HOP_FRAMES_AT (NET_TX_FRAMES_AT + NET_TX_FRAMES_BYTES)
#define NET_SEND_CELLS_AT (NET_HOP_FRAMES_AT + NET_HOP_FRAMES_BYTES)
#define NET_UNIT_CELLS_AT (NET_SEND_CELLS_AT + NET_SEND_CELLS_BYTES)
#define NET_CTX_CELLS_AT (NET_UNIT_CELLS_AT + NET_UNIT_BYTES)
PROTOCORE_POOL_PLACED(net_unit_cells, NET_UNIT_BYTES, NET_UNIT_CELLS_AT, PROTOCORE_DRAM2_TOP);
PROTOCORE_POOL_PLACED(net_ctx_cells, NET_CTX_CELLS_BYTES, NET_CTX_CELLS_AT, PROTOCORE_DRAM2_TOP);
PROTOCORE_POOL_PLACED(net_send_cells, NET_SEND_CELLS_BYTES, NET_SEND_CELLS_AT, PROTOCORE_DRAM2_TOP);
PROTOCORE_POOL_PLACED(net_rx_frames, NET_RX_FRAMES_BYTES, PROTOCORE_DRAM2_BASE, PROTOCORE_DRAM2_TOP);
PROTOCORE_POOL_PLACED(net_tx_frames, NET_TX_FRAMES_BYTES, NET_TX_FRAMES_AT, PROTOCORE_DRAM2_TOP);
PROTOCORE_POOL_PLACED(net_hop_frames, NET_HOP_FRAMES_BYTES, NET_HOP_FRAMES_AT, PROTOCORE_DRAM2_TOP);
#else
PROTOCORE_POOL_STORAGE(net_unit_cells, NET_UNIT_BYTES);
PROTOCORE_POOL_STORAGE(net_ctx_cells, NET_CTX_CELLS_BYTES);
PROTOCORE_POOL_STORAGE(net_send_cells, NET_SEND_CELLS_BYTES);
PROTOCORE_POOL_STORAGE(net_hop_frames, NET_HOP_FRAMES_BYTES);
ParsMemoriaeInternae(net_rx_frames, NET_RX_FRAMES_BYTES);
ParsMemoriaeInternae(net_tx_frames, NET_TX_FRAMES_BYTES);
#endif
LocusCarcerum(net_unit_site, MMGR_MINIMUM_SECURITY(net_unit_cells));
LocusCarcerum(net_ctx_site, MMGR_MINIMUM_SECURITY(net_ctx_cells));
LocusCarcerum(net_send_site, MMGR_MINIMUM_SECURITY(net_send_cells));

static_assert(MMGR_CARCER_ALIGN >= IDEMIP_ALIGN,
              "a cell of MMgr starts on MMGR_CARCER_ALIGN, and a unit needs IDEMIP_ALIGN");

// The context. The start sets the pointer once, and only the stack task reads through it after that.
static struct IdemipNetStorage *s_net;

#if PROTOCORE_HAS_DRAM2
// True after the first start zeroes the pools in the second segment of DRAM. A start that fails comes back with
// cells out of those pools. Thus the zero runs once.
static embed_bool s_net_placed_zeroed;
#endif

// The call ring (embed_ticket_ring.h). Each task that is not the stack task takes a ticket from the grantor. It
// then grants and pushes the entry of that ticket, each in a pass of the turnstiles. The stack task pops each entry in
// ticket order, in a pass of its own, and releases it after a drain. A lane and the mask of the ring each take a
// cache line. A cell of MMgr starts on MMGR_CARCER_ALIGN only; thus these are not in the context.
static EmbedTurnstiles s_net_call_turnstiles;
static EmbedTicketRing s_net_call_ring;
static EmbedTicketRingSlot s_net_call_slots[1u << PROTOCORE_NET_CALL_SHIFT];
// The grantor: the ticket of the next call that a task posts.
static embed_atomic_word s_net_call_next;

uint8_t *protocore_net_rx_frames(void)
{
    return mmgr_pars_storage_net_rx_frames;
}

uint8_t *protocore_net_tx_frames(void)
{
    return mmgr_pars_storage_net_tx_frames;
}

// ---------------------------------------------------------------------------
// The cells and the bring-up
// ---------------------------------------------------------------------------

// One zeroed cell of the units. NULL where the cellblock has no room.
static uint8_t *net_take(size_t bytes, const CellOwner *owner, embed_bool *whole)
{
    uint8_t *const cell = (uint8_t *)net_unit_site.net_unit_cells.persistent_buf_alloc(bytes, owner);
    if (cell == NULL)
    {
        *whole = EMBED_FALSE;
        return NULL;
    }
    mmgr_buf_zero(cell, bytes);
    return cell;
}

// Takes the cell of each unit that the stack task uses. False where the cellblock cannot hold one of them. Each
// other borrow stays NULL: Dispatch and Tick skip a NULL borrow, and each entry of a unit refuses one.
static embed_bool net_take_all(NetUnits *u)
{
    embed_bool whole = EMBED_TRUE;
    u->netif = net_take(IDEMIP_NETIF_BORROW, idemip_owner_netif, &whole);
    u->arp = net_take(IDEMIP_ARP_BORROW, idemip_owner_arp, &whole);
    u->vlan = net_take(IDEMIP_VLAN_BORROW, idemip_owner_vlan, &whole);
    u->ip4_reass = net_take(IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass, &whole);
    u->igmp = net_take(IDEMIP_IGMP_BORROW, idemip_owner_igmp, &whole);
    u->icmp_in = net_take(IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in, &whole);
    u->ip4_addr = net_take(IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr, &whole);
    u->udp_pcb = net_take(IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb, &whole);
    u->tcp_pcb = net_take(IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb, &whole);
    u->tcp_in = net_take(IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in, &whole);
    u->tcp_out = net_take(IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out, &whole);
    u->tcp_isn = net_take(IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn, &whole);
    u->timeouts = net_take(IDEMIP_TIMEOUTS_BORROW, idemip_owner_timeouts, &whole);
    u->tick = net_take(IDEMIP_TICK_BORROW, idemip_owner_tick, &whole);
    u->dispatch = net_take(IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch, &whole);
    u->stats = net_take(IDEMIP_STATS_BORROW, idemip_owner_stats, &whole);
    u->phy[0] = net_take(IDEMIP_PHY_BORROW, idemip_owner_phy, &whole);
    u->dma[0] = net_take(IDEMIP_DMA_BORROW, idemip_owner_dma, &whole);
    u->dhcp4[0] = net_take(IDEMIP_DHCP4_BORROW, idemip_owner_dhcp4, &whole);
    u->dhcp6[0] = net_take(IDEMIP_DHCP6_BORROW, idemip_owner_dhcp6, &whole);
    u->acd[0] = net_take(IDEMIP_ACD_BORROW, idemip_owner_acd, &whole);
    u->ip4_route = net_take(IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route, &whole);
    u->pmtu4 = net_take(IDEMIP_PMTU4_BORROW, idemip_owner_pmtu4, &whole);
    u->pmtu6[0] = net_take(IDEMIP_PMTU6_BORROW, idemip_owner_pmtu6, &whole);
    u->ethip6 = net_take(IDEMIP_ETHIP6_BORROW, idemip_owner_ethip6, &whole);
    u->ip6_addr = net_take(IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr, &whole);
    u->ip6_select = net_take(IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select, &whole);
    u->ip6_reass = net_take(IDEMIP_IP6_REASS_BORROW, idemip_owner_ip6_reass, &whole);
    u->icmp6_in = net_take(IDEMIP_ICMP6_IN_BORROW, idemip_owner_icmp6_in, &whole);
    u->mld6 = net_take(IDEMIP_MLD6_BORROW, idemip_owner_mld6, &whole);
    u->nd6[0] = net_take(IDEMIP_ND6_BORROW, idemip_owner_nd6, &whole);
    u->dad[0] = net_take(IDEMIP_DAD_BORROW, idemip_owner_dad, &whole);
    u->slaac[0] = net_take(IDEMIP_SLAAC_BORROW, idemip_owner_slaac, &whole);
    u->loopif = net_take(IDEMIP_LOOPIF_BORROW, idemip_owner_loopif, &whole);
    u->ip4_ident = net_take(IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident, &whole);
#if !PROTOCORE_NET_IID_EUI64
    // The generator holds the two RFC 7217 sec 5 keys, as the ISN unit holds its RFC 6528 key, and clear zeroes them
    u->iid = net_take(IDEMIP_IID_BORROW, idemip_owner_iid, &whole);
#endif
    return whole;
}

// Clears each unit. Each entry of a unit refuses a borrow that its clear did not run on. The PHY unit has no
// clear entry, and the zero of its cell in net_take stands in for one.
static void net_clear_all(const NetUnits *u)
{
    Netif.clear(u->netif);
    Loopif.clear(u->loopif);
    ArpTable.clear(u->arp);
    Vlan.clear(u->vlan);
    Ethip6.clear(u->ethip6);
#if !PROTOCORE_NET_IID_EUI64
    Iid.clear(u->iid);
#endif
    Ip4Route.clear(u->ip4_route);
    Ip4Forward.clear(u->ip4_forward);
    Ip6Forward.clear(u->ip6_forward);
    Ip4Reass.clear(u->ip4_reass);
    Ip4Frag.clear(u->ip4_frag);
    Ip6Reass.clear(u->ip6_reass);
    Ip6Frag.clear(u->ip6_frag);
    Igmp.clear(u->igmp);
    Mld6.clear(u->mld6);
    IcmpIn.clear(u->icmp_in);
    Icmp6In.clear(u->icmp6_in);
    Ip4Addr.clear(u->ip4_addr);
    Ip6Addr.clear(u->ip6_addr);
    Ip6Select.clear(u->ip6_select);
    Pmtu4.clear(u->pmtu4);
    RawPcb.clear(u->raw_pcb);
    UdpPcb.clear(u->udp_pcb);
    UdpLite.clear(u->udplite);
    TcpPcb.clear(u->tcp_pcb);
    TcpIn.clear(u->tcp_in);
    TcpOut.clear(u->tcp_out);
    TcpIsn.reset(u->tcp_isn);
    Dns.clear(u->dns);
    Timeouts.clear(u->timeouts);
    Tick.clear(u->tick);
    Dispatch.clear(u->dispatch);
    Stats.clear(u->stats);
    for (uint8_t i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        Dma.clear(u->dma[i]);
        Nd6.clear(u->nd6[i]);
        Acd.clear(u->acd[i]);
        AutoIp.clear(u->autoip[i]);
        Pmtu6.clear(u->pmtu6[i]);
        Dhcp4.clear(u->dhcp4[i]);
        Dhcp6.clear(u->dhcp6[i]);
        Dad.clear(u->dad[i]);
        Slaac.clear(u->slaac[i]);
        Rdnss.clear(u->rdnss[i]);
    }
}

// Binds the units that each interface shares: the receive path and the scheduler.
static embed_bool net_bind_shared(const NetUnits *u)
{
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u->dispatch);
    di->bind_args.stats = u->stats;
    di->bind_args.netif = u->netif;
    di->bind_args.loopif = u->loopif;
    di->bind_args.vlan = u->vlan;
    di->bind_args.arp = u->arp;
    di->bind_args.ip4_addr = u->ip4_addr;
    di->bind_args.ip4_reass = u->ip4_reass;
    di->bind_args.icmp_in = u->icmp_in;
    di->bind_args.igmp = u->igmp;
    di->bind_args.ip6_addr = u->ip6_addr;
    di->bind_args.ip6_reass = u->ip6_reass;
    di->bind_args.icmp6_in = u->icmp6_in;
    di->bind_args.mld6 = u->mld6;
    di->bind_args.raw_pcb = u->raw_pcb;
    di->bind_args.udp_pcb = u->udp_pcb;
    di->bind_args.udplite = u->udplite;
    di->bind_args.tcp_pcb = u->tcp_pcb;
    di->bind_args.tcp_in = u->tcp_in;
    di->bind_args.tcp_isn = u->tcp_isn;
    Dispatch.bind(u->dispatch);
    if (di->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    TickIo *const ti = IDEMIP_TICK_IO(u->tick);
    ti->bind_args.dispatch = u->dispatch;
    ti->bind_args.timeouts = u->timeouts;
    ti->bind_args.stats = u->stats;
    ti->bind_args.arp = u->arp;
    ti->bind_args.ip4_reass = u->ip4_reass;
    ti->bind_args.igmp = u->igmp;
    ti->bind_args.ip6_reass = u->ip6_reass;
    ti->bind_args.mld6 = u->mld6;
    ti->bind_args.netif = u->netif;
    Tick.bind(u->tick);
    return ti->status == IDEMIP_OK;
}

// Binds interface 0 to the link driver of the platform and to its frame storage.
static embed_bool net_bind_link(const NetUnits *u, const IdemIpPhyDriver *driver)
{
    PhyIo *const pi = IDEMIP_PHY_IO(u->phy[0]);
    pi->bind_args.drv = driver;
    pi->bind_args.addr = 0u;
    Phy.bind(u->phy[0]);
    DmaIo *const mi = IDEMIP_DMA_IO(u->dma[0]);
    mi->bind_args.drv = driver;
    mi->bind_args.rx_base = mmgr_pars_storage_net_rx_frames;
    mi->bind_args.tx_base = mmgr_pars_storage_net_tx_frames;
    Dma.bind(u->dma[0]);
    NetifIo *const ni = IDEMIP_NETIF_IO(u->netif);
    ni->bind_args.index = 0u;
    ni->bind_args.phy = u->phy[0];
    ni->bind_args.hwaddr = driver->mac();
    ni->bind_args.mtu = IDEMIP_ETH_MAX_PAYLOAD;
    Netif.bind(u->netif);
    if (pi->status != IDEMIP_OK || mi->status != IDEMIP_OK || ni->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    // An untagged interface accepts each frame. Its VLAN ID is thus the default VLAN of IEEE 802.1Q.
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u->dispatch);
    di->if_args = (DispatchIfArgs){.dma = u->dma[0], .vid = 1u, .index = 0u};
    Dispatch.if_bind(u->dispatch);
    // The drain of this file gives each frame to Dispatch itself. Thus the row of the scheduler has no reply buffer.
    TickIo *const ti = IDEMIP_TICK_IO(u->tick);
    ti->if_args.dma = u->dma[0];
    ti->if_args.nd6 = u->nd6[0];
    ti->if_args.out = NULL;
    ti->if_args.out_cap = 0u;
    ti->if_args.index = 0u;
    Tick.if_bind(u->tick);
    return di->status == IDEMIP_OK && ti->status == IDEMIP_OK;
}

// RFC 1122 sec 3.2.1.3 case (g): this binds the loopback interface. The send in net_ip4_send puts each datagram to
// 127/8 in a region of the loopif. The drain in net_loop_drain gives each region to Dispatch as a frame of this
// interface. No wire reaches it, and so Dispatch accepts 127/8 on it and drops 127/8 on interface 0.
//
// The interface table keeps the loopif borrow as the mark of a bound link, and does not call it. The interface has no
// DMA ring, and so Dispatch pins none of its frames.
static embed_bool net_bind_loopback(const NetUnits *u)
{
    LoopifIo *const li = IDEMIP_LOOPIF_IO(u->loopif);
    li->bind_args.addr4 = NET_LOOP_ADDR4;
#if IDEMIP_ENABLE_IPV6
    li->bind_args.addr6 = s_net_loop6;
#endif
    li->bind_args.mtu = IDEMIP_ETH_MAX_PAYLOAD;
    li->bind_args.index = NET_LOOP_IF;
    Loopif.bind(u->loopif);
    NetifIo *const ni = IDEMIP_NETIF_IO(u->netif);
    ni->bind_args.index = NET_LOOP_IF;
    ni->bind_args.phy = u->loopif;
    ni->bind_args.hwaddr = s_net_loop_mac;
    ni->bind_args.mtu = IDEMIP_ETH_MAX_PAYLOAD;
    Netif.bind(u->netif);
    if (li->status != IDEMIP_OK || ni->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    ni->if_args.index = NET_LOOP_IF;
    ni->if_args.set = (uint16_t)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_LOOPBACK);
    ni->if_args.clear = 0u;
    Netif.set_flags(u->netif);
    if (ni->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u->dispatch);
    di->if_args = (DispatchIfArgs){.vid = 1u, .index = NET_LOOP_IF};
    Dispatch.if_bind(u->dispatch);
    return di->status == IDEMIP_OK;
}

// ---------------------------------------------------------------------------
// The transmit path
// ---------------------------------------------------------------------------

// Holds the transmit buffer of interface 0. False where the ring has no free buffer.
static embed_bool net_tx_hold(struct IdemipNetStorage *n)
{
    if (n->transmit != NULL)
    {
        return EMBED_TRUE;
    }
    const DmaIo *const mi = IDEMIP_DMA_IO(n->u.dma[0]);
    Dma.tx_take(n->u.dma[0]);
    if (mi->status != IDEMIP_OK)
    {
        Dma.tx_reap(n->u.dma[0]);
        Dma.tx_take(n->u.dma[0]);
        if (mi->status != IDEMIP_OK)
        {
            return EMBED_FALSE;
        }
    }
    n->transmit = mi->buf;
    n->transmit_index = mi->index;
    return EMBED_TRUE;
}

// Sends the buffer that interface 0 holds, with len octets of frame in it.
static embed_bool net_tx_post(struct IdemipNetStorage *n, size_t len)
{
    DmaIo *const mi = IDEMIP_DMA_IO(n->u.dma[0]);
    mi->desc_args.index = n->transmit_index;
    // Explicit cast narrows the length, which IDEMIP_DMA_FRAME_MAX holds below 65536
    mi->desc_args.len = (uint16_t)len;
    Dma.tx_post(n->u.dma[0]);
    if (mi->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    n->transmit = NULL;
    return EMBED_TRUE;
}

static void net_arp_request(struct IdemipNetStorage *n, uint32_t target);

// The octets of the frame that record @p slot of hop_wait holds, its Ethernet header first.
static uint8_t *net_hop_frame(const struct IdemipNetStorage *n, const NetHopWait *slot)
{
    // Explicit cast: the difference is the index of the record, which is 0 or above
    return mmgr_pars_storage_net_hop_frames + ((size_t)(slot - n->hop_wait) * IDEMIP_DMA_BUF_STRIDE);
}

// Keeps the frame of @p len octets in the kept buffer back until ARP resolves @p hop. RFC 1122 sec 2.3.2.2: the
// latest frame to one unresolved address takes the place of an older one. The record copies the frame, and the kept
// buffer stays the one open claim of the driver. NULL where each record holds a frame for another hop: the frame
// then drops, as a full ARP queue drops one. A new record has its REQUEST due at once. A record that waits already
// keeps the time of its last REQUEST, for the limit of RFC 1122 sec 2.3.2.1.
static NetHopWait *net_arp_park(struct IdemipNetStorage *n, uint32_t hop, size_t len)
{
    NetHopWait *slot = NULL;
    uint16_t i = 0u;
    while (i < NET_HOP_WAITS && slot == NULL)
    {
        if (n->hop_wait[i].waiting && !n->hop_wait[i].v6 && n->hop_wait[i].hop == hop)
        {
            slot = &n->hop_wait[i];
        }
        i++;
    }
    i = 0u;
    while (i < NET_HOP_WAITS && slot == NULL)
    {
        if (!n->hop_wait[i].waiting)
        {
            slot = &n->hop_wait[i];
        }
        i++;
    }
    if (slot == NULL || len > IDEMIP_DMA_FRAME_MAX)
    {
        return NULL;
    }
    if (!slot->waiting)
    {
        slot->asked = n->now_ms - IDEMIP_ARP_TMR_INTERVAL_MS;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = net_hop_frame(n, slot), .src = n->transmit, .bytes = len);
    slot->waiting = EMBED_TRUE;
    slot->v6 = EMBED_FALSE;
    // Explicit cast narrows the length, which the test above holds at IDEMIP_DMA_FRAME_MAX
    slot->len = (uint16_t)len;
    slot->hop = hop;
    slot->deadline = n->now_ms + (IDEMIP_ARP_MAXPENDING_S * 1000u);
    return slot;
}

// Gives the route table advice about the IPv4 gateway @p gateway of interface 0 (RFC 1122 sec 3.3.1.4). The table
// ignores an address that is no gateway of a row.
static void net_gateway_advise(struct IdemipNetStorage *n, uint32_t gateway, IdemIpIp4Advice advice)
{
    Ip4RouteIo *const ri = IDEMIP_IP4_ROUTE_IO(n->u.ip4_route);
    ri->now_ms = n->now_ms;
    ri->advise_args = (Ip4RouteAdviseArgs){.gw = gateway, .netif = 0u, .advice = advice};
    Ip4Route.advise(n->u.ip4_route);
}

// Looks up the route to @p dst, and gives the operand block of the table with the result. The table can ask for a probe
// of a gateway. The next pass sends it.
static Ip4RouteIo *net_ip4_route_to(struct IdemipNetStorage *n, uint32_t dst)
{
    Ip4RouteIo *const ri = IDEMIP_IP4_ROUTE_IO(n->u.ip4_route);
    ri->now_ms = n->now_ms;
    ri->lookup_args = (Ip4RouteLookupArgs){.dst = dst};
    Ip4Route.lookup(n->u.ip4_route);
    if (ri->status == IDEMIP_OK && ri->probe != 0u)
    {
        n->gateway_probe4 = ri->probe;
    }
    return ri;
}

// Sends each frame whose hop ARP resolved, and drops each one past its deadline. No row only means that the REPLY
// did not come yet, since the REPLY adds the row. The frame goes back into the kept buffer to go out.
static void net_arp_flush(struct IdemipNetStorage *n)
{
    ArpTableIo *const ar = IDEMIP_ARP_IO(n->u.arp);
    for (uint16_t i = 0u; i < NET_HOP_WAITS; i++)
    {
        NetHopWait *const slot = &n->hop_wait[i];
        if (!slot->waiting || slot->v6)
        {
            continue;
        }
        ar->now_ms = n->now_ms;
        ar->find_args.spa = slot->hop;
        ar->find_args.pro = IDEMIP_ETHERTYPE_IPV4;
        ArpTable.find(n->u.arp);
        if (ar->status == IDEMIP_OK && net_tx_hold(n))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->transmit, .src = net_hop_frame(n, slot), .bytes = slot->len);
            // The destination address is the first field of the Ethernet header (RFC 894).
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->transmit, .src = ar->mac, .bytes = IDEMIP_MAC_LEN);
            const embed_bool posted = net_tx_post(n, slot->len);
            if (posted)
            {
                slot->waiting = EMBED_FALSE;
            }
        }
        else if ((int32_t)(n->now_ms - slot->deadline) >= 0)
        {
            slot->waiting = EMBED_FALSE;
            if (ar->status != IDEMIP_OK)
            {
                net_gateway_advise(n, slot->hop, IDEMIP_IP4_ADVICE_BAD); // no host answered for the hop
            }
        }
        else if (ar->status == IDEMIP_ERR && (n->now_ms - slot->asked) >= IDEMIP_ARP_TMR_INTERVAL_MS)
        {
            // No REPLY came in a second. The REQUEST goes again, one each second while the entry is pending.
            slot->asked = n->now_ms;
            net_arp_request(n, slot->hop);
        }
    }
}

// The record of interface 0: its hardware address, its address, mask and gateway. NULL where it has no record.
static const NetifIo *net_netif(const struct IdemipNetStorage *n)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->if_args.index = 0u;
    Netif.get(n->u.netif);
    return ni->status == IDEMIP_OK ? ni : NULL;
}

// The address octets of an IPv4 address in host order, in network order.
static void net_ip4_octets(uint32_t address, uint8_t *out)
{
    // Explicit casts take one octet each out of the word
    out[0] = (uint8_t)(address >> 24);
    out[1] = (uint8_t)(address >> 16);
    out[2] = (uint8_t)(address >> 8);
    out[3] = (uint8_t)address;
}

// The IPv4 address in network order at @p octets, as a word in host order.
static uint32_t net_ip4_word(const uint8_t *octets)
{
    return ((uint32_t)octets[0] << 24) | ((uint32_t)octets[1] << 16) | ((uint32_t)octets[2] << 8) | octets[3];
}

// The IPv4 address, mask and gateway of interface 0, and the rows of the route table that follow from them. RFC 1191
// sec 6.2 keeps the path MTU of a destination on a per-host row of that table. Set_pmtu derives each such row from
// the row that routes the destination. Thus the table holds the connected network and the default gateway. A new
// address clears the table, and so each estimate of the last network goes. False where Netif refuses the address.
static embed_bool net_addr4_put(struct IdemipNetStorage *n, uint32_t address, uint32_t netmask, uint32_t gateway)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = address;
    ni->addr4_args.mask = netmask;
    ni->addr4_args.gw = gateway;
    Netif.set_addr4(n->u.netif);
    if (ni->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    Ip4Route.clear(n->u.ip4_route);
    if (address == 0u)
    {
        return EMBED_TRUE;
    }
    Ip4RouteIo *const ri = IDEMIP_IP4_ROUTE_IO(n->u.ip4_route);
    ri->now_ms = n->now_ms;
    ri->add_args = (Ip4RouteAddArgs){.dst = address & netmask, .mask = netmask, .flags = IDEMIP_IP4_ROUTE_F_STATIC};
    Ip4Route.add(n->u.ip4_route);
    if (gateway != 0u)
    {
        // RFC 1122 sec 3.2.2.2: a Redirect can name a better gateway for a destination.
        ri->add_args =
            (Ip4RouteAddArgs){.gw = gateway, .flags = IDEMIP_IP4_ROUTE_F_GATEWAY | IDEMIP_IP4_ROUTE_F_REDIRECT_OK};
        Ip4Route.add(n->u.ip4_route);
    }
    return EMBED_TRUE;
}

// RFC 826: one REQUEST for the address @p target from the address @p sender, broadcast on interface 0. RFC 5227 sec
// 1.1: with a sender of 0, the REQUEST is an ARP Probe. With a sender equal to the target, it is an ARP Announcement.
static void net_arp_send(struct IdemipNetStorage *n, uint32_t sender, uint32_t target)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || !net_tx_hold(n))
    {
        return;
    }
    static const uint8_t broadcast[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    uint8_t *const frame = n->transmit;
    idemip_arp_build_request(frame + IDEMIP_ETH_HDR_LEN, ni->hwaddr, sender, target);
    idemip_eth_build(frame, broadcast, ni->hwaddr, IDEMIP_ETHERTYPE_ARP);
    (void)net_tx_post(n, IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, IDEMIP_ARP_LEN));
}

// RFC 826: one REQUEST for the address @p target, from the address of interface 0.
static void net_arp_request(struct IdemipNetStorage *n, uint32_t target)
{
    const NetifIo *const ni = net_netif(n);
    if (ni != NULL)
    {
        net_arp_send(n, ni->addr, target);
    }
}

// The Ethernet address of the next hop toward @p dst, into @p mac. RFC 1122 sec 3.3.1.1: an address on the
// connected network goes direct, and each other one goes to the gateway. A broadcast and a multicast group map
// with no ARP.
//
// False where ARP has no address for the hop yet. The hop goes into @p hop_out, and 0 where no route names one. The
// flag @p ask_out is EMBED_TRUE where ARP has no row. The caller then sends the REQUEST, once the
// buffer that it holds is free of the frame.
//
// RFC 1122 sec 3.3.6: the directed broadcast of the network of the interface goes to the link broadcast. A directed
// broadcast for another network goes to the gateway. A mask with no host field has no broadcast address.
static embed_bool net_next_hop(struct IdemipNetStorage *n, const NetifIo *ni, uint32_t dst, uint8_t *mac,
                               uint32_t *hop_out, embed_bool *ask_out)
{
    *hop_out = 0u;
    *ask_out = EMBED_FALSE;
    const uint32_t host_field = ~ni->mask;
    const embed_bool directed =
        (embed_bool)(ni->mask != 0u && host_field != 0u && (dst & ni->mask) == (ni->addr & ni->mask) &&
                     (dst & host_field) == host_field);
    if (dst == 0xFFFFFFFFu || directed)
    {
        static const uint8_t broadcast[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = broadcast, .bytes = IDEMIP_MAC_LEN);
        return EMBED_TRUE;
    }
    if ((dst >> 28) == 0xEu)
    {
        idemip_ip4_addr_mcast_mac(mac, dst);
        return EMBED_TRUE;
    }
    NetifIo *const route = IDEMIP_NETIF_IO(n->u.netif);
    route->route_args.dst = dst;
    route->route_args.index = 0u;
    Netif.local4(n->u.netif);
    uint32_t hop = (route->status == IDEMIP_OK && route->local) ? dst : ni->gw;
    // RFC 1122 sec 3.3.1.2: a destination off the connected network goes to the next hop of the route table. That
    // table holds the RFC 3442 routes of the lease, and the default gateway where no other row matches.
    if (hop != dst)
    {
        const Ip4RouteIo *const ri = net_ip4_route_to(n, dst);
        if (ri->status == IDEMIP_OK && ri->next_hop != 0u)
        {
            hop = ri->next_hop;
        }
    }
    if (hop == 0u)
    {
        return EMBED_FALSE;
    }
    *hop_out = hop;
    ArpTableIo *const ar = IDEMIP_ARP_IO(n->u.arp);
    ar->now_ms = n->now_ms;
    ar->find_args.spa = hop;
    ar->find_args.pro = IDEMIP_ETHERTYPE_IPV4;
    ArpTable.find(n->u.arp);
    if (ar->status == IDEMIP_OK)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = ar->mac, .bytes = IDEMIP_MAC_LEN);
        return EMBED_TRUE;
    }
    *ask_out = (embed_bool)(ar->status == IDEMIP_ERR);
    return EMBED_FALSE;
}

static_assert(IDEMIP_ENABLE_IP4_IDENT, "the port takes each IPv4 Identification from Ip4Ident of idemIP");
static_assert(IDEMIP_ENABLE_IP4_IDENT_PERMUTE, "the port gives Ip4Ident of idemIP a key");
static_assert(IDEMIP_ENABLE_TCP_ICMP, "the port takes the TCB of each ICMP error from Dispatch of idemIP");
static_assert(IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE, "the port lets a SYN open a connection from TIME-WAIT");
static_assert(IDEMIP_ENABLE_ND6_SOURCE_ROUTER,
              "the port takes the lifetimes of each prefix from Nd6Io::view of idemIP");

// RFC 1191 sec 6.2: the estimate of the path to @p dst on its per-host row. With no estimate, the MTU of the first hop.
static size_t net_ip4_path_mtu(struct IdemipNetStorage *n, uint32_t dst)
{
    const Ip4RouteIo *const ri = net_ip4_route_to(n, dst);
    return (ri->status == IDEMIP_OK && ri->pmtu != 0u) ? (size_t)ri->pmtu : (size_t)IDEMIP_ETH_MAX_PAYLOAD;
}

// The Identification and the flags of one IPv4 datagram of @p proto to @p dst (RFC 791 sec 3.1). TCP runs Path MTU
// Discovery. Thus its segments go with DF set (RFC 1191 sec 3), and RFC 6864 sec 4.1 lets them carry any
// Identification. Each other datagram goes without DF, so that a gateway can fragment it. It takes its Identification
// from Ip4Ident, and so no value comes again within one MDL (RFC 6864 sec 4.3).
//
// RFC 6864 sec 5.2: the source holds back its output while each value is in use. A datagram that fits the path then
// goes with DF set, as an atomic datagram that takes no value. A datagram that does not fit stays here. False for that
// datagram, and the caller can send it again later.
static embed_bool net_ip4_fragment_fields(struct IdemipNetStorage *n, uint8_t proto, uint32_t dst,
                                          IdemIpIp4Fields *fields)
{
    if (proto == IDEMIP_IP4_PROTO_TCP)
    {
        fields->flags_frag = IDEMIP_IP4_FLAG_DF;
        return EMBED_TRUE;
    }
    Ip4IdentIo *const ii = IDEMIP_IP4_IDENT_IO(n->u.ip4_ident);
    ii->now_ms = n->now_ms;
    Ip4Ident.take(n->u.ip4_ident);
    if (ii->status == IDEMIP_OK)
    {
        fields->id = ii->id;
        return EMBED_TRUE;
    }
    if ((size_t)fields->total_len > net_ip4_path_mtu(n, dst))
    {
        return EMBED_FALSE;
    }
    fields->flags_frag = IDEMIP_IP4_FLAG_DF;
    return EMBED_TRUE;
}

// Puts the frame of @p len octets in the kept transmit buffer into a region of the loopback interface. The loopif keeps
// a copy. Thus the buffer is free for the next frame. False where each region is full, as for a full ring.
static embed_bool net_loop_post(struct IdemipNetStorage *n, size_t len)
{
    LoopifIo *const li = IDEMIP_LOOPIF_IO(n->u.loopif);
    li->output_args.frame = n->transmit;
    li->output_args.len = len;
    Loopif.output(n->u.loopif);
    return (embed_bool)(li->status == IDEMIP_OK);
}

// Puts the IPv4 header and the Ethernet header in front of the @p upper_len octets at NET_IP4_OFF of the kept
// transmit buffer, and sends the frame. False where the next hop has no address yet, or the ring takes no frame. RFC
// 1122 sec 3.2.1.3 case (g): a datagram to 127/8 does not leave the host. It goes to the loopback interface, which has
// no next hop.
static embed_bool net_ip4_send(struct IdemipNetStorage *n, uint32_t src, uint32_t dst, uint8_t proto, uint8_t tos,
                               uint8_t ttl, size_t upper_len)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || n->transmit == NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool loopback = (embed_bool)(idemip_ip4_addr_type(dst) == IDEMIP_IP4_TYPE_LOOPBACK);
    uint8_t mac[IDEMIP_MAC_LEN] = {0};
    uint32_t hop = 0u;
    embed_bool ask = EMBED_FALSE;
    embed_bool resolved = loopback;
    if (!loopback)
    {
        resolved = net_next_hop(n, ni, dst, mac, &hop, &ask);
    }
    if (!resolved && hop == 0u)
    {
        return EMBED_FALSE;
    }
    uint8_t *const frame = n->transmit;
    IdemIpIp4Fields fields = {0};
    fields.tos = tos;
    // Explicit cast narrows the length, which IDEMIP_ETH_MAX_PAYLOAD holds below 65536
    fields.total_len = (uint16_t)(IDEMIP_IPV4_HDR_LEN + upper_len);
    if (!net_ip4_fragment_fields(n, proto, dst, &fields))
    {
        return EMBED_FALSE;
    }
    fields.ttl = ttl;
    fields.proto = proto;
    fields.src = src;
    fields.dst = dst;
    idemip_ip4_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    if (loopback)
    {
        idemip_eth_build(frame, s_net_loop_mac, s_net_loop_mac, IDEMIP_ETHERTYPE_IPV4);
        return net_loop_post(n, IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, IDEMIP_IPV4_HDR_LEN + upper_len));
    }
    idemip_eth_build(frame, mac, ni->hwaddr, IDEMIP_ETHERTYPE_IPV4);
    const size_t frame_len = IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, IDEMIP_IPV4_HDR_LEN + upper_len);
    if (!resolved)
    {
        // The frame waits for the reply, and the send is OK. The REQUEST goes out
        // after the park, in a buffer of its own, since the park moves the frame out of the transmit buffer. RFC 1122
        // sec 2.3.2.1: one REQUEST each second at most for the hop, and net_arp_flush sends the next ones.
        NetHopWait *const wait = net_arp_park(n, hop, frame_len);
        if (wait == NULL)
        {
            return EMBED_FALSE;
        }
        if (ask && (n->now_ms - wait->asked) >= IDEMIP_ARP_TMR_INTERVAL_MS)
        {
            wait->asked = n->now_ms;
            net_arp_request(n, hop);
        }
        return EMBED_TRUE;
    }
    return net_tx_post(n, frame_len);
}

/** @brief RFC 3376 sec 4: the offset of an IGMP message in a frame, behind an IPv4 header with the Router Alert. */
#define NET_IGMP_OFF (IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + IDEMIP_IGMP_RA_LEN)

/** @brief RFC 3376 sec 4.2.16: the octets of an IGMPv3 Report, which the MTU of the link less that header bounds. */
#define NET_IGMP_V3_CAP (IDEMIP_ETH_MAX_PAYLOAD - IDEMIP_IPV4_HDR_LEN - IDEMIP_IGMP_RA_LEN)

// RFC 3376 sec 4: sends the IGMP message of @p len octets at NET_IGMP_OFF of the kept transmit buffer to the group
// @p dst. The IPv4 header has a TTL of 1, the Type of Service 0xc0, and the Router Alert option of RFC 2113. The
// source is the address of interface 0. Before it has one, the source is 0.0.0.0, as RFC 3376 sec 4.2.13 permits.
static void net_igmp_post(struct IdemipNetStorage *n, uint32_t dst, size_t len)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL)
    {
        return;
    }
    uint8_t *const frame = n->transmit;
    uint8_t *const ip = frame + IDEMIP_ETH_HDR_LEN;
    const size_t ip_len = IDEMIP_IPV4_HDR_LEN + IDEMIP_IGMP_RA_LEN + len;
    IdemIpIp4Fields fields = {0};
    fields.tos = IDEMIP_IGMP_TOS;
    // Explicit cast narrows the length, which NET_IGMP_V3_CAP holds below 65536
    fields.total_len = (uint16_t)ip_len;
    // RFC 3376 sec 8.1: the Robustness Variable sends each Report more than once. Thus the port drops a Report that
    // Ip4Ident holds back.
    if (!net_ip4_fragment_fields(n, IDEMIP_IGMP_IP_PROTO, dst, &fields))
    {
        return;
    }
    fields.ttl = IDEMIP_IGMP_TTL;
    fields.proto = IDEMIP_IGMP_IP_PROTO;
    fields.src = ni->addr;
    fields.dst = dst;
    idemip_ip4_build(ip, &fields);
    // RFC 791 sec 3.1: the IHL counts 32-bit words, and the option is one word. The checksum then covers the option.
    idemip_ip4_set_ver_ihl(ip, (uint8_t)(IDEMIP_IP4_IHL_MIN + 1u));
    uint8_t *const option = ip + IDEMIP_IPV4_HDR_LEN;
    option[0] = IDEMIP_IGMP_RA_TYPE;
    option[1] = IDEMIP_IGMP_RA_LEN;
    idemip_wr16(option + 2u, IDEMIP_IGMP_RA_VALUE);
    idemip_ip4_recksum(ip);
    uint8_t mac[IDEMIP_MAC_LEN];
    idemip_ip4_addr_mcast_mac(mac, dst);
    idemip_eth_build(frame, mac, ni->hwaddr, IDEMIP_ETHERTYPE_IPV4);
    (void)net_tx_post(n, IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, ip_len));
}

// RFC 2236 sec 2 and sec 9: the 8 octets of a message of @p type for the group @p group, to @p dst. A Version 1 or 2
// Report goes to the group, and a Leave Group goes to ALL-ROUTERS.
static void net_igmp_short(struct IdemipNetStorage *n, uint8_t type, uint32_t group, uint32_t dst)
{
    if (!net_tx_hold(n))
    {
        return;
    }
    uint8_t *const msg = n->transmit + NET_IGMP_OFF;
    msg[IDEMIP_IGMP_OFF_TYPE] = type;
    msg[IDEMIP_IGMP_OFF_MAX_RESP] = 0u;
    idemip_wr16(msg + IDEMIP_IGMP_OFF_CKSUM, 0u);
    idemip_wr32(msg + IDEMIP_IGMP_OFF_GROUP, group);
    idemip_wr16(msg + IDEMIP_IGMP_OFF_CKSUM, idemip_cksum(msg, IDEMIP_IGMP_MSG_LEN));
    net_igmp_post(n, dst, IDEMIP_IGMP_MSG_LEN);
}

// RFC 3376 sec 4.2: the Version 3 Membership Reports that the IGMP unit owes, to 224.0.0.22. Where one Report cannot
// hold the response to a General Query, the unit sets 'more', and the next Report holds the remainder.
static void net_igmp_v3(struct IdemipNetStorage *n)
{
    IgmpIo *const gi = IDEMIP_IGMP_IO(n->u.igmp);
    do
    {
        if (!net_tx_hold(n))
        {
            return;
        }
        gi->write_args = (IgmpWriteArgs){.out = n->transmit + NET_IGMP_OFF, .cap = NET_IGMP_V3_CAP};
        Igmp.write(n->u.igmp);
        if (gi->status != IDEMIP_OK)
        {
            return;
        }
        net_igmp_post(n, gi->dest, gi->out_len);
    } while (gi->more);
}

// The messages that the last call into the IGMP unit owes. In the IGMPv1 and IGMPv2 modes of RFC 3376 sec 7.2.1 that
// is a Report or a Leave Group. In IGMPv3 mode it is the Version 3 Reports, which the unit builds.
static void net_igmp_owed(struct IdemipNetStorage *n)
{
    const IgmpIo *const gi = IDEMIP_IGMP_IO(n->u.igmp);
    if (gi->status != IDEMIP_OK)
    {
        return;
    }
    const uint32_t group = gi->group;
    const embed_bool report = gi->send_report;
    const embed_bool leave = gi->send_leave;
    const embed_bool v3 = gi->send_v3;
    const uint8_t report_type = gi->report_v1 ? IDEMIP_IGMP_TYPE_REPORT_V1 : IDEMIP_IGMP_TYPE_REPORT_V2;
    if (report)
    {
        net_igmp_short(n, report_type, group, group);
    }
    if (leave)
    {
        net_igmp_short(n, IDEMIP_IGMP_TYPE_LEAVE, group, IDEMIP_IGMP_ALL_ROUTERS);
    }
    if (v3)
    {
        net_igmp_v3(n);
    }
}

// ---------------------------------------------------------------------------
// The replies that Dispatch builds: ARP and ICMP
// ---------------------------------------------------------------------------

static embed_bool net6_post(struct IdemipNetStorage *n, const uint8_t *src, const uint8_t *dst, uint8_t nh,
                            uint8_t hop_limit, uint8_t tclass, size_t payload_len, const uint8_t *mac);

// Sends the ARP or ICMP reply that the last Dispatch.input built at the start of the kept buffer. An ICMP reply
// is a message there, and it moves behind the room of its two headers.
static void net_answer(struct IdemipNetStorage *n, const uint8_t *request)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if ((di->act & IDEMIP_DISPATCH_ACT_SEND) == 0u || n->transmit == NULL)
    {
        return;
    }
    if (di->pcb_kind == IDEMIP_DISPATCH_PCB_ARP)
    {
        (void)net_tx_post(n, di->out_len);
        return;
    }
    if (di->pcb_kind == IDEMIP_DISPATCH_PCB_ICMP && di->ip_version == 6u)
    {
        // RFC 4443 sec 4.2: the reply is a message at the start of the kept buffer. It moves behind the room of the
        // IPv6 header, and goes to the link source of the request.
        const Icmp6InIo *const ic6 = IDEMIP_ICMP6_IN_IO(n->u.icmp6_in);
        if ((ic6->act & IDEMIP_ICMP6_IN_ACT_REPLY) == 0u)
        {
            return;
        }
        uint8_t *const frame6 = n->transmit;
        EMBED_CALL(memor.move_up, MemoriaCfg, .dst = frame6 + (IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN), .src = frame6,
                   .bytes = ic6->out_len);
        uint8_t mac[IDEMIP_MAC_LEN];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = idemip_eth_src(request), .bytes = IDEMIP_MAC_LEN);
        // RFC 4861 sec 6.3.4: CurHopLimit, 64 before a Router Advertisement gives one.
        (void)net6_post(n, ic6->src, ic6->dst, IDEMIP_IP6_NH_ICMPV6, n->hop_limit6 != 0u ? n->hop_limit6 : 64u, 0u,
                        ic6->out_len, mac);
        return;
    }
    if (di->pcb_kind != IDEMIP_DISPATCH_PCB_ICMP || di->ip_version != 4u)
    {
        return;
    }
    const IcmpInIo *const ic = IDEMIP_ICMP_IN_IO(n->u.icmp_in);
    uint8_t *const frame = n->transmit;
    EMBED_CALL(memor.move_up, MemoriaCfg, .dst = frame + NET_IP4_OFF, .src = frame, .bytes = ic->out_len);
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL)
    {
        return;
    }
    IdemIpIp4Fields fields = {0};
    // Explicit cast narrows the length, which the request frame holds below IDEMIP_DMA_FRAME_MAX
    fields.total_len = (uint16_t)(IDEMIP_IPV4_HDR_LEN + ic->out_len);
    // RFC 1122 sec 3.2.2.6: the requester sends its next Echo Request. Thus the port drops a reply that Ip4Ident holds
    // back.
    if (!net_ip4_fragment_fields(n, IDEMIP_IP4_PROTO_ICMP, ic->dst, &fields))
    {
        return;
    }
    fields.tos = ic->tos; // RFC 1812 sec 4.3.2.5: the reply has the precedence of the request
    fields.ttl = IDEMIP_IP_DEFAULT_TTL;
    fields.proto = IDEMIP_IP4_PROTO_ICMP;
    fields.src = ic->src;
    fields.dst = ic->dst;
    idemip_ip4_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    // The reply goes to the link source of the request: the next hop back to the requester.
    idemip_eth_build(frame, idemip_eth_src(request), ni->hwaddr, IDEMIP_ETHERTYPE_IPV4);
    (void)net_tx_post(n, IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, IDEMIP_IPV4_HDR_LEN + ic->out_len));
}

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

// The control block of TCB @p tcb.
static protocore_pcb *net_pcb_of(struct IdemipNetStorage *n, uint16_t tcb)
{
    return tcb < IDEMIP_TCP_PCBS ? &n->pcb[tcb] : NULL;
}

// Loads TCB @p tcb into the operand block of TcpPcb. False where the TCB is not open.
static embed_bool net_tcb_load(struct IdemipNetStorage *n, uint16_t tcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    tp->pcb_args.index = tcb;
    TcpPcb.load(n->u.tcp_pcb);
    return tp->status == IDEMIP_OK;
}

// Stores the operand block of TcpPcb back to TCB @p tcb.
static void net_tcb_store(struct IdemipNetStorage *n, uint16_t tcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    tp->pcb_args.index = tcb;
    TcpPcb.store(n->u.tcp_pcb);
}

// Copies the variables, the control state and the state of the loaded TCB into the operand block of TcpOut.
static void net_out_load(struct IdemipNetStorage *n)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    to->vars = tp->vars;
    to->ctl = tp->ctl;
    to->state = tp->state;
}

// Copies what TcpOut changed back into the operand block of TcpPcb, for a store.
static void net_out_keep(struct IdemipNetStorage *n)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    const TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    tp->vars = to->vars;
    tp->ctl = to->ctl;
}

// RFC 4861 sec 6.3.4: the MTU of the link for IPv6. A Router Advertisement can lower it below the Ethernet payload.
static uint16_t net6_link_mtu(const struct IdemipNetStorage *n)
{
    return n->link_mtu6 != 0u ? n->link_mtu6 : (uint16_t)IDEMIP_ETH_MAX_PAYLOAD;
}

// RFC 8201 sec 5.2: the MTU of the IPv6 path of TCB @p tcb. It is the MTU of the link until a Packet Too Big lowers
// it. Sec 5.3: an estimate that no message lowers for IDEMIP_PMTU6_PROBE_MS gives way to the MTU of the link.
static uint16_t net6_path_mtu(const struct IdemipNetStorage *n, uint16_t tcb)
{
    const uint16_t link = net6_link_mtu(n);
    const NetSend *const s = &n->send[tcb];
    const embed_bool held =
        (embed_bool)(s->path_mtu6 != 0u && (n->now_ms - s->path_mtu6_ms) < (uint32_t)IDEMIP_PMTU6_PROBE_MS);
    return (held && s->path_mtu6 < link) ? s->path_mtu6 : link;
}

// The MSS that the segments of the loaded TCB carry: what the peer announced, or the RFC 9293 default.
static uint16_t net_mss(struct IdemipNetStorage *n)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    const uint16_t mss = tp->ctl.mss;
    // RFC 9293 sec 3.7.1: the effective MSS takes the path MTU. That is the Ethernet payload, or the estimate that
    // RFC 1191 sec 6.4 keeps for the destination, less the IPv4 and TCP headers. Over IPv6, each TCB has its estimate.
    uint16_t own = NET_MSS;
    if (tp->info.ip_version == 6u)
    {
        // Explicit cast narrows the difference. The IPv6 minimum MTU holds the path MTU above the two headers.
        own = (uint16_t)(net6_path_mtu(n, tp->pcb_args.index) - NET_TCP6_HDRS);
    }
    else
    {
        const Ip4RouteIo *const ri = net_ip4_route_to(n, net_ip4_word(tp->info.remote_ip));
        const uint16_t headers = (uint16_t)(IDEMIP_IPV4_HDR_LEN + IDEMIP_TCP_HDR_LEN);
        if (ri->status == IDEMIP_OK && ri->pmtu > headers && (uint16_t)(ri->pmtu - headers) < own)
        {
            // Explicit cast narrows the difference, which the test above holds below NET_MSS
            own = (uint16_t)(ri->pmtu - headers);
        }
    }
    const uint16_t announced = mss != 0u ? mss : (uint16_t)NET_MSS_DEFAULT;
    return announced < own ? announced : own;
}

static embed_bool net6_send(struct IdemipNetStorage *n, const uint8_t *src, const uint8_t *dst, uint8_t nh,
                            uint8_t tclass, size_t payload_len);

// Builds one segment of the loaded TCB into the kept transmit buffer, and sends it. False where it did not go.
static embed_bool net_tcp_send(struct IdemipNetStorage *n, uint32_t seq, uint32_t ack, uint8_t flags,
                               const uint8_t *data, uint16_t len, uint8_t tos, uint8_t ttl)
{
    if (!net_tx_hold(n))
    {
        return EMBED_FALSE;
    }
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    TcpOutBuildArgs *const b = &to->build_args;
    const embed_bool v6 = (embed_bool)(tp->info.ip_version == 6u);
    const size_t off = v6 ? NET_IP6_OFF : NET_IP4_OFF;
    *b = (TcpOutBuildArgs){0};
    b->buf = n->transmit + off;
    // Explicit cast narrows the room, which IDEMIP_DMA_FRAME_MAX holds below 65536
    b->cap = (uint16_t)(IDEMIP_DMA_FRAME_MAX - off);
    b->data = data;
    b->len = len;
    b->local_ip = tp->info.local_ip;
    b->remote_ip = tp->info.remote_ip;
    b->local_port = tp->info.local_port;
    b->remote_port = tp->info.remote_port;
    b->seq = seq;
    b->ack = ack;
    b->wnd = tp->vars.rcv_wnd;
    b->flags = flags;
    b->ip_version = v6 ? 6u : 4u;
    if ((flags & IDEMIP_TCP_SYN) != 0u)
    {
        b->opts = IDEMIP_TCP_OUT_OPT_MSS;
        // Explicit cast narrows the difference. The IPv6 minimum MTU holds the MTU of the link above the two headers.
        b->mss = v6 ? (uint16_t)(net6_link_mtu(n) - NET_TCP6_HDRS) : NET_MSS;
    }
    to->vars = tp->vars;
    to->ctl = tp->ctl;
    to->state = tp->state;
    TcpOut.build(n->u.tcp_out);
    if (to->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    if (v6)
    {
        // The Hop Limit of IPv6 is CurHopLimit (RFC 4861 sec 6.3.4), and the TTL of the block names IPv4 alone.
        uint8_t local[IDEMIP_IP6_ADDR_LEN];
        uint8_t remote[IDEMIP_IP6_ADDR_LEN];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = local, .src = tp->info.local_ip, .bytes = IDEMIP_IP6_ADDR_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = remote, .src = tp->info.remote_ip, .bytes = IDEMIP_IP6_ADDR_LEN);
        return net6_send(n, local, remote, IDEMIP_IP6_NH_TCP, tos, to->res.built);
    }
    return net_ip4_send(n, net_ip4_word(tp->info.local_ip), net_ip4_word(tp->info.remote_ip), IDEMIP_IP4_PROTO_TCP, tos,
                        ttl, to->res.built);
}

// A reply to a segment that names no TCB, with the addresses of the frame. That is the reset of RFC 9293 sec 3.10.7.1,
// or the SYN,ACK of a SYN cookie (RFC 4987 sec 3.6). The SYN,ACK takes the window of a listener and the MSS option of
// each SYN,ACK of this end, and no other option.
static void net_tcp_frame_reply(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if ((di->ip_version != 4u && di->ip_version != 6u) || !net_tx_hold(n))
    {
        return;
    }
    const embed_bool v6 = (embed_bool)(di->ip_version == 6u);
    const size_t off = v6 ? NET_IP6_OFF : NET_IP4_OFF;
    const uint8_t *const ip = frame + di->ip_off;
    const uint8_t *const seg = frame + di->payload_off;
    uint8_t local[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
    uint8_t remote[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
    if (v6)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = local, .src = idemip_ip6_dst(ip), .bytes = IDEMIP_IP6_ADDR_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = remote, .src = idemip_ip6_src(ip), .bytes = IDEMIP_IP6_ADDR_LEN);
    }
    else
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = local, .src = ip + 16u, .bytes = 4u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = remote, .src = ip + 12u, .bytes = 4u);
    }
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    TcpOutBuildArgs *const b = &to->build_args;
    *b = (TcpOutBuildArgs){0};
    b->buf = n->transmit + off;
    // Explicit cast narrows the room, which IDEMIP_DMA_FRAME_MAX holds below 65536
    b->cap = (uint16_t)(IDEMIP_DMA_FRAME_MAX - off);
    b->local_ip = local;
    b->remote_ip = remote;
    b->local_port = idemip_tcp_dst_port(seg);
    b->remote_port = idemip_tcp_src_port(seg);
    b->seq = di->reply.seq;
    b->ack = di->reply.ack;
    b->flags = di->reply.flags;
    b->ip_version = v6 ? 6u : 4u;
    if ((b->flags & IDEMIP_TCP_SYN) != 0u)
    {
        b->wnd = PROTOCORE_NET_RCV_WND;
        b->opts = IDEMIP_TCP_OUT_OPT_MSS;
        // Explicit cast narrows the difference. The IPv6 minimum MTU holds the MTU of the link above the two headers.
        b->mss = v6 ? (uint16_t)(net6_link_mtu(n) - NET_TCP6_HDRS) : NET_MSS;
    }
    TcpOut.build(n->u.tcp_out);
    if (to->status != IDEMIP_OK)
    {
        return;
    }
    if (v6)
    {
        (void)net6_send(n, local, remote, IDEMIP_IP6_NH_TCP, 0u, to->res.built);
        return;
    }
    (void)net_ip4_send(n, net_ip4_word(local), net_ip4_word(remote), IDEMIP_IP4_PROTO_TCP, 0u, IDEMIP_IP_DEFAULT_TTL,
                       to->res.built);
}

// RFC 1191 sec 6.2: the per-host row of @p remote holds the estimate of its path. When no TCB to @p remote stays open,
// the row goes. Thus the table keeps a row free for the next connection. A remote of 0 names no IPv4 TCB.
static void net_pmtu4_release(struct IdemipNetStorage *n, uint32_t remote)
{
    if (remote == 0u)
    {
        return;
    }
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    for (uint16_t tcb = 0u; tcb < IDEMIP_TCP_PCBS; tcb++)
    {
        if (net_tcb_load(n, tcb) && tp->info.ip_version == 4u && net_ip4_word(tp->info.remote_ip) == remote)
        {
            return;
        }
    }
    Ip4RouteIo *const ri = IDEMIP_IP4_ROUTE_IO(n->u.ip4_route);
    ri->remove_args = (Ip4RouteRemoveArgs){.dst = remote, .mask = 0xFFFFFFFFu};
    Ip4Route.remove(n->u.ip4_route);
}

// Gives the route table advice about the IPv4 gateway of TCB @p tcb (RFC 1122 sec 3.3.1.4). A peer on the link has
// none.
static void net_tcp_gateway_advise(struct IdemipNetStorage *n, uint16_t tcb, IdemIpIp4Advice advice)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    if (!net_tcb_load(n, tcb) || tp->info.ip_version != 4u)
    {
        return;
    }
    const Ip4RouteIo *const ri = net_ip4_route_to(n, net_ip4_word(tp->info.remote_ip));
    if (ri->status == IDEMIP_OK && !ri->direct)
    {
        net_gateway_advise(n, ri->next_hop, advice);
    }
}

// Frees control block @p p. The TCB that it named goes back to TcpPcb when @p release is true.
static void net_pcb_free(struct IdemipNetStorage *n, protocore_pcb *p, embed_bool release)
{
    // The block of a connection sits at the place of its TCB, and a block that the transport let go names no TCB.
    // Thus the TCB comes from the place of the block.
    const embed_bool connection = p >= &n->pcb[0] && p < &n->pcb[IDEMIP_TCP_PCBS];
    if (release && connection)
    {
        // Explicit cast narrows the place, which IDEMIP_TCP_PCBS holds below 65536
        const uint16_t tcb = (uint16_t)(p - &n->pcb[0]);
        TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
        const embed_bool ip4 = (embed_bool)(net_tcb_load(n, tcb) && tp->info.ip_version == 4u);
        const uint32_t remote = ip4 ? net_ip4_word(tp->info.remote_ip) : 0u;
        tp->pcb_args.index = tcb;
        TcpPcb.close(n->u.tcp_pcb);
        n->send[tcb] = (NetSend){0};
        net_pmtu4_release(n, remote);
    }
    *p = (protocore_pcb){0};
}

// Fills control block @p p from the loaded TCB @p tcb.
static void net_pcb_fill(struct IdemipNetStorage *n, protocore_pcb *p, uint16_t tcb)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    p->index = tcb;
    p->kind = NET_PCB_CONN;
    p->local_port = tp->info.local_port;
    p->remote_port = tp->info.remote_port;
    p->index6 = IDEMIP_TCP_PCB_NONE;
    if (tp->info.ip_version == 6u)
    {
        p->local_ip.family = PROTOCORE_IP_V6;
        p->remote_ip.family = PROTOCORE_IP_V6;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p->local_ip.bytes, .src = tp->info.local_ip,
                   .bytes = IDEMIP_IP6_ADDR_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p->remote_ip.bytes, .src = tp->info.remote_ip,
                   .bytes = IDEMIP_IP6_ADDR_LEN);
        return;
    }
    protocore_net_ip4_set(&p->local_ip, tp->info.local_ip[0], tp->info.local_ip[1], tp->info.local_ip[2],
                          tp->info.local_ip[3]);
    protocore_net_ip4_set(&p->remote_ip, tp->info.remote_ip[0], tp->info.remote_ip[1], tp->info.remote_ip[2],
                          tp->info.remote_ip[3]);
}

// The block of the listener @p listener of idemIP. A block sits at the place of its IPv4 listener, or of its IPv6
// listener where it holds no IPv4 one. The listeners of idemIP share one table. Thus no two blocks share a place. NULL
// where no block holds the listener.
static protocore_pcb *net_listener_block(struct IdemipNetStorage *n, uint16_t listener)
{
    for (uint16_t i = 0u; i < (uint16_t)IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        protocore_pcb *const lp = &n->pcb[IDEMIP_TCP_PCBS + i];
        if (lp->kind == NET_PCB_LISTEN && (lp->index == listener || lp->index6 == listener))
        {
            return lp;
        }
    }
    return NULL;
}

// RFC 9293 sec 3.10.7.4 fifth: the segments that SND.UNA now covers leave the retransmission queue, and the
// octets of each go back to the send storage.
static uint16_t net_tcp_acked(struct IdemipNetStorage *n, uint16_t tcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    if (!net_tcb_load(n, tcb))
    {
        return 0u;
    }
    const uint32_t una = tp->vars.snd_una;
    uint16_t freed = 0u;
    uint16_t seg = tp->info.unacked;
    embed_bool covered = EMBED_TRUE;
    while (seg != IDEMIP_TCP_PCB_NONE && covered)
    {
        tp->seg_args.index = seg;
        TcpPcb.seg_load(n->u.tcp_pcb);
        const TcpPcbSegInfo info = tp->seg;
        const uint32_t end = info.seq + info.len + ((info.flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_FIN)) != 0u ? 1u : 0u);
        // A segment that does not load stays, and so does a segment that SND.UNA does not cover. The difference has a
        // sign because the sequence space wraps.
        covered = (embed_bool)(tp->status == IDEMIP_OK && (int32_t)(una - end) >= 0);
        if (covered)
        {
            tp->seg_args.index = seg;
            tp->seg_args.pcb = tcb;
            TcpPcb.seg_free(n->u.tcp_pcb);
            // Explicit cast narrows the length, which PROTOCORE_NET_SND_BYTES holds below 65536
            freed = (uint16_t)(freed + info.len);
            seg = info.next;
        }
    }
    NetSend *const s = &n->send[tcb];
    // Explicit cast narrows the sum, which the static_assert on PROTOCORE_NET_SND_BYTES holds below 65536
    s->acked = (uint16_t)(s->acked + freed);
    if (s->acked >= s->used)
    {
        s->acked = 0u;
        s->used = 0u;
    }
    // The transport waits on snd_queuelen for the queue to drain. Thus it reads 0 only when no segment waits.
    protocore_pcb *const p = net_pcb_of(n, tcb);
    if (p != NULL && net_tcb_load(n, tcb))
    {
        p->snd_queuelen = (tp->info.unacked != IDEMIP_TCP_PCB_NONE || tp->info.unsent != IDEMIP_TCP_PCB_NONE) ? 1u : 0u;
    }
    return freed;
}

// The octets of @p info, the head segment of the unsent queue of the loaded TCB, that went out before. SND.NXT is at
// the first octet of the segment when none did.
static uint16_t net_head_gone(const struct IdemipNetStorage *n, const TcpPcbSegInfo *info)
{
    // The sequence space wraps, and the unsigned difference follows it
    const uint32_t gone = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb)->vars.snd_nxt - info->seq;
    // Explicit cast narrows the count, which the test holds at the 16-bit length of the segment
    return gone <= info->len ? (uint16_t)gone : 0u;
}

// The octets that wait in the unsent queue of the loaded TCB @p tcb, with the FIN behind them.
static uint32_t net_tcp_queued(const struct IdemipNetStorage *n, uint16_t tcb)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    return tp->info.unsent != IDEMIP_TCP_PCB_NONE ? n->send[tcb].write_seq - tp->vars.snd_nxt : 0u;
}

// Sends the oldest segment that the peer did not acknowledge on TCB @p tcb again. Karn's algorithm (RFC 6298 sec 3)
// takes no sample across a retransmission. Thus the sample that runs ends.
//
// A segment that went out in part waits at the head of the unsent queue. With no segment before it, the octets of it
// below SND.NXT go again.
//
// RFC 1191 sec 6.4: a lower path MTU can leave a queued segment too long for the path. The retransmission then sends
// the part of it that starts at SND.UNA and fits the MSS. The SYN goes with the first part, and the FIN with the last.
// The ACK of a part then sends the next one.
static void net_tcp_resend(struct IdemipNetStorage *n, const protocore_pcb *p, uint16_t tcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    n->send[tcb].rtt_timing = EMBED_FALSE;
    if (!net_tcb_load(n, tcb) || tp->vars.snd_nxt == tp->vars.snd_una)
    {
        return;
    }
    const uint16_t mss = net_mss(n);
    tp->seg_args.index = tp->info.unacked != IDEMIP_TCP_PCB_NONE ? tp->info.unacked : tp->info.unsent;
    TcpPcb.seg_load(n->u.tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        return;
    }
    const TcpPcbSegInfo info = tp->seg;
    // The sequence space wraps, and the unsigned difference follows it. A SYN takes the first number of its segment.
    const uint32_t done = tp->vars.snd_una - info.seq;
    // Explicit cast narrows the offset, which the test holds below the 16-bit length of the segment
    const uint16_t start = ((info.flags & IDEMIP_TCP_SYN) == 0u && done < info.len) ? (uint16_t)done : 0u;
    // The octets of the segment that went out. SND.NXT is past a segment that went out whole.
    const uint32_t gone = tp->vars.snd_nxt - info.seq;
    // Explicit cast narrows the count, which the test holds below the 16-bit length of the segment
    const uint16_t sent = gone < info.len ? (uint16_t)gone : info.len;
    // Explicit cast narrows the difference of two 16-bit values. SND.UNA is below SND.NXT. Thus start is at most sent.
    const uint16_t left = (uint16_t)(sent - start);
    const uint16_t part = left < mss ? left : mss;
    // Explicit casts keep the eight control bits of the segment
    uint8_t flags = (uint8_t)(info.flags | IDEMIP_TCP_ACK);
    if (start != 0u)
    {
        flags = (uint8_t)(flags & (uint8_t)~IDEMIP_TCP_SYN);
    }
    if (start + part < info.len)
    {
        flags = (uint8_t)(flags & (uint8_t)~IDEMIP_TCP_FIN);
    }
    if (part < left)
    {
        n->send[tcb].pmtu_resend = EMBED_TRUE;
    }
    const uint8_t *const data = info.data != NULL ? info.data + start : NULL;
    (void)net_tcp_send(n, info.seq + start, tp->vars.rcv_nxt, flags, data, part, p->tos, p->ttl);
}

// RFC 1191 sec 6.4: a lower estimate can leave the oldest segment of TCB @p tcb too long for the path. Each ACK of new
// data then sends the next part of it. Thus one part is in flight at a time. The resend stops at the first
// segment that fits the MSS, and the retransmission timer covers the rest.
static void net_tcp_pmtu_resend(struct IdemipNetStorage *n, const protocore_pcb *p, uint16_t tcb)
{
    NetSend *const s = &n->send[tcb];
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    if (!s->pmtu_resend || !net_tcb_load(n, tcb) || tp->info.unacked == IDEMIP_TCP_PCB_NONE)
    {
        s->pmtu_resend = EMBED_FALSE;
        return;
    }
    const uint16_t mss = net_mss(n);
    tp->seg_args.index = tp->info.unacked;
    TcpPcb.seg_load(n->u.tcp_pcb);
    if (tp->status != IDEMIP_OK || tp->seg.len <= mss)
    {
        s->pmtu_resend = EMBED_FALSE;
        return;
    }
    net_tcp_resend(n, p, tcb);
}

// RFC 1191 sec 3 and sec 6.4: a Datagram Too Big about a TCP segment of this end, which the frame @p frame carries.
// Dispatch gives the TCB that sent the segment. RFC 5927 sec 7.2: the quoted sequence number lies from SND.UNA up to
// SND.NXT there, so that a forged message lowers nothing.
// The estimate that it lowers goes on the per-host row of the destination (sec 6.2). The TCB sends the part of the
// dropped octets that fits at once, and each later ACK sends the next part. A message that lowers nothing sends
// nothing, as sec 6.4 forbids a retransmission for each message.
static void net_pmtu4_act(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    const IcmpInIo *const ic = IDEMIP_ICMP_IN_IO(n->u.icmp_in);
    if (di->tcp_icmp != IDEMIP_TCP_ICMP_TOO_BIG || di->ip_version != 4u)
    {
        return;
    }
    const uint16_t tcb = di->pcb;
    const uint8_t *const ip = frame + di->ip_off;
    const uint8_t *const message = ip + idemip_ip4_hdr_len(ip);
    // RFC 4884 sec 4: the length attribute bounds the "original datagram" field, and an ICMP Extension Structure can
    // follow it. The quote reads stay inside the field.
    const size_t len = IDEMIP_ICMP_ERR_HDR_LEN + ic->quote_len;
    const uint8_t *const quoted = message + IDEMIP_ICMP_ERR_HDR_LEN;
    Ip4RouteIo *const ri = net_ip4_route_to(n, idemip_ip4_dst(quoted));
    if (ri->status != IDEMIP_OK)
    {
        return;
    }
    // Sec 6.2: a row with no estimate holds the MTU of the first hop.
    Pmtu4Io *const pi = IDEMIP_PMTU4_IO(n->u.pmtu4);
    pi->too_big_args = (Pmtu4TooBigArgs){.msg = message,
                                         .len = len,
                                         .held = ri->pmtu != 0u ? ri->pmtu : (uint16_t)IDEMIP_ETH_MAX_PAYLOAD,
                                         .first_hop_mtu = (uint16_t)IDEMIP_ETH_MAX_PAYLOAD};
    pi->now_ms = n->now_ms;
    Pmtu4.too_big(n->u.pmtu4);
    if (pi->status != IDEMIP_OK || !pi->decreased)
    {
        return;
    }
    ri->now_ms = n->now_ms;
    ri->pmtu_args = (Ip4RoutePmtuArgs){.dst = pi->dst, .mtu = pi->mtu};
    Ip4Route.set_pmtu(n->u.ip4_route);
    if (ri->status != IDEMIP_OK)
    {
        return;
    }
    n->send[tcb].pmtu_resend = EMBED_TRUE;
    net_tcp_resend(n, net_pcb_of(n, tcb), tcb);
}

// RFC 8201 sec 4 and sec 5.4: a Packet Too Big about a TCP segment of this end, which the frame @p frame carries.
// Dispatch gives the TCB that sent the segment, and that TCB keeps the estimate. A message that lowers nothing sends
// nothing. RFC 8021 sec 4 has a host ignore an MTU below the IPv6 minimum, and Pmtu6 refuses one.
static void net_pmtu6_act(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if (di->tcp_icmp != IDEMIP_TCP_ICMP_TOO_BIG || di->ip_version != 6u)
    {
        return;
    }
    const uint16_t tcb = di->pcb;
    Pmtu6Io *const pi = IDEMIP_PMTU6_IO(n->u.pmtu6[0]);
    pi->too_big_args = (Pmtu6TooBigArgs){.msg = frame + di->payload_off,
                                         .len = di->payload_len,
                                         .held = net6_path_mtu(n, tcb),
                                         .link_mtu = net6_link_mtu(n)};
    pi->now_ms = n->now_ms;
    Pmtu6.too_big(n->u.pmtu6[0]);
    if (pi->status != IDEMIP_OK || !pi->decreased)
    {
        return;
    }
    n->send[tcb].path_mtu6 = pi->mtu;
    n->send[tcb].path_mtu6_ms = n->now_ms;
    n->send[tcb].pmtu_resend = EMBED_TRUE;
    net_tcp_resend(n, net_pcb_of(n, tcb), tcb);
}

// RFC 1191 sec 6.3: the estimates that no Datagram Too Big lowered for IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS go back to the
// MTU of the first hop. The route unit runs the sweep once in IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS.
static void net_pmtu4_pass(struct IdemipNetStorage *n)
{
    IDEMIP_IP4_ROUTE_IO(n->u.ip4_route)->now_ms = n->now_ms;
    Ip4Route.tick(n->u.ip4_route);
}

// Sends the next octets of the head segment @p info of the unsent queue, at most @p most of them. SND.NXT tells how
// many went out before. The segment moves to the retransmission queue when its last octet goes out, and stays at the
// head until then. False where nothing went out, or where the segment did not end.
static embed_bool net_tcp_send_head(struct IdemipNetStorage *n, protocore_pcb *p, uint16_t tcb,
                                    const TcpPcbSegInfo *info, uint32_t most)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    const uint16_t seg = tp->info.unsent;
    const uint16_t start = net_head_gone(n, info);
    // Explicit casts narrow the count, which the test holds at the 16-bit length of the segment
    const uint16_t left = (uint16_t)(info->len - start);
    const uint16_t part = most < left ? (uint16_t)most : left;
    const embed_bool ends = (embed_bool)(part == left);
    // Explicit casts keep the eight control bits of the segment. The FIN goes with the last octet.
    uint8_t flags = (uint8_t)(info->flags | IDEMIP_TCP_ACK);
    if (!ends)
    {
        flags = (uint8_t)(flags & (uint8_t)~IDEMIP_TCP_FIN);
    }
    const uint8_t *const data = info->data != NULL ? info->data + start : NULL;
    if (!net_tcp_send(n, info->seq + start, tp->vars.rcv_nxt, flags, data, part, p->tos, p->ttl))
    {
        return EMBED_FALSE;
    }
    if (ends)
    {
        tp->seg_args.index = seg;
        tp->seg_args.pcb = tcb;
        TcpPcb.seg_sent(n->u.tcp_pcb);
    }
    p->snd_queuelen = 1u;
    if (!net_tcb_load(n, tcb))
    {
        return EMBED_FALSE;
    }
    const uint32_t end = info->seq + start + part + ((flags & IDEMIP_TCP_FIN) != 0u ? 1u : 0u);
    if ((int32_t)(end - tp->vars.snd_nxt) > 0)
    {
        tp->vars.snd_nxt = end;
    }
    // RFC 9293 sec 3.10.4 CLOSE: the FIN went out. ESTABLISHED enters FIN-WAIT-1, and CLOSE-WAIT enters LAST-ACK.
    // SND.NXT now covers the FIN. Thus an ACK of SND.NXT acknowledges it.
    //
    // A CLOSE-WAIT with NetSend::fin_wait is a FIN-WAIT-1 that got the FIN of the peer before its own FIN went
    // out. Sec 3.10.7.4 eighth: FIN-WAIT-1 with our FIN not acknowledged enters CLOSING, and the ACK of our FIN
    // then enters TIME-WAIT.
    if ((flags & IDEMIP_TCP_FIN) != 0u)
    {
        if (tp->state == IDEMIP_TCP_STATE_ESTABLISHED)
        {
            tp->state = IDEMIP_TCP_STATE_FIN_WAIT_1;
        }
        else if (tp->state == IDEMIP_TCP_STATE_CLOSE_WAIT)
        {
            tp->state = n->send[tcb].fin_wait ? IDEMIP_TCP_STATE_CLOSING : IDEMIP_TCP_STATE_LAST_ACK;
        }
    }
    tp->ctl.last_send_ms = n->now_ms;
    // RFC 6298 sec 2: one sample at a time, on a segment that goes out for the first time. The ACK that covers
    // its last octet ends the sample.
    if (!n->send[tcb].rtt_timing && part != 0u)
    {
        tp->ctl.rtseq = end;
        n->send[tcb].rtt_start_ms = n->now_ms;
        n->send[tcb].rtt_timing = EMBED_TRUE;
    }
    net_out_load(n);
    to->timer_args.now_ms = n->now_ms;
    TcpOut.rtx_arm(n->u.tcp_out);
    net_out_keep(n);
    net_tcb_store(n, tcb);
    return ends;
}

// Brings the persist timer of TCB @p tcb in line with its window and its queues (RFC 9293 sec 3.8.6.1 and sec 3.8.6.2.1
// rule (4)). With a zero window it stops the retransmission timer, and probes take its place.
static void net_tcp_persist_arm(struct IdemipNetStorage *n, uint16_t tcb)
{
    if (!net_tcb_load(n, tcb))
    {
        return;
    }
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    net_out_load(n);
    to->send_args.queued = net_tcp_queued(n, tcb);
    to->timer_args.now_ms = n->now_ms;
    TcpOut.persist_arm(n->u.tcp_out);
    net_out_keep(n);
    net_tcb_store(n, tcb);
}

// Sends what the unsent queue of TCB @p tcb holds, as far as the windows and the sender's algorithm let it go. With
// @p force, the override timeout of RFC 9293 sec 3.8.6.2.1 rule (4) passed. One segment then goes out as far as the
// window takes it, although that is less than the segment.
static void net_tcp_send_queue(struct IdemipNetStorage *n, uint16_t tcb, embed_bool force)
{
    protocore_pcb *const p = net_pcb_of(n, tcb);
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    for (uint16_t guard = 0u; guard < IDEMIP_TCP_SEGS && p != NULL; guard++)
    {
        if (!net_tcb_load(n, tcb) || tp->info.unsent == IDEMIP_TCP_PCB_NONE)
        {
            return;
        }
        const IdemIpTcpState state = tp->state;
        if (state != IDEMIP_TCP_STATE_ESTABLISHED && state != IDEMIP_TCP_STATE_CLOSE_WAIT &&
            state != IDEMIP_TCP_STATE_FIN_WAIT_1 && state != IDEMIP_TCP_STATE_LAST_ACK)
        {
            return;
        }
        tp->seg_args.index = tp->info.unsent;
        TcpPcb.seg_load(n->u.tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            return;
        }
        const TcpPcbSegInfo info = tp->seg;
        net_out_load(n);
        to->send_args.queued = net_tcp_queued(n, tcb);
        to->send_args.eff_snd_mss = net_mss(n);
        to->send_args.now_ms = n->now_ms;
        to->send_args.push = EMBED_TRUE;
        to->send_args.nodelay = n->send[tcb].nodelay;
        to->send_args.force = (embed_bool)(force && guard == 0u);
        TcpOut.send(n->u.tcp_out);
        // Explicit cast narrows the difference, and net_head_gone is at most the length of the segment
        const uint16_t left = (uint16_t)(info.len - net_head_gone(n, &info));
        const embed_bool control_only = info.len == 0u;
        if (!control_only &&
            (to->status != IDEMIP_OK || !to->res.send_now || (to->res.usable < left && !to->send_args.force)))
        {
            return;
        }
        if (!net_tcp_send_head(n, p, tcb, &info, control_only ? 0u : to->res.usable))
        {
            return;
        }
    }
}

// Sends what TCB @p tcb can send now, and sets its persist timer. Each ACK, each write and each pass of the timers
// comes here last.
static void net_tcp_output(struct IdemipNetStorage *n, uint16_t tcb)
{
    net_tcp_send_queue(n, tcb, EMBED_FALSE);
    net_tcp_persist_arm(n, tcb);
}

// The persist deadline of TCB @p tcb passed (RFC 9293 sec 3.8.6.1). The first probe is the next octet of the queue, and
// each later one sends the octets from SND.UNA again. False where the peer answered none of R2 probes, and the
// connection must close (sec 3.8.3 (c)).
static embed_bool net_tcp_persist(struct IdemipNetStorage *n, protocore_pcb *p, uint16_t tcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    net_out_load(n);
    to->send_args.queued = net_tcp_queued(n, tcb);
    to->timer_args.now_ms = n->now_ms;
    TcpOut.persist_expire(n->u.tcp_out);
    const TcpOutResult res = to->res;
    if (res.r2)
    {
        return EMBED_FALSE;
    }
    net_out_keep(n);
    net_tcb_store(n, tcb);
    if (res.r1)
    {
        net_tcp_gateway_advise(n, tcb, IDEMIP_IP4_ADVICE_BAD); // RFC 9293 sec 3.8.3 (b)
    }
    if (res.window_probe && !res.seg_new)
    {
        net_tcp_resend(n, p, tcb);
    }
    else if (res.window_probe && net_tcb_load(n, tcb) && tp->info.unsent != IDEMIP_TCP_PCB_NONE)
    {
        tp->seg_args.index = tp->info.unsent;
        TcpPcb.seg_load(n->u.tcp_pcb);
        const TcpPcbSegInfo info = tp->seg;
        (void)net_tcp_send_head(n, p, tcb, &info, res.seg_len);
    }
    net_tcp_send_queue(n, tcb, res.sws_override);
    net_tcp_persist_arm(n, tcb);
    return EMBED_TRUE;
}

// Queues a FIN behind the octets that wait on TCB @p tcb (RFC 9293 sec 3.10.4). False where no segment is free.
static embed_bool net_tcp_fin(struct IdemipNetStorage *n, uint16_t tcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    NetSend *const s = &n->send[tcb];
    tp->seg_args = (TcpPcbSegArgs){0};
    tp->seg_args.pcb = tcb;
    tp->seg_args.seq = s->write_seq;
    tp->seg_args.flags = IDEMIP_TCP_FIN;
    TcpPcb.seg_alloc(n->u.tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    s->write_seq++;
    return EMBED_TRUE;
}

// The reply that Dispatch asks for: the SYN,ACK of a passive OPEN, an acknowledgment or a reset.
static void net_tcp_reply(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if ((di->tcp_act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_RST)) == 0u)
    {
        return;
    }
    if (di->pcb_kind != IDEMIP_DISPATCH_PCB_TCP || !net_tcb_load(n, di->pcb))
    {
        if ((di->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u || (di->reply.flags & IDEMIP_TCP_SYN) != 0u)
        {
            net_tcp_frame_reply(n, frame);
        }
        return;
    }
    const protocore_pcb *const p = net_pcb_of(n, di->pcb);
    const uint8_t tos = (p != NULL && p->kind != NET_PCB_FREE) ? p->tos : 0u;
    const uint8_t ttl = (p != NULL && p->kind != NET_PCB_FREE && p->ttl != 0u) ? p->ttl : IDEMIP_IP_DEFAULT_TTL;
    // Explicit cast keeps the eight control bits of the reply
    (void)net_tcp_send(n, di->reply.seq, di->reply.ack, (uint8_t)di->reply.flags, NULL, 0u, tos, ttl);
    if ((di->reply.flags & IDEMIP_TCP_SYN) != 0u && net_tcb_load(n, di->pcb))
    {
        // The SYN,ACK is on the wire. RFC 6298 (5.1) starts the timer, which resends it until the ACK arrives.
        net_out_load(n);
        IDEMIP_TCP_OUT_IO(n->u.tcp_out)->timer_args.now_ms = n->now_ms;
        TcpOut.rtx_arm(n->u.tcp_out);
        net_out_keep(n);
        net_tcb_store(n, di->pcb);
    }
}

// Signals the user of control block @p p that its connection went away, and frees the block.
static void net_tcp_gone(struct IdemipNetStorage *n, protocore_pcb *p, protocore_net_err err, embed_bool release)
{
    const protocore_net_err_fn fn = p->kind == NET_PCB_CONN ? p->on_err : NULL;
    void *const arg = p->arg;
    net_pcb_free(n, p, release);
    if (fn != NULL)
    {
        fn(arg, err);
    }
}

// Gives @p len octets at @p text to the user of control block @p p, as one run.
static void net_tcp_deliver(struct IdemipNetStorage *n, protocore_pcb *p, const uint8_t *text, uint16_t len)
{
    if (p->kind != NET_PCB_CONN || p->on_recv == NULL || len == 0u)
    {
        return;
    }
    n->rx = (protocore_pbuf){.next = NULL, .payload = (void *)(uintptr_t)text, .tot_len = len, .len = len};
    // The window of the connection is what its ring takes, and the transport opens it only as the ring drains. Thus
    // the ring holds each segment that the window lets in, and the transport does not refuse one.
    //
    // The user can take octets inside the call. Thus the count of the unread octets grows before it.
    NetSend *const s = &n->send[p->index];
    // Explicit cast narrows the sum, which the test holds at PROTOCORE_NET_RCV_WND
    s->unread = (uint32_t)s->unread + len < PROTOCORE_NET_RCV_WND ? (uint16_t)(s->unread + len) : PROTOCORE_NET_RCV_WND;
    (void)p->on_recv(p->arg, p, &n->rx, PROTOCORE_NET_OK);
}

// The receive buffer of descriptor @p desc. A unit can keep the frame in it past the call that took the frame.
static uint8_t *net_rx_frame(uint16_t desc)
{
    return mmgr_pars_storage_net_rx_frames + ((size_t)IDEMIP_DISPATCH_DESC_INDEX(desc) * IDEMIP_DMA_BUF_STRIDE);
}

// The IP header in the receive buffer of descriptor @p desc, whose frame a reassembler keeps.
static uint8_t *net_kept_ip(const struct IdemipNetStorage *n, uint16_t desc)
{
    return net_rx_frame(desc) + n->kept_ip_off[IDEMIP_DISPATCH_DESC_INDEX(desc)];
}

// RFC 9293 sec 3.10.7.4 SHLD-31: the kept segments that RCV.NXT reached, in sequence order.
static void net_tcp_held(struct IdemipNetStorage *n, protocore_pcb *p, uint16_t tcb)
{
    DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    for (uint16_t guard = 0u; guard < IDEMIP_TCP_OOSEQ_SEGS; guard++)
    {
        di->tcp_args.pcb = tcb;
        Dispatch.tcp_deliver(n->u.dispatch);
        if (di->status != IDEMIP_OK)
        {
            return;
        }
        if ((di->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u)
        {
            net_tcp_deliver(n, p, net_rx_frame(di->desc) + di->text_off, di->text_len);
        }
    }
}

// RFC 9293 sec 3.6.1 and RFC 6191: a SYN opened a new connection from TIME-WAIT, and Dispatch closed the old TCB. The
// block and the send storage of the old connection go before the port acts on the new one, which can have the same
// index.
static void net_tcp_reopened(struct IdemipNetStorage *n)
{
    const uint16_t old = IDEMIP_DISPATCH_IO(n->u.dispatch)->reopened;
    if (old == IDEMIP_TCP_PCB_NONE)
    {
        return;
    }
    n->send[old] = (NetSend){0};
    net_tcp_gone(n, net_pcb_of(n, old), PROTOCORE_NET_ERR_CLSD, EMBED_FALSE);
}

// Acts on the TCP decision of the last Dispatch.input, over the frame at @p frame.
static void net_tcp_act(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if ((di->act & IDEMIP_DISPATCH_ACT_TCP) == 0u)
    {
        return;
    }
    net_tcp_reply(n, frame);
    // RFC 9293 sec 3.9.2.2 SHLD-26: a hard ICMP error ends the connection that it quotes, as a reset does.
    if (di->pcb_kind != IDEMIP_DISPATCH_PCB_TCP && di->tcp_icmp != IDEMIP_TCP_ICMP_ABORT)
    {
        return;
    }
    const uint32_t act = di->tcp_act;
    const uint16_t tcb = di->pcb;
    const uint16_t text_off = di->text_off;
    const uint16_t text_len = di->text_len;
    const uint32_t acked = di->acked;
    const embed_bool deliver = (di->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u;
    protocore_pcb *const p = net_pcb_of(n, tcb);
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    if (p == NULL)
    {
        return;
    }
    if ((act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u && net_tcb_load(n, tcb))
    {
        // RFC 5681 sec 3.1: the initial window IW and ssthresh, from SMSS, before the first segment of data.
        net_out_load(n);
        TcpOutIo *const co = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
        co->timer_args.now_ms = n->now_ms;
        co->timer_args.smss = net_mss(n);
        TcpOut.cc_init(n->u.tcp_out);
        net_out_keep(n);
        net_tcb_store(n, tcb);
        (void)net_tcb_load(n, tcb);
        // A write in SYN-SENT queued its octets after the SYN already, and the next write follows them.
        if (n->send[tcb].used == 0u)
        {
            n->send[tcb].write_seq = tp->vars.snd_nxt;
        }
        protocore_pcb *const lp =
            tp->info.listener != IDEMIP_TCP_PCB_NONE ? net_listener_block(n, tp->info.listener) : NULL;
        if (p->kind == NET_PCB_FREE && lp != NULL)
        {
            net_pcb_fill(n, p, tcb);
            p->tos = lp->tos;
            p->ttl = lp->ttl;
            p->so_options = lp->so_options;
            const protocore_net_err e =
                lp->on_accept != NULL ? lp->on_accept(lp->arg, p, PROTOCORE_NET_OK) : PROTOCORE_NET_ERR_VAL;
            if (e != PROTOCORE_NET_OK && p->kind == NET_PCB_CONN)
            {
                protocore_net_abort(p);
                return;
            }
        }
        else if (p->kind == NET_PCB_CONN && p->on_connect != NULL)
        {
            const protocore_net_connect_fn fn = p->on_connect;
            p->on_connect = NULL;
            (void)fn(p->arg, p, PROTOCORE_NET_OK);
        }
    }
    if ((act & IDEMIP_TCP_IN_ACT_ACKED) != 0u && acked != 0u)
    {
        // An ACK of new data shows that the gateway works. One in each second is enough for the table.
        NetSend *const s = &n->send[tcb];
        if (n->now_ms - s->gateway_ms >= NET_GATEWAY_ADVICE_MS)
        {
            s->gateway_ms = n->now_ms;
            net_tcp_gateway_advise(n, tcb, IDEMIP_IP4_ADVICE_GOOD);
        }
        const uint16_t freed = net_tcp_acked(n, tcb);
        if (net_tcb_load(n, tcb))
        {
            net_out_load(n);
            TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
            to->timer_args.now_ms = n->now_ms;
            to->timer_args.acked = acked;
            to->timer_args.smss = net_mss(n);
            // RFC 9438 sec 4.2: an ACK is application limited where FlightSize before it, plus one SMSS, does not
            // fill cwnd. SND.UNA moved past the acked octets, and FlightSize before the ACK holds them too.
            to->timer_args.flight = (to->vars.snd_nxt - to->vars.snd_una) + acked;
            // RFC 6298 sec 2: the ACK that covers the timed segment ends the sample. RFC 9406 sec 4.2 reads the sample
            // of this ACK in slow start, and 0 is no sample.
            NetSend *const s = &n->send[tcb];
            const embed_bool sampled = (embed_bool)(s->rtt_timing && (int32_t)(to->vars.snd_una - to->ctl.rtseq) >= 0);
            to->timer_args.sample_ms = sampled ? n->now_ms - s->rtt_start_ms : 0u;
            // RFC 5681 sec 3.2 step 6: an ACK of new data ends fast recovery. RFC 5681 sec 3.1: the window then
            // grows by the octets that the ACK covers.
            TcpOut.cc_recover(n->u.tcp_out);
            TcpOut.cc_ack(n->u.tcp_out);
            // The sample goes to the RTO before the timer restart, which clears the backoff that Karn's algorithm
            // reads.
            if (sampled)
            {
                TcpOut.rtt(n->u.tcp_out);
                s->rtt_timing = EMBED_FALSE;
            }
            if (to->vars.snd_una == to->vars.snd_nxt)
            {
                TcpOut.rtx_stop(n->u.tcp_out);
            }
            else
            {
                TcpOut.rtx_restart(n->u.tcp_out);
            }
            net_out_keep(n);
            net_tcb_store(n, tcb);
        }
        net_tcp_pmtu_resend(n, p, tcb);
        if (p->kind == NET_PCB_CONN && p->on_sent != NULL && freed != 0u)
        {
            (void)p->on_sent(p->arg, p, freed);
        }
    }
    // RFC 5681 sec 2: an ACK with no data that moves nothing forward, while sent data waits for its ACK, is a
    // duplicate. The third one sends the segment at SND.UNA again (RFC 5681 sec 3.2 step 2).
    if ((act & IDEMIP_TCP_IN_ACT_DUPACK) != 0u && text_len == 0u && net_tcb_load(n, tcb) &&
        tp->vars.snd_una != tp->vars.snd_nxt)
    {
        net_out_load(n);
        TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
        to->timer_args.smss = net_mss(n);
        to->timer_args.flight = to->vars.snd_nxt - to->vars.snd_una;
        TcpOut.cc_dupack(n->u.tcp_out);
        const embed_bool fast = (embed_bool)(to->ctl.dupacks == (uint8_t)IDEMIP_TCP_DUPACK_THRESH);
        net_out_keep(n);
        net_tcb_store(n, tcb);
        if (fast)
        {
            net_tcp_resend(n, p, tcb);
        }
    }
    if (deliver && (act & IDEMIP_TCP_IN_ACT_TEXT) != 0u)
    {
        net_tcp_deliver(n, p, frame + text_off, text_len);
        net_tcp_held(n, p, tcb);
    }
    if ((act & (IDEMIP_TCP_IN_ACT_RESET | IDEMIP_TCP_IN_ACT_REFUSED)) != 0u)
    {
        net_tcp_gone(n, p, PROTOCORE_NET_ERR_RST, EMBED_TRUE);
        return;
    }
    if ((act & IDEMIP_TCP_IN_ACT_CLOSING) != 0u && p->kind == NET_PCB_CONN && p->on_recv != NULL)
    {
        // The FIN of the peer. The end of the stream is a receive with no buffer, and the transport reads it so.
        (void)p->on_recv(p->arg, p, NULL, PROTOCORE_NET_OK);
    }
    if ((act & IDEMIP_TCP_IN_ACT_DELETE) != 0u)
    {
        net_tcp_gone(n, p, PROTOCORE_NET_ERR_CLSD, EMBED_TRUE);
        return;
    }
    // RFC 9293 sec 3.10.7.4 second check: a passive OPEN in SYN-RECEIVED returns to LISTEN. The listener is the TCB in
    // LISTEN, and the TCB that Dispatch opened for the SYN goes back. If not, the TCB holds the four-tuple and no later
    // segment of the tuple reaches the listener.
    if ((act & IDEMIP_TCP_IN_ACT_LISTEN) != 0u)
    {
        net_tcp_gone(n, p, PROTOCORE_NET_ERR_RST, EMBED_TRUE);
        return;
    }
    if (p->kind == NET_PCB_CONN || p->kind == NET_PCB_CLOSED)
    {
        net_tcp_output(n, tcb);
    }
}

// With no TCB free, a new SYN finds none to open, the listener refuses each connection, and the new call finds none.
// RFC 1122 sec 4.2.2.13 lets a TCB in TIME-WAIT give way to a new connection. Thus the one nearest its deadline goes.
// EMBED_TRUE where one went.
static embed_bool net_tcb_reclaim(struct IdemipNetStorage *n)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    uint16_t oldest_wait = IDEMIP_TCP_PCB_NONE;
    uint32_t oldest_deadline = 0u;
    for (uint16_t tcb = 0u; tcb < IDEMIP_TCP_PCBS; tcb++)
    {
        if (!net_tcb_load(n, tcb))
        {
            return EMBED_FALSE;
        }
        if (tp->state == IDEMIP_TCP_STATE_TIME_WAIT &&
            (oldest_wait == IDEMIP_TCP_PCB_NONE || (int32_t)(tp->ctl.time_wait_deadline - oldest_deadline) < 0))
        {
            oldest_wait = tcb;
            oldest_deadline = tp->ctl.time_wait_deadline;
        }
    }
    if (oldest_wait == IDEMIP_TCP_PCB_NONE)
    {
        return EMBED_FALSE;
    }
    net_pcb_free(n, &n->pcb[oldest_wait], EMBED_TRUE);
    return EMBED_TRUE;
}

// The deadline of the delayed ACK of the loaded TCB @p tcb passed (RFC 9293 sec 3.8.6.3), and no segment carried the
// ACK before it. A lone segment of the peer gets its ACK here. Without it, the peer sends the segment again.
static void net_tcp_delack(struct IdemipNetStorage *n, const protocore_pcb *p, uint16_t tcb)
{
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    net_out_load(n);
    TcpOut.delack_expire(n->u.tcp_out);
    const TcpOutReply reply = to->reply;
    net_out_keep(n);
    net_tcb_store(n, tcb);
    // Explicit cast keeps the eight control bits of the reply
    (void)net_tcp_send(n, reply.seq, reply.ack, (uint8_t)reply.flags, NULL, 0u, p->tos, p->ttl);
}

// The deadlines of each TCB: the RFC 6298 retransmission timer, the delayed ACK of RFC 9293 sec 3.8.6.3, and the
// TIME-WAIT timeout of sec 3.10.8.
static void net_tcp_timers(struct IdemipNetStorage *n)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    uint16_t free_tcbs = 0u;
    for (uint16_t tcb = 0u; tcb < IDEMIP_TCP_PCBS; tcb++)
    {
        if (!net_tcb_load(n, tcb))
        {
            free_tcbs++;
            continue;
        }
        protocore_pcb *const p = &n->pcb[tcb];
        if (tp->state == IDEMIP_TCP_STATE_TIME_WAIT)
        {
            if ((int32_t)(n->now_ms - tp->ctl.time_wait_deadline) >= 0)
            {
                net_pcb_free(n, p, EMBED_TRUE);
                free_tcbs++;
            }
            continue;
        }
        if (tp->ctl.ack_deadline != IDEMIP_TCP_TIMER_OFF && (int32_t)(n->now_ms - tp->ctl.ack_deadline) >= 0)
        {
            // The other deadlines of the TCB wait for the next pass.
            net_tcp_delack(n, p, tcb);
            net_tcp_output(n, tcb);
            continue;
        }
        if (tp->ctl.persist_deadline != IDEMIP_TCP_TIMER_OFF && (int32_t)(n->now_ms - tp->ctl.persist_deadline) >= 0)
        {
            if (!net_tcp_persist(n, p, tcb))
            {
                net_tcp_gone(n, p, PROTOCORE_NET_ERR_ABRT, EMBED_TRUE);
            }
            continue;
        }
        if (tp->ctl.rtx_deadline == 0u || (int32_t)(n->now_ms - tp->ctl.rtx_deadline) < 0)
        {
            net_tcp_output(n, tcb);
            continue;
        }
        net_out_load(n);
        to->timer_args.now_ms = n->now_ms;
        // RFC 5681 sec 3.1 equation (4) and RFC 9438 sec 4.6: the RTO cuts ssthresh from FlightSize and SMSS of this
        // connection. The operand block holds the values of the last call, which can be of another connection.
        to->timer_args.smss = net_mss(n);
        to->timer_args.flight = to->vars.snd_nxt - to->vars.snd_una;
        TcpOut.rtx_expire(n->u.tcp_out);
        if (to->res.r2)
        {
            // RFC 9293 sec 3.8.3 clause (c): the threshold R2 closes the connection.
            net_tcp_gone(n, p, PROTOCORE_NET_ERR_ABRT, EMBED_TRUE);
            continue;
        }
        const embed_bool r1 = to->res.r1;
        net_out_keep(n);
        net_tcb_store(n, tcb);
        if (r1)
        {
            net_tcp_gateway_advise(n, tcb, IDEMIP_IP4_ADVICE_BAD); // RFC 9293 sec 3.8.3 (b)
        }
        if (!net_tcb_load(n, tcb))
        {
            continue;
        }
        const IdemIpTcpState state = tp->state;
        if (state == IDEMIP_TCP_STATE_SYN_SENT)
        {
            (void)net_tcp_send(n, tp->vars.iss, 0u, IDEMIP_TCP_SYN, NULL, 0u, p->tos, p->ttl);
        }
        else if (state == IDEMIP_TCP_STATE_SYN_RECEIVED)
        {
            (void)net_tcp_send(n, tp->vars.iss, tp->vars.rcv_nxt, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, NULL, 0u, p->tos,
                               p->ttl);
        }
        else
        {
            // RFC 6298 (5.4): retransmit the earliest segment that the peer did not acknowledge.
            net_tcp_resend(n, p, tcb);
        }
    }
    if (free_tcbs == 0u)
    {
        (void)net_tcb_reclaim(n);
    }
}

// ---------------------------------------------------------------------------
// UDP
// ---------------------------------------------------------------------------

// Gives the datagram of the last Dispatch.input to the callback of its binding.
static void net_udp_act(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if ((di->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u || di->pcb_kind != IDEMIP_DISPATCH_PCB_UDP ||
        (di->ip_version != 4u && di->ip_version != 6u))
    {
        return;
    }
    // The entry of each version names its own block. The block takes both versions.
    const embed_bool v6 = (embed_bool)(di->ip_version == 6u);
    protocore_udp_pcb *p = NULL;
    for (uint16_t i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        if (n->udp[i].in_use && (v6 ? n->udp[i].index6 : n->udp[i].index) == di->pcb)
        {
            p = &n->udp[i];
            break;
        }
    }
    if (p == NULL || p->on_recv == NULL)
    {
        return;
    }
    const uint8_t *const ip = frame + di->ip_off;
    const uint8_t *const dgram = frame + di->payload_off;
    protocore_net_ip src = {PROTOCORE_IP_NONE, {0}};
    if (v6)
    {
        src.family = PROTOCORE_IP_V6;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = src.bytes, .src = idemip_ip6_src(ip), .bytes = IDEMIP_IP6_ADDR_LEN);
    }
    else
    {
        protocore_net_ip4_set(&src, ip[12], ip[13], ip[14], ip[15]);
    }
    // RFC 4291 sec 2.7: a multicast address begins with 0xFF. RFC 1112 sec 4: the first octet of one is 224 to 239.
    n->rx_multicast = v6 ? (embed_bool)(idemip_ip6_dst(ip)[0] == 0xFFu) : (embed_bool)((ip[16] & 0xF0u) == 0xE0u);
    const uint16_t len = idemip_udp_payload_len(dgram);
    n->rx = (protocore_pbuf){
        .next = NULL, .payload = (void *)(uintptr_t)(dgram + IDEMIP_UDP_HDR_LEN), .tot_len = len, .len = len};
    p->on_recv(p->arg, p, &n->rx, &src, idemip_udp_src_port(dgram));
}

static void net6_error(struct IdemipNetStorage *n, const uint8_t *ip6, IdemIpIcmp6Type type, uint8_t code);

// Sends the ICMP error @p type and @p code about the datagram @p ip, which came to the address of interface 0. IcmpIn
// builds the message. It refuses the datagrams that draw no error (RFC 1122 sec 3.2.2), and it limits the rate (RFC
// 1812 sec 4.3.2.8).
static void net_ip4_error(struct IdemipNetStorage *n, const uint8_t *ip, IdemIpIcmpType type, uint8_t code)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || idemip_ip4_dst(ip) != ni->addr)
    {
        return;
    }
    IcmpInIo *const ic = IDEMIP_ICMP_IN_IO(n->u.icmp_in);
    ic->err_args = (IcmpInErrArgs){.datagram = ip,
                                   .len = idemip_ip4_total_len(ip),
                                   .out = n->transmit + NET_IP4_OFF,
                                   .out_cap = (size_t)(IDEMIP_DMA_FRAME_MAX - NET_IP4_OFF),
                                   .if_mask = ni->mask,
                                   .now_ms = n->now_ms,
                                   .type = (uint8_t)type, // explicit cast: the field of the message is an octet
                                   .code = code};
    IcmpIn.error(n->u.icmp_in);
    if (ic->status == IDEMIP_OK)
    {
        (void)net_ip4_send(n, ic->src, ic->dst, IDEMIP_IP4_PROTO_ICMP, ic->tos, IDEMIP_IP_DEFAULT_TTL, ic->out_len);
    }
}

// Sends the ICMP error about the IP datagram @p ip of version @p version in @p frame. Where @p expired is EMBED_TRUE,
// the error is Time Exceeded for a reassembly. Otherwise it is Port Unreachable. A link-layer multicast or broadcast
// draws no error (RFC 1122 sec 3.2.2, RFC 4443 sec 2.4 (e)).
static void net_ip_error(struct IdemipNetStorage *n, const uint8_t *frame, const uint8_t *ip, uint8_t version,
                         embed_bool expired)
{
    if (!net_tx_hold(n) || (frame[0] & 1u) != 0u)
    {
        return;
    }
    if (version == 6u)
    {
        net6_error(n, ip, expired ? IDEMIP_ICMP6_TIME_EXCEEDED : IDEMIP_ICMP6_DEST_UNREACHABLE,
                   expired ? IDEMIP_ICMP6_TE_REASSEMBLY : IDEMIP_ICMP6_DU_PORT_UNREACH);
        return;
    }
    net_ip4_error(n, ip, expired ? IDEMIP_ICMP_TIME_EXCEEDED : IDEMIP_ICMP_DEST_UNREACHABLE,
                  expired ? IDEMIP_ICMP_TE_REASSEMBLY : IDEMIP_ICMP_DU_PORT);
}

// RFC 1122 sec 4.1.3.1 and RFC 4443 sec 3.1: a datagram to a port with no binding draws Port Unreachable.
static void net_udp_unreachable(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    // The two protocol numbers of UDP are the same (IDEMIP_IP4_PROTO_UDP, IDEMIP_IP6_NH_UDP).
    if (di->drop == IDEMIP_DISPATCH_DROP_NO_PCB && di->proto == IDEMIP_IP4_PROTO_UDP)
    {
        net_ip_error(n, frame, frame + di->ip_off, di->ip_version, EMBED_FALSE);
    }
}

// RFC 1122 sec 3.2.2.2: the gateway @p src says that @p gateway is the better first hop to @p dst. The table refuses a
// message from another host than the first hop. A destination with a TCB keeps its row until the TCB closes. One more
// destination has a row, and the next one takes its place.
static void net_redirect4(struct IdemipNetStorage *n, uint32_t src, uint32_t dst, uint32_t gateway)
{
    if (dst == 0u)
    {
        return; // the message quotes no whole header
    }
    Ip4RouteIo *const ri = IDEMIP_IP4_ROUTE_IO(n->u.ip4_route);
    const Ip4RouteRedirectArgs redirect = {.dst = dst, .gw = gateway, .src = src};
    const uint32_t last = n->redirect4;
    ri->now_ms = n->now_ms;
    ri->redirect_args = redirect;
    Ip4Route.redirect(n->u.ip4_route);
    if (ri->status == IDEMIP_BUSY && last != 0u && last != dst)
    {
        net_pmtu4_release(n, last);
        n->redirect4 = 0u;
        ri->redirect_args = redirect;
        Ip4Route.redirect(n->u.ip4_route);
    }
    if (ri->status != IDEMIP_OK)
    {
        return;
    }
    if (n->redirect4 != dst)
    {
        net_pmtu4_release(n, n->redirect4);
        n->redirect4 = dst;
    }
}

// Acts on the ICMPv4 message that the last Dispatch.input took. The frame is at @p frame. The message is a Redirect, or
// the answer to a probe of a gateway.
static void net_icmp4_act(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if (di->pcb_kind != IDEMIP_DISPATCH_PCB_ICMP || di->ip_version != 4u)
    {
        return;
    }
    const IcmpInIo *const ic = IDEMIP_ICMP_IN_IO(n->u.icmp_in);
    const uint32_t src = idemip_ip4_src(frame + di->ip_off);
    if ((ic->act & IDEMIP_ICMP_IN_ACT_ROUTE) != 0u)
    {
        net_redirect4(n, src, ic->quoted_dst, ic->gateway);
    }
    else if ((ic->act & IDEMIP_ICMP_IN_ACT_USER) != 0u && ic->type == (uint8_t)IDEMIP_ICMP_ECHO_REPLY &&
             n->gateway_probed4 != 0u && src == n->gateway_probed4 && ic->id == n->gateway_probe4_id)
    {
        n->gateway_probed4 = 0u;
        net_gateway_advise(n, src, IDEMIP_IP4_ADVICE_GOOD);
    }
}

// The work that each pass owes the IPv4 gateways. RFC 1812 sec 5.3.12.3: the table takes no route through an interface
// that is down. RFC 1122 sec 3.3.1.4: a gateway with no sign of life gets one ICMP Echo Request. Its Identifier is
// random, thus a remote host cannot forge the answer.
static void net_gateway_pass(struct IdemipNetStorage *n)
{
    Ip4RouteIo *const ri = IDEMIP_IP4_ROUTE_IO(n->u.ip4_route);
    ri->now_ms = n->now_ms;
    ri->link_args = (Ip4RouteLinkArgs){
        .netif = 0u, .up = (embed_bool)(n->driver != NULL && n->driver->link != NULL && n->driver->link().up)};
    Ip4Route.set_link(n->u.ip4_route);

    const NetifIo *const ni = net_netif(n);
    const uint32_t gateway = n->gateway_probe4;
    if (gateway == 0u || ni == NULL || !net_tx_hold(n))
    {
        return;
    }
    n->gateway_probe4 = 0u;
    n->gateway_probed4 = gateway;
    // Explicit cast takes the low half of the random word
    n->gateway_probe4_id = (uint16_t)protocore_platform_rand_u32();
    icmp_build.echo(n->transmit + NET_IP4_OFF, (uint8_t)IDEMIP_ICMP_ECHO, n->gateway_probe4_id, 0u,
                    IDEMIP_ICMP_ECHO_HDR_LEN);
    net_gateway_advise(n, gateway, IDEMIP_IP4_ADVICE_PROBED);
    (void)net_ip4_send(n, ni->addr, gateway, IDEMIP_IP4_PROTO_ICMP, 0u, IDEMIP_IP_DEFAULT_TTL,
                       IDEMIP_ICMP_ECHO_HDR_LEN);
}

// Builds one UDP datagram of @p len octets into the transmit buffer that interface 0 holds, and sends it with the TTL
// @p ttl. RFC 2131 sec 4.1: a client with no address yet sends from 0.0.0.0, and @p src then holds 0.0.0.0. False
// where it did not go.
static embed_bool net_udp_send(struct IdemipNetStorage *n, uint32_t src, uint16_t src_port, uint8_t tos, uint8_t ttl,
                               uint32_t dst, uint16_t dst_port, const void *data, uint16_t len)
{
    if (len > PROTOCORE_NET_PBUF_BYTES || !net_tx_hold(n))
    {
        return EMBED_FALSE;
    }
    uint8_t *const dgram = n->transmit + NET_IP4_OFF;
    // Explicit cast narrows the length, which PROTOCORE_NET_PBUF_BYTES holds below 65536
    const uint16_t udp_len = (uint16_t)(IDEMIP_UDP_HDR_LEN + len);
    idemip_udp_build(dgram, src_port, dst_port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = data, .bytes = len);
    idemip_udp_cksum_write(dgram, udp_len, src, dst);
    return net_ip4_send(n, src, dst, IDEMIP_IP4_PROTO_UDP, tos, ttl, udp_len);
}

// ---------------------------------------------------------------------------
// DHCP: the lease of interface 0 (RFC 2131)
// ---------------------------------------------------------------------------

// The ARP Probe or the ARP Announcement that the last call of the ACD unit asked for (RFC 5227 sec 2.1.1, sec 2.3 and
// sec 2.4).
static void net_acd_send(struct IdemipNetStorage *n)
{
    const AcdIo *const ai = IDEMIP_ACD_IO(n->u.acd[0]);
    if (ai->send_probe)
    {
        net_arp_send(n, 0u, ai->ipaddr);
    }
    if (ai->send_announce)
    {
        net_arp_send(n, ai->ipaddr, ai->ipaddr);
    }
}

// RFC 5227 sec 2.1: the probe of @p address before interface 0 uses it. Sec 2.4 (b) then defends the address one time
// in DEFEND_INTERVAL, and gives it up at a second conflict in that interval.
static void net_acd_claim(struct IdemipNetStorage *n, uint32_t address)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->acd_mac, .src = n->driver->mac(), .bytes = IDEMIP_MAC_LEN);
    AcdIo *const ai = IDEMIP_ACD_IO(n->u.acd[0]);
    ai->start_args = (AcdStartArgs){.mac = n->acd_mac,
                                    .ipaddr = address,
                                    .rand = protocore_platform_rand_u32(),
                                    .now_ms = n->now_ms,
                                    .defense = IDEMIP_ACD_DEFEND_ONCE};
    Acd.start(n->u.acd[0]);
}

// RFC 5227 sec 1.2: each ARP packet that interface 0 receives goes through the test of the ACD unit. A defense sends
// its announcement. The next pass declines an address that the unit gave up.
static void net_acd_arp(struct IdemipNetStorage *n, const uint8_t *frame, size_t len)
{
    if (len < (size_t)(IDEMIP_ETH_HDR_LEN + IDEMIP_ARP_LEN) || idemip_eth_type(frame) != IDEMIP_ETHERTYPE_ARP)
    {
        return;
    }
    AcdIo *const ai = IDEMIP_ACD_IO(n->u.acd[0]);
    ai->arp_in_args = (AcdArpInArgs){
        .packet = frame + IDEMIP_ETH_HDR_LEN, .now_ms = n->now_ms, .rand = protocore_platform_rand_u32()};
    Acd.arp_in(n->u.acd[0]);
    net_acd_send(n);
    if (ai->abandon)
    {
        n->acd_conflict = EMBED_TRUE;
    }
}

// RFC 3442: the routes of option 121 of the last DHCPACK, into the route table of interface 0. A router of 0 is a route
// to a subnet on the link. The unit gives the route of width 0 as the router of the lease, and net_addr4_put adds that
// one. Thus this adds the other routes only.
static void net_dhcp_routes_add(struct IdemipNetStorage *n)
{
    Ip4RouteIo *const ri = IDEMIP_IP4_ROUTE_IO(n->u.ip4_route);
    for (uint16_t index = 0u; index < n->dhcp_route_count; index++)
    {
        const Dhcp4Route *const route = &n->dhcp_routes[index];
        if (route->mask == 0u)
        {
            continue;
        }
        // Explicit casts keep the flag bits in the octet of the row
        const uint8_t flags = route->router != 0u
                                  ? (uint8_t)(IDEMIP_IP4_ROUTE_F_GATEWAY | IDEMIP_IP4_ROUTE_F_REDIRECT_OK)
                                  : (uint8_t)IDEMIP_IP4_ROUTE_F_STATIC;
        ri->now_ms = n->now_ms;
        ri->add_args = (Ip4RouteAddArgs){.dst = route->dest, .mask = route->mask, .gw = route->router, .flags = flags};
        Ip4Route.add(n->u.ip4_route);
    }
}

// The lease, once the unit reached BOUND: the address of interface 0. RFC 2131 sec 4.4.1 and RFC 5227 sec 2.1 probe a
// new address first, and sec 2.3 puts it in use at the first ARP Announcement. When the unit left BOUND, the address
// goes away. The stack task runs this, and so it writes Netif itself.
static void net_dhcp_apply(struct IdemipNetStorage *n)
{
    const Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    const embed_bool bound =
        io->state == IDEMIP_DHCP4_BOUND || io->state == IDEMIP_DHCP4_RENEWING || io->state == IDEMIP_DHCP4_REBINDING;
    const uint32_t address = (bound && n->dhcp_started) ? io->offered_ip : 0u;
    const AcdIo *const ai = IDEMIP_ACD_IO(n->u.acd[0]);
    // A static address holds the ACD unit, and the end of the lease leaves it.
    if (address == 0u && ai->ipaddr != 0u && !n->static_addr)
    {
        Acd.stop(n->u.acd[0]);
    }
    if (address == n->lease_address)
    {
        return;
    }
    if (address != 0u && ai->ipaddr != address)
    {
        net_acd_claim(n, address);
        return;
    }
    if (address != 0u && ai->state != IDEMIP_ACD_STATE_ANNOUNCING && ai->state != IDEMIP_ACD_STATE_ONGOING)
    {
        return;
    }
    if (!net_addr4_put(n, address, address != 0u ? io->subnet_mask : 0u, address != 0u ? io->router : 0u))
    {
        return;
    }
    if (address != 0u)
    {
        net_dhcp_routes_add(n);
    }
    n->lease_address = address;
}

// One received message on port 68. The unit matches it on 'xid', and discards each message it does not take.
static void net_dhcp_receive(void *arg, protocore_udp_pcb *pcb, protocore_pbuf *p, const protocore_net_ip *src,
                             uint16_t port)
{
    (void)arg;
    (void)pcb;
    (void)port;
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || !n->dhcp_started)
    {
        return;
    }
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    io->input_args.msg = (const uint8_t *)p->payload;
    io->input_args.len = p->len;
    io->input_args.src = (src != NULL && protocore_net_ip_is_v4(src)) ? net_ip4_word(src->bytes) : 0u;
    Dhcp4.input(n->u.dhcp4[0]);
    // RFC 2132 sec 3.8: option 6 lists the name servers "in order of preference". The first server of each DHCPACK
    // that binds the unit takes the place of the server that the resolver asks. Sec 8.3 lists the NTP servers of
    // option 42 in the same order, and the first one is the time server. Each server is a word in host order. The
    // address itself reaches the interface later, after RFC 5227 probes it.
    const embed_bool bound =
        io->state == IDEMIP_DHCP4_BOUND || io->state == IDEMIP_DHCP4_RENEWING || io->state == IDEMIP_DHCP4_REBINDING;
    const embed_bool acked = (embed_bool)(io->msg_type == IDEMIP_DHCP4_ACK && bound);
    if (acked && io->dns_count != 0u)
    {
        uint8_t server[4];
        net_ip4_octets(io->dns[0], server);
        protocore_net_ip4_set(&n->dhcp4_dns, server[0], server[1], server[2], server[3]);
        n->dns_server = n->dhcp4_dns;
        n->dns_of_dhcp6 = EMBED_FALSE;
    }
    if (acked && io->ntp_count != 0u)
    {
        uint8_t server[4];
        net_ip4_octets(io->ntp[0], server);
        protocore_net_ip4_set(&n->dhcp4_ntp, server[0], server[1], server[2], server[3]);
        n->ntp_server = n->dhcp4_ntp;
        n->ntp_of_dhcp6 = EMBED_FALSE;
    }
    // RFC 3442: the routes of option 121 of each DHCPACK replace the routes of the last one. A renewal that changes
    // them builds the route table of the address in use again.
    const size_t route_bytes = (size_t)io->route_count * sizeof(Dhcp4Route);
    const embed_bool same_routes = (embed_bool)(io->route_count == n->dhcp_route_count &&
                                                EMBED_CALL(memor.cmp, MemoriaCfg, .src = io->routes,
                                                           .other = n->dhcp_routes, .bytes = route_bytes) == 0);
    if (acked && !same_routes)
    {
        n->dhcp_route_count = io->route_count;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->dhcp_routes, .src = io->routes, .bytes = route_bytes);
        if (n->lease_address != 0u && n->lease_address == io->offered_ip &&
            net_addr4_put(n, n->lease_address, io->subnet_mask, io->router))
        {
            net_dhcp_routes_add(n);
        }
    }
    net_dhcp_apply(n);
}

// RFC 2131 sec 4.4.1: the unit leaves INIT with a new random 'xid', and the first DHCPDISCOVER waits one to ten
// seconds. False where the unit stays in INIT: sec 3.1 waits ten seconds after a DHCPDECLINE.
static embed_bool net_dhcp_begin(const struct IdemipNetStorage *n)
{
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    io->start_args.xid = protocore_platform_rand_u32();
    io->start_args.now_ms = n->now_ms;
    io->start_args.rand = protocore_platform_rand_u32();
    Dhcp4.start(n->u.dhcp4[0]);
    return (embed_bool)(io->status == IDEMIP_OK);
}

// The message that the unit owes, built and sent from port 68.
static void net_dhcp_send(struct IdemipNetStorage *n)
{
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    io->build_args.out = n->dhcp_msg;
    io->build_args.cap = sizeof(n->dhcp_msg);
    Dhcp4.build(n->u.dhcp4[0]);
    if (io->status == IDEMIP_OK && io->len != 0u)
    {
        // Explicit cast narrows the length, which NET_DHCP_MSG_BYTES holds below 65536
        (void)net_udp_send(n, n->lease_address, IDEMIP_DHCP4_PORT_CLIENT, 0u, IDEMIP_IP_DEFAULT_TTL, io->dst,
                           io->dst_port, n->dhcp_msg, (uint16_t)io->len);
    }
}

// RFC 2131 sec 4.4.1: an address that another host holds draws a DHCPDECLINE, and the unit goes back to INIT. The
// unit takes a DHCPDECLINE in BOUND only. In RENEWING or REBINDING, the client stops and starts again from INIT.
static void net_dhcp_decline(struct IdemipNetStorage *n)
{
    const Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    Dhcp4.decline(n->u.dhcp4[0]);
    if (io->status == IDEMIP_OK)
    {
        net_dhcp_send(n);
        return;
    }
    Dhcp4.stop(n->u.dhcp4[0]);
}

// RFC 8415 sec 11.4: the DUID-LL is the type 3, the hardware type, and the link-layer address. The IAID is the last
// four octets of that address. Thus both stay the same across restarts, as sec 12 asks. RFC 4361 sec 6.1: the DHCPv4
// client sends the same DUID as the DHCPv6 client.
static void net_duid_fill(struct IdemipNetStorage *n)
{
    const uint8_t *const mac = n->driver->mac();
    n->duid[0] = 0u;
    n->duid[1] = 3u; // DUID-LL
    n->duid[2] = 0u;
    n->duid[3] = 1u; // Ethernet, the hardware type of RFC 826
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->duid + 4u, .src = mac, .bytes = IDEMIP_MAC_LEN);
    n->iaid = idemip_rd32(mac + IDEMIP_MAC_LEN - 4u);
}

// RFC 2131 sec 4.4.1: the client begins in INIT. RFC 4361 sec 6.1: each message carries the IAID and the DUID.
// RFC 8925 sec 3.2: the interface is not IPv6-only capable. The stack has no CLAT, and thus it cannot reach an
// IPv4-only destination over IPv6. The client does not ask for option 108.
static void net_dhcp_start(struct IdemipNetStorage *n)
{
    if (n->dhcp_udp == NULL)
    {
        protocore_udp_pcb *const pcb = protocore_net_udp_new();
        if (pcb == NULL)
        {
            return;
        }
        if (protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, IDEMIP_DHCP4_PORT_CLIENT) != PROTOCORE_NET_OK)
        {
            protocore_net_udp_remove(pcb);
            return;
        }
        protocore_net_udp_recv(pcb, net_dhcp_receive, NULL);
        n->dhcp_udp = pcb;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->dhcp_chaddr, .src = n->driver->mac(), .bytes = IDEMIP_MAC_LEN);
    net_duid_fill(n);
    n->dhcp_cfg = (IdemIpDhcp4Cfg){.chaddr = n->dhcp_chaddr,
                                   .lease_s = 0u,
                                   .netif = 0u,
                                   .htype = 1u,
                                   .hlen = IDEMIP_MAC_LEN,
                                   .broadcast = EMBED_TRUE,
                                   .duid = n->duid,
                                   .iaid = n->iaid,
                                   .duid_len = NET_DHCP6_DUID_LEN,
                                   .v6only = EMBED_FALSE};
    Dhcp4.clear(n->u.dhcp4[0]);
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    io->bind_args.cfg = &n->dhcp_cfg;
    Dhcp4.bind(n->u.dhcp4[0]);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
    n->dhcp_started = net_dhcp_begin(n);
}

// One step of the client in each pass. The step is the start when the link comes up, the deadlines of the unit, and
// the message that it owes. A link that goes down stops the client, and the address goes away with it.
static void net_dhcp_pass(struct IdemipNetStorage *n)
{
    if (n->driver == NULL || n->driver->link == NULL || !n->driver->link().up || n->static_addr)
    {
        if (n->dhcp_started)
        {
            Dhcp4.stop(n->u.dhcp4[0]);
            n->dhcp_started = EMBED_FALSE;
            net_dhcp_apply(n);
        }
        // A static address takes no lease, and port 68 goes back to the bindings.
        if (n->static_addr && n->dhcp_udp != NULL)
        {
            protocore_net_udp_remove(n->dhcp_udp);
            n->dhcp_udp = NULL;
        }
        return;
    }
    if (!n->dhcp_started)
    {
        net_dhcp_start(n);
        if (!n->dhcp_started)
        {
            return;
        }
    }
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    // RFC 2131 Figure 5, sec 3.1 and sec 4.4.5: each of these takes the unit back to INIT. They are a DHCPNAK, the end
    // of the retransmissions, the end of the lease, and a DHCPDECLINE. The client then restarts the configuration.
    if (io->state == IDEMIP_DHCP4_INIT)
    {
        (void)net_dhcp_begin(n);
    }
    if (n->acd_conflict)
    {
        n->acd_conflict = EMBED_FALSE;
        net_dhcp_decline(n);
    }
    io->tick_args.now_ms = n->now_ms;
    io->tick_args.rand = protocore_platform_rand_u32();
    Dhcp4.tick(n->u.dhcp4[0]);
    net_dhcp_apply(n);
    net_dhcp_send(n);
}

// The static address of interface 0. RFC 5227 sec 2.3 puts it in use at its first ARP Announcement. Sec 2.4 then
// ceases its use at a conflict that the unit gave the address up for. The address stays off until the caller sets it
// again.
static void net_static_apply(struct IdemipNetStorage *n)
{
    const AcdIo *const ai = IDEMIP_ACD_IO(n->u.acd[0]);
    const embed_bool claimed =
        (embed_bool)(ai->ipaddr == n->static_address &&
                     (ai->state == IDEMIP_ACD_STATE_ANNOUNCING || ai->state == IDEMIP_ACD_STATE_ONGOING));
    const uint32_t address = claimed ? n->static_address : 0u;
    const NetifIo *const held = net_netif(n);
    if (held == NULL || held->addr == address)
    {
        return;
    }
    (void)net_addr4_put(n, address, address != 0u ? n->static_mask : 0u, address != 0u ? n->static_gateway : 0u);
}

// One step of the ACD unit in each pass: the probe or the announcement that falls due, and the static address. A
// conflict on the lease waits for net_dhcp_pass.
static void net_acd_pass(struct IdemipNetStorage *n)
{
    AcdIo *const ai = IDEMIP_ACD_IO(n->u.acd[0]);
    ai->tick_args = (AcdTickArgs){.now_ms = n->now_ms, .rand = protocore_platform_rand_u32()};
    Acd.tick(n->u.acd[0]);
    net_acd_send(n);
    if (!n->static_addr)
    {
        return;
    }
    n->acd_conflict = EMBED_FALSE;
    net_static_apply(n);
}

// ---------------------------------------------------------------------------
// IPv6: the addresses of interface 0, Neighbor Discovery, and the sends (RFC 8200, RFC 4861, RFC 4862)
// ---------------------------------------------------------------------------

/** @brief RFC 4861 sec 6.3.4: CurHopLimit, before a Router Advertisement gives one. */
#define NET_IP6_HOP_LIMIT 64u

/**
 * @brief RFC 1112 sec 6.1 and RFC 3493 sec 5.2: the TTL, or the IPv6 Hop Limit, of a datagram to a group when the
 *        sender names none.
 */
#define NET_MULTICAST_TTL 1u

/** @brief RFC 4861 sec 7.2.2 and sec 10: MAX_MULTICAST_SOLICIT, the solicitations for one unresolved hop. */
#define NET_ND_SOLICITS 3u

/** @brief The octets of a link-layer address option on Ethernet (RFC 4861 sec 4.6.1, RFC 2464 sec 6). */
#define NET_ND_LLAO_LEN 8u

/** @brief RFC 2710 sec 3: the Hop-by-Hop Options header with the Router Alert option of RFC 2711, padded to 8. */
#define NET_MLD_HBH_LEN 8u

// Next Header ICMPv6, length 0, the Router Alert option of RFC 2711 sec 2 with the value 0 (MLD), and a PadN.
static const uint8_t s_net6_mld_hbh[NET_MLD_HBH_LEN] = {IDEMIP_IP6_NH_ICMPV6, 0u, 0x05u, 0x02u, 0u, 0u, 0x01u, 0u};

static const uint8_t s_net6_all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                              0u,    0u,    0u, 0u, 0u, 0u, 0u, 0x01u};
static const uint8_t s_net6_all_routers[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                                0u,    0u,    0u, 0u, 0u, 0u, 0u, 0x02u};
static const uint8_t s_net6_unspecified[IDEMIP_IP6_ADDR_LEN] = {0u};

static embed_bool net6_same(const uint8_t *a, const uint8_t *b)
{
    return (embed_bool)(EMBED_CALL(memor.cmp, MemoriaCfg, .src = a, .other = b, .bytes = IDEMIP_IP6_ADDR_LEN) == 0);
}

static void net6_copy(uint8_t *dst, const uint8_t *src)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = src, .bytes = IDEMIP_IP6_ADDR_LEN);
}

// RFC 8200 sec 8.1: the checksum of an upper-layer message, over the pseudo-header of IPv6 and the message. The
// caller zeroes the checksum field first.
static uint16_t net6_cksum(const uint8_t *upper, size_t len, const uint8_t *src, const uint8_t *dst, uint8_t nh)
{
    // Explicit cast narrows the length, which one Ethernet frame holds far below 2^32
    const uint32_t sum = idemip_ip6_pseudo_accum(0u, src, dst, (uint32_t)len, nh);
    return idemip_cksum_final(idemip_cksum_accum(sum, upper, len));
}

// Writes @p sum into the 16-bit checksum field at @p field, in network order.
static void net6_cksum_put(uint8_t *field, uint16_t sum)
{
    // Explicit casts take one octet each out of the word
    field[0] = (uint8_t)(sum >> 8);
    field[1] = (uint8_t)sum;
}

// The address of entry @p slot of interface 0, and its RFC 4862 sec 2 state. False where the entry holds none.
static embed_bool net6_addr_at(const struct IdemipNetStorage *n, uint8_t slot, uint8_t *addr,
                               IdemIpNetifAddr6State *state)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->addr6_args.index = 0u;
    ni->addr6_args.slot = slot;
    Netif.get_addr6(n->u.netif);
    if (ni->status != IDEMIP_OK || ni->addr6 == NULL)
    {
        return EMBED_FALSE;
    }
    net6_copy(addr, ni->addr6);
    *state = ni->addr6_state;
    return EMBED_TRUE;
}

// Gives interface 0 the address @p addr in the state @p state, with no lifetime of its own. The SLAAC unit ages the
// lifetimes of an address that a prefix formed (RFC 4862 sec 5.5.4).
static void net6_addr_put(struct IdemipNetStorage *n, const uint8_t *addr, IdemIpNetifAddr6State state)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->addr6_args = (NetifAddr6Args){.addr = addr,
                                      .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .state = state,
                                      .index = 0u,
                                      .slot = 0u,
                                      .tentative = EMBED_FALSE};
    Netif.add_addr6(n->u.netif);
}

// EMBED_TRUE where @p addr is an address of interface 0 in a state that receives (RFC 4862 sec 5.4: not tentative).
static embed_bool net6_ours(const struct IdemipNetStorage *n, const uint8_t *addr)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->addr6_args.addr = addr;
    ni->addr6_args.tentative = EMBED_FALSE;
    Netif.find_addr6(n->u.netif);
    return (embed_bool)(ni->status == IDEMIP_OK);
}

// The preferred link-local address of interface 0 (RFC 4291 sec 2.5.6). A tentative address is not an address of the
// interface yet (RFC 4862 sec 5.4). False where the interface holds no preferred link-local address.
static embed_bool net6_link_local(const struct IdemipNetStorage *net, uint8_t *out)
{
    for (uint8_t slot = 0u; slot < (uint8_t)IDEMIP_IP6_ADDRESSES; slot++)
    {
        uint8_t addr[IDEMIP_IP6_ADDR_LEN];
        IdemIpNetifAddr6State state = IDEMIP_NETIF_ADDR6_INVALID;
        if (net6_addr_at(net, slot, addr, &state) && state == IDEMIP_NETIF_ADDR6_PREFERRED &&
            idemip_ip6_addr_type(addr) == IDEMIP_IP6_TYPE_LINK_LOCAL)
        {
            net6_copy(out, addr);
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static embed_bool net6_next_hop(struct IdemipNetStorage *n, const uint8_t *src, const uint8_t *dst, uint8_t *hop);

// RFC 8028 sec 3: true where the router @p router advertised a prefix that holds @p addr.
static embed_bool net6_advertised(const struct IdemipNetStorage *n, const uint8_t *router, const uint8_t *addr)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
    nd->tick_args.now_ms = n->now_ms;
    nd->prefix_args = (Nd6PrefixArgs){.prefix = addr, .router = router};
    Nd6.router_prefix_find(n->u.nd6[0]);
    return (embed_bool)(nd->status == IDEMIP_OK && nd->advertised);
}

// RFC 6724 sec 5 over the addresses of interface 0. Sec 4 puts each address of the link in the candidate set. A
// tentative address is never a source (RFC 4862 sec 5.4). False where no address may go.
//
// Rule 5.5 prefers an address in a prefix that the next hop advertised. RFC 10076 sec 3.2 makes that rule a requirement
// for all nodes. A multicast destination and a link-local one have no next hop.
static embed_bool net6_source(struct IdemipNetStorage *n, const uint8_t *dst, uint8_t *out)
{
    const IdemIpIp6Type type = idemip_ip6_addr_type(dst);
    // The ND unit selects the next hop with no source.
    uint8_t hop[IDEMIP_IP6_ADDR_LEN];
    const embed_bool routed = (embed_bool)(type != IDEMIP_IP6_TYPE_LINK_LOCAL && type != IDEMIP_IP6_TYPE_MULTICAST &&
                                           net6_next_hop(n, NULL, dst, hop));
    uint8_t *const work = n->u.ip6_select;
    Ip6SelectIo *const choice = IDEMIP_IP6_SELECT_IO(work);
    Ip6Select.clear(work);
    for (uint8_t slot = 0u; slot < (uint8_t)IDEMIP_IP6_ADDRESSES; slot++)
    {
        uint8_t addr[IDEMIP_IP6_ADDR_LEN];
        IdemIpNetifAddr6State state = IDEMIP_NETIF_ADDR6_INVALID;
        if (!net6_addr_at(n, slot, addr, &state) ||
            (state != IDEMIP_NETIF_ADDR6_PREFERRED && state != IDEMIP_NETIF_ADDR6_DEPRECATED))
        {
            continue;
        }
        choice->source_args = (Ip6SelectSourceArgs){.addr = addr,
                                                    .zone = IDEMIP_IP6_ZONE_DEFAULT,
                                                    .netif = 0u,
                                                    .deprecated = (embed_bool)(state == IDEMIP_NETIF_ADDR6_DEPRECATED),
                                                    .next_hop = (embed_bool)(routed && net6_advertised(n, hop, addr))};
        Ip6Select.source_add(work); // the unit has room for each address of the interface
    }
    choice->query_args = (Ip6SelectQueryArgs){.addr = dst, .zone = IDEMIP_IP6_ZONE_DEFAULT, .netif = 0u};
    Ip6Select.source_select(work);
    if (choice->status != IDEMIP_OK || !choice->found)
    {
        return EMBED_FALSE;
    }
    net6_copy(out, choice->source);
    return EMBED_TRUE;
}

// RFC 2464 sec 7: the Ethernet address of the IPv6 multicast group @p group.
static void net6_group_mac(struct IdemipNetStorage *n, const uint8_t *group, uint8_t *mac)
{
    Ethip6Io *const ei = IDEMIP_ETHIP6_IO(n->u.ethip6);
    ei->multicast_args.dst = group;
    Ethip6.multicast_map(n->u.ethip6);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = ei->mac, .bytes = IDEMIP_MAC_LEN);
}

// RFC 4291 sec 2.7.1: the solicited-node multicast address of @p addr, into @p out.
static void net6_solicited(struct IdemipNetStorage *n, const uint8_t *addr, uint8_t *out)
{
    Ip6AddrIo *const ai = IDEMIP_IP6_ADDR_IO(n->u.ip6_addr);
    ai->solicited_args.addr = addr;
    Ip6Addr.solicited(n->u.ip6_addr);
    net6_copy(out, ai->solicited);
}

// Puts the IPv6 header and the Ethernet header to @p mac in front of the @p payload_len octets at NET_IP6_OFF of the
// kept transmit buffer. Then it sends the frame.
static embed_bool net6_post(struct IdemipNetStorage *n, const uint8_t *src, const uint8_t *dst, uint8_t nh,
                            uint8_t hop_limit, uint8_t tclass, size_t payload_len, const uint8_t *mac)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || n->transmit == NULL)
    {
        return EMBED_FALSE;
    }
    uint8_t *const frame = n->transmit;
    // Explicit cast narrows the length, which IDEMIP_ETH_MAX_PAYLOAD holds below 65536
    const IdemIpIp6BuildArgs fields = {.src = src,
                                       .dst = dst,
                                       .flow_label = 0u,
                                       .payload_len = (uint16_t)payload_len,
                                       .traffic_class = tclass,
                                       .next_hdr = nh,
                                       .hop_limit = hop_limit};
    idemip_ip6_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    idemip_eth_build(frame, mac, ni->hwaddr, IDEMIP_ETHERTYPE_IPV6);
    return net_tx_post(n, IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, IDEMIP_IPV6_HDR_LEN + payload_len));
}

// Builds a link-layer address option of @p type for interface 0 at @p at (RFC 4861 sec 4.6.1).
static void net6_llao_put(const NetifIo *ni, uint8_t *at, uint8_t type)
{
    at[0] = type;
    at[1] = 1u; // one unit of 8 octets
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR, .src = ni->hwaddr,
               .bytes = IDEMIP_MAC_LEN);
}

// Fills @p len octets at @p out from the random source of the platform, four octets for each word.
static void net_random_fill(uint8_t *out, size_t len)
{
    for (size_t at = 0u; at < len; at += sizeof(uint32_t))
    {
        const uint32_t word = protocore_platform_rand_u32();
        const size_t left = len - at;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + at, .src = &word,
                   .bytes = left < sizeof(uint32_t) ? left : sizeof(uint32_t));
    }
}

// RFC 4861 sec 7.2.2 and RFC 4862 sec 5.4.2: one Neighbor Solicitation for @p target. A solicitation of Duplicate
// Address Detection goes from the unspecified address, with no Source Link-Layer Address option. RFC 7527 sec 4.1: it
// carries the nonce of the DAD unit in a Nonce option of RFC 3971 sec 5.3.2. Each other one goes from an address of
// interface 0, with that option. @p mac is the cached link-layer address for a unicast probe. It is NULL for the
// solicited-node group of the target.
static void net6_ns_send(struct IdemipNetStorage *n, const uint8_t *target, embed_bool dad, const uint8_t *mac)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || !net_tx_hold(n))
    {
        return;
    }
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    if (dad)
    {
        net6_copy(src, s_net6_unspecified);
    }
    else if (!net6_source(n, target, src))
    {
        return;
    }
    uint8_t dst[IDEMIP_IP6_ADDR_LEN];
    uint8_t dst_mac[IDEMIP_MAC_LEN];
    if (mac != NULL)
    {
        net6_copy(dst, target);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst_mac, .src = mac, .bytes = IDEMIP_MAC_LEN);
    }
    else
    {
        net6_solicited(n, target, dst);
        net6_group_mac(n, dst, dst_mac);
    }
    uint8_t *const msg = n->transmit + NET_IP6_OFF;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .bytes = IDEMIP_ICMP6_NS_HDR_LEN, .val = 0u);
    idemip_icmp6_hdr_write(msg, (uint8_t)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, 0u);
    net6_copy(msg + 8u, target);
    size_t len = IDEMIP_ICMP6_NS_HDR_LEN;
    if (!dad)
    {
        net6_llao_put(ni, msg + len, IDEMIP_ICMP6_ND_OPT_SLLA);
        len += NET_ND_LLAO_LEN;
    }
    const uint8_t *const nonce = IDEMIP_DAD_IO(n->u.dad[0])->nonce;
    if (dad && nonce != NULL)
    {
        msg[len] = (uint8_t)IDEMIP_ICMP6_ND_OPT_NONCE;
        msg[len + 1u] = (uint8_t)((IDEMIP_DAD_NONCE_LEN + IDEMIP_ICMP6_ND_OPT_HDR_LEN) / 8u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + len + IDEMIP_ICMP6_ND_OPT_HDR_LEN, .src = nonce,
                   .bytes = IDEMIP_DAD_NONCE_LEN);
        len += IDEMIP_DAD_NONCE_LEN + IDEMIP_ICMP6_ND_OPT_HDR_LEN;
    }
    net6_cksum_put(msg + 2u, net6_cksum(msg, len, src, dst, IDEMIP_IP6_NH_ICMPV6));
    (void)net6_post(n, src, dst, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, 0u, len, dst_mac);
}

// RFC 4861 sec 7.2.4: a Neighbor Advertisement for @p target, an address of interface 0, to @p dst at @p mac. It
// carries the Target Link-Layer Address option, and the flags @p flags. An answer to a unicast source sets the
// Solicited flag and the Override flag (sec 7.2.4). An unsolicited one of RFC 9131 sec 6.1.2 sets neither.
static void net6_na_send(struct IdemipNetStorage *n, const uint8_t *target, const uint8_t *dst, const uint8_t *mac,
                         uint8_t flags)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || !net_tx_hold(n))
    {
        return;
    }
    uint8_t *const msg = n->transmit + NET_IP6_OFF;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .bytes = IDEMIP_ICMP6_NA_HDR_LEN, .val = 0u);
    idemip_icmp6_hdr_write(msg, (uint8_t)IDEMIP_ICMP6_NEIGHBOR_ADVERT, 0u);
    msg[4] = flags;
    net6_copy(msg + 8u, target);
    net6_llao_put(ni, msg + IDEMIP_ICMP6_NA_HDR_LEN, IDEMIP_ICMP6_ND_OPT_TLLA);
    const size_t len = IDEMIP_ICMP6_NA_HDR_LEN + NET_ND_LLAO_LEN;
    net6_cksum_put(msg + 2u, net6_cksum(msg, len, target, dst, IDEMIP_IP6_NH_ICMPV6));
    (void)net6_post(n, target, dst, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, 0u, len, mac);
}

// RFC 4861 sec 6.3.7: one Router Solicitation to the all-routers group, with the Source Link-Layer Address option.
// The ND unit sets when each one is due.
static void net6_rs_send(struct IdemipNetStorage *n)
{
    const NetifIo *const ni = net_netif(n);
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    if (ni == NULL || !net6_source(n, s_net6_all_routers, src) || !net_tx_hold(n))
    {
        return;
    }
    uint8_t *const msg = n->transmit + NET_IP6_OFF;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .bytes = IDEMIP_ICMP6_RS_HDR_LEN, .val = 0u);
    idemip_icmp6_hdr_write(msg, (uint8_t)IDEMIP_ICMP6_ROUTER_SOLICIT, 0u);
    net6_llao_put(ni, msg + IDEMIP_ICMP6_RS_HDR_LEN, IDEMIP_ICMP6_ND_OPT_SLLA);
    const size_t len = IDEMIP_ICMP6_RS_HDR_LEN + NET_ND_LLAO_LEN;
    net6_cksum_put(msg + 2u, net6_cksum(msg, len, src, s_net6_all_routers, IDEMIP_IP6_NH_ICMPV6));
    uint8_t mac[IDEMIP_MAC_LEN];
    net6_group_mac(n, s_net6_all_routers, mac);
    (void)net6_post(n, src, s_net6_all_routers, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, 0u, len, mac);
}

// RFC 2710 sec 3: each MLD message goes from a link-local source address, for a group of any scope. RFC 3590 sec 4:
// where the interface holds no valid link-local address, the source is the unspecified address.
static void net6_mld_source(const struct IdemipNetStorage *net, uint8_t *out)
{
    if (!net6_link_local(net, out))
    {
        net6_copy(out, s_net6_unspecified);
    }
}

// RFC 2710 sec 3 and sec 4: one Multicast Listener Report for @p group, to the group. It has a Hop Limit of 1 and the
// Router Alert option, and goes from the source of net6_mld_source.
static void net6_mld_report(struct IdemipNetStorage *n, const uint8_t *group)
{
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    net6_mld_source(n, src);
    if (!net_tx_hold(n))
    {
        return;
    }
    uint8_t *const hbh = n->transmit + NET_IP6_OFF;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hbh, .src = s_net6_mld_hbh, .bytes = NET_MLD_HBH_LEN);
    uint8_t *const msg = hbh + NET_MLD_HBH_LEN;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .bytes = IDEMIP_ICMP6_MLD_MSG_LEN, .val = 0u);
    idemip_icmp6_hdr_write(msg, (uint8_t)IDEMIP_ICMP6_MLD_REPORT, 0u);
    net6_copy(msg + 8u, group);
    net6_cksum_put(msg + 2u, net6_cksum(msg, IDEMIP_ICMP6_MLD_MSG_LEN, src, group, IDEMIP_IP6_NH_ICMPV6));
    uint8_t mac[IDEMIP_MAC_LEN];
    net6_group_mac(n, group, mac);
    (void)net6_post(n, src, group, IDEMIP_IP6_NH_HOPOPT, 1u, 0u, NET_MLD_HBH_LEN + IDEMIP_ICMP6_MLD_MSG_LEN, mac);
}

// RFC 3810 sec 5.2: the Version 2 Multicast Listener Reports that the MLD unit owes, to FF02::16. Each one has a Hop
// Limit of 1 and the Router Alert option, and goes from the source of net6_mld_source. Where one Report cannot hold
// the response to a General Query, the unit sets 'more', and the next Report holds the remainder.
static void net6_mld_v2(struct IdemipNetStorage *n)
{
    Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    net6_mld_source(n, src);
    do
    {
        if (!net_tx_hold(n))
        {
            return;
        }
        uint8_t *const hbh = n->transmit + NET_IP6_OFF;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hbh, .src = s_net6_mld_hbh, .bytes = NET_MLD_HBH_LEN);
        uint8_t *const msg = hbh + NET_MLD_HBH_LEN;
        // RFC 3810 sec 5.2.15: the MTU of the link less the two headers bounds a Report.
        mi->write_args =
            (Mld6WriteArgs){.out = msg, .cap = (size_t)net6_link_mtu(n) - IDEMIP_IPV6_HDR_LEN - NET_MLD_HBH_LEN};
        Mld6.write(n->u.mld6);
        if (mi->status != IDEMIP_OK)
        {
            return;
        }
        net6_cksum_put(msg + 2u, net6_cksum(msg, mi->out_len, src, mi->dest, IDEMIP_IP6_NH_ICMPV6));
        uint8_t mac[IDEMIP_MAC_LEN];
        net6_group_mac(n, mi->dest, mac);
        (void)net6_post(n, src, mi->dest, IDEMIP_IP6_NH_HOPOPT, 1u, 0u, NET_MLD_HBH_LEN + mi->out_len, mac);
    } while (mi->more);
}

// RFC 4862 sec 5.4.2: joins the group @p group, and sends the report that the MLD unit owes for it. That is an MLDv1
// Report in the compatibility mode of RFC 3810 sec 8.2.1, and an MLDv2 State Change Report otherwise.
static void net6_join(struct IdemipNetStorage *n, const uint8_t *group)
{
    Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
    mi->group_args = (Mld6GroupArgs){
        .group = group, .now_ms = n->now_ms, .rand = protocore_platform_rand_u32(), .netif = 0u, .done_always = 0u};
    Mld6.join(n->u.mld6);
    if (mi->status == IDEMIP_OK && mi->send_report)
    {
        net6_mld_report(n, group);
    }
    if (mi->status == IDEMIP_OK && mi->send_v2)
    {
        net6_mld_v2(n);
    }
}

// RFC 4861 sec 6.3.4: the RetransTimer of interface 0, which the last Router Advertisement set. Before one, and after a
// reset, it is 0, and sec 10 gives the default, RETRANS_TIMER.
static uint32_t net6_retrans_ms(const struct IdemipNetStorage *net)
{
    return net->retrans6_ms != 0u ? net->retrans6_ms : (uint32_t)IDEMIP_ND6_RETRANS_TIMER_MS;
}

static void net_dhcp6_duplicate(struct IdemipNetStorage *n, const uint8_t *addr);
static void net_dhcp6_want(struct IdemipNetStorage *n, embed_bool managed, embed_bool other);
#if !PROTOCORE_NET_IID_EUI64
static void net6_iid_retry(struct IdemipNetStorage *n, const uint8_t *target);
#endif

// The state of @p addr by its preferred lifetime in the SLAAC unit (RFC 4862 sec 5.5.4). An address that no prefix
// formed has the preferred state.
static IdemIpNetifAddr6State net6_lifetime_state(const struct IdemipNetStorage *n, const uint8_t *addr)
{
    SlaacIo *const si = IDEMIP_SLAAC_IO(n->u.slaac[0]);
    si->addr_args.addr = addr;
    Slaac.find(n->u.slaac[0]);
    return (si->status == IDEMIP_OK && si->state == IDEMIP_SLAAC_ADDR_DEPRECATED) ? IDEMIP_NETIF_ADDR6_DEPRECATED
                                                                                  : IDEMIP_NETIF_ADDR6_PREFERRED;
}

// The work that one event of the DAD unit asks for. That is the solicitation it owes, the join of the solicited-node
// group, and the state of the address once the procedure ends (RFC 4862 sec 5.4).
static void net6_dad_event(struct IdemipNetStorage *n)
{
    const DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    if (dd->target == NULL)
    {
        return;
    }
    uint8_t target[IDEMIP_IP6_ADDR_LEN];
    net6_copy(target, dd->target);
    if (dd->join)
    {
        uint8_t group[IDEMIP_IP6_ADDR_LEN];
        net6_copy(group, dd->solicited);
        net6_join(n, group);
    }
    if (IDEMIP_DAD_IO(n->u.dad[0])->send_ns)
    {
        net6_ns_send(n, target, EMBED_TRUE, NULL);
    }
    if (IDEMIP_DAD_IO(n->u.dad[0])->unique)
    {
        net6_addr_put(n, target, net6_lifetime_state(n, target));
        // RFC 4861 sec 6.3.7: the Router Solicitations start once the host has an address to send them from. DAD ran
        // a random delay since the link came up. Thus the first one goes at once. The ND unit stops them at a Router
        // Advertisement with a Router Lifetime that is not 0.
        if (idemip_ip6_addr_type(target) == IDEMIP_IP6_TYPE_LINK_LOCAL)
        {
            Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
            nd->tick_args.now_ms = n->now_ms;
            nd->tick_args.rand = protocore_platform_rand_u32();
            nd->solicit_args.delayed = EMBED_TRUE;
            Nd6.solicit_start(n->u.nd6[0]);
        }
        // RFC 3810 sec 5.2.13: the reports before this went from the unspecified address. The MLD unit sets each
        // group of the interface due again, and the pass sends the new reports from the link-local address.
        if (idemip_ip6_addr_type(target) == IDEMIP_IP6_TYPE_LINK_LOCAL)
        {
            Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
            mi->group_args = (Mld6GroupArgs){.now_ms = n->now_ms, .netif = 0u};
            Mld6.resend(n->u.mld6);
        }
    }
    else if (IDEMIP_DAD_IO(n->u.dad[0])->duplicate)
    {
        net6_addr_put(n, target, IDEMIP_NETIF_ADDR6_DUPLICATE);
        net_dhcp6_duplicate(n, target);
#if !PROTOCORE_NET_IID_EUI64
        // The retry starts DAD on the next address, which runs its own first event. A duplicate sends no
        // advertisement. Thus nothing below is due for this one.
        net6_iid_retry(n, target);
        return;
#endif
    }
    // RFC 9131 sec 6.1.2: an unsolicited Neighbor Advertisement for a new address that is not link-local goes to the
    // all-routers group, from that address. The host is no router, and the address is in the preferred state. Thus the
    // R, S and O flags are all clear. The DAD unit sets when each one is due.
    if (IDEMIP_DAD_IO(n->u.dad[0])->send_na)
    {
        uint8_t mac[IDEMIP_MAC_LEN];
        net6_group_mac(n, s_net6_all_routers, mac);
        net6_na_send(n, target, s_net6_all_routers, mac, 0u);
    }
}

// The address @p addr leaves interface 0. The DAD unit keeps an entry for each address after its procedure ends. Thus
// the entry goes too, and the DAD unit has room for the next address.
static void net6_addr_drop(struct IdemipNetStorage *n, const uint8_t *addr)
{
    uint8_t own[IDEMIP_IP6_ADDR_LEN];
    net6_copy(own, addr);
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->addr6_args.addr = own;
    ni->addr6_args.index = 0u;
    Netif.remove_addr6(n->u.netif);
    DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    dd->addr_args.addr = own;
    Dad.stop(n->u.dad[0]);
}

// RFC 4862 sec 5.4: gives interface 0 the tentative address @p addr, and starts Duplicate Address Detection on it.
// Where @p delay is EMBED_TRUE, the first solicitation waits for the random delay of sec 5.4.2. The first address of
// a link takes that delay. @p hw_derived tells sec 5.4.5 that the interface identifier comes from the hardware
// address. An address that a DHCPv6 server assigns does not.
static void net6_addr_begin(struct IdemipNetStorage *n, const uint8_t *addr, embed_bool delay, embed_bool hw_derived)
{
    uint8_t own[IDEMIP_IP6_ADDR_LEN];
    net6_copy(own, addr);
    net6_addr_put(n, own, IDEMIP_NETIF_ADDR6_TENTATIVE);
    DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    // RFC 4862 sec 5.4: DAD runs again each time the interface comes up. The DAD unit refuses an address that it
    // holds. Thus the entry of an earlier procedure on the address goes first. Where it holds none, the stop refuses.
    dd->addr_args.addr = own;
    Dad.stop(n->u.dad[0]);
    dd->start_args = (DadStartArgs){.addr = own,
                                    .retrans_ms = net6_retrans_ms(n),
                                    .rand = protocore_platform_rand_u32(),
                                    .now_ms = n->now_ms,
                                    .delay = delay,
                                    .hw_derived = hw_derived,
                                    .anycast = EMBED_FALSE};
    Dad.start(n->u.dad[0]);
    if (dd->status == IDEMIP_OK)
    {
        net6_dad_event(n);
    }
}

#if !PROTOCORE_NET_IID_EUI64
/** @brief The prefix FE80::/64 of each link-local address (RFC 4291 sec 2.5.6). */
static const uint8_t s_net6_link_local[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u};

/** @brief The length of that prefix, and of each prefix that SLAAC forms an address in over Ethernet (RFC 2464 sec 4).
 */
#define NET6_PREFIX_LEN 64u

/** @brief The path of the key file in the mounted store. */
#define NET6_IID_KEY_PATH "/" PROTOCORE_NET_IID_KEY_FILE

// RFC 7217 sec 5: the secret key that the mounted store keeps, into @p key. False where the mount seam holds no store,
// or where the file holds no whole key. The stack is in each image, and the span of the file system accessor is static
// RAM. Thus the two calls on the key use the store of the mount seam directly.
static embed_bool net6_iid_key_load(uint8_t *key)
{
    Mnt.active(NULL);
    const protocore_mnt_backend *const store = MntV.backend;
    if (store == NULL || store->size(NET6_IID_KEY_PATH) != (long)IDEMIP_IID_SECRET_BYTES)
    {
        return EMBED_FALSE;
    }
    const int file = store->open(NET6_IID_KEY_PATH, PROTOCORE_MNT_READ);
    if (file < 0)
    {
        return EMBED_FALSE;
    }
    size_t total = 0u;
    int taken = 1;
    while (taken > 0 && total < IDEMIP_IID_SECRET_BYTES)
    {
        taken = store->read(file, key + total, IDEMIP_IID_SECRET_BYTES - total);
        // Explicit cast widens a count above zero
        total += (taken > 0) ? (size_t)taken : 0u;
    }
    store->close(file);
    return (embed_bool)(total == IDEMIP_IID_SECRET_BYTES);
}

// RFC 7217 sec 5: the mounted store keeps the secret key @p key. False where the mount seam holds no store, or where
// the store refuses the file.
static embed_bool net6_iid_key_store(const uint8_t *key)
{
    Mnt.active(NULL);
    const protocore_mnt_backend *const store = MntV.backend;
    if (store == NULL)
    {
        return EMBED_FALSE;
    }
    const int file = store->open(NET6_IID_KEY_PATH, PROTOCORE_MNT_WRITE);
    if (file < 0)
    {
        return EMBED_FALSE;
    }
    size_t total = 0u;
    int taken = 1;
    while (taken > 0 && total < IDEMIP_IID_SECRET_BYTES)
    {
        taken = store->write(file, key + total, IDEMIP_IID_SECRET_BYTES - total);
        // Explicit cast widens a count above zero
        total += (taken > 0) ? (size_t)taken : 0u;
    }
    store->close(file);
    return (embed_bool)(total == IDEMIP_IID_SECRET_BYTES);
}

// RFC 7217 sec 5 and RFC 8981 sec 3.3.2: Iid takes its two secret keys, once for each start of the stack. The stable
// key comes from the mounted store. Where the store holds none, the CSPRNG gives one, and the store keeps it. Where the
// mount seam holds no store, that key serves this boot, and the pass gives it to a store that a later mount brings. The
// temporary key is new at each boot. False where the secure pool or the seed refuses.
static embed_bool net6_iid_seed(struct IdemipNetStorage *n)
{
    if (n->iid_seeded)
    {
        return EMBED_TRUE;
    }
    // The two keys are a working set of this call. The release zeroes them on each path out.
    uint8_t *const keys = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(2u * IDEMIP_IID_SECRET_BYTES,
                                                                                   protocore_secure_owner());
    if (keys == NULL)
    {
        return EMBED_FALSE;
    }
    uint8_t *const stable = keys;
    uint8_t *const temporary = keys + IDEMIP_IID_SECRET_BYTES;
    const embed_bool loaded = net6_iid_key_load(stable);
    if (!loaded && n->iid_key != NULL)
    {
        // A start of the stack after the first, in the same boot, takes the key of this boot again
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = stable, .src = n->iid_key, .bytes = IDEMIP_IID_SECRET_BYTES);
    }
    else if (!loaded)
    {
        protocore_platform_rand_fill(stable, IDEMIP_IID_SECRET_BYTES);
        if (!net6_iid_key_store(stable))
        {
            // The key outlives this call until a store keeps it. Nothing else holds that lifetime. Thus the cell is
            // persistent, and its release zeroes it. With no cell, the key serves this start and no store keeps it.
            n->iid_key = (uint8_t *)protocore_secure_guard()->persistent_buf_alloc(IDEMIP_IID_SECRET_BYTES,
                                                                                   protocore_secure_owner());
            if (n->iid_key != NULL)
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->iid_key, .src = stable, .bytes = IDEMIP_IID_SECRET_BYTES);
            }
        }
    }
    protocore_platform_rand_fill(temporary, IDEMIP_IID_SECRET_BYTES);
    IidIo *const io = IDEMIP_IID_IO(n->u.iid);
    io->seed_args = (IidSeedArgs){.stable_key = stable, .temporary_key = temporary};
    Iid.seed(n->u.iid);
    io->seed_args = (IidSeedArgs){0};
    n->iid_seeded = (embed_bool)(io->status == IDEMIP_OK);
    protocore_secure_guard()->buf_release(keys, protocore_secure_owner());
    return n->iid_seeded;
}

// RFC 7217 sec 5: a store that a mount brings after the seed keeps the key of this boot. The release zeroes the copy.
static void net6_iid_key_keep(struct IdemipNetStorage *n)
{
    if (n->iid_key == NULL || !net6_iid_key_store(n->iid_key))
    {
        return;
    }
    protocore_secure_guard()->buf_release(n->iid_key, protocore_secure_owner());
    n->iid_key = NULL;
}

// The row of @p prefix of @p prefix_len bits in the DAD_Counter table, or NULL where it has none. The compare reads
// only the bits of the prefix. Thus an address in the prefix finds the row too.
static NetIidTry *net6_iid_try_of(struct IdemipNetStorage *n, const uint8_t *prefix, uint8_t prefix_len)
{
    for (uint8_t row = 0u; row < n->iid_try_count; row++)
    {
        NetIidTry *const t = &n->iid_tries[row];
        if (t->prefix_len == prefix_len && idemip_ip6_addr_prefix_eq(t->prefix, prefix, prefix_len))
        {
            return t;
        }
    }
    return NULL;
}

// RFC 7217 sec 5: the interface identifier of interface 0 in @p prefix of @p prefix_len bits, from the DAD_Counter of
// the prefix. Net_Iface is the MAC of the interface: sec 5 needs a stable identifier for each interface. The
// DAD_Counter that formed the identifier goes into @p used. Iid steps it past a reserved identifier. NULL where Iid
// refuses.
static const uint8_t *net6_iid_form(struct IdemipNetStorage *n, const uint8_t *prefix, uint8_t prefix_len,
                                    uint8_t dad_counter, uint8_t *used)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || !net6_iid_seed(n))
    {
        return NULL;
    }
    IidIo *const io = IDEMIP_IID_IO(n->u.iid);
    io->gen_args = (IidGenArgs){.prefix = prefix,
                                .net_iface = ni->hwaddr,
                                .prefix_len = prefix_len,
                                .net_iface_len = (uint8_t)IDEMIP_MAC_LEN,
                                .dad_counter = dad_counter};
    Iid.stable(n->u.iid);
    if (io->status != IDEMIP_OK)
    {
        return NULL;
    }
    *used = io->dad_counter;
    return io->iid;
}

// The interface identifier of interface 0 in @p prefix: the one that the DAD_Counter of the prefix forms.
static const uint8_t *net6_iid_of(struct IdemipNetStorage *n, const uint8_t *prefix, uint8_t prefix_len)
{
    const NetIidTry *const row = net6_iid_try_of(n, prefix, prefix_len);
    uint8_t used = 0u;
    return net6_iid_form(n, prefix, prefix_len, row != NULL ? row->dad_counter : 0u, &used);
}

// RFC 7217 sec 6: DAD found @p target a duplicate. The prefix takes the next DAD_Counter, up to
// IDEMIP_IID_IDGEN_RETRIES, and the duplicate leaves the interface and the list of SLAAC. A link-local address forms
// again at once and starts DAD. A global address forms again from the next Router Advertisement of its prefix, which
// carries the lifetimes. Past the limit, or with a full table, the duplicate stays, as RFC 4862 sec 5.4.5 leaves it.
// An address that SLAAC did not form, as one of DHCPv6 is, stays as it is.
static void net6_iid_retry(struct IdemipNetStorage *n, const uint8_t *target)
{
    SlaacIo *const si = IDEMIP_SLAAC_IO(n->u.slaac[0]);
    si->addr_args = (SlaacAddrArgs){.addr = target};
    Slaac.find(n->u.slaac[0]);
    if (si->status != IDEMIP_OK || si->temporary)
    {
        return;
    }
    // SLAAC keeps a link-local address under FE80::/10. Its identifier came from FE80::/64, as net6_link_up forms it.
    const embed_bool link_local = (embed_bool)(idemip_ip6_addr_type(target) == IDEMIP_IP6_TYPE_LINK_LOCAL);
    const uint8_t *const prefix = link_local ? s_net6_link_local : target;
    const uint8_t prefix_len = link_local ? (uint8_t)NET6_PREFIX_LEN : si->prefix_len;
    NetIidTry *row = net6_iid_try_of(n, prefix, prefix_len);
    uint8_t used = 0u;
    if (net6_iid_form(n, prefix, prefix_len, row != NULL ? row->dad_counter : 0u, &used) == NULL ||
        used >= (uint8_t)IDEMIP_IID_IDGEN_RETRIES)
    {
        return;
    }
    if (row == NULL)
    {
        if (n->iid_try_count >= (uint8_t)IDEMIP_IP6_ADDRESSES)
        {
            return;
        }
        row = &n->iid_tries[n->iid_try_count];
        n->iid_try_count++;
        net6_copy(row->prefix, prefix);
        row->prefix_len = prefix_len;
    }
    // Explicit cast keeps the counter in its octet, which the test above holds below IDEMIP_IID_IDGEN_RETRIES
    const uint8_t next = (uint8_t)(used + 1u);
    const uint8_t *const iid = net6_iid_form(n, prefix, prefix_len, next, &used);
    row->dad_counter = used;
    si->addr_args = (SlaacAddrArgs){.addr = target};
    Slaac.remove(n->u.slaac[0]);
    net6_addr_drop(n, target);
    if (iid == NULL || !link_local)
    {
        return;
    }
    si->link_local_args = (SlaacLinkLocalArgs){.iid = iid, .iid_bits = (uint8_t)(IDEMIP_IID_LEN * 8u)};
    Slaac.link_local(n->u.slaac[0]);
    if (si->status != IDEMIP_OK)
    {
        return;
    }
    uint8_t addr[IDEMIP_IP6_ADDR_LEN];
    net6_copy(addr, si->addr);
    net6_addr_begin(n, addr, EMBED_FALSE, EMBED_FALSE);
}
#endif

// RFC 4862 sec 5.3: the link-local address of interface 0, formed from its interface identifier when the link comes
// up. RFC 4291 sec 2.8: the host joins the all-nodes group, which Dispatch receives with no table entry.
static void net6_link_up(struct IdemipNetStorage *n)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL)
    {
        return;
    }
#if PROTOCORE_NET_IID_EUI64
    Ethip6Io *const ei = IDEMIP_ETHIP6_IO(n->u.ethip6);
    ei->mac_args.mac = ni->hwaddr;
    Ethip6.eui64(n->u.ethip6);
    if (ei->status != IDEMIP_OK)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->iid, .src = ei->iid, .bytes = IDEMIP_ETHIP6_IID_LEN);
    const uint8_t *const iid = n->iid;
#else
    const uint8_t *const iid = net6_iid_of(n, s_net6_link_local, NET6_PREFIX_LEN);
    if (iid == NULL)
    {
        return;
    }
#endif
    SlaacIo *const si = IDEMIP_SLAAC_IO(n->u.slaac[0]);
    si->link_local_args = (SlaacLinkLocalArgs){.iid = iid, .iid_bits = (uint8_t)(IDEMIP_ETHIP6_IID_LEN * 8u)};
    Slaac.link_local(n->u.slaac[0]);
    if (si->status != IDEMIP_OK)
    {
        return;
    }
    n->v6_up = EMBED_TRUE;
    uint8_t addr[IDEMIP_IP6_ADDR_LEN];
    net6_copy(addr, si->addr);
    // RFC 4862 sec 5.4.5 disables the interface at a duplicate only where the identifier comes from the hardware
    net6_addr_begin(n, addr, EMBED_TRUE, (embed_bool)PROTOCORE_NET_IID_EUI64);
}

// Parks the frame of @p len octets in the kept buffer until Neighbor Discovery resolves @p hop (RFC 4861 sec 7.2.2).
// The latest frame to one hop takes the place of an older one. False where each record holds a frame for another hop.
static embed_bool net6_park(struct IdemipNetStorage *n, const uint8_t *hop, size_t len)
{
    NetHopWait *slot = NULL;
    uint16_t i = 0u;
    while (i < NET_HOP_WAITS && slot == NULL)
    {
        if (n->hop_wait[i].waiting && n->hop_wait[i].v6 && net6_same(n->hop_wait[i].hop6, hop))
        {
            slot = &n->hop_wait[i];
        }
        i++;
    }
    i = 0u;
    while (i < NET_HOP_WAITS && slot == NULL)
    {
        if (!n->hop_wait[i].waiting)
        {
            slot = &n->hop_wait[i];
            slot->tries = 0u;
        }
        i++;
    }
    if (slot == NULL || len > IDEMIP_DMA_FRAME_MAX)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = net_hop_frame(n, slot), .src = n->transmit, .bytes = len);
    slot->waiting = EMBED_TRUE;
    slot->v6 = EMBED_TRUE;
    // Explicit cast narrows the length, which the test above holds at IDEMIP_DMA_FRAME_MAX
    slot->len = (uint16_t)len;
    net6_copy(slot->hop6, hop);
    return EMBED_TRUE;
}

// The cached link-layer address of the neighbor @p hop, into @p mac. RFC 4861 sec 7.3.3: a packet to a STALE
// neighbor moves it to DELAY. RFC 7048 sec 3: a packet to an UNREACHABLE neighbor keeps its multicast solicitations
// on. False where the cache has no address for it.
static embed_bool net6_neighbor_mac(const struct IdemipNetStorage *n, const uint8_t *hop, uint8_t *mac)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
    nd->tick_args.now_ms = n->now_ms;
    nd->neighbor_args.addr = hop;
    Nd6.neighbor_find(n->u.nd6[0]);
    if (nd->status != IDEMIP_OK || nd->lladdr == NULL || nd->state == IDEMIP_ND6_INCOMPLETE)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = nd->lladdr, .bytes = IDEMIP_MAC_LEN);
    if (nd->state == IDEMIP_ND6_STALE || nd->state == IDEMIP_ND6_UNREACHABLE)
    {
        nd->neighbor_args.index = nd->neighbor;
        Nd6.neighbor_used(n->u.nd6[0]);
    }
    return EMBED_TRUE;
}

// RFC 4861 sec 5.2: the next hop toward @p dst, into @p hop. A link-local destination and one that a prefix of the
// Prefix List covers are on the link. RFC 4191 sec 3.2 sends each other one to the router of the longest route that
// matches, by preference and then by reachability. RFC 8028 sec 3 puts a router that advertised a prefix of @p src
// first. @p src is NULL where the caller has no source yet. False where the ND unit knows no route and no default
// router.
//
// The ND unit can skip a router that is not reachable. That router gets the probe of sec 3.5 in the next pass. The
// transmit buffer holds the frame of this call until then.
static embed_bool net6_next_hop(struct IdemipNetStorage *n, const uint8_t *src, const uint8_t *dst, uint8_t *hop)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
    nd->tick_args.now_ms = n->now_ms;
    if (idemip_ip6_addr_type(dst) == IDEMIP_IP6_TYPE_LINK_LOCAL)
    {
        net6_copy(hop, dst);
        return EMBED_TRUE;
    }
    nd->prefix_args = (Nd6PrefixArgs){.prefix = dst};
    Nd6.prefix_on_link(n->u.nd6[0]);
    if (nd->status == IDEMIP_OK && nd->on_link)
    {
        net6_copy(hop, dst);
        return EMBED_TRUE;
    }
    nd->router_args.dst = dst;
    nd->router_args.src = src;
    // RFC 4311 sec 2: equivalent routers divide the destinations. Without the key, a remote node can predict the
    // choice.
    nd->router_args.share_key = n->router_share_key;
    Nd6.router_select(n->u.nd6[0]);
    if (nd->status == IDEMIP_OK && nd->probe && nd->target != NULL)
    {
        net6_copy(n->router_probe6, nd->target);
        n->router_probe6_due = EMBED_TRUE;
    }
    if (nd->status != IDEMIP_OK || nd->next_hop == NULL)
    {
        return EMBED_FALSE;
    }
    net6_copy(hop, nd->next_hop);
    return EMBED_TRUE;
}

// Puts the IPv6 header and the Ethernet header in front of the @p payload_len octets at NET_IP6_OFF of the kept
// transmit buffer. Then it sends the frame toward @p dst. An unresolved hop parks the frame and gets a solicitation
// (RFC 4861 sec 7.2.2). False where no route names a hop, or the frame cannot wait.
static embed_bool net6_send(struct IdemipNetStorage *n, const uint8_t *src, const uint8_t *dst, uint8_t nh,
                            uint8_t tclass, size_t payload_len)
{
    if (n->transmit == NULL)
    {
        return EMBED_FALSE;
    }
    const uint8_t hop_limit = n->hop_limit6 != 0u ? n->hop_limit6 : (uint8_t)NET_IP6_HOP_LIMIT;
    uint8_t mac[IDEMIP_MAC_LEN];
    if (idemip_ip6_addr_type(dst) == IDEMIP_IP6_TYPE_MULTICAST)
    {
        net6_group_mac(n, dst, mac);
        return net6_post(n, src, dst, nh, hop_limit, tclass, payload_len, mac);
    }
    uint8_t hop[IDEMIP_IP6_ADDR_LEN];
    if (!net6_next_hop(n, src, dst, hop))
    {
        return EMBED_FALSE;
    }
    if (net6_neighbor_mac(n, hop, mac))
    {
        return net6_post(n, src, dst, nh, hop_limit, tclass, payload_len, mac);
    }
    // The frame waits with an Ethernet destination that the resolution writes. The solicitation goes out after the
    // park, in a buffer of its own, since the park moves the frame out of the kept buffer.
    static const uint8_t none[IDEMIP_MAC_LEN] = {0u};
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL)
    {
        return EMBED_FALSE;
    }
    uint8_t *const frame = n->transmit;
    // Explicit cast narrows the length, which IDEMIP_ETH_MAX_PAYLOAD holds below 65536
    const IdemIpIp6BuildArgs fields = {.src = src,
                                       .dst = dst,
                                       .flow_label = 0u,
                                       .payload_len = (uint16_t)payload_len,
                                       .traffic_class = tclass,
                                       .next_hdr = nh,
                                       .hop_limit = hop_limit};
    idemip_ip6_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    idemip_eth_build(frame, none, ni->hwaddr, IDEMIP_ETHERTYPE_IPV6);
    const size_t frame_len = IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, IDEMIP_IPV6_HDR_LEN + payload_len);
    if (!net6_park(n, hop, frame_len))
    {
        return EMBED_FALSE;
    }
    // RFC 4861 sec 7.2.2: the entry starts in the INCOMPLETE state, and a solicitation goes to the solicited-node
    // group.
    Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
    nd->neighbor_args = (Nd6NeighborArgs){.addr = hop,
                                          .lladdr = NULL,
                                          .state = IDEMIP_ND6_INCOMPLETE,
                                          .is_router = EMBED_FALSE,
                                          .solicited = EMBED_FALSE,
                                          .override = EMBED_FALSE,
                                          .index = 0u};
    nd->neighbor_args.addr = hop;
    Nd6.neighbor_find(n->u.nd6[0]);
    if (nd->status != IDEMIP_OK)
    {
        nd->neighbor_args.addr = hop;
        Nd6.neighbor_set(n->u.nd6[0]);
    }
    for (uint16_t i = 0u; i < NET_HOP_WAITS; i++)
    {
        NetHopWait *const slot = &n->hop_wait[i];
        if (slot->waiting && slot->v6 && net6_same(slot->hop6, hop) && slot->tries == 0u)
        {
            slot->tries = 1u;
            slot->asked = n->now_ms;
            net6_ns_send(n, hop, EMBED_FALSE, NULL);
        }
    }
    return EMBED_TRUE;
}

// Sends the parked frame of @p slot to @p mac. The frame stays parked where the driver has no free buffer.
static void net6_parked_send(struct IdemipNetStorage *n, NetHopWait *slot, const uint8_t *mac)
{
    if (net_tx_hold(n))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->transmit, .src = net_hop_frame(n, slot), .bytes = slot->len);
        // The destination address is the first field of the Ethernet header (RFC 894).
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->transmit, .src = mac, .bytes = IDEMIP_MAC_LEN);
        if (net_tx_post(n, slot->len))
        {
            slot->waiting = EMBED_FALSE;
        }
    }
}

// The hop of @p slot did not answer. Its frame drops, and the INCOMPLETE entry of the hop goes.
static void net6_parked_fail(const struct IdemipNetStorage *n, NetHopWait *slot)
{
    slot->waiting = EMBED_FALSE;
    Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
    nd->neighbor_args.addr = slot->hop6;
    Nd6.neighbor_find(n->u.nd6[0]);
    if (nd->status == IDEMIP_OK && nd->state == IDEMIP_ND6_INCOMPLETE)
    {
        nd->neighbor_args.index = nd->neighbor;
        Nd6.neighbor_remove(n->u.nd6[0]);
    }
}

// Sends each parked frame whose hop Neighbor Discovery resolved. RFC 4861 sec 7.2.2: a hop that does not answer
// MAX_MULTICAST_SOLICIT solicitations, RetransTimer apart, fails, and its frame drops.
static void net6_flush(struct IdemipNetStorage *n)
{
    for (uint16_t i = 0u; i < NET_HOP_WAITS; i++)
    {
        NetHopWait *const slot = &n->hop_wait[i];
        if (!slot->waiting || !slot->v6)
        {
            continue;
        }
        uint8_t mac[IDEMIP_MAC_LEN];
        const embed_bool due = (embed_bool)((n->now_ms - slot->asked) >= net6_retrans_ms(n));
        if (net6_neighbor_mac(n, slot->hop6, mac))
        {
            net6_parked_send(n, slot, mac);
        }
        else if (due && slot->tries >= NET_ND_SOLICITS)
        {
            net6_parked_fail(n, slot);
        }
        else if (due)
        {
            slot->tries++;
            slot->asked = n->now_ms;
            net6_ns_send(n, slot->hop6, EMBED_FALSE, NULL);
        }
    }
}

// The option of @p type in the @p len octets of options at @p opts, or NULL. Dispatch checked that each option has a
// length above zero (RFC 4861 sec 4.6). Thus the walk steps by each length.
static const uint8_t *net6_opt(const uint8_t *opts, size_t len, uint8_t type)
{
    size_t at = 0u;
    while (at + IDEMIP_ICMP6_ND_OPT_HDR_LEN <= len)
    {
        const size_t step = idemip_icmp6_nd_opt_len(opts + at);
        if (step == 0u || step > len - at)
        {
            return NULL;
        }
        if (idemip_icmp6_nd_opt_type(opts + at) == type)
        {
            return opts + at;
        }
        at += step;
    }
    return NULL;
}

// The 32-bit field in network order at @p at.
static uint32_t net6_rd32(const uint8_t *at)
{
    return ((uint32_t)at[0] << 24) | ((uint32_t)at[1] << 16) | ((uint32_t)at[2] << 8) | at[3];
}

// RFC 4861 sec 7.2.3 and RFC 4862 sec 5.4.3: one Neighbor Solicitation.
static void net6_ns_in(struct IdemipNetStorage *n, const uint8_t *frame, const uint8_t *ip6, const uint8_t *msg,
                       size_t len)
{
    const uint8_t *const target = idemip_icmp6_nd_target(msg);
    const uint8_t *const src = idemip_ip6_src(ip6);
    const embed_bool from_dad = net6_same(src, s_net6_unspecified);
    const uint8_t *const sllao =
        net6_opt(msg + IDEMIP_ICMP6_NS_HDR_LEN, len - IDEMIP_ICMP6_NS_HDR_LEN, IDEMIP_ICMP6_ND_OPT_SLLA);
    // RFC 4861 sec 7.1.1: a node MUST silently discard an NS with a multicast Target Address. An NS from the
    // unspecified address MUST also go, where it carries a Source Link-Layer Address option. The same applies where
    // its destination is not a solicited-node multicast address. Each solicited-node address has the prefix of RFC
    // 4291 sec 2.7.1.
    if (idemip_ip6_addr_type(target) == IDEMIP_IP6_TYPE_MULTICAST)
    {
        return;
    }
    if (from_dad)
    {
        uint8_t group[IDEMIP_IP6_ADDR_LEN];
        net6_solicited(n, target, group);
        if (sllao != NULL || EMBED_CALL(memor.cmp, MemoriaCfg, .src = idemip_ip6_dst(ip6), .other = group,
                                        .bytes = IDEMIP_IP6_SOLICITED_PREFIX_BYTES) != 0)
        {
            return;
        }
    }
    // RFC 7527 sec 4.2: the Nonce option of a solicitation from the unspecified address goes to the DAD unit. That unit
    // knows each nonce that this node sent.
    const uint8_t *const nonce_opt =
        from_dad ? net6_opt(msg + IDEMIP_ICMP6_NS_HDR_LEN, len - IDEMIP_ICMP6_NS_HDR_LEN, IDEMIP_ICMP6_ND_OPT_NONCE)
                 : NULL;
    DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    dd->ns_in_args = (DadNsInArgs){.target = target, .unspecified = from_dad};
    if (nonce_opt != NULL)
    {
        dd->ns_in_args.nonce = nonce_opt + IDEMIP_ICMP6_ND_OPT_HDR_LEN;
        // Explicit cast narrows the option length less its header, which is below 2040 octets, to the octet field.
        dd->ns_in_args.nonce_len = (uint8_t)(idemip_icmp6_nd_opt_len(nonce_opt) - IDEMIP_ICMP6_ND_OPT_HDR_LEN);
    }
    Dad.ns_in(n->u.dad[0]);
    // RFC 7527 sec 4.2: a solicitation that carries a nonce of this node is its own, come back. The node MUST drop it.
    if (dd->looped)
    {
        return;
    }
    if (dd->tentative)
    {
        // RFC 4862 sec 5.4.3: a node "MUST NOT respond to a Neighbor Solicitation for a tentative address".
        if (dd->duplicate)
        {
            net6_dad_event(n);
        }
        return;
    }
    if (!net6_ours(n, target))
    {
        return;
    }
    uint8_t own[IDEMIP_IP6_ADDR_LEN];
    net6_copy(own, target);
    uint8_t mac[IDEMIP_MAC_LEN];
    if (from_dad)
    {
        // RFC 4861 sec 7.2.4: the answer to a solicitation from the unspecified address goes to the all-nodes group.
        net6_group_mac(n, s_net6_all_nodes, mac);
        net6_na_send(n, own, s_net6_all_nodes, mac, (uint8_t)IDEMIP_ICMP6_NA_FLAG_O);
        return;
    }
    // sec 7.2.3: the Source Link-Layer Address option creates or updates the entry of the source, as STALE.
    if (sllao != NULL)
    {
        Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
        nd->tick_args.now_ms = n->now_ms;
        nd->neighbor_args.addr = src;
        Nd6.neighbor_find(n->u.nd6[0]);
        const embed_bool is_router = (embed_bool)(nd->status == IDEMIP_OK && nd->is_router);
        nd->neighbor_args = (Nd6NeighborArgs){.addr = src,
                                              .lladdr = sllao + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR,
                                              .state = IDEMIP_ND6_STALE,
                                              .is_router = is_router,
                                              .solicited = EMBED_FALSE,
                                              .override = EMBED_TRUE,
                                              .index = 0u};
        Nd6.neighbor_set(n->u.nd6[0]);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac,
               .src = sllao != NULL ? sllao + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR : idemip_eth_src(frame),
               .bytes = IDEMIP_MAC_LEN);
    uint8_t to[IDEMIP_IP6_ADDR_LEN];
    net6_copy(to, src);
    net6_na_send(n, own, to, mac, (uint8_t)(IDEMIP_ICMP6_NA_FLAG_O | IDEMIP_ICMP6_NA_FLAG_S));
}

// RFC 4861 sec 7.2.5 and RFC 4862 sec 5.4.4: one Neighbor Advertisement.
static void net6_na_in(struct IdemipNetStorage *n, const uint8_t *ip6, const uint8_t *msg, size_t len)
{
    const uint8_t *const target = idemip_icmp6_nd_target(msg);
    const uint8_t flags = idemip_icmp6_na_flags(msg);
    // RFC 4861 sec 7.1.2: a node MUST silently discard an NA with a multicast Target Address. It MUST also discard an
    // NA to a multicast destination with the Solicited flag set.
    if (idemip_ip6_addr_type(target) == IDEMIP_IP6_TYPE_MULTICAST ||
        (idemip_ip6_addr_type(idemip_ip6_dst(ip6)) == IDEMIP_IP6_TYPE_MULTICAST &&
         (flags & IDEMIP_ICMP6_NA_FLAG_S) != 0u))
    {
        return;
    }
    DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    dd->na_in_args.target = target;
    Dad.na_in(n->u.dad[0]);
    if (dd->status == IDEMIP_OK && dd->duplicate)
    {
        net6_dad_event(n);
        return;
    }
    const uint8_t *const tllao =
        net6_opt(msg + IDEMIP_ICMP6_NA_HDR_LEN, len - IDEMIP_ICMP6_NA_HDR_LEN, IDEMIP_ICMP6_ND_OPT_TLLA);
    Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
    nd->tick_args.now_ms = n->now_ms;
    nd->neighbor_args.addr = target;
    Nd6.neighbor_find(n->u.nd6[0]);
    // sec 7.2.5: an advertisement for which no entry exists is silently discarded.
    if (nd->status != IDEMIP_OK)
    {
        return;
    }
    nd->neighbor_args =
        (Nd6NeighborArgs){.addr = target,
                          .lladdr = tllao != NULL ? tllao + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR : NULL,
                          .state = (flags & IDEMIP_ICMP6_NA_FLAG_S) != 0u ? IDEMIP_ND6_REACHABLE : IDEMIP_ND6_STALE,
                          .is_router = (embed_bool)((flags & IDEMIP_ICMP6_NA_FLAG_R) != 0u),
                          .solicited = (embed_bool)((flags & IDEMIP_ICMP6_NA_FLAG_S) != 0u),
                          .override = (embed_bool)((flags & IDEMIP_ICMP6_NA_FLAG_O) != 0u),
                          .index = 0u};
    Nd6.neighbor_set(n->u.nd6[0]);
    net6_flush(n);
}

// RFC 4861 sec 6.3.4 and RFC 4862 sec 5.5.3: one Router Advertisement. sec 6.1.2: one from a source that is not
// link-local is silently discarded.
static void net6_ra_in(struct IdemipNetStorage *n, const uint8_t *ip6, const uint8_t *msg, size_t len)
{
    const uint8_t *const src = idemip_ip6_src(ip6);
    if (idemip_ip6_addr_type(src) != IDEMIP_IP6_TYPE_LINK_LOCAL)
    {
        return;
    }
    const uint8_t *const opts = msg + IDEMIP_ICMP6_RA_HDR_LEN;
    const size_t opts_len = len - IDEMIP_ICMP6_RA_HDR_LEN;
    const uint8_t *const sllao = net6_opt(opts, opts_len, IDEMIP_ICMP6_ND_OPT_SLLA);
    const uint8_t *const mtu = net6_opt(opts, opts_len, IDEMIP_ICMP6_ND_OPT_MTU);
    Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
    nd->tick_args.now_ms = n->now_ms;
    nd->params_args =
        (Nd6ParamsArgs){.reachable_time_ms = idemip_icmp6_ra_reachable(msg),
                        .retrans_timer_ms = idemip_icmp6_ra_retrans(msg),
                        .link_mtu = mtu != NULL ? net6_rd32(mtu + IDEMIP_ICMP6_ND_OPT_OFF_MTU) : 0u,
                        .rand = protocore_platform_rand_u32(),
                        .cur_hop_limit = idemip_icmp6_ra_cur_hop(msg),
                        .managed = (embed_bool)((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_M) != 0u),
                        .other = (embed_bool)((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_O) != 0u)};
    Nd6.params_set(n->u.nd6[0]);
    // The ND unit reports RetransTimer after its sec 6.3.4 rules: a zero field keeps the value in force.
    if (nd->status == IDEMIP_OK)
    {
        n->retrans6_ms = nd->retrans_ms;
        // Explicit cast narrows the MTU, which the ND unit holds from the IPv6 minimum to the Ethernet payload
        n->link_mtu6 = (uint16_t)nd->link_mtu;
    }
    if (idemip_icmp6_ra_cur_hop(msg) != 0u)
    {
        n->hop_limit6 = idemip_icmp6_ra_cur_hop(msg);
    }
    // RFC 4861 sec 4.2: the M flag says that addresses come from DHCPv6, and the O flag says that other configuration
    // does. RFC 8415 sec 18.2.6 gets the other configuration alone by Information-request.
    net_dhcp6_want(n, (embed_bool)((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_M) != 0u),
                   (embed_bool)((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_O) != 0u));
    const uint8_t *const lladdr = sllao != NULL ? sllao + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR : NULL;
    if (lladdr != NULL)
    {
        nd->neighbor_args = (Nd6NeighborArgs){.addr = src,
                                              .lladdr = lladdr,
                                              .state = IDEMIP_ND6_STALE,
                                              .is_router = EMBED_TRUE,
                                              .solicited = EMBED_FALSE,
                                              .override = EMBED_TRUE,
                                              .index = 0u};
        Nd6.neighbor_set(n->u.nd6[0]);
    }
    // RFC 4191 sec 2.2: the Default Router Preference, the two bits of the flags under IDEMIP_ICMP6_RA_PRF_MASK.
    // Explicit cast keeps the two bits of the preference
    const uint8_t prf = (uint8_t)((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_PRF_MASK) >> IDEMIP_ICMP6_RA_PRF_SHIFT);
    nd->router_args =
        (Nd6RouterArgs){.addr = src, .lladdr = lladdr, .lifetime_s = idemip_icmp6_ra_lifetime(msg), .prf = prf};
    Nd6.router_set(n->u.nd6[0]);
    // RFC 4191 sec 3.1: each Route Information option goes into the Routing Table, with the source of the
    // advertisement as its next-hop router. The ND unit refuses a malformed option, and the next option still counts.
    size_t route_at = 0u;
    while (route_at + IDEMIP_ICMP6_ND_OPT_HDR_LEN <= opts_len)
    {
        const uint8_t *const o = opts + route_at;
        const size_t step = idemip_icmp6_nd_opt_len(o);
        if (step == 0u || step > opts_len - route_at)
        {
            break;
        }
        if (idemip_icmp6_nd_opt_type(o) == IDEMIP_ICMP6_ND_OPT_ROUTE_INFO)
        {
            nd->route_args = (Nd6RouteArgs){.router = src, .option = o, .len = opts_len - route_at};
            Nd6.route_set(n->u.nd6[0]);
        }
        route_at += step;
    }
    // sec 6.3.4: each Prefix Information option. RFC 4862 sec 5.5.3 forms an address from one with the A flag.
    size_t at = 0u;
    while (at + IDEMIP_ICMP6_ND_OPT_HDR_LEN <= opts_len)
    {
        const uint8_t *const o = opts + at;
        const size_t step = idemip_icmp6_nd_opt_len(o);
        if (step == 0u || step > opts_len - at)
        {
            break;
        }
        at += step;
        if (idemip_icmp6_nd_opt_type(o) != IDEMIP_ICMP6_ND_OPT_PREFIX || o[1] != IDEMIP_ICMP6_ND_OPT_PREFIX_LEN)
        {
            continue;
        }
        const uint8_t plen = o[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN];
        const uint8_t flags = o[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS];
        const uint32_t valid = net6_rd32(o + IDEMIP_ICMP6_ND_OPT_OFF_VALID);
        const uint32_t preferred = net6_rd32(o + IDEMIP_ICMP6_ND_OPT_OFF_PREFERRED);
        const uint8_t *const prefix = o + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX;
        // RFC 8028 sec 3: the host keeps each prefix that each router advertised, whatever the L and A flags. The call
        // then gives what all the routers together say of the prefix (RFC 8028 erratum 6035). Thus a router that
        // withdraws a prefix does not end it while another router still advertises it.
        nd->prefix_args = (Nd6PrefixArgs){.prefix = prefix,
                                          .router = src,
                                          .lifetime_s = valid,
                                          .preferred_s = preferred,
                                          .prefix_len = plen,
                                          .on_link = (embed_bool)((flags & IDEMIP_ICMP6_ND_PREFIX_FLAG_L) != 0u),
                                          .autonomous = (embed_bool)((flags & IDEMIP_ICMP6_ND_PREFIX_FLAG_A) != 0u)};
        Nd6.router_prefix_set(n->u.nd6[0]);
        if (nd->status == IDEMIP_ERR)
        {
            continue; // the prefix length is above 128
        }
        const Nd6PrefixView view = nd->view;
        if (view.on_link)
        {
            nd->prefix_args = (Nd6PrefixArgs){.prefix = prefix,
                                              .lifetime_s = view.on_link_s,
                                              .prefix_len = plen,
                                              .on_link = EMBED_TRUE,
                                              .autonomous = view.autonomous};
            Nd6.prefix_set(n->u.nd6[0]);
        }
        if (!view.autonomous)
        {
            continue;
        }
#if PROTOCORE_NET_IID_EUI64
        const uint8_t *const iid = n->iid;
#else
        // RFC 7217 sec 5: each prefix has an identifier of its own
        const uint8_t *const iid = net6_iid_of(n, prefix, plen);
        if (iid == NULL)
        {
            continue;
        }
#endif
        SlaacIo *const si = IDEMIP_SLAAC_IO(n->u.slaac[0]);
        si->prefix_args = (SlaacPrefixArgs){.prefix = prefix,
                                            .iid = iid,
                                            .valid_s = view.valid_s,
                                            .preferred_s = view.preferred_s,
                                            .now_ms = n->now_ms,
                                            .prefix_len = plen,
                                            .iid_bits = (uint8_t)(IDEMIP_ETHIP6_IID_LEN * 8u),
                                            .autonomous = EMBED_TRUE,
                                            .authenticated = EMBED_FALSE};
        Slaac.prefix_in(n->u.slaac[0]);
        if (si->status == IDEMIP_OK && si->created)
        {
            uint8_t addr[IDEMIP_IP6_ADDR_LEN];
            net6_copy(addr, si->addr);
            net6_addr_begin(n, addr, EMBED_FALSE, (embed_bool)PROTOCORE_NET_IID_EUI64);
        }
        else if (si->status == IDEMIP_OK && si->updated)
        {
            // RFC 4862 sec 5.5.3 (e): the option set the preferred lifetime again. Zero deprecates the address, and a
            // new lifetime makes it preferred again. A tentative address gets its state at the end of DAD.
            uint8_t addr[IDEMIP_IP6_ADDR_LEN];
            net6_copy(addr, si->addr);
            if (net6_ours(n, addr))
            {
                net6_addr_put(n, addr, net6_lifetime_state(n, addr));
            }
        }
    }
}

// RFC 2710 sec 4 and RFC 3810 sec 5.1: one Multicast Listener Query of @p len octets. The MLD unit sets the delay of
// each report, and the pass sends each one when the unit says it is due. RFC 3810 sec 8.1 tells the versions apart
// by length, and Dispatch discards each other length.
static void net6_query_in(struct IdemipNetStorage *n, const uint8_t *msg, size_t len)
{
    const uint8_t *const group = idemip_icmp6_mld_group(msg);
    Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
    const embed_bool v2 = (embed_bool)(len >= (size_t)IDEMIP_ICMP6_MLD2_QUERY_LEN);
    mi->query_args =
        (Mld6QueryArgs){.group = group,
                        .max_resp_ms = v2 ? idemip_icmp6_mld2_max_resp_ms(msg) : idemip_icmp6_mld_max_resp(msg),
                        .rand = protocore_platform_rand_u32(),
                        .now_ms = n->now_ms,
                        .netif = 0u,
                        .general = net6_same(group, s_net6_unspecified),
                        .v2 = v2};
    if (v2)
    {
        mi->query_args.qrv = idemip_icmp6_mld2_qrv(msg);
        mi->query_args.qqi_s = idemip_icmp6_mld2_qqi_s(msg);
        mi->query_args.nsrc = idemip_icmp6_mld2_nsrc(msg);
        mi->query_args.sources = idemip_icmp6_mld2_sources(msg);
    }
    Mld6.query_in(n->u.mld6);
}

// The Neighbor Discovery or MLD message that the last Dispatch.input delivered, to the unit that owns it.
static void net6_nd_act(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if ((di->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u || di->ip_version != 6u ||
        (di->pcb_kind != IDEMIP_DISPATCH_PCB_ND && di->pcb_kind != IDEMIP_DISPATCH_PCB_GROUP))
    {
        return;
    }
    const uint8_t *const ip6 = frame + di->ip_off;
    const uint8_t *const msg = frame + di->payload_off;
    const size_t len = di->payload_len;
    switch (idemip_icmp6_type(msg))
    {
    case IDEMIP_ICMP6_NEIGHBOR_SOLICIT:
        net6_ns_in(n, frame, ip6, msg, len);
        break;
    case IDEMIP_ICMP6_NEIGHBOR_ADVERT:
        net6_na_in(n, ip6, msg, len);
        break;
    case IDEMIP_ICMP6_ROUTER_ADVERT:
        net6_ra_in(n, ip6, msg, len);
        break;
    case IDEMIP_ICMP6_MLD_QUERY:
        net6_query_in(n, msg, len);
        break;
    default:
        // RFC 4861 sec 6.2.6: a host silently discards a Router Solicitation. A Redirect (sec 8) and a report of
        // another listener (RFC 2710 sec 4) change nothing that this end keeps.
        break;
    }
}

// The work of interface 0 that each pass owes IPv6. First is the link-local address when the link comes up. Then
// come the events of Duplicate Address Detection, the lifetimes of the SLAAC addresses, the Router Solicitations, and
// the parked frames.
static void net6_pass(struct IdemipNetStorage *n)
{
    const embed_bool up = (embed_bool)(n->driver != NULL && n->driver->link != NULL && n->driver->link().up);
    if (!up)
    {
        n->v6_up = EMBED_FALSE;
        return;
    }
    if (!n->v6_up)
    {
        net6_link_up(n);
    }
    DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    // RFC 7527 sec 4.1: "the sender MUST generate a random nonce". Each tick takes fresh octets, which the solicitation
    // of that tick carries.
    uint8_t nonce[IDEMIP_DAD_NONCE_LEN];
    for (uint8_t guard = 0u; guard < (uint8_t)IDEMIP_IP6_ADDRESSES; guard++)
    {
        net_random_fill(nonce, sizeof(nonce));
        dd->tick_args.now_ms = n->now_ms;
        dd->tick_args.nonce = nonce;
        Dad.tick(n->u.dad[0]);
        if (dd->status != IDEMIP_OK)
        {
            break;
        }
        net6_dad_event(n);
    }
    // RFC 4862 sec 5.5.4: an address past its preferred lifetime goes to the deprecated state, and one past its valid
    // lifetime goes away.
    SlaacIo *const si = IDEMIP_SLAAC_IO(n->u.slaac[0]);
    for (uint8_t guard = 0u; guard < (uint8_t)IDEMIP_IP6_ADDRESSES; guard++)
    {
        si->tick_args.now_ms = n->now_ms;
        Slaac.tick(n->u.slaac[0]);
        if (si->status != IDEMIP_OK)
        {
            break;
        }
        if (si->invalidated)
        {
            net6_addr_drop(n, si->addr);
        }
        else if (si->deprecated)
        {
            uint8_t addr[IDEMIP_IP6_ADDR_LEN];
            net6_copy(addr, si->addr);
            net6_addr_put(n, addr, IDEMIP_NETIF_ADDR6_DEPRECATED);
        }
    }
    // RFC 4191 sec 3.5: one Neighbor Solicitation to a preferable router that the last next-hop choice skipped as not
    // reachable. A known link-layer address takes the probe as a unicast.
    if (n->router_probe6_due)
    {
        n->router_probe6_due = EMBED_FALSE;
        uint8_t target[IDEMIP_IP6_ADDR_LEN];
        net6_copy(target, n->router_probe6);
        uint8_t mac[IDEMIP_MAC_LEN];
        const embed_bool unicast = net6_neighbor_mac(n, target, mac);
        net6_ns_send(n, target, EMBED_FALSE, unicast ? mac : NULL);
    }
#if !PROTOCORE_NET_IID_EUI64
    net6_iid_key_keep(n);
#endif
    net6_flush(n);
}

// RFC 768 over IPv6 (RFC 8200 sec 8.1): one datagram of @p len octets to @p dst. It goes from @p bound, the address
// that the binding holds. Where @p bound is NULL or the unspecified address, it goes from the source that RFC 6724
// chooses. RFC 8200 sec 8.1: a computed checksum of zero goes out as all ones. A datagram to a group carries the Hop
// Limit @p multicast_hops (RFC 3493 sec 5.2), and each other one carries CurHopLimit. False where it did not go.
static embed_bool net6_udp_send(struct IdemipNetStorage *n, const uint8_t *bound, uint16_t src_port, uint8_t tclass,
                                uint8_t multicast_hops, const uint8_t *dst, uint16_t dst_port, const void *data,
                                uint16_t len)
{
    // RFC 8200 sec 5: a packet does not pass the MTU of the link, and the adapter sends no fragments over IPv6.
    if ((size_t)len > (size_t)net6_link_mtu(n) - IDEMIP_IPV6_HDR_LEN - IDEMIP_UDP_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    if (bound != NULL && !net6_same(bound, s_net6_unspecified))
    {
        net6_copy(src, bound);
    }
    else if (!net6_source(n, dst, src))
    {
        return EMBED_FALSE;
    }
    if (!net_tx_hold(n))
    {
        return EMBED_FALSE;
    }
    uint8_t *const dgram = n->transmit + NET_IP6_OFF;
    // Explicit cast narrows the length, which the test above holds below 65536
    const uint16_t udp_len = (uint16_t)(IDEMIP_UDP_HDR_LEN + len);
    idemip_udp_build(dgram, src_port, dst_port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = data, .bytes = len);
    const uint16_t sum = net6_cksum(dgram, udp_len, src, dst, IDEMIP_IP6_NH_UDP);
    idemip_udp_set_cksum(dgram, sum == 0u ? 0xFFFFu : sum);
    if (idemip_ip6_addr_type(dst) == IDEMIP_IP6_TYPE_MULTICAST)
    {
        uint8_t mac[IDEMIP_MAC_LEN];
        net6_group_mac(n, dst, mac);
        return net6_post(n, src, dst, IDEMIP_IP6_NH_UDP, multicast_hops, tclass, udp_len, mac);
    }
    return net6_send(n, src, dst, IDEMIP_IP6_NH_UDP, tclass, udp_len);
}

// ---------------------------------------------------------------------------
// DHCPv6
// ---------------------------------------------------------------------------

// The message that the DHCPv6 unit owes, built and sent from port 546 to All_DHCP_Relay_Agents_and_Servers (RFC 8415
// sec 7.1). The scope of that group is the link. Thus the datagram has a Hop Limit of 1.
static void net_dhcp6_send(struct IdemipNetStorage *n)
{
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(n->u.dhcp6[0]);
    io->build_args = (Dhcp6BuildArgs){.out = n->dhcp_msg, .cap = sizeof(n->dhcp_msg)};
    Dhcp6.build(n->u.dhcp6[0]);
    if (io->status != IDEMIP_OK || io->len == 0u)
    {
        return;
    }
    uint8_t dst[IDEMIP_IP6_ADDR_LEN];
    net6_copy(dst, io->dst);
    // Explicit cast narrows the length, which NET_DHCP_MSG_BYTES holds below 65536
    (void)net6_udp_send(n, NULL, IDEMIP_DHCP6_PORT_CLIENT, 0u, 1u, dst, io->dst_port, n->dhcp_msg, (uint16_t)io->len);
}

// RFC 8415 sec 18.2.10.1: the address of the IA_NA goes to interface 0 through Duplicate Address Detection, once a
// Reply bound the unit. The old address goes away when the unit leaves the bound states, or the server gives another.
static void net_dhcp6_apply(struct IdemipNetStorage *n)
{
    const Dhcp6Io *const io = IDEMIP_DHCP6_IO(n->u.dhcp6[0]);
    const embed_bool bound = (embed_bool)(n->dhcp6_started && !n->dhcp6_stateless &&
                                          (io->state == IDEMIP_DHCP6_BOUND || io->state == IDEMIP_DHCP6_RENEWING ||
                                           io->state == IDEMIP_DHCP6_REBINDING) &&
                                          idemip_ip6_addr_type(io->addr) != IDEMIP_IP6_TYPE_UNSPECIFIED);
    if (n->dhcp6_addr_held && bound &&
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = n->dhcp6_addr, .other = io->addr, .bytes = IDEMIP_IP6_ADDR_LEN) == 0)
    {
        return;
    }
    if (n->dhcp6_addr_held)
    {
        net6_addr_drop(n, n->dhcp6_addr);
        n->dhcp6_addr_held = EMBED_FALSE;
    }
    if (bound)
    {
        net6_copy(n->dhcp6_addr, io->addr);
        n->dhcp6_addr_held = EMBED_TRUE;
        net6_addr_begin(n, n->dhcp6_addr, EMBED_FALSE, EMBED_FALSE);
    }
}

// Put the server @p given of a Reply in @p used. NULL is no server: RFC 9915 sec 18.2.10.5 revokes the one that an
// earlier Reply gave, and the server of the DHCPv4 lease takes its place. A server of another source stays.
static void net_dhcp6_server_take(protocore_net_ip *used, embed_bool *of_dhcp6, const uint8_t *given,
                                  const protocore_net_ip *of_dhcp4)
{
    if (given != NULL)
    {
        used->family = PROTOCORE_IP_V6;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = used->bytes, .src = given, .bytes = IDEMIP_IP6_ADDR_LEN);
        *of_dhcp6 = EMBED_TRUE;
        return;
    }
    if (*of_dhcp6)
    {
        *used = *of_dhcp4;
        *of_dhcp6 = EMBED_FALSE;
    }
}

// One received message on port 546. The unit matches it on the transaction-id (RFC 8415 sec 16), and discards each
// message that it does not take. The servers of a Reply point into the message. Thus this copies them before it ends.
static void net_dhcp6_receive(void *arg, protocore_udp_pcb *pcb, protocore_pbuf *p, const protocore_net_ip *src,
                              uint16_t port)
{
    (void)arg;
    (void)pcb;
    (void)port;
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || !n->dhcp6_started || !protocore_net_ip_is_v6(src))
    {
        return;
    }
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(n->u.dhcp6[0]);
    io->input_args = (Dhcp6InputArgs){
        .msg = (const uint8_t *)p->payload, .len = p->len, .src = src->bytes, .multicast = n->rx_multicast};
    Dhcp6.input(n->u.dhcp6[0]);
    // RFC 9915 sec 18.2.10.5: the options of such a Reply are the whole configuration of the client.
    if (io->status == IDEMIP_OK && io->configured)
    {
        // RFC 3646 sec 3: option 23 lists the name servers in order of preference. The first one takes the place of the
        // server that the resolver asks.
        const uint8_t *const dns = (io->dns_count != 0u) ? io->dns : NULL;
        net_dhcp6_server_take(&n->dns_server, &n->dns_of_dhcp6, dns, &n->dhcp4_dns);
        // RFC 5908 sec 4: the first time source of option 56 that is a server address is the time server.
        const uint8_t *ntp = NULL;
        for (uint8_t index = 0u; ntp == NULL && index < io->ntp_count; index++)
        {
            const Dhcp6NtpSource *const source = &io->ntp[index];
            if (source->kind == IDEMIP_DHCP6_NTP_SRV_ADDR && source->len == IDEMIP_IP6_ADDR_LEN)
            {
                ntp = source->at;
            }
        }
        net_dhcp6_server_take(&n->ntp_server, &n->ntp_of_dhcp6, ntp, &n->dhcp4_ntp);
    }
    net_dhcp6_apply(n);
}

// RFC 8415 sec 18.2.1 and sec 18.2.6: the client begins with a Solicit. Where it is @p stateless, it begins with an
// Information-request. The DUID and the IAID are those of the DHCPv4 client (RFC 4361 sec 6.1).
static void net_dhcp6_start(struct IdemipNetStorage *n, embed_bool stateless)
{
    if (n->dhcp6_udp == NULL)
    {
        protocore_udp_pcb *const pcb = protocore_net_udp_new();
        if (pcb == NULL)
        {
            return;
        }
        if (protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, IDEMIP_DHCP6_PORT_CLIENT) != PROTOCORE_NET_OK)
        {
            protocore_net_udp_remove(pcb);
            return;
        }
        protocore_net_udp_recv(pcb, net_dhcp6_receive, NULL);
        n->dhcp6_udp = pcb;
    }
    net_duid_fill(n);
    n->dhcp6_cfg = (IdemIpDhcp6Cfg){.duid = n->duid,
                                    .iaid = n->iaid,
                                    .duid_len = NET_DHCP6_DUID_LEN,
                                    .netif = 0u,
                                    .stateless = stateless,
                                    .rapid_commit = EMBED_FALSE};
    Dhcp6.clear(n->u.dhcp6[0]);
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(n->u.dhcp6[0]);
    io->bind_args.cfg = &n->dhcp6_cfg;
    Dhcp6.bind(n->u.dhcp6[0]);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
    // Sec 16.1: the transaction-id is the low 24 bits of a random word.
    io->start_args = (Dhcp6StartArgs){
        .xid = protocore_platform_rand_u32() & 0x00FFFFFFu, .now_ms = n->now_ms, .rand = protocore_platform_rand_u32()};
    Dhcp6.start(n->u.dhcp6[0]);
    n->dhcp6_started = (embed_bool)(io->status == IDEMIP_OK);
    n->dhcp6_stateless = stateless;
}

// Stops the DHCPv6 client, and the address of its IA_NA goes away.
static void net_dhcp6_stop(struct IdemipNetStorage *n)
{
    if (!n->dhcp6_started)
    {
        return;
    }
    Dhcp6.stop(n->u.dhcp6[0]);
    n->dhcp6_started = EMBED_FALSE;
    net_dhcp6_apply(n);
}

// RFC 4861 sec 4.2: the M and O flags of a Router Advertisement. M starts the client that takes addresses. O alone
// starts the client of RFC 8415 sec 18.2.6. A client that runs Information-request starts again with a Solicit at an M
// flag.
static void net_dhcp6_want(struct IdemipNetStorage *n, embed_bool managed, embed_bool other)
{
    if (managed && (!n->dhcp6_started || n->dhcp6_stateless))
    {
        net_dhcp6_stop(n);
        net_dhcp6_start(n, EMBED_FALSE);
    }
    else if (other && !managed && !n->dhcp6_started)
    {
        net_dhcp6_start(n, EMBED_TRUE);
    }
}

// RFC 8415 sec 18.2.8: an address of the IA_NA that Duplicate Address Detection found in use goes away, and draws a
// Decline. The pass sends the Decline.
static void net_dhcp6_duplicate(struct IdemipNetStorage *n, const uint8_t *addr)
{
    if (!n->dhcp6_started || !n->dhcp6_addr_held ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = addr, .other = n->dhcp6_addr, .bytes = IDEMIP_IP6_ADDR_LEN) != 0)
    {
        return;
    }
    net6_addr_drop(n, n->dhcp6_addr);
    n->dhcp6_addr_held = EMBED_FALSE;
    Dhcp6.decline(n->u.dhcp6[0]);
}

// One step of the DHCPv6 client in each pass: the deadlines of the unit, and the message that it owes. When IPv6 goes
// down on the link, the client stops, and its address goes away with it.
static void net_dhcp6_pass(struct IdemipNetStorage *n)
{
    if (!n->dhcp6_started)
    {
        return;
    }
    if (!n->v6_up)
    {
        net_dhcp6_stop(n);
        return;
    }
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(n->u.dhcp6[0]);
    io->tick_args = (Dhcp6TickArgs){.now_ms = n->now_ms, .rand = protocore_platform_rand_u32()};
    Dhcp6.tick(n->u.dhcp6[0]);
    net_dhcp6_apply(n);
    net_dhcp6_send(n);
}

// Sends the ICMPv6 error @p type and @p code about the packet @p ip6, which came to an address of this node. Icmp6In
// builds the message. It refuses the packets that draw no error (RFC 4443 sec 2.4 (e)), and it limits the rate (sec 2.4
// (f)). The caller left out a link-layer multicast. The error quotes as much of the packet as fits the minimum MTU of
// IPv6 (sec 2.4 (c)).
static void net6_error(struct IdemipNetStorage *n, const uint8_t *ip6, IdemIpIcmp6Type type, uint8_t code)
{
    const uint8_t *const dst = idemip_ip6_dst(ip6);
    if (!net6_ours(n, dst))
    {
        return;
    }
    Icmp6InIo *const ic = IDEMIP_ICMP6_IN_IO(n->u.icmp6_in);
    // The packet lies in a receive buffer, and the message goes into the transmit buffer.
    ic->err_args = (Icmp6InErrArgs){.invoking = ip6,
                                    .len = IDEMIP_IPV6_HDR_LEN + (size_t)idemip_ip6_payload_len(ip6),
                                    .out = n->transmit + NET_IP6_OFF,
                                    .out_cap = (size_t)(IDEMIP_DMA_FRAME_MAX - NET_IP6_OFF),
                                    .if_addr = dst,
                                    .now_ms = n->now_ms,
                                    .type = (uint8_t)type, // explicit cast: the field of the message is an octet
                                    .code = code,
                                    .dst_local_unicast = EMBED_TRUE};
    Icmp6In.error(n->u.icmp6_in);
    if (ic->status == IDEMIP_OK)
    {
        (void)net6_send(n, ic->src, ic->dst, IDEMIP_IP6_NH_ICMPV6, 0u, ic->out_len);
    }
}

// ---------------------------------------------------------------------------
// The pass
// ---------------------------------------------------------------------------

// Gives one received frame of interface @p netif to Dispatch, and acts on what it decided. The descriptor @p desc
// holds the frame. It is IDEMIP_DISPATCH_DESC_NONE where no unit can pin the frame.
static void net_frame_in(struct IdemipNetStorage *n, const uint8_t *request, size_t request_len, uint16_t desc,
                         uint8_t netif)
{
    DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    // Without a transmit buffer, Dispatch has nowhere to build a reply and reports the frame BUSY.
    const embed_bool held = net_tx_hold(n);
    di->input_args.frame = request;
    di->input_args.len = request_len;
    di->input_args.out = held ? n->transmit : NULL;
    di->input_args.out_cap = held ? (size_t)(IDEMIP_DMA_FRAME_MAX - NET_IP4_OFF) : 0u;
    di->input_args.now_ms = n->now_ms;
    di->input_args.rand = protocore_platform_rand_u32();
    di->input_args.desc = desc;
    di->input_args.netif = netif;
    di->input_args.again = EMBED_FALSE; // each frame goes to Dispatch one time
    Dispatch.input(n->u.dispatch);
    net_answer(n, request);
    net_icmp4_act(n, request);
    net6_nd_act(n, request);
    net_tcp_reopened(n);
    net_tcp_act(n, request);
    net_pmtu4_act(n, request);
    net_pmtu6_act(n, request);
    net_udp_act(n, request);
    net_udp_unreachable(n, request);
    net_acd_arp(n, request, request_len);
}

// RFC 1122 sec 3.3.2: a host puts the fragments of a datagram together. Row @p row of the IPv4 reassembler holds each
// fragment of one.
//
// The header of the first fragment is the header of the datagram. Its receive buffer has room for a whole Ethernet
// frame, and the data of each later fragment goes behind it there. Thus the port takes no more memory, and it takes a
// datagram of up to 1500 octets. Sec 3.3.2 asks for 576. A longer datagram goes to no socket.
static void net_ip4_whole(struct IdemipNetStorage *n, uint8_t row)
{
    Ip4ReassIo *const re = IDEMIP_IP4_REASS_IO(n->u.ip4_reass);
    const uint8_t codepoint = re->ecn;
    const size_t data_len = re->total_len;
    re->next_args.index = row;
    Ip4Reass.next(n->u.ip4_reass); // the walk rises with the offset, and starts at the first fragment
    uint8_t *const frame = net_rx_frame(re->desc);
    uint8_t *const ip = net_kept_ip(n, re->desc);
    const size_t hdr_len = re->hdr_len;
    const size_t ip_off = n->kept_ip_off[IDEMIP_DISPATCH_DESC_INDEX(re->desc)];
    if (ip_off + hdr_len + data_len <= IDEMIP_DMA_FRAME_MAX)
    {
        Ip4Reass.next(n->u.ip4_reass);
        while (re->status == IDEMIP_OK)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + hdr_len + re->off,
                       .src = net_kept_ip(n, re->desc) + re->hdr_len, .bytes = re->len);
            Ip4Reass.next(n->u.ip4_reass);
        }
        // Explicit cast narrows the length, which IDEMIP_DMA_FRAME_MAX holds below 65536
        idemip_ip4_set_total_len(ip, (uint16_t)(hdr_len + data_len));
        idemip_ip4_set_flags_frag(ip, 0u);
        // RFC 3168 sec 5.3: a router can set CE on any fragment, and the datagram must keep it.
        // Explicit cast keeps the octet of the field
        idemip_ip4_set_tos(ip, (uint8_t)((idemip_ip4_tos(ip) & ~IDEMIP_ECN_MASK) | codepoint));
        idemip_ip4_recksum(ip);
        net_frame_in(n, frame, ip_off + hdr_len + data_len, IDEMIP_DISPATCH_DESC_NONE, 0u);
    }
    // The flush phase of the scheduler gives each descriptor of the row back.
    re->release_args.index = row;
    Ip4Reass.release(n->u.ip4_reass);
}

// RFC 8200 sec 4.5: the same for row @p row of the IPv6 reassembler. The packet has no Fragment header. Thus the data
// of the first fragment moves down over that header. The Next Header field in front of it then takes the value that the
// Fragment header had. A node must accept a packet of 1500 octets, and the receive buffer has room for that.
static void net_ip6_whole(struct IdemipNetStorage *n, uint8_t row)
{
    Ip6ReassIo *const re = IDEMIP_IP6_REASS_IO(n->u.ip6_reass);
    const uint8_t codepoint = re->ecn;
    const uint8_t next_hdr = re->next_hdr;
    const uint8_t count = re->frag_count;
    const uint16_t payload_len = re->total_len;
    re->frag_args = (Ip6ReassFragArgs){.datagram = row, .index = 0u};
    Ip6Reass.frag_at(n->u.ip6_reass); // the index rises with the offset, and 0 is the first fragment
    uint8_t *const frame = net_rx_frame(re->frag_desc);
    uint8_t *const ip6 = net_kept_ip(n, re->frag_desc);
    const size_t ip_off = n->kept_ip_off[IDEMIP_DISPATCH_DESC_INDEX(re->frag_desc)];
    const size_t hdrs_len = (size_t)re->frag_hdr_len - IDEMIP_IP6_FRAG_HDR_LEN;
    const size_t len = ip_off + IDEMIP_IPV6_HDR_LEN + payload_len;
    if (len <= IDEMIP_DMA_FRAME_MAX)
    {
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = ip6 + hdrs_len, .src = ip6 + re->frag_hdr_len,
                   .bytes = re->frag_len);
        for (uint8_t i = 1u; i < count; i++)
        {
            re->frag_args.index = i;
            Ip6Reass.frag_at(n->u.ip6_reass);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip6 + hdrs_len + re->frag_offset,
                       .src = net_kept_ip(n, re->frag_desc) + re->frag_hdr_len, .bytes = re->frag_len);
        }
        size_t field = IDEMIP_IP6_OFF_NEXT_HDR;
        for (size_t at = IDEMIP_IPV6_HDR_LEN; at < hdrs_len; at += idemip_ip6_ext_len(ip6 + at))
        {
            field = at; // the first octet of an extension header is its Next Header (RFC 8200 sec 4.3)
        }
        ip6[field] = next_hdr;
        idemip_ip6_set_payload_len(ip6, payload_len);
        // RFC 3168 sec 5.3, as above. The codepoint is the low two bits of the Traffic Class, which end the high half
        // of the second octet (RFC 8200 sec 3). Explicit cast keeps the octet
        ip6[1] = (uint8_t)((ip6[1] & ~(IDEMIP_ECN_MASK << 4)) | ((uint32_t)codepoint << 4));
        net_frame_in(n, frame, len, IDEMIP_DISPATCH_DESC_NONE, 0u);
    }
    for (uint8_t i = 0u; i < count; i++)
    {
        re->frag_args.index = i;
        Ip6Reass.frag_at(n->u.ip6_reass);
        IDEMIP_DMA_IO(n->u.dma[0])->desc_args.index = IDEMIP_DISPATCH_DESC_INDEX(re->frag_desc);
        Dma.unpin(n->u.dma[0]);
    }
    re->drop_args.datagram = row;
    Ip6Reass.drop(n->u.ip6_reass);
}

// RFC 1122 sec 3.3.2 and RFC 8200 sec 4.5: a datagram goes when a fragment of it does not come in time. Its source
// gets an ICMP Time Exceeded where the first fragment came. The step of the scheduler lends that fragment.
static void net_reass_expired(struct IdemipNetStorage *n)
{
    const TickIo *const ti = IDEMIP_TICK_IO(n->u.tick);
    if (ti->reasm_timeout && ti->desc != IDEMIP_DISPATCH_DESC_NONE)
    {
        net_ip_error(n, net_rx_frame(ti->desc), net_kept_ip(n, ti->desc),
                     ti->unit == IDEMIP_TICK_UNIT_IP6_DROP ? 6u : 4u, EMBED_TRUE);
    }
}

// Drains the receive ring of interface 0. Each frame goes through Dispatch, and this file acts on what it decided
// before the descriptor goes back. A unit that pinned the frame keeps it past the post.
static void net_drain(struct IdemipNetStorage *n)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    DmaIo *const mi = IDEMIP_DMA_IO(n->u.dma[0]);
    for (uint16_t guard = 0u; guard < IDEMIP_RX_DESCRIPTORS; guard++)
    {
        Dma.rx_take(n->u.dma[0]);
        if (mi->status != IDEMIP_OK)
        {
            return;
        }
        // The take of a transmit buffer in net_frame_in writes the same operand block. Thus the loop reads the
        // request first.
        const uint8_t descriptor = mi->index;
        net_frame_in(n, mi->buf, mi->len, descriptor, 0u);
        const embed_bool whole = (embed_bool)((di->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) != 0u);
        const uint8_t row = di->datagram;
        // Explicit cast narrows the offset, which a link header with its tags holds below 256
        n->kept_ip_off[descriptor] = (uint8_t)di->ip_off;
        mi->desc_args.index = descriptor;
        Dma.rx_post(n->u.dma[0]);
        if (whole && di->ip_version == 6u)
        {
            net_ip6_whole(n, row);
        }
        else if (whole)
        {
            net_ip4_whole(n, row);
        }
    }
}

// Drains the regions of the loopback interface. Each frame goes through Dispatch as a frame of NET_LOOP_IF, with no
// descriptor. A reply to a frame can take a region, and a later turn or the next pass takes it.
static void net_loop_drain(struct IdemipNetStorage *n)
{
    const LoopifIo *const li = IDEMIP_LOOPIF_IO(n->u.loopif);
    for (uint16_t turn = 0u; turn < NET_LOOP_TURNS; turn++)
    {
        Loopif.claim(n->u.loopif);
        if (li->status != IDEMIP_OK)
        {
            return;
        }
        // A send in net_frame_in writes the same operand block. Thus the loop reads the frame first.
        const uint8_t *const frame = li->frame;
        const size_t len = li->len;
        net_frame_in(n, frame, len, IDEMIP_DISPATCH_DESC_NONE, NET_LOOP_IF);
        Loopif.release(n->u.loopif);
    }
}

// Runs each call of the call ring in ticket order, and stops at the first ticket whose entry holds no push yet. The
// stack task reads the stamp of the entry back to learn the epoch that the grantor gave it.
static void net_calls_run(struct IdemipNetStorage *n)
{
    for (;;)
    {
        const embed_word place = EMBED_CALL(embed_ticket_ring_table.place, EmbedTicketRingPlaceCfg,
                                            .ring = &s_net_call_ring, .stamp = n->call_read & EMBED_TICKET_MASK);
        const embed_word word =
            EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &s_net_call_slots[place].stamp);
        const embed_word ticket =
            EMBED_CALL(embed_ticket_ring_table.ticket_of_stamp, EmbedTicketOfStampCfg, .stamp = word);
        if (ticket != (n->call_read & EMBED_TICKET_MASK) || (word & EMBED_TICKET_PUSHED_BIT) == 0u)
        {
            return;
        }
        const embed_word stamp =
            EMBED_CALL(embed_ticket_ring_table.ticket_fields_of_stamp, EmbedTicketFieldsOfStampCfg, .stamp = word);
        void *job = NULL;
        embed_word found_stamp = 0u;
        // Explicit cast carries the address of the read ticket, the constant place of the stack task, as the
        // integer that the entry takes
        const embed_bool popped =
            EMBED_CALL(embed_ticket_ring_table.pass_pop, EmbedTicketRingPassPopCfg, .set = &s_net_call_turnstiles,
                       .address = (embed_atomic_uptr_value)(uintptr_t)&n->call_read, .ring = &s_net_call_ring,
                       .stamp = stamp, .job = &job, .found_stamp = &found_stamp);
        // A pop fails here only where the job pointer failed its check. That job does not run.
        if (popped)
        {
            protocore_net_call *const call = (protocore_net_call *)job;
            call->result = call->fn(call);
            EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &call->done, .value = 1u);
            protocore_platform_task_notify((protocore_platform_task)call->caller);
        }
        (void)EMBED_CALL(embed_ticket_ring_table.drain_release, EmbedTicketRingDrainReleaseCfg,
                         .set = &s_net_call_turnstiles, .ring = &s_net_call_ring, .stamp = stamp,
                         .found_stamp = &found_stamp);
        n->call_read += 1u;
    }
}

void protocore_net_pass(void)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || !n->started)
    {
        return;
    }
    if (n->task_runs)
    {
        net_calls_run(n);
    }
    n->now_ms = protocore_platform_millis();
    TickIo *const ti = IDEMIP_TICK_IO(n->u.tick);
    ti->open_args.now_ms = n->now_ms;
    ti->open_args.rand = protocore_platform_rand_u32();
    Tick.open(n->u.tick);
    // The pass claims the frames that the ring holds now. A frame that the link driver fills later waits for the next
    // pass, whose notify the driver already gave.
    n->driver->rx_open();
    net_drain(n);
    net_loop_drain(n);
    // The drain took each frame of the pass. Thus the first drain step of the scheduler takes no frame, and moves the
    // phase on to the services.
    Tick.drain(n->u.tick);
    while (ti->status == IDEMIP_OK)
    {
        Tick.drain(n->u.tick);
    }
    // A report of the ARP unit with no length is an address that a REQUEST is due for.
    Tick.service(n->u.tick);
    while (ti->status == IDEMIP_OK)
    {
        if (ti->unit == IDEMIP_TICK_UNIT_ARP && ti->len == 0u && ti->ip != 0u)
        {
            net_arp_request(n, ti->ip);
        }
        // RFC 4861 sec 7.3.3: the reachability machine asks for a solicitation, to the cached address of a neighbor in
        // PROBE, and to the solicited-node group otherwise.
        const Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
        if (ti->unit == IDEMIP_TICK_UNIT_ND6 && nd->solicit && nd->target != NULL)
        {
            uint8_t target[IDEMIP_IP6_ADDR_LEN];
            net6_copy(target, nd->target);
            uint8_t mac[IDEMIP_MAC_LEN];
            const embed_bool unicast = (embed_bool)(!nd->multicast && net6_neighbor_mac(n, target, mac));
            net6_ns_send(n, target, EMBED_FALSE, unicast ? mac : NULL);
        }
        // RFC 4861 sec 6.3.7 and RFC 7559 sec 2: the schedule of the ND unit asks for a Router Solicitation.
        if (ti->unit == IDEMIP_TICK_UNIT_ND6 && nd->router_solicit)
        {
            net6_rs_send(n);
        }
        // RFC 2710 sec 4: the delay of a report ran out. RFC 3810 sec 6.1 and sec 6.2: a retransmission or the
        // response to a Query is due.
        const Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
        if (ti->unit == IDEMIP_TICK_UNIT_MLD6 && mi->send_report && mi->group != NULL)
        {
            uint8_t group[IDEMIP_IP6_ADDR_LEN];
            net6_copy(group, mi->group);
            net6_mld_report(n, group);
        }
        if (ti->unit == IDEMIP_TICK_UNIT_MLD6 && mi->send_v2)
        {
            net6_mld_v2(n);
        }
        // RFC 2236 sec 3: the delay of a report ran out. RFC 3376 sec 5.1 and sec 5.2: a retransmission or the response
        // to a Query is due.
        if (ti->unit == IDEMIP_TICK_UNIT_IGMP)
        {
            net_igmp_owed(n);
        }
        Tick.service(n->u.tick);
    }
    // The TCP_ACK step names one connection that owes the aggregate acknowledgment (RFC 9293 MUST-58).
    Tick.flush(n->u.tick);
    while (ti->status == IDEMIP_OK)
    {
        if (ti->unit == IDEMIP_TICK_UNIT_TCP_ACK)
        {
            const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
            if (net_tcb_load(n, di->pcb))
            {
                const protocore_pcb *const p = &n->pcb[di->pcb];
                (void)net_tcp_send(n, di->reply.seq, di->reply.ack, IDEMIP_TCP_ACK, NULL, 0u, p->tos,
                                   p->ttl != 0u ? p->ttl : IDEMIP_IP_DEFAULT_TTL);
            }
        }
        net_reass_expired(n);
        Tick.flush(n->u.tick);
    }
    net_arp_flush(n);
    net_gateway_pass(n);
    net6_pass(n);
    net_tcp_timers(n);
    net_pmtu4_pass(n);
    net_acd_pass(n);
    net_dhcp_pass(n);
    net_dhcp6_pass(n);
    Dma.tx_reap(n->u.dma[0]);
}

static void net_task(void *arg)
{
    (void)arg;
    for (;;)
    {
        protocore_net_pass();
        (void)protocore_platform_task_wait(1, PROTOCORE_NET_PASS_TICKS);
    }
}

void protocore_net_link_notify(void)
{
    struct IdemipNetStorage *const n = s_net;
    if (n != NULL && n->task_runs)
    {
        protocore_platform_task_notify(n->task);
    }
}

// Starts the source of the IPv4 Identifications with a random counter and a random key. RFC 9416 sec 4: a node must not
// predict an identifier from one that it saw. False where the secure pool or the unit refuses.
static embed_bool net_ip4_ident_begin(uint8_t *work)
{
    // The key is a working set of this call, because the unit copies it. The release zeroes it.
    uint8_t *const key =
        (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_PERMUTE_KEY_BYTES, protocore_secure_owner());
    if (key == NULL)
    {
        return EMBED_FALSE;
    }
    protocore_platform_rand_fill(key, IDEMIP_PERMUTE_KEY_BYTES);
    Ip4IdentIo *const io = IDEMIP_IP4_IDENT_IO(work);
    io->key = key;
    // Explicit cast keeps the low 16 bits of the random word, the width of the field
    io->start = (uint16_t)protocore_platform_rand_u32();
    Ip4Ident.clear(work);
    io->key = NULL;
    protocore_secure_guard()->buf_release(key, protocore_secure_owner());
    return (embed_bool)(io->status == IDEMIP_OK);
}

// Clears each unit, seeds the initial sequence numbers and binds the units again. Each control block, each binding and
// the lease go with them. False where a bind refuses.
static embed_bool net_units_up(struct IdemipNetStorage *n)
{
    net_clear_all(&n->u);
    for (uint16_t i = 0u; i < IDEMIP_TCP_PCBS + IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        n->pcb[i] = (protocore_pcb){0};
    }
    for (uint16_t i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        n->send[i] = (NetSend){0};
    }
    for (uint16_t i = 0u; i < NET_HOP_WAITS; i++)
    {
        n->hop_wait[i] = (NetHopWait){0};
    }
    for (uint16_t i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        n->udp[i] = (protocore_udp_pcb){0};
    }
    for (uint8_t i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        n->pbufs[i].taken = EMBED_FALSE;
    }
    n->transmit = NULL;
    n->dhcp_udp = NULL;
    n->dhcp_started = EMBED_FALSE;
    n->dhcp6_udp = NULL;
    n->dhcp6_started = EMBED_FALSE;
    n->dhcp6_addr_held = EMBED_FALSE;
    n->acd_conflict = EMBED_FALSE;
    n->static_addr = EMBED_FALSE;
    n->lease_address = 0u;
    n->static_address = 0u;
    n->static_mask = 0u;
    n->static_gateway = 0u;
    n->dns_server = (protocore_net_ip){PROTOCORE_IP_NONE, {0}};
    n->ntp_server = (protocore_net_ip){PROTOCORE_IP_NONE, {0}};
    n->dhcp4_dns = (protocore_net_ip){PROTOCORE_IP_NONE, {0}};
    n->dhcp4_ntp = (protocore_net_ip){PROTOCORE_IP_NONE, {0}};
    n->dns_of_dhcp6 = EMBED_FALSE;
    n->ntp_of_dhcp6 = EMBED_FALSE;
    n->rx_multicast = EMBED_FALSE;
    n->dhcp_route_count = 0u;
    n->v6_up = EMBED_FALSE;
    n->hop_limit6 = 0u;
    n->retrans6_ms = 0u;
    n->link_mtu6 = 0u;
    n->router_share_key = protocore_platform_rand_u32();
#if !PROTOCORE_NET_IID_EUI64
    // The clear above took the keys out of Iid, and the next identifier seeds it again. A key of this boot that no
    // store keeps yet stays in iid_key, and that seed takes it again.
    n->iid_seeded = EMBED_FALSE;
    n->iid_try_count = 0u;
#endif
    // RFC 4862 sec 5.1: DupAddrDetectTransmits "Default: 1".
    n->dad_cfg = (IdemIpDadCfg){.transmits = IDEMIP_DAD_TRANSMITS_DEFAULT, .loopback = EMBED_FALSE};
    DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    dd->bind_args.cfg = &n->dad_cfg;
    Dad.bind(n->u.dad[0]);
    if (dd->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    uint8_t secret[IDEMIP_TCP_ISN_SECRET_BYTES];
    protocore_platform_rand_fill(secret, sizeof(secret));
    TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(n->u.tcp_isn);
    isn->seed_args.key = secret;
    isn->seed_args.key_len = IDEMIP_TCP_ISN_SECRET_BYTES;
    isn->seed_args.base = 0u;
    TcpIsn.seed(n->u.tcp_isn);
    mmgr_buf_zero(secret, sizeof(secret));
    return isn->status == IDEMIP_OK && net_ip4_ident_begin(n->u.ip4_ident) && net_bind_shared(&n->u) &&
           net_bind_link(&n->u, n->driver) && net_bind_loopback(&n->u);
}

embed_bool protocore_net_reset(void)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || !n->started)
    {
        return EMBED_FALSE;
    }
    return net_units_up(n);
}

embed_bool protocore_net_start(void)
{
    if (s_net != NULL)
    {
        return s_net->started;
    }
#if PROTOCORE_HAS_DRAM2
    // The pools in the second segment hold the bytes that the boot left there. This start runs after the scheduler
    // starts, and so no start stack is in the segment now. A vendor core whose static data reaches the segment
    // refuses the start.
    if (!s_net_placed_zeroed)
    {
        if (!PROTOCORE_DRAM2_FREE())
        {
            return EMBED_FALSE;
        }
        mmgr_buf_zero(mmgr_pars_storage_net_rx_frames, net_rx_frames_bytes);
        mmgr_buf_zero(mmgr_pars_storage_net_hop_frames, net_hop_frames_bytes);
        mmgr_buf_zero(mmgr_pars_storage_net_send_cells, net_send_cells_bytes);
#if !PROTOCORE_HAS_DRAM3
        mmgr_buf_zero(mmgr_pars_storage_net_tx_frames, net_tx_frames_bytes);
        mmgr_buf_zero(mmgr_pars_storage_net_unit_cells, net_unit_cells_bytes);
        mmgr_buf_zero(mmgr_pars_storage_net_ctx_cells, net_ctx_cells_bytes);
#endif
        s_net_placed_zeroed = EMBED_TRUE;
    }
#endif
    struct IdemipNetStorage *const n = (struct IdemipNetStorage *)protocore_plain_persist_from(
        &net_ctx_site.net_ctx_cells, sizeof(struct IdemipNetStorage));
    NetSend *const send =
        (NetSend *)protocore_plain_persist_from(&net_send_site.net_send_cells, sizeof(NetSend) * IDEMIP_TCP_PCBS);
    const IdemIpPhyDriver *const driver = protocore_net_link_driver();
    if (n == NULL || send == NULL || driver == NULL || !net_take_all(&n->u))
    {
        return EMBED_FALSE;
    }
    s_net = n;
    n->send = send;
    n->driver = driver;
    if (!net_units_up(n))
    {
        return EMBED_FALSE;
    }
    n->started = EMBED_TRUE;
#if PROTOCORE_NET_STACK_TASK
    EMBED_CALL(embed_ticket_ring_table.begin, EmbedTicketRingBeginCfg, .ring = &s_net_call_ring,
               .slots = s_net_call_slots, .shift = PROTOCORE_NET_CALL_SHIFT);
    if (protocore_platform_task_start(net_task, "protocore_net", PROTOCORE_NET_TASK_STACK, NULL,
                                      PROTOCORE_NET_TASK_PRIO, &n->task,
                                      PROTOCORE_NET_TASK_CORE) == PROTOCORE_PLATFORM_OK)
    {
        n->task_runs = EMBED_TRUE;
    }
#else
    (void)&net_task;
#endif
    return EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// The marshal
// ---------------------------------------------------------------------------

int protocore_net_in_stack_context(void)
{
    const struct IdemipNetStorage *const n = s_net;
    return n == NULL || !n->task_runs || protocore_platform_task_self() == n->task;
}

// The grant of the entry of @p stamp for the call at @p address, in a pass of the turnstiles.
static embed_bool net_call_grant(embed_atomic_uptr_value address, embed_word stamp)
{
    embed_word found_stamp = 0u;
    return EMBED_CALL(embed_ticket_ring_table.pass_grant, EmbedTicketRingPassGrantCfg, .set = &s_net_call_turnstiles,
                      .address = address, .ring = &s_net_call_ring, .stamp = stamp, .found_stamp = &found_stamp);
}

// Posts call @p c on the call ring. The call of the ticket 2^shift back can still hold the entry. The grant then
// refuses, and the caller waits one tick and grants again. The stack task runs the calls in ticket order. Thus the
// release of that entry comes. False where the push refuses, which only a damaged entry word causes.
static embed_bool net_call_post(protocore_net_call *c)
{
    const embed_word ticket = EMBED_CALL(embed_atomic_word_table.fetch_add, EmbedAtomicWordFetchAddCfg,
                                         .word = &s_net_call_next, .value = 1u);
    // The epoch is the high bits of the host clock, as embed_ticket_ring.h tells the grantor. The stack task reads it
    // back from the entry. Thus a roll of the clock changes no result.
    const embed_word stamp =
        EMBED_CALL(embed_ticket_ring_table.ticket_stamp, EmbedTicketStampCfg,
                   .epoch = embed_clock_ns() >> (EMBED_WORD_BITS - EMBED_TICKET_EPOCH_BITS), .ticket = ticket);
    // Explicit cast carries the address of the call, the constant place of this caller, as the integer that the
    // entry takes
    const embed_atomic_uptr_value address = (embed_atomic_uptr_value)(uintptr_t)c;
    embed_bool granted = net_call_grant(address, stamp);
    while (!granted)
    {
        (void)protocore_platform_task_wait(1, 1u);
        granted = net_call_grant(address, stamp);
    }
    embed_word found_stamp = 0u;
    return EMBED_CALL(embed_ticket_ring_table.pass_push, EmbedTicketRingPassPushCfg, .set = &s_net_call_turnstiles,
                      .address = address, .ring = &s_net_call_ring, .stamp = stamp, .job = c,
                      .found_stamp = &found_stamp);
}

protocore_net_err protocore_net_call_marshal(protocore_net_err (*fn)(protocore_net_call *), protocore_net_call *c)
{
    if (fn == NULL || c == NULL)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    struct IdemipNetStorage *const n = s_net;
    if (protocore_net_in_stack_context())
    {
        return fn(c);
    }
    c->fn = fn;
    c->caller = (void *)protocore_platform_task_self();
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->done, .value = 0u);
    if (!net_call_post(c))
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    protocore_platform_task_notify(n->task);
    while (!EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->done))
    {
        (void)protocore_platform_task_wait(1, PROTOCORE_PLATFORM_WAIT_FOREVER);
    }
    return c->result;
}

// ---------------------------------------------------------------------------
// The address of interface 0
// ---------------------------------------------------------------------------

typedef struct
{
    protocore_net_call base;
    uint32_t address;
    uint32_t netmask;
    uint32_t gateway;
} NetAddr4Call;

// RFC 1122 sec 3.2.1.3: Netif refuses an address that the interface must not hold. RFC 5227 sec 2.1 then probes the
// address, and net_static_apply puts it on the interface at the first ARP Announcement. An address that holds its
// claim stays, and its new mask and gateway take effect at once.
static protocore_net_err net_set_addr4_do(protocore_net_call *c)
{
    const NetAddr4Call *const k = (const NetAddr4Call *)c;
    struct IdemipNetStorage *const n = s_net;
    const AcdIo *const ai = IDEMIP_ACD_IO(n->u.acd[0]);
    const embed_bool kept =
        (embed_bool)(k->address != 0u && n->static_addr && ai->ipaddr == k->address &&
                     (ai->state == IDEMIP_ACD_STATE_ANNOUNCING || ai->state == IDEMIP_ACD_STATE_ONGOING));
    if (!net_addr4_put(n, k->address, k->netmask, k->gateway))
    {
        return PROTOCORE_NET_ERR_VAL;
    }
    // An address that the caller sets is static, and no lease takes its place. The next pass stops DHCPv4. The address
    // is not the lease. Thus the stop leaves it.
    n->static_addr = (embed_bool)(k->address != 0u);
    n->static_address = k->address;
    n->static_mask = k->netmask;
    n->static_gateway = k->gateway;
    n->lease_address = 0u;
    n->acd_conflict = EMBED_FALSE;
    if (k->address == 0u)
    {
        Acd.stop(n->u.acd[0]);
        return PROTOCORE_NET_OK;
    }
    if (kept)
    {
        return PROTOCORE_NET_OK;
    }
    // The call can run outside a pass. Thus it reads the clock for the deadlines of the probe.
    n->now_ms = protocore_platform_millis();
    (void)net_addr4_put(n, 0u, 0u, 0u);
    net_acd_claim(n, k->address);
    return PROTOCORE_NET_OK;
}

embed_bool protocore_net_set_addr4(uint32_t address, uint32_t netmask, uint32_t gateway)
{
    if (s_net == NULL || !s_net->started)
    {
        return EMBED_FALSE;
    }
    NetAddr4Call k = {.address = address, .netmask = netmask, .gateway = gateway};
    return protocore_net_call_marshal(net_set_addr4_do, &k.base) == PROTOCORE_NET_OK;
}

typedef struct
{
    protocore_net_call base;
    uint32_t address;
    uint32_t netmask;
    uint32_t gateway;
} NetGetAddr4Call;

static protocore_net_err net_get_addr4_do(protocore_net_call *c)
{
    NetGetAddr4Call *const k = (NetGetAddr4Call *)c;
    const NetifIo *const ni = net_netif(s_net);
    if (ni == NULL || ni->addr == 0u)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    k->address = ni->addr;
    k->netmask = ni->mask;
    k->gateway = ni->gw;
    return PROTOCORE_NET_OK;
}

embed_bool protocore_net_get_addr4(uint32_t *address, uint32_t *netmask, uint32_t *gateway)
{
    if (s_net == NULL || !s_net->started)
    {
        return EMBED_FALSE;
    }
    NetGetAddr4Call k = {0};
    if (protocore_net_call_marshal(net_get_addr4_do, &k.base) != PROTOCORE_NET_OK)
    {
        return EMBED_FALSE;
    }
    if (address != NULL)
    {
        *address = k.address;
    }
    if (netmask != NULL)
    {
        *netmask = k.netmask;
    }
    if (gateway != NULL)
    {
        *gateway = k.gateway;
    }
    return EMBED_TRUE;
}

typedef struct
{
    protocore_net_call base;
    protocore_net_ip address;
    uint8_t slot;
    uint8_t state;
} NetGetAddr6Call;

static protocore_net_err net_get_addr6_do(protocore_net_call *c)
{
    NetGetAddr6Call *const k = (NetGetAddr6Call *)c;
    IdemIpNetifAddr6State state = IDEMIP_NETIF_ADDR6_INVALID;
    if (!net6_addr_at(s_net, k->slot, k->address.bytes, &state))
    {
        return PROTOCORE_NET_ERR_VAL;
    }
    k->address.family = PROTOCORE_IP_V6;
    // Explicit cast narrows the state, whose values the PROTOCORE_NET_ADDR6_* defines name one for one
    k->state = (uint8_t)state;
    return PROTOCORE_NET_OK;
}

embed_bool protocore_net_get_addr6(uint8_t slot, protocore_net_ip *address, uint8_t *state)
{
    if (s_net == NULL || !s_net->started || slot >= (uint8_t)IDEMIP_IP6_ADDRESSES)
    {
        return EMBED_FALSE;
    }
    NetGetAddr6Call k = {.slot = slot};
    if (protocore_net_call_marshal(net_get_addr6_do, &k.base) != PROTOCORE_NET_OK)
    {
        return EMBED_FALSE;
    }
    if (address != NULL)
    {
        *address = k.address;
    }
    if (state != NULL)
    {
        *state = k.state;
    }
    return EMBED_TRUE;
}

static_assert(PROTOCORE_NET_ADDR6_TENTATIVE == IDEMIP_NETIF_ADDR6_TENTATIVE &&
                  PROTOCORE_NET_ADDR6_PREFERRED == IDEMIP_NETIF_ADDR6_PREFERRED &&
                  PROTOCORE_NET_ADDR6_DEPRECATED == IDEMIP_NETIF_ADDR6_DEPRECATED &&
                  PROTOCORE_NET_ADDR6_DUPLICATE == IDEMIP_NETIF_ADDR6_DUPLICATE,
              "PROTOCORE_NET_ADDR6_* name the states of Netif one for one");

// The stack, started on the first call that needs it. A caller opens a listener before the link starts. Thus the
// first control block starts the stack, and the start of the link finds it running. NULL where the stack cannot start.
static struct IdemipNetStorage *net_up(void)
{
    if (s_net == NULL)
    {
        (void)protocore_net_start();
    }
    return (s_net != NULL && s_net->started) ? s_net : NULL;
}

// ---------------------------------------------------------------------------
// The TCP calls. Each one runs in the stack task.
// ---------------------------------------------------------------------------

protocore_pcb *protocore_net_new(int type)
{
    (void)type;
    struct IdemipNetStorage *const n = net_up();
    if (n == NULL)
    {
        return NULL;
    }
    // The new call takes a whole control block. Thus a new block holds a TCB of its own, and sits at the place of that
    // TCB. The listen gives the TCB back, and the connect works on the block in place.
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    tp->open_args.ip_version = 4u;
    TcpPcb.open(n->u.tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        const embed_bool reclaimed = net_tcb_reclaim(n);
        if (!reclaimed)
        {
            return NULL;
        }
        tp->open_args.ip_version = 4u;
        TcpPcb.open(n->u.tcp_pcb);
    }
    if (tp->status != IDEMIP_OK)
    {
        return NULL;
    }
    protocore_pcb *const p = &n->pcb[tp->index];
    *p = (protocore_pcb){0};
    p->kind = NET_PCB_NEW;
    p->index = tp->index;
    p->ttl = IDEMIP_IP_DEFAULT_TTL;
    return p;
}

// EMBED_TRUE where @p a is the address of any interface: no version, or the unspecified address of its version.
static embed_bool net_ip_any(const protocore_net_ip *a)
{
    static const uint8_t zero[IDEMIP_IP6_ADDR_LEN] = {0u};
    const size_t len = protocore_net_ip_is_v6(a) ? IDEMIP_IP6_ADDR_LEN : (protocore_net_ip_is_v4(a) ? 4u : 0u);
    return (embed_bool)(len == 0u ||
                        EMBED_CALL(memor.cmp, MemoriaCfg, .src = a->bytes, .other = zero, .bytes = len) == 0);
}

// EMBED_TRUE where the two local addresses can name one socket. Either one is the address of any interface, or the
// two are of one version and equal.
static embed_bool net_ip_overlap(const protocore_net_ip *left, const protocore_net_ip *right)
{
    if (net_ip_any(left) || net_ip_any(right))
    {
        return EMBED_TRUE;
    }
    if (left->family != right->family)
    {
        return EMBED_FALSE;
    }
    const size_t len = protocore_net_ip_is_v6(left) ? IDEMIP_IP6_ADDR_LEN : 4u;
    return (embed_bool)(EMBED_CALL(memor.cmp, MemoriaCfg, .src = left->bytes, .other = right->bytes, .bytes = len) ==
                        0);
}

// The bind refuses a port that another block holds on an address that overlaps. Each block
// counts: a listener, a block that names a TCB, and a block that is bound and waits for its listen. Where both blocks
// set PROTOCORE_NET_OPT_REUSEADDR, the bind goes on, and the listen of idemIP then refuses a second listener.
protocore_net_err protocore_net_bind(protocore_pcb *p, const protocore_net_ip *a, uint16_t port)
{
    const struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || p->kind != NET_PCB_NEW)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    const protocore_net_ip *const local = (a != NULL) ? a : protocore_net_any();
    for (uint16_t i = 0u; i < (uint16_t)(IDEMIP_TCP_PCBS + IDEMIP_TCP_LISTEN_PCBS); i++)
    {
        const protocore_pcb *const held = &n->pcb[i];
        const embed_bool both_reuse = (embed_bool)(((held->so_options & PROTOCORE_NET_OPT_REUSEADDR) != 0u) &&
                                                   ((p->so_options & PROTOCORE_NET_OPT_REUSEADDR) != 0u));
        if (held != p && held->kind != NET_PCB_FREE && held->local_port == port && port != 0u && !both_reuse &&
            net_ip_overlap(&held->local_ip, local))
        {
            return PROTOCORE_NET_ERR_USE;
        }
    }
    p->local_port = port;
    p->local_ip = *local;
    return PROTOCORE_NET_OK;
}

protocore_pcb *protocore_net_listen(protocore_pcb *p, uint8_t backlog)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || p->kind != NET_PCB_NEW)
    {
        return NULL;
    }
    // An address of one version listens on that version alone. The address of any listens on both. idemIP takes one
    // listener for each version.
    const embed_bool want4 = (embed_bool)!protocore_net_ip_is_v6(&p->local_ip);
    const embed_bool want6 = (embed_bool)!protocore_net_ip_is_v4(&p->local_ip);
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    static const uint8_t any[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
    uint16_t listener4 = IDEMIP_TCP_PCB_NONE;
    uint16_t listener6 = IDEMIP_TCP_PCB_NONE;
    for (uint8_t version = 4u; version <= 6u; version = (uint8_t)(version + 2u))
    {
        if ((version == 4u && !want4) || (version == 6u && !want6))
        {
            continue;
        }
        const embed_bool own =
            (embed_bool)(version == 4u ? protocore_net_ip_is_v4(&p->local_ip) : protocore_net_ip_is_v6(&p->local_ip));
        tp->listen_args.ip = own ? p->local_ip.bytes : any;
        tp->listen_args.port = p->local_port;
        tp->listen_args.zone = 0u;
        tp->listen_args.netif = 0u;
        tp->listen_args.backlog = backlog != 0u ? backlog : 1u;
        tp->listen_args.ip_version = version;
        tp->listen_args.rcv_wnd = PROTOCORE_NET_RCV_WND;
        TcpPcb.listen(n->u.tcp_pcb);
        if (tp->status == IDEMIP_OK)
        {
            if (version == 4u)
            {
                listener4 = tp->index;
            }
            else
            {
                listener6 = tp->index;
            }
        }
    }
    // A listener of each version that the caller asked for. Where the table holds a listener of only one of them, the
    // block listens on that one.
    if (listener4 == IDEMIP_TCP_PCB_NONE && listener6 == IDEMIP_TCP_PCB_NONE)
    {
        // The block that the caller passed stays as it was, with its TCB.
        return NULL;
    }
    // The listener takes the block at the place of its IPv4 listener, or of its IPv6 one, after the TCBs. The TCB of
    // the new block goes back. The call gives back a block in place of the one that the caller passed, and the
    // transport keeps the one that this call returns.
    const uint16_t place = listener4 != IDEMIP_TCP_PCB_NONE ? listener4 : listener6;
    const protocore_pcb from = *p;
    net_pcb_free(n, p, EMBED_TRUE);
    protocore_pcb *const lp = &n->pcb[IDEMIP_TCP_PCBS + place];
    *lp = from;
    lp->kind = NET_PCB_LISTEN;
    lp->index = listener4;
    lp->index6 = listener6;
    return lp;
}

// The TCB @p tcb, which the new call opened for IPv4 and which names no connection yet, opened again for IPv6 at the
// same index. A TCB takes its version at its open, and the block of the caller sits at the place of its TCB. Thus the
// index must not move. False where the open of IPv6 does not reach @p tcb: the TCB is then an IPv4 one again, as
// before the call.
static embed_bool net_tcb_open_at(struct IdemipNetStorage *n, uint16_t tcb, uint8_t version);

static embed_bool net_tcb_reopen6(struct IdemipNetStorage *n, uint16_t tcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    tp->pcb_args.index = tcb;
    TcpPcb.close(n->u.tcp_pcb);
    if (net_tcb_open_at(n, tcb, 6u))
    {
        return EMBED_TRUE;
    }
    (void)net_tcb_open_at(n, tcb, 4u);
    return EMBED_FALSE;
}

// Opens the free TCB @p tcb for the IP version @p version. TcpPcb.open gives the lowest free TCB. Thus this call keeps
// each free TCB below @p tcb while the opens reach it, and each one goes back after. False where no open reached it.
static embed_bool net_tcb_open_at(struct IdemipNetStorage *n, uint16_t tcb, uint8_t version)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    uint16_t held[IDEMIP_TCP_PCBS];
    uint16_t count = 0u;
    embed_bool reached = EMBED_FALSE;
    embed_bool opened = EMBED_TRUE;
    uint16_t guard = 0u;
    while (guard < (uint16_t)IDEMIP_TCP_PCBS && opened && !reached)
    {
        guard++;
        tp->open_args.ip_version = version;
        TcpPcb.open(n->u.tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            opened = EMBED_FALSE;
        }
        else if (tp->index == tcb)
        {
            reached = EMBED_TRUE;
        }
        else
        {
            held[count] = tp->index;
            count++;
        }
    }
    for (uint16_t i = 0u; i < count; i++)
    {
        tp->pcb_args.index = held[i];
        TcpPcb.close(n->u.tcp_pcb);
    }
    return reached;
}

protocore_net_err protocore_net_connect(protocore_pcb *p, const protocore_net_ip *a, uint16_t port,
                                        protocore_net_connect_fn fn)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || a == NULL || (!protocore_net_ip_is_v4(a) && !protocore_net_ip_is_v6(a)) ||
        p->kind != NET_PCB_NEW)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    const embed_bool v6 = protocore_net_ip_is_v6(a);
    uint8_t local[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
    if (v6)
    {
        // RFC 6724 sec 5: the source of the scope of the destination. The connect refuses where none is.
        if (!net6_source(n, a->bytes, local))
        {
            return PROTOCORE_NET_ERR_CONN;
        }
    }
    else
    {
        const NetifIo *const ni = net_netif(n);
        if (ni == NULL || ni->addr == 0u)
        {
            return PROTOCORE_NET_ERR_CONN;
        }
        net_ip4_octets(ni->addr, local);
        // RFC 1122 sec 3.2.1.3 case (g): a connection to 127/8 stays on the loopback interface. Thus its source is the
        // address of that interface, and the replies to it also stay in the host.
        if (idemip_ip4_addr_type(net_ip4_word(a->bytes)) == IDEMIP_IP4_TYPE_LOOPBACK)
        {
            net_ip4_octets(NET_LOOP_ADDR4, local);
        }
    }
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    // The new call took the TCB of the block. A refused connect leaves the block and its TCB, and the close of the
    // block gives the TCB back.
    const uint16_t tcb = p->index;
    if (v6 && !net_tcb_reopen6(n, tcb))
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    tp->bind_args = (TcpPcbAddrArgs){
        .ip = local, .rand = protocore_platform_rand_u32(), .index = tcb, .port = IDEMIP_TCP_PCB_PORT_ANY};
    TcpPcb.bind(n->u.tcp_pcb);
    const uint16_t local_port = tp->port;
    tp->connect_args = (TcpPcbAddrArgs){.ip = a->bytes, .index = tcb, .port = port};
    TcpPcb.connect(n->u.tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(n->u.tcp_isn);
    isn->gen_args.local_ip = local;
    isn->gen_args.remote_ip = a->bytes;
    isn->gen_args.local_port = local_port;
    isn->gen_args.remote_port = port;
    isn->gen_args.ip_version = v6 ? 6u : 4u;
    isn->gen_args.now_ms = n->now_ms;
    TcpIsn.generate(n->u.tcp_isn);
    if (!net_tcb_load(n, tcb))
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    // RFC 9293 sec 3.10.1 OPEN in CLOSED, active: "Issue a SYN segment ... Set SND.UNA to ISS, SND.NXT to ISS+1,
    // enter SYN-SENT state".
    tp->vars.iss = isn->isn;
    tp->vars.snd_una = isn->isn;
    tp->vars.snd_nxt = isn->isn + 1u;
    tp->vars.rcv_wnd = PROTOCORE_NET_RCV_WND;
    tp->state = IDEMIP_TCP_STATE_SYN_SENT;
    net_tcb_store(n, tcb);
    if (!net_tcb_load(n, tcb))
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    // The block is at the place of its TCB already, and the caller keeps it.
    net_pcb_fill(n, p, tcb);
    p->on_connect = fn;
    // RFC 9293 sec 3.10.2 SEND in SYN-SENT: the data waits in the queue until the connection opens. Its first octet
    // is the octet after the SYN.
    n->send[tcb] = (NetSend){.write_seq = isn->isn + 1u};
    (void)net_tcp_send(n, isn->isn, 0u, IDEMIP_TCP_SYN, NULL, 0u, p->tos, p->ttl);
    if (net_tcb_load(n, tcb))
    {
        net_out_load(n);
        IDEMIP_TCP_OUT_IO(n->u.tcp_out)->timer_args.now_ms = n->now_ms;
        TcpOut.rtx_arm(n->u.tcp_out);
        net_out_keep(n);
        net_tcb_store(n, tcb);
    }
    return PROTOCORE_NET_OK;
}

protocore_net_err protocore_net_close(protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    if (p->kind == NET_PCB_LISTEN)
    {
        TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
        if (p->index != IDEMIP_TCP_PCB_NONE)
        {
            tp->pcb_args.index = p->index;
            TcpPcb.unlisten(n->u.tcp_pcb);
        }
        if (p->index6 != IDEMIP_TCP_PCB_NONE)
        {
            tp->pcb_args.index = p->index6;
            TcpPcb.unlisten(n->u.tcp_pcb);
        }
        *p = (protocore_pcb){0};
        return PROTOCORE_NET_OK;
    }
    if (p->kind == NET_PCB_NEW)
    {
        // A new block holds a TCB that names no connection yet, and the close gives it back.
        net_pcb_free(n, p, EMBED_TRUE);
        return PROTOCORE_NET_OK;
    }
    if (p->kind != NET_PCB_CONN)
    {
        *p = (protocore_pcb){0};
        return PROTOCORE_NET_OK;
    }
    const uint16_t tcb = p->index;
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    if (!net_tcb_load(n, tcb))
    {
        net_pcb_free(n, p, EMBED_FALSE);
        return PROTOCORE_NET_OK;
    }
    // RFC 9293 sec 3.10.4 CLOSE: ESTABLISHED, SYN-RECEIVED and CLOSE-WAIT queue the request behind each earlier SEND,
    // and then send a FIN. Thus the close queues the FIN behind the data. Each other state has no FIN to send, and the
    // TCB goes.
    //
    // In ESTABLISHED and SYN-RECEIVED the CLOSE enters FIN-WAIT-1. idemIP reads FIN-WAIT-1 as a FIN on the wire, and
    // tests its ACK against SND.NXT. Thus the TCB enters FIN-WAIT-1 when the FIN goes out (net_tcp_output), and
    // NetSend::fin_wait records the CLOSE until then.
    const IdemIpTcpState state = tp->state;
    if (state != IDEMIP_TCP_STATE_ESTABLISHED && state != IDEMIP_TCP_STATE_SYN_RECEIVED &&
        state != IDEMIP_TCP_STATE_CLOSE_WAIT)
    {
        net_pcb_free(n, p, EMBED_TRUE);
        return PROTOCORE_NET_OK;
    }
    if (!net_tcp_fin(n, tcb))
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    n->send[tcb].fin_wait = (embed_bool)(state != IDEMIP_TCP_STATE_CLOSE_WAIT);
    p->kind = NET_PCB_CLOSED;
    p->on_recv = NULL;
    p->on_sent = NULL;
    p->on_err = NULL;
    p->arg = NULL;
    net_tcp_output(n, tcb);
    return PROTOCORE_NET_OK;
}

void protocore_net_abort(protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL)
    {
        return;
    }
    if (p->kind == NET_PCB_CONN || p->kind == NET_PCB_CLOSED)
    {
        const uint16_t tcb = p->index;
        const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
        // RFC 9293 sec 3.10.5 ABORT: "Send a reset segment: <SEQ=SND.NXT><CTL=RST>".
        if (net_tcb_load(n, tcb) && tp->state != IDEMIP_TCP_STATE_SYN_SENT)
        {
            (void)net_tcp_send(n, tp->vars.snd_nxt, 0u, IDEMIP_TCP_RST, NULL, 0u, p->tos, p->ttl);
        }
        // The error callback of an aborted block gets ERR_ABRT, and the transport frees its entry there.
        net_tcp_gone(n, p, PROTOCORE_NET_ERR_ABRT, EMBED_TRUE);
        return;
    }
    (void)protocore_net_close(p);
}

void protocore_net_arg(protocore_pcb *p, void *arg)
{
    if (p != NULL)
    {
        p->arg = arg;
    }
}

void protocore_net_on_recv(protocore_pcb *p, protocore_net_recv_fn fn)
{
    if (p != NULL)
    {
        p->on_recv = fn;
    }
}

void protocore_net_on_sent(protocore_pcb *p, protocore_net_sent_fn fn)
{
    if (p != NULL)
    {
        p->on_sent = fn;
    }
}

void protocore_net_on_accept(protocore_pcb *p, protocore_net_accept_fn fn)
{
    if (p != NULL)
    {
        p->on_accept = fn;
    }
}

void protocore_net_on_err(protocore_pcb *p, protocore_net_err_fn fn)
{
    if (p != NULL)
    {
        p->on_err = fn;
    }
}

// The last segment of the unsent queue of the loaded TCB, or IDEMIP_TCP_PCB_NONE. @p last takes its fields.
static uint16_t net_unsent_tail(struct IdemipNetStorage *n, TcpPcbSegInfo *last)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    uint16_t tail = IDEMIP_TCP_PCB_NONE;
    uint16_t seg = tp->info.unsent;
    embed_bool loaded = EMBED_TRUE;
    uint16_t guard = 0u;
    while (guard < IDEMIP_TCP_SEGS && seg != IDEMIP_TCP_PCB_NONE && loaded)
    {
        guard++;
        tp->seg_args.index = seg;
        TcpPcb.seg_load(n->u.tcp_pcb);
        loaded = tp->status == IDEMIP_OK;
        if (loaded)
        {
            *last = tp->seg;
            tail = seg;
            seg = tp->seg.next;
        }
    }
    return tail;
}

// Gives back each unsent segment of TCB @p tcb from sequence number @p from on: the segments of one write.
static void net_unsent_drop(struct IdemipNetStorage *n, uint16_t tcb, uint32_t from)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    for (uint16_t guard = 0u; guard < IDEMIP_TCP_SEGS && net_tcb_load(n, tcb); guard++)
    {
        TcpPcbSegInfo last = {0};
        const uint16_t tail = net_unsent_tail(n, &last);
        // The difference has a sign because the sequence space wraps.
        if (tail == IDEMIP_TCP_PCB_NONE || (int32_t)(last.seq - from) < 0)
        {
            return;
        }
        tp->seg_args = (TcpPcbSegArgs){0};
        tp->seg_args.index = tail;
        tp->seg_args.pcb = tcb;
        TcpPcb.seg_free(n->u.tcp_pcb);
    }
}

// Queues one segment of @p len octets at @p data, from sequence number @p seq, behind the queue of TCB @p tcb.
static embed_bool net_seg_queue(struct IdemipNetStorage *n, uint16_t tcb, const uint8_t *data, uint32_t seq,
                                uint16_t len)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    tp->seg_args = (TcpPcbSegArgs){0};
    tp->seg_args.pcb = tcb;
    tp->seg_args.data = data;
    tp->seg_args.seq = seq;
    tp->seg_args.len = len;
    tp->seg_args.flags = IDEMIP_TCP_PSH;
    TcpPcb.seg_alloc(n->u.tcp_pcb);
    return (embed_bool)(tp->status == IDEMIP_OK);
}

protocore_net_err protocore_net_write(const protocore_pcb *p, const void *data, uint16_t len, uint8_t flags)
{
    (void)flags;
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || data == NULL || p->kind != NET_PCB_CONN)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    const uint16_t tcb = p->index;
    NetSend *const s = &n->send[tcb];
    if ((uint32_t)s->used + len > PROTOCORE_NET_SND_BYTES)
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    if (!net_tcb_load(n, tcb))
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    const uint16_t mss = net_mss(n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->octets + s->used, .src = data, .bytes = len);
    const uint32_t start_seq = s->write_seq;
    uint16_t at = 0u;
    // A short write joins the last unsent segment while that segment is below the MSS. The send
    // segments are one pool for each TCB. Thus a run of short writes takes one segment and not one each. The new octets
    // follow the octets of the segment in the storage.
    TcpPcbSegInfo last = {0};
    const uint16_t tail = net_unsent_tail(n, &last);
    const embed_bool joins = (embed_bool)(tail != IDEMIP_TCP_PCB_NONE && last.flags == IDEMIP_TCP_PSH &&
                                          last.len < mss && last.data + last.len == s->octets + s->used);
    if (joins)
    {
        // Explicit cast narrows the room, which mss holds below 65536
        const uint16_t room = (uint16_t)(mss - last.len);
        const uint16_t take = len < room ? len : room;
        TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
        tp->seg_args = (TcpPcbSegArgs){0};
        tp->seg_args.index = tail;
        tp->seg_args.pcb = tcb;
        TcpPcb.seg_free(n->u.tcp_pcb);
        // The free gave one segment back. Thus this queue takes one.
        (void)net_seg_queue(n, tcb, last.data, last.seq, (uint16_t)(last.len + take));
        s->write_seq += take;
        at = take;
    }
    embed_bool queued = EMBED_TRUE;
    while (queued && at < len)
    {
        const uint16_t chunk = (uint16_t)((len - at) < mss ? (len - at) : mss);
        queued = net_seg_queue(n, tcb, s->octets + s->used + at, s->write_seq, chunk);
        if (queued)
        {
            s->write_seq += chunk;
            // Explicit cast narrows the offset, which len holds below 65536
            at = (uint16_t)(at + chunk);
        }
    }
    if (!queued)
    {
        // The write queues all of its octets or none of them. A caller that writes again then sends each octet once.
        net_unsent_drop(n, tcb, start_seq);
        if (joins && net_tcb_load(n, tcb))
        {
            TcpPcbSegInfo joined = {0};
            TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
            tp->seg_args = (TcpPcbSegArgs){0};
            tp->seg_args.index = net_unsent_tail(n, &joined);
            tp->seg_args.pcb = tcb;
            TcpPcb.seg_free(n->u.tcp_pcb);
            (void)net_seg_queue(n, tcb, last.data, last.seq, last.len);
        }
        s->write_seq = start_seq;
        return PROTOCORE_NET_ERR_MEM;
    }
    // Explicit cast narrows the sum, which the test above holds at PROTOCORE_NET_SND_BYTES
    s->used = (uint16_t)(s->used + len);
    return PROTOCORE_NET_OK;
}

protocore_net_err protocore_net_output(const protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || (p->kind != NET_PCB_CONN && p->kind != NET_PCB_CLOSED))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    net_tcp_output(n, p->index);
    return PROTOCORE_NET_OK;
}

void protocore_net_recved(const protocore_pcb *p, uint16_t len)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || p->kind != NET_PCB_CONN || !net_tcb_load(n, p->index))
    {
        return;
    }
    NetSend *const s = &n->send[p->index];
    // Explicit cast narrows the difference of two 16-bit values, which the test holds at zero or more
    s->unread = len < s->unread ? (uint16_t)(s->unread - len) : 0u;
    // RFC 9293 sec 3.8.6.2.2 MUST-39: the right edge of the window moves by one segment or by half of the buffer, and
    // by no less. TcpOut holds the rule, and asks for the ACK that tells the peer of the new edge.
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    const uint16_t mss = net_mss(n);
    net_out_load(n);
    to->wnd_args = (TcpOutWndArgs){.rcv_buff = PROTOCORE_NET_RCV_WND, .rcv_user = s->unread, .eff_snd_mss = mss};
    TcpOut.wnd_open(n->u.tcp_out);
    const embed_bool update = (embed_bool)(to->status == IDEMIP_OK && to->res.wnd_update);
    const TcpOutReply reply = to->reply;
    net_out_keep(n);
    net_tcb_store(n, p->index);
    if (update)
    {
        // Explicit cast keeps the eight control bits of the reply
        (void)net_tcp_send(n, reply.seq, reply.ack, (uint8_t)reply.flags, NULL, 0u, p->tos, p->ttl);
    }
}

uint16_t protocore_net_sndbuf(const protocore_pcb *p)
{
    const struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || p->kind != NET_PCB_CONN)
    {
        return 0u;
    }
    // Explicit cast narrows the room, which the static_assert on PROTOCORE_NET_SND_BYTES holds below 65536
    return (uint16_t)(PROTOCORE_NET_SND_BYTES - n->send[p->index].used);
}

protocore_pcb *protocore_net_tcp_find(uint16_t local_port, uint16_t remote_port)
{
    struct IdemipNetStorage *const n = s_net;
    for (uint16_t i = 0u; n != NULL && i < IDEMIP_TCP_PCBS; i++)
    {
        protocore_pcb *const p = &n->pcb[i];
        if ((p->kind == NET_PCB_CONN || p->kind == NET_PCB_CLOSED) && p->local_port == local_port &&
            p->remote_port == remote_port)
        {
            return p;
        }
    }
    return NULL;
}

protocore_udp_pcb *protocore_net_udp_find(uint16_t local_port)
{
    struct IdemipNetStorage *const n = s_net;
    for (uint16_t i = 0u; n != NULL && i < IDEMIP_UDP_PCBS; i++)
    {
        if (n->udp[i].in_use && n->udp[i].local_port == local_port)
        {
            return &n->udp[i];
        }
    }
    return NULL;
}

void protocore_net_nagle_disable(const protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n != NULL && p != NULL && p->kind == NET_PCB_CONN)
    {
        n->send[p->index].nodelay = EMBED_TRUE;
    }
}

void protocore_net_rcv_wnd_update(const protocore_pcb *p, uint16_t len)
{
    (void)p;
    (void)len;
}

void protocore_net_opt_set(void *p, uint32_t opt)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL)
    {
        return;
    }
    // The option goes in so_options of either block. A block of this file is in one of the two
    // pools, and the pool tells which struct it is.
    for (uint16_t i = 0u; i < IDEMIP_TCP_PCBS + IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        if (p == (void *)&n->pcb[i])
        {
            n->pcb[i].so_options |= opt;
            return;
        }
    }
    for (uint16_t i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        if (p == (void *)&n->udp[i])
        {
            n->udp[i].so_options |= opt;
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// The packet buffer calls
// ---------------------------------------------------------------------------

void protocore_net_pbuf_free(const protocore_pbuf *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL)
    {
        return;
    }
    for (uint8_t i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        if (&n->pbufs[i].pbuf == p)
        {
            n->pbufs[i].taken = EMBED_FALSE;
            return;
        }
    }
    // A received run names the receive buffer of the link. The drain gives that buffer back.
}

uint16_t protocore_net_pbuf_copy(const protocore_pbuf *p, void *dst, uint16_t len, uint16_t off)
{
    if (p == NULL || dst == NULL || off >= p->len)
    {
        return 0u;
    }
    const uint16_t take = (uint16_t)((p->len - off) < len ? (p->len - off) : len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = (const uint8_t *)p->payload + off, .bytes = take);
    return take;
}

protocore_pbuf *protocore_net_pbuf_alloc(int layer, uint16_t len, int type)
{
    (void)layer;
    (void)type;
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || len > PROTOCORE_NET_PBUF_BYTES)
    {
        return NULL;
    }
    for (uint8_t i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        NetPbuf *const b = &n->pbufs[i];
        if (!b->taken)
        {
            b->taken = EMBED_TRUE;
            b->pbuf = (protocore_pbuf){.next = NULL, .payload = b->octets, .tot_len = len, .len = len};
            return &b->pbuf;
        }
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// The UDP calls. Each one runs in the stack task.
// ---------------------------------------------------------------------------

protocore_udp_pcb *protocore_net_udp_new(void)
{
    struct IdemipNetStorage *const n = net_up();
    if (n == NULL)
    {
        return NULL;
    }
    // The block takes both IP versions. An entry of idemIP takes one version, and so the block opens one entry of each.
    UdpPcbIo *const ui = IDEMIP_UDP_PCB_IO(n->u.udp_pcb);
    ui->open_args = (UdpPcbOpenArgs){.ip_version = 4u, .lite = EMBED_FALSE};
    UdpPcb.open(n->u.udp_pcb);
    if (ui->status != IDEMIP_OK)
    {
        return NULL;
    }
    const uint16_t index4 = ui->index;
    ui->open_args = (UdpPcbOpenArgs){.ip_version = 6u, .lite = EMBED_FALSE};
    UdpPcb.open(n->u.udp_pcb);
    const embed_bool open6 = (embed_bool)(ui->status == IDEMIP_OK);
    const uint16_t index6 = ui->index;
    for (uint16_t i = 0u; open6 && i < IDEMIP_UDP_PCBS; i++)
    {
        if (!n->udp[i].in_use)
        {
            n->udp[i] = (protocore_udp_pcb){
                .multicast_ttl = NET_MULTICAST_TTL, .index = index4, .index6 = index6, .in_use = 1u};
            return &n->udp[i];
        }
    }
    if (open6)
    {
        ui->pcb_args.index = index6;
        UdpPcb.close(n->u.udp_pcb);
    }
    ui->pcb_args.index = index4;
    UdpPcb.close(n->u.udp_pcb);
    return NULL;
}

// The binding that holds @p port with PROTOCORE_NET_OPT_REUSEADDR, other than @p p, or NULL. The seam binds each
// block on an IPv4 address of any, and so the port alone names the binding.
static protocore_udp_pcb *net_udp_reuse_holder(struct IdemipNetStorage *n, const protocore_udp_pcb *p, uint16_t port)
{
    for (uint16_t i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        protocore_udp_pcb *const o = &n->udp[i];
        if (o != p && o->in_use && port != 0u && o->local_port == port &&
            (o->so_options & PROTOCORE_NET_OPT_REUSEADDR) != 0u)
        {
            return o;
        }
    }
    return NULL;
}

protocore_net_err protocore_net_udp_bind(protocore_udp_pcb *p, const protocore_net_ip *a, uint16_t port)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || !p->in_use)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    // The bind takes a port that another binding holds where both set PROTOCORE_NET_OPT_REUSEADDR. The block then
    // shares the entry of the holder, and its own entry goes back. The first block that names the entry takes each
    // datagram.
    const protocore_udp_pcb *const holder =
        (p->so_options & PROTOCORE_NET_OPT_REUSEADDR) != 0u ? net_udp_reuse_holder(n, p, port) : NULL;
    if (holder != NULL)
    {
        UdpPcbIo *const own = IDEMIP_UDP_PCB_IO(n->u.udp_pcb);
        own->pcb_args.index = p->index;
        UdpPcb.close(n->u.udp_pcb);
        own->pcb_args.index = p->index6;
        UdpPcb.close(n->u.udp_pcb);
        p->index = holder->index;
        p->index6 = holder->index6;
        p->local_port = port;
        return PROTOCORE_NET_OK;
    }
    // An address of one version binds only the entry of that version. The address of any binds both entries, to one
    // port.
    static const uint8_t any[IDEMIP_UDP_PCB_ADDR_BYTES] = {0};
    const embed_bool only4 = (embed_bool)(a != NULL && protocore_net_ip_is_v4(a));
    const embed_bool only6 = (embed_bool)(a != NULL && protocore_net_ip_is_v6(a));
    UdpPcbIo *const ui = IDEMIP_UDP_PCB_IO(n->u.udp_pcb);
    ui->bind_args = (UdpPcbAddrArgs){
        .ip = only4 ? a->bytes : any, .rand = protocore_platform_rand_u32(), .index = p->index, .port = port};
    if (!only6)
    {
        UdpPcb.bind(n->u.udp_pcb);
        if (ui->status != IDEMIP_OK)
        {
            return PROTOCORE_NET_ERR_USE;
        }
        port = ui->port;
    }
    ui->bind_args = (UdpPcbAddrArgs){
        .ip = only6 ? a->bytes : any, .rand = protocore_platform_rand_u32(), .index = p->index6, .port = port};
    if (!only4)
    {
        UdpPcb.bind(n->u.udp_pcb);
        if (ui->status != IDEMIP_OK)
        {
            // A refused bind holds no port. idemIP has no call that takes a port off an entry. Thus the IPv4 entry
            // closes, and the open takes a free one, which the close gave back.
            if (!only6)
            {
                ui->pcb_args.index = p->index;
                UdpPcb.close(n->u.udp_pcb);
                ui->open_args = (UdpPcbOpenArgs){.ip_version = 4u, .lite = EMBED_FALSE};
                UdpPcb.open(n->u.udp_pcb);
                p->index = ui->index;
            }
            return PROTOCORE_NET_ERR_USE;
        }
        port = ui->port;
    }
    p->local_port = port;
    return PROTOCORE_NET_OK;
}

void protocore_net_udp_recv(protocore_udp_pcb *p, protocore_net_udp_recv_fn fn, void *arg)
{
    if (p != NULL)
    {
        p->on_recv = fn;
        p->arg = arg;
    }
}

protocore_net_err protocore_net_udp_sendto(const protocore_udp_pcb *p, const protocore_pbuf *b,
                                           const protocore_net_ip *a, uint16_t port)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || b == NULL || a == NULL || !p->in_use ||
        (!protocore_net_ip_is_v4(a) && !protocore_net_ip_is_v6(a)))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    if (protocore_net_ip_is_v6(a))
    {
        // RFC 6724 sec 4: an address that the application bound is the source. The IPv6 entry of the binding holds it.
        UdpPcbIo *const ui = IDEMIP_UDP_PCB_IO(n->u.udp_pcb);
        ui->pcb_args.index = p->index6;
        UdpPcb.load(n->u.udp_pcb);
        const uint8_t *const bound = ui->status == IDEMIP_OK ? ui->info.local_ip : NULL;
        // The seam reports a refusal where no route names a hop.
        return net6_udp_send(n, bound, p->local_port, p->tos, p->multicast_ttl, a->bytes, port, b->payload, b->len)
                   ? PROTOCORE_NET_OK
                   : PROTOCORE_NET_ERR_CONN;
    }
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || !net_tx_hold(n))
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    // RFC 1122 sec 3.2.1.3 (a): 0.0.0.0 is a source only while the host learns its address, and the DHCPv4 client
    // sends those datagrams itself. Thus an interface with no address takes no datagram.
    if (ni->addr == 0u)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    const uint32_t dst = net_ip4_word(a->bytes);
    // RFC 1112 sec 6.1: a datagram to a host group carries the TTL of the block, and each other one the default TTL.
    const uint8_t ttl =
        (dst & IDEMIP_IP4_CLASS_D_MASK) == IDEMIP_IP4_CLASS_D_TAG ? p->multicast_ttl : (uint8_t)IDEMIP_IP_DEFAULT_TTL;
    return net_udp_send(n, ni->addr, p->local_port, p->tos, ttl, dst, port, b->payload, b->len)
               ? PROTOCORE_NET_OK
               : PROTOCORE_NET_ERR_CONN;
}

void protocore_net_udp_remove(protocore_udp_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || !p->in_use)
    {
        return;
    }
    // A block that shares its entry with another binding leaves the entry to that binding.
    embed_bool shared = EMBED_FALSE;
    for (uint16_t i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        if (&n->udp[i] != p && n->udp[i].in_use && n->udp[i].index == p->index)
        {
            shared = EMBED_TRUE;
        }
    }
    if (!shared)
    {
        UdpPcbIo *const ui = IDEMIP_UDP_PCB_IO(n->u.udp_pcb);
        ui->pcb_args.index = p->index;
        UdpPcb.close(n->u.udp_pcb);
        ui->pcb_args.index = p->index6;
        UdpPcb.close(n->u.udp_pcb);
    }
    *p = (protocore_udp_pcb){0};
}

protocore_net_err protocore_net_igmp_join(const protocore_net_ip *nif, const protocore_net_ip *grp)
{
    (void)nif;
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || grp == NULL || !protocore_net_ip_is_v4(grp))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    // RFC 1112 sec 4: each host is a member of the all-hosts group from its start, and stays one. RFC 2236 sec 6 sends
    // no report for it. Thus the join has no work left.
    if (net_ip4_word(grp->bytes) == IDEMIP_IGMP_ALL_SYSTEMS)
    {
        return PROTOCORE_NET_OK;
    }
    IgmpIo *const gi = IDEMIP_IGMP_IO(n->u.igmp);
    gi->group_args.group = net_ip4_word(grp->bytes);
    gi->group_args.rand = protocore_platform_rand_u32();
    gi->group_args.now_ms = n->now_ms;
    gi->group_args.netif = 0u;
    Igmp.join(n->u.igmp);
    const protocore_net_err err = gi->status == IDEMIP_OK ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_VAL;
    // RFC 3376 sec 5.1: a change of the interface state sends a State-Change Report at once. RFC 2236 sec 3 sends an
    // unsolicited Report at once.
    net_igmp_owed(n);
    return err;
}

protocore_net_err protocore_net_igmp_leave(const protocore_net_ip *nif, const protocore_net_ip *grp)
{
    (void)nif;
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || grp == NULL || !protocore_net_ip_is_v4(grp))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    // RFC 1112 sec 4: the membership of the all-hosts group is permanent. Thus a leave of it leaves the host a member.
    if (net_ip4_word(grp->bytes) == IDEMIP_IGMP_ALL_SYSTEMS)
    {
        return PROTOCORE_NET_OK;
    }
    IgmpIo *const gi = IDEMIP_IGMP_IO(n->u.igmp);
    gi->group_args.group = net_ip4_word(grp->bytes);
    gi->group_args.rand = protocore_platform_rand_u32();
    gi->group_args.now_ms = n->now_ms;
    gi->group_args.netif = 0u;
    Igmp.leave(n->u.igmp);
    const protocore_net_err err = gi->status == IDEMIP_OK ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_VAL;
    // RFC 3376 sec 5.1 sends a State-Change Report, and RFC 2236 sec 3 sends a Leave Group where this host sent the
    // last Report.
    net_igmp_owed(n);
    return err;
}

// RFC 2710 sec 4: a Multicast Listener Done for @p group, to the all-routers group. It has a Hop Limit of 1 and the
// Router Alert option, and goes from the source of net6_mld_source.
static void net6_mld_done(struct IdemipNetStorage *n, const uint8_t *group)
{
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    net6_mld_source(n, src);
    if (!net_tx_hold(n))
    {
        return;
    }
    uint8_t *const hbh = n->transmit + NET_IP6_OFF;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hbh, .src = s_net6_mld_hbh, .bytes = NET_MLD_HBH_LEN);
    uint8_t *const msg = hbh + NET_MLD_HBH_LEN;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .bytes = IDEMIP_ICMP6_MLD_MSG_LEN, .val = 0u);
    idemip_icmp6_hdr_write(msg, (uint8_t)IDEMIP_ICMP6_MLD_DONE, 0u);
    net6_copy(msg + 8u, group);
    net6_cksum_put(msg + 2u, net6_cksum(msg, IDEMIP_ICMP6_MLD_MSG_LEN, src, s_net6_all_routers, IDEMIP_IP6_NH_ICMPV6));
    uint8_t mac[IDEMIP_MAC_LEN];
    net6_group_mac(n, s_net6_all_routers, mac);
    (void)net6_post(n, src, s_net6_all_routers, IDEMIP_IP6_NH_HOPOPT, 1u, 0u,
                    NET_MLD_HBH_LEN + IDEMIP_ICMP6_MLD_MSG_LEN, mac);
}

protocore_net_err protocore_net_mld6_join(const protocore_net_ip *nif, const protocore_net_ip *grp)
{
    (void)nif;
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || grp == NULL || !protocore_net_ip_is_v6(grp) ||
        idemip_ip6_addr_type(grp->bytes) != IDEMIP_IP6_TYPE_MULTICAST)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    // RFC 4291 sec 2.8: each node is a member of the all-nodes group from its start, and RFC 2710 sec 4 sends no
    // report for it. Thus the join has no work left.
    if (idemip_ip6_addr_is_all_nodes(grp->bytes))
    {
        return PROTOCORE_NET_OK;
    }
    uint8_t group[IDEMIP_IP6_ADDR_LEN];
    net6_copy(group, grp->bytes);
    const Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
    net6_join(n, group);
    return mi->status == IDEMIP_OK ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_VAL;
}

protocore_net_err protocore_net_mld6_leave(const protocore_net_ip *nif, const protocore_net_ip *grp)
{
    (void)nif;
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || grp == NULL || !protocore_net_ip_is_v6(grp) ||
        idemip_ip6_addr_type(grp->bytes) != IDEMIP_IP6_TYPE_MULTICAST)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    // RFC 4291 sec 2.8: the membership of the all-nodes group is permanent. Thus a leave of it leaves the node a
    // member.
    if (idemip_ip6_addr_is_all_nodes(grp->bytes))
    {
        return PROTOCORE_NET_OK;
    }
    uint8_t group[IDEMIP_IP6_ADDR_LEN];
    net6_copy(group, grp->bytes);
    Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
    mi->group_args = (Mld6GroupArgs){.group = group,
                                     .now_ms = n->now_ms,
                                     .rand = protocore_platform_rand_u32(),
                                     .netif = 0u,
                                     .done_always = EMBED_FALSE};
    Mld6.leave(n->u.mld6);
    if (mi->status != IDEMIP_OK)
    {
        return PROTOCORE_NET_ERR_VAL;
    }
    if (mi->send_done)
    {
        net6_mld_done(n, group);
    }
    if (mi->send_v2)
    {
        net6_mld_v2(n);
    }
    return PROTOCORE_NET_OK;
}

// ---------------------------------------------------------------------------
// The name server
// ---------------------------------------------------------------------------

typedef struct
{
    protocore_net_call base;
    protocore_net_ip server;
} NetDnsServerCall;

static protocore_net_err net_dns_server_set_do(protocore_net_call *c)
{
    const NetDnsServerCall *const k = (const NetDnsServerCall *)c;
    s_net->dns_server = k->server;
    s_net->dns_of_dhcp6 = EMBED_FALSE;
    return PROTOCORE_NET_OK;
}

protocore_net_err protocore_net_dns_server_set(const protocore_net_ip *server)
{
    if (server == NULL || (!protocore_net_ip_is_v4(server) && !protocore_net_ip_is_v6(server)))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    if (net_up() == NULL)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    NetDnsServerCall k = {.server = *server};
    return protocore_net_call_marshal(net_dns_server_set_do, &k.base);
}

static protocore_net_err net_dns_server_get_do(protocore_net_call *c)
{
    NetDnsServerCall *const k = (NetDnsServerCall *)c;
    k->server = s_net->dns_server;
    return k->server.family == PROTOCORE_IP_NONE ? PROTOCORE_NET_ERR_VAL : PROTOCORE_NET_OK;
}

embed_bool protocore_net_dns_server_get(protocore_net_ip *server)
{
    if (server == NULL || net_up() == NULL)
    {
        return EMBED_FALSE;
    }
    NetDnsServerCall k = {0};
    if (protocore_net_call_marshal(net_dns_server_get_do, &k.base) != PROTOCORE_NET_OK)
    {
        return EMBED_FALSE;
    }
    *server = k.server;
    return EMBED_TRUE;
}

static protocore_net_err net_ntp_server_get_do(protocore_net_call *c)
{
    NetDnsServerCall *const k = (NetDnsServerCall *)c;
    k->server = s_net->ntp_server;
    return k->server.family == PROTOCORE_IP_NONE ? PROTOCORE_NET_ERR_VAL : PROTOCORE_NET_OK;
}

embed_bool protocore_net_ntp_server_get(protocore_net_ip *server)
{
    if (server == NULL || net_up() == NULL)
    {
        return EMBED_FALSE;
    }
    NetDnsServerCall k = {0};
    if (protocore_net_call_marshal(net_ntp_server_get_do, &k.base) != PROTOCORE_NET_OK)
    {
        return EMBED_FALSE;
    }
    *server = k.server;
    return EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// The address text
// ---------------------------------------------------------------------------

int protocore_net_ip_parse(const char *s, protocore_net_ip *out)
{
    if (s == NULL || out == NULL)
    {
        return 0;
    }
    IpV.args = (IpArgs){.text = s, .out = out};
    Ip.parse(NULL);
    return IpV.ok ? 1 : 0;
}

char *protocore_net_ip_print(const protocore_net_ip *a, char *buf, int cap)
{
    if (buf == NULL || cap <= 0)
    {
        return buf;
    }
    buf[0] = '\0';
    if (a != NULL)
    {
        // Explicit cast widens the room, which the test above holds above zero
        IpV.args = (IpArgs){.ip = a, .buf = buf, .cap = (size_t)cap};
        Ip.format(NULL);
    }
    return buf;
}

EMBED_END_DECLS
