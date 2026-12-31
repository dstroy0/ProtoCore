// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip_net.c
 * @brief The stack task of idemIP and the protocore_net_* calls over it. See idemip_answers.h.
 *
 * idemIP decides, and this file acts. Dispatch reads each received frame and reports what it decided. The stack
 * task calls the callback of the control block, and gives the descriptor back. The send path takes the octets of a
 * write into the send storage of the TCB. TcpOut runs the connection: it opens and closes it, runs its timers, and
 * builds each segment. Output of idemIP takes the segment, and it does each step from there to the frames in the ring.
 *
 * Only the stack task touches a cell of idemIP. A call from another task goes through protocore_net_call_marshal.
 */

#include "embed_clock.h" // EMBED_CLOCK_TICKS_PER_MICRO
#include "protocore_config.h"

#include "ports/idemip/idemip_net.h"

#include "src/idemip.h" // each unit of idemIP, its borrow and its operand block

#include "embed_atomic.h"                     // The done word of a marshaled call, and the grantor of the call ring.
#include "embed_ticket_ring.h"                // The call ring and its turnstiles.
#include "endian/endian.h"                    // The octets of a number (magna_extremitas).
#include "memoria_operor/memoria_operor.h"    // The copies into the send storage and the frame buffers (memor).
#include "ports/board_profiles/dram2_pools.h" // The zero of the pools of the stack.
#include "server/core/worker/worker.h"        // mmgr_buf_zero, and the owners of the units.
#include "shared/octets/octets.h"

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
 *        finds its entry still in use waits for its turn. Thus a deeper burst is slower and not wrong.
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

EMBED_STATIC_ASSERT(3u * IDEMIP_IID_SECRET_BYTES <= PROTOCORE_SECURE_WORK_NET,
                    "PROTOCORE_SECURE_WORK_NET must hold the kept key and the two keys of a start");
EMBED_STATIC_ASSERT(IDEMIP_IID_SECRET_BYTES + IDEMIP_PERMUTE_KEY_BYTES <= PROTOCORE_SECURE_WORK_NET,
                    "PROTOCORE_SECURE_WORK_NET must hold the kept key and the key of the source ports");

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

/**
 * @brief The longest time that a DNS question keeps its place with no caller that asks for it. The three tries of a
 *        question take 14 seconds, and a caller asks again on each of its own passes.
 */
#define NET_DNS_UNREAD_MS 30000u

/** @brief The longest wait of the stack task between two passes, in scheduler ticks. */
#ifndef PROTOCORE_NET_PASS_TICKS
#define PROTOCORE_NET_PASS_TICKS 10u
#endif

/** @brief The octets of each buffer that protocore_net_pbuf_alloc gives out. idemip_net.h holds their count. */
#define PROTOCORE_NET_PBUF_BYTES (IDEMIP_ETH_MAX_PAYLOAD - IDEMIP_IPV4_HDR_LEN - IDEMIP_UDP_HDR_LEN)

/** @brief The longest message that this file builds for Output: an Ethernet payload with no IPv4 header. */
#define NET_MESSAGE_BYTES (IDEMIP_ETH_MAX_PAYLOAD - IDEMIP_IPV4_HDR_LEN)
EMBED_STATIC_ASSERT(IDEMIP_OUTPUT_BYTES >= IDEMIP_ETH_MAX_PAYLOAD,
                    "a row of Output has the largest datagram of this file");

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

/**
 * @brief The loopback interface: interface 1, and its IPv4 address 127.0.0.1 in host order (RFC 1122 sec 3.2.1.3 case
 *        (g)). The loopif unit of idemIP is its link.
 */
#define NET_LOOP_IF 1u
#define NET_LOOP_ADDR4 0x7F000001u
/** @brief The most frames that one pass takes from the loopback interface. A reply of a frame can add a frame. */
#define NET_LOOP_TURNS (4u * IDEMIP_LOOPIF_FRAMES)
EMBED_STATIC_ASSERT(NET_LOOP_IF < IDEMIP_NETIF_COUNT,
                    "the loopback interface needs a second entry of the interface table");

// The hardware address of the loopback interface. No wire reaches it. Thus each frame on it carries this address in
// both places of its Ethernet header, and Dispatch reads the frame as one to this interface.
static const embed_u8 s_net_loop_mac[IDEMIP_MAC_LEN] = {0u};
#if IDEMIP_ENABLE_IPV6
// RFC 4291 sec 2.5.3: the loopback address ::1, which the loopif owns.
static const embed_u8 s_net_loop6[IDEMIP_IP6_ADDR_LEN] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                          0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};
#endif

EMBED_STATIC_ASSERT(PROTOCORE_NET_SND_BYTES <= 0xFFFFu, "a send storage offset is 16 bits");
EMBED_STATIC_ASSERT(PROTOCORE_NET_RCV_WND <= 0xFFFFu, "the window of a connection fits the 16-bit Window field");
EMBED_STATIC_ASSERT(PROTOCORE_NET_CALL_SHIFT <= EMBED_TICKET_RING_SHIFT_MAX,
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

/** @brief The send storage of one TCB. TcpOut copies no octets, and its queue names the octets here. */
typedef struct
{
    embed_u8 octets[PROTOCORE_NET_SND_BYTES];
    embed_u32 first_seq;    ///< the sequence number of the first octet
    embed_u16 used;         ///< the octets written since the storage went empty
    embed_u16 given;        ///< the octets of those that the queue of TcpOut has
    embed_u16 acked;        ///< the octets of those that the peer acknowledged
    embed_bool nodelay;     ///< the Nagle algorithm is off (RFC 9293 sec 3.7.4 MUST-17)
    embed_bool close_waits; ///< the user closed the connection, and TcpOut does not have the CLOSE yet
} NetSend;

/** @brief One buffer that protocore_net_pbuf_alloc gave out. */
typedef struct
{
    protocore_pbuf pbuf;
    embed_u8 octets[PROTOCORE_NET_PBUF_BYTES];
    embed_bool taken;
} NetPbuf;

#if PROTOCORE_ENABLE_DNS_RESOLVER
/**
 * @brief What carries one question of the DNS unit, at the index of that question. The unit runs the question: its
 *        tries, its servers, and the match of each answer.
 */
typedef struct
{
    protocore_udp_pcb *udp;  ///< the binding of the source port, EMBED_NULL where no question is here
    protocore_pcb *tcp;      ///< the connection of the question after a truncated answer, EMBED_NULL for none
    embed_u8 *reply;         ///< the message of that connection behind its length field, in the plain pool
    embed_word reply_len;    ///< the octets of the connection that arrived, the length field included
    embed_u16 reply_whole;   ///< the message octets that the length field gives (RFC 1035 sec 4.2.2)
    protocore_net_ip answer; ///< the address, PROTOCORE_IP_NONE where the question ended with none
    embed_u32 asked_ms;      ///< the time of the last lookup of the name
    embed_bool ended;        ///< the unit ended the question, and answer holds the result
} NetDnsQuestion;
#endif

/** @brief The cells of the units of idemIP. */
typedef struct
{
    embed_u8 *netif;
    embed_u8 *loopif;
    embed_u8 *arp;
    embed_u8 *vlan;
    embed_u8 *iid;
    embed_u8 *ip4_route;
    embed_u8 *ip4_forward;
    embed_u8 *ip6_forward;
    embed_u8 *ip4_reass;
    embed_u8 *ip4_frag;
    embed_u8 *ip4_ident;
    embed_u8 *ip6_reass;
    embed_u8 *ip6_frag;
    embed_u8 *igmp;
    embed_u8 *mld6;
    embed_u8 *icmp_in;
    embed_u8 *icmp6_in;
    embed_u8 *ip4_addr;
    embed_u8 *ip6_addr;
    embed_u8 *ip6_select;
    embed_u8 *ip6_ident;
    embed_u8 *output;
    embed_u8 *pmtu4;
    embed_u8 *raw_pcb;
    embed_u8 *udp_pcb;
    embed_u8 *udplite;
    embed_u8 *tcp_pcb;
    embed_u8 *tcp_in;
    embed_u8 *tcp_out;
    embed_u8 *tcp_isn;
    embed_u8 *dns;
    embed_u8 *timeouts;
    embed_u8 *tick;
    embed_u8 *dispatch;
    embed_u8 *stats;
    embed_u8 *phy[IDEMIP_NETIF_COUNT];
    embed_u8 *dma[IDEMIP_NETIF_COUNT];
    embed_u8 *nd6[IDEMIP_NETIF_COUNT];
    embed_u8 *acd[IDEMIP_NETIF_COUNT];
    embed_u8 *autoip[IDEMIP_NETIF_COUNT];
    embed_u8 *dhcp4[IDEMIP_NETIF_COUNT];
    embed_u8 *dhcp6[IDEMIP_NETIF_COUNT];
    embed_u8 *dad[IDEMIP_NETIF_COUNT];
    embed_u8 *slaac[IDEMIP_NETIF_COUNT];
    embed_u8 *rdnss[IDEMIP_NETIF_COUNT];
    embed_u8 *ndp[IDEMIP_NETIF_COUNT];
} NetUnits;

/** @brief The stack task: the units, the control blocks, the send storage and the ticket of the next call. */
struct IdemipNetStorage
{
    NetUnits u;
    protocore_pcb pcb[IDEMIP_TCP_PCBS + IDEMIP_TCP_LISTEN_PCBS]; ///< a TCB at its index, a listener after them
    NetSend *send; ///< the send storage of each TCB, IDEMIP_TCP_PCBS of them, in a cellblock of its own
    protocore_udp_pcb udp[IDEMIP_UDP_PCBS];
    NetPbuf pbufs[PROTOCORE_NET_PBUFS];
    protocore_pbuf rx; ///< the run that a receive callback gets
    embed_u8 *message; ///< the NET_MESSAGE_BYTES octets that take each message before Output takes it
#if !PROTOCORE_NET_IID_EUI64
    embed_u8 *iid_key; ///< a key of this boot only, in the secure pool, until a store keeps it. EMBED_NULL for none
#endif
    embed_bool ndp_bound; ///< Ndp has its units, and gives interface 0 its IPv6 addresses
    embed_word call_read; ///< the ticket of the next call that the stack task runs
    protocore_platform_task task;
    const IdemIpPhyDriver *driver;            ///< the link driver of interface 0
    IdemIpDhcp4Cfg dhcp_cfg;                  ///< the configuration that Dhcp4.bind takes
    embed_u8 dhcp_chaddr[IDEMIP_MAC_LEN];     ///< 'chaddr', the hardware address of interface 0
    embed_u8 dhcp_msg[NET_DHCP_MSG_BYTES];    ///< the message of Dhcp4.build, Dhcp6.build or Dns.build, sent at once
    IdemIpDhcp6Cfg dhcp6_cfg;                 ///< the configuration that Dhcp6.bind takes
    embed_u8 duid[NET_DHCP6_DUID_LEN];        ///< the DUID-LL of the host (RFC 8415 sec 11.4), for DHCPv4 and DHCPv6
    embed_u32 iaid;                           ///< the IAID of interface 0 (RFC 8415 sec 12), for DHCPv4 and DHCPv6
    protocore_udp_pcb *dhcp6_udp;             ///< the binding of port 546
    embed_u8 dhcp6_addr[IDEMIP_IP6_ADDR_LEN]; ///< the address that interface 0 took from the IA_NA
    embed_u32 dhcp6_lease_ms;                 ///< the time of the Reply that gave the lifetimes of dhcp6_addr
    embed_bool dhcp6_addr_held;               ///< Ndp has dhcp6_addr
    embed_bool dhcp6_started;                 ///< the DHCPv6 client runs on this link
    embed_bool dhcp6_stateless;               ///< it runs Information-request (RFC 8415 sec 18.2.6)
    protocore_udp_pcb *dhcp_udp;              ///< the binding of port 68
    embed_u32 lease_address;                  ///< the address that interface 0 took from the lease, 0 for none
    embed_u32 static_address;                 ///< the address that the caller set, 0 for none
    embed_u32 static_mask;                    ///< the mask of static_address
    embed_u32 static_gateway;                 ///< the gateway of static_address, 0 for none
    embed_u8 acd_mac[IDEMIP_MAC_LEN];         ///< the hardware address of interface 0, which the ACD unit reads
    protocore_net_ip dns_server;              ///< the name server that the resolver asks, PROTOCORE_IP_NONE for none
    protocore_net_ip ntp_server;              ///< the time server of the last lease, PROTOCORE_IP_NONE for none
    protocore_net_ip dhcp4_dns;               ///< the name server of the DHCPv4 lease, PROTOCORE_IP_NONE for none
    protocore_net_ip dhcp4_ntp;               ///< the time server of the DHCPv4 lease, PROTOCORE_IP_NONE for none
    embed_bool dns_of_dhcp6;                  ///< dns_server came from a DHCPv6 Reply
    embed_bool ntp_of_dhcp6;                  ///< ntp_server came from a DHCPv6 Reply
    embed_bool dns_of_router;                 ///< dns_server came from a Router Advertisement
    embed_bool rx_multicast;                  ///< the datagram in rx came to a multicast address
#if PROTOCORE_ENABLE_DNS_RESOLVER
    NetDnsQuestion dns[IDEMIP_DNS_QUERIES]; ///< the carrier of each question of the DNS unit
    protocore_net_ip dns_default;           ///< PROTOCORE_DNS_SERVER, for the time that dns_server is none
    protocore_net_ip dns_asked;             ///< the name server that the DNS unit has
    const embed_u8 *rx_dst;                 ///< the destination address of the datagram in rx
#endif
    Dhcp4Route dhcp_routes[IDEMIP_DHCP4_ROUTE_MAX]; ///< the RFC 3442 routes of the last DHCPACK
    embed_u16 dhcp_route_count;                     ///< routes in dhcp_routes
    embed_u32 now_ms;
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
// The unit that forms the interface identifiers of RFC 7217. Ndp itself forms those of the EUI-64.
#if PROTOCORE_NET_IID_EUI64
#define NET_IID_CELL 0u
#else
#define NET_IID_CELL NET_UNIT_CELL(IDEMIP_IID_BORROW)
#endif
// The DNS unit is there only for the resolver.
#if PROTOCORE_ENABLE_DNS_RESOLVER
#define NET_DNS_CELL NET_UNIT_CELL(IDEMIP_DNS_BORROW)
#else
#define NET_DNS_CELL 0u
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
     NET_UNIT_CELL(IDEMIP_PMTU4_BORROW) + NET_UNIT_CELL(IDEMIP_IP6_IDENT_BORROW) +                                     \
     NET_UNIT_CELL(IDEMIP_IP6_ADDR_BORROW) + NET_UNIT_CELL(IDEMIP_IP6_REASS_BORROW) +                                  \
     NET_UNIT_CELL(IDEMIP_ICMP6_IN_BORROW) + NET_UNIT_CELL(IDEMIP_MLD6_BORROW) + NET_UNIT_CELL(IDEMIP_ND6_BORROW) +    \
     NET_UNIT_CELL(IDEMIP_DAD_BORROW) + NET_UNIT_CELL(IDEMIP_SLAAC_BORROW) + NET_UNIT_CELL(IDEMIP_LOOPIF_BORROW) +     \
     NET_UNIT_CELL(IDEMIP_IP4_IDENT_BORROW) + NET_UNIT_CELL(IDEMIP_IP6_SELECT_BORROW) +                                \
     NET_UNIT_CELL(IDEMIP_RDNSS_BORROW) + NET_UNIT_CELL(IDEMIP_NDP_BORROW) + NET_IID_CELL + NET_DNS_CELL)
#define NET_CTX_CELLS_BYTES PROTOCORE_CELLBLOCK_BYTES(EMBED_SIZEOF(struct IdemipNetStorage))
#define NET_SEND_CELLS_BYTES PROTOCORE_CELLBLOCK_BYTES(EMBED_SIZEOF(NetSend) * IDEMIP_TCP_PCBS)
// The frame storage of interface 0, apart from each borrow: each pool starts on a cache line (dma.h).
#define NET_RX_FRAMES_BYTES (IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE)
#define NET_TX_FRAMES_BYTES (IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE)
// The borrow of Output with its rows of datagrams, and then the message buffer. The sum is a whole number of cache
// lines, as a frame pool is.
#define NET_OUT_MESSAGE_AT IDEMIP_ROUND_UP(IDEMIP_OUTPUT_BORROW, MMGR_CARCER_ALIGN)
#define NET_OUT_BYTES IDEMIP_ROUND_UP(NET_OUT_MESSAGE_AT + NET_MESSAGE_BYTES, IDEMIP_CACHE_LINE_BYTES)

// Where the die has a second segment of DRAM (pool_placement.h), pools of the stack go there.
// ESP32-S3: the receive frames take the first segment, and the send cells take the second. These are the two
// largest pools there. The rows of Output follow the receive frames.
//
// Classic ESP32: the six pools take the segment. The EdgeCache proxy takes 28 KB of it. In a build with it, the context
// stays in the static segment.
#if PROTOCORE_HAS_DRAM2 && PROTOCORE_HAS_DRAM3
PROTOCORE_POOL_STORAGE(net_unit_cells, NET_UNIT_BYTES);
PROTOCORE_POOL_STORAGE(net_ctx_cells, NET_CTX_CELLS_BYTES);
#if IDEMIP_TCP_PCBS <= 10
PROTOCORE_POOL_IN_SEGMENT(dram3, net_send_cells, NET_SEND_CELLS_BYTES);
#else
PROTOCORE_POOL_STORAGE(net_send_cells, NET_SEND_CELLS_BYTES);
#endif
PROTOCORE_POOL_IN_SEGMENT(dram2, net_rx_frames, NET_RX_FRAMES_BYTES);
PROTOCORE_POOL_IN_SEGMENT(dram2, net_out_rows, NET_OUT_BYTES);
ParsMemoriaeInternae(net_tx_frames, NET_TX_FRAMES_BYTES);
#elif PROTOCORE_HAS_DRAM2
#if PROTOCORE_ENABLE_EDGE_CACHE
PROTOCORE_POOL_STORAGE(net_ctx_cells, NET_CTX_CELLS_BYTES);
#else
PROTOCORE_POOL_IN_SEGMENT(dram2, net_ctx_cells, NET_CTX_CELLS_BYTES);
#endif
PROTOCORE_POOL_IN_SEGMENT(dram2, net_unit_cells, NET_UNIT_BYTES);
PROTOCORE_POOL_IN_SEGMENT(dram2, net_send_cells, NET_SEND_CELLS_BYTES);
PROTOCORE_POOL_IN_SEGMENT(dram2, net_rx_frames, NET_RX_FRAMES_BYTES);
PROTOCORE_POOL_IN_SEGMENT(dram2, net_tx_frames, NET_TX_FRAMES_BYTES);
PROTOCORE_POOL_IN_SEGMENT(dram2, net_out_rows, NET_OUT_BYTES);
#else
PROTOCORE_POOL_STORAGE(net_unit_cells, NET_UNIT_BYTES);
PROTOCORE_POOL_STORAGE(net_ctx_cells, NET_CTX_CELLS_BYTES);
PROTOCORE_POOL_STORAGE(net_send_cells, NET_SEND_CELLS_BYTES);
PROTOCORE_POOL_STORAGE(net_out_rows, NET_OUT_BYTES);
ParsMemoriaeInternae(net_rx_frames, NET_RX_FRAMES_BYTES);
ParsMemoriaeInternae(net_tx_frames, NET_TX_FRAMES_BYTES);
#endif
LocusCarcerum(net_unit_site, MMGR_MINIMUM_SECURITY(net_unit_cells));
LocusCarcerum(net_ctx_site, MMGR_MINIMUM_SECURITY(net_ctx_cells));
LocusCarcerum(net_send_site, MMGR_MINIMUM_SECURITY(net_send_cells));

EMBED_STATIC_ASSERT(MMGR_CARCER_ALIGN >= IDEMIP_ALIGN,
                    "a cell of MMgr starts on MMGR_CARCER_ALIGN, and a unit needs IDEMIP_ALIGN");

// The context. The start sets the pointer once, and only the stack task reads through it after that.
static struct IdemipNetStorage *s_net;

// The call ring (embed_ticket_ring.h). Each task that is not the stack task takes a ticket from the grantor. It
// then grants and pushes the entry of that ticket, each in a pass of the turnstiles. The stack task pops each entry in
// ticket order, in a pass of its own, and releases it after a drain. A lane and the mask of the ring each take a
// cache line. A cell of MMgr starts on MMGR_CARCER_ALIGN only; thus these are not in the context.
static EmbedTurnstiles s_net_call_turnstiles;
static EmbedTicketRing s_net_call_ring;
static EmbedTicketRingSlot s_net_call_slots[1u << PROTOCORE_NET_CALL_SHIFT];
// The grantor: the ticket of the next call that a task posts.
static embed_atomic_word s_net_call_next;

embed_u8 *protocore_net_rx_frames(void)
{
    return mmgr_pars_storage_net_rx_frames;
}

embed_u8 *protocore_net_tx_frames(void)
{
    return mmgr_pars_storage_net_tx_frames;
}

// ---------------------------------------------------------------------------
// The cells and the bring-up
// ---------------------------------------------------------------------------

// One zeroed cell of the units. EMBED_NULL where the cellblock has no room.
static embed_u8 *net_take(embed_word bytes, const CellOwner *owner, embed_bool *whole)
{
    embed_u8 *const cell = (embed_u8 *)net_unit_site.net_unit_cells.persistent_buf_alloc(bytes, owner);
    if (cell == EMBED_NULL)
    {
        *whole = EMBED_FALSE;
        return EMBED_NULL;
    }
    mmgr_buf_zero(cell, bytes);
    return cell;
}

// Takes the cell of each unit that the stack task uses. False where the cellblock cannot hold one of them. Each
// other borrow stays EMBED_NULL: Dispatch and Tick skip a EMBED_NULL borrow, and each entry of a unit refuses one.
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
    u->ip6_ident = net_take(IDEMIP_IP6_IDENT_BORROW, idemip_owner_ip6_ident, &whole);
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
    u->rdnss[0] = net_take(IDEMIP_RDNSS_BORROW, idemip_owner_rdnss, &whole);
    u->ndp[0] = net_take(IDEMIP_NDP_BORROW, idemip_owner_ndp, &whole);
#if PROTOCORE_ENABLE_DNS_RESOLVER
    u->dns = net_take(IDEMIP_DNS_BORROW, idemip_owner_dns, &whole);
#endif
#if !PROTOCORE_NET_IID_EUI64
    // The generator holds the two RFC 7217 sec 5 keys, as the ISN unit holds its RFC 6528 key, and clear zeroes them
    u->iid = net_take(IDEMIP_IID_BORROW, idemip_owner_iid, &whole);
#endif
    // The rows of datagrams have a pool of their own, which one start of the stack uses
    u->output = mmgr_pars_storage_net_out_rows;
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
    Ip6Ident.clear(u->ip6_ident);
    Output.clear(u->output);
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
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        Dma.clear(u->dma[i]);
        Nd6.clear(u->nd6[i]);
        Acd.clear(u->acd[i]);
        AutoIp.clear(u->autoip[i]);
        Dhcp4.clear(u->dhcp4[i]);
        Dhcp6.clear(u->dhcp6[i]);
        Dad.clear(u->dad[i]);
        Slaac.clear(u->slaac[i]);
        Rdnss.clear(u->rdnss[i]);
        Ndp.clear(u->ndp[i]);
    }
}

// Binds the send path of idemIP, and then the units that send through it. Igmp and Mld6 send each message that they
// owe. TcpOut sends each acknowledgment and each reset.
static embed_bool net_bind_output(const NetUnits *u)
{
    OutputIo *const oi = IDEMIP_OUTPUT_IO(u->output);
    oi->bind_args = (OutputBindArgs){.stats = u->stats,
                                     .netif = u->netif,
                                     .loopif = u->loopif,
                                     .vlan = u->vlan,
                                     .arp = u->arp,
                                     .ip4_addr = u->ip4_addr,
                                     .ip4_route = u->ip4_route,
                                     .igmp = u->igmp,
                                     .pmtu4 = u->pmtu4,
                                     .ip4_ident = u->ip4_ident,
                                     .ip6_select = u->ip6_select,
                                     .mld6 = u->mld6,
                                     .ip6_ident = u->ip6_ident,
                                     .share_key = protocore_platform_rand_u32()};
    Output.bind(u->output);
    IgmpIo *const gi = IDEMIP_IGMP_IO(u->igmp);
    gi->bind_args.output = u->output;
    Igmp.bind(u->igmp);
    Mld6Io *const mi = IDEMIP_MLD6_IO(u->mld6);
    mi->bind_args.output = u->output;
    Mld6.bind(u->mld6);
    TcpOutIo *const to = IDEMIP_TCP_OUT_IO(u->tcp_out);
    to->bind_args = (TcpOutBindArgs){
        .stats = u->stats, .netif = u->netif, .output = u->output, .tcp_pcb = u->tcp_pcb, .tcp_isn = u->tcp_isn};
    TcpOut.bind(u->tcp_out);
    return (embed_bool)(oi->status == IDEMIP_OK && gi->status == IDEMIP_OK && mi->status == IDEMIP_OK &&
                        to->status == IDEMIP_OK);
}

// Binds the units that each interface shares: the receive path and the scheduler.
static embed_bool net_bind_shared(const NetUnits *u)
{
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u->dispatch);
    di->bind_args.output = u->output;
    di->bind_args.stats = u->stats;
    di->bind_args.netif = u->netif;
    di->bind_args.loopif = u->loopif;
    di->bind_args.vlan = u->vlan;
    di->bind_args.arp = u->arp;
    di->bind_args.ip4_addr = u->ip4_addr;
    di->bind_args.ip4_reass = u->ip4_reass;
    di->bind_args.icmp_in = u->icmp_in;
    di->bind_args.group.igmp = u->igmp;
    di->bind_args.ip6_addr = u->ip6_addr;
    di->bind_args.ip6_reass = u->ip6_reass;
    di->bind_args.icmp6_in = u->icmp6_in;
    di->bind_args.group.mld6 = u->mld6;
    di->bind_args.raw_pcb = u->raw_pcb;
    di->bind_args.udp.pcb = u->udp_pcb;
    di->bind_args.udp.lite = u->udplite;
    di->bind_args.tcp.pcb = u->tcp_pcb;
    di->bind_args.tcp.in = u->tcp_in;
    di->bind_args.tcp.isn = u->tcp_isn;
    di->bind_args.tcp.out = u->tcp_out;
    Dispatch.bind(u->dispatch);
    if (di->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    TickIo *const ti = IDEMIP_TICK_IO(u->tick);
    ti->bind_args.dispatch = u->dispatch;
    ti->bind_args.output = u->output;
    ti->bind_args.tcp_out = u->tcp_out;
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

// The state of the link of interface 0, from its driver into the interface table. Output sends nothing on a link that
// is down. RFC 4862 sec 5.3: an interface becomes enabled when it attaches to a link, and a new access point is a new
// link. Thus the interface is up only while its link is up, and Ndp starts again at each link.
static void net_link_state(const NetUnits *u, const IdemIpPhyDriver *driver)
{
    const embed_bool up = (embed_bool)(driver->link != EMBED_NULL && driver->link().up);
    NetifIo *const ni = IDEMIP_NETIF_IO(u->netif);
    ni->if_args.index = 0u;
    // Explicit cast keeps the flag bits in the 16 bits of the field
    const embed_u16 state = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_MULTICAST);
    ni->if_args.set = up ? state : 0u;
    ni->if_args.clear = up ? 0u : state;
    Netif.set_flags(u->netif);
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
    di->if_args = (DispatchIfArgs){.dma = u->dma[0], .ndp = u->ndp[0], .vid = 1u, .index = 0u};
    Dispatch.if_bind(u->dispatch);
    OutputIo *const oi = IDEMIP_OUTPUT_IO(u->output);
    oi->if_args = (OutputIfArgs){.dma = u->dma[0], .nd6 = u->nd6[0], .vid = 1u, .index = 0u};
    Output.if_bind(u->output);
    net_link_state(u, driver);
    // The scheduler builds a Time Exceeded in the message buffer
    TickIo *const ti = IDEMIP_TICK_IO(u->tick);
    ti->if_args = (TickIfArgs){.dma = u->dma[0],
                               .nd6 = u->nd6[0],
                               .ndp = u->ndp[0],
                               .out = mmgr_pars_storage_net_out_rows + NET_OUT_MESSAGE_AT,
                               .out_cap = NET_MESSAGE_BYTES,
                               .index = 0u};
    Tick.if_bind(u->tick);
    return di->status == IDEMIP_OK && oi->status == IDEMIP_OK && ti->status == IDEMIP_OK;
}

// RFC 1122 sec 3.2.1.3 case (g): this binds the loopback interface. Output puts each datagram to this host in a region
// of the loopif. The drain in net_loop_drain gives each region to Dispatch as a frame of this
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
    ni->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_LOOPBACK);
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

// Gives the first @p args.payload_len octets of the message buffer to Output as one IPv4 datagram. True where Output
// has it. Output then finds the path and the hardware address, and it sends the datagram when it can. RFC 1112 sec 6.1:
// a datagram to a group has no copy for this host, because the seam has no setting for that copy.
//
// RFC 6864 sec 5.2: the source of the Identification holds back while each value is in use. A datagram that fits the
// path then goes with DF set, as an atomic datagram that takes no value (sec 4.1). False for a datagram that does not
// fit, and the caller can send it again later.
static embed_bool net_ip4_send(struct IdemipNetStorage *n, OutputSend4Args args)
{
    OutputIo *const oi = IDEMIP_OUTPUT_IO(n->u.output);
    args.payload = n->message;
    args.netif = IDEMIP_OUTPUT_NETIF_ANY;
    args.no_copy = EMBED_TRUE;
    oi->now_ms = n->now_ms;
    oi->send4_args = args;
    Output.send4(n->u.output);
    if (oi->status == IDEMIP_BUSY && !args.df)
    {
        oi->send4_args.df = EMBED_TRUE;
        Output.send4(n->u.output);
    }
    return (embed_bool)(oi->status == IDEMIP_OK);
}

// Gives the first @p args.payload_len octets of the message buffer to Output as one IPv6 packet, as net_ip4_send does
// (RFC 3493 sec 5.2).
static embed_bool net6_send(struct IdemipNetStorage *n, OutputSend6Args args)
{
    OutputIo *const oi = IDEMIP_OUTPUT_IO(n->u.output);
    args.payload = n->message;
    args.netif = IDEMIP_OUTPUT_NETIF_ANY;
    args.no_copy = EMBED_TRUE;
    oi->now_ms = n->now_ms;
    oi->send6_args = args;
    Output.send6(n->u.output);
    return (embed_bool)(oi->status == IDEMIP_OK);
}

// The record of interface 0: its hardware address, its address, mask and gateway. EMBED_NULL where it has no record.
static const NetifIo *net_netif(const struct IdemipNetStorage *n)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->if_args.index = 0u;
    Netif.get(n->u.netif);
    return ni->status == IDEMIP_OK ? ni : EMBED_NULL;
}

// The address octets of an IPv4 address in host order, in network order.
static void net_ip4_octets(embed_u32 address, embed_u8 *out)
{
    // Explicit casts take one octet each out of the word
    out[0] = (embed_u8)(address >> 24);
    out[1] = (embed_u8)(address >> 16);
    out[2] = (embed_u8)(address >> 8);
    out[3] = (embed_u8)address;
}

// The IPv4 address in network order at @p octets, as a word in host order.
static embed_u32 net_ip4_word(const embed_u8 *octets)
{
    return ((embed_u32)octets[0] << 24) | ((embed_u32)octets[1] << 16) | ((embed_u32)octets[2] << 8) | octets[3];
}

// The IPv4 address, mask and gateway of interface 0. Output puts the gateway in the route table. A new address clears
// that table. Thus each path MTU of the last network goes with it. False where Netif refuses the address.
static embed_bool net_addr4_put(struct IdemipNetStorage *n, embed_u32 address, embed_u32 netmask, embed_u32 gateway)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = address;
    ni->addr4_args.netmask = netmask;
    ni->addr4_args.gw = gateway;
    Netif.set_addr4(n->u.netif);
    if (ni->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    Ip4Route.clear(n->u.ip4_route);
    return EMBED_TRUE;
}

EMBED_STATIC_ASSERT(IDEMIP_ENABLE_IP4_IDENT, "the port takes each IPv4 Identification from Ip4Ident of idemIP");
EMBED_STATIC_ASSERT(IDEMIP_ENABLE_IP4_IDENT_PERMUTE, "the port gives Ip4Ident of idemIP a key");
EMBED_STATIC_ASSERT(IDEMIP_ENABLE_TCP_ICMP, "the port takes the TCB of each ICMP error from Dispatch of idemIP");
EMBED_STATIC_ASSERT(IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE, "the port lets a SYN open a connection from TIME-WAIT");
EMBED_STATIC_ASSERT(IDEMIP_ENABLE_ND6_SOURCE_ROUTER,
                    "the port takes the lifetimes of each prefix from Nd6Io::view of idemIP");

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

// Reads the clock for each call that follows. RFC 8985 sec 4 needs the time of a segment finer than a quarter of the
// smallest round trip. Thus TcpOut gets the microseconds of the same moment, in the ticks that EMBED_CLOCK_HZ states.
static void net_clock_read(struct IdemipNetStorage *n)
{
    n->now_ms = protocore_platform_millis();
    IDEMIP_TCP_OUT_IO(n->u.tcp_out)->rack_args.now_ticks = protocore_platform_micros() * EMBED_CLOCK_TICKS_PER_MICRO;
}

// The control block of TCB @p tcb.
static protocore_pcb *net_pcb_of(struct IdemipNetStorage *n, embed_u16 tcb)
{
    return tcb < IDEMIP_TCP_PCBS ? &n->pcb[tcb] : EMBED_NULL;
}

// Loads TCB @p tcb into the operand block of TcpPcb. False where the TCB is not open.
static embed_bool net_tcb_load(struct IdemipNetStorage *n, embed_u16 tcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    tp->pcb_args.index = tcb;
    TcpPcb.load(n->u.tcp_pcb);
    return tp->status == IDEMIP_OK;
}

// The TOS, the TTL and the Nagle setting of block @p p go into its TCB, for each segment that TcpOut sends (RFC 9293
// sec 3.9.1.9 MUST-48). The transport writes the first two members of the block at any time. The TTL of a block names
// IPv4 alone, and a zero takes CurHopLimit for IPv6. TcpPcb.opt writes each option of the TCB. Thus the others get the
// values of an open.
static void net_tcb_marks(struct IdemipNetStorage *n, const protocore_pcb *p)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    if (!net_tcb_load(n, p->index))
    {
        return;
    }
    const embed_u8 ttl4 = p->ttl != 0u ? p->ttl : IDEMIP_IP_DEFAULT_TTL;
    const embed_u8 ttl = tp->info.ip_version == 6u ? 0u : ttl4;
    const embed_bool nodelay = n->send[p->index].nodelay;
    if (tp->info.tos == p->tos && tp->info.ttl == ttl &&
        (embed_bool)((tp->ctl.tx & IDEMIP_TCP_TX_NODELAY) != 0u) == nodelay)
    {
        return;
    }
    tp->opt_args = (TcpPcbOptArgs){.index = p->index,
                                   .tos = p->tos,
                                   .ttl = ttl,
                                   .r2 = IDEMIP_TCP_MAXRTX,
                                   .r2_syn = IDEMIP_TCP_SYNMAXRTX,
                                   .nodelay = nodelay};
    TcpPcb.opt(n->u.tcp_pcb);
}

// The operands of the TcpOut entries that run TCB @p tcb: the time of the pass, and zeros.
static TcpOutRunArgs *net_run_args(struct IdemipNetStorage *n, embed_u16 tcb)
{
    TcpOutRunArgs *const args = &IDEMIP_TCP_OUT_IO(n->u.tcp_out)->run_args;
    *args = (TcpOutRunArgs){.now_ms = n->now_ms, .pcb = tcb};
    return args;
}

// Frees control block @p p. Where @p release is EMBED_TRUE, the TCB of the block closes too.
static void net_pcb_free(struct IdemipNetStorage *n, protocore_pcb *p, embed_bool release)
{
    // The block of a connection sits at the place of its TCB, and a block that the transport let go names no TCB.
    // Thus the TCB comes from the place of the block.
    const embed_bool connection = p >= &n->pcb[0] && p < &n->pcb[IDEMIP_TCP_PCBS];
    if (release && connection)
    {
        // Explicit cast narrows the place, which IDEMIP_TCP_PCBS holds below 65536
        const embed_u16 tcb = (embed_u16)(p - &n->pcb[0]);
        IDEMIP_TCP_PCB_IO(n->u.tcp_pcb)->pcb_args.index = tcb;
        TcpPcb.close(n->u.tcp_pcb);
        n->send[tcb] = (NetSend){0};
    }
    *p = (protocore_pcb){0};
}

// Fills control block @p p from the loaded TCB @p tcb.
static void net_pcb_fill(struct IdemipNetStorage *n, protocore_pcb *p, embed_u16 tcb)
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
// listener where it holds no IPv4 one. The listeners of idemIP share one table. Thus no two blocks share a place.
// EMBED_NULL where no block holds the listener.
static protocore_pcb *net_listener_block(struct IdemipNetStorage *n, embed_u16 listener)
{
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        protocore_pcb *const lp = &n->pcb[IDEMIP_TCP_PCBS + i];
        if (lp->kind == NET_PCB_LISTEN && (lp->index == listener || lp->index6 == listener))
        {
            return lp;
        }
    }
    return EMBED_NULL;
}

// The octets that the peer acknowledged since the last call. The storage starts again at its first octet when the peer
// has each octet of it.
static embed_u16 net_tcp_acked(struct IdemipNetStorage *n, embed_u16 tcb)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    NetSend *const s = &n->send[tcb];
    if (s->given == 0u || !net_tcb_load(n, tcb))
    {
        return 0u;
    }
    // The difference has a sign because the sequence space wraps. The SYN has the number in front of the octets, and
    // the FIN has the number behind them.
    const embed_i32 past = (embed_i32)(tp->vars.snd_una - s->first_seq);
    const embed_i32 covered = past < (embed_i32)s->given ? past : (embed_i32)s->given;
    if (covered <= (embed_i32)s->acked)
    {
        return 0u;
    }
    // Explicit casts narrow the counts, which s->given holds below 65536
    const embed_u16 fresh = (embed_u16)(covered - (embed_i32)s->acked);
    s->acked = (embed_u16)covered;
    if (s->acked == s->used)
    {
        s->acked = 0u;
        s->given = 0u;
        s->used = 0u;
    }
    n->pcb[tcb].snd_queuelen = s->used != 0u ? 1u : 0u;
    return fresh;
}

// Gives TcpOut the octets of TCB @p tcb that it does not have yet, as one entry of its queue. The CLOSE of the user
// goes behind them (RFC 9293 sec 3.10.2 and sec 3.10.4). Where the queue has no free entry, the two stay, and each
// later pass gives them again. Thus a run of short writes takes one entry.
static void net_tcp_give(struct IdemipNetStorage *n, embed_u16 tcb)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    const TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
    NetSend *const s = &n->send[tcb];
    if (s->given == s->used && !s->close_waits)
    {
        return;
    }
    net_tcb_marks(n, &n->pcb[tcb]);
    if (s->given != s->used)
    {
        if (s->given == 0u && net_tcb_load(n, tcb))
        {
            // The peer has each octet of an earlier write. Thus the first octet takes SND.NXT.
            s->first_seq = tp->vars.snd_nxt;
        }
        TcpOutRunArgs *const args = net_run_args(n, tcb);
        args->data = s->octets + s->given;
        // Explicit cast narrows the difference of two 16-bit counts, and given is at most used
        args->len = (embed_u16)(s->used - s->given);
        TcpOut.write(n->u.tcp_out);
        if (to->status != IDEMIP_OK)
        {
            return;
        }
        s->given = s->used;
    }
    if (s->close_waits)
    {
        (void)net_run_args(n, tcb);
        TcpOut.close(n->u.tcp_out);
        s->close_waits = EMBED_FALSE;
    }
}

// The user has @p len octets of TCB @p tcb. TcpOut opens the window for them (RFC 9293 sec 3.8.6.2.2).
static void net_tcp_taken(struct IdemipNetStorage *n, embed_u16 tcb, embed_u16 len)
{
    net_run_args(n, tcb)->len = len;
    TcpOut.taken(n->u.tcp_out);
}

// Signals the user of control block @p p that its connection went away, and frees the block.
static void net_tcp_gone(struct IdemipNetStorage *n, protocore_pcb *p, protocore_net_err err, embed_bool release)
{
    const protocore_net_err_fn fn = p->kind == NET_PCB_CONN ? p->on_err : EMBED_NULL;
    void *const arg = p->arg;
    net_pcb_free(n, p, release);
    if (fn != EMBED_NULL)
    {
        fn(arg, err);
    }
}

// Gives @p len octets at @p text to the user of control block @p p, as one run. A block with no receive callback takes
// the octets and drops them, and the window opens for them.
static void net_tcp_deliver(struct IdemipNetStorage *n, protocore_pcb *p, const embed_u8 *text, embed_u16 len)
{
    if (len == 0u)
    {
        return;
    }
    if (p->kind == NET_PCB_CLOSED)
    {
        // The user closed both directions, and nobody reads this data. RFC 9293 sec 3.6.1 SHLD-3 has a reset tell the
        // peer of the loss.
        protocore_net_abort(p);
        return;
    }
    if (p->kind != NET_PCB_CONN)
    {
        return;
    }
    if (p->on_recv == EMBED_NULL)
    {
        net_tcp_taken(n, p->index, len);
        return;
    }
    n->rx = (protocore_pbuf){.next = EMBED_NULL, .payload = (void *)(embed_address)text, .tot_len = len, .len = len};
    // The window of the connection is what its ring takes, and the transport opens it only as the ring drains. Thus
    // the ring holds each segment that the window lets in, and the transport does not refuse one.
    (void)p->on_recv(p->arg, p, &n->rx, PROTOCORE_NET_OK);
}

// The receive buffer of descriptor @p desc. A unit can keep the frame in it past the call that took the frame.
static embed_u8 *net_rx_frame(embed_u16 desc)
{
    return mmgr_pars_storage_net_rx_frames + ((embed_word)IDEMIP_DISPATCH_DESC_INDEX(desc) * IDEMIP_DMA_BUF_STRIDE);
}

// RFC 9293 sec 3.10.7.4 SHLD-31: the kept segments that RCV.NXT reached, in sequence order.
static void net_tcp_held(struct IdemipNetStorage *n, protocore_pcb *p, embed_u16 tcb)
{
    DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    for (embed_u16 guard = 0u; guard < IDEMIP_TCP_OOSEQ_SEGS; guard++)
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
    const embed_u16 old = IDEMIP_DISPATCH_IO(n->u.dispatch)->reopened;
    if (old == IDEMIP_TCP_PCB_NONE)
    {
        return;
    }
    n->send[old] = (NetSend){0};
    net_tcp_gone(n, net_pcb_of(n, old), PROTOCORE_NET_ERR_CLSD, EMBED_FALSE);
}

// The connection of TCB @p tcb is open. The user of a listener gets it in its accept callback, and the user of a
// connect gets it in its connect callback. False where the connection ended here.
static embed_bool net_tcp_opened(struct IdemipNetStorage *n, protocore_pcb *p, embed_u16 tcb)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    if (p->kind == NET_PCB_CONN)
    {
        const protocore_net_connect_fn fn = p->on_connect;
        p->on_connect = EMBED_NULL;
        if (fn != EMBED_NULL)
        {
            (void)fn(p->arg, p, PROTOCORE_NET_OK);
        }
        return EMBED_TRUE;
    }
    if (p->kind != NET_PCB_FREE || !net_tcb_load(n, tcb))
    {
        return EMBED_TRUE;
    }
    const embed_u16 listener = tp->info.listener;
    net_pcb_fill(n, p, tcb);
    const protocore_pcb *const lp = net_listener_block(n, listener);
    protocore_net_err e = PROTOCORE_NET_ERR_VAL;
    if (lp != EMBED_NULL)
    {
        p->tos = lp->tos;
        p->ttl = lp->ttl;
        p->so_options = lp->so_options;
        e = lp->on_accept != EMBED_NULL ? lp->on_accept(lp->arg, p, PROTOCORE_NET_OK) : PROTOCORE_NET_ERR_VAL;
    }
    if (e != PROTOCORE_NET_OK && p->kind == NET_PCB_CONN)
    {
        // With no listener, no user takes the connection. RFC 9293 sec 3.10.5: the peer gets a reset.
        protocore_net_abort(p);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Acts on the TCP decision of the last Dispatch.input, over the frame at @p frame. TcpOut sent each segment that the
// decision asks for.
static void net_tcp_act(struct IdemipNetStorage *n, const embed_u8 *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if ((di->act & IDEMIP_DISPATCH_ACT_TCP) == 0u)
    {
        return;
    }
    // RFC 9293 sec 3.9.2.2 SHLD-26: a hard ICMP error ends the connection that it quotes, as a reset does.
    if (di->pcb_kind != IDEMIP_DISPATCH_PCB_TCP && di->tcp_icmp_verdict != IDEMIP_TCP_ICMP_ABORT)
    {
        return;
    }
    const embed_u32 act = di->tcp_act;
    const embed_u16 tcb = di->pcb;
    const embed_u16 text_off = di->text_off;
    const embed_u16 text_len = di->text_len;
    const embed_bool deliver = (di->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u;
    protocore_pcb *const p = net_pcb_of(n, tcb);
    if (p == EMBED_NULL)
    {
        return;
    }
    if ((act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u && !net_tcp_opened(n, p, tcb))
    {
        return;
    }
    if ((act & IDEMIP_TCP_IN_ACT_ACKED) != 0u)
    {
        const embed_u16 freed = net_tcp_acked(n, tcb);
        if (p->kind == NET_PCB_CONN && p->on_sent != EMBED_NULL && freed != 0u)
        {
            (void)p->on_sent(p->arg, p, freed);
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
    if ((act & IDEMIP_TCP_IN_ACT_CLOSING) != 0u && p->kind == NET_PCB_CONN && p->on_recv != EMBED_NULL)
    {
        // The FIN of the peer. The end of the stream is a receive with no buffer, and the transport reads it so.
        (void)p->on_recv(p->arg, p, EMBED_NULL, PROTOCORE_NET_OK);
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
    net_tcp_give(n, tcb);
}

// With no TCB free, a new SYN finds none to open, the listener refuses each connection, and the new call finds none.
// RFC 1122 sec 4.2.2.13 lets a TCB in TIME-WAIT give way to a new connection. Thus the one nearest its deadline goes.
// EMBED_TRUE where one went.
static embed_bool net_tcb_reclaim(struct IdemipNetStorage *n)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    embed_u16 oldest_wait = IDEMIP_TCP_PCB_NONE;
    embed_u32 oldest_deadline = 0u;
    for (embed_u16 tcb = 0u; tcb < IDEMIP_TCP_PCBS; tcb++)
    {
        if (!net_tcb_load(n, tcb))
        {
            return EMBED_FALSE;
        }
        if (tp->state == IDEMIP_TCP_STATE_TIME_WAIT &&
            (oldest_wait == IDEMIP_TCP_PCB_NONE || (embed_i32)(tp->ctl.time_wait_deadline - oldest_deadline) < 0))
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

// What a timer of TcpOut found on TCB @p tcb: the end of the connection, or no event. IDEMIP_TCP_OUT_EV_R1 is advice
// (RFC 9293 sec 3.8.3 SHLD-9), and the transport has its own timeouts.
static void net_tcp_event(struct IdemipNetStorage *n, embed_u16 tcb, embed_u8 events)
{
    if ((events & (IDEMIP_TCP_OUT_EV_TIMEOUT | IDEMIP_TCP_OUT_EV_CLOSED)) == 0u)
    {
        return;
    }
    const embed_bool timeout = (embed_bool)((events & IDEMIP_TCP_OUT_EV_TIMEOUT) != 0u);
    net_tcp_gone(n, &n->pcb[tcb], timeout ? PROTOCORE_NET_ERR_ABRT : PROTOCORE_NET_ERR_CLSD, EMBED_TRUE);
}

// Gives each TCB the marks of its connection. The pass runs this before it takes a frame, because an acknowledgment can
// go out as the frame comes in.
static void net_tcp_marks(struct IdemipNetStorage *n)
{
    for (embed_u16 tcb = 0u; tcb < IDEMIP_TCP_PCBS; tcb++)
    {
        const protocore_pcb *const p = &n->pcb[tcb];
        if (p->kind == NET_PCB_CONN || p->kind == NET_PCB_CLOSED)
        {
            net_tcb_marks(n, p);
        }
    }
}

// Gives TcpOut the octets and the CLOSE of each connection that it does not have yet. With no TCB free, the oldest
// TIME-WAIT goes.
static void net_tcp_pass(struct IdemipNetStorage *n)
{
    embed_u16 free_tcbs = 0u;
    for (embed_u16 tcb = 0u; tcb < IDEMIP_TCP_PCBS; tcb++)
    {
        if (!net_tcb_load(n, tcb))
        {
            free_tcbs++;
            continue;
        }
        net_tcp_give(n, tcb);
    }
    if (free_tcbs == 0u)
    {
        (void)net_tcb_reclaim(n);
    }
}

// ---------------------------------------------------------------------------
// UDP
// ---------------------------------------------------------------------------

// EMBED_TRUE where the two addresses are of one version and equal.
static embed_bool net_ip_same(const protocore_net_ip *left, const protocore_net_ip *right)
{
    if (left->family != right->family)
    {
        return EMBED_FALSE;
    }
    const embed_word len = protocore_net_ip_is_v6(left) ? IDEMIP_IP6_ADDR_LEN : 4u;
    return protocore_octets_eq(left->bytes, right->bytes, len);
}

// Gives the datagram of the last Dispatch.input to the callback of its binding.
static void net_udp_act(struct IdemipNetStorage *n, const embed_u8 *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if ((di->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u || di->pcb_kind != IDEMIP_DISPATCH_PCB_UDP ||
        (di->ip_version != 4u && di->ip_version != 6u))
    {
        return;
    }
    // The entry of each version names its own block. The block takes both versions.
    const embed_bool v6 = (embed_bool)(di->ip_version == 6u);
    protocore_udp_pcb *p = EMBED_NULL;
    for (embed_u16 i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        if (n->udp[i].in_use && (v6 ? n->udp[i].index6 : n->udp[i].index) == di->pcb)
        {
            p = &n->udp[i];
            break;
        }
    }
    if (p == EMBED_NULL || p->on_recv == EMBED_NULL)
    {
        return;
    }
    const embed_u8 *const ip = frame + di->ip_off;
    const embed_u8 *const dgram = di->udp;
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
#if PROTOCORE_ENABLE_DNS_RESOLVER
    n->rx_dst = v6 ? idemip_ip6_dst(ip) : &ip[16];
#endif
    const embed_u16 len = idemip_udp_payload_len(dgram);
    n->rx = (protocore_pbuf){
        .next = EMBED_NULL, .payload = (void *)(embed_address)(dgram + IDEMIP_UDP_HDR_LEN), .tot_len = len, .len = len};
    p->on_recv(p->arg, p, &n->rx, &src, idemip_udp_src_port(dgram));
}

// Builds one UDP datagram of @p len octets, and sends it with the TTL @p ttl. RFC 2131 sec 4.1: a client with no
// address yet sends from 0.0.0.0, and @p src then holds 0.0.0.0. False where it did not go.
static embed_bool net_udp_send(struct IdemipNetStorage *n, embed_u32 src, embed_u16 src_port, embed_u8 tos,
                               embed_u8 ttl, embed_u32 dst, embed_u16 dst_port, const void *data, embed_u16 len)
{
    if (len > PROTOCORE_NET_PBUF_BYTES)
    {
        return EMBED_FALSE;
    }
    embed_u8 *const dgram = n->message;
    // Explicit cast narrows the length, which PROTOCORE_NET_PBUF_BYTES holds below 65536
    const embed_u16 udp_len = (embed_u16)(IDEMIP_UDP_HDR_LEN + len);
    idemip_udp_build(dgram, src_port, dst_port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = data, .bytes = len);
    idemip_udp_cksum_write(dgram, udp_len, src, dst);
    return net_ip4_send(n, (OutputSend4Args){.dst = dst,
                                             .src = src,
                                             .payload_len = udp_len,
                                             .proto = IDEMIP_IP4_PROTO_UDP,
                                             .tos = tos,
                                             .ttl = ttl,
                                             .no_source = (embed_bool)(src == 0u)});
}

// ---------------------------------------------------------------------------
// DHCP: the lease of interface 0 (RFC 2131)
// ---------------------------------------------------------------------------

// The ARP Probe or the ARP Announcement that the last call of the ACD unit asked for (RFC 5227 sec 2.1.1, sec 2.3 and
// sec 2.4). Each one is a REQUEST for the address, and its sender is the address of interface 0. Sec 1.1: a sender of 0
// makes it a probe, and a sender equal to the target makes it an announcement.
static void net_acd_send(struct IdemipNetStorage *n, embed_u32 address, embed_bool probe)
{
    OutputIo *const oi = IDEMIP_OUTPUT_IO(n->u.output);
    oi->now_ms = n->now_ms;
    oi->arp_args = (OutputArpArgs){.tpa = address, .netif = 0u, .probe = probe};
    Output.arp(n->u.output);
}

// RFC 5227 sec 2.1: the probe of @p address before interface 0 uses it. Sec 2.4 (b) then defends the address one time
// in DEFEND_INTERVAL, and gives it up at a second conflict in that interval.
static void net_acd_claim(struct IdemipNetStorage *n, embed_u32 address)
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
static void net_acd_arp(struct IdemipNetStorage *n, const embed_u8 *frame, embed_word len)
{
    if (len < (embed_word)(IDEMIP_ETH_HDR_LEN + IDEMIP_ARP_LEN) || idemip_eth_type(frame) != IDEMIP_ETHERTYPE_ARP)
    {
        return;
    }
    AcdIo *const ai = IDEMIP_ACD_IO(n->u.acd[0]);
    ai->arp_in_args = (AcdArpInArgs){
        .packet = frame + IDEMIP_ETH_HDR_LEN, .now_ms = n->now_ms, .rand = protocore_platform_rand_u32()};
    Acd.arp_in(n->u.acd[0]);
    if (ai->send_probe || ai->send_announce)
    {
        net_acd_send(n, ai->ipaddr, ai->send_probe);
    }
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
    for (embed_u16 index = 0u; index < n->dhcp_route_count; index++)
    {
        const Dhcp4Route *const route = &n->dhcp_routes[index];
        if (route->netmask == 0u)
        {
            continue;
        }
        // Explicit casts keep the flag bits in the octet of the row
        const embed_u8 flags = route->router != 0u ? (embed_u8)(IDEMIP_IP4_ROUTE_F_GATEWAY | IDEMIP_IP4_ROUTE_F_STATIC)
                                                   : (embed_u8)IDEMIP_IP4_ROUTE_F_STATIC;
        ri->now_ms = n->now_ms;
        ri->add_args =
            (Ip4RouteAddArgs){.dst = route->dest, .netmask = route->netmask, .gw = route->router, .flags = flags};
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
    const embed_u32 address = (bound && n->dhcp_started) ? io->offered_ip : 0u;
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
        // RFC 2131 sec 4.4.5: a client with a new address does not use the old one again
        if (n->lease_address != 0u && net_addr4_put(n, 0u, 0u, 0u))
        {
            n->lease_address = 0u;
        }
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
                             embed_u16 port)
{
    (void)arg;
    (void)pcb;
    (void)port;
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || !n->dhcp_started)
    {
        return;
    }
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    io->input_args.msg = (const embed_u8 *)p->payload;
    io->input_args.len = p->len;
    io->input_args.src = (src != EMBED_NULL && protocore_net_ip_is_v4(src)) ? net_ip4_word(src->bytes) : 0u;
    io->input_args.rand = protocore_platform_rand_u32();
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
        embed_u8 server[4];
        net_ip4_octets(io->dns[0], server);
        protocore_net_ip4_set(&n->dhcp4_dns, server[0], server[1], server[2], server[3]);
        n->dns_server = n->dhcp4_dns;
        n->dns_of_dhcp6 = EMBED_FALSE;
        n->dns_of_router = EMBED_FALSE;
    }
    if (acked && io->ntp_count != 0u)
    {
        embed_u8 server[4];
        net_ip4_octets(io->ntp[0], server);
        protocore_net_ip4_set(&n->dhcp4_ntp, server[0], server[1], server[2], server[3]);
        n->ntp_server = n->dhcp4_ntp;
        n->ntp_of_dhcp6 = EMBED_FALSE;
    }
    // RFC 3442: the routes of option 121 of each DHCPACK replace the routes of the last one. A renewal can change
    // them, the mask or the router. Each such change goes to the address in use, and builds its route table again.
    const embed_word route_bytes = (embed_word)io->route_count * EMBED_SIZEOF(Dhcp4Route);
    const embed_bool same_routes = (embed_bool)(io->route_count == n->dhcp_route_count &&
                                                protocore_octets_eq(io->routes, n->dhcp_routes, route_bytes));
    if (acked && !same_routes)
    {
        n->dhcp_route_count = io->route_count;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->dhcp_routes, .src = io->routes, .bytes = route_bytes);
    }
    const NetifIo *const ni = net_netif(n);
    const embed_bool same_network =
        (embed_bool)(same_routes && ni != EMBED_NULL && ni->netmask == io->subnet_mask && ni->gw == io->router);
    if (acked && !same_network && n->lease_address == io->offered_ip &&
        net_addr4_put(n, n->lease_address, io->subnet_mask, io->router))
    {
        net_dhcp_routes_add(n);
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
    io->build_args.cap = EMBED_SIZEOF(n->dhcp_msg);
    Dhcp4.build(n->u.dhcp4[0]);
    if (io->status == IDEMIP_OK && io->len != 0u)
    {
        // Explicit cast narrows the length, which NET_DHCP_MSG_BYTES holds below 65536
        (void)net_udp_send(n, n->lease_address, IDEMIP_DHCP4_PORT_CLIENT, 0u, IDEMIP_IP_DEFAULT_TTL, io->dst,
                           io->dst_port, n->dhcp_msg, (embed_u16)io->len);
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
    const embed_u8 *const mac = n->driver->mac();
    n->duid[0] = 0u;
    n->duid[1] = 3u; // DUID-LL
    n->duid[2] = 0u;
    n->duid[3] = 1u; // Ethernet, the hardware type of RFC 826
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->duid + 4u, .src = mac, .bytes = IDEMIP_MAC_LEN);
    // Explicit cast keeps the 32 bits that the call reads
    n->iaid = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = mac + IDEMIP_MAC_LEN - 4u,
                                    .width = MMGR_ENDIAN_32);
}

// RFC 2131 sec 4.4.1: the client begins in INIT. RFC 4361 sec 6.1: each message carries the IAID and the DUID.
// RFC 8925 sec 3.2: the interface is not IPv6-only capable. The stack has no CLAT, and thus it cannot reach an
// IPv4-only destination over IPv6. The client does not ask for option 108.
static void net_dhcp_start(struct IdemipNetStorage *n)
{
    if (n->dhcp_udp == EMBED_NULL)
    {
        protocore_udp_pcb *const pcb = protocore_net_udp_new();
        if (pcb == EMBED_NULL)
        {
            return;
        }
        if (protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, IDEMIP_DHCP4_PORT_CLIENT) != PROTOCORE_NET_OK)
        {
            protocore_net_udp_remove(pcb);
            return;
        }
        protocore_net_udp_recv(pcb, net_dhcp_receive, EMBED_NULL);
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
    if (n->driver == EMBED_NULL || n->driver->link == EMBED_NULL || !n->driver->link().up || n->static_addr)
    {
        if (n->dhcp_started)
        {
            Dhcp4.stop(n->u.dhcp4[0]);
            n->dhcp_started = EMBED_FALSE;
            net_dhcp_apply(n);
        }
        // A static address takes no lease, and port 68 goes back to the bindings.
        if (n->static_addr && n->dhcp_udp != EMBED_NULL)
        {
            protocore_net_udp_remove(n->dhcp_udp);
            n->dhcp_udp = EMBED_NULL;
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
    const embed_u32 address = claimed ? n->static_address : 0u;
    const NetifIo *const held = net_netif(n);
    if (held == EMBED_NULL || held->addr == address)
    {
        return;
    }
    (void)net_addr4_put(n, address, address != 0u ? n->static_mask : 0u, address != 0u ? n->static_gateway : 0u);
}

// One step of the ACD unit in each pass. The interface first takes the address that the unit lets it use. The probe or
// the announcement that is due then goes, and the sender of an announcement is that address. A conflict on the lease
// waits for net_dhcp_pass.
static void net_acd_pass(struct IdemipNetStorage *n)
{
    AcdIo *const ai = IDEMIP_ACD_IO(n->u.acd[0]);
    ai->tick_args = (AcdTickArgs){.now_ms = n->now_ms, .rand = protocore_platform_rand_u32()};
    Acd.tick(n->u.acd[0]);
    const embed_bool probe = ai->send_probe;
    const embed_bool due = (embed_bool)(probe || ai->send_announce);
    const embed_u32 address = ai->ipaddr;
    if (n->static_addr)
    {
        n->acd_conflict = EMBED_FALSE;
        net_static_apply(n);
    }
    else
    {
        net_dhcp_apply(n);
    }
    if (due)
    {
        net_acd_send(n, address, probe);
    }
}

// ---------------------------------------------------------------------------
// IPv6: the bring-up of Ndp on interface 0, the groups, and the sends (RFC 8200, RFC 4861, RFC 4862)
// ---------------------------------------------------------------------------

/**
 * @brief RFC 1112 sec 6.1 and RFC 3493 sec 5.2: the TTL, or the IPv6 Hop Limit, of a datagram to a group when the
 *        sender names none.
 */
#define NET_MULTICAST_TTL 1u

static const embed_u8 s_net6_unspecified[IDEMIP_IP6_ADDR_LEN] = {0u};

static embed_bool net6_same(const embed_u8 *a, const embed_u8 *b)
{
    return protocore_octets_eq(a, b, IDEMIP_IP6_ADDR_LEN);
}

static void net6_copy(embed_u8 *dst, const embed_u8 *src)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = src, .bytes = IDEMIP_IP6_ADDR_LEN);
}

// RFC 8200 sec 8.1: the checksum of an upper-layer message, over the pseudo-header of IPv6 and the message. The
// caller zeroes the checksum field first.
static embed_u16 net6_cksum(const embed_u8 *upper, embed_word len, const embed_u8 *src, const embed_u8 *dst,
                            embed_u8 nh)
{
    // Explicit cast narrows the length, which one Ethernet frame holds far below 2^32
    const embed_u32 sum = idemip_ip6_pseudo_accum(0u, src, dst, (embed_u32)len, nh);
    return idemip_cksum_final(idemip_cksum_accum(sum, upper, len));
}

// The address of entry @p slot of interface 0, and its RFC 4862 sec 2 state. False where the entry holds none.
static embed_bool net6_addr_at(const struct IdemipNetStorage *n, embed_u8 slot, embed_u8 *addr,
                               IdemIpNetifAddr6State *state)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->addr6_args.index = 0u;
    ni->addr6_args.slot = slot;
    NetifAddr6.get(n->u.netif);
    if (ni->status != IDEMIP_OK || ni->addr6 == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    net6_copy(addr, ni->addr6);
    *state = ni->addr6_state;
    return EMBED_TRUE;
}

// The source address of a packet to @p dst, into @p out: RFC 6724 sec 5 over the addresses of interface 0, with
// rule 5.5 (RFC 10076 sec 3.2). False where no address may go.
static embed_bool net6_source(struct IdemipNetStorage *n, const embed_u8 *dst, embed_u8 *out)
{
    OutputIo *const oi = IDEMIP_OUTPUT_IO(n->u.output);
    oi->now_ms = n->now_ms;
    oi->path6_args = (OutputPath6Args){.dst = dst, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path6(n->u.output);
    if (oi->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    net6_copy(out, oi->path.src6);
    return EMBED_TRUE;
}

// RFC 2710 sec 4 and RFC 3810 sec 6.1: interface 0 joins the group @p group, or leaves it. The MLD unit sends the
// message for that. It refuses a change while an earlier message has no room in the ring. Thus the port gives the
// finished frames back to the ring, and asks one time more. PROTOCORE_NET_ERR_MEM where the unit still has no room.
static protocore_net_err net6_group_set(struct IdemipNetStorage *n, const embed_u8 *group, embed_bool join)
{
    Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
    mi->group_args = (Mld6GroupArgs){.group = group,
                                     .now_ms = n->now_ms,
                                     .rand = protocore_platform_rand_u32(),
                                     .netif = 0u,
                                     .done_always = EMBED_FALSE};
    void (*const change)(embed_u8 *work) = join ? Mld6.join : Mld6.leave;
    change(n->u.mld6);
    if (mi->status == IDEMIP_BUSY)
    {
        Dma.tx_reap(n->u.dma[0]);
        change(n->u.mld6);
    }
    if (mi->status == IDEMIP_BUSY)
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    return mi->status == IDEMIP_OK ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_VAL;
}

#if !PROTOCORE_NET_IID_EUI64
/** @brief The path of the key file in the mounted store. */
#define NET6_IID_KEY_PATH "/" PROTOCORE_NET_IID_KEY_FILE

// RFC 7217 sec 5: the secret key that the mounted store keeps, into @p key. False where the mount seam holds no store,
// or where the file holds no whole key. The stack is in each image, and the span of the file system accessor is static
// RAM. Thus the two calls on the key use the store of the mount seam directly.
static embed_bool net6_iid_key_load(embed_u8 *key)
{
    Mnt.active(EMBED_NULL);
    const protocore_mnt_backend *const store = MntV.backend;
    if (store == EMBED_NULL || store->size(NET6_IID_KEY_PATH) != (long)IDEMIP_IID_SECRET_BYTES)
    {
        return EMBED_FALSE;
    }
    const int file = store->open(NET6_IID_KEY_PATH, PROTOCORE_MNT_READ);
    if (file < 0)
    {
        return EMBED_FALSE;
    }
    embed_word total = 0u;
    int taken = 1;
    while (taken > 0 && total < IDEMIP_IID_SECRET_BYTES)
    {
        taken = store->read(file, key + total, IDEMIP_IID_SECRET_BYTES - total);
        // Explicit cast widens a count above zero
        total += (taken > 0) ? (embed_word)taken : 0u;
    }
    (void)store->close(file);
    return (embed_bool)(total == IDEMIP_IID_SECRET_BYTES);
}

// RFC 7217 sec 5: the mounted store keeps the secret key @p key. False where the mount seam holds no store, or where
// the store refuses the file.
static embed_bool net6_iid_key_store(const embed_u8 *key)
{
    Mnt.active(EMBED_NULL);
    const protocore_mnt_backend *const store = MntV.backend;
    if (store == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const int file = store->open(NET6_IID_KEY_PATH, PROTOCORE_MNT_WRITE);
    if (file < 0)
    {
        return EMBED_FALSE;
    }
    embed_word total = 0u;
    int taken = 1;
    while (taken > 0 && total < IDEMIP_IID_SECRET_BYTES)
    {
        taken = store->write(file, key + total, IDEMIP_IID_SECRET_BYTES - total);
        // Explicit cast widens a count above zero
        total += (taken > 0) ? (embed_word)taken : 0u;
    }
    return (embed_bool)(store->close(file) && total == IDEMIP_IID_SECRET_BYTES);
}

// RFC 7217 sec 5 and RFC 8981 sec 3.3.2: Iid takes its two secret keys, one time for each start of the stack. The
// stable key comes from the mounted store. Where the store holds none, the CSPRNG gives one, and the store keeps it.
// Where the mount seam holds no store, that key serves this boot, and the pass gives it to a store that a later mount
// brings. The temporary key is new at each boot. False where the secure pool or the seed refuses.
static embed_bool net6_iid_seed(struct IdemipNetStorage *n)
{
    // The two keys are a working set of this call. The release zeroes them on each path out.
    embed_u8 *const keys = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(2u * IDEMIP_IID_SECRET_BYTES,
                                                                                     protocore_secure_owner());
    if (keys == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    embed_u8 *const stable = keys;
    embed_u8 *const temporary = keys + IDEMIP_IID_SECRET_BYTES;
    const embed_bool loaded = net6_iid_key_load(stable);
    if (!loaded && n->iid_key != EMBED_NULL)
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
            n->iid_key = (embed_u8 *)protocore_secure_guard()->persistent_buf_alloc(IDEMIP_IID_SECRET_BYTES,
                                                                                    protocore_secure_owner());
            if (n->iid_key != EMBED_NULL)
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
    protocore_secure_guard()->buf_release(keys, protocore_secure_owner());
    return (embed_bool)(io->status == IDEMIP_OK);
}

// RFC 7217 sec 5: a store that a mount brings after the seed keeps the key of this boot. A store with a key of its own
// keeps that one, which forms the same addresses at each later boot. The release zeroes the copy.
static void net6_iid_key_keep(struct IdemipNetStorage *n)
{
    if (n->iid_key == EMBED_NULL)
    {
        return;
    }
    Mnt.active(EMBED_NULL);
    const protocore_mnt_backend *const store = MntV.backend;
    const embed_bool there =
        (embed_bool)(store != EMBED_NULL && store->size(NET6_IID_KEY_PATH) == (long)IDEMIP_IID_SECRET_BYTES);
    if (!there && !net6_iid_key_store(n->iid_key))
    {
        return;
    }
    protocore_secure_guard()->buf_release(n->iid_key, protocore_secure_owner());
    n->iid_key = EMBED_NULL;
}

#endif

// Gives the units of interface 0 to Ndp. That unit runs Neighbor Discovery, Duplicate Address Detection and the
// address configuration (RFC 4861, RFC 4862). It forms its first address at the next tick. Thus Iid has its keys first,
// and the first link gives a sketch the time to mount the store of the key. A step that fails runs again at the next
// pass.
static void net6_begin(struct IdemipNetStorage *n)
{
    const NetifIo *const ni = net_netif(n);
    if (n->ndp_bound || ni == EMBED_NULL || (ni->flags & (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP) == 0u)
    {
        return;
    }
#if !PROTOCORE_NET_IID_EUI64
    if (!net6_iid_seed(n))
    {
        return;
    }
#endif
    NdpIo *const io = IDEMIP_NDP_IO(n->u.ndp[0]);
    io->bind_args = (NdpBindArgs){.netif = n->u.netif,
                                  .nd6 = n->u.nd6[0],
                                  .dad = n->u.dad[0],
                                  .slaac = n->u.slaac[0],
                                  .output = n->u.output,
                                  .iid = n->u.iid,
                                  .mld6 = n->u.mld6,
                                  .rdnss = n->u.rdnss[0],
                                  .index = 0u};
    Ndp.bind(n->u.ndp[0]);
    n->ndp_bound = (embed_bool)(io->status == IDEMIP_OK);
}

// RFC 768 over IPv6 (RFC 8200 sec 8.1): one datagram of @p len octets to @p dst. It goes from @p bound, the address
// that the binding holds. Where @p bound is EMBED_NULL or the unspecified address, it goes from the source that RFC
// 6724 chooses. RFC 8200 sec 8.1: a computed checksum of zero goes out as all ones. A datagram to a group carries the
// Hop Limit @p multicast_hops (RFC 3493 sec 5.2), and each other one carries CurHopLimit. False where it did not go.
static embed_bool net6_udp_send(struct IdemipNetStorage *n, const embed_u8 *bound, embed_u16 src_port, embed_u8 tclass,
                                embed_u8 multicast_hops, const embed_u8 *dst, embed_u16 dst_port, const void *data,
                                embed_u16 len)
{
    if ((embed_word)len > (embed_word)(IDEMIP_ETH_MAX_PAYLOAD - IDEMIP_IPV6_HDR_LEN - IDEMIP_UDP_HDR_LEN))
    {
        return EMBED_FALSE;
    }
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    if (bound != EMBED_NULL && !net6_same(bound, s_net6_unspecified))
    {
        net6_copy(src, bound);
    }
    else if (!net6_source(n, dst, src))
    {
        return EMBED_FALSE;
    }
    embed_u8 *const dgram = n->message;
    // Explicit cast narrows the length, which the test above holds below 65536
    const embed_u16 udp_len = (embed_u16)(IDEMIP_UDP_HDR_LEN + len);
    idemip_udp_build(dgram, src_port, dst_port, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_UDP_HDR_LEN, .src = data, .bytes = len);
    const embed_u16 sum = net6_cksum(dgram, udp_len, src, dst, IDEMIP_IP6_NH_UDP);
    idemip_udp_set_cksum(dgram, sum == 0u ? 0xFFFFu : sum);
    const embed_bool group = (embed_bool)(idemip_ip6_addr_type(dst) == IDEMIP_IP6_TYPE_MULTICAST);
    return net6_send(n, (OutputSend6Args){.dst = dst,
                                          .src = src,
                                          .payload_len = udp_len,
                                          .proto = IDEMIP_IP6_NH_UDP,
                                          .traffic_class = tclass,
                                          .hop_limit = group ? multicast_hops : 0u});
}

// ---------------------------------------------------------------------------
// DHCPv6
// ---------------------------------------------------------------------------

// The message that the DHCPv6 unit owes, built and sent from port 546 to All_DHCP_Relay_Agents_and_Servers (RFC 8415
// sec 7.1). The scope of that group is the link. Thus the datagram has a Hop Limit of 1.
static void net_dhcp6_send(struct IdemipNetStorage *n)
{
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(n->u.dhcp6[0]);
    io->build_args = (Dhcp6BuildArgs){.out = n->dhcp_msg, .cap = EMBED_SIZEOF(n->dhcp_msg)};
    Dhcp6.build(n->u.dhcp6[0]);
    if (io->status != IDEMIP_OK || io->len == 0u)
    {
        return;
    }
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN];
    net6_copy(dst, io->dst);
    // Explicit cast narrows the length, which NET_DHCP_MSG_BYTES holds below 65536
    (void)net6_udp_send(n, EMBED_NULL, IDEMIP_DHCP6_PORT_CLIENT, 0u, 1u, dst, io->dst_port, n->dhcp_msg,
                        (embed_u16)io->len);
}

// The seconds that remain of the lifetime @p life_s of the lease. RFC 8415 sec 7.7: all one bits are infinity.
static embed_u32 net_dhcp6_left(const struct IdemipNetStorage *n, embed_u32 life_s)
{
    const embed_u32 spent_s = (n->now_ms - n->dhcp6_lease_ms) / 1000u;
    if (life_s == IDEMIP_DHCP6_INFINITY)
    {
        return life_s;
    }
    return life_s > spent_s ? life_s - spent_s : 0u;
}

// RFC 8415 sec 18.2.10.1: the address of the IA_NA goes to Ndp, which tests it and gives it to interface 0. The old
// address goes away when the unit leaves the bound states, or the server gives another. @p renewed tells that a Reply
// gave new lifetimes. Where Ndp has no place for the address, the next pass gives it again.
static void net_dhcp6_apply(struct IdemipNetStorage *n, embed_bool renewed)
{
    const Dhcp6Io *const io = IDEMIP_DHCP6_IO(n->u.dhcp6[0]);
    NdpIo *const nd = IDEMIP_NDP_IO(n->u.ndp[0]);
    const embed_bool bound = (embed_bool)(n->dhcp6_started && !n->dhcp6_stateless &&
                                          (io->state == IDEMIP_DHCP6_BOUND || io->state == IDEMIP_DHCP6_RENEWING ||
                                           io->state == IDEMIP_DHCP6_REBINDING) &&
                                          idemip_ip6_addr_type(io->addr) != IDEMIP_IP6_TYPE_UNSPECIFIED);
    if (n->dhcp6_addr_held && !(bound && net6_same(n->dhcp6_addr, io->addr)))
    {
        nd->addr_args = (NdpAddrArgs){.addr = n->dhcp6_addr, .now_ms = n->now_ms};
        Ndp.remove(n->u.ndp[0]);
        n->dhcp6_addr_held = EMBED_FALSE;
    }
    if (!bound || (n->dhcp6_addr_held && !renewed))
    {
        return;
    }
    net6_copy(n->dhcp6_addr, io->addr);
    nd->addr_args = (NdpAddrArgs){.addr = n->dhcp6_addr,
                                  .preferred_s = net_dhcp6_left(n, io->preferred_s),
                                  .valid_s = net_dhcp6_left(n, io->valid_s),
                                  .now_ms = n->now_ms};
    Ndp.assign(n->u.ndp[0]);
    n->dhcp6_addr_held = (embed_bool)(nd->status == IDEMIP_OK);
}

// RFC 8106 sec 5.3.1: a name server of DHCP goes before one of a Router Advertisement. Thus the resolver asks the first
// server of the list of the routers only where no lease and no caller gave one.
static void net_dns_router_take(struct IdemipNetStorage *n)
{
    if (n->dns_server.family != PROTOCORE_IP_NONE && !n->dns_of_router)
    {
        return;
    }
    n->dns_server = (protocore_net_ip){PROTOCORE_IP_NONE, {0}};
    n->dns_of_router = EMBED_FALSE;
    RdnssIo *const io = IDEMIP_RDNSS_IO(n->u.rdnss[0]);
    for (embed_u8 entry = 0u; !n->dns_of_router && entry < (embed_u8)IDEMIP_RDNSS_SERVERS; entry++)
    {
        io->addr_args = (RdnssAddrArgs){.index = entry};
        Rdnss.get(n->u.rdnss[0]);
        if (io->status == IDEMIP_OK)
        {
            n->dns_server.family = PROTOCORE_IP_V6;
            net6_copy(n->dns_server.bytes, io->addr);
            n->dns_of_router = EMBED_TRUE;
        }
    }
}

// Put the server @p given of a Reply in @p used. EMBED_NULL is no server: RFC 9915 sec 18.2.10.5 revokes the one that
// an earlier Reply gave, and the server of the DHCPv4 lease takes its place. A server of another source stays.
static void net_dhcp6_server_take(protocore_net_ip *used, embed_bool *of_dhcp6, const embed_u8 *given,
                                  const protocore_net_ip *of_dhcp4)
{
    if (given != EMBED_NULL)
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
                              embed_u16 port)
{
    (void)arg;
    (void)pcb;
    (void)port;
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || !n->dhcp6_started || !protocore_net_ip_is_v6(src))
    {
        return;
    }
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(n->u.dhcp6[0]);
    const embed_bool settled = (embed_bool)(io->state == IDEMIP_DHCP6_BOUND);
    io->input_args = (Dhcp6InputArgs){
        .msg = (const embed_u8 *)p->payload, .len = p->len, .src = src->bytes, .multicast = n->rx_multicast};
    Dhcp6.input(n->u.dhcp6[0]);
    // RFC 9915 sec 18.2.10.5: the options of such a Reply are the whole configuration of the client.
    if (io->status == IDEMIP_OK && io->configured)
    {
        // RFC 3646 sec 3: option 23 lists the name servers in order of preference. The first one takes the place of the
        // server that the resolver asks.
        const embed_u8 *const dns = (io->dns_count != 0u) ? io->dns : EMBED_NULL;
        net_dhcp6_server_take(&n->dns_server, &n->dns_of_dhcp6, dns, &n->dhcp4_dns);
        n->dns_of_router = (embed_bool)(n->dns_of_router && !n->dns_of_dhcp6);
        net_dns_router_take(n);
        // RFC 5908 sec 4: the first time source of option 56 that is a server address is the time server.
        const embed_u8 *ntp = EMBED_NULL;
        for (embed_u8 index = 0u; ntp == EMBED_NULL && index < io->ntp_count; index++)
        {
            const Dhcp6NtpSource *const source = &io->ntp[index];
            if (source->kind == IDEMIP_DHCP6_NTP_SRV_ADDR && source->len == IDEMIP_IP6_ADDR_LEN)
            {
                ntp = source->at;
            }
        }
        net_dhcp6_server_take(&n->ntp_server, &n->ntp_of_dhcp6, ntp, &n->dhcp4_ntp);
    }
    // RFC 8415 sec 18.2.10.1: a Reply that binds the unit gives the lifetimes, and they count from that Reply.
    const embed_bool renewed = (embed_bool)(io->state == IDEMIP_DHCP6_BOUND && !settled);
    n->dhcp6_lease_ms = renewed ? n->now_ms : n->dhcp6_lease_ms;
    net_dhcp6_apply(n, renewed);
}

// RFC 8415 sec 18.2.1 and sec 18.2.6: the client begins with a Solicit. Where it is @p stateless, it begins with an
// Information-request. The DUID and the IAID are those of the DHCPv4 client (RFC 4361 sec 6.1).
static void net_dhcp6_start(struct IdemipNetStorage *n, embed_bool stateless)
{
    if (n->dhcp6_udp == EMBED_NULL)
    {
        protocore_udp_pcb *const pcb = protocore_net_udp_new();
        if (pcb == EMBED_NULL)
        {
            return;
        }
        if (protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, IDEMIP_DHCP6_PORT_CLIENT) != PROTOCORE_NET_OK)
        {
            protocore_net_udp_remove(pcb);
            return;
        }
        protocore_net_udp_recv(pcb, net_dhcp6_receive, EMBED_NULL);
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
    net_dhcp6_apply(n, EMBED_FALSE);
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

// RFC 8415 sec 18.2.8: an address of the IA_NA that Ndp found in use is no address of interface 0, and it draws a
// Decline. The pass sends the Decline. A duplicate can also be another address, and that one draws nothing.
static void net_dhcp6_duplicate(struct IdemipNetStorage *n)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->addr6_args = (NetifAddr6Args){.addr = n->dhcp6_addr, .tentative = EMBED_TRUE};
    NetifAddr6.find(n->u.netif);
    if (!n->dhcp6_started || !n->dhcp6_addr_held || ni->status == IDEMIP_OK)
    {
        return;
    }
    n->dhcp6_addr_held = EMBED_FALSE;
    Dhcp6.decline(n->u.dhcp6[0]);
}

// One step of the DHCPv6 client in each pass. The M and O flags that the last router gave say which client runs. When
// the link goes down, or RFC 4862 sec 5.4.5 turns IPv6 off, the client stops, and its address goes away with it.
static void net_dhcp6_pass(struct IdemipNetStorage *n)
{
    const NetifIo *const ni = net_netif(n);
    // Explicit cast keeps the flag bits in the 16 bits of the field
    const embed_u16 state = (embed_u16)(IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_IP6_OFF);
    if (ni == EMBED_NULL || (ni->flags & state) != (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP)
    {
        net_dhcp6_stop(n);
        return;
    }
    const Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
    Nd6.params_get(n->u.nd6[0]);
    net_dhcp6_want(n, nd->managed, nd->other);
    if (!n->dhcp6_started)
    {
        return;
    }
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(n->u.dhcp6[0]);
    io->tick_args = (Dhcp6TickArgs){.now_ms = n->now_ms, .rand = protocore_platform_rand_u32()};
    Dhcp6.tick(n->u.dhcp6[0]);
    net_dhcp6_apply(n, EMBED_FALSE);
    net_dhcp6_send(n);
}

// What Ndp reported since the last pass.
static void net6_events(struct IdemipNetStorage *n)
{
    NdpIo *const io = IDEMIP_NDP_IO(n->u.ndp[0]);
    const embed_u16 events = io->events;
    io->events = 0u;
    if ((events & IDEMIP_NDP_EV_DUPLICATE) != 0u)
    {
        net_dhcp6_duplicate(n);
    }
    if ((events & IDEMIP_NDP_EV_SERVERS) != 0u)
    {
        net_dns_router_take(n);
    }
}

#if PROTOCORE_ENABLE_DNS_RESOLVER
// ---------------------------------------------------------------------------
// DNS: the questions of the resolver (RFC 1035)
// ---------------------------------------------------------------------------

EMBED_STATIC_ASSERT(NET_DHCP_MSG_BYTES >= IDEMIP_DNS_TCP_LEN_FIELD + IDEMIP_DNS_MSG_MAX,
                    "a DNS question must fit NET_DHCP_MSG_BYTES");
EMBED_STATIC_ASSERT(PROTOCORE_DNS_TRIES >= 1 && PROTOCORE_DNS_TRIES <= IDEMIP_DNS_TRIES_MAX,
                    "PROTOCORE_DNS_TRIES must be 1 to IDEMIP_DNS_TRIES_MAX (RFC 9520 sec 3.1)");

// The configuration that Dns.bind takes.
static const IdemIpDnsCfg s_net_dns_cfg = {.netif = 0u, .retries = PROTOCORE_DNS_TRIES};

// Gives the DNS unit the name server that the stack holds, or PROTOCORE_DNS_SERVER where it holds none. The answers in
// the cache came from the last server. Thus they go when the server changes. False where there is no server.
static embed_bool net_dns_server_use(struct IdemipNetStorage *n)
{
    const protocore_net_ip *const server = n->dns_server.family != PROTOCORE_IP_NONE ? &n->dns_server : &n->dns_default;
    if (server->family == PROTOCORE_IP_NONE)
    {
        return EMBED_FALSE;
    }
    if (net_ip_same(server, &n->dns_asked))
    {
        return EMBED_TRUE;
    }
    n->dns_asked = *server;
    IDEMIP_DNS_IO(n->u.dns)->server_args = (DnsServerArgs){
        .index = 0u, .addr = n->dns_asked.bytes, .port = IDEMIP_DNS_PORT, .ipv6 = protocore_net_ip_is_v6(server)};
    Dns.set_server(n->u.dns);
    Dns.flush(n->u.dns);
    return EMBED_TRUE;
}

// Drops the connection of question @p q, and the octets that it brought.
static void net_dns_tcp_drop(NetDnsQuestion *q)
{
    protocore_pcb *const p = q->tcp;
    q->tcp = EMBED_NULL;
    if (p != EMBED_NULL)
    {
        protocore_net_on_recv(p, EMBED_NULL);
        protocore_net_on_err(p, EMBED_NULL);
        protocore_net_close(p);
    }
    if (q->reply != EMBED_NULL)
    {
        protocore_plain_guard()->buf_release(q->reply, protocore_plain_owner());
        q->reply = EMBED_NULL;
    }
    q->reply_len = 0u;
    q->reply_whole = 0u;
}

// Drops question @p query of the DNS unit, and what carries it.
static void net_dns_drop(struct IdemipNetStorage *n, embed_u8 query)
{
    NetDnsQuestion *const q = &n->dns[query];
    net_dns_tcp_drop(q);
    protocore_net_udp_remove(q->udp);
    IDEMIP_DNS_IO(n->u.dns)->cancel_args.query = query;
    Dns.cancel(n->u.dns);
    *q = (NetDnsQuestion){0};
}

// The octets of a connection to the name server. RFC 1035 sec 4.2.2: a length field of two octets comes first, and the
// message after it. The cell of the message lives until the pass gives it to the DNS unit. No other object has that
// lifetime, and thus the cell is persistent. The pass drops a message that the pool has no room for.
static protocore_net_err net_dns_tcp_receive(void *arg, protocore_pcb *pcb, protocore_pbuf *p, protocore_net_err err)
{
    NetDnsQuestion *const q = (NetDnsQuestion *)arg;
    (void)err;
    if (p == EMBED_NULL)
    {
        return PROTOCORE_NET_OK;
    }
    const embed_u8 *at = (const embed_u8 *)p->payload;
    embed_word left = p->len;
    while (left != 0u && q->reply_len < IDEMIP_DNS_TCP_LEN_FIELD)
    {
        // Explicit cast keeps the 16 bits of the length field
        q->reply_whole = (embed_u16)((q->reply_whole << 8) | *at);
        at += 1;
        left -= 1u;
        q->reply_len += 1u;
    }
    if (q->reply == EMBED_NULL && q->reply_len == IDEMIP_DNS_TCP_LEN_FIELD)
    {
        q->reply = (embed_u8 *)protocore_plain_body_alloc(IDEMIP_DNS_TCP_LEN_FIELD + (embed_word)q->reply_whole);
        if (q->reply != EMBED_NULL)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = q->reply, .val = q->reply_whole, .width = MMGR_ENDIAN_16);
        }
    }
    if (q->reply != EMBED_NULL)
    {
        const embed_word room = IDEMIP_DNS_TCP_LEN_FIELD + (embed_word)q->reply_whole - q->reply_len;
        const embed_word take = left < room ? left : room;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = q->reply + q->reply_len, .src = at, .bytes = take);
        q->reply_len += take;
    }
    protocore_net_recved(pcb, p->len);
    return PROTOCORE_NET_OK;
}

// The connection to the name server went away, and its block is free. The question goes again at its deadline.
static void net_dns_tcp_gone(void *arg, protocore_net_err err)
{
    (void)err;
    ((NetDnsQuestion *)arg)->tcp = EMBED_NULL;
}

// Opens the connection of question @p q, and writes the @p len octets of the question that net_dns_send built. Where
// no connection opens, the question goes again at its deadline.
static void net_dns_tcp_send(struct IdemipNetStorage *n, NetDnsQuestion *q, embed_u16 len)
{
    q->tcp = protocore_net_new(n->dns_asked.family);
    if (q->tcp == EMBED_NULL)
    {
        return;
    }
    protocore_net_arg(q->tcp, q);
    protocore_net_on_recv(q->tcp, net_dns_tcp_receive);
    protocore_net_on_err(q->tcp, net_dns_tcp_gone);
    if (protocore_net_connect(q->tcp, &n->dns_asked, IDEMIP_DNS_PORT, EMBED_NULL) != PROTOCORE_NET_OK ||
        protocore_net_write(q->tcp, n->dhcp_msg, len, PROTOCORE_NET_WRITE_COPY) != PROTOCORE_NET_OK)
    {
        net_dns_tcp_drop(q);
        return;
    }
    (void)protocore_net_output(q->tcp);
}

// Sends question @p query where the DNS unit has it ready for the wire. The unit gets the source address, because it
// matches the destination of the answer against it (RFC 5452 sec 9.1). A message that does not go counts as a try.
// False where the unit has nothing to send.
static embed_bool net_dns_send(struct IdemipNetStorage *n, embed_u8 query)
{
    NetDnsQuestion *const q = &n->dns[query];
    const protocore_net_ip *const server = &n->dns_asked;
    protocore_net_ip source = {PROTOCORE_IP_NONE, {0}};
    const NetifIo *const ni = net_netif(n);
    if (protocore_net_ip_is_v6(server))
    {
        source.family = net6_source(n, server->bytes, source.bytes) ? PROTOCORE_IP_V6 : PROTOCORE_IP_NONE;
    }
    else if (ni != EMBED_NULL && ni->addr != 0u)
    {
        source.family = PROTOCORE_IP_V4;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = source.bytes, .val = ni->addr, .width = MMGR_ENDIAN_32);
    }
    DnsIo *const io = IDEMIP_DNS_IO(n->u.dns);
    io->now_ms = n->now_ms;
    io->build_args = (DnsBuildArgs){.out = n->dhcp_msg,
                                    .cap = EMBED_SIZEOF(n->dhcp_msg),
                                    .src = source.family != PROTOCORE_IP_NONE ? source.bytes : EMBED_NULL,
                                    .query = query};
    Dns.build(n->u.dns);
    if (io->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the length, which IDEMIP_DNS_MSG_MAX holds below 65536
    const embed_u16 len = (embed_u16)io->len;
    // A try over TCP has a connection of its own. Thus the connection of the last try goes.
    net_dns_tcp_drop(q);
    if (io->tcp)
    {
        net_dns_tcp_send(n, q, len);
        return EMBED_TRUE;
    }
    const protocore_pbuf message = {.next = EMBED_NULL, .payload = n->dhcp_msg, .tot_len = len, .len = len};
    (void)protocore_net_udp_sendto(q->udp, &message, server, IDEMIP_DNS_PORT);
    return EMBED_TRUE;
}

// Gives the DNS unit one received message. The unit matches it with a question (RFC 5452 sec 9.1), and a message that
// matches none changes nothing. After a match, the unit has the address, or it asks again, or the question ended.
static void net_dns_input(struct IdemipNetStorage *n, DnsInputArgs message)
{
    DnsIo *const io = IDEMIP_DNS_IO(n->u.dns);
    io->now_ms = n->now_ms;
    io->input_args = message;
    Dns.input(n->u.dns);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
    const embed_u8 query = io->query;
    NetDnsQuestion *const q = &n->dns[query];
    if (io->type != 0u)
    {
        protocore_net_ip4_set(&q->answer, io->addr[0], io->addr[1], io->addr[2], io->addr[3]);
        q->ended = EMBED_TRUE;
        return;
    }
    q->ended = (embed_bool)!net_dns_send(n, query);
}

// One datagram on the source port of a question.
static void net_dns_receive(void *arg, protocore_udp_pcb *pcb, protocore_pbuf *p, const protocore_net_ip *src,
                            embed_u16 port)
{
    struct IdemipNetStorage *const n = (struct IdemipNetStorage *)arg;
    net_dns_input(n, (DnsInputArgs){.msg = (const embed_u8 *)p->payload,
                                    .len = p->len,
                                    .src = src->bytes,
                                    .dst = n->rx_dst,
                                    .src_port = port,
                                    .dst_port = pcb->local_port,
                                    .ipv6 = protocore_net_ip_is_v6(src),
                                    .tcp = EMBED_FALSE});
}

// The connection of question @p query: a whole message goes to the DNS unit. A message with no cell has no reader, and
// so its connection goes.
static void net_dns_tcp_pass(struct IdemipNetStorage *n, embed_u8 query)
{
    NetDnsQuestion *const q = &n->dns[query];
    const embed_u8 *const reply = q->reply;
    if (q->reply_len < IDEMIP_DNS_TCP_LEN_FIELD ||
        (reply != EMBED_NULL && q->reply_len < IDEMIP_DNS_TCP_LEN_FIELD + (embed_word)q->reply_whole))
    {
        return;
    }
    if (reply != EMBED_NULL)
    {
        net_dns_input(n, (DnsInputArgs){.msg = reply,
                                        .len = q->reply_len,
                                        .src = n->dns_asked.bytes,
                                        .src_port = IDEMIP_DNS_PORT,
                                        .ipv6 = protocore_net_ip_is_v6(&n->dns_asked),
                                        .tcp = EMBED_TRUE});
    }
    // A question that went again has a new connection, and that one has no octets yet.
    if (q->reply_len != 0u)
    {
        net_dns_tcp_drop(q);
    }
}

// Registers a question for the A record of @p name, and sends it. RFC 5452 sec 9.2: the ID and the source port of a
// question are unpredictable, and the port comes from the range of 1024 and above.
static protocore_net_err net_dns_ask(struct IdemipNetStorage *n, const char *name)
{
    embed_bool room = EMBED_FALSE;
    for (embed_u8 query = 0u; query < IDEMIP_DNS_QUERIES; query++)
    {
        room = (embed_bool)(room || n->dns[query].udp == EMBED_NULL);
    }
    if (!room)
    {
        return PROTOCORE_NET_ERR_INPROGRESS;
    }
    protocore_udp_pcb *const udp = protocore_net_udp_new();
    if (udp == EMBED_NULL)
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    // Each binding of the stack has one port. Thus one draw more than the bindings finds a free port, unless the draws
    // repeat.
    protocore_net_err bound = PROTOCORE_NET_ERR_USE;
    for (embed_u16 draw = 0u; bound != PROTOCORE_NET_OK && draw <= IDEMIP_UDP_PCBS; draw++)
    {
        // Explicit cast narrows the port, which the remainder holds below 65536
        const embed_u16 port = (embed_u16)(IDEMIP_DNS_SRC_PORT_MIN +
                                           (protocore_platform_rand_u32() % (0x10000u - IDEMIP_DNS_SRC_PORT_MIN)));
        bound = protocore_net_udp_bind(udp, EMBED_NULL, port);
    }
    if (bound != PROTOCORE_NET_OK)
    {
        protocore_net_udp_remove(udp);
        return bound;
    }
    protocore_net_udp_recv(udp, net_dns_receive, n);
    DnsIo *const io = IDEMIP_DNS_IO(n->u.dns);
    io->query_args = (DnsQueryArgs){.name = name,
                                    .type = IDEMIP_DNS_TYPE_A,
                                    // Explicit cast keeps the low 16 bits of the random word, the width of the ID
                                    .xid = (embed_u16)protocore_platform_rand_u32(),
                                    .src_port = udp->local_port};
    Dns.query(n->u.dns);
    if (io->status != IDEMIP_OK)
    {
        // The name is not a domain name (RFC 1035 sec 2.3.4)
        protocore_net_udp_remove(udp);
        return PROTOCORE_NET_ERR_VAL;
    }
    const embed_u8 query = io->query;
    n->dns[query] = (NetDnsQuestion){.udp = udp, .asked_ms = n->now_ms};
    (void)net_dns_send(n, query);
    return PROTOCORE_NET_ERR_INPROGRESS;
}

// Runs the deadlines of the DNS unit, and sends each question that it has ready. A question that no caller asks for
// gives its place back.
static void net_dns_pass(struct IdemipNetStorage *n)
{
    IDEMIP_DNS_IO(n->u.dns)->now_ms = n->now_ms;
    Dns.tick(n->u.dns);
    for (embed_u8 query = 0u; query < IDEMIP_DNS_QUERIES; query++)
    {
        const NetDnsQuestion *const q = &n->dns[query];
        if (q->udp == EMBED_NULL)
        {
            continue;
        }
        if (n->now_ms - q->asked_ms >= NET_DNS_UNREAD_MS)
        {
            net_dns_drop(n, query);
            continue;
        }
        net_dns_tcp_pass(n, query);
        if (!q->ended)
        {
            (void)net_dns_server_use(n);
            (void)net_dns_send(n, query);
        }
    }
}

// Drops each question with what carries it, and binds the DNS unit again.
static embed_bool net_dns_begin(struct IdemipNetStorage *n)
{
    for (embed_u8 query = 0u; query < IDEMIP_DNS_QUERIES; query++)
    {
        // The start of the stack freed each control block. Thus only the cell of the message goes back.
        n->dns[query].tcp = EMBED_NULL;
        net_dns_tcp_drop(&n->dns[query]);
        n->dns[query] = (NetDnsQuestion){0};
    }
    n->dns_asked = (protocore_net_ip){PROTOCORE_IP_NONE, {0}};
    DnsIo *const io = IDEMIP_DNS_IO(n->u.dns);
    io->bind_args.cfg = &s_net_dns_cfg;
    Dns.bind(n->u.dns);
    return (embed_bool)(io->status == IDEMIP_OK);
}
#endif // PROTOCORE_ENABLE_DNS_RESOLVER

// ---------------------------------------------------------------------------
// The pass
// ---------------------------------------------------------------------------

// Gives one received frame of interface @p netif to Dispatch, and acts on what it decided. The descriptor @p desc
// holds the frame. It is IDEMIP_DISPATCH_DESC_NONE where no unit can pin the frame.
static void net_frame_in(struct IdemipNetStorage *n, const embed_u8 *request, embed_word request_len, embed_u16 desc,
                         embed_u8 netif)
{
    DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    di->input_args.frame = request;
    di->input_args.len = request_len;
    di->input_args.out = n->message;
    di->input_args.out_cap = NET_MESSAGE_BYTES;
    di->input_args.now_ms = n->now_ms;
    di->input_args.rand = protocore_platform_rand_u32();
    di->input_args.desc = desc;
    di->input_args.netif = netif;
    di->input_args.again = EMBED_FALSE; // each frame goes to Dispatch one time
    Dispatch.input(n->u.dispatch);
    // Each offset of the result counts from this frame. It is the request, or the whole datagram in the borrow of
    // Dispatch where the request was the last fragment. The next input writes over that borrow.
    const embed_u8 *const frame = di->frame;
    net_tcp_reopened(n);
    net_tcp_act(n, frame);
    net_udp_act(n, frame);
    net_acd_arp(n, request, request_len);
}

// Drains the receive ring of interface 0. Each frame goes through Dispatch, and this file acts on what it decided
// before the descriptor goes back. A unit that pinned the frame keeps it past the post.
static void net_drain(struct IdemipNetStorage *n)
{
    DmaIo *const mi = IDEMIP_DMA_IO(n->u.dma[0]);
    for (embed_u16 guard = 0u; guard < IDEMIP_RX_DESCRIPTORS; guard++)
    {
        Dma.rx_take(n->u.dma[0]);
        if (mi->status != IDEMIP_OK)
        {
            return;
        }
        // A send in net_frame_in writes the same operand block. Thus the loop reads the descriptor first.
        const embed_u8 descriptor = mi->index;
        net_frame_in(n, mi->buf, mi->len, descriptor, 0u);
        mi->desc_args.index = descriptor;
        Dma.rx_post(n->u.dma[0]);
    }
}

// Drains the regions of the loopback interface. Each frame goes through Dispatch as a frame of NET_LOOP_IF, with no
// descriptor. A reply to a frame can take a region, and a later turn or the next pass takes it.
static void net_loop_drain(struct IdemipNetStorage *n)
{
    const LoopifIo *const li = IDEMIP_LOOPIF_IO(n->u.loopif);
    for (embed_u16 turn = 0u; turn < NET_LOOP_TURNS; turn++)
    {
        Loopif.claim(n->u.loopif);
        if (li->status != IDEMIP_OK)
        {
            return;
        }
        // A send in net_frame_in writes the same operand block. Thus the loop reads the frame first.
        const embed_u8 *const frame = li->frame;
        const embed_word len = li->len;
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
        void *job = EMBED_NULL;
        embed_word found_stamp = 0u;
        // Explicit cast carries the address of the read ticket, the constant place of the stack task, as the
        // integer that the entry takes
        const embed_bool popped =
            EMBED_CALL(embed_ticket_ring_table.pass_pop, EmbedTicketRingPassPopCfg, .set = &s_net_call_turnstiles,
                       .address = (embed_atomic_uptr_value)(embed_address)&n->call_read, .ring = &s_net_call_ring,
                       .stamp = stamp, .job = &job, .found_stamp = &found_stamp);
        // A pop fails here only where the job pointer failed its check. That job does not run.
        if (popped)
        {
            protocore_net_call *const call = (protocore_net_call *)job;
            // The call is a local of its caller. The caller can return as soon as done has its value, and the octets of
            // the call then belong to other code. Thus the handle of the caller comes out first.
            const protocore_platform_task caller = (protocore_platform_task)call->caller;
            call->result = call->fn(call);
            EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &call->done, .value = 1u);
            protocore_platform_task_notify(caller);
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
    if (n == EMBED_NULL || !n->started)
    {
        return;
    }
    // Each call of the ring and each step of the pass uses this time.
    net_clock_read(n);
    if (n->task_runs)
    {
        net_calls_run(n);
    }
    net_link_state(&n->u, n->driver);
    net6_begin(n);
    TickIo *const ti = IDEMIP_TICK_IO(n->u.tick);
    ti->open_args.now_ms = n->now_ms;
    ti->open_args.rand = protocore_platform_rand_u32();
    Tick.open(n->u.tick);
    // The pass claims the frames that the ring holds now. A frame that the link driver fills later waits for the next
    // pass, whose notify the driver already gave.
    n->driver->rx_open();
    net_tcp_marks(n);
    net_drain(n);
    net_loop_drain(n);
    // The drain took each frame of the pass. Thus the first drain step of the scheduler takes no frame, and moves the
    // phase on to the services.
    Tick.drain(n->u.tick);
    while (ti->status == IDEMIP_OK)
    {
        Tick.drain(n->u.tick);
    }
    net_tcp_pass(n);
    // The scheduler itself sends each ARP REQUEST, each message of Neighbor Discovery, and each IGMP and MLD message.
    // It runs each timer of TCP and of the IPv6 addresses too.
    Tick.service(n->u.tick);
    while (ti->status == IDEMIP_OK)
    {
        if (ti->unit == IDEMIP_TICK_UNIT_TCP)
        {
            net_tcp_event(n, ti->tcp_pcb, ti->tcp_events);
        }
        Tick.service(n->u.tick);
    }
    // The scheduler sends the aggregate acknowledgment of each connection that owes one (RFC 9293 MUST-58), and each
    // Time Exceeded.
    Tick.flush(n->u.tick);
    while (ti->status == IDEMIP_OK)
    {
        Tick.flush(n->u.tick);
    }
    net6_events(n);
#if !PROTOCORE_NET_IID_EUI64
    net6_iid_key_keep(n);
#endif
    net_acd_pass(n);
    net_dhcp_pass(n);
    net_dhcp6_pass(n);
#if PROTOCORE_ENABLE_DNS_RESOLVER
    net_dns_pass(n);
#endif
    Dma.tx_reap(n->u.dma[0]);
}

// The ticks until the next pass. TCP paces its segments (RFC 9937 sec 6.4), and thus a segment can be due before the
// pass that comes in each case. A tick is one millisecond or more. Thus the sleep is not longer than the pass allows.
embed_u32 protocore_net_pass_wait(void)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL)
    {
        return PROTOCORE_NET_PASS_TICKS;
    }
    const TickIo *const ti = IDEMIP_TICK_IO(n->u.tick);
    Tick.wait(n->u.tick);
    // A unit that does not run gives IDEMIP_TIMEOUT_FOREVER, and that is above the limit too
    if (ti->until_ms >= PROTOCORE_NET_PASS_TICKS)
    {
        return PROTOCORE_NET_PASS_TICKS;
    }
    return ti->until_ms + (embed_u32)(ti->until_ms == 0u); // explicit cast: 0 or 1, and a sleep has one tick at least
}

static void net_task(void *arg)
{
    (void)arg;
    for (;;)
    {
        protocore_net_pass();
        (void)protocore_platform_task_wait(1, protocore_net_pass_wait());
    }
}

void protocore_net_link_notify(void)
{
    struct IdemipNetStorage *const n = s_net;
    if (n != EMBED_NULL && n->task_runs)
    {
        protocore_platform_task_notify(n->task);
    }
}

// Starts the source of the IPv4 Identifications with a random counter and a random key. RFC 9416 sec 4: a node must not
// predict an identifier from one that it saw. False where the secure pool or the unit refuses.
static embed_bool net_ip4_ident_begin(embed_u8 *work)
{
    // The key is a working set of this call, because the unit copies it. The release zeroes it.
    embed_u8 *const key =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_PERMUTE_KEY_BYTES, protocore_secure_owner());
    if (key == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    protocore_platform_rand_fill(key, IDEMIP_PERMUTE_KEY_BYTES);
    Ip4IdentIo *const io = IDEMIP_IP4_IDENT_IO(work);
    io->key = key;
    // Explicit cast keeps the low 16 bits of the random word, the width of the field
    io->start = (embed_u16)protocore_platform_rand_u32();
    Ip4Ident.clear(work);
    io->key = EMBED_NULL;
    protocore_secure_guard()->buf_release(key, protocore_secure_owner());
    return (embed_bool)(io->status == IDEMIP_OK);
}

// RFC 7739: Ip6Ident with a random key of this boot. Thus no host can predict the Identification of the next fragment.
static embed_bool net_ip6_ident_begin(embed_u8 *work)
{
    embed_u8 *const key =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_PERMUTE_KEY_BYTES, protocore_secure_owner());
    if (key == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    protocore_platform_rand_fill(key, IDEMIP_PERMUTE_KEY_BYTES);
    Ip6IdentIo *const io = IDEMIP_IP6_IDENT_IO(work);
    io->key = key;
    Ip6Ident.seed(work);
    io->key = EMBED_NULL;
    protocore_secure_guard()->buf_release(key, protocore_secure_owner());
    return (embed_bool)(io->status == IDEMIP_OK);
}

// Clears each unit, seeds the initial sequence numbers and binds the units again. Each control block, each binding and
// the lease go with them. False where a bind refuses.
static embed_bool net_units_up(struct IdemipNetStorage *n)
{
    net_clear_all(&n->u);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS + IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        n->pcb[i] = (protocore_pcb){0};
    }
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        n->send[i] = (NetSend){0};
    }
    for (embed_u16 i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        n->udp[i] = (protocore_udp_pcb){0};
    }
    for (embed_u8 i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        n->pbufs[i].taken = EMBED_FALSE;
    }
    n->message = mmgr_pars_storage_net_out_rows + NET_OUT_MESSAGE_AT;
    n->dhcp_udp = EMBED_NULL;
    n->dhcp_started = EMBED_FALSE;
    n->dhcp6_udp = EMBED_NULL;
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
    n->dns_of_router = EMBED_FALSE;
    n->rx_multicast = EMBED_FALSE;
    n->dhcp_route_count = 0u;
    // The clear above took the keys out of Iid, and the next link seeds it again. A key of this boot that no store
    // keeps yet stays in iid_key, and that seed takes it again.
    n->ndp_bound = EMBED_FALSE;
#if PROTOCORE_ENABLE_DNS_RESOLVER
    if (!net_dns_begin(n))
    {
        return EMBED_FALSE;
    }
#endif
    embed_u8 secret[IDEMIP_TCP_ISN_SECRET_BYTES];
    protocore_platform_rand_fill(secret, EMBED_SIZEOF(secret));
    TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(n->u.tcp_isn);
    isn->seed_args.key = secret;
    isn->seed_args.key_len = IDEMIP_TCP_ISN_SECRET_BYTES;
    isn->seed_args.base = 0u;
    TcpIsn.seed(n->u.tcp_isn);
    mmgr_buf_zero(secret, EMBED_SIZEOF(secret));
    return isn->status == IDEMIP_OK && net_ip4_ident_begin(n->u.ip4_ident) && net_ip6_ident_begin(n->u.ip6_ident) &&
           net_bind_output(&n->u) && net_bind_shared(&n->u) && net_bind_link(&n->u, n->driver) &&
           net_bind_loopback(&n->u);
}

embed_bool protocore_net_reset(void)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || !n->started)
    {
        return EMBED_FALSE;
    }
    return net_units_up(n);
}

embed_bool protocore_net_start(void)
{
    if (s_net != EMBED_NULL)
    {
        return s_net->started;
    }
    protocore_dram2_start();
    struct IdemipNetStorage *const n = (struct IdemipNetStorage *)protocore_plain_persist_from(
        &net_ctx_site.net_ctx_cells, EMBED_SIZEOF(struct IdemipNetStorage));
    NetSend *const send =
        (NetSend *)protocore_plain_persist_from(&net_send_site.net_send_cells, EMBED_SIZEOF(NetSend) * IDEMIP_TCP_PCBS);
    const IdemIpPhyDriver *const driver = protocore_net_link_driver();
    if (n == EMBED_NULL || send == EMBED_NULL || driver == EMBED_NULL || !net_take_all(&n->u))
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
    // The task reads this in its first pass, and that pass can run before the start returns. Thus the value comes
    // first.
    n->task_runs = EMBED_TRUE;
    if (protocore_platform_task_start(net_task, "protocore_net", PROTOCORE_NET_TASK_STACK, EMBED_NULL,
                                      PROTOCORE_NET_TASK_PRIO, &n->task,
                                      PROTOCORE_NET_TASK_CORE) != PROTOCORE_PLATFORM_OK)
    {
        n->task_runs = EMBED_FALSE; // the caller of protocore_net_pass runs the stack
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
    return n == EMBED_NULL || !n->task_runs || protocore_platform_task_self() == n->task;
}

// Whether the entry of @p ticket waits for this ticket. That is an entry with no call before it, or one that the call
// of the ticket 2^shift back released. The stack task runs the calls in ticket order, and waits for the older one. A
// newer call must not take the entry first, because its turn would never come.
static embed_bool net_call_is_next(embed_word ticket)
{
    const embed_word entries = (embed_word)1u << PROTOCORE_NET_CALL_SHIFT;
    const embed_word place = EMBED_CALL(embed_ticket_ring_table.place, EmbedTicketRingPlaceCfg,
                                        .ring = &s_net_call_ring, .stamp = ticket & EMBED_TICKET_MASK);
    const embed_word word =
        EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &s_net_call_slots[place].stamp);
    if (word == 0u)
    {
        return (embed_bool)(ticket < entries);
    }
    return (embed_bool)((word & EMBED_TICKET_RELEASED_BIT) != 0u &&
                        EMBED_CALL(embed_ticket_ring_table.ticket_of_stamp, EmbedTicketOfStampCfg, .stamp = word) ==
                            ((ticket - entries) & EMBED_TICKET_MASK));
}

// The grant of the entry of @p stamp for the call at @p address, in a pass of the turnstiles.
static embed_bool net_call_grant(embed_atomic_uptr_value address, embed_word stamp)
{
    embed_word found_stamp = 0u;
    return EMBED_CALL(embed_ticket_ring_table.pass_grant, EmbedTicketRingPassGrantCfg, .set = &s_net_call_turnstiles,
                      .address = address, .ring = &s_net_call_ring, .stamp = stamp, .found_stamp = &found_stamp);
}

// Posts call @p c on the call ring. The call of the ticket 2^shift back can still hold the entry. The caller then waits
// one tick and looks again. The stack task runs the calls in ticket order. Thus the release of that entry comes.
//
// The waits add their notifications to @p woken. False where the grant or the push refuses, which only a damaged entry
// word causes.
static embed_bool net_call_post(protocore_net_call *c, embed_u32 *woken)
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
    const embed_atomic_uptr_value address = (embed_atomic_uptr_value)(embed_address)c;
    while (!net_call_is_next(ticket))
    {
        *woken += protocore_platform_task_wait(1, 1u);
    }
    embed_word found_stamp = 0u;
    return net_call_grant(address, stamp) &&
           EMBED_CALL(embed_ticket_ring_table.pass_push, EmbedTicketRingPassPushCfg, .set = &s_net_call_turnstiles,
                      .address = address, .ring = &s_net_call_ring, .stamp = stamp, .job = c,
                      .found_stamp = &found_stamp);
}

protocore_net_err protocore_net_call_marshal(protocore_net_err (*fn)(protocore_net_call *), protocore_net_call *c)
{
    if (fn == EMBED_NULL || c == EMBED_NULL)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    struct IdemipNetStorage *const n = s_net;
    if (protocore_net_in_stack_context())
    {
        // With no stack task, a call can come long after the last pass.
        if (n != EMBED_NULL)
        {
            net_clock_read(n);
        }
        return fn(c);
    }
    c->fn = fn;
    c->caller = (void *)protocore_platform_task_self();
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->done, .value = 0u);
    embed_u32 woken = 0u;
    if (!net_call_post(c, &woken))
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    protocore_platform_task_notify(n->task);
    while (!EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->done))
    {
        woken += protocore_platform_task_wait(1, PROTOCORE_PLATFORM_WAIT_FOREVER);
    }
    // One notification is of this call. Each other one is of another source, as of the transport that has data for this
    // task. The waits above took it. Thus the task gets one back, and its own next wait finds it.
    if (woken > 1u)
    {
        protocore_platform_task_notify((protocore_platform_task)c->caller);
    }
    return c->result;
}

// ---------------------------------------------------------------------------
// The address of interface 0
// ---------------------------------------------------------------------------

typedef struct
{
    protocore_net_call base;
    embed_u32 address;
    embed_u32 netmask;
    embed_u32 gateway;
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
    net_clock_read(n);
    (void)net_addr4_put(n, 0u, 0u, 0u);
    net_acd_claim(n, k->address);
    return PROTOCORE_NET_OK;
}

embed_bool protocore_net_set_addr4(embed_u32 address, embed_u32 netmask, embed_u32 gateway)
{
    if (s_net == EMBED_NULL || !s_net->started)
    {
        return EMBED_FALSE;
    }
    NetAddr4Call k = {.address = address, .netmask = netmask, .gateway = gateway};
    return protocore_net_call_marshal(net_set_addr4_do, &k.base) == PROTOCORE_NET_OK;
}

typedef struct
{
    protocore_net_call base;
    embed_u32 address;
    embed_u32 netmask;
    embed_u32 gateway;
} NetGetAddr4Call;

static protocore_net_err net_get_addr4_do(protocore_net_call *c)
{
    NetGetAddr4Call *const k = (NetGetAddr4Call *)c;
    const NetifIo *const ni = net_netif(s_net);
    if (ni == EMBED_NULL || ni->addr == 0u)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    k->address = ni->addr;
    k->netmask = ni->netmask;
    k->gateway = ni->gw;
    return PROTOCORE_NET_OK;
}

embed_bool protocore_net_get_addr4(embed_u32 *address, embed_u32 *netmask, embed_u32 *gateway)
{
    if (s_net == EMBED_NULL || !s_net->started)
    {
        return EMBED_FALSE;
    }
    NetGetAddr4Call k = {0};
    if (protocore_net_call_marshal(net_get_addr4_do, &k.base) != PROTOCORE_NET_OK)
    {
        return EMBED_FALSE;
    }
    if (address != EMBED_NULL)
    {
        *address = k.address;
    }
    if (netmask != EMBED_NULL)
    {
        *netmask = k.netmask;
    }
    if (gateway != EMBED_NULL)
    {
        *gateway = k.gateway;
    }
    return EMBED_TRUE;
}

typedef struct
{
    protocore_net_call base;
    protocore_net_ip address;
    embed_u8 slot;
    embed_u8 state;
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
    k->state = (embed_u8)state;
    return PROTOCORE_NET_OK;
}

embed_bool protocore_net_get_addr6(embed_u8 slot, protocore_net_ip *address, embed_u8 *state)
{
    if (s_net == EMBED_NULL || !s_net->started || slot >= (embed_u8)IDEMIP_IP6_ADDRESSES)
    {
        return EMBED_FALSE;
    }
    NetGetAddr6Call k = {.slot = slot};
    if (protocore_net_call_marshal(net_get_addr6_do, &k.base) != PROTOCORE_NET_OK)
    {
        return EMBED_FALSE;
    }
    if (address != EMBED_NULL)
    {
        *address = k.address;
    }
    if (state != EMBED_NULL)
    {
        *state = k.state;
    }
    return EMBED_TRUE;
}

EMBED_STATIC_ASSERT(PROTOCORE_NET_ADDR6_TENTATIVE == IDEMIP_NETIF_ADDR6_TENTATIVE &&
                        PROTOCORE_NET_ADDR6_PREFERRED == IDEMIP_NETIF_ADDR6_PREFERRED &&
                        PROTOCORE_NET_ADDR6_DEPRECATED == IDEMIP_NETIF_ADDR6_DEPRECATED &&
                        PROTOCORE_NET_ADDR6_DUPLICATE == IDEMIP_NETIF_ADDR6_DUPLICATE,
                    "PROTOCORE_NET_ADDR6_* name the states of Netif one for one");

// The stack, started on the first call that needs it. A caller opens a listener before the link starts. Thus the
// first control block starts the stack, and the start of the link finds it running. EMBED_NULL where the stack cannot
// start.
static struct IdemipNetStorage *net_up(void)
{
    if (s_net == EMBED_NULL)
    {
        (void)protocore_net_start();
    }
    return (s_net != EMBED_NULL && s_net->started) ? s_net : EMBED_NULL;
}

// ---------------------------------------------------------------------------
// The TCP calls. Each one runs in the stack task.
// ---------------------------------------------------------------------------

protocore_pcb *protocore_net_new(int type)
{
    (void)type;
    struct IdemipNetStorage *const n = net_up();
    if (n == EMBED_NULL)
    {
        return EMBED_NULL;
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
            return EMBED_NULL;
        }
        tp->open_args.ip_version = 4u;
        TcpPcb.open(n->u.tcp_pcb);
    }
    if (tp->status != IDEMIP_OK)
    {
        return EMBED_NULL;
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
    static const embed_u8 zero[IDEMIP_IP6_ADDR_LEN] = {0u};
    const embed_word len = protocore_net_ip_is_v6(a) ? IDEMIP_IP6_ADDR_LEN : (protocore_net_ip_is_v4(a) ? 4u : 0u);
    return (embed_bool)(len == 0u || protocore_octets_eq(a->bytes, zero, len));
}

// EMBED_TRUE where the two local addresses can name one socket. Either one is the address of any interface, or the
// two are of one version and equal.
static embed_bool net_ip_overlap(const protocore_net_ip *left, const protocore_net_ip *right)
{
    if (net_ip_any(left) || net_ip_any(right))
    {
        return EMBED_TRUE;
    }
    return net_ip_same(left, right);
}

// The bind refuses a port that another block holds on an address that overlaps. Each block
// counts: a listener, a block that names a TCB, and a block that is bound and waits for its listen. Where both blocks
// set PROTOCORE_NET_OPT_REUSEADDR, the bind goes on, and the listen of idemIP then refuses a second listener.
protocore_net_err protocore_net_bind(protocore_pcb *p, const protocore_net_ip *a, embed_u16 port)
{
    const struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || p->kind != NET_PCB_NEW)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    const protocore_net_ip *const local = (a != EMBED_NULL) ? a : protocore_net_any();
    for (embed_u16 i = 0u; i < (embed_u16)(IDEMIP_TCP_PCBS + IDEMIP_TCP_LISTEN_PCBS); i++)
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

protocore_pcb *protocore_net_listen(protocore_pcb *p, embed_u8 backlog)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || p->kind != NET_PCB_NEW)
    {
        return EMBED_NULL;
    }
    // An address of one version listens on that version alone. The address of any listens on both. idemIP takes one
    // listener for each version.
    const embed_bool want4 = (embed_bool)!protocore_net_ip_is_v6(&p->local_ip);
    const embed_bool want6 = (embed_bool)!protocore_net_ip_is_v4(&p->local_ip);
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    static const embed_u8 any[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
    embed_u16 listener4 = IDEMIP_TCP_PCB_NONE;
    embed_u16 listener6 = IDEMIP_TCP_PCB_NONE;
    for (embed_u8 version = 4u; version <= 6u; version = (embed_u8)(version + 2u))
    {
        if ((version == 4u && !want4) || (version == 6u && !want6))
        {
            continue;
        }
        const embed_bool own =
            (embed_bool)(version == 4u ? protocore_net_ip_is_v4(&p->local_ip) : protocore_net_ip_is_v6(&p->local_ip));
        tp->listen_args.ip = own ? p->local_ip.bytes : any;
        tp->listen_args.port = p->local_port;
        tp->listen_args.pin = 0u;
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
        return EMBED_NULL;
    }
    // The listener takes the block at the place of its IPv4 listener, or of its IPv6 one, after the TCBs. The TCB of
    // the new block goes back. The call gives back a block in place of the one that the caller passed, and the
    // transport keeps the one that this call returns.
    const embed_u16 place = listener4 != IDEMIP_TCP_PCB_NONE ? listener4 : listener6;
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
static embed_bool net_tcb_open_at(struct IdemipNetStorage *n, embed_u16 tcb, embed_u8 version);

static embed_bool net_tcb_reopen6(struct IdemipNetStorage *n, embed_u16 tcb)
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
static embed_bool net_tcb_open_at(struct IdemipNetStorage *n, embed_u16 tcb, embed_u8 version)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    embed_u16 held[IDEMIP_TCP_PCBS];
    embed_u16 count = 0u;
    embed_bool reached = EMBED_FALSE;
    embed_bool opened = EMBED_TRUE;
    embed_u16 guard = 0u;
    while (guard < (embed_u16)IDEMIP_TCP_PCBS && opened && !reached)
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
    for (embed_u16 i = 0u; i < count; i++)
    {
        tp->pcb_args.index = held[i];
        TcpPcb.close(n->u.tcp_pcb);
    }
    return reached;
}

protocore_net_err protocore_net_connect(protocore_pcb *p, const protocore_net_ip *a, embed_u16 port,
                                        protocore_net_connect_fn fn)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || a == EMBED_NULL ||
        (!protocore_net_ip_is_v4(a) && !protocore_net_ip_is_v6(a)) || p->kind != NET_PCB_NEW)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    // The new call took the TCB of the block. A refused connect leaves the block and its TCB, and the close of the
    // block gives the TCB back.
    const embed_u16 tcb = p->index;
    if (protocore_net_ip_is_v6(a) && !net_tcb_reopen6(n, tcb))
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    tp->addr.connect = (TcpPcbAddrArgs){.ip = a->bytes, .index = tcb, .port = port};
    TcpPcb.connect(n->u.tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    n->send[tcb] = (NetSend){0};
    net_tcb_marks(n, p);
    // RFC 9293 sec 3.10.1 OPEN in CLOSED, active. TcpOut takes the local address of the path (MUST-44) and a free port,
    // and sends the SYN. It refuses where the path has no address.
    net_run_args(n, tcb)->rcv_wnd = PROTOCORE_NET_RCV_WND;
    TcpOut.connect(n->u.tcp_out);
    if (IDEMIP_TCP_OUT_IO(n->u.tcp_out)->status != IDEMIP_OK || !net_tcb_load(n, tcb))
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    // The block is at the place of its TCB already, and the caller keeps it.
    net_pcb_fill(n, p, tcb);
    p->on_connect = fn;
    return PROTOCORE_NET_OK;
}

void protocore_net_close(protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL)
    {
        return;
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
        return;
    }
    if (p->kind == NET_PCB_NEW)
    {
        // A new block holds a TCB that names no connection yet, and the close gives it back.
        net_pcb_free(n, p, EMBED_TRUE);
        return;
    }
    if (p->kind != NET_PCB_CONN)
    {
        *p = (protocore_pcb){0};
        return;
    }
    const embed_u16 tcb = p->index;
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    if (!net_tcb_load(n, tcb))
    {
        net_pcb_free(n, p, EMBED_FALSE);
        return;
    }
    // RFC 9293 sec 3.10.4 CLOSE: ESTABLISHED, SYN-RECEIVED and CLOSE-WAIT queue the request behind each earlier SEND,
    // and then send a FIN. Each other state has no FIN to send, and the TCB goes. In SYN-SENT the queued SENDs go with
    // it.
    const IdemIpTcpState state = tp->state;
    if (state != IDEMIP_TCP_STATE_ESTABLISHED && state != IDEMIP_TCP_STATE_SYN_RECEIVED &&
        state != IDEMIP_TCP_STATE_CLOSE_WAIT)
    {
        (void)net_run_args(n, tcb);
        TcpOut.close(n->u.tcp_out);
        net_pcb_free(n, p, EMBED_TRUE);
        return;
    }
    n->send[tcb].close_waits = EMBED_TRUE;
    p->kind = NET_PCB_CLOSED;
    p->on_recv = EMBED_NULL;
    p->on_sent = EMBED_NULL;
    p->on_err = EMBED_NULL;
    p->arg = EMBED_NULL;
    net_tcp_give(n, tcb);
}

void protocore_net_abort(protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL)
    {
        return;
    }
    if (p->kind == NET_PCB_CONN || p->kind == NET_PCB_CLOSED)
    {
        net_tcb_marks(n, p);
        // RFC 9293 sec 3.10.5 ABORT: TcpOut sends the reset. Where the send path has no place for it, the TCB goes with
        // no reset, and the next segment of the peer draws one (sec 3.10.7.1).
        (void)net_run_args(n, p->index);
        TcpOut.abort(n->u.tcp_out);
        // The error callback of an aborted block gets ERR_ABRT, and the transport frees its entry there.
        net_tcp_gone(n, p, PROTOCORE_NET_ERR_ABRT, EMBED_TRUE);
        return;
    }
    protocore_net_close(p);
}

void protocore_net_arg(protocore_pcb *p, void *arg)
{
    if (p != EMBED_NULL)
    {
        p->arg = arg;
    }
}

void protocore_net_on_recv(protocore_pcb *p, protocore_net_recv_fn fn)
{
    if (p != EMBED_NULL)
    {
        p->on_recv = fn;
    }
}

void protocore_net_on_sent(protocore_pcb *p, protocore_net_sent_fn fn)
{
    if (p != EMBED_NULL)
    {
        p->on_sent = fn;
    }
}

void protocore_net_on_accept(protocore_pcb *p, protocore_net_accept_fn fn)
{
    if (p != EMBED_NULL)
    {
        p->on_accept = fn;
    }
}

void protocore_net_on_err(protocore_pcb *p, protocore_net_err_fn fn)
{
    if (p != EMBED_NULL)
    {
        p->on_err = fn;
    }
}

protocore_net_err protocore_net_write(const protocore_pcb *p, const void *data, embed_u16 len, embed_u8 flags)
{
    (void)flags;
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || data == EMBED_NULL || p->kind != NET_PCB_CONN)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    // The write takes all of its octets or none of them. A caller that writes again then sends each octet once.
    NetSend *const s = &n->send[p->index];
    if ((embed_u32)s->used + len > PROTOCORE_NET_SND_BYTES)
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->octets + s->used, .src = data, .bytes = len);
    // Explicit cast narrows the sum, which the test above holds at PROTOCORE_NET_SND_BYTES
    s->used = (embed_u16)(s->used + len);
    // The transport reads snd_queuelen for the queue to drain. Thus it is 0 only when the peer has each octet.
    n->pcb[p->index].snd_queuelen = s->used != 0u ? 1u : 0u;
    return PROTOCORE_NET_OK;
}

protocore_net_err protocore_net_output(const protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || (p->kind != NET_PCB_CONN && p->kind != NET_PCB_CLOSED))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    net_tcp_give(n, p->index);
    return PROTOCORE_NET_OK;
}

void protocore_net_recved(const protocore_pcb *p, embed_u16 len)
{
    struct IdemipNetStorage *const n = s_net;
    if (n != EMBED_NULL && p != EMBED_NULL && p->kind == NET_PCB_CONN)
    {
        net_tcb_marks(n, p);
        net_tcp_taken(n, p->index, len);
    }
}

embed_u16 protocore_net_sndbuf(const protocore_pcb *p)
{
    const struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || p->kind != NET_PCB_CONN)
    {
        return 0u;
    }
    // Explicit cast narrows the room, which the static_assert on PROTOCORE_NET_SND_BYTES holds below 65536
    return (embed_u16)(PROTOCORE_NET_SND_BYTES - n->send[p->index].used);
}

protocore_pcb *protocore_net_tcp_find(embed_u16 local_port, embed_u16 remote_port)
{
    struct IdemipNetStorage *const n = s_net;
    for (embed_u16 i = 0u; n != EMBED_NULL && i < IDEMIP_TCP_PCBS; i++)
    {
        protocore_pcb *const p = &n->pcb[i];
        if ((p->kind == NET_PCB_CONN || p->kind == NET_PCB_CLOSED) && p->local_port == local_port &&
            p->remote_port == remote_port)
        {
            return p;
        }
    }
    return EMBED_NULL;
}

protocore_udp_pcb *protocore_net_udp_find(embed_u16 local_port)
{
    struct IdemipNetStorage *const n = s_net;
    for (embed_u16 i = 0u; n != EMBED_NULL && i < IDEMIP_UDP_PCBS; i++)
    {
        if (n->udp[i].in_use && n->udp[i].local_port == local_port)
        {
            return &n->udp[i];
        }
    }
    return EMBED_NULL;
}

void protocore_net_nagle_disable(const protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n != EMBED_NULL && p != EMBED_NULL && p->kind == NET_PCB_CONN)
    {
        n->send[p->index].nodelay = EMBED_TRUE;
    }
}

void protocore_net_rcv_wnd_update(const protocore_pcb *p, embed_u16 len)
{
    (void)p;
    (void)len;
}

void protocore_net_opt_set(void *p, embed_u32 opt)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL)
    {
        return;
    }
    // The option goes in so_options of either block. A block of this file is in one of the two
    // pools, and the pool tells which struct it is.
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS + IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        if (p == (void *)&n->pcb[i])
        {
            n->pcb[i].so_options |= opt;
            return;
        }
    }
    for (embed_u16 i = 0u; i < IDEMIP_UDP_PCBS; i++)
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
    if (n == EMBED_NULL || p == EMBED_NULL)
    {
        return;
    }
    for (embed_u8 i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        if (&n->pbufs[i].pbuf == p)
        {
            n->pbufs[i].taken = EMBED_FALSE;
            return;
        }
    }
    // A received run names the receive buffer of the link. The drain gives that buffer back.
}

embed_u16 protocore_net_pbuf_copy(const protocore_pbuf *p, void *dst, embed_u16 len, embed_u16 off)
{
    if (p == EMBED_NULL || dst == EMBED_NULL || off >= p->len)
    {
        return 0u;
    }
    const embed_u16 take = (embed_u16)((p->len - off) < len ? (p->len - off) : len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = (const embed_u8 *)p->payload + off, .bytes = take);
    return take;
}

protocore_pbuf *protocore_net_pbuf_alloc(int layer, embed_u16 len, int type)
{
    (void)layer;
    (void)type;
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || len > PROTOCORE_NET_PBUF_BYTES)
    {
        return EMBED_NULL;
    }
    for (embed_u8 i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        NetPbuf *const b = &n->pbufs[i];
        if (!b->taken)
        {
            b->taken = EMBED_TRUE;
            b->pbuf = (protocore_pbuf){.next = EMBED_NULL, .payload = b->octets, .tot_len = len, .len = len};
            return &b->pbuf;
        }
    }
    return EMBED_NULL;
}

// ---------------------------------------------------------------------------
// The UDP calls. Each one runs in the stack task.
// ---------------------------------------------------------------------------

protocore_udp_pcb *protocore_net_udp_new(void)
{
    struct IdemipNetStorage *const n = net_up();
    if (n == EMBED_NULL)
    {
        return EMBED_NULL;
    }
    // The block takes both IP versions. An entry of idemIP takes one version, and so the block opens one entry of each.
    UdpPcbIo *const ui = IDEMIP_UDP_PCB_IO(n->u.udp_pcb);
    ui->open_args = (UdpPcbOpenArgs){.ip_version = 4u, .lite = EMBED_FALSE};
    UdpPcb.open(n->u.udp_pcb);
    if (ui->status != IDEMIP_OK)
    {
        return EMBED_NULL;
    }
    const embed_u16 index4 = ui->index;
    ui->open_args = (UdpPcbOpenArgs){.ip_version = 6u, .lite = EMBED_FALSE};
    UdpPcb.open(n->u.udp_pcb);
    const embed_bool open6 = (embed_bool)(ui->status == IDEMIP_OK);
    const embed_u16 index6 = ui->index;
    for (embed_u16 i = 0u; open6 && i < IDEMIP_UDP_PCBS; i++)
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
    return EMBED_NULL;
}

// The binding that holds @p port with PROTOCORE_NET_OPT_REUSEADDR, other than @p p, or EMBED_NULL. The seam binds each
// block on an IPv4 address of any, and so the port alone names the binding.
static protocore_udp_pcb *net_udp_reuse_holder(struct IdemipNetStorage *n, const protocore_udp_pcb *p, embed_u16 port)
{
    for (embed_u16 i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        protocore_udp_pcb *const o = &n->udp[i];
        if (o != p && o->in_use && port != 0u && o->local_port == port &&
            (o->so_options & PROTOCORE_NET_OPT_REUSEADDR) != 0u)
        {
            return o;
        }
    }
    return EMBED_NULL;
}

protocore_net_err protocore_net_udp_bind(protocore_udp_pcb *p, const protocore_net_ip *a, embed_u16 port)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || !p->in_use)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    // The bind takes a port that another binding holds where both set PROTOCORE_NET_OPT_REUSEADDR. The block then
    // shares the entry of the holder, and its own entry goes back. The first block that names the entry takes each
    // datagram.
    const protocore_udp_pcb *const holder =
        (p->so_options & PROTOCORE_NET_OPT_REUSEADDR) != 0u ? net_udp_reuse_holder(n, p, port) : EMBED_NULL;
    if (holder != EMBED_NULL)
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
    static const embed_u8 any[IDEMIP_UDP_PCB_ADDR_BYTES] = {0};
    const embed_bool only4 = (embed_bool)(a != EMBED_NULL && protocore_net_ip_is_v4(a));
    const embed_bool only6 = (embed_bool)(a != EMBED_NULL && protocore_net_ip_is_v6(a));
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
    if (p != EMBED_NULL)
    {
        p->on_recv = fn;
        p->arg = arg;
    }
}

protocore_net_err protocore_net_udp_sendto(const protocore_udp_pcb *p, const protocore_pbuf *b,
                                           const protocore_net_ip *a, embed_u16 port)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || b == EMBED_NULL || a == EMBED_NULL || !p->in_use ||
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
        const embed_u8 *const bound = ui->status == IDEMIP_OK ? ui->info.local_ip : EMBED_NULL;
        // The seam reports a refusal where no route names a hop.
        return net6_udp_send(n, bound, p->local_port, p->tos, p->multicast_ttl, a->bytes, port, b->payload, b->len)
                   ? PROTOCORE_NET_OK
                   : PROTOCORE_NET_ERR_CONN;
    }
    const NetifIo *const ni = net_netif(n);
    if (ni == EMBED_NULL)
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    // RFC 1122 sec 3.2.1.3 (a): 0.0.0.0 is a source only while the host learns its address, and the DHCPv4 client
    // sends those datagrams itself. Thus an interface with no address takes no datagram.
    if (ni->addr == 0u)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    const embed_u32 dst = net_ip4_word(a->bytes);
    // RFC 1112 sec 6.1: a datagram to a host group carries the TTL of the block, and each other one the default TTL.
    const embed_u8 ttl =
        (dst & IDEMIP_IP4_CLASS_D_MASK) == IDEMIP_IP4_CLASS_D_TAG ? p->multicast_ttl : (embed_u8)IDEMIP_IP_DEFAULT_TTL;
    return net_udp_send(n, ni->addr, p->local_port, p->tos, ttl, dst, port, b->payload, b->len)
               ? PROTOCORE_NET_OK
               : PROTOCORE_NET_ERR_CONN;
}

void protocore_net_udp_remove(protocore_udp_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || p == EMBED_NULL || !p->in_use)
    {
        return;
    }
    // A block that shares its entry with another binding leaves the entry to that binding.
    embed_bool shared = EMBED_FALSE;
    for (embed_u16 i = 0u; i < IDEMIP_UDP_PCBS; i++)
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
    if (n == EMBED_NULL || grp == EMBED_NULL || !protocore_net_ip_is_v4(grp))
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
    return gi->status == IDEMIP_OK ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_VAL;
}

protocore_net_err protocore_net_igmp_leave(const protocore_net_ip *nif, const protocore_net_ip *grp)
{
    (void)nif;
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || grp == EMBED_NULL || !protocore_net_ip_is_v4(grp))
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
    return gi->status == IDEMIP_OK ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_VAL;
}

protocore_net_err protocore_net_mld6_join(const protocore_net_ip *nif, const protocore_net_ip *grp)
{
    (void)nif;
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || grp == EMBED_NULL || !protocore_net_ip_is_v6(grp) ||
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
    embed_u8 group[IDEMIP_IP6_ADDR_LEN];
    net6_copy(group, grp->bytes);
    return net6_group_set(n, group, EMBED_TRUE);
}

protocore_net_err protocore_net_mld6_leave(const protocore_net_ip *nif, const protocore_net_ip *grp)
{
    (void)nif;
    struct IdemipNetStorage *const n = s_net;
    if (n == EMBED_NULL || grp == EMBED_NULL || !protocore_net_ip_is_v6(grp) ||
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
    embed_u8 group[IDEMIP_IP6_ADDR_LEN];
    net6_copy(group, grp->bytes);
    return net6_group_set(n, group, EMBED_FALSE);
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
    s_net->dns_of_router = EMBED_FALSE;
    return PROTOCORE_NET_OK;
}

protocore_net_err protocore_net_dns_server_set(const protocore_net_ip *server)
{
    if (server == EMBED_NULL || (!protocore_net_ip_is_v4(server) && !protocore_net_ip_is_v6(server)))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    if (net_up() == EMBED_NULL)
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
    if (server == EMBED_NULL || net_up() == EMBED_NULL)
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

#if PROTOCORE_ENABLE_DNS_RESOLVER
typedef struct
{
    protocore_net_call base;
    const char *name;
    protocore_net_ip fallback; ///< PROTOCORE_DNS_SERVER, PROTOCORE_IP_NONE where it is not an address
    protocore_net_ip address;
} NetDnsLookupCall;

static protocore_net_err net_dns_lookup_do(protocore_net_call *c)
{
    NetDnsLookupCall *const k = (NetDnsLookupCall *)c;
    struct IdemipNetStorage *const n = s_net;
    net_clock_read(n);
    n->dns_default = k->fallback;
    if (!net_dns_server_use(n))
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    DnsIo *const io = IDEMIP_DNS_IO(n->u.dns);
    io->now_ms = n->now_ms;
    io->lookup_args = (DnsLookupArgs){.name = k->name, .type = IDEMIP_DNS_TYPE_A};
    Dns.lookup(n->u.dns);
    const embed_u8 query = io->query;
    const IdemIpStatus status = io->status;
    if (status == IDEMIP_OK)
    {
        protocore_net_ip4_set(&k->address, io->addr[0], io->addr[1], io->addr[2], io->addr[3]);
    }
    if (query >= IDEMIP_DNS_QUERIES)
    {
        // The cache answered, or the name has no question yet
        const protocore_net_err cached = status == IDEMIP_OK ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_VAL;
        return status == IDEMIP_BUSY ? net_dns_ask(n, k->name) : cached;
    }
    NetDnsQuestion *const q = &n->dns[query];
    q->asked_ms = n->now_ms;
    if (status == IDEMIP_BUSY && !q->ended)
    {
        return PROTOCORE_NET_ERR_INPROGRESS;
    }
    if (status == IDEMIP_BUSY)
    {
        // RFC 1035 sec 4.1.3: an answer with a TTL of zero is for this lookup only, and the cache does not have it
        k->address = q->answer;
    }
    net_dns_drop(n, query);
    return protocore_net_ip_is_v4(&k->address) ? PROTOCORE_NET_OK : PROTOCORE_NET_ERR_VAL;
}

protocore_net_err protocore_net_dns_lookup(const char *name, protocore_net_ip *address)
{
    if (name == EMBED_NULL || address == EMBED_NULL)
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    if (net_up() == EMBED_NULL)
    {
        return PROTOCORE_NET_ERR_CONN;
    }
    NetDnsLookupCall k = {.name = name};
    (void)protocore_net_ip_parse(PROTOCORE_DNS_SERVER, &k.fallback);
    const protocore_net_err result = protocore_net_call_marshal(net_dns_lookup_do, &k.base);
    if (result == PROTOCORE_NET_OK)
    {
        *address = k.address;
    }
    return result;
}
#endif // PROTOCORE_ENABLE_DNS_RESOLVER

static protocore_net_err net_ntp_server_get_do(protocore_net_call *c)
{
    NetDnsServerCall *const k = (NetDnsServerCall *)c;
    k->server = s_net->ntp_server;
    return k->server.family == PROTOCORE_IP_NONE ? PROTOCORE_NET_ERR_VAL : PROTOCORE_NET_OK;
}

embed_bool protocore_net_ntp_server_get(protocore_net_ip *server)
{
    if (server == EMBED_NULL || net_up() == EMBED_NULL)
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
    if (s == EMBED_NULL || out == EMBED_NULL)
    {
        return 0;
    }
    IpV.args = (IpArgs){.text = s, .out = out};
    Ip.parse(EMBED_NULL);
    return IpV.ok ? 1 : 0;
}

char *protocore_net_ip_print(const protocore_net_ip *a, char *buf, int cap)
{
    if (buf == EMBED_NULL || cap <= 0)
    {
        return buf;
    }
    buf[0] = '\0';
    if (a != EMBED_NULL)
    {
        // Explicit cast widens the room, which the test above holds above zero
        IpV.args = (IpArgs){.ip = a, .buf = buf, .cap = (embed_word)cap};
        Ip.format(EMBED_NULL);
    }
    return buf;
}

EMBED_END_DECLS
