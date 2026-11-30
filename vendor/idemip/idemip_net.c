// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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

#include "vendor/idemip/idemip_net.h"

#include "src/idemip.h" // each unit of idemIP, its borrow and its operand block

#include "embed_atomic.h"                    // the done word of a marshaled call, and the grantor of the call ring
#include "embed_ticket_ring.h"               // the call ring and its turnstiles
#include "memoria_operor/memoria_operor.h"   // memor: the copies into the send storage and the frame buffers
#include "server/core/worker/worker.h"       // mmgr_zero_buf, and the owners of the units
#include "shared/ip/ip.h"                    // Ip: the text of an address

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
 *        apart to tell full from empty, so it takes one octet less than RX_BUF_SIZE. A larger window lets the peer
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
 * @brief The slots of the call ring as a power of two: the least 2^shift above PROTOCORE_NET_CALL_DEPTH. A call that
 *        finds its slot still held waits for the release, so a deeper burst is slower and not wrong.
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

/** @brief The priority of the stack task. It is above the workers, as the stack task of lwIP is. */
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

/** @brief The MSS over IPv6: the Ethernet payload less the IPv6 and TCP headers (RFC 8200 sec 8.3). */
#define NET_MSS6 ((uint16_t)(IDEMIP_ETH_MAX_PAYLOAD - IDEMIP_IPV6_HDR_LEN - IDEMIP_TCP_HDR_LEN))

/** @brief The octets in front of a TCP segment or a UDP datagram in a transmit buffer that carries IPv6. */
#define NET_IP6_OFF (IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN)

/** @brief The MSS that RFC 9293 sec 3.7.1 assumes when the peer announces none. */
#define NET_MSS_DEFAULT 536u

/** @brief The octets of one DHCP message: the 576 octets of RFC 2131 sec 2, less the IPv4 and UDP headers. */
#define NET_DHCP_MSG_BYTES (576u - IDEMIP_IPV4_HDR_LEN - IDEMIP_UDP_HDR_LEN)

/** @brief The octets in front of a TCP segment or a UDP datagram in a transmit buffer. */
#define NET_IP4_OFF (IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN)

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
    NET_PCB_FREE = 0,   ///< the block names nothing
    NET_PCB_NEW,        ///< protocore_net_new gave it out, and it names no TCB yet
    NET_PCB_LISTEN,     ///< it names a listener
    NET_PCB_CONN,       ///< it names a TCB that the transport holds
    NET_PCB_CLOSED,     ///< the transport closed it. The TCB finishes the close, and no callback runs.
};

/**
 * @brief The frames that wait on the address of their next hop: IDEMIP_ARP_PENDING of them. ARP (RFC 826) and Neighbor
 *        Discovery (RFC 4861 sec 7.2.2) share the table, one frame for each unresolved hop.
 */
#define NET_HOP_WAITS IDEMIP_ARP_PENDING

/** @brief One frame that waits on the address of its next hop, with its octets inline. */
typedef struct
{
    embed_bool waiting;                    ///< the record holds a frame
    embed_bool v6;                         ///< the hop is an IPv6 address, which Neighbor Discovery resolves
    uint8_t tries;                         ///< the Neighbor Solicitations sent for an IPv6 hop
    uint16_t len;                          ///< the octets of the frame
    uint32_t hop;                          ///< the IPv4 next hop that the frame waits on, host order
    uint32_t deadline;                     ///< the time past which a frame that waits on ARP drops
    uint32_t asked;                        ///< the time of the last REQUEST or solicitation for the hop
    uint8_t hop6[IDEMIP_IP6_ADDR_LEN];     ///< the IPv6 next hop that the frame waits on
    uint8_t octets[IDEMIP_DMA_FRAME_MAX];  ///< the frame, its Ethernet header first
} NetHopWait;

/** @brief The send storage of one TCB. The segments of its queue name octets in it. */
typedef struct
{
    uint8_t octets[PROTOCORE_NET_SND_BYTES];
    uint16_t used;      ///< the octets written since the storage went empty
    uint16_t acked;     ///< the octets of those that the peer acknowledged
    uint32_t write_seq; ///< the sequence number of the next octet a write queues
    uint32_t rtt_start_ms; ///< the time that the timed segment went out (RFC 6298 sec 2)
    embed_bool rtt_timing; ///< a segment is timed for a round-trip sample, at TcpPcbCtl::rtseq
    embed_bool nodelay; ///< the Nagle algorithm is off (RFC 9293 sec 3.7.4 MUST-17)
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
    uint8_t *netif, *loopif, *arp, *vlan, *ethip6;
    uint8_t *ip4_route, *ip4_forward, *ip6_forward, *ip4_reass, *ip4_frag, *ip6_reass, *ip6_frag;
    uint8_t *igmp, *mld6, *icmp_in, *icmp6_in, *ip4_addr, *ip6_addr, *ip6_select, *pmtu4;
    uint8_t *raw_pcb, *udp_pcb, *udplite, *tcp_pcb, *tcp_in, *tcp_out, *tcp_isn;
    uint8_t *dns, *timeouts, *tick, *dispatch, *stats;
    uint8_t *phy[IDEMIP_NETIF_COUNT], *dma[IDEMIP_NETIF_COUNT], *nd6[IDEMIP_NETIF_COUNT];
    uint8_t *acd[IDEMIP_NETIF_COUNT], *autoip[IDEMIP_NETIF_COUNT], *pmtu6[IDEMIP_NETIF_COUNT];
    uint8_t *dhcp4[IDEMIP_NETIF_COUNT], *dhcp6[IDEMIP_NETIF_COUNT], *dad[IDEMIP_NETIF_COUNT];
    uint8_t *slaac[IDEMIP_NETIF_COUNT], *rdnss[IDEMIP_NETIF_COUNT];
} NetUnits;

/** @brief The stack task: the units, the control blocks, the send storage and the ticket of the next call. */
struct IdemipNetStorage
{
    NetUnits u;
    protocore_pcb pcb[IDEMIP_TCP_PCBS + IDEMIP_TCP_LISTEN_PCBS]; ///< a TCB at its index, a listener after them
    NetSend *send; ///< the send storage of each TCB, IDEMIP_TCP_PCBS of them, in a cellblock of its own
    protocore_udp_pcb udp[IDEMIP_UDP_PCBS];
    NetPbuf pbufs[PROTOCORE_NET_PBUFS];
    protocore_pbuf rx;                    ///< the run that a receive callback gets
    uint8_t *transmit;                    ///< the transmit buffer that interface 0 holds, NULL for none
    uint8_t transmit_index;               ///< its descriptor
    NetHopWait hop_wait[NET_HOP_WAITS];   ///< the frames that wait on the address of their next hop
    IdemIpDadCfg dad_cfg;                 ///< the configuration that Dad.bind takes
    uint8_t iid[IDEMIP_ETHIP6_IID_LEN];   ///< the interface identifier of interface 0 (RFC 2464 sec 4)
    uint32_t rs_at;                       ///< the time of the last Router Solicitation
    uint8_t rs_sent;                      ///< the Router Solicitations sent since the link came up
    uint8_t hop_limit6;                   ///< CurHopLimit (RFC 4861 sec 6.3.4), 0 for the default of 64
    embed_bool v6_up;                     ///< interface 0 formed its link-local address for this link
    embed_word call_read;                  ///< the ticket of the next call that the stack task runs
    protocore_platform_task task;
    const IdemIpPhyDriver *driver;         ///< the link driver of interface 0
    IdemIpDhcp4Cfg dhcp_cfg;               ///< the configuration that Dhcp4.bind takes
    uint8_t dhcp_chaddr[IDEMIP_MAC_LEN];   ///< 'chaddr', the hardware address of interface 0
    uint8_t dhcp_msg[NET_DHCP_MSG_BYTES];  ///< the message that Dhcp4.build writes
    protocore_udp_pcb *dhcp_udp;           ///< the binding of port 68
    uint32_t lease_address;                ///< the address that interface 0 took from the lease, 0 for none
    protocore_net_ip dns_server;           ///< the name server that the resolver asks, PROTOCORE_IP_NONE for none
    uint32_t now_ms;
    embed_bool dhcp_started;               ///< the DHCPv4 unit left INIT for this link
    embed_bool static_addr;                ///< the caller set the address of interface 0, and DHCPv4 does not run
    embed_bool started;
    embed_bool task_runs;
};

// The cellblock of the units, and the cellblock of this context. Nothing else holds the lifetime of either:
// the stack runs from its start to the end of the program.
// The cells that net_take_all takes, each with the cost of its cell.
#define NET_UNIT_CELL(borrow_) PROTOCORE_CELLBLOCK_BYTES(borrow_)
#define NET_UNIT_BYTES                                                                                                 \
    (NET_UNIT_CELL(IDEMIP_NETIF_BORROW) + NET_UNIT_CELL(IDEMIP_ARP_BORROW) + NET_UNIT_CELL(IDEMIP_VLAN_BORROW) +       \
     NET_UNIT_CELL(IDEMIP_IP4_REASS_BORROW) + NET_UNIT_CELL(IDEMIP_IGMP_BORROW) +                                      \
     NET_UNIT_CELL(IDEMIP_ICMP_IN_BORROW) + NET_UNIT_CELL(IDEMIP_IP4_ADDR_BORROW) +                                    \
     NET_UNIT_CELL(IDEMIP_UDP_PCB_BORROW) + NET_UNIT_CELL(IDEMIP_TCP_PCB_BORROW) + NET_UNIT_CELL(IDEMIP_TCP_IN_BORROW) + \
     NET_UNIT_CELL(IDEMIP_TCP_OUT_BORROW) + NET_UNIT_CELL(IDEMIP_TCP_ISN_BORROW) +                                     \
     NET_UNIT_CELL(IDEMIP_TIMEOUTS_BORROW) + NET_UNIT_CELL(IDEMIP_TICK_BORROW) +                                       \
     NET_UNIT_CELL(IDEMIP_DISPATCH_BORROW) + NET_UNIT_CELL(IDEMIP_STATS_BORROW) + NET_UNIT_CELL(IDEMIP_PHY_BORROW) +   \
     NET_UNIT_CELL(IDEMIP_DMA_BORROW) + NET_UNIT_CELL(IDEMIP_DHCP4_BORROW) + NET_UNIT_CELL(IDEMIP_ETHIP6_BORROW) +     \
     NET_UNIT_CELL(IDEMIP_IP6_ADDR_BORROW) + NET_UNIT_CELL(IDEMIP_IP6_REASS_BORROW) +                                  \
     NET_UNIT_CELL(IDEMIP_ICMP6_IN_BORROW) + NET_UNIT_CELL(IDEMIP_MLD6_BORROW) + NET_UNIT_CELL(IDEMIP_ND6_BORROW) +    \
     NET_UNIT_CELL(IDEMIP_DAD_BORROW) + NET_UNIT_CELL(IDEMIP_SLAAC_BORROW))
ParsMemoriaeInternae(net_unit_cells, NET_UNIT_BYTES);
LocusCarcerum(net_unit_site, MMGR_MINIMUM_SECURITY(net_unit_cells));
ParsMemoriaeInternae(net_ctx_cells, PROTOCORE_CELLBLOCK_BYTES(sizeof(struct IdemipNetStorage)));
LocusCarcerum(net_ctx_site, MMGR_MINIMUM_SECURITY(net_ctx_cells));
ParsMemoriaeInternae(net_send_cells, PROTOCORE_CELLBLOCK_BYTES(sizeof(NetSend) * IDEMIP_TCP_PCBS));
LocusCarcerum(net_send_site, MMGR_MINIMUM_SECURITY(net_send_cells));

// The frame storage of interface 0, apart from each borrow: each pool starts on a cache line (dma.h).
ParsMemoriaeInternae(net_rx_frames, IDEMIP_RX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(net_tx_frames, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);

static_assert(MMGR_CARCER_ALIGN >= IDEMIP_ALIGN, "a cell of MMgr starts on MMGR_CARCER_ALIGN, and a unit needs IDEMIP_ALIGN");

// The context. The pointer is set once, at the start, and only the stack task reads through it after that.
static struct IdemipNetStorage *s_net;

// The call ring (embed_ticket_ring.h). Each task that is not the stack task takes a ticket from the grantor. It
// then grants and pushes the slot of that ticket, each in a pass of the turnstiles. The stack task pops each slot in
// ticket order, in a pass of its own, and releases it after a drain. A lane and the mask of the ring each take a
// cache line. A cell of MMgr starts on MMGR_CARCER_ALIGN only, so these are not in the context.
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
static uint8_t *net_take(size_t bytes, const CellOwner *owner)
{
    uint8_t *const cell = (uint8_t *)net_unit_site.net_unit_cells.persistent_buf_alloc(bytes, owner);
    if (cell != NULL)
    {
        mmgr_zero_buf(cell, bytes);
    }
    return cell;
}

// Takes the cell of each unit that the stack task uses. False where the cellblock cannot hold one of them. Each
// other borrow stays NULL: Dispatch and Tick skip a NULL borrow, and each entry of a unit refuses one.
static embed_bool net_take_all(NetUnits *u)
{
    u->netif = net_take(IDEMIP_NETIF_BORROW, idemip_owner_netif);
    u->arp = net_take(IDEMIP_ARP_BORROW, idemip_owner_arp);
    u->vlan = net_take(IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    u->ip4_reass = net_take(IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
    u->igmp = net_take(IDEMIP_IGMP_BORROW, idemip_owner_igmp);
    u->icmp_in = net_take(IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
    u->ip4_addr = net_take(IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    u->udp_pcb = net_take(IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
    u->tcp_pcb = net_take(IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    u->tcp_in = net_take(IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    u->tcp_out = net_take(IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    u->tcp_isn = net_take(IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
    u->timeouts = net_take(IDEMIP_TIMEOUTS_BORROW, idemip_owner_timeouts);
    u->tick = net_take(IDEMIP_TICK_BORROW, idemip_owner_tick);
    u->dispatch = net_take(IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    u->stats = net_take(IDEMIP_STATS_BORROW, idemip_owner_stats);
    u->phy[0] = net_take(IDEMIP_PHY_BORROW, idemip_owner_phy);
    u->dma[0] = net_take(IDEMIP_DMA_BORROW, idemip_owner_dma);
    u->dhcp4[0] = net_take(IDEMIP_DHCP4_BORROW, idemip_owner_dhcp4);
    u->ethip6 = net_take(IDEMIP_ETHIP6_BORROW, idemip_owner_ethip6);
    u->ip6_addr = net_take(IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    u->ip6_reass = net_take(IDEMIP_IP6_REASS_BORROW, idemip_owner_ip6_reass);
    u->icmp6_in = net_take(IDEMIP_ICMP6_IN_BORROW, idemip_owner_icmp6_in);
    u->mld6 = net_take(IDEMIP_MLD6_BORROW, idemip_owner_mld6);
    u->nd6[0] = net_take(IDEMIP_ND6_BORROW, idemip_owner_nd6);
    u->dad[0] = net_take(IDEMIP_DAD_BORROW, idemip_owner_dad);
    u->slaac[0] = net_take(IDEMIP_SLAAC_BORROW, idemip_owner_slaac);
    return u->netif && u->arp && u->vlan && u->ip4_reass && u->igmp && u->icmp_in && u->ip4_addr && u->udp_pcb &&
           u->tcp_pcb && u->tcp_in && u->tcp_out && u->tcp_isn && u->timeouts && u->tick && u->dispatch &&
           u->stats && u->phy[0] && u->dma[0] && u->dhcp4[0] && u->ethip6 && u->ip6_addr && u->ip6_reass &&
           u->icmp6_in && u->mld6 && u->nd6[0] && u->dad[0] && u->slaac[0];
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
    di->if_args.dma = u->dma[0];
    di->if_args.vid = 1u;
    di->if_args.tagged = EMBED_FALSE;
    di->if_args.index = 0u;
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

// Keeps the frame of @p len octets in the held buffer back until ARP resolves @p hop. RFC 1122 sec 2.3.2.2: the
// latest frame to one unresolved address takes the place of an older one. The record copies the frame, and the held
// buffer stays the one open claim of the driver. False where each record holds a frame for another hop: the frame
// then drops, as a full ARP queue drops one.
static embed_bool net_arp_park(struct IdemipNetStorage *n, uint32_t hop, size_t len)
{
    NetHopWait *slot = NULL;
    for (uint16_t i = 0u; i < NET_HOP_WAITS && slot == NULL; i++)
    {
        if (n->hop_wait[i].waiting && !n->hop_wait[i].v6 && n->hop_wait[i].hop == hop)
        {
            slot = &n->hop_wait[i];
        }
    }
    for (uint16_t i = 0u; i < NET_HOP_WAITS && slot == NULL; i++)
    {
        if (!n->hop_wait[i].waiting)
        {
            slot = &n->hop_wait[i];
        }
    }
    if (slot == NULL || len > IDEMIP_DMA_FRAME_MAX)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = slot->octets, .src = n->transmit, .bytes = len);
    slot->waiting = EMBED_TRUE;
    slot->v6 = EMBED_FALSE;
    // Explicit cast narrows the length, which the test above holds at IDEMIP_DMA_FRAME_MAX
    slot->len = (uint16_t)len;
    slot->hop = hop;
    slot->deadline = n->now_ms + (IDEMIP_ARP_MAXPENDING_S * 1000u);
    slot->asked = n->now_ms;
    return EMBED_TRUE;
}

// Sends each frame whose hop ARP resolved, and drops each one past its deadline. No row only means that the REPLY
// did not come yet, since the REPLY adds the row. The frame goes back into the held buffer to go out.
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
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->transmit, .src = slot->octets, .bytes = slot->len);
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
        }
        else if (ar->status == IDEMIP_ERR && (n->now_ms - slot->asked) >= IDEMIP_ARP_TMR_INTERVAL_MS)
        {
            // No REPLY came in a second. The REQUEST goes again, as the ARP timer of lwIP sends one each second
            // while an entry is pending.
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

// RFC 826: one REQUEST for the address @p target, broadcast on interface 0.
static void net_arp_request(struct IdemipNetStorage *n, uint32_t target)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || !net_tx_hold(n))
    {
        return;
    }
    static const uint8_t broadcast[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    uint8_t *const frame = n->transmit;
    idemip_arp_build_request(frame + IDEMIP_ETH_HDR_LEN, ni->hwaddr, ni->addr, target);
    idemip_eth_build(frame, broadcast, ni->hwaddr, IDEMIP_ETHERTYPE_ARP);
    (void)net_tx_post(n, IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, IDEMIP_ARP_LEN));
}

// The Ethernet address of the next hop toward @p dst, into @p mac. RFC 1122 sec 3.3.1.1: an address on the
// connected network goes direct, and each other one goes to the gateway. A broadcast and a multicast group map
// with no ARP. False where ARP has no address for the hop yet. @p hop_out takes the hop, and 0 where no route names
// one. @p ask_out is EMBED_TRUE where ARP has no row: the caller sends the REQUEST, once the buffer that it holds
// is free of the frame.
static embed_bool net_next_hop(struct IdemipNetStorage *n, const NetifIo *ni, uint32_t dst, uint8_t *mac,
                               uint32_t *hop_out, embed_bool *ask_out)
{
    *hop_out = 0u;
    *ask_out = EMBED_FALSE;
    if (dst == 0xFFFFFFFFu || (ni->mask != 0u && (dst | ni->mask) == 0xFFFFFFFFu))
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
    const uint32_t hop = (route->status == IDEMIP_OK && route->local) ? dst : ni->gw;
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

// Puts the IPv4 header and the Ethernet header in front of the @p upper_len octets at NET_IP4_OFF of the held
// transmit buffer, and sends the frame. False where the next hop has no address yet, or the ring takes no frame.
static embed_bool net_ip4_send(struct IdemipNetStorage *n, uint32_t src, uint32_t dst, uint8_t proto, uint8_t tos,
                               uint8_t ttl, size_t upper_len)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || n->transmit == NULL)
    {
        return EMBED_FALSE;
    }
    uint8_t mac[IDEMIP_MAC_LEN] = {0};
    uint32_t hop = 0u;
    embed_bool ask = EMBED_FALSE;
    const embed_bool resolved = net_next_hop(n, ni, dst, mac, &hop, &ask);
    if (!resolved && hop == 0u)
    {
        return EMBED_FALSE;
    }
    uint8_t *const frame = n->transmit;
    IdemIpIp4Fields fields = {0};
    fields.tos = tos;
    // Explicit cast narrows the length, which IDEMIP_ETH_MAX_PAYLOAD holds below 65536
    fields.total_len = (uint16_t)(IDEMIP_IPV4_HDR_LEN + upper_len);
    fields.flags_frag = IDEMIP_IP4_FLAG_DF;
    fields.ttl = ttl;
    fields.proto = proto;
    fields.src = src;
    fields.dst = dst;
    idemip_ip4_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    idemip_eth_build(frame, mac, ni->hwaddr, IDEMIP_ETHERTYPE_IPV4);
    const size_t frame_len = IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, IDEMIP_IPV4_HDR_LEN + upper_len);
    if (!resolved)
    {
        // The frame waits for the reply, as etharp_query of lwIP keeps one, and the send is OK. The REQUEST goes out
        // after the park, in a buffer of its own, since the park moves the frame out of the held buffer.
        const embed_bool parked = net_arp_park(n, hop, frame_len);
        if (ask)
        {
            net_arp_request(n, hop);
        }
        return parked;
    }
    return net_tx_post(n, frame_len);
}

// ---------------------------------------------------------------------------
// The replies that Dispatch builds: ARP and ICMP
// ---------------------------------------------------------------------------

static embed_bool net6_post(struct IdemipNetStorage *n, const uint8_t *src, const uint8_t *dst, uint8_t nh,
                            uint8_t hop_limit, uint8_t tclass, size_t payload_len, const uint8_t *mac);

// Sends the ARP or ICMP reply that the last Dispatch.input built at the start of the held buffer. An ICMP reply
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
        // RFC 4443 sec 4.2: the reply is a message at the start of the held buffer. It moves behind the room of the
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
    fields.flags_frag = IDEMIP_IP4_FLAG_DF;
    fields.ttl = IDEMIP_IP_DEFAULT_TTL;
    fields.proto = IDEMIP_IP4_PROTO_ICMP;
    fields.src = ic->src;
    fields.dst = ic->dst;
    idemip_ip4_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    // The reply goes to the link source of the request, which is the next hop back to the requester.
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

// The MSS that the segments of the loaded TCB carry: what the peer announced, or the RFC 9293 default.
static uint16_t net_mss(const struct IdemipNetStorage *n)
{
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    const uint16_t mss = tp->ctl.mss;
    // RFC 9293 sec 3.7.1: the effective MSS takes the path MTU, which on this link is the Ethernet payload.
    const uint16_t own = tp->info.ip_version == 6u ? NET_MSS6 : NET_MSS;
    return mss != 0u && mss < own ? mss : (mss == 0u ? (uint16_t)NET_MSS_DEFAULT : own);
}

static embed_bool net6_send(struct IdemipNetStorage *n, const uint8_t *src, const uint8_t *dst, uint8_t nh,
                            uint8_t tclass, size_t payload_len);

// Builds one segment of the loaded TCB into the held transmit buffer, and sends it. False where it did not go.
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
        b->mss = v6 ? NET_MSS6 : NET_MSS;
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
    return net_ip4_send(n, net_ip4_word(tp->info.local_ip), net_ip4_word(tp->info.remote_ip), IDEMIP_IP4_PROTO_TCP,
                        tos, ttl, to->res.built);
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
    // Explicit cast keeps the eight control bits of the reply
    b->flags = (uint8_t)di->reply.flags;
    b->ip_version = v6 ? 6u : 4u;
    if ((b->flags & IDEMIP_TCP_SYN) != 0u)
    {
        b->wnd = PROTOCORE_NET_RCV_WND;
        b->opts = IDEMIP_TCP_OUT_OPT_MSS;
        b->mss = v6 ? NET_MSS6 : NET_MSS;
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
        tp->pcb_args.index = tcb;
        TcpPcb.close(n->u.tcp_pcb);
        n->send[tcb] = (NetSend){0};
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
// listener where it holds no IPv4 one. The listeners of idemIP share one table, so no two blocks share a place. NULL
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
    while (seg != IDEMIP_TCP_PCB_NONE)
    {
        tp->seg_args.index = seg;
        TcpPcb.seg_load(n->u.tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            break;
        }
        const TcpPcbSegInfo info = tp->seg;
        const uint32_t end = info.seq + info.len + ((info.flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_FIN)) != 0u ? 1u : 0u);
        // A segment that SND.UNA does not cover stays. The difference is signed because the sequence space wraps.
        if ((int32_t)(una - end) < 0)
        {
            break;
        }
        tp->seg_args.index = seg;
        tp->seg_args.pcb = tcb;
        TcpPcb.seg_free(n->u.tcp_pcb);
        // Explicit cast narrows the length, which PROTOCORE_NET_SND_BYTES holds below 65536
        freed = (uint16_t)(freed + info.len);
        seg = info.next;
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
        p->snd_queuelen =
            (tp->info.unacked != IDEMIP_TCP_PCB_NONE || tp->info.unsent != IDEMIP_TCP_PCB_NONE) ? 1u : 0u;
    }
    return freed;
}

// Sends the oldest segment that the peer did not acknowledge on TCB @p tcb again. Karn's algorithm (RFC 6298 sec 3)
// takes no sample across a retransmission, so the sample that runs ends.
static void net_tcp_resend(struct IdemipNetStorage *n, const protocore_pcb *p, uint16_t tcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    n->send[tcb].rtt_timing = EMBED_FALSE;
    if (!net_tcb_load(n, tcb) || tp->info.unacked == IDEMIP_TCP_PCB_NONE)
    {
        return;
    }
    tp->seg_args.index = tp->info.unacked;
    TcpPcb.seg_load(n->u.tcp_pcb);
    if (tp->status == IDEMIP_OK)
    {
        const TcpPcbSegInfo info = tp->seg;
        (void)net_tcp_send(n, info.seq, tp->vars.rcv_nxt, (uint8_t)(info.flags | IDEMIP_TCP_ACK), info.data, info.len,
                           p->tos, p->ttl);
    }
}

// Sends what the unsent queue of TCB @p tcb holds, as far as the windows and the sender's algorithm let it go.
static void net_tcp_output(struct IdemipNetStorage *n, uint16_t tcb)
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
        const uint16_t seg = tp->info.unsent;
        tp->seg_args.index = seg;
        TcpPcb.seg_load(n->u.tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            return;
        }
        const TcpPcbSegInfo info = tp->seg;
        net_out_load(n);
        to->send_args.queued = (uint32_t)n->send[tcb].write_seq - tp->vars.snd_nxt;
        to->send_args.eff_snd_mss = net_mss(n);
        to->send_args.now_ms = n->now_ms;
        to->send_args.push = EMBED_TRUE;
        to->send_args.nodelay = n->send[tcb].nodelay;
        to->send_args.force = EMBED_FALSE;
        TcpOut.send(n->u.tcp_out);
        const embed_bool control_only = info.len == 0u;
        if (!control_only && (to->status != IDEMIP_OK || !to->res.send_now || to->res.usable < info.len))
        {
            return;
        }
        if (!net_tcp_send(n, info.seq, tp->vars.rcv_nxt, (uint8_t)(info.flags | IDEMIP_TCP_ACK), info.data, info.len,
                          p->tos, p->ttl))
        {
            return;
        }
        tp->seg_args.index = seg;
        tp->seg_args.pcb = tcb;
        TcpPcb.seg_sent(n->u.tcp_pcb);
        p->snd_queuelen = 1u;
        if (!net_tcb_load(n, tcb))
        {
            return;
        }
        const uint32_t end = info.seq + info.len + ((info.flags & IDEMIP_TCP_FIN) != 0u ? 1u : 0u);
        if ((int32_t)(end - tp->vars.snd_nxt) > 0)
        {
            tp->vars.snd_nxt = end;
        }
        // RFC 9293 sec 3.10.4 CLOSE: the FIN went out. ESTABLISHED enters FIN-WAIT-1, and CLOSE-WAIT enters LAST-ACK.
        // SND.NXT now covers the FIN. Thus an ACK of SND.NXT acknowledges it.
        if ((info.flags & IDEMIP_TCP_FIN) != 0u)
        {
            if (tp->state == IDEMIP_TCP_STATE_ESTABLISHED)
            {
                tp->state = IDEMIP_TCP_STATE_FIN_WAIT_1;
            }
            else if (tp->state == IDEMIP_TCP_STATE_CLOSE_WAIT)
            {
                tp->state = IDEMIP_TCP_STATE_LAST_ACK;
            }
        }
        tp->ctl.last_send_ms = n->now_ms;
        // RFC 6298 sec 2: one sample at a time, on a segment that goes out for the first time. The ACK that covers
        // its last octet ends the sample.
        if (!n->send[tcb].rtt_timing && info.len != 0u)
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
    }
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
    (void)p->on_recv(p->arg, p, &n->rx, PROTOCORE_NET_OK);
}

// RFC 9293 sec 3.10.7.4 SHLD-31: the held segments that RCV.NXT reached, in sequence order.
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
            const uint8_t *const frame =
                mmgr_pars_storage_net_rx_frames + ((size_t)IDEMIP_DISPATCH_DESC_INDEX(di->desc) * IDEMIP_DMA_BUF_STRIDE);
            net_tcp_deliver(n, p, frame + di->text_off, di->text_len);
        }
    }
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
    if (di->pcb_kind != IDEMIP_DISPATCH_PCB_TCP)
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
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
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
        const uint16_t freed = net_tcp_acked(n, tcb);
        if (net_tcb_load(n, tcb))
        {
            net_out_load(n);
            TcpOutIo *const to = IDEMIP_TCP_OUT_IO(n->u.tcp_out);
            to->timer_args.now_ms = n->now_ms;
            to->timer_args.acked = acked;
            to->timer_args.smss = net_mss(n);
            // RFC 5681 sec 3.2 step 6: an ACK of new data ends fast recovery. RFC 5681 sec 3.1: the window then
            // grows by the octets that the ACK covers.
            TcpOut.cc_recover(n->u.tcp_out);
            TcpOut.cc_ack(n->u.tcp_out);
            // RFC 6298 sec 2: the ACK that covers the timed segment ends the sample. The sample comes before the
            // timer restart, which clears the backoff that Karn's algorithm reads.
            NetSend *const s = &n->send[tcb];
            if (s->rtt_timing && (int32_t)(to->vars.snd_una - to->ctl.rtseq) >= 0)
            {
                to->timer_args.sample_ms = n->now_ms - s->rtt_start_ms;
                TcpOut.rtt(n->u.tcp_out);
                s->rtt_timing = EMBED_FALSE;
            }
            if (tp->info.unacked == IDEMIP_TCP_PCB_NONE)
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
        if (p->kind == NET_PCB_CONN && p->on_sent != NULL && freed != 0u)
        {
            (void)p->on_sent(p->arg, p, freed);
        }
    }
    // RFC 5681 sec 2: an ACK that carries no data and advances nothing while data is outstanding is a duplicate. The
    // third one retransmits the segment at SND.UNA (RFC 5681 sec 3.2 step 2).
    if ((act & IDEMIP_TCP_IN_ACT_DUPACK) != 0u && text_len == 0u && net_tcb_load(n, tcb) &&
        tp->info.unacked != IDEMIP_TCP_PCB_NONE)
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
        // The FIN of the peer. lwIP signals the end of the stream as a receive with no buffer, and the transport
        // reads it so.
        (void)p->on_recv(p->arg, p, NULL, PROTOCORE_NET_OK);
    }
    if ((act & IDEMIP_TCP_IN_ACT_DELETE) != 0u)
    {
        net_tcp_gone(n, p, PROTOCORE_NET_ERR_CLSD, EMBED_TRUE);
        return;
    }
    // RFC 9293 sec 3.10.7.4 second check: a passive OPEN in SYN-RECEIVED returns to LISTEN. The listener is the TCB in
    // LISTEN, and the TCB that Dispatch opened for the SYN goes back, as lwIP frees the block of a SYN-RECEIVED on a
    // RST. If not, the TCB holds the four-tuple and no later segment of the tuple reaches the listener.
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
// RFC 1122 sec 4.2.2.13 lets a TCB in TIME-WAIT give way to a new connection. Thus the one nearest its deadline goes,
// as the allocation of lwIP does. EMBED_TRUE where one went.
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

// The deadlines of each TCB: the RFC 6298 retransmission timer and the TIME-WAIT timeout of RFC 9293 sec 3.10.8.
static void net_tcp_timers(struct IdemipNetStorage *n)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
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
        if (tp->ctl.rtx_deadline == 0u || (int32_t)(n->now_ms - tp->ctl.rtx_deadline) < 0)
        {
            net_tcp_output(n, tcb);
            continue;
        }
        net_out_load(n);
        to->timer_args.now_ms = n->now_ms;
        TcpOut.rtx_expire(n->u.tcp_out);
        if (to->res.r2)
        {
            // RFC 9293 sec 3.8.3 clause (c): the threshold R2 closes the connection.
            net_tcp_gone(n, p, PROTOCORE_NET_ERR_ABRT, EMBED_TRUE);
            continue;
        }
        net_out_keep(n);
        net_tcb_store(n, tcb);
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
    const uint16_t len = idemip_udp_payload_len(dgram);
    n->rx = (protocore_pbuf){
        .next = NULL, .payload = (void *)(uintptr_t)(dgram + IDEMIP_UDP_HDR_LEN), .tot_len = len, .len = len};
    p->on_recv(p->arg, p, &n->rx, &src, idemip_udp_src_port(dgram));
}

static void net6_udp_unreachable(struct IdemipNetStorage *n, const uint8_t *ip6);

// RFC 1122 sec 4.1.3.1: a datagram to a port with no binding draws ICMP Port Unreachable, as udp_input of lwIP sends
// one. RFC 1122 sec 3.2.2 sends no error for a datagram to a broadcast or a multicast address, nor for a link-layer
// broadcast. It sends none for a fragment past the first, nor to a source that names no single host.
static void net_udp_unreachable(struct IdemipNetStorage *n, const uint8_t *frame)
{
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    if (di->drop == IDEMIP_DISPATCH_DROP_NO_PCB && di->ip_version == 6u && di->proto == IDEMIP_IP6_NH_UDP &&
        n->transmit != NULL && (frame[0] & 1u) == 0u)
    {
        net6_udp_unreachable(n, frame + di->ip_off);
        return;
    }
    if (di->drop != IDEMIP_DISPATCH_DROP_NO_PCB || di->ip_version != 4u || di->proto != IDEMIP_IP4_PROTO_UDP ||
        n->transmit == NULL || (frame[0] & 1u) != 0u)
    {
        return;
    }
    const NetifIo *const ni = net_netif(n);
    const uint8_t *const ip = frame + di->ip_off;
    const uint32_t src = idemip_ip4_src(ip);
    const uint32_t host_bits = ni != NULL ? ~ni->mask : 0u;
    if (ni == NULL || idemip_ip4_dst(ip) != ni->addr || src == 0u || (src >> 28) == 0xEu || (src >> 24) == 127u ||
        (host_bits != 0u && (src & host_bits) == host_bits) || idemip_ip4_frag_offset_bytes(ip) != 0u)
    {
        return;
    }
    const size_t len = icmp_build.err_len(ip);
    if (len > (size_t)(IDEMIP_DMA_FRAME_MAX - NET_IP4_OFF))
    {
        return;
    }
    uint8_t *const message = n->transmit + NET_IP4_OFF;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message + IDEMIP_ICMP_ERR_HDR_LEN, .src = ip,
               .bytes = len - IDEMIP_ICMP_ERR_HDR_LEN);
    icmp_build.dest_unreachable(message, IDEMIP_ICMP_DU_PORT, len);
    // Explicit cast narrows the length, which the test above holds at IDEMIP_DMA_FRAME_MAX
    (void)net_ip4_send(n, ni->addr, src, IDEMIP_IP4_PROTO_ICMP, 0u, IDEMIP_IP_DEFAULT_TTL, (uint16_t)len);
}

// Builds one UDP datagram of @p len octets into the held transmit buffer, and sends it. RFC 2131 sec 4.1: a client
// with no address yet sends from 0.0.0.0, which is what @p src holds then. False where it did not go.
static embed_bool net_udp_send(struct IdemipNetStorage *n, uint32_t src, uint16_t src_port, uint8_t tos,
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
    return net_ip4_send(n, src, dst, IDEMIP_IP4_PROTO_UDP, tos, IDEMIP_IP_DEFAULT_TTL, udp_len);
}

// ---------------------------------------------------------------------------
// DHCP: the lease of interface 0 (RFC 2131)
// ---------------------------------------------------------------------------

// The lease, when the unit reached BOUND: the address of interface 0. When the unit left BOUND, the address goes away.
// The stack task runs this, and so it writes Netif itself.
static void net_dhcp_apply(struct IdemipNetStorage *n)
{
    const Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    const embed_bool bound = io->state == IDEMIP_DHCP4_BOUND || io->state == IDEMIP_DHCP4_RENEWING ||
                             io->state == IDEMIP_DHCP4_REBINDING;
    const uint32_t address = (bound && n->dhcp_started) ? io->offered_ip : 0u;
    if (address == n->lease_address)
    {
        return;
    }
    NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = address;
    ni->addr4_args.mask = address != 0u ? io->subnet_mask : 0u;
    ni->addr4_args.gw = address != 0u ? io->router : 0u;
    Netif.set_addr4(n->u.netif);
    if (ni->status != IDEMIP_OK)
    {
        return;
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
    net_dhcp_apply(n);
    // RFC 2132 sec 3.8: option 6 lists the name servers "in order of preference". The first server of each DHCPACK
    // takes the place of the server that the resolver asks. The octets of the option are valid only in this call.
    if (io->msg_type == IDEMIP_DHCP4_ACK && n->lease_address != 0u && io->dns != NULL && io->dns_count != 0u)
    {
        protocore_net_ip4_set(&n->dns_server, io->dns[0], io->dns[1], io->dns[2], io->dns[3]);
    }
}

// RFC 2131 sec 4.4.1: the client begins in INIT, and the first DHCPDISCOVER waits one to ten seconds.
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
    n->dhcp_cfg = (IdemIpDhcp4Cfg){.chaddr = n->dhcp_chaddr, .lease_s = 0u, .netif = 0u, .htype = 1u,
                                   .hlen = IDEMIP_MAC_LEN, .broadcast = EMBED_TRUE};
    Dhcp4.clear(n->u.dhcp4[0]);
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(n->u.dhcp4[0]);
    io->bind_args.cfg = &n->dhcp_cfg;
    Dhcp4.bind(n->u.dhcp4[0]);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
    io->start_args.xid = protocore_platform_rand_u32();
    io->start_args.now_ms = n->now_ms;
    io->start_args.rand = protocore_platform_rand_u32();
    Dhcp4.start(n->u.dhcp4[0]);
    n->dhcp_started = io->status == IDEMIP_OK;
}

// One step of the client in each pass: the start when the link comes up, the deadlines of the unit, and the message
// that it owes. A link that goes down stops the client, and the address goes away with it.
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
    io->tick_args.now_ms = n->now_ms;
    io->tick_args.rand = protocore_platform_rand_u32();
    Dhcp4.tick(n->u.dhcp4[0]);
    net_dhcp_apply(n);
    io->build_args.out = n->dhcp_msg;
    io->build_args.cap = sizeof(n->dhcp_msg);
    Dhcp4.build(n->u.dhcp4[0]);
    if (io->status == IDEMIP_OK && io->len != 0u)
    {
        // Explicit cast narrows the length, which NET_DHCP_MSG_BYTES holds below 65536
        (void)net_udp_send(n, n->lease_address, IDEMIP_DHCP4_PORT_CLIENT, 0u, io->dst, io->dst_port, n->dhcp_msg,
                           (uint16_t)io->len);
    }
}

// ---------------------------------------------------------------------------
// IPv6: the addresses of interface 0, Neighbor Discovery, and the sends (RFC 8200, RFC 4861, RFC 4862)
// ---------------------------------------------------------------------------

/** @brief RFC 4861 sec 6.3.4: CurHopLimit, before a Router Advertisement gives one. */
#define NET_IP6_HOP_LIMIT 64u

/** @brief RFC 4861 sec 7.2.2 and sec 10: MAX_MULTICAST_SOLICIT, the solicitations for one unresolved hop. */
#define NET_ND_SOLICITS 3u

/** @brief The octets of a link-layer address option on Ethernet (RFC 4861 sec 4.6.1, RFC 2464 sec 6). */
#define NET_ND_LLAO_LEN 8u

/** @brief RFC 2710 sec 3: the Hop-by-Hop Options header with the Router Alert option of RFC 2711, padded to 8. */
#define NET_MLD_HBH_LEN 8u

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

// The address of slot @p slot of interface 0, and its RFC 4862 sec 2 state. False where the slot holds none.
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

// RFC 6724 sec 5 over the addresses of interface 0, by its first two rules: the source of the scope of @p dst, and a
// preferred address before a deprecated one. A link-local destination, or a multicast group of link scope or less,
// takes the link-local address. Each other destination takes a global address where one is preferred, and the
// link-local address where none is. A tentative address is never a source (RFC 4862 sec 5.4). False where no
// address may go.
static embed_bool net6_source(const struct IdemipNetStorage *n, const uint8_t *dst, uint8_t *out)
{
    const IdemIpIp6Type type = idemip_ip6_addr_type(dst);
    const embed_bool local = (embed_bool)(type == IDEMIP_IP6_TYPE_LINK_LOCAL ||
                                          (type == IDEMIP_IP6_TYPE_MULTICAST && (dst[1] & 0x0Fu) <= 2u));
    uint8_t link_local[IDEMIP_IP6_ADDR_LEN];
    uint8_t deprecated[IDEMIP_IP6_ADDR_LEN];
    embed_bool have_local = EMBED_FALSE;
    embed_bool have_deprecated = EMBED_FALSE;
    for (uint8_t slot = 0u; slot < (uint8_t)IDEMIP_IP6_ADDRESSES; slot++)
    {
        uint8_t addr[IDEMIP_IP6_ADDR_LEN];
        IdemIpNetifAddr6State state = IDEMIP_NETIF_ADDR6_INVALID;
        if (!net6_addr_at(n, slot, addr, &state))
        {
            continue;
        }
        const embed_bool is_local = (embed_bool)(idemip_ip6_addr_type(addr) == IDEMIP_IP6_TYPE_LINK_LOCAL);
        if (state == IDEMIP_NETIF_ADDR6_PREFERRED && is_local && !have_local)
        {
            net6_copy(link_local, addr);
            have_local = EMBED_TRUE;
        }
        else if (state == IDEMIP_NETIF_ADDR6_PREFERRED && !is_local && !local)
        {
            net6_copy(out, addr);
            return EMBED_TRUE;
        }
        else if (state == IDEMIP_NETIF_ADDR6_DEPRECATED && !is_local && !have_deprecated)
        {
            net6_copy(deprecated, addr);
            have_deprecated = EMBED_TRUE;
        }
    }
    if (!local && have_deprecated)
    {
        net6_copy(out, deprecated);
        return EMBED_TRUE;
    }
    if (have_local)
    {
        net6_copy(out, link_local);
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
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
// held transmit buffer, and sends the frame.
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

// RFC 4861 sec 7.2.2 and RFC 4862 sec 5.4.2: one Neighbor Solicitation for @p target. A solicitation of Duplicate
// Address Detection goes from the unspecified address, with no Source Link-Layer Address option. Each other one goes
// from an address of interface 0, with that option. @p mac is the cached link-layer address for a unicast probe,
// and NULL for the solicited-node group of the target.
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
    net6_cksum_put(msg + 2u, net6_cksum(msg, len, src, dst, IDEMIP_IP6_NH_ICMPV6));
    (void)net6_post(n, src, dst, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, 0u, len, dst_mac);
}

// RFC 4861 sec 7.2.4: the Neighbor Advertisement that answers a solicitation for @p target, an address of interface 0,
// to @p dst at @p mac. It carries the Target Link-Layer Address option and the Override flag. It carries the
// Solicited flag where it answers a unicast source (sec 7.2.4).
static void net6_na_send(struct IdemipNetStorage *n, const uint8_t *target, const uint8_t *dst, const uint8_t *mac,
                         embed_bool solicited)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || !net_tx_hold(n))
    {
        return;
    }
    uint8_t *const msg = n->transmit + NET_IP6_OFF;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .bytes = IDEMIP_ICMP6_NA_HDR_LEN, .val = 0u);
    idemip_icmp6_hdr_write(msg, (uint8_t)IDEMIP_ICMP6_NEIGHBOR_ADVERT, 0u);
    msg[4] = (uint8_t)(IDEMIP_ICMP6_NA_FLAG_O | (solicited ? IDEMIP_ICMP6_NA_FLAG_S : 0u));
    net6_copy(msg + 8u, target);
    net6_llao_put(ni, msg + IDEMIP_ICMP6_NA_HDR_LEN, IDEMIP_ICMP6_ND_OPT_TLLA);
    const size_t len = IDEMIP_ICMP6_NA_HDR_LEN + NET_ND_LLAO_LEN;
    net6_cksum_put(msg + 2u, net6_cksum(msg, len, target, dst, IDEMIP_IP6_NH_ICMPV6));
    (void)net6_post(n, target, dst, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, 0u, len, mac);
}

// RFC 4861 sec 6.3.7: one Router Solicitation to the all-routers group, with the Source Link-Layer Address option.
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
    if (net6_post(n, src, s_net6_all_routers, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_ND_HOP_LIMIT, 0u, len, mac))
    {
        n->rs_sent++;
        n->rs_at = n->now_ms;
    }
}

// RFC 2710 sec 3 and sec 4: one Multicast Listener Report for @p group, to the group, with a Hop Limit of 1 and the
// Router Alert option. RFC 3590 sec 4: before a link-local address is preferred, the source is the unspecified
// address.
static void net6_mld_report(struct IdemipNetStorage *n, const uint8_t *group)
{
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    if (!net6_source(n, group, src))
    {
        net6_copy(src, s_net6_unspecified);
    }
    if (!net_tx_hold(n))
    {
        return;
    }
    uint8_t *const hbh = n->transmit + NET_IP6_OFF;
    // Next Header ICMPv6, length 0, the Router Alert option of RFC 2711 sec 2 with the value 0 (MLD), and a PadN.
    static const uint8_t options[NET_MLD_HBH_LEN] = {IDEMIP_IP6_NH_ICMPV6, 0u, 0x05u, 0x02u, 0u, 0u, 0x01u, 0u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hbh, .src = options, .bytes = NET_MLD_HBH_LEN);
    uint8_t *const msg = hbh + NET_MLD_HBH_LEN;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .bytes = IDEMIP_ICMP6_MLD_MSG_LEN, .val = 0u);
    idemip_icmp6_hdr_write(msg, (uint8_t)IDEMIP_ICMP6_MLD_REPORT, 0u);
    net6_copy(msg + 8u, group);
    net6_cksum_put(msg + 2u, net6_cksum(msg, IDEMIP_ICMP6_MLD_MSG_LEN, src, group, IDEMIP_IP6_NH_ICMPV6));
    uint8_t mac[IDEMIP_MAC_LEN];
    net6_group_mac(n, group, mac);
    (void)net6_post(n, src, group, IDEMIP_IP6_NH_HOPOPT, 1u, 0u, NET_MLD_HBH_LEN + IDEMIP_ICMP6_MLD_MSG_LEN, mac);
}

// RFC 4862 sec 5.4.2: joins the group @p group, and sends the report that the MLD unit owes for it.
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
}

// The work that one event of the DAD unit asks for: the solicitation it owes, the join of the solicited-node group,
// and the state of the address once the procedure ends (RFC 4862 sec 5.4).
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
        net6_addr_put(n, target, IDEMIP_NETIF_ADDR6_PREFERRED);
        // RFC 4861 sec 6.3.7: a host sends its first Router Solicitation once it has an address to send it from.
        if (idemip_ip6_addr_type(target) == IDEMIP_IP6_TYPE_LINK_LOCAL && n->rs_sent == 0u)
        {
            net6_rs_send(n);
        }
    }
    else if (IDEMIP_DAD_IO(n->u.dad[0])->duplicate)
    {
        net6_addr_put(n, target, IDEMIP_NETIF_ADDR6_DUPLICATE);
    }
}

// RFC 4862 sec 5.4: gives interface 0 the tentative address @p addr, and starts Duplicate Address Detection on it.
// @p delay asks for the random delay of sec 5.4.2 before the first solicitation, which the first address of a link
// takes.
static void net6_addr_begin(struct IdemipNetStorage *n, const uint8_t *addr, embed_bool delay)
{
    uint8_t own[IDEMIP_IP6_ADDR_LEN];
    net6_copy(own, addr);
    net6_addr_put(n, own, IDEMIP_NETIF_ADDR6_TENTATIVE);
    DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    dd->start_args = (DadStartArgs){.addr = own,
                                    .retrans_ms = IDEMIP_ND6_RETRANS_TIMER_MS,
                                    .rand = protocore_platform_rand_u32(),
                                    .now_ms = n->now_ms,
                                    .delay = delay,
                                    .hw_derived = EMBED_TRUE,
                                    .anycast = EMBED_FALSE};
    Dad.start(n->u.dad[0]);
    if (dd->status == IDEMIP_OK)
    {
        net6_dad_event(n);
    }
}

// RFC 4862 sec 5.3: the link-local address of interface 0, formed from its interface identifier when the link comes
// up. RFC 4291 sec 2.8: the host joins the all-nodes group, which Dispatch receives with no table entry.
static void net6_link_up(struct IdemipNetStorage *n)
{
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL)
    {
        return;
    }
    Ethip6Io *const ei = IDEMIP_ETHIP6_IO(n->u.ethip6);
    ei->mac_args.mac = ni->hwaddr;
    Ethip6.eui64(n->u.ethip6);
    if (ei->status != IDEMIP_OK)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->iid, .src = ei->iid, .bytes = IDEMIP_ETHIP6_IID_LEN);
    SlaacIo *const si = IDEMIP_SLAAC_IO(n->u.slaac[0]);
    si->link_local_args = (SlaacLinkLocalArgs){.iid = n->iid, .iid_bits = (uint8_t)(IDEMIP_ETHIP6_IID_LEN * 8u)};
    Slaac.link_local(n->u.slaac[0]);
    if (si->status != IDEMIP_OK)
    {
        return;
    }
    n->v6_up = EMBED_TRUE;
    n->rs_sent = 0u;
    n->rs_at = n->now_ms;
    uint8_t addr[IDEMIP_IP6_ADDR_LEN];
    net6_copy(addr, si->addr);
    net6_addr_begin(n, addr, EMBED_TRUE);
}

// Parks the frame of @p len octets in the held buffer until Neighbor Discovery resolves @p hop (RFC 4861 sec 7.2.2).
// The latest frame to one hop takes the place of an older one. False where each record holds a frame for another hop.
static embed_bool net6_park(struct IdemipNetStorage *n, const uint8_t *hop, size_t len)
{
    NetHopWait *slot = NULL;
    for (uint16_t i = 0u; i < NET_HOP_WAITS && slot == NULL; i++)
    {
        if (n->hop_wait[i].waiting && n->hop_wait[i].v6 && net6_same(n->hop_wait[i].hop6, hop))
        {
            slot = &n->hop_wait[i];
        }
    }
    for (uint16_t i = 0u; i < NET_HOP_WAITS && slot == NULL; i++)
    {
        if (!n->hop_wait[i].waiting)
        {
            slot = &n->hop_wait[i];
            slot->tries = 0u;
        }
    }
    if (slot == NULL || len > IDEMIP_DMA_FRAME_MAX)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = slot->octets, .src = n->transmit, .bytes = len);
    slot->waiting = EMBED_TRUE;
    slot->v6 = EMBED_TRUE;
    // Explicit cast narrows the length, which the test above holds at IDEMIP_DMA_FRAME_MAX
    slot->len = (uint16_t)len;
    net6_copy(slot->hop6, hop);
    return EMBED_TRUE;
}

// The cached link-layer address of the neighbor @p hop, into @p mac. RFC 4861 sec 7.3.3: a packet to a STALE
// neighbor moves it to DELAY. False where the cache has no address for it.
static embed_bool net6_neighbor_mac(struct IdemipNetStorage *n, const uint8_t *hop, uint8_t *mac)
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
    if (nd->state == IDEMIP_ND6_STALE)
    {
        nd->neighbor_args.index = nd->neighbor;
        Nd6.neighbor_used(n->u.nd6[0]);
    }
    return EMBED_TRUE;
}

// RFC 4861 sec 5.2: the next hop toward @p dst, into @p hop. A link-local destination and one that a prefix of the
// Prefix List covers are on the link. Each other one goes to a default router. False where none is known.
static embed_bool net6_next_hop(struct IdemipNetStorage *n, const uint8_t *dst, uint8_t *hop)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
    nd->tick_args.now_ms = n->now_ms;
    if (idemip_ip6_addr_type(dst) == IDEMIP_IP6_TYPE_LINK_LOCAL)
    {
        net6_copy(hop, dst);
        return EMBED_TRUE;
    }
    nd->neighbor_args.addr = dst;
    Nd6.prefix_on_link(n->u.nd6[0]);
    if (nd->status == IDEMIP_OK && nd->on_link)
    {
        net6_copy(hop, dst);
        return EMBED_TRUE;
    }
    Nd6.router_select(n->u.nd6[0]);
    if (nd->status != IDEMIP_OK || nd->next_hop == NULL)
    {
        return EMBED_FALSE;
    }
    net6_copy(hop, nd->next_hop);
    return EMBED_TRUE;
}

// Puts the IPv6 header and the Ethernet header in front of the @p payload_len octets at NET_IP6_OFF of the held
// transmit buffer, and sends the frame toward @p dst. An unresolved hop parks the frame and gets a solicitation, as
// nd6_queue_packet of lwIP does. False where no route names a hop, or the frame cannot wait.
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
    if (!net6_next_hop(n, dst, hop))
    {
        return EMBED_FALSE;
    }
    if (net6_neighbor_mac(n, hop, mac))
    {
        return net6_post(n, src, dst, nh, hop_limit, tclass, payload_len, mac);
    }
    // The frame waits with an Ethernet destination that the resolution writes. The solicitation goes out after the
    // park, in a buffer of its own, since the park moves the frame out of the held buffer.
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
    // RFC 4861 sec 7.2.2: the entry is created INCOMPLETE, and a solicitation goes to the solicited-node group.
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
        if (net6_neighbor_mac(n, slot->hop6, mac))
        {
            if (net_tx_hold(n))
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->transmit, .src = slot->octets, .bytes = slot->len);
                // The destination address is the first field of the Ethernet header (RFC 894).
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n->transmit, .src = mac, .bytes = IDEMIP_MAC_LEN);
                if (net_tx_post(n, slot->len))
                {
                    slot->waiting = EMBED_FALSE;
                }
            }
        }
        else if ((n->now_ms - slot->asked) >= IDEMIP_ND6_RETRANS_TIMER_MS)
        {
            if (slot->tries >= NET_ND_SOLICITS)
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
                continue;
            }
            slot->tries++;
            slot->asked = n->now_ms;
            net6_ns_send(n, slot->hop6, EMBED_FALSE, NULL);
        }
    }
}

// The option of @p type in the @p len octets of options at @p opts, or NULL. Dispatch checked that each option has a
// length above zero (RFC 4861 sec 4.6), so the walk steps by each length.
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
    DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    dd->ns_in_args = (DadNsInArgs){.target = target, .unspecified = from_dad};
    Dad.ns_in(n->u.dad[0]);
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
    const uint8_t *const sllao =
        net6_opt(msg + IDEMIP_ICMP6_NS_HDR_LEN, len - IDEMIP_ICMP6_NS_HDR_LEN, IDEMIP_ICMP6_ND_OPT_SLLA);
    uint8_t own[IDEMIP_IP6_ADDR_LEN];
    net6_copy(own, target);
    uint8_t mac[IDEMIP_MAC_LEN];
    if (from_dad)
    {
        // RFC 4861 sec 7.2.4: a solicitation from the unspecified address is answered to the all-nodes group.
        net6_group_mac(n, s_net6_all_nodes, mac);
        net6_na_send(n, own, s_net6_all_nodes, mac, EMBED_FALSE);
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
    net6_na_send(n, own, to, mac, EMBED_TRUE);
}

// RFC 4861 sec 7.2.5 and RFC 4862 sec 5.4.4: one Neighbor Advertisement.
static void net6_na_in(struct IdemipNetStorage *n, const uint8_t *msg, size_t len)
{
    const uint8_t *const target = idemip_icmp6_nd_target(msg);
    DadIo *const dd = IDEMIP_DAD_IO(n->u.dad[0]);
    dd->na_in_args.target = target;
    Dad.na_in(n->u.dad[0]);
    if (dd->status == IDEMIP_OK && dd->duplicate)
    {
        net6_dad_event(n);
        return;
    }
    const uint8_t flags = idemip_icmp6_na_flags(msg);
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
    nd->neighbor_args = (Nd6NeighborArgs){
        .addr = target,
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
    nd->params_args = (Nd6ParamsArgs){.reachable_time_ms = idemip_icmp6_ra_reachable(msg),
                                      .retrans_timer_ms = idemip_icmp6_ra_retrans(msg),
                                      .link_mtu = mtu != NULL ? net6_rd32(mtu + IDEMIP_ICMP6_ND_OPT_OFF_MTU) : 0u,
                                      .rand = protocore_platform_rand_u32(),
                                      .cur_hop_limit = idemip_icmp6_ra_cur_hop(msg),
                                      .managed = (embed_bool)((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_M) != 0u),
                                      .other = (embed_bool)((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_O) != 0u)};
    Nd6.params_set(n->u.nd6[0]);
    if (idemip_icmp6_ra_cur_hop(msg) != 0u)
    {
        n->hop_limit6 = idemip_icmp6_ra_cur_hop(msg);
    }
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
    nd->router_args = (Nd6RouterArgs){.addr = src, .lladdr = lladdr, .lifetime_s = idemip_icmp6_ra_lifetime(msg)};
    Nd6.router_set(n->u.nd6[0]);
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
        if ((flags & IDEMIP_ICMP6_ND_PREFIX_FLAG_L) != 0u)
        {
            nd->prefix_args = (Nd6PrefixArgs){.prefix = prefix,
                                              .lifetime_s = valid,
                                              .prefix_len = plen,
                                              .on_link = EMBED_TRUE,
                                              .autonomous = (embed_bool)((flags & IDEMIP_ICMP6_ND_PREFIX_FLAG_A) != 0u)};
            Nd6.prefix_set(n->u.nd6[0]);
        }
        if ((flags & IDEMIP_ICMP6_ND_PREFIX_FLAG_A) == 0u)
        {
            continue;
        }
        SlaacIo *const si = IDEMIP_SLAAC_IO(n->u.slaac[0]);
        si->prefix_args = (SlaacPrefixArgs){.prefix = prefix,
                                            .iid = n->iid,
                                            .valid_s = valid,
                                            .preferred_s = preferred,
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
            net6_addr_begin(n, addr, EMBED_FALSE);
        }
    }
}

// RFC 2710 sec 4: one Multicast Listener Query. The MLD unit sets the delay of each report, and the pass sends each
// one when the unit says it is due.
static void net6_query_in(struct IdemipNetStorage *n, const uint8_t *msg)
{
    const uint8_t *const group = idemip_icmp6_mld_group(msg);
    Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
    mi->query_args = (Mld6QueryArgs){.group = group,
                                     .max_resp_ms = idemip_icmp6_mld_max_resp(msg),
                                     .rand = protocore_platform_rand_u32(),
                                     .now_ms = n->now_ms,
                                     .netif = 0u,
                                     .general = net6_same(group, s_net6_unspecified)};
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
        net6_na_in(n, msg, len);
        break;
    case IDEMIP_ICMP6_ROUTER_ADVERT:
        net6_ra_in(n, ip6, msg, len);
        break;
    case IDEMIP_ICMP6_MLD_QUERY:
        net6_query_in(n, msg);
        break;
    default:
        // RFC 4861 sec 6.2.6: a host silently discards a Router Solicitation. A Redirect (sec 8) and a report of
        // another listener (RFC 2710 sec 4) change nothing that this end keeps.
        break;
    }
}

// The work of interface 0 that each pass owes IPv6: the link-local address when the link comes up, the events of
// Duplicate Address Detection, the lifetimes of the SLAAC addresses, the Router Solicitations, and the parked frames.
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
    for (uint8_t guard = 0u; guard < (uint8_t)IDEMIP_IP6_ADDRESSES; guard++)
    {
        dd->tick_args.now_ms = n->now_ms;
        Dad.tick(n->u.dad[0]);
        if (dd->status != IDEMIP_OK)
        {
            break;
        }
        net6_dad_event(n);
    }
    // RFC 4862 sec 5.5.4: an address past its preferred lifetime is deprecated, and one past its valid lifetime goes.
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
            NetifIo *const ni = IDEMIP_NETIF_IO(n->u.netif);
            ni->addr6_args.addr = si->addr;
            ni->addr6_args.index = 0u;
            Netif.remove_addr6(n->u.netif);
        }
        else if (si->deprecated)
        {
            uint8_t addr[IDEMIP_IP6_ADDR_LEN];
            net6_copy(addr, si->addr);
            net6_addr_put(n, addr, IDEMIP_NETIF_ADDR6_DEPRECATED);
        }
    }
    // RFC 4861 sec 6.3.7: up to MAX_RTR_SOLICITATIONS solicitations, RTR_SOLICITATION_INTERVAL apart, until a
    // router answers.
    if (n->rs_sent != 0u && n->rs_sent < IDEMIP_ND6_MAX_RTR_SOLICITATIONS &&
        (n->now_ms - n->rs_at) >= IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS)
    {
        Nd6Io *const nd = IDEMIP_ND6_IO(n->u.nd6[0]);
        nd->tick_args.now_ms = n->now_ms;
        Nd6.router_select(n->u.nd6[0]);
        if (nd->status != IDEMIP_OK)
        {
            net6_rs_send(n);
        }
    }
    net6_flush(n);
}

// RFC 768 over IPv6 (RFC 8200 sec 8.1): one datagram of @p len octets to @p dst, from the source that RFC 6724
// chooses. RFC 8200 sec 8.1: a computed checksum of zero goes out as all ones. False where it did not go.
static embed_bool net6_udp_send(struct IdemipNetStorage *n, uint16_t src_port, uint8_t tclass, const uint8_t *dst,
                                uint16_t dst_port, const void *data, uint16_t len)
{
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    if ((size_t)len > (size_t)(IDEMIP_ETH_MAX_PAYLOAD - IDEMIP_IPV6_HDR_LEN - IDEMIP_UDP_HDR_LEN) ||
        !net6_source(n, dst, src) || !net_tx_hold(n))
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
    return net6_send(n, src, dst, IDEMIP_IP6_NH_UDP, tclass, udp_len);
}

// RFC 4443 sec 3.1: a datagram to a port with no binding draws Destination Unreachable, code 4, as udp_input of lwIP
// sends one through icmp6_dest_unreach. RFC 4443 sec 2.4 (e) sends no error for a packet to a multicast address, nor
// for one from an address that names no single node. The caller has already left out a link-layer multicast. The
// error quotes as much of the datagram as fits the minimum MTU of IPv6 (sec 2.4 (c)).
static void net6_udp_unreachable(struct IdemipNetStorage *n, const uint8_t *ip6)
{
    const uint8_t *const src = idemip_ip6_src(ip6);
    const uint8_t *const dst = idemip_ip6_dst(ip6);
    const IdemIpIp6Type src_type = idemip_ip6_addr_type(src);
    if (idemip_ip6_addr_type(dst) == IDEMIP_IP6_TYPE_MULTICAST || src_type == IDEMIP_IP6_TYPE_MULTICAST ||
        src_type == IDEMIP_IP6_TYPE_UNSPECIFIED || !net6_ours(n, dst))
    {
        return;
    }
    const size_t invoking = IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(ip6);
    uint8_t *const msg = n->transmit + NET_IP6_OFF;
    if ((size_t)IDEMIP_ICMP6_ERR_HDR_LEN + idemip_icmp6_err_quote_len(invoking) >
        (size_t)(IDEMIP_DMA_FRAME_MAX - NET_IP6_OFF))
    {
        return;
    }
    // The invoking packet lies in the receive buffer, and the message goes into the transmit buffer.
    const size_t len = idemip_icmp6_dest_unreach_build(msg, IDEMIP_ICMP6_DU_PORT_UNREACH, ip6, invoking);
    uint8_t own[IDEMIP_IP6_ADDR_LEN];
    uint8_t to[IDEMIP_IP6_ADDR_LEN];
    net6_copy(own, dst);
    net6_copy(to, src);
    net6_cksum_put(msg + 2u, net6_cksum(msg, len, own, to, IDEMIP_IP6_NH_ICMPV6));
    (void)net6_send(n, own, to, IDEMIP_IP6_NH_ICMPV6, 0u, len);
}

// ---------------------------------------------------------------------------
// The pass
// ---------------------------------------------------------------------------

// Drains the receive ring of interface 0. Each frame goes through Dispatch, and this file acts on what it decided
// before the descriptor goes back. A unit that pinned the frame keeps it past the post.
static void net_drain(struct IdemipNetStorage *n)
{
    DmaIo *const mi = IDEMIP_DMA_IO(n->u.dma[0]);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(n->u.dispatch);
    for (uint16_t guard = 0u; guard < IDEMIP_RX_DESCRIPTORS; guard++)
    {
        Dma.rx_take(n->u.dma[0]);
        if (mi->status != IDEMIP_OK)
        {
            return;
        }
        // The take of a transmit buffer below writes the same operand block. Thus the loop reads the request first.
        const uint8_t descriptor = mi->index;
        const uint8_t *const request = mi->buf;
        const size_t request_len = mi->len;
        // Without a transmit buffer, Dispatch has nowhere to build a reply and reports the frame BUSY.
        const embed_bool held = net_tx_hold(n);
        di->input_args.frame = request;
        di->input_args.len = request_len;
        di->input_args.out = held ? n->transmit : NULL;
        di->input_args.out_cap = held ? (size_t)(IDEMIP_DMA_FRAME_MAX - NET_IP4_OFF) : 0u;
        di->input_args.now_ms = n->now_ms;
        di->input_args.rand = protocore_platform_rand_u32();
        di->input_args.desc = descriptor;
        di->input_args.netif = 0u;
        Dispatch.input(n->u.dispatch);
        net_answer(n, request);
        net6_nd_act(n, request);
        net_tcp_act(n, request);
        net_udp_act(n, request);
        net_udp_unreachable(n, request);
        mi->desc_args.index = descriptor;
        Dma.rx_post(n->u.dma[0]);
    }
}

// Runs each call of the call ring in ticket order, and stops at the first ticket whose slot holds no push yet. The
// stack task reads the stamp of the slot back to learn the epoch that the grantor gave it.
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
        const embed_bool popped = EMBED_CALL(
            embed_ticket_ring_table.pass_pop, EmbedTicketRingPassPopCfg, .set = &s_net_call_turnstiles,
            .address = (embed_atomic_uptr_value)(uintptr_t)&n->call_read, .ring = &s_net_call_ring, .stamp = stamp,
            .job = &job, .found_stamp = &found_stamp);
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
        // RFC 2710 sec 4: the delay of a report ran out.
        const Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
        if (ti->unit == IDEMIP_TICK_UNIT_MLD6 && mi->send_report && mi->group != NULL)
        {
            uint8_t group[IDEMIP_IP6_ADDR_LEN];
            net6_copy(group, mi->group);
            net6_mld_report(n, group);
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
        Tick.flush(n->u.tick);
    }
    net_arp_flush(n);
    net6_pass(n);
    net_tcp_timers(n);
    net_dhcp_pass(n);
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
    n->static_addr = EMBED_FALSE;
    n->lease_address = 0u;
    n->dns_server = (protocore_net_ip){PROTOCORE_IP_NONE, {0}};
    n->v6_up = EMBED_FALSE;
    n->rs_sent = 0u;
    n->hop_limit6 = 0u;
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
    mmgr_zero_buf(secret, sizeof(secret));
    return isn->status == IDEMIP_OK && net_bind_shared(&n->u) && net_bind_link(&n->u, n->driver);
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
    struct IdemipNetStorage *const n = (struct IdemipNetStorage *)protocore_plain_persist_from(
        &net_ctx_site.net_ctx_cells, sizeof(struct IdemipNetStorage));
    NetSend *const send = (NetSend *)protocore_plain_persist_from(&net_send_site.net_send_cells,
                                                                  sizeof(NetSend) * IDEMIP_TCP_PCBS);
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
                                      PROTOCORE_NET_TASK_PRIO, &n->task, PROTOCORE_NET_TASK_CORE) ==
        PROTOCORE_PLATFORM_OK)
    {
        n->task_runs = EMBED_TRUE;
    }
#else
    (void)net_task;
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

// The grant of the slot of @p stamp for the call at @p address, in a pass of the turnstiles.
static embed_bool net_call_grant(embed_atomic_uptr_value address, embed_word stamp)
{
    embed_word found_stamp = 0u;
    return EMBED_CALL(embed_ticket_ring_table.pass_grant, EmbedTicketRingPassGrantCfg, .set = &s_net_call_turnstiles,
                      .address = address, .ring = &s_net_call_ring, .stamp = stamp, .found_stamp = &found_stamp);
}

// Posts call @p c on the call ring. The call of the ticket 2^shift back can still hold the slot. The grant then
// refuses, and the caller waits one tick and grants again. The stack task runs the calls in ticket order, so the
// release of that slot comes. False where the push refuses, which only a damaged slot word causes.
static embed_bool net_call_post(protocore_net_call *c)
{
    const embed_word ticket = EMBED_CALL(embed_atomic_word_table.fetch_add, EmbedAtomicWordFetchAddCfg,
                                         .word = &s_net_call_next, .value = 1u);
    // The epoch is the high bits of the host clock, as embed_ticket_ring.h tells the grantor. The stack task reads it
    // back from the slot, so a roll of the clock changes no result.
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
    uint32_t address, mask, gateway;
} NetAddr4Call;

static protocore_net_err net_set_addr4_do(protocore_net_call *c)
{
    const NetAddr4Call *const k = (const NetAddr4Call *)c;
    NetifIo *const ni = IDEMIP_NETIF_IO(s_net->u.netif);
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = k->address;
    ni->addr4_args.mask = k->mask;
    ni->addr4_args.gw = k->gateway;
    Netif.set_addr4(s_net->u.netif);
    if (ni->status != IDEMIP_OK)
    {
        return PROTOCORE_NET_ERR_VAL;
    }
    // An address that the caller sets is static, and no lease takes its place. The next pass stops DHCPv4. The address
    // is not the lease, so the stop leaves it.
    s_net->static_addr = (embed_bool)(k->address != 0u);
    s_net->lease_address = 0u;
    return PROTOCORE_NET_OK;
}

embed_bool protocore_net_set_addr4(uint32_t address, uint32_t mask, uint32_t gateway)
{
    if (s_net == NULL || !s_net->started)
    {
        return EMBED_FALSE;
    }
    NetAddr4Call k = {.address = address, .mask = mask, .gateway = gateway};
    return protocore_net_call_marshal(net_set_addr4_do, &k.base) == PROTOCORE_NET_OK;
}

typedef struct
{
    protocore_net_call base;
    uint32_t address, mask, gateway;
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
    k->mask = ni->mask;
    k->gateway = ni->gw;
    return PROTOCORE_NET_OK;
}

embed_bool protocore_net_get_addr4(uint32_t *address, uint32_t *mask, uint32_t *gateway)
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
    if (mask != NULL)
    {
        *mask = k.mask;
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

// The stack, started on the first call that needs it. The stack of lwIP is up before any link, and a caller opens a
// listener before the link starts. Thus the first control block starts the stack, and the start of the link finds
// it running. NULL where the stack cannot start.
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
    // The new call of lwIP takes a whole control block. Thus a new block holds a TCB of its own, and sits at the place
    // of that TCB. The listen gives the TCB back, and the connect works on the block in place.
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
    return (embed_bool)(len == 0u || EMBED_CALL(memor.cmp, MemoriaCfg, .src = a->bytes, .other = zero, .bytes = len) == 0);
}

// EMBED_TRUE where the two local addresses can name one socket, as tcp_bind of lwIP judges it: either one is the
// address of any interface, or the two are of one version and equal.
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
    return (embed_bool)(EMBED_CALL(memor.cmp, MemoriaCfg, .src = left->bytes, .other = right->bytes, .bytes = len) == 0);
}

// The bind refuses a port that another block holds on an address that overlaps, as the bind of lwIP does. Each block
// counts: a listener, a block that names a TCB, and a block that is bound and waits for its listen. Where both blocks
// set PROTOCORE_NET_OPT_REUSEADDR, the bind goes on, and the listen of idemIP then refuses a second listener.
protocore_net_err protocore_net_bind(protocore_pcb *p, const protocore_net_ip *a, uint16_t port)
{
    struct IdemipNetStorage *const n = s_net;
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
    // An address of one version listens on that version alone, as tcp_bind of lwIP sets the type of the block from the
    // address. The address of any listens on both, as a listener of lwIP of the type IPADDR_TYPE_ANY does. idemIP
    // takes one listener for each version.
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
        const embed_bool own = (embed_bool)(version == 4u ? protocore_net_ip_is_v4(&p->local_ip)
                                                         : protocore_net_ip_is_v6(&p->local_ip));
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
    // A listener of each version that was asked for. Where the table holds a listener of only one of them, the block
    // listens on that one, as a listener of lwIP on one version would.
    if (listener4 == IDEMIP_TCP_PCB_NONE && listener6 == IDEMIP_TCP_PCB_NONE)
    {
        // The block that the caller passed stays as it was, with its TCB, as a refused listen of lwIP leaves it.
        return NULL;
    }
    // The listener takes the block at the place of its IPv4 listener, or of its IPv6 one, after the TCBs, and the TCB
    // of the new block goes back. lwIP gives back a block in place of the one that the caller passed, and the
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
// same index. A TCB takes its version at its open, and the block of the caller sits at the place of its TCB, so the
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

// Opens the free TCB @p tcb for the IP version @p version. TcpPcb.open gives the lowest free TCB, so each free TCB
// below @p tcb is held while the opens reach it, and each one goes back after. False where no open reached it.
static embed_bool net_tcb_open_at(struct IdemipNetStorage *n, uint16_t tcb, uint8_t version)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    uint16_t held[IDEMIP_TCP_PCBS];
    uint16_t count = 0u;
    embed_bool reached = EMBED_FALSE;
    for (uint16_t guard = 0u; guard < (uint16_t)IDEMIP_TCP_PCBS && !reached; guard++)
    {
        tp->open_args.ip_version = version;
        TcpPcb.open(n->u.tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            break;
        }
        if (tp->index == tcb)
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
    const embed_bool v6 = (embed_bool)protocore_net_ip_is_v6(a);
    uint8_t local[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
    if (v6)
    {
        // RFC 6724 sec 5: the source of the scope of the destination. tcp_connect of lwIP reports ERR_RTE where none is.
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
    }
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    // The new call took the TCB of the block. A refused connect leaves the block and its TCB, as lwIP does, and the
    // close of the block gives the TCB back.
    const uint16_t tcb = p->index;
    if (v6 && !net_tcb_reopen6(n, tcb))
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    tp->bind_args = (TcpPcbAddrArgs){.ip = local, .rand = protocore_platform_rand_u32(), .index = tcb,
                                     .port = IDEMIP_TCP_PCB_PORT_ANY};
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
    // The block is at the place of its TCB already, and the caller keeps it, as the connect of lwIP keeps it.
    net_pcb_fill(n, p, tcb);
    p->on_connect = fn;
    // RFC 9293 sec 3.10.2 SEND in SYN-SENT: the data queues for transmission after the connection is established. Its
    // first octet is the one after the SYN.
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
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    if (!net_tcb_load(n, tcb))
    {
        net_pcb_free(n, p, EMBED_FALSE);
        return PROTOCORE_NET_OK;
    }
    // RFC 9293 sec 3.10.4 CLOSE: ESTABLISHED, SYN-RECEIVED and CLOSE-WAIT "queue this request until all preceding
    // SENDs have been segmentized", and then send a FIN. Thus the close queues the FIN behind the data, and the state
    // moves when the FIN goes out (net_tcp_output). Each other state has no FIN to send, and the TCB goes.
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
        TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
        // RFC 9293 sec 3.10.5 ABORT: "Send a reset segment: <SEQ=SND.NXT><CTL=RST>".
        if (net_tcb_load(n, tcb) && tp->state != IDEMIP_TCP_STATE_SYN_SENT)
        {
            (void)net_tcp_send(n, tp->vars.snd_nxt, 0u, IDEMIP_TCP_RST, NULL, 0u, p->tos, p->ttl);
        }
        // lwIP calls the error callback of an aborted block with ERR_ABRT, and the transport frees its entry there.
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
    for (uint16_t guard = 0u; guard < IDEMIP_TCP_SEGS && seg != IDEMIP_TCP_PCB_NONE; guard++)
    {
        tp->seg_args.index = seg;
        TcpPcb.seg_load(n->u.tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            break;
        }
        *last = tp->seg;
        tail = seg;
        seg = tp->seg.next;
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
        // The difference is signed because the sequence space wraps.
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

protocore_net_err protocore_net_write(protocore_pcb *p, const void *data, uint16_t len, uint8_t flags)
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
    // tcp_write of lwIP adds a short write to the last unsent segment while that segment is below the MSS. The send
    // segments are one pool for each TCB, so a run of short writes takes one segment and not one each. The new octets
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
        // The free gave one segment back, so this queue takes one.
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
        // tcp_write of lwIP queues a whole write or none of it. A caller that writes again then sends each octet once.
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

protocore_net_err protocore_net_output(protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || (p->kind != NET_PCB_CONN && p->kind != NET_PCB_CLOSED))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    net_tcp_output(n, p->index);
    return PROTOCORE_NET_OK;
}

void protocore_net_recved(protocore_pcb *p, uint16_t len)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || p->kind != NET_PCB_CONN || !net_tcb_load(n, p->index))
    {
        return;
    }
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(n->u.tcp_pcb);
    const uint32_t before = tp->vars.rcv_wnd;
    const uint32_t after = before + len > PROTOCORE_NET_RCV_WND ? PROTOCORE_NET_RCV_WND : before + len;
    tp->vars.rcv_wnd = after;
    net_tcb_store(n, p->index);
    // RFC 9293 sec 3.8.6.2.2: the receiver tells the peer of a window that opened by one MSS or more, or from zero.
    if (before == 0u || (after - before) >= net_mss(n) || after == PROTOCORE_NET_RCV_WND)
    {
        (void)net_tcp_send(n, tp->vars.snd_nxt, tp->vars.rcv_nxt, IDEMIP_TCP_ACK, NULL, 0u, p->tos, p->ttl);
    }
}

uint16_t protocore_net_sndbuf(protocore_pcb *p)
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

void protocore_net_nagle_disable(protocore_pcb *p)
{
    struct IdemipNetStorage *const n = s_net;
    if (n != NULL && p != NULL && p->kind == NET_PCB_CONN)
    {
        n->send[p->index].nodelay = EMBED_TRUE;
    }
}

void protocore_net_rcv_wnd_update(protocore_pcb *p, uint16_t len)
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
    // ip_set_option of lwIP sets the option in so_options of either block. A block of this file is in one of the two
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

void protocore_net_pbuf_free(protocore_pbuf *p)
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
    // The block takes both IP versions, as udp_new_ip_type(IPADDR_TYPE_ANY) of lwIP gives one. An entry of idemIP
    // takes one version, and so the block opens one entry of each.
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
            n->udp[i] = (protocore_udp_pcb){.index = index4, .index6 = index6, .in_use = 1u};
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
    // udp_bind of lwIP takes a port that another binding holds where both set SOF_REUSEADDR. The block then shares
    // the entry of the holder, and its own entry goes back. The first block that names the entry takes each datagram,
    // as udp_input of lwIP gives a unicast datagram to the first match.
    protocore_udp_pcb *const holder =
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
    // An address of one version binds only the entry of that version, as udp_bind of lwIP sets the type of the block
    // from the address. The address of any binds both entries, to one port.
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

protocore_net_err protocore_net_udp_sendto(protocore_udp_pcb *p, protocore_pbuf *b, const protocore_net_ip *a,
                                           uint16_t port)
{
    struct IdemipNetStorage *const n = s_net;
    if (n == NULL || p == NULL || b == NULL || a == NULL || !p->in_use ||
        (!protocore_net_ip_is_v4(a) && !protocore_net_ip_is_v6(a)))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    if (protocore_net_ip_is_v6(a))
    {
        // udp_sendto of lwIP reports ERR_RTE where no route names a hop, and the seam reports a refusal the same way.
        return net6_udp_send(n, p->local_port, p->tos, a->bytes, port, b->payload, b->len) ? PROTOCORE_NET_OK
                                                                                           : PROTOCORE_NET_ERR_CONN;
    }
    const NetifIo *const ni = net_netif(n);
    if (ni == NULL || !net_tx_hold(n))
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    return net_udp_send(n, ni->addr, p->local_port, p->tos, net_ip4_word(a->bytes), port, b->payload, b->len)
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
    // RFC 1112 sec 4: each host is a member of the all-hosts group from its start, and stays one. RFC 2236 sec 6 sends no
    // report for it. Thus the join is done already.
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
    if (n == NULL || grp == NULL || !protocore_net_ip_is_v4(grp))
    {
        return PROTOCORE_NET_ERR_ARG;
    }
    // RFC 1112 sec 4: the membership of the all-hosts group is permanent, so a leave of it leaves the host a member.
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

// RFC 2710 sec 4: a Multicast Listener Done for @p group, to the all-routers group, with a Hop Limit of 1 and the
// Router Alert option.
static void net6_mld_done(struct IdemipNetStorage *n, const uint8_t *group)
{
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    if (!net6_source(n, s_net6_all_routers, src) || !net_tx_hold(n))
    {
        return;
    }
    uint8_t *const hbh = n->transmit + NET_IP6_OFF;
    static const uint8_t options[NET_MLD_HBH_LEN] = {IDEMIP_IP6_NH_ICMPV6, 0u, 0x05u, 0x02u, 0u, 0u, 0x01u, 0u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hbh, .src = options, .bytes = NET_MLD_HBH_LEN);
    uint8_t *const msg = hbh + NET_MLD_HBH_LEN;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .bytes = IDEMIP_ICMP6_MLD_MSG_LEN, .val = 0u);
    idemip_icmp6_hdr_write(msg, (uint8_t)IDEMIP_ICMP6_MLD_DONE, 0u);
    net6_copy(msg + 8u, group);
    net6_cksum_put(msg + 2u, net6_cksum(msg, IDEMIP_ICMP6_MLD_MSG_LEN, src, s_net6_all_routers, IDEMIP_IP6_NH_ICMPV6));
    uint8_t mac[IDEMIP_MAC_LEN];
    net6_group_mac(n, s_net6_all_routers, mac);
    (void)net6_post(n, src, s_net6_all_routers, IDEMIP_IP6_NH_HOPOPT, 1u, 0u, NET_MLD_HBH_LEN + IDEMIP_ICMP6_MLD_MSG_LEN,
                    mac);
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
    // report for it. Thus the join is done already.
    if (idemip_ip6_addr_is_all_nodes(grp->bytes))
    {
        return PROTOCORE_NET_OK;
    }
    uint8_t group[IDEMIP_IP6_ADDR_LEN];
    net6_copy(group, grp->bytes);
    Mld6Io *const mi = IDEMIP_MLD6_IO(n->u.mld6);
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
    // RFC 4291 sec 2.8: the membership of the all-nodes group is permanent, so a leave of it leaves the node a member.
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
