// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file server.c
 * @brief Layer 4 UDP receive side. See server.h.
 *
 * One body. The bind of a port, and the send of a datagram, go through the stack surface that platform.h
 * names. A build with no vendor gets that surface from the host driver on its include path. Thus this file compiles and
 * runs in the same way on both.
 */

#include "protocore_config.h" // the entry point: the gate below

#if PROTOCORE_ENABLE_UDP

#include "network_drivers/transport/udp/common/common.h" // the wire layout the receive ring carries
#include "network_drivers/transport/udp/server/server.h"
#include "proximus_operor/proximus_operor.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "spatium/spatium.h"

#include "config/platform/platform.h"                    // the stack's UDP, under our names
#include "network_drivers/transport/diffserv/diffserv.h" // DSCP marking; compiles out when off
#include "network_drivers/transport/net_addr/net_addr.h" // NetAddr: the stack's address as a protocore_ip

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// One bound port
// ---------------------------------------------------------------------------

/**
 * @brief State for one bound UDP port.
 *
 * One ring, on the receive side: its producer is the stack's trampoline and its consumer is poll().
 * The index pair is single-producer / single-consumer. Thus both are atomic words of embedded_types, reached
 * only through EMBED_CALL of embed_atomic_u32_table. A send carries the caller's buffer to the wire
 * inside one marshaled call. Thus nothing queues on the way out.
 */
typedef struct
{
    embed_u16 port;                ///< Bound port, 0 when the entry is free.
    protocore_udp_handler handler; ///< Called once per received datagram by poll().
    void *ctx;                     ///< Opaque context handed back to the handler.
    protocore_ip group;            ///< Multicast group of this entry; valid only when mcast is true.
    embed_bool mcast;              ///< The entry joined a group, and must leave it on close.
    embed_u8 multicast_ttl;        ///< The TTL of a send to a group; 0 keeps the default of the stack.

    embed_u8 rx[PROTOCORE_UDP_RX_RING];
    mmgr_ring ring; ///< Over rx. Producer: the stack's trampoline. Consumer: poll().

    protocore_udp_pcb *pcb; ///< The control block of the stack; EMBED_NULL when the entry is free.
} UdpBind;

EMBED_STATIC_ASSERT(MMGR_RING_POW2(PROTOCORE_UDP_RX_RING),
                    "PROTOCORE_UDP_RX_RING must be a power of two: a ring index wraps with a mask");
EMBED_STATIC_ASSERT(PROTOCORE_MAX_UDP_LISTENERS <= 32,
                    "the bound-slot bitmask (UdpListenerInternal::bound) is a uint32; raise it or fall back to a scan");

/**
 * @brief The compile-time storage of the receive side: the port pool and every stage buffer.
 *
 * One stage buffer per role, and not per port entry. The payload stage lasts for one delivery. Each header stage
 * belongs to exactly one end of the receive ring. Thus no two tasks get to the same buffer: the trampoline writes
 * rx_whdr, and poll() reads rx_rhdr.
 */
struct UdpListenerStorage
{
    UdpBind bind[PROTOCORE_MAX_UDP_LISTENERS];
    embed_u8 rx_stage[PROTOCORE_UDP_RX_BUF_SIZE]; ///< Contiguous payload handed to the handler.
    embed_u8 rx_whdr[PROTOCORE_UDP_DGRAM_HDR];    ///< Header staged by the receive ring's producer.
    embed_u8 rx_rhdr[PROTOCORE_UDP_DGRAM_HDR];    ///< Header staged by the receive ring's consumer.
    char group_text[PROTOCORE_IP_STR_MAX];        ///< Where joined_group() formats the group it reports.
    embed_atomic_u32 bound;                       ///< Bit i set = bind[i] is bound; one ctz instead of a scan.
    embed_atomic_u32 polling;                     ///< 1 during a poll(). A second call then returns at once.
    UdpBind *slot;                                ///< The entry of the private steps below.
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define UDP_LISTENER_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    UDP_LISTENER_OFF_CTX + EMBED_SIZEOF(struct UdpListenerStorage) <= PROTOCORE_UDP_LISTENER_BORROW,
    "PROTOCORE_UDP_LISTENER_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define UDP_LISTENER_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct UdpListenerStorage *)(const void *)((w) + UDP_LISTENER_OFF_CTX),               \
        default: (struct UdpListenerStorage *)(void *)((w) + UDP_LISTENER_OFF_CTX))

/** @brief The reply token that a handler gets: the sender, and the port entry of the datagram. */
typedef struct protocore_udp_peer
{
    protocore_ip addr;
    embed_u16 port;
    UdpBind *bind;
} protocore_udp_peer;

/**
 * @brief True when @p a is a multicast group: an IPv4 one (224.0.0.0/4), which IGMP joins, or an IPv6 one (ff00::/8),
 *        which MLD joins.
 */
static embed_bool addr_is_group(const protocore_ip *a)
{
    IpV.args.ip = a;
    Ip.classify(protocore_udp_listener_span());
    return IpV.scope == PROTOCORE_IP_SCOPE_MULTICAST;
}

/** @brief The index of the entry that `UDP_LISTENER_CTX(work)->slot` points at. */
static embed_word bind_idx(embed_u8 *work)
{
    return (embed_word)(UDP_LISTENER_CTX(work)->slot - UDP_LISTENER_CTX(work)->bind);
}

/** @brief The bound-mask bit of entry @p idx. */
static embed_u32 bind_bit(embed_word idx)
{
    return (embed_u32)1u << idx;
}

/** @brief The bound-mask bits of every entry in the pool. */
static embed_u32 bind_all(void)
{
    embed_u32 all = 0xFFFFFFFFu;
    if (PROTOCORE_MAX_UDP_LISTENERS < 32)
    {
        all = ((embed_u32)1u << PROTOCORE_MAX_UDP_LISTENERS) - 1u;
    }
    return all;
}

/** @brief True when entry @p idx has a bound port. */
static embed_bool bind_used(embed_u8 *work, embed_word idx)
{
    return (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &UDP_LISTENER_CTX(work)->bound) &
            bind_bit(idx)) != 0u;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_UDP_LISTENER_BORROW persistent bytes
} UdpListenerOwnCtx;
static UdpListenerOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(udp_listener_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_UDP_LISTENER_BORROW));
LocusCarcerum(udp_listener_span_site, MMGR_MINIMUM_SECURITY(udp_listener_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_udp_listener_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&udp_listener_span_site.udp_listener_span_cells,
                                                                PROTOCORE_UDP_LISTENER_BORROW);
    }
    return s_own.borrow;
}

/** @brief Point `UDP_LISTENER_CTX(work)->slot` at the bound entry for ns->port, or EMBED_NULL. */
static void find_bind(embed_u8 *work)
{
    embed_u32 m =
        EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &UDP_LISTENER_CTX(work)->bound) &
        bind_all();
    while (m != 0u)
    {
        const embed_i32 i = (embed_i32)EMBED_CALL(anularis.loculus_next, AnularisCfg, .mask = m);
        if (UDP_LISTENER_CTX(work)->bind[i].port == UdpListenerV.port)
        {
            UDP_LISTENER_CTX(work)->slot = &UDP_LISTENER_CTX(work)->bind[i];
            return;
        }
        m &= ~bind_bit((embed_word)i);
    }
    UDP_LISTENER_CTX(work)->slot = EMBED_NULL;
}

/** @brief Point `UDP_LISTENER_CTX(work)->slot` at the first free entry, or EMBED_NULL when the pool is full. */
static void free_bind(embed_u8 *work)
{
    const embed_u32 free_slots =
        ~EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &UDP_LISTENER_CTX(work)->bound) &
        bind_all();
    const embed_i32 i = (embed_i32)EMBED_CALL(anularis.loculus_next, AnularisCfg, .mask = free_slots);
    UDP_LISTENER_CTX(work)->slot = EMBED_NULL;
    if (i >= 0)
    {
        UDP_LISTENER_CTX(work)->slot = &UDP_LISTENER_CTX(work)->bind[i];
    }
}

/** @brief Reset the ring and handler state of the entry at `UDP_LISTENER_CTX(work)->slot`, and leave it free. */
static void bind_clear(embed_u8 *work)
{
    protocore_ip empty = {PROTOCORE_IP_NONE, {0}};
    UDP_LISTENER_CTX(work)->slot->port = 0;
    UDP_LISTENER_CTX(work)->slot->handler = EMBED_NULL;
    UDP_LISTENER_CTX(work)->slot->ctx = EMBED_NULL;
    UDP_LISTENER_CTX(work)->slot->group = empty;
    UDP_LISTENER_CTX(work)->slot->mcast = EMBED_FALSE;
    UDP_LISTENER_CTX(work)->slot->multicast_ttl = 0u;
    EMBED_CALL(embed_atomic_u32_table.fetch_and, EmbedAtomicU32FetchAndCfg, .word = &UDP_LISTENER_CTX(work)->bound,
               .value = ~bind_bit(bind_idx(work)));
}

// ---------------------------------------------------------------------------
// The stack: the bind of a port, and the send of a datagram to the wire
// ---------------------------------------------------------------------------

/** @brief Ops that must run in the stack's thread, reached through protocore_net_call_marshal. */
EMBED_ENUM_BYTE(protocore_udp_op,
                UDP_OP_BIND,        ///< new + bind + arm recv on an entry
                UDP_OP_BIND_MCAST,  ///< as BIND, plus SO_REUSEADDR + IGMP join
                UDP_OP_LEAVE_MCAST, ///< IGMP leave + remove
                UDP_OP_UNBIND       ///< remove
);

typedef struct
{
    protocore_net_call base;
    protocore_udp_op op;
    UdpBind *b;
    embed_u16 port;
    protocore_ip group;
    embed_bool result;
} protocore_udp_call;

// Stamp a control block with the configured UDP DSCP, on each send. Thus a DiffServ.set_udp() change applies to the
// next datagram.
static void apply_dscp(const protocore_udp_pcb *pcb)
{
#if PROTOCORE_ENABLE_DIFFSERV
    embed_u8 dscp = protocore_diffserv_udp_dscp();
    if (pcb != EMBED_NULL && dscp != 0)
    {
        pcb->tos = protocore_tos_with_dscp(pcb->tos, dscp);
    }
#else
    (void)pcb;
#endif
}

// Allocate, copy, send, free. Runs in the stack's thread only.
static embed_bool wire_send(const protocore_udp_pcb *pcb, const protocore_ip *a, embed_u16 port, const embed_u8 *data,
                            embed_word len)
{
    protocore_net_ip dst;
    if (!protocore_net_addr_from_ip(a, &dst))
    {
        return EMBED_FALSE; // a family that this stack cannot send to, refused before the code takes a pbuf
    }
    protocore_pbuf *p = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, (embed_u16)len, PROTOCORE_NET_PBUF_RAM);
    if (p == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = (embed_u8 *)p->payload, .at = data, .size = len);
    protocore_net_err e = protocore_net_udp_sendto(pcb, p, &dst, port);
    protocore_net_pbuf_free(p);
    return e == PROTOCORE_NET_OK;
}

/**
 * @brief Receive trampoline: frame the datagram into the receive ring of the entry, and return.
 *
 * Runs in the thread of the stack, and is the only producer of that ring. The handler does not run here. poll() calls
 * it in the task that drains. The payload arrives as a chain. Thus the code writes the header first, and each segment
 * after it, all against a local head that it publishes one time.
 */
static void udp_trampoline(void *arg, protocore_udp_pcb *pcb, protocore_pbuf *p, const protocore_net_ip *addr,
                           embed_u16 port)
{
    (void)pcb;
    UdpBind *b = (UdpBind *)arg; // the entry that the bind of the port gave to the stack
    const embed_u16 n = p->tot_len;
    // A handler gets a whole datagram or none, because a cut one reads as a message with an error. UDP allows the drop.
    if (n > PROTOCORE_UDP_RX_BUF_SIZE)
    {
        protocore_net_pbuf_free(p);
        return;
    }
    protocore_udp_dgram d = {{PROTOCORE_IP_NONE, {0}}, 0, 0};
    protocore_net_addr_to_ip(addr, &d.addr);
    d.port = port;
    d.len = n;
    if ((PROTOCORE_UDP_DGRAM_HDR + (embed_word)n) > EMBED_CALL(anularis.vacant, AnularisCfg, .ring = &b->ring))
    {
        protocore_net_pbuf_free(p); // ring full: drop, as UDP already allows
        return;
    }
    // The stack fixes this signature. Thus there is no borrow to take and the module's own span is
    // what the producer's header stage lives in.
    embed_u8 *work = protocore_udp_listener_span();
    embed_u8 *whdr = UDP_LISTENER_CTX(work)->rx_whdr;
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = whdr, .cap = PROTOCORE_UDP_DGRAM_HDR);
    protocore_udp_dgram_encode(&w, &d);
    (void)EMBED_CALL(anularis.put, AnularisCfg, .ring = &b->ring, .src = whdr, .bytes = PROTOCORE_UDP_DGRAM_HDR);
    // The segments of the chain have tot_len octets together.
    for (const protocore_pbuf *q = p; q != EMBED_NULL; q = q->next)
    {
        (void)EMBED_CALL(anularis.put, AnularisCfg, .ring = &b->ring, .src = (const embed_u8 *)q->payload,
                         .bytes = q->len);
    }
    protocore_net_pbuf_free(p);
}

static protocore_net_err udp_do(protocore_net_call *c)
{
    protocore_udp_call *k = (protocore_udp_call *)c;
    k->result = EMBED_FALSE;
    switch (k->op)
    {
    case UDP_OP_BIND: {
        protocore_udp_pcb *pcb = protocore_net_udp_new();
        if (pcb != EMBED_NULL)
        {
            if (protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, k->port) == PROTOCORE_NET_OK)
            {
                k->b->pcb = pcb;
                apply_dscp(pcb);
                protocore_net_udp_recv(pcb, udp_trampoline, k->b);
                k->result = EMBED_TRUE;
            }
            else
            {
                protocore_net_udp_remove(pcb);
            }
        }
        break;
    }
    case UDP_OP_BIND_MCAST: {
#if PROTOCORE_NET_HAS_IGMP
        protocore_net_ip grp;
        (void)protocore_net_addr_from_ip(&k->group, &grp); // a family that the stack does not have fails the join
        protocore_udp_pcb *pcb = protocore_net_udp_new();
        if (pcb == EMBED_NULL)
        {
            break;
        }
        // The implementation of a protocol on a well-known multicast port usually already binds that port. Thus
        // co-bind. Bind the version of the group alone, and not ANY. A dual-stack ANY control block also matches
        // the datagrams of the other responder. The stack gives each datagram to the first match. An IPv4 group
        // joins through IGMP, and an IPv6 one through MLD (RFC 2710).
        protocore_net_opt_set(pcb, PROTOCORE_NET_OPT_REUSEADDR);
        const embed_bool v6 = protocore_net_ip_is_v6(&grp);
        static const protocore_net_ip any6 = {PROTOCORE_IP_V6, {0}};
        const protocore_net_ip *const local = v6 ? &any6 : PROTOCORE_NET_ADDR_ANY4;
        if (protocore_net_udp_bind(pcb, local, k->port) == PROTOCORE_NET_OK &&
            (v6 ? protocore_net_mld6_join(PROTOCORE_NET_ADDR_ANY, &grp)
                : protocore_net_igmp_join(PROTOCORE_NET_ADDR_ANY4_P, protocore_net_ip_as_v4(&grp))) == PROTOCORE_NET_OK)
        {
            k->b->pcb = pcb;
            k->b->group = k->group;
            k->b->mcast = EMBED_TRUE;
            if (k->b->multicast_ttl != 0u)
            {
                pcb->multicast_ttl = k->b->multicast_ttl;
            }
            apply_dscp(pcb);
            protocore_net_udp_recv(pcb, udp_trampoline, k->b);
            k->result = EMBED_TRUE;
        }
        else
        {
            protocore_net_udp_remove(pcb);
        }
#endif
        break;
    }
    case UDP_OP_LEAVE_MCAST: {
#if PROTOCORE_NET_HAS_IGMP
        protocore_net_ip grp;
        (void)protocore_net_addr_from_ip(&k->b->group, &grp); // the join took this group
        if (protocore_net_ip_is_v6(&grp))
        {
            (void)protocore_net_mld6_leave(PROTOCORE_NET_ADDR_ANY, &grp);
        }
        else
        {
            protocore_net_igmp_leave(PROTOCORE_NET_ADDR_ANY4_P, protocore_net_ip_as_v4(&grp));
        }
        protocore_net_udp_remove(k->b->pcb);
        k->b->pcb = EMBED_NULL;
        k->result = EMBED_TRUE;
#endif
        break;
    }
    default: // UDP_OP_UNBIND
        protocore_net_udp_remove(k->b->pcb);
        k->b->pcb = EMBED_NULL;
        k->result = EMBED_TRUE;
        break;
    }
    return PROTOCORE_NET_OK;
}

// Run one marshaled op on the entry at `UDP_LISTENER_CTX(work)->slot`, and report what it set.
static embed_bool marshal_op(embed_u8 *work, protocore_udp_op op, embed_u16 port, const protocore_ip *group)
{
    protocore_udp_call k = {{0}, UDP_OP_BIND, EMBED_NULL, 0, {PROTOCORE_IP_NONE, {0}}, EMBED_FALSE};
    k.op = op;
    k.b = UDP_LISTENER_CTX(work)->slot;
    k.port = port;
    if (group != EMBED_NULL)
    {
        k.group = *group;
    }
    protocore_net_call_marshal(udp_do, &k.base);
    return k.result;
}

// Drop the control block of the stack for the entry at `UDP_LISTENER_CTX(work)->slot`. First leave its group, if it
// joined one.
static void unbind_port(embed_u8 *work)
{
    if (UDP_LISTENER_CTX(work)->slot->mcast)
    {
        (void)marshal_op(work, UDP_OP_LEAVE_MCAST, 0, EMBED_NULL);
        return;
    }
    (void)marshal_op(work, UDP_OP_UNBIND, 0, EMBED_NULL);
}

// The datagram, carried to the thread of the stack by pointer. The buffer of the caller is the send buffer. Thus the
// code copies nothing into this, and it holds no storage of its own.
typedef struct
{
    protocore_net_call base;
    UdpBind *b;
    const protocore_ip *dst;
    const embed_u8 *data;
    embed_word len;
    embed_u16 port;
    embed_bool ok;
} protocore_udp_send_call;

// The send, on the thread of the stack, from the bound control block of the entry. Thus the peer sees the port of the
// answer.
static protocore_net_err send_do(protocore_net_call *c)
{
    protocore_udp_send_call *k = (protocore_udp_send_call *)c;
    if (k->b->pcb == EMBED_NULL)
    {
        return PROTOCORE_NET_OK; // unbound: k->ok stays false and the caller still holds its bytes
    }
    apply_dscp(k->b->pcb);
    k->ok = wire_send(k->b->pcb, k->dst, k->port, k->data, k->len);
    return PROTOCORE_NET_OK;
}

// Send one datagram out of the entry at `UDP_LISTENER_CTX(work)->slot` to @p a, from the current place of the bytes of
// the caller.
static embed_bool send_now(embed_u8 *work, const protocore_ip *a, embed_u16 port)
{
    if (UdpListenerV.send_args.data == EMBED_NULL || UdpListenerV.send_args.len == 0 ||
        UdpListenerV.send_args.len > PROTOCORE_UDP_RX_BUF_SIZE)
    {
        return EMBED_FALSE;
    }
    // The marshal is synchronous. Thus this outlives the call and carries its answer back.
    protocore_udp_send_call k = {
        {0},        UDP_LISTENER_CTX(work)->slot, a, UdpListenerV.send_args.data, UdpListenerV.send_args.len, port,
        EMBED_FALSE};
    (void)protocore_net_call_marshal(send_do, &k.base);
    return k.ok;
}

// ---------------------------------------------------------------------------
// The bodies behind the table
// ---------------------------------------------------------------------------

void protocore_udp_listener_listen(embed_u8 *work)
{
    // A port that is already bound binds its own entry again. The call find_bind() can never get to a second entry on
    // one port, and that entry spends one of the two entries of the pool.
    find_bind(work);
    if (UDP_LISTENER_CTX(work)->slot != EMBED_NULL)
    {
        UDP_LISTENER_CTX(work)->slot->handler = UdpListenerV.bind.handler;
        UDP_LISTENER_CTX(work)->slot->ctx = UdpListenerV.bind.handler_ctx;
        UdpListenerV.ok = EMBED_TRUE;
        return;
    }
    free_bind(work);
    if (UDP_LISTENER_CTX(work)->slot == EMBED_NULL)
    {
        UdpListenerV.ok = EMBED_FALSE; // pool exhausted
        return;
    }
    bind_clear(work);
    // The trampoline reads handler and work immediately after the arm of recv. Thus set them first.
    UDP_LISTENER_CTX(work)->slot->handler = UdpListenerV.bind.handler;
    UDP_LISTENER_CTX(work)->slot->ctx = UdpListenerV.bind.handler_ctx;
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &UDP_LISTENER_CTX(work)->slot->ring,
                     .buf = UDP_LISTENER_CTX(work)->slot->rx, .capacity = PROTOCORE_UDP_RX_RING, .segment_count = 1u);
    UDP_LISTENER_CTX(work)->slot->port = UdpListenerV.port;
    if (!marshal_op(work, UDP_OP_BIND, UdpListenerV.port, EMBED_NULL))
    {
        UDP_LISTENER_CTX(work)->slot->handler = EMBED_NULL;
        UdpListenerV.ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(embed_atomic_u32_table.fetch_or, EmbedAtomicU32FetchOrCfg, .word = &UDP_LISTENER_CTX(work)->bound,
               .value = bind_bit(bind_idx(work)));
    UdpListenerV.ok = EMBED_TRUE;
}

void protocore_udp_listener_listen_multicast(embed_u8 *work)
{
    protocore_ip group = {PROTOCORE_IP_NONE, {0}};
    UdpListenerV.ok = EMBED_FALSE;
    IpV.args.text = UdpListenerV.bind.group_ip;
    IpV.args.out = &group;
    Ip.parse(work);
    if (!IpV.ok)
    {
        return;
    }
    if (!addr_is_group(&group))
    {
        return; // a join of a unicast address never delivers, and gives no error
    }
    free_bind(work);
    if (UDP_LISTENER_CTX(work)->slot == EMBED_NULL)
    {
        return;
    }
    bind_clear(work);
    UDP_LISTENER_CTX(work)->slot->handler = UdpListenerV.bind.handler;
    UDP_LISTENER_CTX(work)->slot->ctx = UdpListenerV.bind.handler_ctx;
    UDP_LISTENER_CTX(work)->slot->multicast_ttl = UdpListenerV.bind.multicast_ttl;
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &UDP_LISTENER_CTX(work)->slot->ring,
                     .buf = UDP_LISTENER_CTX(work)->slot->rx, .capacity = PROTOCORE_UDP_RX_RING, .segment_count = 1u);
    UDP_LISTENER_CTX(work)->slot->port = UdpListenerV.port;
    if (!marshal_op(work, UDP_OP_BIND_MCAST, UdpListenerV.port, &group))
    {
        UDP_LISTENER_CTX(work)->slot->handler = EMBED_NULL;
        return;
    }
    EMBED_CALL(embed_atomic_u32_table.fetch_or, EmbedAtomicU32FetchOrCfg, .word = &UDP_LISTENER_CTX(work)->bound,
               .value = bind_bit(bind_idx(work)));
    UdpListenerV.ok = EMBED_TRUE;
}

void protocore_udp_listener_leave_multicast(embed_u8 *work)
{
    find_bind(work);
    if (UDP_LISTENER_CTX(work)->slot == EMBED_NULL || !UDP_LISTENER_CTX(work)->slot->mcast)
    {
        UdpListenerV.ok = EMBED_FALSE;
        return;
    }
    unbind_port(work);
    bind_clear(work);
    UdpListenerV.ok = EMBED_TRUE;
}

void protocore_udp_listener_poll(embed_u8 *work)
{
    // One context at a time drains the rings, because each ring has one consumer and the stage has one payload. The
    // second one is a handler that calls poll() again, or another task.
    if (EMBED_CALL(embed_atomic_u32_table.fetch_or, EmbedAtomicU32FetchOrCfg, .word = &UDP_LISTENER_CTX(work)->polling,
                   .value = 1u) != 0u)
    {
        return;
    }
    for (int i = 0; i < PROTOCORE_MAX_UDP_LISTENERS; i++)
    {
        UdpBind *b = &UDP_LISTENER_CTX(work)->bind[i];
        if (!bind_used(work, (embed_word)i))
        {
            continue;
        }
        // A binding with no handler still drains its ring.
        protocore_udp_dgram d = {{PROTOCORE_IP_NONE, {0}}, 0, 0};
        while (protocore_udp_dgram_take(&b->ring, UDP_LISTENER_CTX(work)->rx_rhdr, &d, UDP_LISTENER_CTX(work)->rx_stage,
                                        EMBED_SIZEOF(UDP_LISTENER_CTX(work)->rx_stage)))
        {
            if (b->handler != EMBED_NULL)
            {
                protocore_udp_peer peer = {d.addr, d.port, b};
                b->handler(UDP_LISTENER_CTX(work)->rx_stage, d.len, &peer, b->ctx);
            }
        }
    }
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &UDP_LISTENER_CTX(work)->polling,
               .value = 0u);
}

void protocore_udp_listener_reply(embed_u8 *work)
{
    if (UdpListenerV.peer_args.peer == EMBED_NULL)
    {
        UdpListenerV.ok = EMBED_FALSE;
        return;
    }
    UDP_LISTENER_CTX(work)->slot = UdpListenerV.peer_args.peer->bind;
    UdpListenerV.ok = send_now(work, &UdpListenerV.peer_args.peer->addr, UdpListenerV.peer_args.peer->port);
}

void protocore_udp_listener_peer_addr(const embed_u8 *work)
{
    (void)work;
    UdpListenerV.ok = EMBED_FALSE;
    if (UdpListenerV.peer_args.peer == EMBED_NULL || UdpListenerV.peer_args.ip_out == EMBED_NULL ||
        UdpListenerV.peer_args.ip_cap < 8u)
    {
        return;
    }
    IpV.args.ip = &UdpListenerV.peer_args.peer->addr;
    IpV.args.buf = UdpListenerV.peer_args.ip_out;
    IpV.args.cap = UdpListenerV.peer_args.ip_cap;
    Ip.format(work);
    if (IpV.n == 0)
    {
        return;
    }
    if (UdpListenerV.peer_args.port_out != EMBED_NULL)
    {
        *UdpListenerV.peer_args.port_out = UdpListenerV.peer_args.peer->port;
    }
    UdpListenerV.ok = EMBED_TRUE;
}

void protocore_udp_listener_sendto(embed_u8 *work)
{
    find_bind(work);
    if (UDP_LISTENER_CTX(work)->slot == EMBED_NULL || UdpListenerV.send_args.dst == EMBED_NULL ||
        UdpListenerV.send_args.dst->family == PROTOCORE_IP_NONE)
    {
        UdpListenerV.ok = EMBED_FALSE;
        return;
    }
    UdpListenerV.ok = send_now(work, UdpListenerV.send_args.dst, UdpListenerV.send_args.dst_port);
}

// Close ns->port: leave its group if it joined one, drop the control block, and free the entry.
void protocore_udp_listener_close(embed_u8 *work)
{
    find_bind(work);
    if (UDP_LISTENER_CTX(work)->slot == EMBED_NULL)
    {
        UdpListenerV.ok = EMBED_FALSE;
        return;
    }
    unbind_port(work);
    bind_clear(work);
    UdpListenerV.ok = EMBED_TRUE;
}

// The group ns->port joined, formatted, or EMBED_NULL when the port is unbound or joined none.
void protocore_udp_listener_joined_group(embed_u8 *work)
{
    UdpListenerV.text = EMBED_NULL;
    find_bind(work);
    if (UDP_LISTENER_CTX(work)->slot == EMBED_NULL || !UDP_LISTENER_CTX(work)->slot->mcast)
    {
        return;
    }
    IpV.args.ip = &UDP_LISTENER_CTX(work)->slot->group;
    IpV.args.buf = UDP_LISTENER_CTX(work)->group_text;
    IpV.args.cap = EMBED_SIZEOF(UDP_LISTENER_CTX(work)->group_text);
    Ip.format(work); // group_text holds the longest text of an address
    UdpListenerV.text = UDP_LISTENER_CTX(work)->group_text;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
UdpListenerVars UdpListenerV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_UDP
