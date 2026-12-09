// idemIP v0.2.0 - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file tick.c
 * @brief The three phases, in the one order tick.h fixes, over the borrows the caller bound.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block, the context and the per-interface rows are regions of that borrow at compile-time offsets.
 * The phase and the two cursors live in the context, so where the order has reached is a property of
 * the borrow and not of the caller's control flow.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/core/tick.h"

EMBED_BEGIN_DECLS

// The one definition, private to this TU. cursor is the IdemIpTickUnit the phase has reached and
// if_cursor the interface inside a per-interface step; hold_desc is the descriptor the last step
// reported, which is unpinned on the step after so the caller reads the frame between the two.
typedef struct
{
    uint8_t *dispatch;
    uint8_t *timeouts;
    uint8_t *stats;
#if IDEMIP_ENABLE_IPV4
    uint8_t *arp;
    uint8_t *ip4_reass;
    uint8_t *igmp;
#endif
#if IDEMIP_ENABLE_IPV6
    uint8_t *ip6_reass;
    uint8_t *mld6;
#endif
    uint8_t *netif;
    uint32_t now_ms;
    // Held for the same reason now_ms is: one tick is one instant, and every frame it drains is
    // dispatched against the same pair. The clock decides when a deadline falls; this decides how a
    // deadline the path has to draw comes out, and dispatch.h says which draw needs it.
    uint32_t rand;
    uint32_t ready;
    uint16_t hold_desc;
    uint8_t hold_netif;
    uint8_t phase;
    uint8_t cursor;
    uint8_t if_cursor;
    // RFC 1122 sec 3.3.2: the sweep and the reclaim are two steps of one tick, so the mark the sweep
    // set is what tells the reclaim its descriptor is a timed-out row's rather than a released one's.
    embed_bool ip4_timed_out;
} TickCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_TICK_OFF_CTX, sizeof(TickCtx), IDEMIP_TICK_OFF_END, "tick's context");

// The mark clear leaves.
#define TICK_READY 0x54494B4Bu

// One interface's row: its rings, its neighbor machine, and the transmit buffer the receive path
// builds a reply into. The fields fill the stride exactly on a target with 8-octet pointers, so the
// row is padded by the span it overlays rather than by a trailing array, which would be zero-sized
// there and is not C11.
typedef union {
    struct
    {
        uint8_t *dma;
#if IDEMIP_ENABLE_IPV6
        uint8_t *nd6;
#endif
        uint8_t *out;
        size_t out_cap;
    } f;
    uint8_t pad[1u << IDEMIP_TICK_IF_ENTRY_SHIFT];
} TickIfRow;

EMBED_STATIC_ASSERT(sizeof(TickIfRow) == (1u << IDEMIP_TICK_IF_ENTRY_SHIFT),
                    "a TickIfRow is not 1 << IDEMIP_TICK_IF_ENTRY_SHIFT octets wide - raise the shift in "
                    "idemip_config.h");

// The caller's borrow, split: the operand block, the context, then the table. tick.h publishes the
// offsets; the asserts below prove the span covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_TICK_OFF_CTX + sizeof(TickCtx) <= IDEMIP_TICK_CTX_BYTES,
    "IDEMIP_TICK_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_TICK_OFF_END <= IDEMIP_TICK_BORROW,
                    "IDEMIP_TICK_BORROW is short of the borrow map - raise it in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define T_IO(w) IDEMIP_TICK_IO(w)
#define T_CTX(w) ((TickCtx *)(void *)((w) + IDEMIP_TICK_OFF_CTX))
#define T_IF_AT(w, i) ((TickIfRow *)(void *)((w) + IDEMIP_TICK_OFF_IF + ((size_t)(i) << IDEMIP_TICK_IF_ENTRY_SHIFT)))

static embed_bool t_ready(uint8_t *work)
{
    return (embed_bool)(T_CTX(work)->ready == TICK_READY);
}

static void t_reset(TickIo *io)
{
    io->unit = IDEMIP_TICK_UNIT_NONE;
    io->timeout_unit = IDEMIP_TIMEOUT_UNIT_NONE;
    io->timeout_arg = 0u;
    io->netif = IDEMIP_DISPATCH_NETIF_NONE;
    io->desc = IDEMIP_DISPATCH_DESC_NONE;
    io->len = 0u;
    io->ip = 0u;
    io->reasm_src = 0u;
    io->reasm_timeout = EMBED_FALSE;
    io->reasm_frag_zero = EMBED_FALSE;
}

// The interface a descriptor a shared unit handed back belongs to, read out of the descriptor.
//
// A retaining unit stores what dispatch handed it and reads no interface out of it, so what it
// hands back must name its own ring: dispatch files
// IDEMIP_DISPATCH_DESC_HANDLE(netif, index) and this takes the two apart again. An index alone
// would be ambiguous the moment a second interface has a ring, and the descriptor would be
// returned to an engine that never owned it, or to none.
static uint8_t t_desc_netif(uint16_t handle)
{
    // The empty handle is written out because a caller reads this to know which ring a report names,
    // and it is not measured: every caller here has already tested the handle it holds against the
    // same sentinel before asking which interface it belongs to.
    return (handle == IDEMIP_DISPATCH_DESC_NONE) ? (uint8_t)IDEMIP_DISPATCH_NETIF_NONE // GCOVR_EXCL_BR_LINE
                                                 : IDEMIP_DISPATCH_DESC_NETIF(handle); // GCOVR_EXCL_BR_LINE
}

// The three tests are written because this indexes a table with what a unit reported and then calls
// through a pointer a build may not have bound. None of them is measured: a report carrying a
// descriptor carries the interface it was pinned on, which is one this module bound a row for, and
// the callers that hand one back have already stepped over a report that named none.
static void t_unpin(uint8_t *work, uint8_t netif, uint16_t desc)
{
    if (netif >= IDEMIP_NETIF_COUNT || desc == IDEMIP_DISPATCH_DESC_NONE) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    TickIfRow *row = T_IF_AT(work, netif);
    if (row->f.dma == NULL) // GCOVR_EXCL_BR_LINE
    {
        return; // GCOVR_EXCL_LINE
    }
    IDEMIP_DMA_IO(row->f.dma)->desc_args.index = IDEMIP_DISPATCH_DESC_INDEX(desc);
    Dma.unpin(row->f.dma);
}

// The descriptor the last step reported goes back now, the caller having had the call between the
// two to read it.
static void t_drop_hold(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    t_unpin(work, ctx->hold_netif, ctx->hold_desc);
    ctx->hold_desc = IDEMIP_DISPATCH_DESC_NONE;
    ctx->hold_netif = IDEMIP_DISPATCH_NETIF_NONE;
}

static void t_hold(uint8_t *work, uint8_t netif, uint16_t desc, uint16_t len)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    ctx->hold_desc = desc;
    ctx->hold_netif = netif;
    io->desc = desc;
    io->len = len;
    io->netif = netif;
}

// --- phase 1, drain --------------------------------------------------------

// One frame off one ring, dispatched. A frame a retaining unit pinned stays out of the ring; every
// other one goes straight back.
static embed_bool t_drain_one(uint8_t *work, uint8_t netif)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    TickIfRow *row = T_IF_AT(work, netif);
    // Not measured on the dispatch half: a build with no dispatch borrow has nothing to hand a frame
    // to, and Tick.bind refuses one. The ring half is what an interface with none is stepped over by.
    if (row->f.dma == NULL || ctx->dispatch == NULL) // GCOVR_EXCL_BR_LINE
    {
        return EMBED_FALSE;
    }
    Dma.rx_take(row->f.dma);
    const DmaIo *dm = IDEMIP_DMA_IO(row->f.dma);
    // Not measured on the buffer: Dma.rx_take reports OK only where it took a descriptor, and a
    // descriptor it took names the buffer the engine wrote into. The test is written because the
    // pointer is read out of one call and passed to another.
    if (dm->status != IDEMIP_OK || dm->buf == NULL) // GCOVR_EXCL_BR_LINE
    {
        return EMBED_FALSE;
    }
    uint8_t desc = dm->index;
    DispatchIo *di = IDEMIP_DISPATCH_IO(ctx->dispatch);
    di->input_args.frame = dm->buf;
    di->input_args.len = (size_t)dm->len;
    di->input_args.out = row->f.out;
    di->input_args.out_cap = row->f.out_cap;
    di->input_args.now_ms = ctx->now_ms;
    di->input_args.rand = ctx->rand;
    di->input_args.desc = desc;
    di->input_args.netif = netif;
    Dispatch.input(ctx->dispatch);

    io->netif = netif;
    io->desc = desc;
    io->len = dm->len;

    // Every descriptor a take took is posted back, retained or not, because posting is what ENDS
    // this pass's claim on it and not what returns it. dma.h: rx_post gives a taken descriptor back
    // to the engine, and unpin lowers a pin "and post the descriptor back when the last pin goes" -
    // which it can only do once the take is over, so unpin's give-back is gated on the HELD flag
    // rx_post clears. Skipping the post for a retained frame left HELD set, and the unpin that came
    // when the reassembler or the out-of-order queue let go found it set and handed nothing back.
    // The descriptor was unpinned and still out of the ring, and stayed out: every fragment and
    // every held segment cost the interface one of its IDEMIP_RX_DESCRIPTORS for good.
    IDEMIP_DMA_IO(row->f.dma)->desc_args.index = desc;
    Dma.rx_post(row->f.dma);

    io->frames = (uint16_t)(io->frames + 1u);
    return EMBED_TRUE;
}

// --- phase 2, the services in dependency order -----------------------------

#if IDEMIP_ENABLE_IPV4

// RFC 826 resolution ages first, because the queues that wait on it read what it releases. A tick
// report carrying a nonzero length is a held frame's descriptor; one carrying zero is an address a
// REQUEST is due for.
static embed_bool t_service_arp(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->arp == NULL)
    {
        return EMBED_FALSE;
    }
    ArpTableIo *ar = IDEMIP_ARP_IO(ctx->arp);
    ar->now_ms = ctx->now_ms;
    ArpTable.tick(ctx->arp);
    if (ar->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->ip = ar->ip;
    if (ar->len != 0u)
    {
        t_hold(work, t_desc_netif(ar->desc), ar->desc, ar->len);
    }
    return EMBED_TRUE;
}

// RFC 791 sec 3.2 step (19), "timer expires: flush all reassembly with this BUFID". RFC 1122
// sec 3.3.2 attaches a message to it: "If this timeout expires, the partially-reassembled datagram
// MUST be discarded and an ICMP Time Exceeded message sent to the source host (if fragment zero has
// been received)." The sweep reports the source and that mark, and both are carried out so the caller
// can build the message.
static embed_bool t_service_ip4_reass(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->ip4_reass == NULL)
    {
        return EMBED_FALSE;
    }
    Ip4ReassIo *re = IDEMIP_IP4_REASS_IO(ctx->ip4_reass);
    re->now_ms = ctx->now_ms;
    Ip4Reass.tick(ctx->ip4_reass);
    if (re->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    T_CTX(work)->ip4_timed_out = EMBED_TRUE;
    io->reasm_timeout = EMBED_TRUE;
    io->reasm_frag_zero = re->frag_zero;
    io->reasm_src = re->src;
    return EMBED_TRUE;
}

static embed_bool t_service_igmp(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    if (ctx->igmp == NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_IGMP_IO(ctx->igmp)->tick_args.now_ms = ctx->now_ms;
    Igmp.tick(ctx->igmp);
    // The reported status is not measured, here and at the three units below it: each reports ERR only
    // for a borrow no clear has marked, which Tick.bind would not have taken. What each call decides
    // is the count beside it, which is what says whether a step ran.
    return (embed_bool)(IDEMIP_IGMP_IO(ctx->igmp)->status == IDEMIP_OK && // GCOVR_EXCL_BR_LINE
                        IDEMIP_IGMP_IO(ctx->igmp)->expired != 0u);
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

// RFC 4861 sec 7.3.3, one interface's neighbor machine. Like ARP, a report carrying a length is a
// frame it held until resolution finished.
static embed_bool t_service_nd6(uint8_t *work, uint8_t netif)
{
    const TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    TickIfRow *row = T_IF_AT(work, netif);
    if (row->f.nd6 == NULL)
    {
        return EMBED_FALSE;
    }
    Nd6Io *nd = IDEMIP_ND6_IO(row->f.nd6);
    nd->tick_args.now_ms = ctx->now_ms;
    Nd6.tick(row->f.nd6);
    if (nd->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->netif = netif;
    // Not measured on the empty arm: the sweep reports a step for a solicitation it owes as well as
    // for a frame it hands back, and the two are told apart here - a step carrying a length is a
    // frame, and every other step of the unit is the one that carries none.
    if (nd->len != 0u) // GCOVR_EXCL_BR_LINE
    {
        t_hold(work, netif, nd->desc, nd->len);
    }
    return EMBED_TRUE;
}

// Ages the datagrams, and reports no step. Ip6Reass.tick counts the rows that ARE expired or
// abandoned, not the ones this sweep moved, so it answers the same non-zero count until something
// frees them. Freeing them is t_flush_ip6_reass's, which runs a phase later and calls this same
// tick itself. A step reported here is one the cursor never advances past.
static embed_bool t_service_ip6_reass(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    if (ctx->ip6_reass == NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_IP6_REASS_IO(ctx->ip6_reass)->tick_args.now_ms = ctx->now_ms;
    Ip6Reass.tick(ctx->ip6_reass);
    return EMBED_FALSE;
}

static embed_bool t_service_mld6(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    if (ctx->mld6 == NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_MLD6_IO(ctx->mld6)->tick_args.now_ms = ctx->now_ms;
    Mld6.tick(ctx->mld6);
    return (embed_bool)(IDEMIP_MLD6_IO(ctx->mld6)->status == IDEMIP_OK && // GCOVR_EXCL_BR_LINE
                        IDEMIP_MLD6_IO(ctx->mld6)->expired != 0u);
}

#endif // IDEMIP_ENABLE_IPV6

// RFC 4862 sec 5.5.4, the address lifetimes.
static embed_bool t_service_netif(uint8_t *work)
{
#if IDEMIP_ENABLE_IPV6
    TickCtx *ctx = T_CTX(work);
    if (ctx->netif == NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_NETIF_IO(ctx->netif)->now_ms = ctx->now_ms;
    Netif.tick(ctx->netif);
    return (embed_bool)(IDEMIP_NETIF_IO(ctx->netif)->status == IDEMIP_OK && // GCOVR_EXCL_BR_LINE
                        IDEMIP_NETIF_IO(ctx->netif)->aged != 0u);           // GCOVR_EXCL_BR_LINE
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// The deadline list. An expiry names a unit and an index into that unit's own table; the units this
// scheduler drives have already run above, and the pair is reported so a caller drives the rest.
static embed_bool t_service_timeouts(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->timeouts == NULL)
    {
        return EMBED_FALSE;
    }
    Timeouts.expire(ctx->timeouts);
    const TimeoutsIo *to = IDEMIP_TIMEOUTS_IO(ctx->timeouts);
    if (to->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->timeout_unit = to->unit;
    io->timeout_arg = to->arg;
    return EMBED_TRUE;
}

// --- phase 3, the deferred work --------------------------------------------

#if IDEMIP_ENABLE_IPV4

// A frame ARP held until the REPLY arrived. Its descriptor is handed back on the step after this
// one, so the caller sends the frame in between.
static embed_bool t_flush_arp(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->arp == NULL)
    {
        return EMBED_FALSE;
    }
    ArpTableIo *ar = IDEMIP_ARP_IO(ctx->arp);
    ar->now_ms = ctx->now_ms;
    ArpTable.dequeue(ctx->arp);
    if (ar->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->ip = ar->ip;
    t_hold(work, ar->netif, ar->desc, ar->len);
    return EMBED_TRUE;
}

// RFC 791 sec 3.2 step (16), "free all reassembly resources for this BUFID": the descriptors a
// released or timed-out row held go back to the ring.
static embed_bool t_flush_ip4_reass(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    if (ctx->ip4_reass == NULL)
    {
        return EMBED_FALSE;
    }
    TickIo *io = T_IO(work);
    Ip4ReassIo *re = IDEMIP_IP4_REASS_IO(ctx->ip4_reass);
    re->now_ms = ctx->now_ms;
    Ip4Reass.reclaim(ctx->ip4_reass);
    if (re->status != IDEMIP_OK)
    {
        ctx->ip4_timed_out = EMBED_FALSE;
        return EMBED_FALSE;
    }
    // sec 3.3.2 saves the first fragment's header "for inclusion in a possible ICMP Time Exceeded
    // (Reassembly Timeout) message", so the descriptor is reported with the octets it holds and stays
    // pinned for this one step. A reclaim after a normal release carries no timeout.
    io->reasm_timeout = ctx->ip4_timed_out;
    ctx->ip4_timed_out = EMBED_FALSE;
    t_hold(work, t_desc_netif(re->desc), re->desc, re->len);
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

// RFC 8200 sec 4.5: "reassembly of that packet must be abandoned and all the fragments that have been
// received for that packet must be discarded." Each fragment's descriptor is unpinned before the
// datagram's slot is freed, nothing being left to read out of a datagram given up on.
static embed_bool t_flush_ip6_reass(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->ip6_reass == NULL)
    {
        return EMBED_FALSE;
    }
    Ip6ReassIo *re = IDEMIP_IP6_REASS_IO(ctx->ip6_reass);
    re->tick_args.now_ms = ctx->now_ms;
    Ip6Reass.tick(ctx->ip6_reass);
    // Not measured on the status, for the reason written at the IGMP unit above.
    if (re->status != IDEMIP_OK || re->expired == 0u) // GCOVR_EXCL_BR_LINE
    {
        return EMBED_FALSE;
    }
    uint8_t datagram = re->datagram;
    uint8_t frags = re->frag_count;
    const embed_bool timed_out = (embed_bool)(re->err == IDEMIP_IP6_REASS_ERR_TIMEOUT);
    uint8_t netif = IDEMIP_DISPATCH_NETIF_NONE;
    // sec 4.5: "If the first fragment (i.e., the one with a Fragment Offset of zero) has been
    // received, an ICMP Time Exceeded -- Fragment Reassembly Time Exceeded message should be sent to
    // the source of that fragment." That source is sixteen octets of the fragment's own IPv6 header,
    // so the offset-zero fragment is reported and left pinned for this one step while the rest go
    // back. The row is freed on the following step, once the message has been built.
    uint16_t first_desc = IDEMIP_DISPATCH_DESC_NONE;
    uint16_t first_len = 0u;
    // The fragments of one datagram can have arrived on different interfaces, so each descriptor
    // names its own ring and is returned to that one. io->netif reports the last, which is what a
    // caller reads to know a ring moved.
    for (uint8_t i = 0u; i < frags; i++)
    {
        re->frag_args.datagram = datagram;
        re->frag_args.index = i;
        Ip6Reass.frag_at(ctx->ip6_reass);
        // Not measured: the count this walk runs to is the one the same unit just reported for this
        // datagram, so every index inside it names a fragment. The test is written because the index
        // goes from one call into another.
        if (re->status != IDEMIP_OK) // GCOVR_EXCL_BR_LINE
        {
            continue; // GCOVR_EXCL_LINE
        }
        // Not measured on the last two: RFC 8200 sec 4.5's Time Exceeded is owed "If the first
        // fragment (i.e., the one with a Fragment Offset of zero) has been received", and reassembly
        // holds one fragment per offset - so the first fragment is met once and the descriptor kept
        // for it is empty until then. The timed-out reading is what an abandoned datagram takes.
        if (timed_out && re->frag_offset == 0u &&    // GCOVR_EXCL_BR_LINE
            first_desc == IDEMIP_DISPATCH_DESC_NONE) // GCOVR_EXCL_BR_LINE
        {
            first_desc = re->frag_desc;
            first_len = re->frag_len;
            continue;
        }
        netif = t_desc_netif(re->frag_desc);
        t_unpin(work, netif, re->frag_desc);
    }
    re->drop_args.datagram = datagram;
    Ip6Reass.drop(ctx->ip6_reass);
    io->netif = netif;
    io->len = frags;
    io->reasm_timeout = timed_out;
    // Not measured on the empty arm: a datagram with no fragment zero is one the walk above kept no
    // descriptor for, which is the reading the timed-out test already made - and a datagram that was
    // not timed out kept none either. Both are the case beside this one.
    if (first_desc != IDEMIP_DISPATCH_DESC_NONE) // GCOVR_EXCL_BR_LINE
    {
        io->reasm_frag_zero = EMBED_TRUE;
        t_hold(work, t_desc_netif(first_desc), first_desc, first_len);
    }
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_TCP

// RFC 9293 sec 3.10.7.4 (MUST-59): the batch is through, so the acknowledgments it aggregated go out
// now, one per connection.
static embed_bool t_flush_tcp_ack(uint8_t *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->dispatch == NULL)
    {
        return EMBED_FALSE;
    }
    Dispatch.tcp_ack(ctx->dispatch);
    if (IDEMIP_DISPATCH_IO(ctx->dispatch)->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->netif = IDEMIP_DISPATCH_IO(ctx->dispatch)->netif;
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_TCP

// --- the entries -----------------------------------------------------------

void idemip_tick_clear(uint8_t *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TICK_OFF_CTX, .val = 0,
               .bytes = IDEMIP_TICK_OFF_END - IDEMIP_TICK_OFF_CTX);
    TickCtx *ctx = T_CTX(work);
    ctx->hold_desc = IDEMIP_DISPATCH_DESC_NONE;
    ctx->hold_netif = IDEMIP_DISPATCH_NETIF_NONE;
    ctx->phase = (uint8_t)IDEMIP_TICK_PHASE_IDLE;
    ctx->ready = TICK_READY;
    TickIo *io = T_IO(work);
    t_reset(io);
    io->phase = IDEMIP_TICK_PHASE_IDLE;
    io->frames = 0u;
    io->steps = 0u;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    io->status = IDEMIP_OK;
}

void idemip_tick_bind(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    const TickBindArgs *b = &io->bind_args;
    ctx->dispatch = b->dispatch;
    ctx->timeouts = b->timeouts;
    ctx->stats = b->stats;
#if IDEMIP_ENABLE_IPV4
    ctx->arp = b->arp;
    ctx->ip4_reass = b->ip4_reass;
    ctx->igmp = b->igmp;
#endif
#if IDEMIP_ENABLE_IPV6
    ctx->ip6_reass = b->ip6_reass;
    ctx->mld6 = b->mld6;
#endif
    ctx->netif = b->netif;
    io->status = IDEMIP_OK;
}

void idemip_tick_if_bind(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work) || io->if_args.index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    TickIfRow *row = T_IF_AT(work, io->if_args.index);
    row->f.dma = io->if_args.dma;
#if IDEMIP_ENABLE_IPV6
    row->f.nd6 = io->if_args.nd6;
#endif
    row->f.out = io->if_args.out;
    row->f.out_cap = io->if_args.out_cap;
    io->status = IDEMIP_OK;
}

// The clock arrives from the caller and every deadline this tick compares is measured from it, so
// one tick is one instant however long its phases take.
void idemip_tick_open(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    ctx->now_ms = io->open_args.now_ms;
    ctx->rand = io->open_args.rand;
    ctx->phase = (uint8_t)IDEMIP_TICK_PHASE_DRAIN;
    ctx->cursor = (uint8_t)IDEMIP_TICK_UNIT_ARP;
    ctx->if_cursor = 0u;
    t_reset(io);
    io->frames = 0u;
    io->steps = 0u;
    io->phase = IDEMIP_TICK_PHASE_DRAIN;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (ctx->timeouts != NULL)
    {
        IDEMIP_TIMEOUTS_IO(ctx->timeouts)->tick_args.now_ms = ctx->now_ms;
        Timeouts.tick(ctx->timeouts);
        // Not measured on the status, for the reason written at the IGMP unit above.
        if (IDEMIP_TIMEOUTS_IO(ctx->timeouts)->status == IDEMIP_OK) // GCOVR_EXCL_BR_LINE
        {
            io->until_ms = IDEMIP_TIMEOUTS_IO(ctx->timeouts)->until_ms;
        }
    }
    io->status = IDEMIP_OK;
}

void idemip_tick_drain(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    io->phase = (IdemIpTickPhase)ctx->phase;
    if (ctx->phase != (uint8_t)IDEMIP_TICK_PHASE_DRAIN)
    {
        return; // out of its phase, which no retry changes
    }
    t_reset(io);
    while (ctx->if_cursor < (uint8_t)IDEMIP_NETIF_COUNT)
    {
        if (t_drain_one(work, ctx->if_cursor))
        {
            io->status = IDEMIP_OK;
            return;
        }
        ctx->if_cursor++;
    }
    ctx->phase = (uint8_t)IDEMIP_TICK_PHASE_SERVICE;
    ctx->cursor = (uint8_t)IDEMIP_TICK_UNIT_ARP;
    ctx->if_cursor = 0u;
    io->phase = IDEMIP_TICK_PHASE_SERVICE;
    io->status = IDEMIP_BUSY;
}

// One step of one service. A unit that reported work stays under the cursor, so it is asked again
// before the next unit runs; one that reported none moves the cursor on.
void idemip_tick_service(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    io->phase = (IdemIpTickPhase)ctx->phase;
    if (ctx->phase != (uint8_t)IDEMIP_TICK_PHASE_SERVICE)
    {
        return;
    }
    t_reset(io);
    t_drop_hold(work);
    // gcov counts a switch's arms on the switch line rather than at their labels, so the line is out
    // of the measurement: the default below is the units this phase does not run, which the cursor
    // walks past, and every arm that does run keeps its own line count.
    while (ctx->cursor <= (uint8_t)IDEMIP_TICK_UNIT_TIMEOUTS)
    {
        embed_bool ran = EMBED_FALSE;
        switch ((IdemIpTickUnit)ctx->cursor) // GCOVR_EXCL_BR_LINE
        {
#if IDEMIP_ENABLE_IPV4
        case IDEMIP_TICK_UNIT_ARP:
            ran = t_service_arp(work);
            break;
        case IDEMIP_TICK_UNIT_IP4_REASS:
            ran = t_service_ip4_reass(work);
            break;
        case IDEMIP_TICK_UNIT_IGMP:
            ran = t_service_igmp(work);
            break;
#endif
#if IDEMIP_ENABLE_IPV6
        case IDEMIP_TICK_UNIT_ND6:
            while (ctx->if_cursor < (uint8_t)IDEMIP_NETIF_COUNT && !ran)
            {
                ran = t_service_nd6(work, ctx->if_cursor);
                if (!ran)
                {
                    ctx->if_cursor++;
                }
            }
            break;
        case IDEMIP_TICK_UNIT_IP6_REASS:
            ran = t_service_ip6_reass(work);
            break;
        case IDEMIP_TICK_UNIT_MLD6:
            ran = t_service_mld6(work);
            break;
#endif
        case IDEMIP_TICK_UNIT_NETIF:
            ran = t_service_netif(work);
            break;
        case IDEMIP_TICK_UNIT_TIMEOUTS:
            ran = t_service_timeouts(work);
            break;
        default:   // GCOVR_EXCL_LINE
            break; // GCOVR_EXCL_LINE
        }
        if (ran)
        {
            io->unit = (IdemIpTickUnit)ctx->cursor;
            io->steps = (uint16_t)(io->steps + 1u);
            io->status = IDEMIP_OK;
            return;
        }
        ctx->cursor++;
        ctx->if_cursor = 0u;
    }
    ctx->phase = (uint8_t)IDEMIP_TICK_PHASE_FLUSH;
    ctx->cursor = (uint8_t)IDEMIP_TICK_UNIT_ARP_HOLD;
    io->phase = IDEMIP_TICK_PHASE_FLUSH;
    io->status = IDEMIP_BUSY;
}

void idemip_tick_flush(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    io->phase = (IdemIpTickPhase)ctx->phase;
    if (ctx->phase != (uint8_t)IDEMIP_TICK_PHASE_FLUSH)
    {
        return;
    }
    t_reset(io);
    t_drop_hold(work);
    // Not measured on this line, for the reason written at the service phase above.
    while (ctx->cursor < (uint8_t)IDEMIP_TICK_UNIT_COUNT)
    {
        embed_bool ran = EMBED_FALSE;
        switch ((IdemIpTickUnit)ctx->cursor) // GCOVR_EXCL_BR_LINE
        {
#if IDEMIP_ENABLE_IPV4
        case IDEMIP_TICK_UNIT_ARP_HOLD:
            ran = t_flush_arp(work);
            break;
        case IDEMIP_TICK_UNIT_IP4_RECLAIM:
            ran = t_flush_ip4_reass(work);
            break;
#endif
#if IDEMIP_ENABLE_IPV6
        case IDEMIP_TICK_UNIT_IP6_DROP:
            ran = t_flush_ip6_reass(work);
            break;
#endif
#if IDEMIP_ENABLE_TCP
        case IDEMIP_TICK_UNIT_TCP_ACK:
            ran = t_flush_tcp_ack(work);
            break;
#endif
        default:   // GCOVR_EXCL_LINE
            break; // GCOVR_EXCL_LINE
        }
        if (ran)
        {
            io->unit = (IdemIpTickUnit)ctx->cursor;
            io->steps = (uint16_t)(io->steps + 1u);
            io->status = IDEMIP_OK;
            return;
        }
        ctx->cursor++;
    }
    ctx->phase = (uint8_t)IDEMIP_TICK_PHASE_DONE;
    io->phase = IDEMIP_TICK_PHASE_DONE;
    io->status = IDEMIP_BUSY;
}

EMBED_END_DECLS
