// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocol.c
 * @brief Layer 4 (Transport) - the user/TCP interface and its event handlers. See protocol.h.
 *
 * Every raw stack callback here runs in the own task context of the stack. They are NOT hardware ISRs. Thus the queue
 * send is the ordinary form with timeout=0, and not the from-ISR form.
 *
 * The producer (recv callback) writes payload bytes into the ring of the connection, and then moves the head forward.
 * The consumer (worker) reads at the tail and advances the tail. The ring is MMgr's memoria_anularis, and its two
 * indices are atomic words. The release store of the head publishes the writes of the producer, and the acquire load of
 * the consumer sees them.
 */

#include "protocol.h"
#include "../../net_addr/net_addr.h" // The stack address as a protocore_ip, from protocore_net_addr_to_ip().
#include "../lower/lower.h"          // Every call into the stack below goes through the seam.
#include "../server/server.h"        // protocore_tcp_listener_post: the listener of the connection posts the event.
#include "config/platform/platform.h"
#include "network_drivers/transport/tcp/common/common.h" // TcpConn and conn_pool: the connections of this engine.
#include "proximus_operor/proximus_operor.h"             // The unaligned v6 address load (proxim.read).
#include "server/clock/clock.h"                          // protocore_millis() pluggable monotonic clock
#include "server/core/worker/worker.h"                   // the persistent end that holds the state of this module

#include "server/core/worker/worker.h" // Workers.wake() - resume a paced send when the window drains

EMBED_STATIC_ASSERT(MMGR_RING_POW2(RX_BUF_SIZE), "RX_BUF_SIZE must be a power of two: a ring index wraps with a mask");

TcpConn conn_pool[CONN_POOL_SLOTS] PROTOCORE_POOL_PLACEMENT;
const TcpSecureLayer *protocore_tcp_secure_layer;
mmgr_ring protocore_conn_slots;
static embed_u8 s_conn_slots_bytes[1]; // the entry ring moves no bytes; it exists only for its loculi
embed_u32 protocore_ap_ip = 0;

/**
 * @brief The pool's compile-time storage.
 */
struct ConnPoolStorage
{
#if PROTOCORE_ENABLE_OBSERVABILITY
    embed_atomic_u32 ctr[9]; ///< one per protocore_conn_reason, indexed by the reason itself
#endif
    embed_u32 conn_timeout_ms; ///< the idle deadline the sweep measures against; init loads it
#if PROTOCORE_ENABLE_OBSERVABILITY
    protocore_conn_event_cb event_cb; ///< the installed observer
#endif
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define CONN_POOL_OFF_CTX 0u
EMBED_STATIC_ASSERT(CONN_POOL_OFF_CTX + EMBED_SIZEOF(struct ConnPoolStorage) <= PROTOCORE_CONN_POOL_BORROW,
                    "PROTOCORE_CONN_POOL_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define CONN_POOL_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct ConnPoolStorage *)(const void *)((w) + CONN_POOL_OFF_CTX),                     \
        default: (struct ConnPoolStorage *)(void *)((w) + CONN_POOL_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_CONN_POOL_BORROW persistent bytes
} ConnPoolOwnCtx;
static ConnPoolOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(conn_pool_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_CONN_POOL_BORROW));
LocusCarcerum(conn_pool_span_site, MMGR_MINIMUM_SECURITY(conn_pool_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_conn_pool_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&conn_pool_span_site.conn_pool_span_cells,
                                                                PROTOCORE_CONN_POOL_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        CONN_POOL_CTX(s_own.borrow)->conn_timeout_ms = CONN_TIMEOUT_MS;
    }
    return s_own.borrow;
}

// ---------------------------------------------------------------------------
// Observability - event hook and lock-free counters
// ---------------------------------------------------------------------------
// Zero cost when off. The macros expand to nothing, and the preprocessor drops their arguments with
// no parse. That includes the reason names that exist only with the feature.
#if PROTOCORE_ENABLE_OBSERVABILITY

// The counters use relaxed atomics. The callback context of the stack and the workers both increment them. Thus the
// increments must not tear, but nothing orders other operations against them.
void protocore_conn_pool_obs_bump(embed_u8 *work)
{
    // DRAINED is gauge-only: the close reason that entered the dwell was already counted.
    if (ConnPoolV.obs.reason != PROTOCORE_CONN_R_DRAINED)
    {
        EMBED_CALL(embed_atomic_u32_table.fetch_add, EmbedAtomicU32FetchAddCfg,
                   .word = &CONN_POOL_CTX(work)->ctr[ConnPoolV.obs.reason], .value = 1);
    }
}

// Install the observer that a call carries. Null unregisters.
void protocore_conn_pool_on_event(embed_u8 *work)
{
    CONN_POOL_CTX(work)->event_cb = ConnPoolV.obs.event_cb_in;
}

void protocore_conn_pool_counters_get(embed_u8 *work)
{
    protocore_conn_counters c;
    c.accepts = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                           .word = &CONN_POOL_CTX(work)->ctr[PROTOCORE_CONN_R_ACCEPT]);
    c.closes_remote = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                 .word = &CONN_POOL_CTX(work)->ctr[PROTOCORE_CONN_R_CLOSE_REMOTE]);
    c.closes_local = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                .word = &CONN_POOL_CTX(work)->ctr[PROTOCORE_CONN_R_CLOSE_LOCAL]);
    c.closes_error = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                .word = &CONN_POOL_CTX(work)->ctr[PROTOCORE_CONN_R_ERROR]);
    c.closes_timeout = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                  .word = &CONN_POOL_CTX(work)->ctr[PROTOCORE_CONN_R_TIMEOUT]);
    c.closes_abort = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                .word = &CONN_POOL_CTX(work)->ctr[PROTOCORE_CONN_R_ABORT]);
    c.backpressure = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                .word = &CONN_POOL_CTX(work)->ctr[PROTOCORE_CONN_R_BACKPRESSURE]);
    c.defer_drops = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                               .word = &CONN_POOL_CTX(work)->ctr[PROTOCORE_CONN_R_DEFER_DROP]);
    // Derived from the pool on each read. Thus it cannot drift from the real connection states.
    c.closing_gauge = 0;
    for (int i = 0; i < MAX_CONNS; i++)
    {
        if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[i].state) == CONN_CLOSING)
        {
            c.closing_gauge++;
        }
    }
    ConnPoolV.obs.counters = c;
}

void protocore_conn_pool_counters_reset(embed_u8 *work)
{
    for (int i = 0; i < 9; i++)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &CONN_POOL_CTX(work)->ctr[i],
                   .value = 0);
    }
}

// A real state transition: bump the reason counter and fire the callback.
void protocore_conn_pool_obs_transition(embed_u8 *work)
{
    protocore_conn_pool_obs_bump(work);
    if (CONN_POOL_CTX(work)->event_cb != EMBED_NULL)
    {
        CONN_POOL_CTX(work)->event_cb(ConnPoolV.slot, ConnPoolV.obs.olds, ConnPoolV.obs.news, ConnPoolV.obs.reason);
    }
}

// A non-transition notice (backpressure / defer-drop): bump and fire with old == new.
void protocore_conn_pool_obs_notice(embed_u8 *work)
{
    protocore_conn_pool_obs_bump(work);
    if (CONN_POOL_CTX(work)->event_cb != EMBED_NULL)
    {
        CONN_POOL_CTX(work)->event_cb(ConnPoolV.slot, ConnPoolV.st, ConnPoolV.st, ConnPoolV.obs.reason);
    }
}

void protocore_obs_transition(embed_u8 slot, ConnState olds, ConnState news, protocore_conn_reason reason)
{
    ConnPoolV.slot = slot;
    ConnPoolV.obs.olds = olds;
    ConnPoolV.obs.news = news;
    ConnPoolV.obs.reason = reason;
    protocore_conn_pool_obs_transition(protocore_conn_pool_span());
}

void protocore_obs_notice(embed_u8 slot, ConnState st, protocore_conn_reason reason)
{
    ConnPoolV.slot = slot;
    ConnPoolV.st = st;
    ConnPoolV.obs.reason = reason;
    protocore_conn_pool_obs_notice(protocore_conn_pool_span());
}
#endif // PROTOCORE_ENABLE_OBSERVABILITY

// ---------------------------------------------------------------------------
// Connection state
// ---------------------------------------------------------------------------

// The only place that writes the lifecycle state of a connection. It keeps the free bitmask in step with the atomic
// state. Publish that a connection is free only AFTER the release store to CONN_FREE, because the caller already
// cleaned it. Reserve it BEFORE the store to each non-free state. Thus a concurrent allocator never picks a connection
// in the middle of a claim.
//
// The bit ops are atomic, because the stack callbacks and the worker both write CONN_FREE.
static void conn_state_store(embed_u8 slot, ConnState st)
{
    // Bound every write to the real array size. Thus the setter is memory-safe on its own, and does not need a caller
    // that never indexes past the end.
    if (slot >= CONN_POOL_SLOTS)
    {
        return;
    }
#if PROTOCORE_INTERNAL_SLOTS > 0
    // Reserved internal entries are not a part of the accept pool, and the allocator never gives them out. Thus they
    // carry state, but no bitmask bit.
    if (slot >= MAX_CONNS)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state, .value = st);
        return;
    }
#endif
    if (st == CONN_FREE)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state, .value = st);
        EMBED_CALL(anularis.loculus_drop, AnularisCfg, .ring = &protocore_conn_slots, .index = slot);
    }
    else
    {
        // A connection that moves between two live states already holds its loculus, and this refusal tells that.
        (void)EMBED_CALL(anularis.loculus_hold, AnularisCfg, .ring = &protocore_conn_slots, .index = slot,
                         .src = conn_pool[slot].rx_buffer, .bytes = RX_BUF_SIZE);
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state, .value = st);
    }
}

void protocore_conn_pool_set_state(const embed_u8 *work)
{
    (void)work;
    conn_state_store(ConnPoolV.slot, ConnPoolV.st);
}

// The stack task sets a state from its callbacks while the worker writes ConnPoolV for its own calls. Thus the setter
// takes its operands as parameters, and writes no member of ConnPoolV.
static void protocore_conn_set_state(embed_u8 slot, ConnState st)
{
    conn_state_store(slot, st);
}

EMBED_STATIC_ASSERT(EVT_DISCONNECT != 0 && EVT_ERROR != 0, "0 in TcpConn::end is a connection that did not end");

// How the connection on entry @p slot ended, or 0.
static embed_u32 conn_end_of(embed_u8 slot)
{
    return EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[slot].end);
}

static void conn_end_set(embed_u8 slot, embed_u32 end)
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].end, .value = end);
}

// End the connection on entry @p slot, and wake its worker. The first end stands, and a later one changes nothing. The
// caller posted each event of the connection before this call, and no task posts one after it.
static void conn_ended(embed_u8 slot, EvtType end)
{
    if (conn_end_of(slot) == 0u)
    {
        conn_end_set(slot, end);
        protocore_workers_wake_id(conn_pool[slot].owner);
    }
}

// Free entry @p slot, unless its connection ended. The worker then frees it, after the protocol heard of the end
// (protocore_conn_pool_end). The caller detached the block first. Thus no task posts another event for the connection.
static void conn_free_unless_ended(embed_u8 slot)
{
    if (conn_end_of(slot) == 0u)
    {
        protocore_conn_set_state(slot, CONN_FREE);
    }
}

// The first free connection, as one ctz on the bitmask. Reports -1 when the pool is full. It must be free AND have no
// hold. A connection whose bytes the wire still uses is not available, also when its state says free.
embed_i32 protocore_conn_pool_free_slot(void)
{
    embed_word accept_slots = ~(embed_word)0u;
    if (MAX_CONNS < EMBED_WORD_BITS)
    {
        accept_slots = ((embed_word)1u << MAX_CONNS) - 1u;
    }
    const embed_word ready = EMBED_CALL(anularis.loculus_ready, AnularisCfg, .ring = &protocore_conn_slots);
    return (embed_i32)EMBED_CALL(anularis.loculus_next, AnularisCfg, .mask = ready & accept_slots);
}

void protocore_conn_pool_alloc_free(const embed_u8 *work)
{
    (void)work;
    ConnPoolV.i32 = protocore_conn_pool_free_slot();
}

void protocore_conn_pool_set_state_at(embed_u8 slot, ConnState st)
{
    conn_state_store(slot, st);
}

void protocore_conn_pool_timeout_ms(embed_u8 *work)
{
    ConnPoolV.u32 = CONN_POOL_CTX(work)->conn_timeout_ms;
}

// ---------------------------------------------------------------------------
// Connection output - the single send/flush/close path for every higher layer
// ---------------------------------------------------------------------------
// Presentation and application code never call the stack directly. They hand bytes to this layer,
// which decides whether they go out as plaintext or through the TLS record layer.

// The write target is always the own control block of the connection. Thus it cannot disagree with the ingress reads
// that find it in the same way.
void protocore_conn_pool_send(const embed_u8 *work)
{
    (void)work;
    TcpLowerV.op = PROTOCORE_OP_SEND;
    TcpLowerV.slot = ConnPoolV.slot;
    TcpLowerV.pcb = conn_pool[ConnPoolV.slot].pcb;
    TcpLowerV.data = ConnPoolV.io.data;
    TcpLowerV.len = ConnPoolV.io.len;
    TcpLowerV.flush = EMBED_FALSE;
    TcpLower.marshal(protocore_tcp_lower_span());
    ConnPoolV.ok = TcpLowerV.result == PROTOCORE_NET_OK;
}

// Terminal single-shot write: the bytes and their push occur in one round trip into the context of the stack. Thus a
// small response costs one marshal, and not a send and a flush. For a TLS connection, this is the same as send, because
// the record BIO already pushes ciphertext for each record.
void protocore_conn_pool_send_flush(const embed_u8 *work)
{
    (void)work;
    TcpLowerV.op = PROTOCORE_OP_SEND;
    TcpLowerV.slot = ConnPoolV.slot;
    TcpLowerV.pcb = conn_pool[ConnPoolV.slot].pcb;
    TcpLowerV.data = ConnPoolV.io.data;
    TcpLowerV.len = ConnPoolV.io.len;
    TcpLowerV.flush = EMBED_TRUE;
    TcpLower.marshal(protocore_tcp_lower_span());
    ConnPoolV.ok = TcpLowerV.result == PROTOCORE_NET_OK;
}

void protocore_conn_pool_sndbuf(const embed_u8 *work)
{
    (void)work;
    const protocore_pcb *pcb = conn_pool[ConnPoolV.slot].pcb;
    if (pcb == EMBED_NULL)
    {
        ConnPoolV.u16 = 0;
        return;
    }
    embed_u16 avail = protocore_net_sndbuf(pcb);
#if PROTOCORE_ENABLE_TLS
    // Each record adds octets to its text. Thus the security layer gives the count that one send can have.
    if (conn_pool[ConnPoolV.slot].tls)
    {
        // Explicit cast: the count is never above avail
        avail = protocore_tcp_secure_layer != EMBED_NULL ? (embed_u16)protocore_tcp_secure_layer->room(avail) : 0u;
    }
#endif
    ConnPoolV.u16 = avail;
}

void protocore_conn_pool_flush(const embed_u8 *work)
{
    (void)work;
#if PROTOCORE_ENABLE_TLS
    if (conn_pool[ConnPoolV.slot].tls)
    {
        // Each send of the security layer already gave its record to the stack. Thus no octet waits for a flush.
        ConnPoolV.ok = EMBED_TRUE;
        return;
    }
#endif
    TcpLowerV.op = PROTOCORE_OP_OUTPUT;
    TcpLowerV.slot = ConnPoolV.slot;
    TcpLowerV.pcb = conn_pool[ConnPoolV.slot].pcb;
    TcpLowerV.data = EMBED_NULL;
    TcpLowerV.len = 0;
    TcpLowerV.flush = EMBED_FALSE;
    TcpLower.marshal(protocore_tcp_lower_span());
}

// The code sets the DS field where it makes the control block, and not after that. That is the code point of the
// listener at accept, and the server-wide default at connect. RFC 9293 sec 3.9.2 SHLD-23: an application should not
// change the Diffserv field during a connection, because it has no knowledge of individual segments. Thus a
// mid-connection change lands on an arbitrary boundary.

// Reopen the receive window by exactly what the reader took (ack-on-consume). Thus the advertised
// window tracks ring occupancy and a slow consumer cannot overflow it.
void protocore_conn_pool_ack_consumed(const embed_u8 *work)
{
    (void)work;
    if (ConnPoolV.slot >= MAX_CONNS)
    {
        return;
    }
    TcpConn *c = &conn_pool[ConnPoolV.slot];
    // Only the worker that owns the connection calls this, and only it drains the ring. Thus the read of the unacked
    // count has no race. Ack nothing for a connection that does not receive now.
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->state) != CONN_ACTIVE ||
        c->pcb == EMBED_NULL)
    {
        return;
    }
    embed_word consumed = c->rx_unacked;
    if (consumed == 0)
    {
        return;
    }
    c->rx_unacked = 0; // clear first: the marshaled window update is the slow part
    TcpLowerV.op = PROTOCORE_OP_RECVED;
    TcpLowerV.slot = ConnPoolV.slot;
    TcpLowerV.pcb = c->pcb;
    TcpLowerV.data = EMBED_NULL;
    TcpLowerV.len = (embed_u16)consumed;
    TcpLowerV.flush = EMBED_FALSE;
    TcpLower.marshal(protocore_tcp_lower_span());
}

// A raw write of already-encrypted bytes, for a control block without its connection index. The seam owns the context
// choice, and checks again that the block is still bound.
void protocore_conn_pool_raw_send(const embed_u8 *work)
{
    (void)work;
    if (ConnPoolV.pcb == EMBED_NULL)
    {
        ConnPoolV.ok = EMBED_FALSE;
        return;
    }
    TcpLowerV.op = PROTOCORE_OP_RAWSEND;
    TcpLowerV.slot = 0;
    TcpLowerV.pcb = ConnPoolV.pcb;
    TcpLowerV.data = ConnPoolV.io.data;
    TcpLowerV.len = ConnPoolV.io.len;
    TcpLowerV.flush = EMBED_FALSE;
    TcpLower.marshal(protocore_tcp_lower_span());
    ConnPoolV.ok = TcpLowerV.result == PROTOCORE_NET_OK;
}

void protocore_conn_pool_secure_install(const embed_u8 *work)
{
    (void)work;
    protocore_tcp_secure_layer = ConnPoolV.secure;
}

#if PROTOCORE_ENABLE_TLS
// The abort of the security layer of a TLS connection: release the context, with no close_notify.
static void secure_conn_free(embed_u8 slot)
{
    if (conn_pool[slot].tls && protocore_tcp_secure_layer != EMBED_NULL)
    {
        protocore_tcp_secure_layer->conn_free(slot);
    }
}
#endif

// Close the block of connection @p slot. The entry stays taken. False when the entry has no block. The code sees a
// remote FIN, an error and a timeout close at their own sites. Thus this one is only local.
static embed_bool conn_close_block(embed_u8 slot)
{
    if (slot >= MAX_CONNS || conn_pool[slot].pcb == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    TcpConn *const c = &conn_pool[slot];
    protocore_pcb *const pcb = c->pcb;
    // The step reads the state, and does not assume it. A worker, a stack callback and the sweep can all get to the
    // same connection. Thus it can already be in the drain dwell.
#if PROTOCORE_ENABLE_OBSERVABILITY
    // Explicit cast narrows the word, which holds one ConnState value
    const ConnState was = (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->state);
    PROTOCORE_OBS_TRANSITION(slot, was, CONN_FREE, PROTOCORE_CONN_R_CLOSE_LOCAL);
#endif
    // Detach the block before the close. Thus a late callback for this block finds a null arg, and the stack task posts
    // no other event for the connection. The entry stays taken through the close, and goes free after it. Thus no new
    // connection takes the entry while the close runs on it. The close targets the captured block.
    TcpLowerV.pcb = pcb;
    TcpLowerV.slot = slot;
    TcpLower.detach(protocore_tcp_lower_span());
    TcpLowerV.op = PROTOCORE_OP_CLOSE;
    TcpLowerV.pcb = pcb;
    TcpLowerV.slot = slot;
    TcpLowerV.data = EMBED_NULL;
    TcpLowerV.len = 0;
    TcpLowerV.flush = EMBED_FALSE;
    TcpLower.marshal(protocore_tcp_lower_span()); // TLS teardown and FIN, in the stack's context
    c->pcb = EMBED_NULL;
    return EMBED_TRUE;
}

void protocore_conn_pool_close(const embed_u8 *work)
{
    (void)work;
    const embed_u8 slot = ConnPoolV.slot;
    if (conn_close_block(slot))
    {
        conn_free_unless_ended(slot);
    }
}

void protocore_conn_pool_hang_up(const embed_u8 *work)
{
    (void)work;
    // The detach comes first. Thus the stack task posts no event after the end.
    const embed_u8 slot = ConnPoolV.slot;
    if (conn_close_block(slot))
    {
        conn_ended(slot, EVT_DISCONNECT);
    }
}

void protocore_conn_pool_ended(const embed_u8 *work)
{
    (void)work;
    const embed_u8 slot = ConnPoolV.slot;
    const embed_bool own = (embed_bool)(slot < MAX_CONNS && conn_pool[slot].owner == ConnPoolV.life.worker_id);
    // Explicit cast narrows the word, which holds 0 or one EvtType value
    ConnPoolV.u8 = own ? (embed_u8)conn_end_of(slot) : 0u;
}

void protocore_conn_pool_end(const embed_u8 *work)
{
    // The protocol heard of the end, and no event of the connection waits. Thus the entry goes free. The FIN of the
    // peer leaves the block in place. The entry then goes free after the close, which also releases the security
    // context. Each other end took the block, and this call releases the context.
    const TcpConn *const c = &conn_pool[ConnPoolV.slot];
    conn_end_set(c->id, 0u);
    if (c->pcb != EMBED_NULL)
    {
        protocore_conn_pool_close(work);
        return;
    }
#if PROTOCORE_ENABLE_TLS
    secure_conn_free(c->id);
#endif
    protocore_conn_set_state(c->id, CONN_FREE);
}

void protocore_conn_pool_abort_slot(const embed_u8 *work)
{
    (void)work;
    if (ConnPoolV.slot >= MAX_CONNS)
    {
        return;
    }
    TcpConn *c = &conn_pool[ConnPoolV.slot];
    protocore_pcb *pcb = c->pcb;
    if (pcb == EMBED_NULL)
    {
        return;
    }
#if PROTOCORE_ENABLE_OBSERVABILITY
    // Explicit cast narrows the word, which holds one ConnState value
    const ConnState was = (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->state);
    PROTOCORE_OBS_TRANSITION(ConnPoolV.slot, was, CONN_FREE, PROTOCORE_CONN_R_ABORT);
#endif
#if PROTOCORE_ENABLE_TLS
    secure_conn_free(ConnPoolV.slot); // abrupt: free the per-conn context, no close_notify
#endif
    // As in the close above: the detach, then the abort, and the entry goes free after both.
    const embed_u8 slot = ConnPoolV.slot;
    TcpLowerV.pcb = pcb;
    TcpLowerV.slot = slot;
    TcpLower.detach(protocore_tcp_lower_span());
    TcpLowerV.pcb = pcb;
    TcpLowerV.slot = slot;
    TcpLower.abort(protocore_tcp_lower_span());
    c->pcb = EMBED_NULL;
    conn_free_unless_ended(slot);
}

// ---------------------------------------------------------------------------
// The CONN_CLOSING dwell: a graceful close that holds the connection until the peer ACKs
// ---------------------------------------------------------------------------
// These run in the stack's context. So they touch the control block directly.

// Remove the connection, and free its entry.
static void conn_remove_at(embed_u8 slot, protocore_pcb *pcb)
{
    TcpConn *c = &conn_pool[slot];
#if PROTOCORE_ENABLE_TLS
    if (c->tls && protocore_tcp_secure_layer != EMBED_NULL)
    {
        protocore_tcp_secure_layer->conn_end(slot); // close_notify and free the context, in-thread
    }
#endif
    c->pcb = EMBED_NULL;
    if (pcb != EMBED_NULL)
    {
        protocore_net_arg(pcb, EMBED_NULL);
        protocore_net_close(pcb);
    }
    conn_free_unless_ended(slot);
}

void protocore_conn_pool_closing_check_at(embed_u8 slot, protocore_pcb *pcb)
{
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[slot].state) != CONN_CLOSING)
    {
        return;
    }
    // A connection that drops the rest of a request stays until the FIN of the peer, or until the sweep
    if (pcb != EMBED_NULL && (pcb->snd_queuelen != 0 || conn_pool[slot].drops))
    {
        return;
    }
    conn_remove_at(slot, pcb);
    PROTOCORE_OBS_TRANSITION(slot, CONN_CLOSING, CONN_FREE, PROTOCORE_CONN_R_DRAINED);
}

// The start of the dwell for connection @p index. @p drops keeps the read side open for the rest of a request.
static void conn_close_begin(embed_u8 index, embed_bool drops)
{
    if (index >= MAX_CONNS)
    {
        return;
    }
    ConnPoolV.slot = index;
    TcpConn *c = &conn_pool[index];
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->state) !=
        CONN_ACTIVE) // an error during the write can free it
    {
        return;
    }
    protocore_pcb *pcb = c->pcb;
    c->drops = (embed_bool)(drops && pcb != EMBED_NULL && conn_end_of(index) == 0u);
    if (c->drops)
    {
        // The octets of the ring go too. The window opens for them, and the peer can send the rest.
        const embed_word held = EMBED_CALL(anularis.available, AnularisCfg, .ring = &c->rx);
        c->rx_unacked += held;
        ConnPool.ack_consumed(protocore_conn_pool_span());
    }
    c->last_activity_ms = Clock.ms;                // start the dwell clock
    protocore_conn_set_state(c->id, CONN_CLOSING); // release store: the callbacks now see CLOSING
    PROTOCORE_OBS_TRANSITION(ConnPoolV.slot, CONN_ACTIVE, CONN_CLOSING, PROTOCORE_CONN_R_CLOSE_LOCAL);
    // Finalize immediately if the response already drained, else dwell until the sent callback or
    // the sweep reclaims it. The control-block read happens in the stack's context. Thus it marshals.
    TcpLowerV.op = PROTOCORE_OP_CLOSE_CHECK;
    TcpLowerV.slot = ConnPoolV.slot;
    TcpLowerV.pcb = pcb;
    TcpLowerV.data = EMBED_NULL;
    TcpLowerV.len = 0;
    TcpLowerV.flush = EMBED_FALSE;
    TcpLower.marshal(protocore_tcp_lower_span());
}

void protocore_conn_pool_begin_close(const embed_u8 *work)
{
    (void)work;
    conn_close_begin(ConnPoolV.slot, EMBED_FALSE);
}

// RFC 9112 sec 9.6: a server that closes at once, while the client still sends, makes TCP reset the connection. The
// reset can erase the answer before the client reads it. Thus the server reads on and drops what it reads.
void protocore_conn_pool_begin_refuse(const embed_u8 *work)
{
    (void)work;
    conn_close_begin(ConnPoolV.slot, EMBED_TRUE);
}

// Posts @p evt for connection @p slot. The post does not block, and a full queue refuses the event.
//
// The stack task calls this from its callbacks, while the worker writes ConnPoolV and TcpListenerV for its own calls. A
// member that both write can hold the operands of the other task at random. The event then goes to the wrong listener
// or to none, and the worker never gets it. Thus this call passes its operands as parameters.
static embed_bool protocore_conn_enqueue(const TcpConn *slot, const TcpEvt *evt)
{
    const embed_bool posted = protocore_tcp_listener_post(slot->listener_id, evt);
    if (!posted)
    {
        PROTOCORE_OBS_NOTICE(slot->id,
                             EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &slot->state),
                             PROTOCORE_CONN_R_DEFER_DROP);
    }
    return posted;
}

// ---------------------------------------------------------------------------
// Pool lifecycle
// ---------------------------------------------------------------------------

void protocore_conn_pool_init(embed_u8 *work)
{
    CONN_POOL_CTX(work)->conn_timeout_ms = ConnPoolV.life.conn_timeout_ms;
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &protocore_conn_slots, .buf = s_conn_slots_bytes,
                     .capacity = EMBED_SIZEOF(s_conn_slots_bytes), .segment_count = 1u);
    // This runs before a listener accepts. Thus the non-atomic write over the atomic members races nothing. It zeroes
    // each entry in place, because a compound literal puts a whole connection, with its ring, on the stack.
    for (int i = 0; i < MAX_CONNS; i++)
    {
        // The serial goes on. A body or a fetch of a connection before the stop can still hold the last one.
        const embed_u32 serial = conn_pool[i].serial;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &conn_pool[i], .val = 0, .bytes = EMBED_SIZEOF(conn_pool[i]));
        conn_pool[i].serial = serial;
        conn_pool[i].id = (embed_u8)i;
        protocore_conn_set_state((embed_u8)i, CONN_FREE);
    }
    for (int i = 0; i < CONN_POOL_SLOTS; i++)
    {
        (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &conn_pool[i].rx, .buf = conn_pool[i].rx_buffer,
                         .capacity = RX_BUF_SIZE, .segment_count = 1u);
    }
}

// Abort every live connection. The listen control blocks and queues belong to the server half, and the code must remove
// them through it first.
void protocore_conn_pool_stop(const embed_u8 *work)
{
    (void)work;
    for (int i = 0; i < MAX_CONNS; i++)
    {
        // Explicit cast narrows the word, which holds one ConnState value
        const ConnState st =
            (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[i].state);
#if PROTOCORE_ENABLE_TLS
        // The keys of a connection end with it. Otherwise the next connection on this entry opens its first record with
        // the old keys.
        secure_conn_free((embed_u8)i); // explicit cast narrows the index, which is below MAX_CONNS
#endif
        if ((st == CONN_ACTIVE || st == CONN_CLOSING) && conn_pool[i].pcb != EMBED_NULL)
        {
            protocore_pcb *pcb = conn_pool[i].pcb;
            protocore_conn_set_state((embed_u8)i, CONN_FREE);
            conn_pool[i].pcb = EMBED_NULL;
            TcpLowerV.pcb = pcb;
            TcpLowerV.slot = (embed_u8)i;
            TcpLower.detach(protocore_tcp_lower_span());
            TcpLowerV.pcb = pcb;
            TcpLowerV.slot = (embed_u8)i;
            TcpLower.abort(protocore_tcp_lower_span());
            PROTOCORE_OBS_TRANSITION((embed_u8)i, st, CONN_FREE, PROTOCORE_CONN_R_ABORT);
        }
        conn_end_set((embed_u8)i, 0u);
        protocore_conn_set_state((embed_u8)i, CONN_FREE);
        conn_pool[i].pcb = EMBED_NULL;
    }
}

// ---------------------------------------------------------------------------
// The receive ring, and what a pool entry is
// ---------------------------------------------------------------------------
// The transport owns the ring. A layer above drains it only through these, and never indexes the buffer or moves the
// tail itself. The calls that take bytes only move the tail. ack_consumed opens the window again, one time on each
// worker loop. Thus there is no per-byte ACK.
//
// One consumer for each connection: the worker that owns it. Thus nothing locks here. All five pass the work to the
// memoria_anularis ring of the connection, and this layer never writes the ring math again. The calls that drain count
// what they took, toward the next window update.

void protocore_conn_pool_available(const embed_u8 *work)
{
    (void)work;
    TcpConn *c = &conn_pool[ConnPoolV.slot];
    ConnPoolV.n = EMBED_CALL(anularis.available, AnularisCfg, .ring = &c->rx);
}

void protocore_conn_pool_read_byte(const embed_u8 *work)
{
    (void)work;
    TcpConn *c = &conn_pool[ConnPoolV.slot];
    ConnPoolV.ok = EMBED_CALL(anularis.read_byte, AnularisCfg, .ring = &c->rx, .dst = &ConnPoolV.u8);
    if (ConnPoolV.ok)
    {
        c->rx_unacked += 1u;
    }
}

void protocore_conn_pool_peek(const embed_u8 *work)
{
    (void)work;
    TcpConn *c = &conn_pool[ConnPoolV.slot];
    EMBED_CALL(anularis.peek, AnularisCfg, .ring = &c->rx, .dst = ConnPoolV.io.buf, .bytes = ConnPoolV.io.count,
               .offset = ConnPoolV.io.off);
}

void protocore_conn_pool_consume(const embed_u8 *work)
{
    (void)work;
    TcpConn *c = &conn_pool[ConnPoolV.slot];
    EMBED_CALL(anularis.consume, AnularisCfg, .ring = &c->rx, .bytes = ConnPoolV.io.count);
    c->rx_unacked += ConnPoolV.io.count;
}

void protocore_conn_pool_read(const embed_u8 *work)
{
    (void)work;
    TcpConn *c = &conn_pool[ConnPoolV.slot];
    ConnPoolV.n =
        EMBED_CALL(anularis.read, AnularisCfg, .ring = &c->rx, .dst = ConnPoolV.io.buf, .bytes = ConnPoolV.io.cap);
    c->rx_unacked += ConnPoolV.n;
}

void protocore_conn_pool_active(const embed_u8 *work)
{
    (void)work;
    const TcpConn *c = &conn_pool[ConnPoolV.slot];
    ConnPoolV.ok = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->state) == CONN_ACTIVE &&
                   c->pcb != EMBED_NULL;
}

void protocore_conn_pool_iface(const embed_u8 *work)
{
    (void)work;
    ConnPoolV.if_kind = conn_pool[ConnPoolV.slot].iface;
}

void protocore_conn_pool_listener_id(const embed_u8 *work)
{
    (void)work;
    ConnPoolV.u8 = conn_pool[ConnPoolV.slot].listener_id;
}

void protocore_conn_pool_tls(const embed_u8 *work)
{
    (void)work;
    ConnPoolV.ok = conn_pool[ConnPoolV.slot].tls != 0;
}

void protocore_conn_pool_owner(const embed_u8 *work)
{
    (void)work;
    ConnPoolV.u8 = conn_pool[ConnPoolV.slot].owner;
}

void protocore_conn_pool_proto_of(const embed_u8 *work)
{
    (void)work;
    ConnPoolV.proto = conn_pool[ConnPoolV.slot].proto;
}

void protocore_conn_pool_pcb_of(const embed_u8 *work)
{
    (void)work;
    ConnPoolV.pcb = conn_pool[ConnPoolV.slot].pcb;
}

void protocore_conn_pool_active_count(const embed_u8 *work)
{
    (void)work;
    embed_u8 n = 0;
    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn_pool[i].state) == CONN_ACTIVE)
        {
            n++;
        }
    }
    ConnPoolV.u8 = n;
}

void protocore_conn_pool_remote_ip(const embed_u8 *work)
{
    (void)work;
    ConnPoolV.u32 = 0;
    if (ConnPoolV.slot >= MAX_CONNS)
    {
        return;
    }
    const TcpConn *conn = &conn_pool[ConnPoolV.slot];
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn->state) == CONN_ACTIVE &&
        conn->pcb != EMBED_NULL)
    {
        ConnPoolV.u32 = protocore_net_ip4_u32(protocore_net_ip_as_v4(&conn->pcb->remote_ip));
    }
}

void protocore_conn_pool_remote_addr(const embed_u8 *work)
{
    (void)work;
    if (ConnPoolV.out != EMBED_NULL)
    {
        ConnPoolV.out->family = PROTOCORE_IP_NONE;
    }
    if (ConnPoolV.out == EMBED_NULL || ConnPoolV.slot >= MAX_CONNS)
    {
        ConnPoolV.ok = EMBED_FALSE;
        return;
    }
    const TcpConn *conn = &conn_pool[ConnPoolV.slot];
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn->state) != CONN_ACTIVE ||
        conn->pcb == EMBED_NULL)
    {
        ConnPoolV.ok = EMBED_FALSE;
        return;
    }
    protocore_net_addr_to_ip(&conn->pcb->remote_ip, ConnPoolV.out);
    ConnPoolV.u16 = conn->pcb->remote_port;
    ConnPoolV.ok = EMBED_TRUE;
}

// Start the idle timer of a connection again while a response body still pages out. Such a connection streams, or waits
// for a short time on a full send window. It is NOT idle. Thus the sweep must not reap it during the transfer, and
// truncate a body larger than one window. The retransmission timers of the stack remove a dead peer for an in-flight
// response, and abort through the error callback.
void protocore_conn_pool_touch_active(const embed_u8 *work)
{
    (void)work;
    if (ConnPoolV.slot >= MAX_CONNS)
    {
        return;
    }
    TcpConn *c = &conn_pool[ConnPoolV.slot];
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->state) == CONN_ACTIVE)
    {
        c->last_activity_ms = Clock.ms;
    }
}

void protocore_conn_pool_check_timeouts(embed_u8 *work)
{
    embed_u32 now = Clock.ms;
    for (int i = 0; i < MAX_CONNS; i++)
    {
        TcpConn *slot = &conn_pool[i];
        if (slot->owner != ConnPoolV.life.worker_id) // each worker reaps only its own connections
        {
            continue;
        }

        if (conn_end_of(slot->id) != 0u)
        {
            continue; // the connection ended, and the session tells its protocol
        }

        // A graceful close whose peer never ACKs dwells forever. Thus the fixed pool can leak, and this prevents that.
        // The fast path is the sent callback, which finalizes on ACK. This only catches a black-holed peer.
        if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &slot->state) == CONN_CLOSING)
        {
            if ((now - slot->last_activity_ms) < PROTOCORE_CLOSING_TIMEOUT_MS)
            {
                continue;
            }
            protocore_pcb *cpcb = slot->pcb;
            if (slot->drops)
            {
                // The peer sent for the whole bound. The answer is out, or the next sweep aborts the connection.
                slot->drops = EMBED_FALSE;
                slot->last_activity_ms = now;
                TcpLowerV.op = PROTOCORE_OP_CLOSE_CHECK;
                TcpLowerV.slot = slot->id;
                TcpLowerV.pcb = cpcb;
                TcpLowerV.data = EMBED_NULL;
                TcpLowerV.len = 0;
                TcpLowerV.flush = EMBED_FALSE;
                TcpLower.marshal(protocore_tcp_lower_span());
                continue;
            }
            if (cpcb != EMBED_NULL)
            {
                // The dwell ended with data that has no ACK yet. RFC 9293 sec 3.9.1.4 makes that close an abort. Thus
                // this resets, and does not send a FIN. The code frees the TLS context while it still owns the
                // connection, before a release can give it to a new accept.
#if PROTOCORE_ENABLE_TLS
                secure_conn_free(slot->id);
#endif
                TcpLowerV.pcb = cpcb;
                TcpLowerV.slot = slot->id;
                TcpLower.detach(protocore_tcp_lower_span());
                TcpLowerV.pcb = cpcb;
                TcpLowerV.slot = slot->id;
                TcpLower.abort(protocore_tcp_lower_span());
            }
            slot->pcb = EMBED_NULL;
            conn_free_unless_ended(slot->id);
            // The dwell expired; this is not the clean drain DRAINED records, and the counters have
            // to tell them apart.
            PROTOCORE_OBS_TRANSITION((embed_u8)i, CONN_CLOSING, CONN_FREE, PROTOCORE_CONN_R_TIMEOUT);
            continue;
        }

        if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &slot->state) != CONN_ACTIVE)
        {
            continue;
        }
        // The listener of the connection can set its own idle limit, as an SSH port does. Zero takes the limit of the
        // pool.
        const embed_u32 limit_ms = slot->idle_ms != 0u ? slot->idle_ms : CONN_POOL_CTX(work)->conn_timeout_ms;
        if ((now - slot->last_activity_ms) < limit_ms)
        {
            continue;
        }

        // The detach comes BEFORE the abort. Thus a stack callback that fires on the same connection during or after
        // the abort finds a null arg. It then exits, and does not touch freed memory. After the detach, the stack task
        // posts no other event for the connection.
        protocore_pcb *pcb = slot->pcb;
        if (pcb != EMBED_NULL)
        {
            TcpLowerV.pcb = pcb;
            TcpLowerV.slot = slot->id;
            TcpLower.detach(protocore_tcp_lower_span());
            TcpLowerV.pcb = pcb;
            TcpLowerV.slot = slot->id;
            TcpLower.abort(protocore_tcp_lower_span());
        }
        slot->pcb = EMBED_NULL;
        PROTOCORE_OBS_TRANSITION((embed_u8)i, CONN_ACTIVE, CONN_FREE, PROTOCORE_CONN_R_TIMEOUT);
        // The stack task can end the connection before the detach. That end then stands.
        conn_ended(slot->id, EVT_ERROR);
    }
}

// ---------------------------------------------------------------------------
// Event handlers - the callbacks of the stack (RFC 9293 sec 3.10.7 SEGMENT ARRIVES)
// ---------------------------------------------------------------------------
// The stack calls these directly. Thus their shapes are its, not this module's.

protocore_net_err lowlevel_recv_cb(void *arg, protocore_pcb *tpcb, protocore_pbuf *p, protocore_net_err err)
{
    (void)err;
    TcpConn *slot = (TcpConn *)arg;
    if (slot == EMBED_NULL)
    {
        // The pool detached the block, and no entry reads it. The callback takes data and drops it. The FIN of the peer
        // closes the block (RFC 9293 sec 3.10.4 CLOSE in CLOSE-WAIT). If not, a peer that closed first leaves the TCB
        // in CLOSE-WAIT with no owner to close it, and the TCB stays taken.
        if (p == EMBED_NULL)
        {
            protocore_net_close(tpcb);
            return PROTOCORE_NET_OK;
        }
        protocore_net_recved(tpcb, p->tot_len);
        protocore_net_pbuf_free(p);
        return PROTOCORE_NET_OK;
    }

    // In the CONN_CLOSING dwell, the application closed, and reads no more. Thus the data of a segment cannot arrive.
    // Reset to tell that (RFC 9293 sec 3.6.1 SHLD-3), and do not acknowledge it, because an ACK is the promise to
    // deliver it (sec 3.10.7).
    //
    // A null segment is the FIN of the peer, and an empty one carries nothing. Neither is a loss. Thus both only free,
    // and leave the dwell to finalize on the next sent or timeout.
    //
    // A connection with a refused request still reads (RFC 9112 sec 9.6). It drops the data, and the window stays
    // open. The FIN of the peer ends that.
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &slot->state) == CONN_CLOSING)
    {
        if (slot->drops && p != EMBED_NULL)
        {
            protocore_net_recved(tpcb, p->tot_len);
            protocore_net_pbuf_free(p);
            return PROTOCORE_NET_OK;
        }
        if (slot->drops)
        {
            slot->drops = EMBED_FALSE;
            protocore_conn_pool_closing_check_at(slot->id, tpcb);
            return PROTOCORE_NET_OK;
        }
        if (p == EMBED_NULL || p->tot_len == 0)
        {
            if (p != EMBED_NULL)
            {
                protocore_net_pbuf_free(p);
            }
            return PROTOCORE_NET_OK;
        }
        protocore_net_pbuf_free(p);
#if PROTOCORE_ENABLE_TLS
        secure_conn_free(slot->id); // abrupt: no close_notify precedes a reset
#endif
        // Detach the block before the reset. Thus a late callback for this block finds a null arg.
        slot->pcb = EMBED_NULL;
        protocore_net_arg(tpcb, EMBED_NULL);
        protocore_net_abort(tpcb);
        conn_free_unless_ended(slot->id);
        PROTOCORE_OBS_TRANSITION(slot->id, CONN_CLOSING, CONN_FREE, PROTOCORE_CONN_R_ABORT);
        return PROTOCORE_NET_ERR_ABRT;
    }

    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &slot->state) != CONN_ACTIVE)
    {
        return PROTOCORE_NET_ERR_VAL;
    }

    if (p == EMBED_NULL)
    {
        // A null segment is a graceful remote close. The worker consumes the events of the connection first, and then
        // takes its end. Thus the entry stays ACTIVE, with its block, until the worker closes the connection.
        //
        // An entry that this task freed here would go to the next SYN. Then the events that wait for the old
        // connection would act on the new one.
        slot->last_activity_ms = Clock.ms; // The close is progress. Thus the idle sweep does not reap the entry first.
        // The counter records the end of the connection, and its cause, where this task sees it.
        PROTOCORE_OBS_TRANSITION(slot->id, CONN_ACTIVE, CONN_FREE, PROTOCORE_CONN_R_CLOSE_REMOTE);
        conn_ended(slot->id, EVT_DISCONNECT);
        return PROTOCORE_NET_OK;
    }

    // Backpressure with no loss: if the whole segment does not fit the free ring space, refuse it, and do not take
    // ownership. Thus the stack keeps it, and delivers it again after the application drains. Wake the loop to drain. A
    // copy of only the part that fits corrupts bodies larger than the ring. RX_BUF_SIZE must be larger than the largest
    // inbound segment. Thus a full one can fit after a drain.
    if (p->tot_len > EMBED_CALL(anularis.vacant, AnularisCfg, .ring = &slot->rx))
    {
        PROTOCORE_OBS_NOTICE(slot->id, CONN_ACTIVE, PROTOCORE_CONN_R_BACKPRESSURE);
        TcpEvt evt = {EVT_DATA, slot->id, 0}; // wake the loop so it drains the ring
        protocore_conn_enqueue(slot, &evt);
        // Do NOT refresh the idle timer here. The stack delivers a refused segment again on every retransmit until the
        // ring drains. Thus a refresh on a refusal keeps a stuck connection alive forever, and the sweep never reaps
        // it. The code below refreshes the timer only when it accepts data.
        return PROTOCORE_NET_ERR_MEM; // do NOT free the segment: the stack keeps it and redelivers
    }

    slot->last_activity_ms = Clock.ms; // accepted data is progress: refresh the idle timer

    // Move the segment into the ring one chain link at a time. The free-space check above guarantees
    // each link fits, and this is the ring's sole producer.
    for (protocore_pbuf *q = p; q != EMBED_NULL; q = q->next)
    {
        (void)EMBED_CALL(anularis.put, AnularisCfg, .ring = &slot->rx, .src = (const embed_u8 *)q->payload,
                         .bytes = q->len);
    }
    embed_word bytes_copied = p->tot_len; // the whole segment fit, checked above

    // Do NOT open the window again here. ack_consumed() does that while the worker drains. Thus the advertised window
    // follows the fill of the ring. An ack on copy separates the window from the drain. That deadlocks a streamed
    // upload when the ring is smaller than the window of the peer.
    protocore_net_pbuf_free(p);

    if (bytes_copied > 0)
    {
        TcpEvt evt = {EVT_DATA, slot->id, bytes_copied};
        protocore_conn_enqueue(slot, &evt);
    }

    return PROTOCORE_NET_OK;
}

// Refresh the idle timestamp. Thus the sweep does not reap an active sender while its responses are in flight. For a
// connection in the CONN_CLOSING dwell, finalize the close after the peer ACKs all bytes.
protocore_net_err lowlevel_sent_cb(void *arg, protocore_pcb *tpcb, embed_u16 len)
{
    (void)len;
    TcpConn *slot = (TcpConn *)arg;
    if (slot != EMBED_NULL)
    {
        slot->last_activity_ms = Clock.ms;
        if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &slot->state) == CONN_CLOSING)
        {
            // Where the transmit queue drained, this removes the connection and frees its entry.
            protocore_conn_pool_closing_check_at(slot->id, tpcb);
            return PROTOCORE_NET_OK;
        }
        // The send window has space now. Wake the worker that owns the connection. Thus a paced response continues now,
        // and not on the next idle sweep.
        protocore_workers_wake_id(slot->owner);
    }
    return PROTOCORE_NET_OK;
}

// When this fires, the stack already removed the control block. Thus the code must NOT close or abort it here. It only
// drops the pointer of the connection, and ends it with an error. The session layer then resets the protocol state.
void lowlevel_err_cb(void *arg, protocore_net_err err)
{
    (void)err;
    TcpConn *slot = (TcpConn *)arg;
    if (slot == EMBED_NULL)
    {
        return;
    }

    // Explicit cast narrows the word, which holds one ConnState value
    const ConnState old =
        (ConnState)EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &slot->state);
    // The stack freed the block before this call. Thus the entry names no block from here.
    slot->pcb = EMBED_NULL;

    // For the session, a connection with an error in the dwell is already done. Its response is out, and the protocol
    // state is reset. Release the connection, and do not post a close event again.
    if (old == CONN_CLOSING)
    {
        conn_free_unless_ended(slot->id);
        PROTOCORE_OBS_TRANSITION(slot->id, CONN_CLOSING, CONN_FREE, PROTOCORE_CONN_R_DRAINED);
        return;
    }

    // A connection that the FIN of its peer ended keeps that end, and the counter records one end.
    if (conn_end_of(slot->id) != 0u)
    {
        return;
    }
    // The counter records the end of the connection, and its cause, where this task sees it.
    PROTOCORE_OBS_TRANSITION(slot->id, CONN_ACTIVE, CONN_FREE, PROTOCORE_CONN_R_ERROR);
    conn_ended(slot->id, EVT_ERROR);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.

// The same calls that the pool uses internally, published for a caller outside this file. Designated. Thus the position
// of a member in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
ConnPoolVars ConnPoolV;
