// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file server.c
 * @brief Layer 4 (Transport) - the passive OPEN: accept callback and port lifecycle.
 *
 * `listener_accept_cb` is the single stack accept callback for every listener. The PCB
 * user-data holds the listener index, through `protocore_net_arg(listen_pcb, (void*)(embed_address)idx)`.
 * Thus this one function handles all ports, with no lookup table.
 *
 * The definitions of the non-static per-connection callbacks (lowlevel_recv_cb, lowlevel_sent_cb, lowlevel_err_cb) are
 * in protocol/protocol.c, and this file declares them extern. The protocore_conn_enqueue() helper of the protocol
 * engine calls listener_enqueue(), from this file. That indirection breaks the circular header dependency: server.h
 * gets to tcp.h, and protocol.c includes server.h.
 */

#include "server.h"
#include "../../diffserv/diffserv.h" // The DiffServ DSCP mark of accepted connections (no code when off).
#include "../../net_addr/net_addr.h" // The stack address as a protocore_ip, from protocore_net_addr_to_ip().
#include "../lower/lower.h"          // TcpLower.apply_ttl: the TTL of a new pcb.
#include "../protocol/protocol.h"    // ConnPool: the connections that an accept claims.
#include "../tcp.h"                  // The aggregate of the two halves.

#include "config/platform/platform.h" // The queues of the stack, under our names.

#include "network_drivers/transport/tcp/common/common.h" // TcpConn and conn_pool: the connections of an accept.
#include "server/clock/clock.h"                          // The pluggable monotonic clock, protocore_millis().
#include "server/core/worker/worker.h"                   // The persistent end that holds the state of this module.
#include "server/core/worker/worker.h"                   // Workers.wake() wakes the worker task that owns it.

// Listener pool - all storage in BSS.
Listener listener_pool[MAX_LISTENERS] PROTOCORE_POOL_PLACEMENT;

// Per-connection callbacks defined in tcp.c.
extern protocore_net_err lowlevel_recv_cb(void *arg, protocore_pcb *tpcb, protocore_pbuf *p, protocore_net_err err);
extern protocore_net_err lowlevel_sent_cb(void *arg, protocore_pcb *tpcb, embed_u16 len);
extern void lowlevel_err_cb(void *arg, protocore_net_err err);

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_TCP_LISTENER_BORROW persistent bytes
} TcpListenerOwnCtx;
static TcpListenerOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(tcp_listener_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_TCP_LISTENER_BORROW));
LocusCarcerum(tcp_listener_span_site, MMGR_MINIMUM_SECURITY(tcp_listener_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_tcp_listener_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&tcp_listener_span_site.tcp_listener_span_cells,
                                                                PROTOCORE_TCP_LISTENER_BORROW);
    }
    return s_own.borrow;
}

// The add that replaces an active row calls both close steps, above their definitions.
void protocore_tcp_listener_stop(const embed_u8 *work);
void protocore_tcp_listener_stop_dynamic(const embed_u8 *work);

// ---------------------------------------------------------------------------
// The state of the accept side: every bounded table, and the handle to it
// ---------------------------------------------------------------------------

// Global accept-rate-limit state, owned by one instance (internal linkage): the fixed-window
// start and the accept count in the current window. One named owner, unreachable cross-TU.
typedef struct
{
    embed_u32 window_start;
    embed_u16 count;
} AcceptThrottleCtx;

// One bucket of the per-source-IP throttle, keyed by the address it counts.
typedef struct
{
    protocore_ip addr;      ///< source address (family PROTOCORE_IP_NONE marks an empty bucket).
    embed_u32 window_start; ///< millis() at the start of this bucket's current window.
    embed_u16 count;        ///< connections counted from this address in the window.
} IpThrottleBucket;

// Per-source-IP accept-throttle state, owned by one instance (internal linkage): the bounded
// bucket table keyed by source address. One named owner, unreachable from any other TU.
typedef struct
{
    IpThrottleBucket buckets[PROTOCORE_PER_IP_THROTTLE_SLOTS];
} IpThrottleCtx;

// One allowlist rule: a network and the prefix length that bounds it (RFC 4632).
typedef struct
{
    protocore_ip network; ///< network address (family PROTOCORE_IP_V4 / V6; PROTOCORE_IP_NONE marks unused).
    embed_u8 prefix_len;  ///< CIDR prefix length: 0..32 for v4, 0..128 for v6.
} IpAllowRule;

// IP allowlist state, owned by one instance (internal linkage): the CIDR rule table and its
// count (empty = allow all). One named owner, unreachable from any other translation unit.
typedef struct
{
    IpAllowRule rules[PROTOCORE_IP_ALLOWLIST_SLOTS];
    embed_u8 count;
} IpAllowCtx;

#if PROTOCORE_WORKER_COUNT > 1
// Per-worker event queues: each worker drains only its own queue. Thus the connections divide across workers, with no
// shared-queue contention. Static BSS, no heap. Created one time (idempotent) before the first accept can fire.
//
// Per-worker event-queue state, owned by one instance (internal linkage): the static queue control blocks, their
// storage, and the queue handles. One named owner, which other TUs cannot get to.
typedef struct
{
    protocore_platform_queue_ctrl wq_struct[PROTOCORE_WORKER_COUNT];
    embed_u8 wq_storage[PROTOCORE_WORKER_COUNT][EVT_QUEUE_DEPTH * EMBED_SIZEOF(TcpEvt)];
    protocore_platform_queue wq[PROTOCORE_WORKER_COUNT];
} ListenerQueueCtx;
#endif // PROTOCORE_WORKER_COUNT > 1

/**
 * @brief The compile-time storage of the accept side: every bounded table that it keeps.
 *
 * All of it BSS. Thus a listener costs no heap and nothing lands on a task stack.
 */
struct TcpListenerStorage
{
    AcceptThrottleCtx accept; ///< the global fixed-window throttle
    IpThrottleCtx iptt;       ///< the per-source-address bucket table
    IpAllowCtx allow;         ///< the CIDR rule table (RFC 4632)
#if PROTOCORE_WORKER_COUNT > 1
    ListenerQueueCtx lq; ///< the per-worker event queues
#endif
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define TCP_LISTENER_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    TCP_LISTENER_OFF_CTX + EMBED_SIZEOF(struct TcpListenerStorage) <= PROTOCORE_TCP_LISTENER_BORROW,
    "PROTOCORE_TCP_LISTENER_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define TCP_LISTENER_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct TcpListenerStorage *)(const void *)((w) + TCP_LISTENER_OFF_CTX),               \
        default: (struct TcpListenerStorage *)(void *)((w) + TCP_LISTENER_OFF_CTX))

// ---------------------------------------------------------------------------
// Accept-rate throttle (fixed window, global). State persists across accepts.
// Always compiled (unit-testable); used only when the feature is on.
// ---------------------------------------------------------------------------

// EMBED_TRUE where the window of the accept at @p now_ms has budget left. The accept callback runs in the stack task
// while the worker writes TcpListenerV. Thus the call takes the time as a parameter and gives its answer back.
static embed_bool accept_throttle_admits(embed_u8 *work, embed_u32 now_ms)
{
    // Unsigned subtraction wraps correctly across the millis() rollover.
    if ((now_ms - TCP_LISTENER_CTX(work)->accept.window_start) >= PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS)
    {
        TCP_LISTENER_CTX(work)->accept.window_start = now_ms;
        TCP_LISTENER_CTX(work)->accept.count = 0;
    }
    if (TCP_LISTENER_CTX(work)->accept.count >= PROTOCORE_ACCEPT_THROTTLE_MAX)
    {
        return EMBED_FALSE;
    }
    TCP_LISTENER_CTX(work)->accept.count++;
    return EMBED_TRUE;
}

void protocore_tcp_listener_accept_allowed(embed_u8 *work)
{
    TcpListenerV.ok = accept_throttle_admits(work, TcpListenerV.gate.now_ms);
}

void protocore_tcp_listener_accept_throttle_reset(embed_u8 *work)
{
    TCP_LISTENER_CTX(work)->accept.window_start = 0;
    TCP_LISTENER_CTX(work)->accept.count = 0;
}

// ---------------------------------------------------------------------------
// Per-IP accept-rate throttle (fixed window per source IPv4). A bounded BSS table
// of buckets, with no heap. Always compiled (unit-testable); used only when the
// feature is on.
// ---------------------------------------------------------------------------

// EMBED_TRUE where the source @p addr has budget left in its window at @p now_ms. The accept callback runs in the stack
// task while the worker writes TcpListenerV and IpV. Thus the call takes its operands as parameters, and gives its
// answer back.
static embed_bool per_ip_admits(embed_u8 *work, const protocore_ip *addr, embed_u32 now_ms)
{
    if (protocore_ip_unspecified_at(addr))
    {
        return EMBED_TRUE; // untrackable source - defer to the global accept throttle
    }

    int empty = -1;
    int expired = -1;
    int lru = 0;
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_SLOTS; i++)
    {
        IpThrottleBucket *b = &TCP_LISTENER_CTX(work)->iptt.buckets[i];
        if (b->addr.family != PROTOCORE_IP_NONE && protocore_ip_equal_at(&b->addr, addr))
        {
            // Unsigned subtraction wraps correctly across the millis() rollover.
            if ((now_ms - b->window_start) >= PROTOCORE_PER_IP_THROTTLE_WINDOW_MS)
            {
                b->window_start = now_ms;
                b->count = 0;
            }
            if (b->count >= PROTOCORE_PER_IP_THROTTLE_MAX)
            {
                return EMBED_FALSE;
            }
            b->count++;
            return EMBED_TRUE;
        }
        if (b->addr.family == PROTOCORE_IP_NONE)
        {
            if (empty < 0)
            {
                empty = i;
            }
        }
        else
        {
            if (expired < 0 && (now_ms - b->window_start) >= PROTOCORE_PER_IP_THROTTLE_WINDOW_MS)
            {
                expired = i;
            }
            // Track the oldest active bucket (largest elapsed) as the eviction victim.
            if ((now_ms - b->window_start) > (now_ms - TCP_LISTENER_CTX(work)->iptt.buckets[lru].window_start))
            {
                lru = i;
            }
        }
    }

    // No bucket yet for this address. Claim one: an empty one, else an expired one, else evict the active bucket with
    // the oldest start.
    int slot = (empty >= 0) ? empty : (expired >= 0) ? expired : lru;
    IpThrottleBucket *b = &TCP_LISTENER_CTX(work)->iptt.buckets[slot];
    b->addr = *addr;
    b->window_start = now_ms;
    b->count = 1;
    return EMBED_TRUE; // first connection of a fresh window is always allowed
}

void protocore_tcp_listener_accept_allowed_ip(embed_u8 *work)
{
    TcpListenerV.ok = per_ip_admits(work, TcpListenerV.gate.addr, TcpListenerV.gate.now_ms);
}

void protocore_tcp_listener_per_ip_throttle_reset(embed_u8 *work)
{
    for (int i = 0; i < PROTOCORE_PER_IP_THROTTLE_SLOTS; i++)
    {
        TCP_LISTENER_CTX(work)->iptt.buckets[i].addr.family = PROTOCORE_IP_NONE;
        TCP_LISTENER_CTX(work)->iptt.buckets[i].window_start = 0;
        TCP_LISTENER_CTX(work)->iptt.buckets[i].count = 0;
    }
}

// ---------------------------------------------------------------------------
// Source-IP allowlist (accept-time firewall). A bounded BSS table of CIDR rules
// in host byte order. Always compiled (unit-testable); used only when
// PROTOCORE_ENABLE_IP_ALLOWLIST is on. An empty table allows all addresses. Thus the
// feature, on before the first rule, cannot lock the device out.
// ---------------------------------------------------------------------------

void protocore_tcp_listener_ip_allow_add(embed_u8 *work)
{
    TcpListenerV.ok = EMBED_FALSE;
    if (!TcpListenerV.gate.addr)
    {
        return;
    }
    int bits = (TcpListenerV.gate.addr->family == PROTOCORE_IP_V4)
                   ? 32
                   : (TcpListenerV.gate.addr->family == PROTOCORE_IP_V6 ? 128 : -1);
    if (bits < 0 || TcpListenerV.gate.prefix_len > (embed_u8)bits)
    {
        return; // reject a malformed family or an over-long prefix
    }
    if (TCP_LISTENER_CTX(work)->allow.count >= PROTOCORE_IP_ALLOWLIST_SLOTS)
    {
        return;
    }
    TCP_LISTENER_CTX(work)->allow.rules[TCP_LISTENER_CTX(work)->allow.count].network = *TcpListenerV.gate.addr;
    TCP_LISTENER_CTX(work)->allow.rules[TCP_LISTENER_CTX(work)->allow.count].prefix_len = TcpListenerV.gate.prefix_len;
    TCP_LISTENER_CTX(work)->allow.count++;
    TcpListenerV.ok = EMBED_TRUE;
}

void protocore_tcp_listener_ip_allow_add_cidr(embed_u8 *work)
{
    TcpListenerV.ok = EMBED_FALSE;
    if (!TcpListenerV.gate.cidr)
    {
        return;
    }

    // Split "address/prefix" at the slash. Copy the address half into a bounded buffer for the parser. A CIDR string is
    // never longer than an address plus "/128".
    char addr[PROTOCORE_IP_STR_MAX];
    const char *slash = EMBED_NULL;
    embed_word n = 0;
    for (const char *p = TcpListenerV.gate.cidr; *p; p++)
    {
        if (*p == '/')
        {
            slash = p;
            break;
        }
        if (n + 1 >= EMBED_SIZEOF(addr))
        {
            return; // address text too long to be valid
        }
        addr[n++] = *p;
    }
    addr[n] = '\0';

    protocore_ip net;
    net.family = PROTOCORE_IP_NONE;
    IpV.args.text = addr;
    IpV.args.out = &net;
    Ip.parse(work);
    if (!IpV.ok)
    {
        return;
    }

    embed_u8 width = (net.family == PROTOCORE_IP_V4) ? 32 : 128;
    embed_u8 prefix = width; // bare address -> host route
    if (slash)
    {
        // Parse the decimal prefix by hand (no stdlib in src/); reject empty or non-digit.
        embed_u32 v = 0;
        const char *p = slash + 1;
        if (!*p)
        {
            return;
        }
        for (; *p; p++)
        {
            if (*p < '0' || *p > '9')
            {
                return;
            }
            v = v * 10 + (embed_u32)(*p - '0');
            if (v > width)
            {
                return; // out of range for the family
            }
        }
        prefix = (embed_u8)v;
    }

    TcpListenerV.gate.addr = &net;
    TcpListenerV.gate.prefix_len = prefix;
    protocore_tcp_listener_ip_allow_add(work);
    TcpListenerV.gate.addr = EMBED_NULL;
}

// EMBED_TRUE where a rule of the allowlist covers @p addr, or where the list holds no rule. The accept callback runs in
// the stack task while the worker writes TcpListenerV and IpV. Thus the call takes the address as a parameter, and
// gives its answer back.
static embed_bool allowlist_admits(const embed_u8 *work, const protocore_ip *addr)
{
    if (TCP_LISTENER_CTX(work)->allow.count == 0)
    {
        return EMBED_TRUE; // no rules configured -> allow all (fail-open by design)
    }
    for (embed_u8 i = 0; i < TCP_LISTENER_CTX(work)->allow.count; i++)
    {
        // protocore_ip_prefix_match_at requires the same family. Thus a v4 peer never matches a v6 rule.
        if (protocore_ip_prefix_match_at(addr, &TCP_LISTENER_CTX(work)->allow.rules[i].network,
                                         TCP_LISTENER_CTX(work)->allow.rules[i].prefix_len))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

void protocore_tcp_listener_ip_allowed(const embed_u8 *work)
{
    TcpListenerV.ok = allowlist_admits(work, TcpListenerV.gate.addr);
}

void protocore_tcp_listener_ip_allowlist_reset(embed_u8 *work)
{
    for (int i = 0; i < PROTOCORE_IP_ALLOWLIST_SLOTS; i++)
    {
        TCP_LISTENER_CTX(work)->allow.rules[i].network.family = PROTOCORE_IP_NONE;
    }
    TCP_LISTENER_CTX(work)->allow.count = 0;
}

#if PROTOCORE_WORKER_COUNT > 1

void protocore_tcp_listener_worker_queues_init(embed_u8 *work)
{
    for (int i = 0; i < PROTOCORE_WORKER_COUNT; i++)
    {
        if (!TCP_LISTENER_CTX(work)->lq.wq[i])
        {
            TCP_LISTENER_CTX(work)->lq.wq[i] = protocore_platform_queue_create(
                EVT_QUEUE_DEPTH, EMBED_SIZEOF(TcpEvt), TCP_LISTENER_CTX(work)->lq.wq_storage[i],
                &TCP_LISTENER_CTX(work)->lq.wq_struct[i]);
        }
    }
}

void protocore_tcp_listener_worker_queue(embed_u8 *work)
{
    if (TcpListenerV.q.worker_id < 0 || TcpListenerV.q.worker_id >= PROTOCORE_WORKER_COUNT)
    {
        TcpListenerV.queue = EMBED_NULL;
        return;
    }
    TcpListenerV.queue = TCP_LISTENER_CTX(work)->lq.wq[TcpListenerV.q.worker_id];
}
#else
// The queue that listener ns->idx drains, or EMBED_NULL when the row is inactive or out of range. One worker owns every
// connection here. Thus the own queue of the listener is the only path of an event.
void protocore_tcp_listener_listener_queue(const embed_u8 *work)
{
    (void)work;
    TcpListenerV.queue = EMBED_NULL;
    if (TcpListenerV.idx >= MAX_LISTENERS)
    {
        return;
    }
    Listener *lst = &listener_pool[TcpListenerV.idx];
    if (!lst->active)
    {
        return;
    }
    TcpListenerV.queue = lst->queue;
}
#endif // PROTOCORE_WORKER_COUNT > 1

// Posts @p evt to the queue that drains its connection: the queue of the owner worker, or with one worker the queue of
// listener @p listener_idx. The stack task posts from its callbacks, while the worker writes the members of
// TcpListenerV for its own calls. Thus this call takes its operands as parameters, and reads and writes no member of
// TcpListenerV. EMBED_TRUE where the queue took the event.
embed_bool protocore_tcp_listener_post(embed_u8 listener_idx, const TcpEvt *evt)
{
    if (evt == EMBED_NULL || evt->slot_id >= CONN_POOL_SLOTS)
    {
        return EMBED_FALSE;
    }
#if PROTOCORE_WORKER_COUNT > 1
    (void)listener_idx;
    // HttpRoute by the owner of the connection. Thus the worker that owns it is the only consumer.
    const embed_u8 owner = conn_pool[evt->slot_id].owner;
    const embed_u8 *const span = protocore_tcp_listener_span();
    if (owner >= PROTOCORE_WORKER_COUNT || !TCP_LISTENER_CTX(span)->lq.wq[owner])
    {
        return EMBED_FALSE;
    }
    if (protocore_platform_queue_send(TCP_LISTENER_CTX(span)->lq.wq[owner], evt, 0) != PROTOCORE_PLATFORM_OK)
    {
        return EMBED_FALSE;
    }
    protocore_workers_wake_id(owner); // wake the worker that owns it; thus it services this now
#else
    if (listener_idx >= MAX_LISTENERS)
    {
        return EMBED_FALSE;
    }
    const Listener *const lst = &listener_pool[listener_idx];
    if (!lst->active || !lst->queue)
    {
        return EMBED_FALSE;
    }
    if (protocore_platform_queue_send(lst->queue, evt, 0) != PROTOCORE_PLATFORM_OK)
    {
        return EMBED_FALSE;
    }
    protocore_workers_wake_id(0); // a single worker owns every connection - wake it now
#endif
    return EMBED_TRUE;
}

void protocore_tcp_listener_enqueue(const embed_u8 *work)
{
    (void)work;
    TcpListenerV.ok = protocore_tcp_listener_post(TcpListenerV.idx, TcpListenerV.q.evt);
}

/**
 * @brief Accept callback from the lower-level module - single handler for all listener ports.
 *
 * @p arg carries the listener index, cast to a pointer through
 * `protocore_net_arg(listen_pcb, (void*)(embed_address)idx)`. Finds a free TcpConn entry, sets its protocol,
 * connects the per-connection callbacks, and posts EVT_CONNECT to the queue of the listener. Rejects the
 * connection with PROTOCORE_NET_ERR_ABRT when the pool is full. PROTOCORE_NET_ERR_ABRT tells the stack that
 * the control block is already gone from our side.
 *
 * Non-static, as the lowlevel_*_cb of tcp.c are. Thus the host unit tests can call it directly with a fabricated
 * newpcb. On native, no real accept event drives it through protocore_net_on_accept(). The mock of that call does not
 * store or call the registered callback.
 */
protocore_net_err listener_accept_cb(void *arg, protocore_pcb *newpcb, protocore_net_err err)
{
    if (err != PROTOCORE_NET_OK || newpcb == EMBED_NULL)
    {
        return PROTOCORE_NET_ERR_VAL;
    }

    embed_u8 idx = (embed_u8)(embed_address)arg;
    if (idx >= MAX_LISTENERS)
    {
        return PROTOCORE_NET_ERR_VAL;
    }
    const Listener *lst = &listener_pool[idx];

#if PROTOCORE_ENABLE_ACCEPT_THROTTLE
    // Connection-flood defense: drop accepts past the per-window budget, before the claim of a pool entry and all
    // per-connection work.
    if (!accept_throttle_admits(protocore_tcp_listener_span(), Clock.ms))
    {
        protocore_net_abort(newpcb);
        return PROTOCORE_NET_ERR_ABRT;
    }
#endif

#if PROTOCORE_ENABLE_PER_IP_THROTTLE || PROTOCORE_ENABLE_IP_ALLOWLIST
    // Resolve the peer's family-tagged source address once for the accept-time abuse gates
    // below - the full IPv4 or IPv6 address, never a lossy hash.
    protocore_ip remote;
    remote.family = PROTOCORE_IP_NONE;
    protocore_net_addr_to_ip(&newpcb->remote_ip, &remote);
#endif

#if PROTOCORE_ENABLE_PER_IP_THROTTLE
    // Per-source-IP flood defense: drop accepts beyond one address's per-window
    // budget (the global throttle cannot tell one noisy client from many). Keyed on
    // the full address. Thus an IPv6 peer cannot spray a /64 past a per-address cap.
    //
    // On native, the reject branch below cannot run THROUGH THIS CALL SITE. Just above, `remote` is always
    // PROTOCORE_IP_NONE, because there is no real control block to read an address from. The first check of
    // listener_accept_allowed_ip() (protocore_ip_is_unspecified) always lets an unspecified address through, and leaves
    // it to the global throttle. See test_per_ip_unspecified_defers in test_accept_gate.c.
    //
    // The host tests cover the own reject path of the function directly, with a synthetic protocore_ip
    // (test_per_ip_independent_budgets and others). Only ITS USE HERE cannot get to the false case, because a peer
    // address gates it, and this host build can never resolve one.
    if (!per_ip_admits(protocore_tcp_listener_span(), &remote, Clock.ms))
    {
        protocore_net_abort(newpcb);
        return PROTOCORE_NET_ERR_ABRT;
    }
#endif

#if PROTOCORE_ENABLE_IP_ALLOWLIST
    // Source-IP firewall: drop connections from addresses outside the configured allowlist. An empty allowlist allows
    // all. Thus this is a no-op until a caller adds rules. CIDR prefix match on the full v4/v6 address.
    if (!allowlist_admits(protocore_tcp_listener_span(), &remote))
    {
        protocore_net_abort(newpcb);
        return PROTOCORE_NET_ERR_ABRT;
    }
#endif

    // The first free entry, as one ctz on the live-entry bitmask. Runs in stack context, and accepts run one at a time
    // here. Thus the protocore_conn_set_state() below claims the found entry before another accept runs.
    // The accept runs in the stack task while the worker writes ConnPoolV and TcpLowerV for its own calls. Thus each
    // call below takes its operands as parameters, and writes no member of either.
    const embed_i32 free_slot = protocore_conn_pool_free_slot();
    if (free_slot < 0)
    {
        protocore_net_abort(newpcb);
        return PROTOCORE_NET_ERR_ABRT;
    }

    TcpConn *slot = &conn_pool[free_slot];
#if PROTOCORE_WORKER_COUNT > 1
    // Round-robin the new connection across workers. Runs only in stack context. Thus the counter needs no lock. Set it
    // BEFORE the state release store. Thus a worker that sees CONN_ACTIVE also sees the owner, and the EVT_CONNECT
    // below goes to the queue of the owner.
    static embed_u8 s_next_owner = 0;
    slot->owner = s_next_owner;
    s_next_owner = (embed_u8)((s_next_owner + 1) % PROTOCORE_WORKER_COUNT);
#else
    slot->owner = 0;
#endif
    slot->serial++; // the count wraps, and only a change of it counts
    protocore_conn_pool_set_state_at((embed_u8)free_slot, CONN_ACTIVE); // reserves the entry in the bitmask
    slot->pcb = newpcb;
    slot->last_activity_ms = Clock.ms;
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &slot->rx, .buf = slot->rx_buffer, .capacity = RX_BUF_SIZE,
                     .segment_count = 1u);
    slot->rx_unacked = 0; // nothing drained yet. Thus nothing owed to the window
    slot->listener_id = idx;
    slot->proto = lst->proto;
    slot->idle_ms = lst->idle_ms;
    slot->drops = EMBED_FALSE;

    // Tag the ingress interface for per-route STA/AP filtering: the connection's local IP against
    // the configured softAP IP.
    {
        embed_u32 lip = protocore_net_ip4_u32(protocore_net_ip_as_v4(&newpcb->local_ip));
        slot->iface = PROTOCORE_IF_WIFI_STA;
        if (protocore_ap_ip != 0 && lip == protocore_ap_ip)
        {
            slot->iface = PROTOCORE_IF_WIFI_AP;
        }
    }

    protocore_net_arg(newpcb, slot);

#if PROTOCORE_TCP_NODELAY
    // Latency first: disable Nagle. Thus the last sub-MSS segment of a response (or a streamed chunk) does not wait for
    // the ACK of the peer for the earlier segment. That wait is a ~40-200 ms delayed-ACK stall. Runs in stack context
    // (accept callback). Thus a change to the pcb here is safe. See PROTOCORE_TCP_NODELAY.
    protocore_net_nagle_disable(newpcb);
#endif

    // RFC 9293 sec 3.9.2 MUST-49: the TTL of the segments must be configurable. The code stamps it here, before the
    // connection carries data. Thus every segment of the connection leaves with the same TTL. Same context as
    // protocore_net_nagle_disable above. Thus a change to the pcb has no race.
    protocore_tcp_lower_stamp_ttl(newpcb);

#if PROTOCORE_ENABLE_DIFFSERV
    // DiffServ (RFC 2474): stamp the DS field of this connection. Thus a QoS-aware network, and the Wi-Fi WMM map, give
    // it priority. The per-listener DSCP wins over the server-wide default. 0 means best-effort, and leaves the stack
    // default of 0. Set here, and not again: RFC 9293 sec 3.9.2 SHLD-23 says that an application should not change the
    // Diffserv field during a connection. Thus the code point applies per port, to the connections that it accepts.
    {
        embed_u8 dscp = (lst->dscp != PROTOCORE_DSCP_UNSET) ? lst->dscp : protocore_diffserv_default_dscp();
        if (dscp)
        {
            newpcb->tos = protocore_tos_with_dscp(newpcb->tos, dscp);
        }
    }
#endif

#if PROTOCORE_ENABLE_TLS
    // The worker begins the handshake of a TLS connection at its first record. The begin writes the operands that the
    // worker writes for its own calls, and this accept runs in the stack task. Thus the accept only marks the entry.
    slot->tls = lst->tls ? 1 : 0;
#else
    slot->tls = 0;
#endif
    protocore_net_on_recv(newpcb, lowlevel_recv_cb);
    protocore_net_on_sent(newpcb, lowlevel_sent_cb);
    protocore_net_on_err(newpcb, lowlevel_err_cb);

    PROTOCORE_OBS_TRANSITION((embed_u8)free_slot, CONN_FREE, CONN_ACTIVE, PROTOCORE_CONN_R_ACCEPT);

    const TcpEvt evt = {EVT_CONNECT, (embed_u8)free_slot, 0};
    if (!protocore_tcp_listener_post(idx, &evt))
    {
        PROTOCORE_OBS_NOTICE((embed_u8)free_slot, CONN_ACTIVE, PROTOCORE_CONN_R_DEFER_DROP);
    }

    return PROTOCORE_NET_OK;
}

static protocore_net_err listener_pcb_marshal(embed_u8 idx, embed_u16 port, const protocore_ip *addr,
                                              embed_bool create);

void protocore_tcp_listener_add(embed_u8 *work) // NOSONAR(c:S995): the TcpListenerNs table fixes it
{
    if (TcpListenerV.idx >= MAX_LISTENERS)
    {
        TcpListenerV.i32 = -1;
        return;
    }

    protocore_tcp_listener_stop(work); // clean up if already active

#if PROTOCORE_WORKER_COUNT > 1
    protocore_tcp_listener_worker_queues_init(work); // create the per-worker event queues once (idempotent)
#endif

    Listener *lst = &listener_pool[TcpListenerV.idx];
    lst->port = TcpListenerV.bind.port;
    lst->proto = TcpListenerV.bind.proto;
    lst->tls = TcpListenerV.bind.tls;
    // no per-listener override until TcpListener.set_dscp; accept() uses the server-wide default
    lst->dscp = PROTOCORE_DSCP_UNSET;
    lst->idle_ms = TcpListenerV.bind.idle_ms;

#if PROTOCORE_WORKER_COUNT == 1
    lst->queue = protocore_platform_queue_create(EVT_QUEUE_DEPTH, EMBED_SIZEOF(TcpEvt), lst->_queue_storage,
                                                 &lst->_queue_struct);
    if (!lst->queue)
    {
        TcpListenerV.i32 = -1;
        return;
    }
#endif

    // Create the listen control block in stack context. A raw new/bind/listen from the app or worker task that calls
    // begin() trips the core-lock assert of the stack. Thus marshal it, on the same path as the dynamic listener. The
    // code above sets the fields that the accept callback reads (proto, queue), before the pcb can accept.
    if (listener_pcb_marshal(TcpListenerV.idx, TcpListenerV.bind.port, EMBED_NULL, EMBED_TRUE) != PROTOCORE_NET_OK)
    {
#if PROTOCORE_WORKER_COUNT == 1
        protocore_platform_queue_delete(lst->queue);
        lst->queue = EMBED_NULL;
#endif
        TcpListenerV.i32 = -1;
        return;
    }
    lst->active = EMBED_TRUE;

    TcpListenerV.i32 = 1;
}

void protocore_tcp_listener_stop(const embed_u8 *work)
{
    (void)work;
    if (TcpListenerV.idx >= MAX_LISTENERS)
    {
        return;
    }
    Listener *lst = &listener_pool[TcpListenerV.idx];
    if (!lst->active)
    {
        return;
    }
    lst->active = EMBED_FALSE;
    (void)listener_pcb_marshal(TcpListenerV.idx, 0, EMBED_NULL, EMBED_FALSE); // close the listen pcb in stack context
#if PROTOCORE_WORKER_COUNT == 1
    if (lst->queue)
    {
        protocore_platform_queue_delete(lst->queue);
        lst->queue = EMBED_NULL;
    }
#endif
}

void protocore_tcp_listener_stop_all(const embed_u8 *work)
{
    for (embed_u8 i = 0; i < MAX_LISTENERS; i++)
    {
        TcpListenerV.idx = i;
        protocore_tcp_listener_stop(work);
    }
}

// ---------------------------------------------------------------------------
// Marshaled listener create / close. A raw new/bind/listen/close must run in stack context. A
// call from another task trips the core-lock assert, and with no lock it races the stack. Both
// listener_add/stop (from begin()) and the dynamic listeners route through here, through
// protocore_net_call_marshal(). The dynamic listeners are the SSH `ssh -R` remote-forward,
// opened from a worker task.
// ---------------------------------------------------------------------------

typedef struct
{
    protocore_net_call base;
    embed_u8 idx;
    embed_u16 port;
    const protocore_ip *addr; // the one address to bind, or EMBED_NULL for each address
    embed_bool create;        // true = new+bind+listen+accept, false = close the listen pcb
    protocore_net_err result;
} protocore_listener_call;

// Runs in stack context. Creates or closes the listen PCB for listener_pool[idx].
static protocore_net_err listener_pcb_do(protocore_net_call *c)
{
    protocore_listener_call *k = (protocore_listener_call *)c;
    Listener *lst = &listener_pool[k->idx];
    k->result = PROTOCORE_NET_OK;
    if (k->create)
    {
        protocore_pcb *pcb = protocore_net_new(PROTOCORE_NET_TYPE_ANY);
        if (!pcb)
        {
            k->result = PROTOCORE_NET_ERR_MEM;
            return PROTOCORE_NET_OK;
        }
        if (protocore_net_bind(pcb, k->addr != EMBED_NULL ? k->addr : PROTOCORE_NET_ADDR_ANY, k->port) !=
            PROTOCORE_NET_OK)
        {
            protocore_net_abort(pcb);
            k->result = PROTOCORE_NET_ERR_USE; // port already bound
            return PROTOCORE_NET_OK;
        }
        protocore_pcb *lp = protocore_net_listen(pcb, MAX_CONNS);
        if (!lp)
        {
            protocore_net_abort(pcb); // tcp_listen did not consume pcb on failure
            k->result = PROTOCORE_NET_ERR_MEM;
            return PROTOCORE_NET_OK;
        }
        protocore_net_arg(lp, (void *)(embed_address)k->idx);
        protocore_net_on_accept(lp, listener_accept_cb);
        lst->listen_pcb = lp;
    }
    else if (lst->listen_pcb)
    {
        protocore_net_close(lst->listen_pcb);
        lst->listen_pcb = EMBED_NULL;
    }
    return PROTOCORE_NET_OK;
}

static protocore_net_err listener_pcb_marshal(embed_u8 idx, embed_u16 port, const protocore_ip *addr, embed_bool create)
{
    protocore_listener_call k = {0};
    k.idx = idx;
    k.port = port;
    k.addr = addr;
    k.create = create;
    protocore_net_call_marshal(listener_pcb_do, &k.base);
    return k.result;
}

// Install the code point every connection accepted on a port takes. The store is unconditional:
// PROTOCORE_ENABLE_DIFFSERV decides whether the accept callback stamps it, not whether a caller can
// name it.
void protocore_tcp_listener_set_dscp(const embed_u8 *work)
{
    (void)work;
    for (embed_u8 i = 0; i < MAX_LISTENERS; i++)
    {
        Listener *lst = &listener_pool[i];
        if (lst->active && lst->port == TcpListenerV.bind.port)
        {
            // Keep the UNSET sentinel, and mask each real code point to 6 bits. It applies (through the newpcb->tos of
            // the accept callback) to connections accepted after this call. Current connections keep their DSCP. The
            // handshake (SYN-ACK) stays best-effort, because the stack sends it before each app callback. It does not
            // take the DS field of the listen block. Thus the mark starts at the first data segment of the connection.
            lst->dscp = (TcpListenerV.bind.dscp == PROTOCORE_DSCP_UNSET) ? PROTOCORE_DSCP_UNSET
                                                                         : (embed_u8)(TcpListenerV.bind.dscp & 0x3F);
            TcpListenerV.ok = EMBED_TRUE;
            return;
        }
    }
    TcpListenerV.ok = EMBED_FALSE;
}

// Install the idle limit every connection accepted on a port takes, from TcpListenerV.bind.port and bind.idle_ms. Zero
// gives the port the idle limit of the pool again. The limit applies to connections accepted after this call.
void protocore_tcp_listener_set_idle(const embed_u8 *work)
{
    (void)work;
    for (embed_u8 i = 0; i < MAX_LISTENERS; i++)
    {
        Listener *lst = &listener_pool[i];
        if (lst->active && lst->port == TcpListenerV.bind.port)
        {
            lst->idle_ms = TcpListenerV.bind.idle_ms;
            TcpListenerV.ok = EMBED_TRUE;
            return;
        }
    }
    TcpListenerV.ok = EMBED_FALSE;
}

void protocore_tcp_listener_add_dynamic(embed_u8 *work) // NOSONAR(c:S995): the TcpListenerNs table fixes it
{
    if (TcpListenerV.idx >= MAX_LISTENERS)
    {
        TcpListenerV.i32 = -1;
        return;
    }
    protocore_tcp_listener_stop_dynamic(work); // clean up if this entry was already active

#if PROTOCORE_WORKER_COUNT > 1
    protocore_tcp_listener_worker_queues_init(work); // idempotent (queue creation is task-safe)
#endif

    Listener *lst = &listener_pool[TcpListenerV.idx];
    lst->port = TcpListenerV.bind.port;
    lst->proto = TcpListenerV.bind.proto;
    lst->tls = EMBED_FALSE;           // forwarded ports are plaintext bridges
    lst->dscp = PROTOCORE_DSCP_UNSET; // dynamic (forwarded) listeners inherit the server-wide default DSCP
    lst->idle_ms = TcpListenerV.bind.idle_ms;

#if PROTOCORE_WORKER_COUNT == 1
    lst->queue = protocore_platform_queue_create(EVT_QUEUE_DEPTH, EMBED_SIZEOF(TcpEvt), lst->_queue_storage,
                                                 &lst->_queue_struct);
    if (!lst->queue)
    {
        TcpListenerV.i32 = -1;
        return;
    }
#endif

    // Create the listen PCB in stack context. The code above sets the fields that the accept callback reads (proto,
    // queue), before the pcb can accept.
    if (listener_pcb_marshal(TcpListenerV.idx, TcpListenerV.bind.port, TcpListenerV.bind.addr, EMBED_TRUE) !=
        PROTOCORE_NET_OK)
    {
#if PROTOCORE_WORKER_COUNT == 1
        protocore_platform_queue_delete(lst->queue);
        lst->queue = EMBED_NULL;
#endif
        TcpListenerV.i32 = -1;
        return;
    }

    lst->active = EMBED_TRUE;
    TcpListenerV.i32 = 1;
}

void protocore_tcp_listener_stop_dynamic(const embed_u8 *work)
{
    (void)work;
    if (TcpListenerV.idx >= MAX_LISTENERS)
    {
        return;
    }
    Listener *lst = &listener_pool[TcpListenerV.idx];
    if (!lst->active)
    {
        return;
    }
    lst->active = EMBED_FALSE;
    (void)listener_pcb_marshal(TcpListenerV.idx, 0, EMBED_NULL, EMBED_FALSE); // close the listen pcb in stack context
#if PROTOCORE_WORKER_COUNT == 1
    if (lst->queue)
    {
        protocore_platform_queue_delete(lst->queue);
        lst->queue = EMBED_NULL;
    }
#endif
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
TcpListenerVars TcpListenerV;
