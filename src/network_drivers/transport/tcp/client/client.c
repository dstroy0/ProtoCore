// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file client.c
 * @brief Layer 4 (Transport) - the active OPEN: the outbound client pool. See client.h.
 *
 * This file uses the cross-thread rule of the server transport: every raw stack call runs in the
 * context of the stack. Each connection owns its pcb and an SPSC wire ring. The producer is the
 * recv callback of the stack. The consumer is the loop or the blocking task of the caller. The rings
 * use atomic indices, by the ordering rule in mmgr/ring.h. That rule makes the writes of a producer
 * visible before the index moves.
 */

#include "client.h"
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

// This file compiles only with a client transport (HTTP client / MQTT / WS client). See PROTOCORE_ENABLE_TCP_CLIENT
// in protocore_config.h.
#if PROTOCORE_ENABLE_TCP_CLIENT

#include "../../diffserv/diffserv.h"           // The DSCP mark of an outbound client connection, when DiffServ is on.
#include "config/platform/platform.h"          // The TCP of the stack, under the names of this library.
#include "memoria_anularis/memoria_anularis.h" // the SPSC ring drain (same primitive as the server)

#include "network_drivers/transport/tcp/lower/lower.h" // TcpLower: the TTL stamp on the outbound pcb
#include "server/clock/clock.h"                        // Clock.millis

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_TCP_CLIENT_BORROW persistent bytes
} TcpClientOwnCtx;
static TcpClientOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE_AT(PROTOCORE_TCP_CLIENT_IN_PSRAM, tcp_client_span_cells,
                          PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_TCP_CLIENT_BORROW));
LocusCarcerum(tcp_client_span_site, MMGR_MINIMUM_SECURITY(tcp_client_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_tcp_client_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&tcp_client_span_site.tcp_client_span_cells,
                                                              PROTOCORE_TCP_CLIENT_BORROW);
    }
    return s_own.span;
}

EMBED_BEGIN_DECLS

typedef struct
{
    protocore_pcb *pcb;
    // Written by the stack's callbacks in its own thread, read by the caller's task. Atomic for the
    // same reason the ring indices below are: volatile orders nothing and publishes nothing.
    embed_atomic_u32 in_use;
    embed_atomic_u32 connected;
    embed_atomic_u32 closed; // peer FIN or error
    embed_u32 timer;         // millis the open started at
    embed_u32 timeout_ms;    // the time limit of the connect
    embed_u8 rx[PROTOCORE_CLIENT_RX_BUF];
    mmgr_ring ring; // producer the stack recv cb, consumer the caller: SPSC, same as the server ring
} ClientConn;

EMBED_STATIC_ASSERT(MMGR_RING_POW2(PROTOCORE_CLIENT_RX_BUF),
                    "PROTOCORE_CLIENT_RX_BUF must be a power of two: a ring index wraps with a mask");

/**
 * @brief The compile-time storage of the dial side: the outbound connection pool.
 *
 * All of it BSS. Thus a client connection costs no heap and nothing lands on a task stack.
 */
struct TcpClientStorage
{
    ClientConn cc[PROTOCORE_CLIENT_CONNS];
    ClientConn *conn;
};

// The private step every public call runs first, named here so the binding below can reach it.
static void cc_pump(embed_u8 *work);

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define TCP_CLIENT_OFF_CTX 0u
EMBED_STATIC_ASSERT(TCP_CLIENT_OFF_CTX + EMBED_SIZEOF(struct TcpClientStorage) <= PROTOCORE_TCP_CLIENT_BORROW,
                    "PROTOCORE_TCP_CLIENT_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define TCP_CLIENT_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct TcpClientStorage *)(const void *)((w) + TCP_CLIENT_OFF_CTX),                   \
        default: (struct TcpClientStorage *)(void *)((w) + TCP_CLIENT_OFF_CTX))

// --- stack callbacks (stack context); arg = the ClientConn* of the connection -

static protocore_net_err cc_recv(void *arg, protocore_pcb *tpcb, protocore_pbuf *p, protocore_net_err err)
{
    (void)err;
    ClientConn *c = (ClientConn *)arg;
    if (!c)
    {
        return PROTOCORE_NET_OK;
    }
    if (p == EMBED_NULL)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->closed,
                   .value = EMBED_TRUE); // peer closed
        return PROTOCORE_NET_OK;
    }
    // Wire bytes -> ring (same as the server): if the whole segment will not fit, refuse it
    // (the stack retains + redelivers); else move each chain link.
    (void)tpcb;
    if (p->tot_len > EMBED_CALL(anularis.vacant, AnularisCfg, .ring = &c->ring))
    {
        return PROTOCORE_NET_ERR_MEM;
    }
    for (protocore_pbuf *q = p; q != EMBED_NULL; q = q->next)
    {
        (void)EMBED_CALL(anularis.put, AnularisCfg, .ring = &c->ring, .src = (const embed_u8 *)q->payload,
                         .bytes = q->len);
    }
    // Do NOT call protocore_net_recved() here. TcpClient.read opens the window again as the caller
    // drains (ack-on-consume). Thus the window follows the ring fill, and the peer can never
    // overflow the ring. The server transport uses the same model. An ACK on copy would cut
    // the window off from the drain, and lock a large inbound transfer when
    // PROTOCORE_CLIENT_RX_BUF < TCP_WND.
    protocore_net_pbuf_free(p);
    return PROTOCORE_NET_OK;
}

static protocore_net_err cc_connected(void *arg, protocore_pcb *tpcb, protocore_net_err err)
{
    (void)tpcb;
    ClientConn *c = (ClientConn *)arg;
    if (c)
    {
        if (err == PROTOCORE_NET_OK)
        {
            EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->connected,
                       .value = EMBED_TRUE);
        }
        else
        {
            EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->closed, .value = EMBED_TRUE);
        }
    }
    return PROTOCORE_NET_OK;
}

static void cc_err(void *arg, protocore_net_err err)
{
    (void)err;
    ClientConn *c = (ClientConn *)arg;
    if (c)
    {
        c->pcb = EMBED_NULL; // the stack already freed it
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->closed, .value = EMBED_TRUE);
    }
}

// --- marshaled ops, each run in the stack's own context ----------------------

typedef struct
{
    protocore_net_call base;
    ClientConn *c;
    protocore_net_ip addr;
    embed_u16 port;
    protocore_net_err result;
} CcConnCall;
typedef struct
{
    protocore_net_call base;
    ClientConn *c;
    const void *data;
    embed_u16 len;
    protocore_net_err result;
} CcSendCall;
typedef struct
{
    protocore_net_call base;
    ClientConn *c;
    embed_u16 len;
} CcRecvedCall;

static protocore_net_err cc_do_connect(protocore_net_call *cd)
{
    CcConnCall *k = (CcConnCall *)cd;
    ClientConn *c = k->c;
    c->pcb = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    if (!c->pcb)
    {
        k->result = PROTOCORE_NET_ERR_MEM;
        return PROTOCORE_NET_OK;
    }
    protocore_net_arg(c->pcb, c);
    protocore_net_on_recv(c->pcb, cc_recv);
    protocore_net_on_err(c->pcb, cc_err);
    // RFC 9293 sec 3.9.2 MUST-49: stamped before the SYN goes out. Thus the whole connection carries
    // the configured TTL. Runs in the stack's thread (this is the marshalled connect op).
    TcpLowerV.pcb = c->pcb;
    TcpLower.apply_ttl(protocore_tcp_lower_span());
#if PROTOCORE_ENABLE_DIFFSERV
    {
        // Mark the outbound connection with the server-wide default DSCP (the SYN onward). This runs in
        // the stack task (it is the marshalled connect op). Thus an access to the pcb has no race.
        embed_u8 dscp = protocore_diffserv_default_dscp();
        if (dscp)
        {
            c->pcb->tos = protocore_tos_with_dscp(c->pcb->tos, dscp);
        }
    }
#endif
    k->result = protocore_net_connect(c->pcb, &k->addr, k->port, cc_connected);
    return PROTOCORE_NET_OK;
}

static protocore_net_err cc_do_send(protocore_net_call *cd)
{
    CcSendCall *k = (CcSendCall *)cd;
    ClientConn *c = k->c;
    if (!c->pcb)
    {
        k->result = PROTOCORE_NET_ERR_CONN;
        return PROTOCORE_NET_OK;
    }
    k->result = protocore_net_write(c->pcb, k->data, k->len, PROTOCORE_NET_WRITE_COPY);
    if (k->result == PROTOCORE_NET_OK)
    {
        protocore_net_output(c->pcb);
    }
    return PROTOCORE_NET_OK;
}

static protocore_net_err cc_do_close(protocore_net_call *cd)
{
    CcSendCall *k = (CcSendCall *)cd;
    ClientConn *c = k->c;
    if (c->pcb)
    {
        protocore_net_arg(c->pcb, EMBED_NULL);
        protocore_net_on_recv(c->pcb, EMBED_NULL);
        protocore_net_on_err(c->pcb, EMBED_NULL);
        protocore_net_close(c->pcb);
        c->pcb = EMBED_NULL;
    }
    return PROTOCORE_NET_OK;
}

static protocore_net_err cc_do_recved(protocore_net_call *cd)
{
    CcRecvedCall *k = (CcRecvedCall *)cd;
    if (k->c->pcb)
    {
        protocore_net_recved(k->c->pcb, k->len); // reopen the window by the consumed bytes
    }
    return PROTOCORE_NET_OK;
}

// --- public API --------------------------------------------------------------

// Step the connection in `TCP_CLIENT_CTX(work)->conn`. Nothing waits. The timer of the connection bounds the
// connect, and a caller gets here from its own tick through connected(), is_closed(), available() or read().
//
// The one time source (server/clock/clock.h). Clock.ms holds the last reading. The caller of this module
// polls in a loop of its own, with no dispatch pass in it. Thus this function takes the reading.
static embed_u32 cc_now(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms;
}

static void cc_pump(embed_u8 *work)
{
    ClientConn *c = TCP_CLIENT_CTX(work)->conn;
    if (!EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->in_use) ||
        EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->connected) ||
        EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->closed))
    {
        return;
    }
    if ((embed_u32)(cc_now() - c->timer) >= c->timeout_ms)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->closed,
                   .value = EMBED_TRUE); // out of time: the connect did not come up
    }
}

void protocore_tcp_client_open(embed_u8 *work)
{
    if (TcpClientV.dial.ipv4 == 0u)
    {
        TcpClientV.i32 = -2;
        return;
    }
    TcpClientV.i32 = -1;
    for (int i = 0; i < PROTOCORE_CLIENT_CONNS; i++)
    {
        if (!EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                        .word = &TCP_CLIENT_CTX(work)->cc[i].in_use))
        {
            TcpClientV.i32 = i;
            break;
        }
    }
    if (TcpClientV.i32 < 0)
    {
        return; // pool full
    }

    ClientConn *c = &TCP_CLIENT_CTX(work)->cc[TcpClientV.i32];
    c->pcb = EMBED_NULL;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->connected, .value = EMBED_FALSE);
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->closed, .value = EMBED_FALSE);
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &c->ring, .buf = c->rx, .capacity = PROTOCORE_CLIENT_RX_BUF,
                     .segment_count = 1u);
    c->timeout_ms = TcpClientV.dial.timeout_ms;
    c->timer = cc_now();
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->in_use, .value = EMBED_TRUE);
    TCP_CLIENT_CTX(work)->conn = c;

    // The connect goes out here, in the opening call.
    const embed_u32 ip = TcpClientV.dial.ipv4;
    CcConnCall k;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &k, .val = 0, .bytes = EMBED_SIZEOF(k));
    k.c = c;
    protocore_net_ip4_set(&k.addr, (embed_u8)(ip >> 24), (embed_u8)(ip >> 16), (embed_u8)(ip >> 8), (embed_u8)ip);
    k.port = TcpClientV.dial.port;
    protocore_net_call_marshal(cc_do_connect, &k.base);
    if (k.result != PROTOCORE_NET_OK)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &c->closed, .value = EMBED_TRUE);
    }
}

void protocore_tcp_client_connected(embed_u8 *work)
{
    if (TcpClientV.cid < 0 || TcpClientV.cid >= PROTOCORE_CLIENT_CONNS ||
        !EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                    .word = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid].in_use))
    {
        TcpClientV.ok = EMBED_FALSE;
        return;
    }
    TCP_CLIENT_CTX(work)->conn = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid];
    cc_pump(work);
    TcpClientV.ok = (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                .word = &TCP_CLIENT_CTX(work)->conn->connected) != 0u) &&
                    (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                .word = &TCP_CLIENT_CTX(work)->conn->closed) == 0u);
}

// A peer can take the connection, send its octets and close it between two calls. connected() is then false, and this
// answer is still true.
void protocore_tcp_client_opened(embed_u8 *work)
{
    if (TcpClientV.cid < 0 || TcpClientV.cid >= PROTOCORE_CLIENT_CONNS ||
        !EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                    .word = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid].in_use))
    {
        TcpClientV.ok = EMBED_FALSE;
        return;
    }
    TCP_CLIENT_CTX(work)->conn = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid];
    cc_pump(work);
    TcpClientV.ok = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                               .word = &TCP_CLIENT_CTX(work)->conn->connected) != 0u;
}

void protocore_tcp_client_is_closed(embed_u8 *work)
{
    if (TcpClientV.cid < 0 || TcpClientV.cid >= PROTOCORE_CLIENT_CONNS)
    {
        TcpClientV.ok = EMBED_TRUE;
        return;
    }
    TCP_CLIENT_CTX(work)->conn = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid];
    cc_pump(work);
    TcpClientV.ok = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                               .word = &TCP_CLIENT_CTX(work)->conn->closed) != 0u;
}

void protocore_tcp_client_send(embed_u8 *work)
{
    if (TcpClientV.cid < 0 || TcpClientV.cid >= PROTOCORE_CLIENT_CONNS ||
        !EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                    .word = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid].in_use))
    {
        TcpClientV.ok = EMBED_FALSE;
        return;
    }
    CcSendCall k;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &k, .val = 0, .bytes = EMBED_SIZEOF(k));
    k.c = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid];
    k.data = TcpClientV.io.data;
    k.len = (embed_u16)(TcpClientV.io.len > 0xFFFF ? 0xFFFF : TcpClientV.io.len);
    protocore_net_call_marshal(cc_do_send, &k.base);
    TcpClientV.ok = k.result == PROTOCORE_NET_OK;
}

// A peer that sent its FIN can still read, and its socket takes bytes. A socket with no block, or a connect that did
// not come up in its time, takes none.
void protocore_tcp_client_sndbuf(embed_u8 *work)
{
    TcpClientV.n = 0u;
    TcpClientV.ok = EMBED_FALSE;
    if (TcpClientV.cid < 0 || TcpClientV.cid >= PROTOCORE_CLIENT_CONNS)
    {
        return;
    }
    const ClientConn *const c = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid];
    const protocore_pcb *const pcb = c->pcb;
    const embed_bool failed =
        (embed_bool)(EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->closed) != 0u &&
                     EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &c->connected) == 0u);
    if (pcb == EMBED_NULL || failed)
    {
        return;
    }
    TcpClientV.n = protocore_net_sndbuf(pcb);
    TcpClientV.ok = EMBED_TRUE;
}

void protocore_tcp_client_available(embed_u8 *work)
{
    if (TcpClientV.cid < 0 || TcpClientV.cid >= PROTOCORE_CLIENT_CONNS)
    {
        TcpClientV.n = 0;
        return;
    }
    TCP_CLIENT_CTX(work)->conn = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid];
    // Step the open here too, not only in connected() / is_closed(). A caller can poll a connection
    // only for the bytes that arrived. Without this step, that caller does not move a connect that
    // is not up. It then waits on an empty ring until its own timer ends.
    cc_pump(work);
    TcpClientV.n = EMBED_CALL(anularis.available, AnularisCfg, .ring = &TCP_CLIENT_CTX(work)->conn->ring);
}

void protocore_tcp_client_read(embed_u8 *work)
{
    if (TcpClientV.cid < 0 || TcpClientV.cid >= PROTOCORE_CLIENT_CONNS)
    {
        TcpClientV.n = 0;
        return;
    }
    TCP_CLIENT_CTX(work)->conn = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid];
    cc_pump(work); // as in available(): a caller that only ever reads still steps its open along
    TcpClientV.n = EMBED_CALL(anularis.read, AnularisCfg, .ring = &TCP_CLIENT_CTX(work)->conn->ring,
                              .dst = TcpClientV.io.buf, .bytes = TcpClientV.io.cap);
    if (TcpClientV.n > 0 && TCP_CLIENT_CTX(work)->conn->pcb)
    {
        // Ack-on-consume: reopen the receive window by exactly what we just drained.
        CcRecvedCall k;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &k, .val = 0, .bytes = EMBED_SIZEOF(k));
        k.c = TCP_CLIENT_CTX(work)->conn;
        k.len = (embed_u16)TcpClientV.n;
        protocore_net_call_marshal(cc_do_recved, &k.base);
    }
}

void protocore_tcp_client_close(embed_u8 *work)
{
    if (TcpClientV.cid < 0 || TcpClientV.cid >= PROTOCORE_CLIENT_CONNS ||
        !EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                    .word = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid].in_use))
    {
        return;
    }
    CcSendCall k;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &k, .val = 0, .bytes = EMBED_SIZEOF(k));
    k.c = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid];
    protocore_net_call_marshal(cc_do_close, &k.base);
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg,
               .word = &TCP_CLIENT_CTX(work)->cc[TcpClientV.cid].in_use, .value = EMBED_FALSE);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
TcpClientVars TcpClientV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TCP_CLIENT
