// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file relay_listener.c
 * @brief Server-side TCP relay / DNAT listener (see relay_listener.h). Bridges a ProtoConn::PROTO_RELAY
 *        connection to an origin protocore_client connection via the pure relay engine.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_RELAY

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "server/net/relay/relay_listener/relay_listener.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/session/session.h"                 // Session.proto->add: the handler registration
#include "network_drivers/transport/tcp/client/client.h"     // TcpClient: the dialed connection
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the accepted slot
#include "network_drivers/transport/tcp/tcp.h"
#include "server/core/proto_handler/proto_handler.h"
#include "server/net/relay/relay/relay.h"
#if PROTOCORE_ENABLE_RADIO_POWER
#include "network_drivers/physical/radio_power/radio_power.h" // keep the radio awake during a relayed transfer
#endif

// One published front port -> origin.
typedef struct
{
    embed_bool active;
    embed_u8 listener_id;
    char host[PROTOCORE_RELAY_HOST_MAX];
    embed_u16 port;
} RelayBind;

// One live relayed connection: an inbound conn slot bridged to an origin protocore_client.
typedef struct
{
    embed_bool active;
    embed_bool dialing; ///< the name of the origin resolves; each pass asks the dial again
    embed_u8 conn_slot;
    int origin_cid;
    const RelayBind *bind; ///< the origin that the bridge dials
    protocore_relay relay;
} RelayBridge;

// All of the listener's mutable state in one owned, feature-gated context (least-privilege; the
// owner-context guard requires the single file-scope mutable to be a `*Ctx` instance).
typedef struct
{
    RelayBind binds[PROTOCORE_RELAY_MAX_PUBLISH];
    RelayBridge bridges[PROTOCORE_RELAY_MAX_CONNS];
    embed_bool registered;
} RelayListenerCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define RELAY_LISTENER_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    RELAY_LISTENER_OFF_CTX + EMBED_SIZEOF(RelayListenerCtx) <= PROTOCORE_RELAY_LISTENER_BORROW,
    "PROTOCORE_RELAY_LISTENER_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    RELAY_LISTENER_OFF_CTX % EMBED_ALIGNOF(RelayListenerCtx) == 0,
    "RELAY_LISTENER_OFF_CTX is not a multiple of alignof(RelayListenerCtx) - RELAY_LISTENER_CTX() would "
    "return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define RELAY_LISTENER_CTX(w)                                                                                          \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const RelayListenerCtx *)(const void *)((w) + RELAY_LISTENER_OFF_CTX),                      \
        default: (RelayListenerCtx *)(void *)((w) + RELAY_LISTENER_OFF_CTX))

static RelayBind *bind_by_listener(embed_u8 *work, embed_u8 lid)
{
    for (int i = 0; i < PROTOCORE_RELAY_MAX_PUBLISH; i++)
    {
        if (RELAY_LISTENER_CTX(work)->binds[i].active && RELAY_LISTENER_CTX(work)->binds[i].listener_id == lid)
        {
            return &RELAY_LISTENER_CTX(work)->binds[i];
        }
    }
    return EMBED_NULL;
}

static RelayBridge *bridge_by_conn(embed_u8 *work, embed_u8 slot)
{
    for (int i = 0; i < PROTOCORE_RELAY_MAX_CONNS; i++)
    {
        if (RELAY_LISTENER_CTX(work)->bridges[i].active && RELAY_LISTENER_CTX(work)->bridges[i].conn_slot == slot)
        {
            return &RELAY_LISTENER_CTX(work)->bridges[i];
        }
    }
    return EMBED_NULL;
}

static int bridge_find_free(embed_u8 *work)
{
    for (int i = 0; i < PROTOCORE_RELAY_MAX_CONNS; i++)
    {
        if (!RELAY_LISTENER_CTX(work)->bridges[i].active)
        {
            return i;
        }
    }
    return -1;
}

// --- Relay seams (ctx = the RelayBridge). ---
// Inbound (a) = the accepted server connection; its EOF arrives out of band via relay_on_close.
static int a_recv(void *c, embed_u8 *buf, embed_word cap)
{
    RelayBridge *br = (RelayBridge *)c;
    ConnPoolV.slot = br->conn_slot;
    ConnPool.available(protocore_conn_pool_span());
    if (ConnPoolV.n)
    {
        ConnPoolV.slot = br->conn_slot;
        ConnPoolV.io.buf = buf;
        ConnPoolV.io.cap = cap;
        ConnPool.read(protocore_conn_pool_span());
        return (int)ConnPoolV.n;
    }
    return 0;
}
static int a_send(void *c, const embed_u8 *buf, embed_word len)
{
    RelayBridge *br = (RelayBridge *)c;
    // Send as much as the inbound TCP send window currently allows (partial), not all-or-nothing: a
    // whole PROTOCORE_RELAY_BUF chunk rarely fits tcp_sndbuf in one shot, and a failed all-or-nothing send
    // forwards zero bytes and stalls the transfer. room==0 is real backpressure - the pump retries.
    ConnPoolV.slot = br->conn_slot;
    ConnPool.sndbuf(protocore_conn_pool_span());
    embed_u16 room = ConnPoolV.u16;
    if (room == 0)
    {
        return 0;
    }
    embed_u16 n = room;
    if (len < (embed_word)room)
    {
        // Explicit cast narrows len, which the test above holds below room, a 16-bit count
        n = (embed_u16)len;
    }
    ConnPoolV.slot = br->conn_slot;
    ConnPoolV.io.data = buf;
    ConnPoolV.io.len = n;
    ConnPool.send(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return 0;
    }
    return (int)n;
}
// Origin (b) = the outbound protocore_client; it reports EOF through the recv seam.
static int b_recv(void *c, embed_u8 *buf, embed_word cap)
{
    RelayBridge *br = (RelayBridge *)c;
    TcpClientV.cid = br->origin_cid;
    TcpClientV.io.buf = buf;
    TcpClientV.io.cap = cap;
    TcpClient.read(protocore_tcp_client_span());
    embed_word n = TcpClientV.n;
    if (n)
    {
        return (int)n;
    }
    TcpClientV.cid = br->origin_cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    if (TcpClientV.ok)
    {
        return -1; // the origin closed, and every byte that it sent is out of the ring
    }
    return 0;
}
static int b_send(void *c, const embed_u8 *buf, embed_word len)
{
    RelayBridge *br = (RelayBridge *)c;
    TcpClientV.cid = br->origin_cid;
    TcpClientV.io.data = buf;
    TcpClientV.io.len = len;
    TcpClient.send(protocore_tcp_client_span());
    if (!TcpClientV.ok)
    {
        return 0;
    }
    return (int)len;
}

// Close the origin (and optionally the inbound) and free the bridge. active=false first so a
// re-entrant close callback is a no-op.
static void teardown(RelayBridge *br, embed_bool close_inbound)
{
    br->active = EMBED_FALSE;
#if PROTOCORE_ENABLE_RADIO_POWER
    Radio.busy_release(protocore_radio_power_span()); // this bridge is done relaying
#endif
    TcpClientV.cid = br->origin_cid;
    TcpClient.close(protocore_tcp_client_span());
    if (close_inbound)
    {
        ConnPoolV.slot = br->conn_slot;
        ConnPool.close(protocore_conn_pool_span());
    }
}

// The name of the origin resolves, then its connection opens, and the relay starts. While the query is out, the dial
// reports busy, and the next pass asks again. The bytes of the inbound connection wait in its receive ring.
static void dial_step(embed_u8 *work, RelayBridge *br)
{
    DialV.dial.host = br->bind->host;
    DialV.dial.port = br->bind->port;
    DialV.dial.timeout_ms = PROTOCORE_RELAY_CONNECT_MS;
    Dial.open(protocore_tcp_client_span());
    if (DialV.state == PROTOCORE_DNS_BUSY)
    {
        return;
    }
    br->dialing = EMBED_FALSE;
    if (DialV.i32 < 0)
    {
        teardown(br, EMBED_TRUE); // the name did not resolve, or no client entry is free
        return;
    }
    // The connection is not up yet, and the bridge starts. The pump steps the connect through the is_closed of b_recv.
    // A send before the connection is up reads as backpressure, and the pump tries it again. PROTOCORE_RELAY_CONNECT_MS
    // ends an origin that never answers.
    br->origin_cid = DialV.i32;
    protocore_relay_end a = {a_recv, a_send, EMBED_NULL, br};
    protocore_relay_end b = {b_recv, b_send, EMBED_NULL, br};
    RelayV.init_args.r = &br->relay;
    RelayV.init_args.client = &a;
    RelayV.init_args.origin = &b;
    Relay.init(work);
}

// Pump the bridge one pass and tear it down if the origin ended or the pump errored.
static void service(embed_u8 *work, embed_u8 slot)
{
    RelayBridge *br = bridge_by_conn(work, slot);
    if (!br)
    {
        return;
    }
    if (br->dialing)
    {
        dial_step(work, br);
        return;
    }
    // Drain as much as the buffers allow this pass: keep stepping while a step actually moves bytes,
    // so one poll forwards the whole buffered origin RX ring (PROTOCORE_CLIENT_RX_BUF) instead of a single
    // PROTOCORE_RELAY_BUF chunk. Bounded by PROTOCORE_RELAY_DRAIN_MAX so one busy bridge cannot starve others.
    for (int pass = 0; pass < PROTOCORE_RELAY_DRAIN_MAX; pass++)
    {
        embed_u32 moved = br->relay.bytes_a2b + br->relay.bytes_b2a;
        RelayV.step_args.r = &br->relay;
        Relay.step(work);
        protocore_relay_status st = RelayV.status;
        if (st == PROTOCORE_RELAY_ERROR || st == PROTOCORE_RELAY_DONE)
        {
            teardown(br, EMBED_TRUE);
            return;
        }
        if (br->relay.bytes_a2b + br->relay.bytes_b2a == moved)
        {
            break; // no progress this pass; nothing more buffered to move right now
        }
    }
    // origin closed and everything it sent has been forwarded -> nothing more to do
    TcpClientV.cid = br->origin_cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    const embed_bool origin_closed = TcpClientV.ok;
    TcpClientV.cid = br->origin_cid;
    TcpClient.available(protocore_tcp_client_span());
    if (origin_closed && TcpClientV.n == 0 && br->relay.b2a_off >= br->relay.b2a_len)
    {
        teardown(br, EMBED_TRUE);
    }
}

static void relay_on_accept(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_relay_listener_span();

    ConnPoolV.slot = slot;
    ConnPool.listener_id(protocore_conn_pool_span());
    RelayBind *bd = bind_by_listener(work, ConnPoolV.u8);
    if (!bd)
    {
        ConnPoolV.slot = slot;
        ConnPool.close(protocore_conn_pool_span()); // no origin published for this listener
        return;
    }
    int idx = bridge_find_free(work);
    if (idx < 0)
    {
        ConnPoolV.slot = slot;
        ConnPool.close(protocore_conn_pool_span()); // bridge table full
        return;
    }
    RelayBridge *br = &RELAY_LISTENER_CTX(work)->bridges[idx];
    br->active = EMBED_TRUE;
    br->dialing = EMBED_TRUE;
    br->conn_slot = slot;
    br->origin_cid = -1;
    br->bind = bd;
#if PROTOCORE_ENABLE_RADIO_POWER
    Radio.busy_hold(protocore_radio_power_span()); // hold the radio awake for the life of this bridge
#endif
    dial_step(work, br); // a dotted quad opens here, in the accept
}

static void relay_on_data(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_relay_listener_span();

    service(work, slot);
}

static void relay_on_poll(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_relay_listener_span();

    ConnPoolV.slot = slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return;
    }
    service(work, slot);
}

static void relay_on_close(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_relay_listener_span();

    RelayBridge *br = bridge_by_conn(work, slot);
    if (br)
    {
        teardown(br, EMBED_FALSE); // the transport already owns the closing inbound slot
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to. on_abort is
// unset: a null one falls back to on_close.
static const ProtoHandler s_relay_handler = {
    .on_accept = relay_on_accept, .on_data = relay_on_data, .on_close = relay_on_close, .on_poll = relay_on_poll};

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_RELAY_LISTENER_BORROW persistent bytes
} RelayListenerOwnCtx;
static RelayListenerOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(relay_listener_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_RELAY_LISTENER_BORROW));
LocusCarcerum(relay_listener_span_site, MMGR_MAXIMUM_SECURITY(relay_listener_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_relay_listener_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&relay_listener_span_site.relay_listener_span_cells,
                                                                 PROTOCORE_RELAY_LISTENER_BORROW);
    }
    return s_own.borrow;
}

embed_bool protocore_relay_listener_publish(embed_u8 *work, embed_u8 listener_id, const char *origin_host,
                                            embed_u16 origin_port)
{
    if (!origin_host)
    {
        return EMBED_FALSE;
    }
    embed_word hl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = origin_host, .cap = PROTOCORE_RELAY_HOST_MAX + 1);
    if (hl == 0 || hl >= PROTOCORE_RELAY_HOST_MAX)
    {
        return EMBED_FALSE;
    }
    int idx = -1;
    for (int i = 0; i < PROTOCORE_RELAY_MAX_PUBLISH; i++)
    {
        if (!RELAY_LISTENER_CTX(work)->binds[i].active)
        {
            idx = i;
            break;
        }
    }
    if (idx < 0)
    {
        return EMBED_FALSE;
    }
    RELAY_LISTENER_CTX(work)->binds[idx].active = EMBED_TRUE;
    RELAY_LISTENER_CTX(work)->binds[idx].listener_id = listener_id;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = RELAY_LISTENER_CTX(work)->binds[idx].host, .src = origin_host,
               .bytes = hl + 1);
    RELAY_LISTENER_CTX(work)->binds[idx].port = origin_port;
    if (!RELAY_LISTENER_CTX(work)->registered)
    {
        ProtocolsV.proto = PROTO_RELAY;
        ProtocolsV.h = &s_relay_handler;
        Protocols.add(protocore_session_span());
        RELAY_LISTENER_CTX(work)->registered = EMBED_TRUE;
    }
    return EMBED_TRUE;
}

void protocore_relay_listener_reset(embed_u8 *work)
{
    for (int i = 0; i < PROTOCORE_RELAY_MAX_PUBLISH; i++)
    {
        RELAY_LISTENER_CTX(work)->binds[i].active = EMBED_FALSE;
    }
    for (int i = 0; i < PROTOCORE_RELAY_MAX_CONNS; i++)
    {
        if (RELAY_LISTENER_CTX(work)->bridges[i].active)
        {
            RELAY_LISTENER_CTX(work)->bridges[i].active = EMBED_FALSE;
#if PROTOCORE_ENABLE_RADIO_POWER
            Radio.busy_release(protocore_radio_power_span()); // balance the hold taken when the bridge was opened
#endif
        }
    }
}

#endif // PROTOCORE_ENABLE_RELAY
