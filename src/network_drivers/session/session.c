// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file session.c
 * @brief Layer 5 (Session) - event queue processor: opens, closes and controls connections.
 *
 * server_tick() is the only function here. Its bounded loop drains the platform queue of every
 * active listener in one call. Thus the application layer always sees the newest state before it
 * checks http_pool[].
 *
 * The proto field of the connection sends each event to the correct protocol handler. A connection must carry an
 * explicit protocol, which its listener assigns on accept. PROTO_NONE and each unregistered protocol resolve to no
 * handler, and the event drops.
 */

#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the connection of an event.
#include "network_drivers/transport/tcp/server/server.h"     // TcpListener: the queues that this tick drains.
#include "network_drivers/transport/udp/server/server.h"     // UdpListener: the datagram rings that this tick drains.
#include "server/clock/clock.h"                              // Clock.ms: the pass stamp an arm takes
#include "server/core/proto_handler/proto_handler.h"
#include "server/core/worker/worker.h"
#include "server/storage/filesystem/filesystem.h" // Fs: the source a released transfer still holds open

// This layer is protocol-agnostic. It owns only the dispatch mechanism (register / look up / route / drain), and names
// no protocol. The handler of each protocol lives in its own module. protocore_register_builtins() installs it
// (protocore_builtins.c, the policy list).

// ---------------------------------------------------------------------------
// Protocol-handler dispatch table (see proto_handler.h)
// ---------------------------------------------------------------------------
/**
 * @brief The layer's compile-time storage: the per-protocol handler table.
 *
 * All of it BSS. One named owner, unreachable from any other translation unit.
 */
// The per-connection tables session.h declares. All BSS.
embed_u32 http_req_start_ms[CONN_POOL_SLOTS];
const HttpRespSink *http_resp_sink[CONN_POOL_SLOTS];
#if PROTOCORE_ENABLE_HTTP2
embed_u8 http_h2[CONN_POOL_SLOTS];
embed_u8 http_h2_checked[CONN_POOL_SLOTS];
embed_u32 http_h2_stream[CONN_POOL_SLOTS];
#endif
#if PROTOCORE_ENABLE_FILE_SERVING
FileSend file_send[CONN_POOL_SLOTS];
#endif
#if PROTOCORE_ENABLE_SSH_SCP
ScpConn scp_conns[MAX_SSH_CONNS];
#endif
#if PROTOCORE_ENABLE_SSH_SFTP
SftpSession sftp_sess[MAX_SSH_CONNS];
#endif
#if PROTOCORE_ENABLE_HTTP3
embed_u8 http_h3[CONN_POOL_SLOTS];
embed_u32 http_h3_conn_id[CONN_POOL_SLOTS];
embed_u64 http_h3_stream[CONN_POOL_SLOTS];
#endif

struct SessionStorage
{
    const ProtoHandler *proto_handlers[PROTO_MAX_HANDLERS];
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SESSION_OFF_CTX 0u
EMBED_STATIC_ASSERT(SESSION_OFF_CTX + EMBED_SIZEOF(struct SessionStorage) <= PROTOCORE_SESSION_BORROW,
                    "PROTOCORE_SESSION_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SESSION_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SessionStorage *)(const void *)((w) + SESSION_OFF_CTX),                        \
        default: (struct SessionStorage *)(void *)((w) + SESSION_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SESSION_BORROW persistent bytes
} SessionOwnCtx;
static SessionOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(session_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SESSION_BORROW));
LocusCarcerum(session_span_site, MMGR_MINIMUM_SECURITY(session_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_session_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&session_span_site.session_span_cells, PROTOCORE_SESSION_BORROW);
    }
    return s_own.borrow;
}

void protocore_protocols_register_builtins(const embed_u8 *work)
{
    (void)work;
    protocore_register_builtins();
}

void protocore_protocols_add(embed_u8 *work)
{
    if ((unsigned)ProtocolsV.proto < PROTO_MAX_HANDLERS)
    {
        SESSION_CTX(work)->proto_handlers[(unsigned)ProtocolsV.proto] = ProtocolsV.h;
    }
}

void protocore_protocols_get(embed_u8 *work)
{
    // The requested protocol, read before the bootstrap below can touch it. The registration of the built-ins runs back
    // through THIS namespace, because protocore_builtins.c sets Protocols.proto once for each entry. A lookup that
    // reads Protocols.proto after that answers for the last registered protocol. It does not answer for the protocol
    // that the caller named.
    const ProtoConn want = ProtocolsV.proto;

    // Install the built-ins on first lookup so dispatch works before begin() (the native test
    // harness drives server_tick() directly). The list itself lives in protocore_builtins.c -
    // this dispatcher names no protocol. It just knows PROTO_HTTP is always registered, and
    // uses that as the "already bootstrapped" sentinel.
    if (!SESSION_CTX(work)->proto_handlers[(unsigned)PROTO_HTTP])
    {
        protocore_register_builtins();
        ProtocolsV.proto = want; // the handle names what the caller asked for, not the last built-in
    }
    // No implicit fallback: a connection must carry an explicit, registered protocol. PROTO_NONE and each unregistered
    // protocol resolve to EMBED_NULL (the event drops).
    ProtocolsV.handler =
        ((unsigned)want < PROTO_MAX_HANDLERS) ? SESSION_CTX(work)->proto_handlers[(unsigned)want] : EMBED_NULL;
}

// The connection is over. Thus this call releases all data that it carried between its requests. This layer opens and
// closes the connection. Thus this layer decides that the state of a connection is complete. An application that polls
// the transport to find that out decides the life of the connection from above it.
static void conn_release(embed_u8 slot)
{
    http_req_start_ms[slot] = 0;
#if PROTOCORE_ENABLE_FILE_SERVING
    if (file_send[slot].active)
    {
        Fs.io.handle = file_send[slot].fh; // the source outlived the connection reading it
        Fs.close(protocore_filesystem_span());
        file_send[slot].active = EMBED_FALSE;
    }
#endif
    // The SCP and SFTP transfers are on an SSH index, and not on this connection. The SSH close closes their files.
}

// The end of connection @p slot, after its last event. The entry goes to a new connection only after each event of the
// old one, and ConnPool.end frees it.
static void conn_end(embed_u8 slot)
{
    ConnPoolV.slot = slot;
    ConnPool.end(protocore_conn_pool_span());
}

// Dispatch one drained event to the protocol handler of its connection. The single-queue (N=1) and per-worker-queue
// (N>1) drain paths below share it.
static inline void dispatch_event(const TcpEvt *evt)
{
    // Send to the protocol handler of the connection. PROTO_NONE and each unregistered protocol have no handler. Thus
    // the event drops.
    ConnPoolV.slot = evt->slot_id;
    ConnPool.proto_of(protocore_conn_pool_span());
    ProtocolsV.proto = ConnPoolV.proto;
    protocore_protocols_get(protocore_session_span());
    const ProtoHandler *h = ProtocolsV.handler;
    if (!h)
    {
        // The end of a connection with no handler still gives its entry back.
        if (evt->type == EVT_DISCONNECT || evt->type == EVT_ERROR)
        {
            conn_release(evt->slot_id);
            conn_end(evt->slot_id);
        }
        return;
    }

    switch (evt->type)
    {
    case EVT_CONNECT:
        // This end can close a connection in the middle of a request, and no event tells that. Thus the start time of
        // that request is still here.
        http_req_start_ms[evt->slot_id] = 0;
        if (h->on_accept)
        {
            h->on_accept(evt->slot_id);
        }
        break;
    case EVT_DATA:
        // The first byte of a request arms the completion deadline. A request that is already in progress keeps its
        // arm. Zero means unarmed. Thus a clock of zero goes in as the millisecond before it, and never as a later one.
        // The elapsed time of a later stamp wraps past each deadline.
        if (http_req_start_ms[evt->slot_id] == 0)
        {
            http_req_start_ms[evt->slot_id] = (Clock.ms != 0u) ? Clock.ms : 0xFFFFFFFFu;
        }
        if (h->on_data)
        {
            h->on_data(evt->slot_id);
        }
        break;
    case EVT_DISCONNECT:
        if (h->on_close)
        {
            h->on_close(evt->slot_id);
        }
        conn_release(evt->slot_id);
        conn_end(evt->slot_id);
        break;
    case EVT_ERROR:
        // RFC 9293 sec 3.6 MUST-12: the application must know if the connection closed normally, or if it aborted. Thus
        // an abort goes to its own handler. A protocol with no abort handler uses on_close, with the same behavior as
        // before.
        if (h->on_abort)
        {
            h->on_abort(evt->slot_id);
        }
        else if (h->on_close)
        {
            h->on_close(evt->slot_id);
        }
        conn_release(evt->slot_id);
        conn_end(evt->slot_id);
        break;
    }
}

EMBED_STATIC_ASSERT(MAX_CONNS <= 32, "a mask of 32 bits has one bit for each connection");

// How connection @p slot of this worker ended: EVT_DISCONNECT, EVT_ERROR, or 0.
static embed_u8 end_of(embed_u8 slot)
{
    ConnPoolV.slot = slot;
    ConnPoolV.life.worker_id = SessionV.worker_id;
    ConnPool.ended(protocore_conn_pool_span());
    return ConnPoolV.u8;
}

// The connections of this worker that ended, as a mask of their entries.
static embed_u32 ended_conns(void)
{
    embed_u32 ended = 0u;
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        if (end_of(slot) != 0u)
        {
            ended |= 1u << slot;
        }
    }
    return ended;
}

// Drain each queue of this worker.
static void queues_drain(void)
{
    TcpEvt evt;
#if PROTOCORE_WORKER_COUNT > 1
    // Drain only the queue of this worker, because it is the sole consumer of its connections.
    TcpListenerV.q.worker_id = SessionV.worker_id;
    TcpListener.worker_queue(protocore_tcp_listener_span());
    if (!TcpListenerV.queue)
    {
        return;
    }
    while (protocore_platform_queue_recv(TcpListenerV.queue, &evt, 0) == PROTOCORE_PLATFORM_OK)
    {
        dispatch_event(&evt);
    }
#else
    // A single worker owns all connections; drain every listener queue.
    for (embed_u8 li = 0; li < MAX_LISTENERS; li++)
    {
        TcpListenerV.idx = li;
        TcpListener.listener_queue(protocore_tcp_listener_span());
        if (!TcpListenerV.queue)
        {
            continue;
        }

        while (protocore_platform_queue_recv(TcpListenerV.queue, &evt, 0) == PROTOCORE_PLATFORM_OK)
        {
            dispatch_event(&evt);
        }
    }
#endif
}

// The stop of the server drops the event queues. Thus no EVT_DISCONNECT or EVT_ERROR releases these connections.
void protocore_session_stop(const embed_u8 *work)
{
    (void)work;
    for (embed_u8 slot = 0; slot < MAX_CONNS; slot++)
    {
        conn_release(slot);
    }
}

void protocore_session_tick(const embed_u8 *work)
{
    (void)work;
    /*
     * Check timeouts BEFORE the drain of events. Thus the protocol of a connection that timed out hears of the end in
     * this tick. Each worker sweeps only the connections that it owns.
     */
    ConnPoolV.life.worker_id = SessionV.worker_id;
    ConnPoolV.life.conn_timeout_ms = SessionV.conn_timeout_ms;
    ConnPool.check_timeouts(protocore_conn_pool_span());

#if PROTOCORE_ENABLE_UDP
    // One set of datagram rings serves the whole server and not one per worker. Thus worker 0
    // drains them: the receive side runs each bound port's handler, the send side moves queued
    // frames to the wire.
    if (SessionV.worker_id == 0)
    {
        UdpListener.poll(protocore_udp_listener_span());
    }
#endif

    // The step reads the ends before the drain. A task posts each event of a connection before its end. Thus no event
    // of an ended connection waits after the drain. A stop of the server from a handler takes the ends away. Thus the
    // loop reads each one again.
    const embed_u32 ended = ended_conns();
    queues_drain();
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        const embed_u8 end = (ended & (1u << slot)) != 0u ? end_of(slot) : 0u;
        if (end != 0u)
        {
            const TcpEvt evt = {end, slot, 0u};
            dispatch_event(&evt);
        }
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
ProtocolsVars ProtocolsV;

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SessionVars SessionV = {
    .workers = &Workers,
};
