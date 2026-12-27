// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file common.h
 * @brief Layer 4 (Transport) - the connection state every half of TCP reads.
 *
 * RFC 9293 sec 3.3.1 calls these the key connection state variables. Here that is the pool entry: its lifecycle state,
 * its receive ring, and the identity fields that the layers above filter on. All of these read this header: the server
 * (sec 3.9.1.1 passive OPEN), the client (active OPEN), the protocol engine (sec 3.10) and the lower-level seam (sec
 * 3.9.2). No one of them declares its own copy.
 *
 * The event record is in evt.h, which this header includes. The connection state below is an atomic word of
 * embedded_types. The sketches include only evt.h, because they need the record, and not the connection.
 *
 * **Concurrency model**
 * | Context          | Reads                        | Writes                   |
 * |------------------|------------------------------|--------------------------|
 * | stack callbacks  | anularis.vacant (to check)   | anularis.put             |
 * | main loop        | anularis.available/read/peek | anularis.read/consume    |
 *
 * The receive ring is a memoria_anularis ring over the own aligned rx_buffer of the connection. It has one producer
 * (the stack callbacks) and one consumer (the worker that owns it), with the order inside the ring. `state` is an
 * embed_atomic_u32 of embedded_types, and each access is an EMBED_CALL of embed_atomic_u32_table.
 *
 * **Backpressure (lossless)** A whole inbound segment can be too large for the free ring space. The recv callback then
 * refuses it, and does not take ownership of it. The stack holds it, and delivers it again after the main loop drains
 * the ring. Thus no received byte drops. Requires RX_BUF_SIZE > one TCP segment (TCP_MSS).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TCP_COMMON_H
#define PROTOCORE_TCP_COMMON_H

#include "config/platform/platform.h"
#include "memoria_anularis/memoria_anularis.h"     // mmgr_ring: the receive ring, and the loculi of the connections
#include "network_drivers/transport/tcp/evt/evt.h" // EvtType, TcpEvt: what this layer posts to a listener queue
#include "shared/ip/ip.h"                          // protocore_ip (family-tagged peer address)

#include "protocore_config.h"

EMBED_BEGIN_DECLS

// ConnState and the CONN_* names are in evt.h, which this header includes. The `signaling` layer reads the state of a
// connection, and gets to this layer through protocore.h.

/**
 * @brief A single TCP connection context.
 *
 * Sized so that `MAX_CONNS` instances fit in a static array with no
 * fragmentation. Only the main-loop task can access the fields, except
 * the ring and the state.
 */
typedef struct TcpConn
{
    embed_u8 id;                ///< Fixed connection index (0 … MAX_CONNS-1).
    embed_atomic_u32 state;     ///< Lifecycle state; acquire/release for inter-task visibility.
    protocore_pcb *pcb;         ///< Stack control block; null when the entry is free.
    embed_u32 serial;           ///< Count of the accepts on this entry; tells a new connection from the last one.
    embed_u32 last_activity_ms; ///< `protocore_millis()` timestamp of last TX/RX event.
    embed_u32 idle_ms;          ///< Idle limit from the listener at accept; 0 takes conn_timeout_ms of the pool.
    embed_bool drops;           ///< In CONN_CLOSING: read and drop the data that still comes from the peer.

    EMBED_ALIGN(MMGR_ALIGN_BYTES) embed_u8 rx_buffer[RX_BUF_SIZE]; ///< The ring's bytes, owned here.
    mmgr_ring rx;                                                  ///< The receive ring over rx_buffer.
    embed_word rx_unacked; ///< Bytes drained since the last ACK to the stack. Worker-only: the window is
                           ///< reopened by exactly these. Thus it tracks ring occupancy (ack-on-consume)
                           ///< and not copy.

    embed_u8 listener_id; ///< Index into listener_pool[]; set at accept time.
    embed_u8 owner;       ///< Worker that owns this connection (round-robin at accept). Always 0 at N=1.
    ProtoConn proto;      ///< Application protocol for this connection.
    embed_u8
        proto_slot; ///< Per-protocol session/pool index (0xFF = none): the SSH session, an MQTT/Modbus session, etc.
    protocore_if_kind iface; ///< Interface this connection arrived on; set at accept time.
    embed_u8 tls;            ///< Non-zero when this connection is TLS (set at accept time).
    /**
     * How the connection ended: EVT_DISCONNECT or EVT_ERROR, and 0 while it did not end. Only the pool writes it. An
     * ended connection keeps its entry until the worker told its protocol (ConnPool.end). Thus no new connection takes
     * the entry while an event of the old one waits.
     *
     * No queue holds the end. Thus a full queue or a stopped listener cannot lose it. The release store of the task
     * that ends the connection makes each of its earlier events visible to the worker.
     */
    embed_atomic_u32 end;
    // The response sink and the HTTP/2 and HTTP/3 per-connection fields are HTTP semantics, and are with HTTP. They use
    // the same connection index as key, as http_req_count already does.
} TcpConn;

/** @brief Sentinel for TcpConn.proto_slot, for "no per-protocol session bound". */
#define PROTOCORE_PROTO_SLOT_NONE 0xFFu

// ---------------------------------------------------------------------------
// Connection state, as loculi
// ---------------------------------------------------------------------------
//
// The availability of a connection is one loculus of the entry ring of the pool (protocol/protocol.c). It is not a
// field to load and compare. Loculus i stays claimed while conn_pool[i] is not CONN_FREE, and that keeps out the
// rx_buffer of the connection. It drops when the connection goes back to CONN_FREE. Written only through
// protocore_conn_set_state(). Thus it stays in step with the state.
//
// An entry is allocatable only when its loculus is free AND has no hold. anularis.loculus_ready is `free & ~held`, and
// anularis.loculus_next picks the lowest. The hold makes a second use safe. With no hold, an entry reads free while its
// bytes are still in use. The pool then gives the index to a new connection, on top of the data of the old one.
//
// RFC 9293 sec 3.6.1 keeps a connection identifier out of use to prevent that collision. Here it is a bit, and not a
// timer, because a pool index is not a socket, and has no quiet period to wait out.

_Static_assert(MAX_CONNS <= MMGR_RING_LOCULI,
               "every connection slot is a loculus; raise MMGR_RING_LOCULI with MAX_CONNS");

/**
 * @brief Access-point IPv4 address (network byte order), for the STA/AP interface tag.
 *
 * Zero when there is no access point configuration. Set through set_ap_ip(). The accept callback tags each connection
 * PROTOCORE_IF_WIFI_AP when its local IP equals this, else PROTOCORE_IF_WIFI_STA. Per-route interface filters use it.
 */
extern embed_u32 protocore_ap_ip;

/** @brief Static pool of connection contexts. Defined in protocol/protocol.c.
 *  Sized `CONN_POOL_SLOTS`: `MAX_CONNS` TCP entries, plus the reserved internal dispatch entries
 *  (HTTP/3). The TCP accept path only uses [0, MAX_CONNS). */
extern TcpConn conn_pool[CONN_POOL_SLOTS];

/** @brief The entry ring of the pool, whose loculi are the connections. Defined in protocol/protocol.c. */
extern mmgr_ring protocore_conn_slots;

// A caller drains the receive ring through ::ConnPool: available, read_byte, peek, consume and read. A caller asks
// about a connection through active, iface, listener_id, tls, owner, proto_of and pcb_of. The transport owns the ring.
// Nothing above this layer gets to rx_buffer or the ring itself.

// ---------------------------------------------------------------------------
// Listener pool entry
// ---------------------------------------------------------------------------

/**
 * @brief State for one TCP listen port.
 *
 * This struct embeds all queue storage. Thus the whole listener pool is in BSS, with no heap allocation in the listener
 * layer.
 *
 * A single `Listener` instance consumes:
 * @code{.c}
 *   EMBED_SIZEOF(protocore_pcb*) + EMBED_SIZEOF(protocore_platform_queue_ctrl) + EVT_QUEUE_DEPTH*EMBED_SIZEOF(TcpEvt)
 * @endcode
 *   + EMBED_SIZEOF(protocore_platform_queue) + 3 bytes overhead (port, proto, active).
 */
typedef struct
{
    embed_u16 port;            ///< TCP port this listener binds.
    ProtoConn proto;           ///< Application protocol for all connections accepted here.
    protocore_pcb *listen_pcb; ///< the listen control block; EMBED_NULL when inactive.
#if PROTOCORE_WORKER_COUNT == 1
    // One worker owns every connection. Thus the own queue of the listener is the only path of an event. With more than
    // one worker, an event goes to the queue of the owner of its connection, and no event comes to this one.
    protocore_platform_queue_ctrl _queue_struct;                     ///< Static queue descriptor.
    embed_u8 _queue_storage[EVT_QUEUE_DEPTH * EMBED_SIZEOF(TcpEvt)]; ///< Queue storage.
    protocore_platform_queue queue; ///< Handle returned by protocore_platform_queue_create().
#endif
    embed_bool active; ///< True after listener_add(), false after listener_stop().
    embed_bool tls;    ///< True when connections accepted here begin a TLS handshake.
    embed_u8 dscp;     ///< Per-listener DiffServ DSCP for accepted connections; PROTOCORE_DSCP_UNSET = use the default.
    embed_u32 idle_ms; ///< Idle limit of each connection accepted here; 0 takes conn_timeout_ms of the pool.
} Listener;

/**
 * @brief The row carries no code point of its own; accept() takes the server-wide default.
 *
 * Stated here, and not in diffserv.h, because it is a value of ::Listener::dscp, which every build has. A port names a
 * code point, or does not. ::PROTOCORE_ENABLE_DIFFSERV decides only if the accept callback stamps one into the DS
 * field.
 */
#define PROTOCORE_DSCP_UNSET 0xFF

/** @brief Static pool of listener contexts.  Defined in server.c. */
extern Listener listener_pool[MAX_LISTENERS];

EMBED_END_DECLS

#endif // PROTOCORE_TCP_COMMON_H
