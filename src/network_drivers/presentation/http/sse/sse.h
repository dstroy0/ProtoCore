// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sse.h
 * @brief Layer 6 (Presentation) -- Server-Sent Events connection pool.
 *
 * An event stream (WHATWG HTML Living Standard, Server-sent events) is the response to one GET request, with the
 * Content-Type text/event-stream. The connection stays open after the header fields. Then the server can send an event
 * record at any time.
 *
 * **Event record format** (WHATWG HTML, Server-sent events)
 * ```
 * [event: <name>\n]
 * [id: <id>\n]
 * data: <line>\n      (one for each line of the data)
 * \n
 * ```
 *
 * Each SseConn has one connection of conn_pool[] until the client ends the subscription. MAX_SSE_CONNS bounds the
 * number of streams at one time.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SSE_H
#define PROTOCORE_SSE_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_SSE

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Per-connection SSE state
// ---------------------------------------------------------------------------

/**
 * @brief SSE connection state stored in protocore_sse_pool[].
 *
 * The upgrade takes an entry before it sends the header fields. slot_id is the index of its connection in conn_pool[].
 */
typedef struct
{
    embed_u8 protocore_sse_id; ///< Index into protocore_sse_pool[] (set at init).
    embed_u8 slot_id;          ///< The connection of this stream in conn_pool[].
    embed_bool active;         ///< True when this entry is in use.

    /** Path this client subscribed to (for protocore_sse_broadcast() matching). */
    char path[MAX_PATH_LEN];
} SseConn;

/** @brief Pool of SSE connection state, one per MAX_SSE_CONNS. Defined in sse.c. */
extern SseConn protocore_sse_pool[MAX_SSE_CONNS];

/**
 * @brief Callback fired when a new SSE client connects.
 *
 * Use protocore_sse_send() inside this callback to push an initial event if needed.
 *
 * @param protocore_sse_id  Index into protocore_sse_pool[] for this connection.
 */
typedef void (*SseConnectHandler)(embed_u8 protocore_sse_id);

/** @brief One subscribe route: the path, and what an open on it runs. */
typedef struct
{
    const char *path;             ///< the path a client subscribed to
    SseConnectHandler on_connect; ///< the subscribe handler a route records
} SseRouteArgs;

/** @brief The fields of one text/event-stream record. */
typedef struct
{
    const char *data;     ///< the event data; required
    const char *event;    ///< the event name; optional
    const char *event_id; ///< the event id; optional
} SseEventArgs;

/** @brief Where a formatted record lands. */
typedef struct
{
    char *buf;      ///< where format writes
    embed_word cap; ///< how much room it has
} SseOutArgs;

// ---------------------------------------------------------------------------
// SSE pool API
// ---------------------------------------------------------------------------

/** @brief The id a route carries when it serves no SSE stream. */
#define PROTOCORE_SSE_NONE 0xFFu

/**
 * @brief The event streams this server holds open, and what one carries.
 *
 * A caller sets the members a call takes, invokes it through ::Sse, and reads the outcome off the
 * same handle.
 *
 * @var SseVars::slot
 *                           the connection that a call acts on
 * @var SseVars::id
 *                           the route id a lookup names
 * @var SseVars::route
 *                           what one subscribe route records
 * @var SseVars::stream
 *                           the stream a write goes to
 * @var SseVars::event_args
 *                           the fields of one event record
 * @var SseVars::out
 *                           where a format writes
 * @var SseVars::ok
 *                           a call's true/false outcome
 * @var SseVars::u8
 *                           the route id an add reports, or ::PROTOCORE_SSE_NONE when full
 * @var SseVars::n
 *                           bytes that format wrote, without the NUL at the end
 * @var SseVars::conn
 *                           the stream an alloc or a find reports, or EMBED_NULL
 * @var SseVars::handler
 *                           the subscribe handler a lookup reports, or EMBED_NULL
 * @var SseNs::route_add
 *                             record one route's subscribe handler
 * @var SseNs::route_reset
 *                             empty the handler table, together with the routes that have its ids
 * @var SseNs::route_connect
 *                             the subscribe handler an id names
 * @var SseNs::init
 *                             set each entry of the pool inactive
 * @var SseNs::alloc
 *                             take a stream and bind it to a connection
 * @var SseNs::find
 *                             the stream of a connection
 * @var SseNs::free
 *                             release the stream of a connection
 * @var SseNs::stream_open
 *                             run the connect of the route for the stream of a TCP connection; ok tells if the
 *                             connection has one
 * @var SseNs::stream_close
 *                             release the stream of a TCP connection; ok tells if it had one
 * @var SseNs::format
 *                             format one event record into out.buf, no transport
 * @var SseNs::write
 *                             format one event record and send it to the stream
 *
 * Every entry takes the borrow of the module. The file sse.c alone sets the layout of those bytes, and this
 * file never names it. A caller gets one from ::protocore_sse_span.
 *
 * format writes the event name and the id when the caller gives them. Then it writes one data field for each line of
 * the data. It refuses a name or an id with a line end in it, because the client
 * reads the rest as a new field. It uses no connection. write sends the record that format wrote, and the caller
 * flushes the connection.
 */
typedef struct
{
    embed_u8 slot;           ///< the connection that a call acts on
    embed_u8 id;             ///< the route id a lookup names
    SseConn *stream;         ///< the stream a write goes to
    SseRouteArgs route;      ///< what one subscribe route records
    SseEventArgs event_args; ///< the fields of one event record
    SseOutArgs out;          ///< where a format writes
    embed_bool ok;
    embed_u8 u8;
    int n;
    SseConn *conn;
    SseConnectHandler handler;
} SseVars;

/** @brief The operands and the outcome. */
extern SseVars SseV;

/** @brief The entries. */
typedef struct
{
    void (*const route_add)(embed_u8 *work);
    void (*const route_reset)(embed_u8 *work);
    void (*const route_connect)(embed_u8 *work);
    void (*const init)(embed_u8 *work);
    void (*const alloc)(embed_u8 *work);
    void (*const find)(embed_u8 *work);
    void (*const free)(embed_u8 *work);
    void (*const stream_open)(embed_u8 *work);
    void (*const stream_close)(embed_u8 *work);
    void (*const format)(embed_u8 *work);
    void (*const write)(embed_u8 *work);
} SseNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SseV, or a region of the borrow at a fixed offset.
void protocore_sse_route_add(embed_u8 *work);
void protocore_sse_route_reset(embed_u8 *work);
void protocore_sse_route_connect(embed_u8 *work);
void protocore_sse_init(embed_u8 *work);
void protocore_sse_alloc(embed_u8 *work);
void protocore_sse_find(embed_u8 *work);
void protocore_sse_free(embed_u8 *work);
void protocore_sse_stream_open(embed_u8 *work);
void protocore_sse_stream_close(embed_u8 *work);
void protocore_sse_format(embed_u8 *work);
void protocore_sse_write(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Sse.route_add(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const SseNs Sse __attribute__((unused)) = {
    .route_add = protocore_sse_route_add,
    .route_reset = protocore_sse_route_reset,
    .route_connect = protocore_sse_route_connect,
    .init = protocore_sse_init,
    .alloc = protocore_sse_alloc,
    .find = protocore_sse_find,
    .free = protocore_sse_free,
    .stream_open = protocore_sse_stream_open,
    .stream_close = protocore_sse_stream_close,
    .format = protocore_sse_format,
    .write = protocore_sse_write,
};

/** @brief Not an entry. An entry takes a borrow, and that borrow comes from here. */
embed_u8 *protocore_sse_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSE

#endif
