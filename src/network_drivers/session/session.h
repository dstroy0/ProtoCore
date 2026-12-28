// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file session.h
 * @brief Layer 5 (Session) - where a connection opens, closes, and gets its control.
 *
 * This layer decides the life of a connection. The transport signals that one arrived, ended or failed. This layer
 * turns that into an open, a close, or a dispatch to the protocol that owns the connection. It is above the server
 * core, and uses it, but is not a part of it. The worker pool turns the crank (server/core/worker.h). The protocol
 * registry says which handler gets the event (server/core/proto_handler.h).
 *
 * One tick drains every pending event in a single bounded loop. Thus the worst case is
 * O(queue_depth + MAX_CONNS) and not unbounded in the arrival rate.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SESSION_H
#define PROTOCORE_SESSION_H

#include "network_drivers/transport/tcp/evt/evt.h"   // EvtType, TcpEvt: the events this layer drains
#include "server/core/proto_handler/proto_handler.h" // ProtoHandler: the record ::Protocols binds
#include "server/core/worker/worker.h"               // WorkerNs: carried below as Session.workers

#include "protocore_config.h" // CONN_POOL_SLOTS, embed_bool: the tables below

// --- the protocol registry -------------------------------------------------------------
//
// Declared HERE, and not in server/core/proto_handler.h, which declares the ProtoHandler record that the application
// layer implements. The registration of a handler is connection lifetime, and this layer owns that. The storage is
// proto_handlers[PROTO_MAX_HANDLERS] inside SessionCtx. Every entry gets to it through SESSION_CTX(work), and every
// caller passes protocore_session_span(). With the declaration on the server side, the own header of the registry has
// no .c for the definition.

EMBED_BEGIN_DECLS

/**
 * @brief The protocol registry.
 *
 * A caller sets the members a call takes, invokes it through ::Protocols, and reads the outcome off
 * ::ProtocolsV. The handlers themselves live in SessionCtx, reached only through the borrow.
 *
 * @var ProtocolsVars::proto
 *                                          the protocol a call names
 * @var ProtocolsVars::h
 *                                          the handler an add binds to it
 * @var ProtocolsVars::handler
 *                                          the handler a lookup reports, or EMBED_NULL when none is bound
 * @var ProtoRegistryNs::register_builtins
 *                                          install every handler the build compiled in
 * @var ProtoRegistryNs::add
 *                                          bind one handler to one protocol
 * @var ProtoRegistryNs::get
 *                                          the handler for a protocol, or null if none is bound
 */
typedef struct
{
    ProtoConn proto;
    const ProtoHandler *h;
    const ProtoHandler *handler;
} ProtocolsVars;

/** @brief The operands and the outcome. */
extern ProtocolsVars ProtocolsV;

/** @brief The entries. */
typedef struct
{
    void (*const register_builtins)(const embed_u8 *work);
    void (*const add)(embed_u8 *work);
    void (*const get)(embed_u8 *work);
} ProtoRegistryNs;

// What the table binds, defined one time in the .c, with one parameter each. All other data of an entry is an operand
// in ProtocolsV, or a region of the borrow at a fixed offset.
void protocore_protocols_register_builtins(const embed_u8 *work);
void protocore_protocols_add(embed_u8 *work);
void protocore_protocols_get(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Protocols.register_builtins(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const ProtoRegistryNs Protocols __attribute__((unused)) = {
    .register_builtins = protocore_protocols_register_builtins,
    .add = protocore_protocols_add,
    .get = protocore_protocols_get,
};

/**
 * @brief Per-connection state, keyed on the transport connection index.
 *
 * A connection opens, closes, and gets its control here. Thus the state that a connection carries between its requests
 * is also here, and not in the layer that reads it. Sized `CONN_POOL_SLOTS`, and not `MAX_CONNS`, because the HTTP/3
 * dispatch entry is a reserved index above the TCP range. All BSS. Defined in session.c.
 *
 * @var http_req_start_ms
 *                         protocore_millis() at the first byte of the in-progress request (0 = none).
 *                         The request-header deadline (PROTOCORE_REQUEST_TIMEOUT_MS, slow-loris
 *                         defense) measures against this; unlike the transport's idle timer a
 *                         trickle byte cannot reset it.
 * @var http_resp_sink
 *                         the calls that take a response, per connection. EMBED_NULL is a connection of HTTP/1.1, and
 * its responses go to the transport as they are.
 */
extern embed_u32 http_req_start_ms[CONN_POOL_SLOTS];

/** @brief How a response ends. */
EMBED_ENUM_BYTE(HttpRespEnd, HTTP_RESP_NONE,
                HTTP_RESP_WHOLE,       ///< the client has the whole response
                HTTP_RESP_CUT,         ///< the response cannot go on, and the client must learn that
                HTTP_RESP_NEEDS_HTTP11 ///< only HTTP/1.1 has a response to this request
);

/**
 * @brief The calls of a protocol that frames a response itself, as HTTP/2 and HTTP/3 do.
 *
 * Each call takes the index of the connection. A response is one head, then the octets of its body in order, then its
 * end.
 */
typedef struct
{
    /** @brief Send the head. It is in the form of HTTP/1.1, up to the empty line. @p last: the response has no body. */
    embed_bool (*head)(embed_u8 slot, const char *text, embed_word len, embed_bool last);
    /** @brief Send an interim head, such as 100 (Continue), in the form of HTTP/1.1. The response comes after it. */
    embed_bool (*interim)(embed_u8 slot, const char *text, embed_word len);
    /** @brief The octets of the body that can go out now. FALSE: the client takes no more of this response. */
    embed_bool (*room)(embed_u8 slot, embed_word *octets);
    /** @brief Send octets of the body, and never more than the room. @p last: the body ends with them. */
    embed_bool (*body)(embed_u8 slot, const void *octets, embed_word len, embed_bool last);
    /** @brief End the response. TRUE: the response belongs to the request of the connection, and that request is over.
     */
    embed_bool (*end)(embed_u8 slot, HttpRespEnd how);
} HttpRespSink;

extern const HttpRespSink *http_resp_sink[CONN_POOL_SLOTS];

#if PROTOCORE_ENABLE_HTTP2
/**
 * @brief If the connection negotiated HTTP/2 (ALPN "h2"), if that check ran, and the
 * stream that it serves.
 *
 * RFC 9113 sec 5: a stream is an independent, bidirectional sequence of frames between the client and server in an
 * HTTP/2 connection. The endpoint that starts a stream assigns its identifier. Thus the stream of an answer is a
 * property of the connection, and not of the request in the parse.
 */
extern embed_u8 http_h2[CONN_POOL_SLOTS];
extern embed_u8 http_h2_checked[CONN_POOL_SLOTS];
extern embed_u32 http_h2_stream[CONN_POOL_SLOTS];
#endif

#if PROTOCORE_ENABLE_HTTP3
/** @brief The reserved HTTP/3 dispatch entry, and the QUIC connection and stream of the response route. */
extern embed_u8 http_h3[CONN_POOL_SLOTS];
extern embed_u32 http_h3_conn_id[CONN_POOL_SLOTS];
extern embed_u64 http_h3_stream[CONN_POOL_SLOTS];
#endif

#if PROTOCORE_ENABLE_FILE_SERVING
/**
 * @brief A file transfer in progress on a connection: the open file, and the count of bytes that stay.
 *
 * A file larger than the send window cannot go out in one dispatch. Thus the transfer spans several
 * loops and is therefore something the CONNECTION carries between them, not something the file
 * server holds on the side. Session opens and closes the connection. Thus session holds it.
 */
typedef struct
{
    int fh;               ///< accessor handle for the open source file, kept across loops.
    embed_word off;       ///< absolute file offset of the next byte to send.
    embed_word remaining; ///< body bytes still to send.
    int status;           ///< response status (200 / 206) for note_response.
    int total;            ///< total body length, for the access log.
    embed_bool keep;      ///< keep-alive vs close at completion.
    embed_bool active;    ///< a transfer is in progress on this connection.
} FileSend;

extern FileSend file_send[CONN_POOL_SLOTS];
#endif

#if PROTOCORE_ENABLE_SSH_SCP
/**
 * @brief One SCP transfer in progress on a connection. That is its step in the rcp exchange, as the SINK of an upload
 * or the SOURCE of a download. It also holds the file that it writes or reads, and the count of file bytes to move.
 *
 * A transfer spans many channel messages. Thus it is what the CONNECTION carries between them.
 * Session opens and closes the connection. Thus session holds it.
 */
EMBED_ENUM_BYTE(ScpSt, PROTOCORE_NONE,
                WAIT_CLINE, ///< reading the C<mode> `<size>` `<name>` control line
                RECV,       ///< streaming file data to disk
                WAIT_END,   ///< the bytes of the file are in; waits for the end-of-record byte
                SRC_READY,  ///< a download (`scp -f`): waits for the 0 that the sink sends when it is ready
                SRC_CLINE,  ///< the control line is out; waits for its ack
                SRC_SEND,   ///< streams the file, as the window of the peer takes it
                SRC_FINAL   ///< the file and its end-of-record byte are out; waits for the last ack
);

typedef struct
{
    embed_bool active;
    embed_u8 slot;
    embed_u32 channel;
    ScpSt st;
    char dest[PROTOCORE_FILESYSTEM_PATH_MAX]; ///< the -t target (a file, or a dir if it ends with '/')
    embed_bool dest_is_dir;
    int fh;              ///< open file handle, or -1
    embed_u64 remaining; ///< the bytes of the file that still go over the channel
    embed_bool err;      ///< a write of the open file failed
    embed_bool lost;     ///< the source could not send a file. Thus the exit status is 1
    embed_u16 cl_len;    ///< control-line accumulator length
    char cl[PROTOCORE_FILESYSTEM_PATH_MAX + 64];
} ScpConn;

extern ScpConn scp_conns[MAX_SSH_CONNS];
#endif

#if PROTOCORE_ENABLE_SSH_SFTP
/**
 * @brief One SFTP session on a connection: its open handles, a streaming write part way through, and
 * the accumulator holding an incomplete request packet.
 *
 * All of it spans several channel messages. Thus it is what the CONNECTION carries between them.
 * Session opens and closes the connection. Thus session holds it.
 */
typedef struct
{
    embed_bool is_dir;
    int fh;                                  ///< the accessor's handle (a dir cursor when is_dir)
    char req[PROTOCORE_FILESYSTEM_PATH_MAX]; ///< the request path of the open; FSTAT stats it
    embed_bool readdir_done;                 ///< the list of the directory is complete
    embed_bool has_pending;                  ///< a READDIR entry that did not fit last time, emitted first next time
    embed_u16 pend_len;
    embed_u8 pend[PROTOCORE_SFTP_ENTRY_MAX];
} SftpHandle;

typedef struct
{
    embed_bool active;
    embed_u8 slot;
    embed_u32 channel;
    embed_u32 version; ///< the protocol version of the session (draft-ietf-secsh-filexfer-02 sec 4)
    // The open handles, one bit each. The in-use state is a single bit. Thus the answer of the whole table fits in a
    // register. An allocation is one bit scan, and not a walk. A release of all of them touches only the open ones. A
    // reset of the table is one store, with no loop.
    embed_u32 open_mask;
    embed_u16 acc_len; ///< bytes accumulated toward the next request packet
    embed_u8 acc[PROTOCORE_SFTP_PKT_BUF];
    // streaming write: a WRITE whose data payload arrives across CHANNEL_DATA calls
    embed_bool writing;
    int wr_handle;
    embed_u64 wr_off;
    embed_u32 wr_remaining;
    embed_u32 wr_id;
    embed_bool wr_err;
    SftpHandle handles[PROTOCORE_SFTP_MAX_HANDLES];
} SftpSession;

extern SftpSession sftp_sess[MAX_SSH_CONNS];
#endif

/**
 * @brief The session tick, and the core modules it drives.
 *
 * A caller sets the members a call takes and invokes it through ::Session.
 *
 * @var SessionVars::worker_id
 *                              the worker of this pass: the connections that it sweeps, and the queue that it drains
 * @var SessionVars::conn_timeout_ms
 *                            milliseconds of inactivity before the close of a connection, applied
 *                            by the sweep that this layer drives
 * @var SessionNs::tick
 *                            drive the layer for one loop iteration: sweep, drain, dispatch
 * @var SessionNs::stop
 *                            release what this layer holds for each connection, at the stop of the server
 * @var SessionVars::workers
 *                              the worker tasks that turn the pipeline, their deferred-callback
 *                            path, and the queue that they jump when the build has one
 *
 * A child is a pointer, because a table in one translation unit is not a constant expression in another. The
 * declaration of a child behind a feature flag is under that flag. Thus the layer names only what the image contains.
 */
typedef struct
{
    int worker_id;
    embed_u32 conn_timeout_ms;
    const WorkerNs *workers;
} SessionVars;

/** @brief The operands and the outcome. */
extern SessionVars SessionV;

/** @brief The entries. */
typedef struct
{
    void (*const tick)(const embed_u8 *work);
    void (*const stop)(const embed_u8 *work);
} SessionNs;

// What the table binds, defined one time in the .c, with one parameter each. All other data of an entry is an operand
// in SessionV, or a region of the borrow at a fixed offset.
void protocore_session_tick(const embed_u8 *work);
void protocore_session_stop(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Session.tick(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const SessionNs Session __attribute__((unused)) = {
    .tick = protocore_session_tick,
    .stop = protocore_session_stop,
};

/**
 * @brief The PROTOCORE_SESSION_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_session_span(void);

EMBED_END_DECLS

#endif
