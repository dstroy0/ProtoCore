// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file response.c
 * @brief Response build: template render, chunked/streaming responses, response headers and cookies, and MIME types.
 *
 * The step walks the {{name}} template two times. The first walk sizes the body, and the second one renders it into a
 * cell of that size. A body that is larger than the send window pages out across worker loops. A chunked body comes
 * from its source, and each other body comes from a cell. This file owns the per-connection state of the pump, and no
 * other file can name it.
 */

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: send_text measures the body that it gets
#include "config/mmgr_config.h"                  // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http.h"
#include "network_drivers/session/session.h"                 // the per-connection tables this reads
#include "network_drivers/transport/tcp/common/common.h"     // conn_pool, TcpConn/ConnState
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool.send: the bytes a response writes
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h" // PROTOCORE_ENABLE_STATS, PROTOCORE_ENABLE_METRICS, PROTOCORE_ENABLE_LOGBUF
#include "proximus_operor/proximus_operor.h"
#include "server/core/worker/worker.h" // the plain pool: the cell of a body that pages out
#include "server/io/http_clock/http_clock.h"
#include "shared/hex/hex.h"            // protocore_hex_u32 (chunk size-line writer)
#include "shared/mime/mime.h"          // PROTOCORE_MIME_*, mime tables
#include "verba_scribo/verba_scribo.h" // verba_scribo frame builder (replaces snprintf)

#if PROTOCORE_ENABLE_METRICS || PROTOCORE_ENABLE_STATS
#include "network_drivers/application/web_assets/web_assets.h" // PROTOCORE_STATS_JSON / PROTOCORE_METRICS_PROM (generated)
#include "server/clock/clock.h" // protocore_millis: the library clock, not the platform's

EMBED_STATIC_ASSERT(EMBED_WORD_BITS >= 32, "the stats and metrics pages write counters of 32 bits as words");

/** @brief The text of a word in base ten, with its terminator: 20 digits at 64 bits, and 10 at 32. */
#define RESPONSE_WORD_TEXT_BYTES (EMBED_WORD_BITS == 64 ? 21u : 11u)

// Render @p v as decimal into the fixed field @p dst. Both exposition snapshots below fill a dozen of these.
// verba_finis.finish() does NOT terminate when the value does not fit, as snprintf does. It reports 0, and does not
// change the buffer. Thus the code must make an over-long value into an empty field. If not, the exposition serves the
// digits of the PREVIOUS snapshot.
static void num_field(char *dst, embed_word cap, embed_word v)
{
    embed_word b = 0;
    b = EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = dst, .cap = cap, .at = b, .val = v);
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = dst, .cap = cap, .at = b) == 0)
    {
        dst[0] = '\0';
    }
}
#endif

static embed_u8 hex_work[16]; // the borrow an entry takes; Hex never reads it

// ---------------------------------------------------------------------------
// Chunked-send state - owned here
// ---------------------------------------------------------------------------
//
// A body larger than the room of the connection cannot go out in one dispatch. Thus the answer records what remains,
// and chunk_send_pump() pages it out across worker loops. The state is one entry for each connection, and nothing
// outside this file can name it. The poll asks protocore_resp_holds_slot(), and does not read it.

// Per-connection continuation of a body: what remains to send, and how to frame it.
typedef struct
{
    embed_u8 *kept;      ///< a cell of the plain pool with the body, or EMBED_NULL for a body that the source makes.
    embed_word kept_len; ///< the octets in the cell.
    embed_word kept_at;  ///< the octets of the cell that are out.
    ChunkSource source;  ///< body generator, or EMBED_NULL for a kept body.
    void *ctx;           ///< caller state passed to source (must outlive the send).
    int status;          ///< response status, for note_response.
    int total;           ///< body bytes emitted so far (excludes framing).
    embed_u32 serial;    ///< serial of the connection that the response belongs to.
    embed_bool keep;     ///< keep-alive vs close at completion.
    embed_bool active;   ///< a body is in progress on this connection.
    embed_bool raw;      ///< the body has no chunk framing: a kept body, an HTTP/1.0 client, or a sink that frames it.
} ChunkSend;

/** @brief The response state this TU owns: what is in flight, and what every response carries. */
typedef struct
{
    ChunkSend chunk[CONN_POOL_SLOTS];

    // The header blocks of every response. They are with the code that writes them. Thus the readers below are
    // functions, because a caller needs the bytes, and not the storage.
    embed_bool cors_enabled;
    char cors_header_buf[CORS_HDR_BUF_SIZE];
    char cache_control_buf[CACHE_CONTROL_BUF_SIZE];
    char extra_hdr[CONN_POOL_SLOTS][EXTRA_HDR_BUF_SIZE];
} RespCtx;
static PROTOCORE_POOL_PLACEMENT RespCtx s_resp;

embed_bool protocore_resp_cors_enabled(void)
{
    return s_resp.cors_enabled;
}

const char *protocore_resp_cors_header(void)
{
    return s_resp.cors_header_buf;
}

const char *protocore_resp_cache_control(void)
{
    return s_resp.cache_control_buf;
}

char *protocore_resp_extra_hdr(embed_u8 slot)
{
    return s_resp.extra_hdr[slot];
}

/*
 * Enable CORS and pre-build the Access-Control response header block.
 *
 * The code builds the header string one time here, and not at response time. Thus the hot path sends bytes that it
 * already has. Every response gets it as it is, while cors_enabled is true.
 *
 * These two setters are beside the buffers that they fill. Thus no reader gives out a writable pointer to a buffer
 * whose capacity only this file knows. A reader gives back bytes, and a writer is the owner.
 *
 * An empty or null origin disables CORS, because only the flag counts at dispatch time.
 *
 * @param origin Value for the Access-Control-Allow-Origin header, e.g. "*".
 */
void set_cors(const char *origin)
{
    if (!origin || origin[0] == '\0')
    {
        s_resp.cors_enabled = EMBED_FALSE;
        s_resp.cors_header_buf[0] = '\0';
        return;
    }
    char *const sb_out = s_resp.cors_header_buf;
    embed_word sb = 0;
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = EMBED_SIZEOF(s_resp.cors_header_buf),
                    .at = sb, .text = "Access-Control-Allow-Origin: ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = EMBED_SIZEOF(s_resp.cors_header_buf),
                    .at = sb, .text = origin);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = EMBED_SIZEOF(s_resp.cors_header_buf),
                    .at = sb,
                    .text = "\r\nAccess-Control-Allow-Methods: GET, POST, PUT, DELETE, PATCH, HEAD, "
                            "OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\n");
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_out, .cap = EMBED_SIZEOF(s_resp.cors_header_buf),
                   .at = sb) == 0)
    {
        s_resp.cors_header_buf[0] = '\0';
    }
    s_resp.cors_enabled = EMBED_TRUE;
}

void set_cache_control(const char *value)
{
    if (!value || value[0] == '\0')
    {
        s_resp.cache_control_buf[0] = '\0';
        return;
    }
    char *const sb_out = s_resp.cache_control_buf;
    embed_word sb = 0;
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = EMBED_SIZEOF(s_resp.cache_control_buf),
                    .at = sb, .text = "Cache-Control: ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = EMBED_SIZEOF(s_resp.cache_control_buf),
                    .at = sb, .text = value);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = EMBED_SIZEOF(s_resp.cache_control_buf),
                    .at = sb, .text = "\r\n");
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_out, .cap = EMBED_SIZEOF(s_resp.cache_control_buf),
                   .at = sb) == 0)
    {
        s_resp.cache_control_buf[0] = '\0';
    }
}

// Forget the body in progress, and give its cell back.
static void body_drop(embed_u8 slot)
{
    ChunkSend *const pending = &s_resp.chunk[slot];
    if (pending->kept != EMBED_NULL)
    {
        protocore_plain_guard()->buf_release(pending->kept, protocore_plain_owner());
    }
    *pending = (ChunkSend){0};
}

embed_bool protocore_resp_holds_slot(embed_u8 slot)
{
    // A new connection can take the entry before the pump sees the end of the old one. The rest of the old body is
    // not for it. Thus the body ends here.
    if (s_resp.chunk[slot].active && s_resp.chunk[slot].serial != conn_pool[slot].serial)
    {
        body_drop(slot);
    }
    return s_resp.chunk[slot].active;
}

void protocore_resp_reset(void)
{
    for (embed_u8 slot = 0; slot < CONN_POOL_SLOTS; slot++)
    {
        body_drop(slot);
    }
    // Everything this file owns is per-run configuration or an in-flight transfer, and a test case
    // starts with neither. One store: the whole context is trivially copyable and its zero state is
    // its initial state (no chunk active, CORS off, no cached header text).
    s_resp = (RespCtx){0};
}

// ---------------------------------------------------------------------------
// The way of an answer to the client
//
// Every writer builds one head in the form of HTTP/1.1, and gives it to these calls with its body. On a connection with
// a sink, the protocol of the sink frames them. On every other connection they go to the transport as they are.
// ---------------------------------------------------------------------------

// The octets that the framing of a head and of a first part of a body can add. The room does not know them before.
#define RESP_ROOM_SPARE 64u

static const HttpRespSink *resp_sink(embed_u8 slot_id)
{
#if PROTOCORE_ENABLE_HTTP2 || PROTOCORE_ENABLE_HTTP3
    return http_resp_sink[slot_id];
#else
    (void)slot_id;
    return EMBED_NULL;
#endif
}

// Give octets to the transport. @p flush also sends what waits there.
static embed_bool resp_transport_send(embed_u8 slot_id, const void *octets, embed_word len, embed_bool flush)
{
    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = octets;
    ConnPoolV.io.len = (embed_u16)len; // explicit cast: the room of the connection bounds the length, and has 16 bits
    if (flush)
    {
        ConnPool.send_flush(protocore_conn_pool_span());
    }
    else
    {
        ConnPool.send(protocore_conn_pool_span());
    }
    return ConnPoolV.ok;
}

embed_bool protocore_resp_open(embed_u8 slot_id)
{
    if (resp_sink(slot_id) != EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    ConnPoolV.slot = slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (ConnPoolV.ok)
    {
        return EMBED_TRUE;
    }
    HttpConnV.slot = slot_id;
    HttpConn.reset(protocore_http_conn_span());
    return EMBED_FALSE;
}

embed_bool protocore_resp_head(embed_u8 slot_id, const char *head, embed_word len, embed_bool last)
{
    const HttpRespSink *const sink = resp_sink(slot_id);
    return sink != EMBED_NULL ? sink->head(slot_id, head, len, last) : resp_transport_send(slot_id, head, len, last);
}

void protocore_resp_continue(embed_u8 slot_id)
{
    static const char HEAD[] = "HTTP/1.1 100 Continue\r\n\r\n";
    const HttpRespSink *const sink = resp_sink(slot_id);
    if (sink == EMBED_NULL)
    {
        (void)resp_transport_send(slot_id, HEAD, EMBED_SIZEOF(HEAD) - 1u, EMBED_TRUE);
        return;
    }
    if (sink->interim != EMBED_NULL)
    {
        (void)sink->interim(slot_id, HEAD, EMBED_SIZEOF(HEAD) - 1u);
    }
}

embed_bool protocore_resp_room(embed_u8 slot_id, embed_word *octets)
{
    // An answer that still pages out is active, and not idle. Thus the idle sweep of CONN_TIMEOUT_MS does not take its
    // connection while the client is slow.
    ConnPoolV.slot = slot_id;
    ConnPool.touch_active(protocore_conn_pool_span());
    const HttpRespSink *const sink = resp_sink(slot_id);
    if (sink != EMBED_NULL)
    {
        return sink->room(slot_id, octets);
    }
    *octets = 0u;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return EMBED_FALSE;
    }
    ConnPool.sndbuf(protocore_conn_pool_span());
    *octets = ConnPoolV.u16;
    return EMBED_TRUE;
}

embed_bool protocore_resp_body(embed_u8 slot_id, const void *octets, embed_word len, embed_bool last)
{
    const HttpRespSink *const sink = resp_sink(slot_id);
    return sink != EMBED_NULL ? sink->body(slot_id, octets, len, last)
                              : resp_transport_send(slot_id, octets, len, last);
}

void protocore_resp_push(embed_u8 slot_id)
{
    if (resp_sink(slot_id) == EMBED_NULL) // a sink sends each frame at once
    {
        ConnPoolV.slot = slot_id;
        ConnPool.flush(protocore_conn_pool_span());
    }
}

// Begins the close of connection @p slot_id: ACTIVE -> CONN_CLOSING, until the peer has the response. A request that
// the parser did not finish is a refusal, and its client can still send the rest. In PARSE_METHOD no request began.
static void resp_conn_close(embed_u8 slot_id)
{
    ConnPoolV.slot = slot_id;
    const ParseState state = http_pool[slot_id].parse_state;
    if (state == PARSE_COMPLETE || state == PARSE_METHOD)
    {
        ConnPool.begin_close(protocore_conn_pool_span());
    }
    else
    {
        ConnPool.begin_refuse(protocore_conn_pool_span());
    }
}

void protocore_resp_close(embed_u8 slot_id, embed_bool whole)
{
    const HttpRespSink *const sink = resp_sink(slot_id);
    embed_bool over = EMBED_TRUE;
    if (sink != EMBED_NULL)
    {
        over = sink->end(slot_id, whole ? HTTP_RESP_WHOLE : HTTP_RESP_CUT); // the connection has more streams
    }
    else
    {
        resp_conn_close(slot_id);
    }
    if (over)
    {
        HttpConnV.slot = slot_id;
        HttpConn.reset(protocore_http_conn_span());
    }
}

embed_bool protocore_resp_needs_http11(embed_u8 slot_id)
{
    const HttpRespSink *const sink = resp_sink(slot_id);
    if (sink == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    if (sink->end(slot_id, HTTP_RESP_NEEDS_HTTP11))
    {
        HttpConnV.slot = slot_id;
        HttpConn.reset(protocore_http_conn_span());
    }
    return EMBED_TRUE;
}

// True for a status whose answer ends at its head: 1xx, 204 and 304. RFC 9112 sec 6.1: "A server MUST NOT send a
// Transfer-Encoding header field in any response with a status code of 1xx (Informational) or 204 (No Content)." RFC
// 9110 sec 8.6 gives the same rule for Content-Length, and a 304 has no content (sec 15.4.5). The octets of a body
// there are the start of the next answer for the client.
static embed_bool status_ends_at_head(int code)
{
    return (embed_bool)(code < 200 || code == 204 || code == 304);
}

// True for a status that has no content. RFC 9110 sec 15.3.6: a server sends none with a 205, and its length is zero.
static embed_bool status_has_no_content(int code)
{
    return (embed_bool)(status_ends_at_head(code) || code == 205);
}

// A cell of the plain pool for a body of @p len octets. It is on the persistent end, because it stays after the call:
// the pump sends it over the next loops, and then gives it back.
static embed_u8 *body_cell(embed_word len)
{
    return (embed_u8 *)protocore_plain_body_alloc(len);
}

// Give the client a whole answer: the head in @p header, and its body. The buffer has RESP_HDR_BUF_SIZE octets. The
// caller owns the body for this call only. Thus the part that has no room now goes into a cell, and the pump sends it.
// A @p cell that is not EMBED_NULL has the body, and this call takes it.
static void resp_send(embed_u8 slot_id, int code, char *header, embed_word header_len, const embed_u8 *body,
                      embed_word body_len, embed_bool keep, embed_u8 *cell)
{
    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    const embed_word send_len = HttpV.ok ? 0u : body_len;
    ChunkSend *const pending = &s_resp.chunk[slot_id];
    body_drop(slot_id); // a second answer to one request ends the first one
    pending->kept = cell;
    embed_word room = 0u;
    if (!protocore_resp_room(slot_id, &room))
    {
        body_drop(slot_id);
        protocore_resp_end(slot_id, code, 0, EMBED_FALSE, /*pre_flushed=*/EMBED_TRUE);
        return;
    }
    const embed_word adds = header_len + RESP_ROOM_SPARE;
    const embed_word fits = room > adds ? room - adds : 0u;
    const embed_word now = send_len < fits ? send_len : fits;
    const embed_bool whole = (embed_bool)(now == send_len);
    if (!whole && cell == EMBED_NULL)
    {
        // The copy comes before the head. Without a cell the client gets an error, and not a part of the body.
        const embed_word rest = send_len - now;
        pending->kept = body_cell(rest);
        if (pending->kept == EMBED_NULL)
        {
            protocore_resp_head_refuse(slot_id);
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pending->kept, .src = body + now, .bytes = rest);
        pending->kept_len = rest;
    }
    else
    {
        pending->kept_len = send_len;
        pending->kept_at = now;
    }

    embed_bool sent;
    if (whole && send_len > 0u && resp_sink(slot_id) == EMBED_NULL && header_len + send_len <= RESP_HDR_BUF_SIZE)
    {
        // The head and the body go out in one send. Thus a small answer costs one trip to the stack task.
        EMBED_CALL(proxim.read, ProximusCfg, .dst = header + header_len, .at = body, .size = send_len);
        sent = protocore_resp_head(slot_id, header, header_len + send_len, EMBED_TRUE);
    }
    else
    {
        sent = protocore_resp_head(slot_id, header, header_len, (embed_bool)(send_len == 0u));
        if (sent && now > 0u)
        {
            sent = protocore_resp_body(slot_id, body, now, whole);
        }
    }
    if (whole || !sent)
    {
        body_drop(slot_id);
        // Explicit cast gives the access log the length, which it writes as an int
        protocore_resp_end(slot_id, code, (int)body_len, (embed_bool)(keep && sent), /*pre_flushed=*/EMBED_TRUE);
        return;
    }
    pending->status = code;
    pending->total = (int)body_len; // explicit cast: the access log writes the length as an int
    pending->serial = conn_pool[slot_id].serial;
    pending->keep = keep;
    pending->raw = EMBED_TRUE;
    pending->active = EMBED_TRUE;
    protocore_resp_push(slot_id);
}

// ---------------------------------------------------------------------------
// Template rendering
//
// Walk a template one time. With no @p out, the walk only sums the length of the result (pass 1). With an @p out, it
// also writes each literal run and each resolved {{name}} value there (pass 2). Thus the cell of the body has the exact
// length.
//
// The resolver must be deterministic across the two passes. The walk copies an open brace pair with no close, and a
// name longer than TMPL_NAME_MAX, as it is.
// ---------------------------------------------------------------------------

/** @brief The longest name of a placeholder. */
#define TMPL_NAME_MAX 32u

// Put a run of the result at @p at. A run that does not fit changes nothing in the cell, and the sum then tells it.
static embed_word tmpl_put(embed_u8 *out, embed_word cap, embed_word at, const char *run, embed_word len)
{
    if (out != EMBED_NULL && len > 0u && at <= cap && len <= cap - at)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + at, .src = run, .bytes = len);
    }
    return at + len;
}

static embed_word tmpl_render(const char *tmpl, TemplateVar resolver, embed_u8 *out, embed_word cap)
{
    const char *from = tmpl;
    const char *const end = tmpl + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = tmpl, .cap = MMGR_CARCER_MAX);
    embed_word at = 0u;
    while (from < end)
    {
        const char *const open = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = from, .cap = (embed_word)(end - from),
                                            .other = "{{", .other_cap = EMBED_SIZEOF("{{"), .ci = EMBED_FALSE);
        at = tmpl_put(out, cap, at, from, (embed_word)((open != EMBED_NULL ? open : end) - from));
        if (open == EMBED_NULL)
        {
            return at;
        }
        const char *const label = open + 2;
        const char *const close =
            EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = label, .cap = (embed_word)(end - label), .other = "}}",
                       .other_cap = EMBED_SIZEOF("}}"), .ci = EMBED_FALSE);
        const embed_word label_len = close != EMBED_NULL ? (embed_word)(close - label) : 0u;
        if (close == EMBED_NULL || label_len > TMPL_NAME_MAX)
        {
            at = tmpl_put(out, cap, at, open, 2u); // no placeholder: the two braces go out as they are
            from = label;
            continue;
        }
        char name[TMPL_NAME_MAX + 1u];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name, .src = label, .bytes = label_len);
        name[label_len] = '\0';
        const char *const value = resolver != EMBED_NULL ? resolver(name) : EMBED_NULL;
        if (value != EMBED_NULL)
        {
            at = tmpl_put(out, cap, at, value,
                          EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = MMGR_CARCER_MAX));
        }
        from = close + 2;
    }
    return at;
}

void send_template(embed_u8 slot_id, int code, const char *content_type, const char *tmpl, TemplateVar resolver)
{
    if (slot_id >= CONN_POOL_SLOTS || !protocore_resp_open(slot_id))
    {
        return;
    }

    // Pass 1: size the rendered body (no writes).
    const embed_word body_len = tmpl_render(tmpl, resolver, EMBED_NULL, 0u);

    if (status_has_no_content(code))
    {
        send_empty(slot_id, code);
        return;
    }

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    char header[RESP_HDR_BUF_SIZE];
    embed_word hb = 0;
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = "HTTP/1.1 ", .text_len = EMBED_SIZEOF("HTTP/1.1 ") - 1u);
    hb = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .val = (embed_u32)code);
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb, .text = " ",
                    .text_len = EMBED_SIZEOF(" ") - 1u);
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    hb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = HttpV.text);
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = "\r\nContent-Type: ", .text_len = EMBED_SIZEOF("\r\nContent-Type: ") - 1u);
    hb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = content_type);
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = "\r\nContent-Length: ", .text_len = EMBED_SIZEOF("\r\nContent-Length: ") - 1u);
    hb = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .sval = (embed_i64)body_len);
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = "\r\n", .text_len = EMBED_SIZEOF("\r\n") - 1u);
    int hlen = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb);
    hlen = proto_append_resp_trailer(header, RESP_HDR_BUF_SIZE, hlen, slot_id, cl);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }

    // Pass 2: render the body into its cell. A resolver that gives another length the second time has no answer.
    embed_u8 *cell = EMBED_NULL;
    if (body_len > 0u)
    {
        cell = body_cell(body_len);
        if (cell == EMBED_NULL || tmpl_render(tmpl, resolver, cell, body_len) != body_len)
        {
            if (cell != EMBED_NULL)
            {
                protocore_plain_guard()->buf_release(cell, protocore_plain_owner());
            }
            protocore_resp_head_refuse(slot_id);
            return;
        }
    }
    resp_send(slot_id, code, header, (embed_word)hlen, cell, body_len, keep, cell);
}

// ---------------------------------------------------------------------------
// Chunked (streaming) responses
//
// send_chunked() writes the headers, then pulls the body from a ChunkSource one piece at a time. It sends each piece as
// an HTTP/1.1 chunk ("<hexlen>\r\n<data>\r\n", RFC 7230 §4.1), and then the last "0\r\n\r\n". As with the file pump,
// the body pages across worker loops as the TCP send window drains. The sent callback starts chunk_send_pump again.
// Thus a response has no bound, in constant memory, and never stops at the window.
//
// The ctx of the source must last longer than the response (see ChunkSource). One chunked response for each connection
// at a time.
// ---------------------------------------------------------------------------

void send_chunked(embed_u8 slot_id, int code, const char *content_type, ChunkSource source, void *ctx)
{
    if (slot_id >= CONN_POOL_SLOTS || !protocore_resp_open(slot_id))
    {
        return;
    }

    if (status_has_no_content(code))
    {
        send_empty(slot_id, code);
        return;
    }

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    // RFC 9112 sec 6.1: "A server MUST NOT send a response containing Transfer-Encoding unless the corresponding
    // request indicates HTTP/1.1 (or later minor revisions)."
    //
    // Thus the body for an HTTP/1.0 client has no frame. The answer has Connection: close, and the end of the
    // connection ends the body (sec 6.3). A sink frames the body itself, and the connection stays open.
    const embed_bool framed = (embed_bool)(resp_sink(slot_id) != EMBED_NULL);
    const embed_bool raw = (embed_bool)(framed || http_pool[slot_id].version != HTTP_11);

    char header[RESP_HDR_BUF_SIZE];
    embed_word hb2 = 0;
    if (raw && !framed)
    {
        keep = EMBED_FALSE; // close-delimited: the connection close IS the message boundary
        cl = "Connection: close\r\n";
    }
    // RFC 9110 sec 6.2: the version of an answer is the highest one of this server, also for an HTTP/1.0 client.
    hb2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2,
                     .text = "HTTP/1.1 ");
    hb2 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2,
                     .val = (embed_u32)code);
    hb2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2, .text = " ");
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    hb2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2,
                     .text = HttpV.text);
    hb2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2,
                     .text = "\r\nContent-Type: ");
    hb2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2,
                     .text = content_type);
    hb2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2,
                     .text = raw ? "\r\n" : "\r\nTransfer-Encoding: chunked\r\n");
    int hlen = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2);
    hlen = proto_append_resp_trailer(header, RESP_HDR_BUF_SIZE, hlen, slot_id, cl);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }

    // HEAD carries the headers but no body or terminator.
    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    const embed_bool last = (embed_bool)(HttpV.ok || !source);
    const embed_bool sent = protocore_resp_head(slot_id, header, (embed_word)hlen, last);
    if (last || !sent)
    {
        protocore_resp_end(slot_id, code, 0, (embed_bool)(keep && sent), /*pre_flushed=*/EMBED_TRUE);
        return;
    }

    body_drop(slot_id); // a second answer to one request ends the first one
    ChunkSend *s = &s_resp.chunk[slot_id];
    s->source = source;
    s->ctx = ctx;
    s->status = code;
    s->total = 0;
    s->serial = conn_pool[slot_id].serial;
    s->keep = keep;
    s->active = EMBED_TRUE;
    s->raw = raw;
    chunk_send_pump(slot_id);
}

// The body in progress ends here. A cut one closes an HTTP/1.1 connection with no last chunk, or with fewer octets than
// its Content-Length. Thus the client knows that the body is not whole (RFC 9112 sec 8).
static void body_end(embed_u8 slot_id, embed_bool whole)
{
    const ChunkSend ended = s_resp.chunk[slot_id];
    body_drop(slot_id);
    protocore_resp_end(slot_id, ended.status, ended.total, (embed_bool)(ended.keep && whole),
                       /*pre_flushed=*/EMBED_FALSE);
}

// Send the next part of a kept body. FALSE: the body has its end, and the pump stops.
static embed_bool kept_part_send(embed_u8 slot_id, embed_word room)
{
    ChunkSend *const pending = &s_resp.chunk[slot_id];
    const embed_word left = pending->kept_len - pending->kept_at;
    const embed_word part = left < room ? left : room;
    const embed_bool last = (embed_bool)(part == left);
    const embed_bool sent = protocore_resp_body(slot_id, pending->kept + pending->kept_at, part, last);
    if (last || !sent)
    {
        body_end(slot_id, sent);
        return EMBED_FALSE;
    }
    pending->kept_at += part;
    return EMBED_TRUE;
}

// Page a pending body. On each worker loop, take pieces from its cell or its source, and put them into the send window.
// Continue on later loops as the window drains.
void chunk_send_pump(embed_u8 slot_id)
{
    ChunkSend *s = &s_resp.chunk[slot_id];

    // Frame each chunk in ONE buffer. Thus it goes out in a single stack-task round-trip, and not in three (size
    // line, body, CRLF), each a ~23 us marshal on the device. Reserve CHUNK_HDR_RESERVE bytes before the body for the
    // "<hex>\r\n" size line, and 2 after it for the CRLF at the end. Thus the source writes the body in place. The
    // whole "<hex>\r\n<body>\r\n" is then one send, with no extra copy.
    //
    // FRAME reserves send-window room for that frame. A raw body goes out as it is.
    static const embed_u16 CHUNK_HDR_RESERVE = 8; // "<hex>\r\n" is <= 6 bytes for a chunk <= 0xFFFF
    const embed_word FRAME = s->raw ? 0u : 12u;
    embed_u8 framed[CHUNK_HDR_RESERVE + CHUNK_BUF_SIZE + 2];
    while (s->active)
    {
        embed_word room = 0u;
        if (!protocore_resp_room(slot_id, &room))
        {
            body_end(slot_id, EMBED_FALSE); // the connection or the stream ended
            return;
        }
        if (room <= FRAME)
        {
            protocore_resp_push(slot_id); // no room for a useful part; resume next loop
            return;
        }
        if (s->kept != EMBED_NULL)
        {
            if (!kept_part_send(slot_id, room))
            {
                return;
            }
            continue;
        }
        embed_word cap = room - FRAME;
        if (cap > CHUNK_BUF_SIZE)
        {
            cap = CHUNK_BUF_SIZE;
        }

        embed_u8 *body = framed + CHUNK_HDR_RESERVE;
        embed_word n = s->source(body, cap, s->ctx);
        if (n == 0)
        {
            // The last chunk (1.1 only). A raw body ends with the connection, or with the stream of its sink.
            const embed_bool sent = s->raw ? EMBED_TRUE : protocore_resp_body(slot_id, "0\r\n\r\n", 5u, EMBED_TRUE);
            body_end(slot_id, sent);
            return;
        }
        if (n > cap)
        {
            n = cap; // defensive: a bad source must not overrun the window
        }

        const embed_u8 *start = body;
        embed_word length = n;
        if (!s->raw)
        {
            // Put the size line in front (right-justified against the body), and append the CRLF at the end. Then send
            // the framed chunk in one call. The size line uses a hand-written hex (protocore_hex_u32), because a
            // format string parse costs much more than the nibble writes on the hot per-chunk path. Thus there is no
            // snprintf("%x") here. performance_benching/server/send_pump measures ~9x on the host, and more on the
            // device.
            char digits[8];
            HexV.args.v = (embed_u32)n;
            HexV.io.out = digits;
            Hex.u32(hex_work);
            const embed_word nd = HexV.u8;
            const embed_word sn = nd + 2; // "<hex>\r\n"
            embed_u8 *const line = body - sn;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = line, .src = digits, .bytes = nd);
            line[nd] = '\r';
            line[nd + 1] = '\n';
            body[n] = '\r';
            body[n + 1] = '\n';
            start = line;
            length = sn + n + 2u;
        }
        if (!protocore_resp_body(slot_id, start, length, EMBED_FALSE))
        {
            body_end(slot_id, EMBED_FALSE); // the source does not give these octets again
            return;
        }
        s->total += (int)n;
    }
}

// ---------------------------------------------------------------------------
// Custom response headers / cookies
//
// A handler appends it to a fixed per-connection buffer, and the send paths above add it. The step drops a whole header
// that overflows the buffer, and sets the buffer back to its earlier length. Thus a malformed half-line never gets to
// the wire.
// ---------------------------------------------------------------------------

void proto_add_response_header(embed_u8 slot_id, const char *name, const char *value)
{
    if (slot_id >= CONN_POOL_SLOTS || name == EMBED_NULL || value == EMBED_NULL)
    {
        return;
    }

    char *buf = s_resp.extra_hdr[slot_id];
    embed_word used = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = buf, .cap = EXTRA_HDR_BUF_SIZE);
    embed_word room = EXTRA_HDR_BUF_SIZE - used;
    char *const hb3_out = buf + used;
    embed_word hb3 = 0;
    hb3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hb3_out, .cap = room, .at = hb3, .text = name);
    hb3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hb3_out, .cap = room, .at = hb3, .text = ": ");
    hb3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hb3_out, .cap = room, .at = hb3, .text = value);
    hb3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = hb3_out, .cap = room, .at = hb3, .text = "\r\n");
    // A latched builder can write the pieces that fit. Thus a reset to `used` drops the whole header, and does not
    // leave a truncated one.
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = hb3_out, .cap = room, .at = hb3) == 0)
    {
        buf[used] = '\0';
    }
}

void set_cookie(embed_u8 slot_id, const char *name, const char *value, const char *attrs)
{
    if (slot_id >= CONN_POOL_SLOTS || name == EMBED_NULL || value == EMBED_NULL)
    {
        return;
    }

    char *buf = s_resp.extra_hdr[slot_id];
    embed_word used = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = buf, .cap = EXTRA_HDR_BUF_SIZE);
    embed_word room = EXTRA_HDR_BUF_SIZE - used;
    char *const cb_out = buf + used;
    embed_word cb = 0;
    cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = "Set-Cookie: ");
    cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = name);
    cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = "=");
    cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = value);
    if (attrs != EMBED_NULL && attrs[0] != '\0')
    {
        cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = "; ");
        cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = attrs);
    }
    cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = "\r\n");
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = cb_out, .cap = room, .at = cb) == 0)
    {
        buf[used] = '\0'; // would not fit: drop this cookie entirely
    }
}

void clear_response_headers(embed_u8 slot_id)
{
    if (slot_id >= CONN_POOL_SLOTS)
    {
        return;
    }
    s_resp.extra_hdr[slot_id][0] = '\0';
}

// ---------------------------------------------------------------------------
// MIME type lookup by extension
// ---------------------------------------------------------------------------

const char *mime_type(const char *path)
{
    if (!path)
    {
        return PROTOCORE_MIME_OCTET_STREAM;
    }

    // The extension is after the last '.' of the last part of the path.
    const char *const end = path + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = MMGR_CARCER_MAX);
    const char *const slash = EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = path, .cap = (embed_word)(end - path),
                                         .byte = (embed_u8)'/');
    const char *const file = slash != EMBED_NULL ? slash + 1 : path;
    const char *const dot = EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = file, .cap = (embed_word)(end - file),
                                       .byte = (embed_u8)'.');
    const char *const ext = dot != EMBED_NULL ? dot + 1 : end;
    const embed_word ext_len = (embed_word)(end - ext);

    // The table has room for the longest extension and its terminator. The compare takes each case of a letter.
    static const struct
    {
        char ext[8];
        const char *type;
    } table[] = {
        {"html", PROTOCORE_MIME_TEXT_HTML},
        {"htm", PROTOCORE_MIME_TEXT_HTML},
        {"css", "text/css"},
        {"js", PROTOCORE_MIME_JAVASCRIPT},
        {"mjs", PROTOCORE_MIME_JAVASCRIPT},
        {"json", PROTOCORE_MIME_JSON},
        {"xml", "application/xml"},
        {"txt", PROTOCORE_MIME_TEXT_PLAIN},
        {"csv", "text/csv"},
        {"svg", "image/svg+xml"},
        {"png", "image/png"},
        {"jpg", "image/jpeg"},
        {"jpeg", "image/jpeg"},
        {"gif", "image/gif"},
        {"ico", "image/x-icon"},
        {"webp", "image/webp"},
        {"wasm", "application/wasm"},
        {"woff", "font/woff"},
        {"woff2", "font/woff2"},
        {"ttf", "font/ttf"},
        {"pdf", "application/pdf"},
        {"gz", "application/gzip"},
    };
    if (ext_len == 0u || ext_len >= EMBED_SIZEOF(table[0].ext))
    {
        return PROTOCORE_MIME_OCTET_STREAM;
    }
    for (embed_word row = 0; row < EMBED_SIZEOF(table) / EMBED_SIZEOF(table[0]); row++)
    {
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = ext, .other = table[row].ext, .cap = ext_len + 1u,
                       .ci = EMBED_TRUE))
        {
            return table[row].type;
        }
    }
    return PROTOCORE_MIME_OCTET_STREAM;
}

// ---------------------------------------------------------------------------
// Runtime stats endpoint
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_STATS
// The stats body is an editable template asset (src/web_assets/input/PROTOCORE_STATS_JSON.json). The {{name}} engine
// renders it, as for /metrics. The engine puts in values by name, with no printf-format coupling. Copy a snapshot into
// statics just before the resolver runs, two times (size + write).
typedef struct
{
    char uptime[12];
    char requests[12];
    char n2xx[12];
    char n4xx[12];
    char n5xx[12];
    char active[8];
    char heap[RESPONSE_WORD_TEXT_BYTES];
} StatsCtx;
static StatsCtx s_stats;

static const char *stats_var(const char *name)
{
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "uptime_ms", .cap = EMBED_SIZEOF("uptime_ms"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.uptime;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "requests", .cap = EMBED_SIZEOF("requests"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.requests;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "http_2xx", .cap = EMBED_SIZEOF("http_2xx"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.n2xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "http_4xx", .cap = EMBED_SIZEOF("http_4xx"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.n4xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "http_5xx", .cap = EMBED_SIZEOF("http_5xx"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.n5xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "active_conns",
                   .cap = EMBED_SIZEOF("active_conns"), .ci = EMBED_FALSE))
    {
        return s_stats.active;
    }
    // The not-found tail cannot run. Only stats() calls stats_var, against PROTOCORE_STATS_JSON. The seven placeholders
    // of that asset are exactly the seven names that this tests. Thus the last one always matches. It stays, because
    // the resolver must answer an unknown name.
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "free_heap", .cap = EMBED_SIZEOF("free_heap"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.heap;
    }
    return EMBED_NULL;
}

void stats(embed_u8 slot_id)
{
    ConnPool.active_count(protocore_conn_pool_span());
    int active = ConnPoolV.i32;

    unsigned long up = Clock.ms;
#if PROTOCORE_HAS_VENDOR_HEAP_INFO
    embed_word heap = protocore_platform_heap_free();
#else
    embed_word heap = 0;
#endif

    // One read of the bucket, and not four reads of four owners. A report that collects field by field can span two
    // server states while it formats the first.
    protocore_signal_snapshot sig;
    SignalV.out = &sig;
    Signal.know(protocore_signaling_span());

    // millis() is a 32-bit tick counter. Thus the uptime field wraps with it.
    num_field(s_stats.uptime, EMBED_SIZEOF(s_stats.uptime), (embed_u32)up);
    num_field(s_stats.requests, EMBED_SIZEOF(s_stats.requests), sig.requests_total);
    num_field(s_stats.n2xx, EMBED_SIZEOF(s_stats.n2xx), sig.responses_2xx);
    num_field(s_stats.n4xx, EMBED_SIZEOF(s_stats.n4xx), sig.responses_4xx);
    num_field(s_stats.n5xx, EMBED_SIZEOF(s_stats.n5xx), sig.responses_5xx);
    num_field(s_stats.active, EMBED_SIZEOF(s_stats.active), (embed_u32)(active < 0 ? 0 : active));
    num_field(s_stats.heap, EMBED_SIZEOF(s_stats.heap), heap);

    send_template(slot_id, 200, PROTOCORE_MIME_JSON, PROTOCORE_STATS_JSON, stats_var);
}
#endif // PROTOCORE_ENABLE_STATS

#if PROTOCORE_ENABLE_METRICS
// The Prometheus exposition is an editable template asset (src/web_assets/input/ PROTOCORE_METRICS_PROM.txt). The
// {{name}} engine renders it. Thus the engine puts in values by name, with no printf format coupling. The call
// metrics() copies the live values into these statics just before send_template(). That call runs the resolver two
// times (size + write). The result is deterministic, because the snapshot does not change.
typedef struct
{
    char uptime[12];
    char requests[12];
    char n2xx[12];
    char n4xx[12];
    char n5xx[12];
    char active[8];
    char max[8];
    char heap[RESPONSE_WORD_TEXT_BYTES];
    char minheap[RESPONSE_WORD_TEXT_BYTES];
    char heapsize[RESPONSE_WORD_TEXT_BYTES];
    char maxalloc[RESPONSE_WORD_TEXT_BYTES];
} MetricsCtx;
static MetricsCtx s_metrics;

static const char *metrics_var(const char *name)
{
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "uptime_seconds",
                   .cap = EMBED_SIZEOF("uptime_seconds"), .ci = EMBED_FALSE))
    {
        return s_metrics.uptime;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "requests_total",
                   .cap = EMBED_SIZEOF("requests_total"), .ci = EMBED_FALSE))
    {
        return s_metrics.requests;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "resp_2xx", .cap = EMBED_SIZEOF("resp_2xx"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.n2xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "resp_4xx", .cap = EMBED_SIZEOF("resp_4xx"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.n4xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "resp_5xx", .cap = EMBED_SIZEOF("resp_5xx"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.n5xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "active_conns",
                   .cap = EMBED_SIZEOF("active_conns"), .ci = EMBED_FALSE))
    {
        return s_metrics.active;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "max_conns", .cap = EMBED_SIZEOF("max_conns"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.max;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "free_heap", .cap = EMBED_SIZEOF("free_heap"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.heap;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "min_free_heap",
                   .cap = EMBED_SIZEOF("min_free_heap"), .ci = EMBED_FALSE))
    {
        return s_metrics.minheap;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "heap_size", .cap = EMBED_SIZEOF("heap_size"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.heapsize;
    }
    // The not-found tail cannot run. Only the placeholders in PROTOCORE_METRICS_PROM.txt drive metrics_var, and each of
    // the 11 resolves to a case above. A test proves that. test_metrics_emits_prometheus asserts that every sample line
    // carries a value. Thus it fails when a placeholder stops its resolve.
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "max_alloc_heap",
                   .cap = EMBED_SIZEOF("max_alloc_heap"), .ci = EMBED_FALSE))
    {
        return s_metrics.maxalloc;
    }
    return EMBED_NULL;
}

void metrics(embed_u8 slot_id)
{
    ConnPool.active_count(protocore_conn_pool_span());
    int active = ConnPoolV.i32;

    unsigned long up = Clock.ms;
#if PROTOCORE_HAS_VENDOR_HEAP_INFO
    embed_word heap = protocore_platform_heap_free();
    embed_word min_heap = protocore_platform_heap_min_free();
    embed_word heap_size = protocore_platform_heap_size();
    embed_word max_alloc = protocore_platform_heap_max_alloc();
#else
    embed_word heap = 0;
    embed_word min_heap = 0;
    embed_word heap_size = 0;
    embed_word max_alloc = 0;
#endif

    protocore_signal_snapshot sig;
    SignalV.out = &sig;
    Signal.know(protocore_signaling_span());

    num_field(s_metrics.uptime, EMBED_SIZEOF(s_metrics.uptime), (embed_u32)(up / 1000UL));
    num_field(s_metrics.requests, EMBED_SIZEOF(s_metrics.requests), sig.requests_total);
    num_field(s_metrics.n2xx, EMBED_SIZEOF(s_metrics.n2xx), sig.responses_2xx);
    num_field(s_metrics.n4xx, EMBED_SIZEOF(s_metrics.n4xx), sig.responses_4xx);
    num_field(s_metrics.n5xx, EMBED_SIZEOF(s_metrics.n5xx), sig.responses_5xx);
    num_field(s_metrics.active, EMBED_SIZEOF(s_metrics.active), (embed_u32)(active < 0 ? 0 : active));
    num_field(s_metrics.max, EMBED_SIZEOF(s_metrics.max), (embed_u32)MAX_CONNS);
    num_field(s_metrics.heap, EMBED_SIZEOF(s_metrics.heap), heap);
    num_field(s_metrics.minheap, EMBED_SIZEOF(s_metrics.minheap), min_heap);
    num_field(s_metrics.heapsize, EMBED_SIZEOF(s_metrics.heapsize), heap_size);
    num_field(s_metrics.maxalloc, EMBED_SIZEOF(s_metrics.maxalloc), max_alloc);

    send_template(slot_id, 200, "text/plain; version=0.0.4; charset=utf-8", PROTOCORE_METRICS_PROM, metrics_var);
}
#endif // PROTOCORE_ENABLE_METRICS

// RFC 9112 sec 9.6: "A server that sends a "close" connection option MUST initiate closure of the connection (see
// below) after it sends the response containing the "close" connection option."
//
// RFC 9112 sec 9.3: "A server MUST read the entire request message body or close the connection after sending its
// response; otherwise, the remaining data on a persistent connection would be misinterpreted as the next request."
//
// Finish a response: flush, then begin the graceful CONN_CLOSING dwell (close path), or leave the connection active for
// its next request (keep-alive). The step resets the HTTP parser in both cases, and a kept-alive connection goes back
// to PARSE_METHOD. The connection stays CONN_ACTIVE through the write on BOTH paths. Thus its callbacks stay live. The
// close path then dwells in CONN_CLOSING from here.
//
// Thus the pool takes the connection back only after the peer ACKs the response, or the CLOSING timeout fires, and not
// before the delivery.
//
// The step addresses the connection by its index alone, and the transport finds the pcb internally, as the RX read path
// does. No pcb goes through the app layer. Thus the send target cannot disagree with the connection index.
void protocore_resp_end(embed_u8 slot_id, int code, int body_len, embed_bool keep, embed_bool pre_flushed)
{
    const HttpRespSink *const sink = resp_sink(slot_id);
    if (sink != EMBED_NULL)
    {
        // The connection of a sink stays open, and has more streams. Without keep, only this response has its end.
        if (sink->end(slot_id, keep ? HTTP_RESP_WHOLE : HTTP_RESP_CUT))
        {
            note_response(slot_id, code, body_len);
            HttpConnV.slot = slot_id;
            HttpConn.reset(protocore_http_conn_span());
        }
        return;
    }
    if (!pre_flushed)
    {
        ConnPoolV.slot = slot_id;
        ConnPool.flush(protocore_conn_pool_span()); // a pre_flushed caller already did the output in its final send
    }
    if (!keep)
    {
        resp_conn_close(slot_id);
    }
    note_response(slot_id, code, body_len);
    HttpConnV.slot = slot_id;
    HttpConn.reset(protocore_http_conn_span());
}

// RFC 9112 sec 9.6: "The server SHOULD send a "close" connection option in its final response on that connection." RFC
// 9112 sec 9.6: "A sender SHOULD send a Connection header field (Section 7.6.1 of [HTTP]) containing the "close"
// connection option when it intends to close a connection."
//
// RFC 9112 sec 9.3: "A server that does not support persistent connections MUST send the "close" connection option in
// every response message that does not have a 1xx (Informational) status code."
//
// Resolve the Connection response header (and report keep-alive intent) in one
// place so every response path agrees. Keep-alive compiled out always closes.
const char *protocore_resp_conn_hdr(embed_u8 slot_id, embed_bool *keep_out)
{
    if (resp_sink(slot_id) != EMBED_NULL)
    {
        *keep_out = EMBED_TRUE; // HTTP/2 and HTTP/3 have no Connection field (RFC 9113 sec 8.2.2, RFC 9114 sec 4.2)
        return "";
    }
    embed_bool keep = EMBED_FALSE;
#if PROTOCORE_ENABLE_KEEPALIVE
    HttpConnV.slot = slot_id;
    HttpConn.keepalive_eval(protocore_http_conn_span());
    keep = HttpConnV.ok;
#else
    (void)slot_id;
#endif
    *keep_out = keep;
    return keep ? "Connection: keep-alive\r\n" : "Connection: close\r\n";
}

// Append the shared response trailer to a header buffer that already holds the status line and per-response headers.
// The trailer is the CORS block + custom headers + Connection + the blank line at the end. One owner for the trailer at
// the end of every dynamic response. Returns the new total length.
const char PROTOCORE_RESP_HDR_OVERFLOW[] = "HTTP/1.1 500 Internal Server Error\r\n"
                                           "Content-Length: 0\r\n"
                                           "Connection: close\r\n\r\n";
// The step takes EMBED_SIZEOF at the definition, where the array bound is still visible. The send site sees only
// `extern const char[]`. Thus a measure there is a scan of a string whose length the code already knows.
const embed_word PROTOCORE_RESP_HDR_OVERFLOW_LEN = EMBED_SIZEOF(PROTOCORE_RESP_HDR_OVERFLOW) - 1;

int proto_append_resp_trailer(char *buf, embed_word cap, int hlen, embed_u8 slot_id, const char *cl)
{
    // hlen is the status-line length of the caller, from verba_finis.finish. That call reports 0 for a status line that
    // did not fit. A trailer at offset 0 then gives a response with no status line. Thus 0 goes back as a failure, and
    // the caller sends a canned reply.
    //
    // A response fits, or the step refuses it. The step never clamps it to cap and sends it. A header block cut in the
    // middle of a field has no CRLF at its end. Thus the peer reads the body as more headers, and the connection loses
    // sync. That is worse than no send.
    if (hlen <= 0)
    {
        return 0;
    }
    if ((embed_word)hlen >= cap)
    {
        return 0;
    }
#if PROTOCORE_ENABLE_HTTP_CLOCK
    // RFC 7231 7.1.1.2: send Date only when a real wall-clock time exists. A device with no clock (no synced/valid time
    // source yet) omits it. With PROTOCORE_ENABLE_TIME_SOURCE on, the time comes from the multi-source registry (each
    // enabled NTP / GPS / RTC / ... source, by priority). If not, it comes directly from NTP. HttpClock decides which
    // of those a build has, and this function does not.
    char date_hdr[48] = "";
    // No borrow is in scope anywhere on the response path. Thus the span comes from the module that
    // owns the bytes and the entry carves its region out of it.
    HttpClock.date(protocore_http_clock_span());
    if (HttpClockV.n > 0)
    {
        embed_word sb_date_hdr = 0;
        sb_date_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = date_hdr, .cap = EMBED_SIZEOF(date_hdr),
                                 .at = sb_date_hdr, .text = "Date: ");
        sb_date_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = date_hdr, .cap = EMBED_SIZEOF(date_hdr),
                                 .at = sb_date_hdr, .text = HttpClockV.imf);
        sb_date_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = date_hdr, .cap = EMBED_SIZEOF(date_hdr),
                                 .at = sb_date_hdr, .text = "\r\n");
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = date_hdr, .cap = EMBED_SIZEOF(date_hdr),
                       .at = sb_date_hdr) == 0)
        {
            date_hdr[0] = '\0';
        }
    }
#else
    const char *date_hdr = "";
#endif
    char *const sb411_out = buf + hlen;
    const embed_word sb411_cap = cap - (embed_word)hlen;
    embed_word sb411 = 0;
    sb411 =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb411_out, .cap = sb411_cap, .at = sb411, .text = date_hdr);
    sb411 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb411_out, .cap = sb411_cap, .at = sb411,
                       .text = protocore_resp_cors_enabled() ? protocore_resp_cors_header() : "");
    sb411 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb411_out, .cap = sb411_cap, .at = sb411,
                       .text = protocore_resp_extra_hdr(slot_id));
    sb411 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb411_out, .cap = sb411_cap, .at = sb411, .text = cl);
    sb411 =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb411_out, .cap = sb411_cap, .at = sb411, .text = "\r\n");
    int n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb411_out, .cap = sb411_cap, .at = sb411);
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = sb411_out, .cap = sb411_cap, .at = sb411))
    {
        return 0; // trailer does not fit: refuse the response and not send a headless one
    }
    return hlen + n;
}

// The headers do not fit RESP_HDR_BUF_SIZE: a text of the application is too long, or its own headers filled the
// buffer. A cut header block has no CRLF at its end, and the connection loses sync. Thus a fixed reply that always
// fits goes out, and the connection closes. The stream of a sink ends with the reply, and its connection stays open.
void protocore_resp_head_refuse(embed_u8 slot_id)
{
    const embed_bool sent =
        protocore_resp_head(slot_id, PROTOCORE_RESP_HDR_OVERFLOW, PROTOCORE_RESP_HDR_OVERFLOW_LEN, EMBED_TRUE);
    const embed_bool keep = (embed_bool)(sent && resp_sink(slot_id) != EMBED_NULL);
    protocore_resp_end(slot_id, 500, 0, keep, /*pre_flushed=*/EMBED_TRUE);
}

/**
 * @brief Send an HTTP response whose body is a null-terminated string.
 *
 * @param slot_id      Connection index.
 * @param code         HTTP status code, e.g. 200.
 * @param content_type MIME type string, e.g. "application/json".
 * @param payload      Null-terminated body string to send; null sends an empty body.
 */
void send_text(embed_u8 slot_id, int code, const char *content_type, const char *payload)
{
    // A null-terminated convenience wrapper over the explicit-length send. The only difference between the two is the
    // owner of the scan for the length. Thus text is bin plus one scan, and not a second sender. MMGR_CARCER_MAX is the
    // limit of the scan, and not a claim about the length of the string of the caller. A body is a string of a handler
    // with no stated capacity. The bound keeps an absent terminator from an unbounded walk.
    send_bin(slot_id, code, content_type, (const embed_u8 *)payload,
             (payload != EMBED_NULL) ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = payload, .cap = MMGR_CARCER_MAX)
                                     : 0);
}

void send_bin(embed_u8 slot_id, int code, const char *content_type, const embed_u8 *body, embed_word body_len)
{
    if (slot_id >= CONN_POOL_SLOTS || !protocore_resp_open(slot_id))
    {
        return; // guard the public entry: never index conn_pool out of range
    }
    if (status_has_no_content(code))
    {
        send_empty(slot_id, code);
        return;
    }

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    char header[RESP_HDR_BUF_SIZE];
    embed_word sb_header2 = 0;
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header2, .text = "HTTP/1.1 ");
    sb_header2 = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header2, .sval = (embed_i64)(code));
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header2, .text = " ");
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header2, .text = HttpV.text);
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header2, .text = "\r\nContent-Type: ");
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header2, .text = content_type);
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header2, .text = "\r\nContent-Length: ");
    sb_header2 = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header2, .sval = (embed_i64)body_len);
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header2, .text = "\r\n");
    int hlen = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = EMBED_SIZEOF(header),
                               .at = sb_header2);
    hlen = proto_append_resp_trailer(header, EMBED_SIZEOF(header), hlen, slot_id, cl);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }

    // The connection stays CONN_ACTIVE through the write for both paths. protocore_resp_end then begins the
    // CONN_CLOSING dwell on the close path, and the ACK finalizes it.
    resp_send(slot_id, code, header, (embed_word)hlen, body, body_len, keep, EMBED_NULL);
}

/**
 * @brief Send a status-line-and-headers response with `Content-Length: 0`.
 *
 * For the CORS preflight (204), and for each response that needs only status headers. It has the same connection
 * lifecycle as send_bin(). The step resets an inactive connection with no write. protocore_resp_end() owns the decision
 * to close or to keep the connection.
 *
 * @param slot_id Connection index.
 * @param code    HTTP status code, e.g. 204.
 */
void send_empty(embed_u8 slot_id, int code)
{
    if (slot_id >= CONN_POOL_SLOTS || !protocore_resp_open(slot_id))
    {
        return;
    }

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    char header[RESP_HDR_BUF_SIZE];
    embed_word sb_header3 = 0;
    sb_header3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header3, .text = "HTTP/1.1 ");
    sb_header3 = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header3, .sval = (embed_i64)(code));
    sb_header3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header3, .text = " ");
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    sb_header3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header3, .text = HttpV.text);
    sb_header3 =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header), .at = sb_header3,
                   // RFC 9110 sec 8.6: 1xx and 204 have no Content-Length, and that of a 304 is for its 200
                   .text = status_ends_at_head(code) ? "\r\n" : "\r\nContent-Length: 0\r\n");
    int hlen = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = EMBED_SIZEOF(header),
                               .at = sb_header3);
    hlen = proto_append_resp_trailer(header, EMBED_SIZEOF(header), hlen, slot_id, cl);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }

    resp_send(slot_id, code, header, (embed_word)hlen, EMBED_NULL, 0u, keep, EMBED_NULL);
}

void redirect(embed_u8 slot_id, int code, const char *location)
{
    if (slot_id >= CONN_POOL_SLOTS || !protocore_resp_open(slot_id))
    {
        return;
    }

    // Only the redirect status codes are valid here; anything else → 302.
    switch (code)
    {
    case 301:
    case 302:
    case 303:
    case 307:
    case 308:
        break;
    default:
        code = 302;
        break;
    }

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    char header[RESP_HDR_BUF_SIZE];
    embed_word sb_header4 = 0;
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header4, .text = "HTTP/1.1 ");
    sb_header4 = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header4, .sval = (embed_i64)(code));
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header4, .text = " ");
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header4, .text = HttpV.text);
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header4, .text = "\r\nLocation: ");
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header4, .text = location);
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                            .at = sb_header4, .text = "\r\nContent-Length: 0\r\n");
    int hlen = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = EMBED_SIZEOF(header),
                               .at = sb_header4);
    hlen = proto_append_resp_trailer(header, EMBED_SIZEOF(header), hlen, slot_id, cl);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }

    resp_send(slot_id, code, header, (embed_word)hlen, EMBED_NULL, 0u, keep, EMBED_NULL);
}
