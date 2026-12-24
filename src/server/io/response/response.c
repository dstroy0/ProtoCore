// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file response.c
 * @brief Response build: template render, chunked/streaming responses, response headers and cookies, and MIME types.
 *
 * The step walks the {{name}} template two times: one time to size the body, and one time to stream it. Thus a rendered
 * response costs no buffer, for each length. The pump pages a chunked body that is larger than the TCP send window
 * across worker loops. This file owns the per-connection state of the pump, and no other file can name it.
 */

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: send_text measures the body that it gets
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http.h"
#include "network_drivers/session/session.h"                 // the per-connection tables this reads
#include "network_drivers/transport/tcp/common/common.h"     // conn_pool, TcpConn/ConnState
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool.send: the bytes a response writes
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h" // PROTOCORE_ENABLE_STATS, PROTOCORE_ENABLE_METRICS, PROTOCORE_ENABLE_LOGBUF
#include "proximus_operor/proximus_operor.h"
#include "server/io/http_clock/http_clock.h" // HttpClock.date: which clock the Date header reads
#include "shared/hex/hex.h"                  // protocore_hex_u32 (chunk size-line writer)
#include "shared/mime/mime.h"                // PROTOCORE_MIME_*, mime tables
#include "verba_scribo/verba_scribo.h"       // verba_scribo frame builder (replaces snprintf)

#if PROTOCORE_ENABLE_METRICS || PROTOCORE_ENABLE_STATS
#include "network_drivers/application/web_assets/web_assets.h" // PROTOCORE_STATS_JSON / PROTOCORE_METRICS_PROM (generated)
#include "server/clock/clock.h" // protocore_millis: the library clock, not the platform's

static_assert(EMBED_WORD_BITS >= 32, "the stats and metrics pages write counters of 32 bits as words");

/** @brief The text of a word in base ten, with its terminator: 20 digits at 64 bits, and 10 at 32. */
#define RESPONSE_WORD_TEXT_BYTES (EMBED_WORD_BITS == 64 ? 21u : 11u)

// Render @p v as decimal into the fixed field @p dst. Both exposition snapshots below fill a dozen of these.
// verba_finis.finish() does NOT terminate when the value does not fit, as snprintf does. It reports 0, and does not
// change the buffer. Thus the code must make an over-long value into an empty field. If not, the exposition serves the
// digits of the PREVIOUS snapshot.
static void num_field(char *dst, size_t cap, embed_word v)
{
    size_t b = 0;
    b = EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = dst, .cap = cap, .at = b, .val = v);
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = dst, .cap = cap, .at = b) == 0)
    {
        dst[0] = '\0';
    }
}
#endif

static uint8_t hex_work[16]; // the borrow an entry takes; Hex never reads it

// ---------------------------------------------------------------------------
// Chunked-send state - owned here
// ---------------------------------------------------------------------------
//
// A chunked body larger than the TCP send window cannot go out in one dispatch. Thus send_chunked() records what
// remains, and chunk_send_pump() pages it out across worker loops. The state is one entry for each connection, and
// nothing outside this file can name it. The poll asks protocore_resp_holds_slot(), and does not read it.

// Per-connection chunked-send continuation: what remains to send, and how to frame it.
typedef struct
{
    ChunkSource source; ///< body generator (active==false means none).
    void *ctx;          ///< caller state passed to source (must outlive the send).
    int status;         ///< response status, for note_response.
    int total;          ///< body bytes emitted so far (excludes framing).
    uint32_t serial;    ///< serial of the connection that the response belongs to.
    embed_bool keep;    ///< keep-alive vs close at completion.
    embed_bool active;  ///< a chunked response is in progress on this connection.
    embed_bool raw;     ///< HTTP/1.0 client: stream the body unframed, close-delimited (no chunk wrapping).
} ChunkSend;

/** @brief The response state this TU owns: what is in flight, and what every response carries. */
typedef struct
{
    ChunkSend chunk[MAX_CONNS];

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

char *protocore_resp_extra_hdr(uint8_t slot)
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
    size_t sb = 0;
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = sizeof(s_resp.cors_header_buf), .at = sb,
                    .text = "Access-Control-Allow-Origin: ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = sizeof(s_resp.cors_header_buf), .at = sb,
                    .text = origin);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = sizeof(s_resp.cors_header_buf), .at = sb,
                    .text = "\r\nAccess-Control-Allow-Methods: GET, POST, PUT, DELETE, PATCH, HEAD, "
                            "OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\n");
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_out, .cap = sizeof(s_resp.cors_header_buf), .at = sb) ==
        0)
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
    size_t sb = 0;
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = sizeof(s_resp.cache_control_buf), .at = sb,
                    .text = "Cache-Control: ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = sizeof(s_resp.cache_control_buf), .at = sb,
                    .text = value);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = sizeof(s_resp.cache_control_buf), .at = sb,
                    .text = "\r\n");
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_out, .cap = sizeof(s_resp.cache_control_buf),
                   .at = sb) == 0)
    {
        s_resp.cache_control_buf[0] = '\0';
    }
}

embed_bool protocore_resp_holds_slot(uint8_t slot)
{
    // A new connection can take the entry before the pump sees the end of the old one. The rest of the old body is
    // not for it.
    return s_resp.chunk[slot].active && s_resp.chunk[slot].serial == conn_pool[slot].serial;
}

void protocore_resp_reset(void)
{
    // Everything this file owns is per-run configuration or an in-flight transfer, and a test case
    // starts with neither. One store: the whole context is trivially copyable and its zero state is
    // its initial state (no chunk active, CORS off, no cached header text).
    s_resp = (RespCtx){0};
}

// ---------------------------------------------------------------------------
// Template rendering
//
// Walk a template one time. When @p pcb is null, the walk only sums the output length (pass 1). When @p pcb is not
// null, the walk writes each literal run and resolved {{name}} value to it (pass 2). Two walks need no buffer for the
// whole body. Thus memory use is constant.
//
// The resolver must be deterministic across the two passes. The walk copies an open brace pair with no close, and a
// name longer than 32 chars, as it is.
// ---------------------------------------------------------------------------

// Take one "{{name}}" placeholder at @p p, and move @p p past it. Add its size to @p total. When
// @p emit is true, stream the resolved value. For a name with no end, or a name longer than 32 chars,
// write a literal "{{". The scan then continues just after it.
static void tmpl_take_placeholder(uint8_t slot, const char **p, TemplateVar resolver, embed_bool emit, size_t *total)
{
    const char *at = *p;
    const char *end = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = at + 2,
                                 .cap = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = at + 2, .cap = 0xFFFF) + 1u,
                                 .other = "}}", .other_cap = sizeof("}}"), .ci = EMBED_FALSE);
    size_t nlen = end ? (size_t)(end - (at + 2)) : 0;
    if (!end || nlen > 32)
    {
        // Unterminated or over-long placeholder: emit "{{" literally.
        *total += 2;
        if (emit)
        {
            ConnPoolV.slot = slot;
            ConnPoolV.io.data = "{{";
            ConnPoolV.io.len = 2;
            ConnPool.send(protocore_conn_pool_span());
        }
        *p = at + 2;
        return;
    }
    char name[33];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name, .src = at + 2, .bytes = nlen);
    name[nlen] = '\0';
    const char *val = resolver ? resolver(name) : NULL;
    if (!val)
    {
        val = "";
    }
    // The width of the length parameter of the send sets the bound. A literal states the same bound two times, in two
    // places that can disagree.
    size_t vlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = val, .cap = UINT16_MAX);
    *total += vlen;
    if (emit && vlen)
    {
        ConnPoolV.slot = slot;
        ConnPoolV.io.data = val;
        ConnPoolV.io.len = (embed_u16)vlen;
        ConnPool.send(protocore_conn_pool_span());
    }
    *p = end + 2;
}

// Two-pass: pass 1 sizes the body (emit=false), pass 2 streams it (emit=true).
static size_t tmpl_walk(uint8_t slot, const char *tmpl, TemplateVar resolver, embed_bool emit)
{
    size_t total = 0;
    const char *p = tmpl;
    while (*p)
    {
        if (p[0] == '{' && p[1] == '{')
        {
            tmpl_take_placeholder(slot, &p, resolver, emit, &total);
            continue;
        }

        // Literal run up to the next "{{".
        const char *run = p;
        while (*p && !(p[0] == '{' && p[1] == '{'))
        {
            p++;
        }
        size_t rlen = (size_t)(p - run);
        total += rlen;
        // "{{". Thus the scan loop above always moves p forward at least one byte, and a literal run is always >= 1.
        // The tests cover the vlen test in tmpl_take_placeholder, which CAN be 0.
        if (emit && rlen)
        {
            ConnPoolV.slot = slot;
            ConnPoolV.io.data = run;
            ConnPoolV.io.len = (embed_u16)rlen;
            ConnPool.send(protocore_conn_pool_span());
        }
    }
    return total;
}

void send_template(uint8_t slot_id, int code, const char *content_type, const char *tmpl, TemplateVar resolver)
{
    if (slot_id >= MAX_CONNS)
    {
        return;
    }
    ConnPoolV.slot = slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        HttpConnV.slot = slot_id;
        HttpConn.reset(protocore_http_conn_span());
        return;
    }

    // Pass 1: size the rendered body (no writes).
    size_t body_len = tmpl_walk(slot_id, tmpl, resolver, EMBED_FALSE);

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    char header[RESP_HDR_BUF_SIZE];
    size_t hb = 0;
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = "HTTP/1.1 ", .text_len = sizeof("HTTP/1.1 ") - 1u);
    hb = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .val = (uint32_t)code);
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb, .text = " ",
                    .text_len = sizeof(" ") - 1u);
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    hb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = HttpV.text);
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = "\r\nContent-Type: ", .text_len = sizeof("\r\nContent-Type: ") - 1u);
    hb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = content_type);
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = "\r\nContent-Length: ", .text_len = sizeof("\r\nContent-Length: ") - 1u);
    hb = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .val = (uint32_t)body_len);
    hb = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb,
                    .text = "\r\n", .text_len = sizeof("\r\n") - 1u);
    int hlen = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb);
    hlen = proto_append_resp_trailer(header, RESP_HDR_BUF_SIZE, hlen, slot_id, cl);

    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    embed_bool head = HttpV.ok;

    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = header;
    ConnPoolV.io.len = (embed_u16)hlen;
    ConnPool.send(protocore_conn_pool_span());
    // Pass 2: stream the rendered body (HEAD carries headers only).
    if (!head && body_len > 0)
    {
        tmpl_walk(slot_id, tmpl, resolver, EMBED_TRUE);
    }

    protocore_resp_end(slot_id, code, (int)body_len, keep, /*pre_flushed=*/EMBED_FALSE);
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

void send_chunked(uint8_t slot_id, int code, const char *content_type, ChunkSource source, void *ctx)
{
    if (slot_id >= MAX_CONNS)
    {
        return;
    }
    ConnPoolV.slot = slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        HttpConnV.slot = slot_id;
        HttpConn.reset(protocore_http_conn_span());
        return;
    }

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    // RFC 7230 3.3.1: chunked is an HTTP/1.1 transfer encoding. A server must not send it to an HTTP/1.0 client, or to
    // a client of an unknown version. Use a close-delimited body. Omit Transfer-Encoding, force Connection: close, and
    // stream the body with no frame. Then close the connection to signal its end (RFC 7230 3.3.3).
    embed_bool raw = (http_pool[slot_id].version != HTTP_11);

    char header[RESP_HDR_BUF_SIZE];
    size_t hb2 = 0;
    if (raw)
    {
        keep = EMBED_FALSE; // close-delimited: the connection close IS the message boundary
        cl = "Connection: close\r\n";
        hb2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2,
                         .text = "HTTP/1.0 ");
    }
    else
    {
        hb2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2,
                         .text = "HTTP/1.1 ");
    }
    hb2 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = header, .cap = RESP_HDR_BUF_SIZE, .at = hb2,
                     .val = (uint32_t)code);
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

    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = header;
    ConnPoolV.io.len = (embed_u16)hlen;
    ConnPool.send(protocore_conn_pool_span());

    // HEAD carries the headers but no body or terminator.
    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    if (HttpV.ok || !source)
    {
        protocore_resp_end(slot_id, code, 0, keep, /*pre_flushed=*/EMBED_FALSE);
        return;
    }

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

// Page a pending chunked response. On each worker loop, pull pieces from the source, and frame them into the send
// window. Continue on later loops as the window drains.
void chunk_send_pump(uint8_t slot_id)
{
    ChunkSend *s = &s_resp.chunk[slot_id];
    if (!s->active)
    {
        return;
    }

    ConnPoolV.slot = slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        s->active = EMBED_FALSE; // connection gone mid-stream
        return;
    }

    // A body that still pages out is active, and not idle. Keep the CONN_TIMEOUT_MS idle sweep off it. Thus a transient
    // send stall on a large stream cannot reap the connection during the transfer.
    ConnPoolV.slot = slot_id;
    ConnPool.touch_active(protocore_conn_pool_span());

    // Frame each chunk in ONE buffer. Thus it goes out in a single stack-task round-trip, and not in three (size
    // line, body, CRLF), each a ~23 us marshal on the device. Reserve CHUNK_HDR_RESERVE bytes before the body for the
    // "<hex>\r\n" size line, and 2 after it for the CRLF at the end. Thus the source writes the body in place. The
    // whole "<hex>\r\n<body>\r\n" is then one Tcp.conn->send, with no extra copy.
    //
    // FRAME reserves send-window room for that frame. The raw (HTTP/1.0) path sends the body as it is.
    static const embed_u16 CHUNK_HDR_RESERVE = 8; // "<hex>\r\n" is <= 6 bytes for a chunk <= 0xFFFF
    const embed_u16 FRAME = s->raw ? 0 : 12;
    uint8_t framed[CHUNK_HDR_RESERVE + CHUNK_BUF_SIZE + 2];
    for (;;)
    {
        ConnPoolV.slot = slot_id;
        ConnPool.sndbuf(protocore_conn_pool_span());
        embed_u16 avail = ConnPoolV.u16;
        if (avail <= FRAME)
        {
            ConnPoolV.slot = slot_id;
            ConnPool.flush(protocore_conn_pool_span()); // no room for a useful chunk; resume next loop
            return;
        }
        size_t cap = (size_t)(avail - FRAME);
        if (cap > CHUNK_BUF_SIZE)
        {
            cap = CHUNK_BUF_SIZE;
        }

        uint8_t *body = framed + CHUNK_HDR_RESERVE;
        size_t n = s->source(body, cap, s->ctx);
        if (n == 0)
        {
            if (!s->raw)
            {
                ConnPoolV.slot = slot_id;
                ConnPoolV.io.data = "0\r\n\r\n";
                ConnPoolV.io.len = 5;
                ConnPool.send(protocore_conn_pool_span()); // last chunk (1.1 only)
            }
            ConnPoolV.slot = slot_id;
            ConnPool.flush(protocore_conn_pool_span());
            s->active = EMBED_FALSE;
            protocore_resp_end(slot_id, s->status, s->total, s->keep,
                               /*pre_flushed=*/EMBED_FALSE); // raw: keep==false -> connection close ends the body
            return;
        }
        if (n > cap)
        {
            n = cap; // defensive: a bad source must not overrun the window
        }

        if (s->raw)
        {
            ConnPoolV.slot = slot_id;
            ConnPoolV.io.data = body;
            ConnPoolV.io.len = (embed_u16)n;
            ConnPool.send(protocore_conn_pool_span()); // close-delimited: no chunk framing
        }
        else
        {
            // Put the size line in front (right-justified against the body), and append the CRLF at the end. Then send
            // the framed chunk in one call. The size line uses a hand-written hex (protocore_hex_u32), because a
            // format string parse costs much more than the nibble writes on the hot per-chunk path. Thus there is no
            // snprintf("%x") here. performance_benching/server/send_pump measures ~9x on the host, and more on the
            // device.
            char digits[8];
            HexV.args.v = (uint32_t)n;
            HexV.io.out = digits;
            Hex.u32(hex_work);
            size_t nd = HexV.u8;
            size_t sn = nd + 2; // "<hex>\r\n"
            uint8_t *start = body - sn;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = start, .src = digits, .bytes = nd);
            start[nd] = '\r';
            start[nd + 1] = '\n';
            body[n] = '\r';
            body[n + 1] = '\n';
            ConnPoolV.slot = slot_id;
            ConnPoolV.io.data = start;
            ConnPoolV.io.len = (embed_u16)(sn + n + 2);
            ConnPool.send(protocore_conn_pool_span());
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

void proto_add_response_header(uint8_t slot_id, const char *name, const char *value)
{
    if (slot_id >= MAX_CONNS || name == NULL || value == NULL)
    {
        return;
    }

    char *buf = s_resp.extra_hdr[slot_id];
    size_t used = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = buf, .cap = EXTRA_HDR_BUF_SIZE);
    size_t room = EXTRA_HDR_BUF_SIZE - used;
    char *const hb3_out = buf + used;
    size_t hb3 = 0;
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

void set_cookie(uint8_t slot_id, const char *name, const char *value, const char *attrs)
{
    if (slot_id >= MAX_CONNS || name == NULL || value == NULL)
    {
        return;
    }

    char *buf = s_resp.extra_hdr[slot_id];
    size_t used = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = buf, .cap = EXTRA_HDR_BUF_SIZE);
    size_t room = EXTRA_HDR_BUF_SIZE - used;
    char *const cb_out = buf + used;
    size_t cb = 0;
    cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = "Set-Cookie: ");
    cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = name);
    cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = "=");
    cb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = cb_out, .cap = room, .at = cb, .text = value);
    if (attrs != NULL && attrs[0] != '\0')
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

void clear_response_headers(uint8_t slot_id)
{
    if (slot_id >= MAX_CONNS)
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

    // Find the last '.' after the last '/'.
    const char *dot = NULL;
    for (const char *p = path; *p; p++)
    {
        if (*p == '/')
        {
            dot = NULL;
        }
        else if (*p == '.')
        {
            dot = p;
        }
    }
    if (!dot || dot[1] == '\0')
    {
        return PROTOCORE_MIME_OCTET_STREAM;
    }
    const char *ext = dot + 1;

    // Case-insensitive compare against a small static table.
    static const struct
    {
        const char *ext;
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
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++)
    {
        const char *a = ext;
        const char *b = table[i].ext;
        embed_bool eq = EMBED_TRUE;
        while (*a && *b)
        {
            char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
            char cb = *b; // table is already lowercase
            if (ca != cb)
            {
                eq = EMBED_FALSE;
                break;
            }
            a++;
            b++;
        }
        if (eq && *a == '\0' && *b == '\0')
        {
            return table[i].type;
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
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "uptime_ms", .cap = sizeof("uptime_ms"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.uptime;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "requests", .cap = sizeof("requests"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.requests;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "http_2xx", .cap = sizeof("http_2xx"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.n2xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "http_4xx", .cap = sizeof("http_4xx"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.n4xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "http_5xx", .cap = sizeof("http_5xx"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.n5xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "active_conns", .cap = sizeof("active_conns"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.active;
    }
    // The not-found tail cannot run. Only stats() calls stats_var, against PROTOCORE_STATS_JSON. The seven placeholders
    // of that asset are exactly the seven names that this tests. Thus the last one always matches. It stays, because
    // the resolver must answer an unknown name.
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "free_heap", .cap = sizeof("free_heap"),
                   .ci = EMBED_FALSE))
    {
        return s_stats.heap;
    }
    return NULL;
}

void stats(uint8_t slot_id)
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
    num_field(s_stats.uptime, sizeof(s_stats.uptime), (uint32_t)up);
    num_field(s_stats.requests, sizeof(s_stats.requests), sig.requests_total);
    num_field(s_stats.n2xx, sizeof(s_stats.n2xx), sig.responses_2xx);
    num_field(s_stats.n4xx, sizeof(s_stats.n4xx), sig.responses_4xx);
    num_field(s_stats.n5xx, sizeof(s_stats.n5xx), sig.responses_5xx);
    num_field(s_stats.active, sizeof(s_stats.active), (uint32_t)(active < 0 ? 0 : active));
    num_field(s_stats.heap, sizeof(s_stats.heap), heap);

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
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "uptime_seconds", .cap = sizeof("uptime_seconds"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.uptime;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "requests_total", .cap = sizeof("requests_total"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.requests;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "resp_2xx", .cap = sizeof("resp_2xx"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.n2xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "resp_4xx", .cap = sizeof("resp_4xx"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.n4xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "resp_5xx", .cap = sizeof("resp_5xx"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.n5xx;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "active_conns", .cap = sizeof("active_conns"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.active;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "max_conns", .cap = sizeof("max_conns"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.max;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "free_heap", .cap = sizeof("free_heap"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.heap;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "min_free_heap", .cap = sizeof("min_free_heap"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.minheap;
    }
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "heap_size", .cap = sizeof("heap_size"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.heapsize;
    }
    // The not-found tail cannot run. Only the placeholders in PROTOCORE_METRICS_PROM.txt drive metrics_var, and each of
    // the 11 resolves to a case above. A test proves that. test_metrics_emits_prometheus asserts that every sample line
    // carries a value. Thus it fails when a placeholder stops its resolve.
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = name, .other = "max_alloc_heap", .cap = sizeof("max_alloc_heap"),
                   .ci = EMBED_FALSE))
    {
        return s_metrics.maxalloc;
    }
    return NULL;
}

void metrics(uint8_t slot_id)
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

    num_field(s_metrics.uptime, sizeof(s_metrics.uptime), (uint32_t)(up / 1000UL));
    num_field(s_metrics.requests, sizeof(s_metrics.requests), sig.requests_total);
    num_field(s_metrics.n2xx, sizeof(s_metrics.n2xx), sig.responses_2xx);
    num_field(s_metrics.n4xx, sizeof(s_metrics.n4xx), sig.responses_4xx);
    num_field(s_metrics.n5xx, sizeof(s_metrics.n5xx), sig.responses_5xx);
    num_field(s_metrics.active, sizeof(s_metrics.active), (uint32_t)(active < 0 ? 0 : active));
    num_field(s_metrics.max, sizeof(s_metrics.max), (uint32_t)MAX_CONNS);
    num_field(s_metrics.heap, sizeof(s_metrics.heap), heap);
    num_field(s_metrics.minheap, sizeof(s_metrics.minheap), min_heap);
    num_field(s_metrics.heapsize, sizeof(s_metrics.heapsize), heap_size);
    num_field(s_metrics.maxalloc, sizeof(s_metrics.maxalloc), max_alloc);

    send_template(slot_id, 200, "text/plain; version=0.0.4; charset=utf-8", PROTOCORE_METRICS_PROM, metrics_var);
}
#endif // PROTOCORE_ENABLE_METRICS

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
void protocore_resp_end(uint8_t slot_id, int code, int body_len, embed_bool keep, embed_bool pre_flushed)
{
    if (!pre_flushed)
    {
        ConnPoolV.slot = slot_id;
        ConnPool.flush(protocore_conn_pool_span()); // a pre_flushed caller already did the output in its final send
    }
    if (!keep)
    {
        ConnPoolV.slot = slot_id;
        ConnPool.begin_close(protocore_conn_pool_span()); // ACTIVE -> CONN_CLOSING; finalizes on ACK
    }
    note_response(slot_id, code, body_len);
    HttpConnV.slot = slot_id;
    HttpConn.reset(protocore_http_conn_span());
}

// Resolve the Connection response header (and report keep-alive intent) in one
// place so every response path agrees. Keep-alive compiled out always closes.
const char *protocore_resp_conn_hdr(uint8_t slot_id, embed_bool *keep_out)
{
    embed_bool keep = EMBED_FALSE;
#if PROTOCORE_ENABLE_KEEPALIVE
    HttpConnV.slot = slot_id;
    HttpConn.keepalive_eval(protocore_http_conn_span());
    keep = HttpConnV.ok;
#else
    (void)slot_id;
#endif
    // The null half cannot fire, because every call site passes the address of its own local `keep`. It stays, because
    // the signature then tells that the report-back is optional.
    if (keep_out)
    {
        *keep_out = keep;
    }
    return keep ? "Connection: keep-alive\r\n" : "Connection: close\r\n";
}

// Append the shared response trailer to a header buffer that already holds the status line and per-response headers.
// The trailer is the CORS block + custom headers + Connection + the blank line at the end. One owner for the trailer at
// the end of every dynamic response. Returns the new total length.
const char PROTOCORE_RESP_HDR_OVERFLOW[] = "HTTP/1.1 500 Internal Server Error\r\n"
                                           "Content-Length: 0\r\n"
                                           "Connection: close\r\n\r\n";
// The step takes sizeof at the definition, where the array bound is still visible. The send site sees only `extern
// const char[]`. Thus a measure there is a scan of a string whose length the code already knows.
const size_t PROTOCORE_RESP_HDR_OVERFLOW_LEN = sizeof(PROTOCORE_RESP_HDR_OVERFLOW) - 1;

int proto_append_resp_trailer(char *buf, size_t cap, int hlen, uint8_t slot_id, const char *cl)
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
    if ((size_t)hlen >= cap)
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
        size_t sb_date_hdr = 0;
        sb_date_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = date_hdr, .cap = sizeof(date_hdr),
                                 .at = sb_date_hdr, .text = "Date: ");
        sb_date_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = date_hdr, .cap = sizeof(date_hdr),
                                 .at = sb_date_hdr, .text = HttpClockV.imf);
        sb_date_hdr = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = date_hdr, .cap = sizeof(date_hdr),
                                 .at = sb_date_hdr, .text = "\r\n");
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = date_hdr, .cap = sizeof(date_hdr),
                       .at = sb_date_hdr) == 0)
        {
            date_hdr[0] = '\0';
        }
    }
#else
    const char *date_hdr = "";
#endif
    char *const sb411_out = buf + hlen;
    const size_t sb411_cap = cap - (size_t)hlen;
    size_t sb411 = 0;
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
// fits goes out, and the connection closes.
void protocore_resp_head_refuse(uint8_t slot_id)
{
    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = PROTOCORE_RESP_HDR_OVERFLOW;
    // Explicit cast keeps the length of the fixed reply, which is below 100
    ConnPoolV.io.len = (embed_u16)PROTOCORE_RESP_HDR_OVERFLOW_LEN;
    ConnPool.send_flush(protocore_conn_pool_span());
    protocore_resp_end(slot_id, 500, 0, EMBED_FALSE, /*pre_flushed=*/EMBED_TRUE);
}

/**
 * @brief Send an HTTP response whose body is a null-terminated string.
 *
 * @param slot_id      Connection index.
 * @param code         HTTP status code, e.g. 200.
 * @param content_type MIME type string, e.g. "application/json".
 * @param payload      Null-terminated body string to send; null sends an empty body.
 */
void send_text(uint8_t slot_id, int code, const char *content_type, const char *payload)
{
    // A null-terminated convenience wrapper over the explicit-length send. The only difference between the two is the
    // owner of the scan for the length. Thus text is bin plus one scan, and not a second sender. 0xFFFF is the limit of
    // the scan, and not a claim about the length of the string of the caller. A body is a string of a handler with no
    // stated capacity. The bound keeps an absent terminator from an unbounded walk.
    send_bin(slot_id, code, content_type, (const uint8_t *)payload,
             (payload != NULL) ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = payload, .cap = 0xFFFF) : 0);
}

void send_bin(uint8_t slot_id, int code, const char *content_type, const uint8_t *body, size_t body_len)
{
    if (slot_id >= CONN_POOL_SLOTS)
    {
        return; // guard the public entry: never index conn_pool out of range
    }
    const char *payload = (const char *)body;
    const TcpConn *conn = &conn_pool[slot_id];
#if PROTOCORE_ENABLE_HTTP2 || PROTOCORE_ENABLE_HTTP3
    // A protocol with its own frame format (HTTP/2, HTTP/3) installed its own response sink at negotiation / dispatch
    // time. Route through it, and let it own its frame and connection lifecycle. This runs before the HTTP/1.1 pcb
    // check, because that check is a TCP-transport concern. The HTTP/3 entry has no pcb by design, and an h2 connection
    // manages its own.
    if (http_resp_sink[slot_id])
    {
        http_resp_sink[slot_id](slot_id, code, content_type, payload, body_len);
        return;
    }
#endif
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn->state) != CONN_ACTIVE ||
        conn->pcb == NULL)
    {
        HttpConnV.slot = slot_id;
        HttpConn.reset(protocore_http_conn_span());
        return;
    }

    int payload_len = (int)(body_len > 0xFFFF ? 0xFFFF : body_len);

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    char header[RESP_HDR_BUF_SIZE];
    size_t sb_header2 = 0;
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header2,
                            .text = "HTTP/1.1 ");
    sb_header2 = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = sizeof(header), .at = sb_header2,
                            .sval = (int64_t)(code));
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header2,
                            .text = " ");
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header2,
                            .text = HttpV.text);
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header2,
                            .text = "\r\nContent-Type: ");
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header2,
                            .text = content_type);
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header2,
                            .text = "\r\nContent-Length: ");
    sb_header2 = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = sizeof(header), .at = sb_header2,
                            .sval = (int64_t)(payload_len));
    sb_header2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header2,
                            .text = "\r\n");
    int hlen =
        (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = sizeof(header), .at = sb_header2);
    hlen = proto_append_resp_trailer(header, sizeof(header), hlen, slot_id, cl);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }

    // The connection stays CONN_ACTIVE through the write for both paths. protocore_resp_end then begins the
    // CONN_CLOSING dwell on the close path, and the ACK finalizes it.

    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    embed_bool head = HttpV.ok;

    // HEAD responses carry the headers (incl. Content-Length) but no body. For a
    // body that fits the header scratch, coalesce headers+body into a single send
    // so the response costs one stack-task round-trip and not two. The final
    // write carries the flush (Tcp.conn->send_flush) and protocore_resp_end skips it. Thus a
    // small keep-alive response is one marshal (write+output).
    if (!head && payload_len > 0 && (size_t)hlen + (size_t)payload_len <= sizeof(header))
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = header + hlen, .at = payload, .size = (size_t)payload_len);
        ConnPoolV.slot = slot_id;
        ConnPoolV.io.data = header;
        ConnPoolV.io.len = (embed_u16)(hlen + payload_len);
        ConnPool.send_flush(protocore_conn_pool_span());
    }
    else if (!head && payload_len > 0)
    {
        ConnPoolV.slot = slot_id;
        ConnPoolV.io.data = header;
        ConnPoolV.io.len = (embed_u16)hlen;
        ConnPool.send(protocore_conn_pool_span());
        ConnPoolV.slot = slot_id;
        ConnPoolV.io.data = payload;
        ConnPoolV.io.len = (embed_u16)payload_len;
        ConnPool.send_flush(protocore_conn_pool_span());
    }
    else
    {
        ConnPoolV.slot = slot_id;
        ConnPoolV.io.data = header;
        ConnPoolV.io.len = (embed_u16)hlen;
        ConnPool.send_flush(protocore_conn_pool_span());
    }

    protocore_resp_end(slot_id, code, payload_len, keep, /*pre_flushed=*/EMBED_TRUE);
}

/**
 * @brief Send a status-line-and-headers response with `Content-Length: 0`.
 *
 * For the CORS preflight (204), and for each response that needs only status headers. It has the same connection
 * lifecycle as send_bin(). An installed sink of a protocol with its own frame format wins. The step resets an inactive
 * connection with no write. protocore_resp_end() owns the decision to close or to keep the connection.
 *
 * @param slot_id Connection index.
 * @param code    HTTP status code, e.g. 204.
 */
void send_empty(uint8_t slot_id, int code)
{
    if (slot_id >= CONN_POOL_SLOTS)
    {
        return;
    }
    const TcpConn *conn = &conn_pool[slot_id];
#if PROTOCORE_ENABLE_HTTP2 || PROTOCORE_ENABLE_HTTP3
    if (http_resp_sink[slot_id])
    {
        http_resp_sink[slot_id](slot_id, code, "text/plain", "", 0);
        return;
    }
#endif
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn->state) != CONN_ACTIVE ||
        conn->pcb == NULL)
    {
        HttpConnV.slot = slot_id;
        HttpConn.reset(protocore_http_conn_span());
        return;
    }

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    char header[RESP_HDR_BUF_SIZE];
    size_t sb_header3 = 0;
    sb_header3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header3,
                            .text = "HTTP/1.1 ");
    sb_header3 = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = sizeof(header), .at = sb_header3,
                            .sval = (int64_t)(code));
    sb_header3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header3,
                            .text = " ");
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    sb_header3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header3,
                            .text = HttpV.text);
    sb_header3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header3,
                            // RFC 9110 sec 8.6: an answer 1xx and an answer 204 have no Content-Length
                            .text = (code == 204 || code < 200) ? "\r\n" : "\r\nContent-Length: 0\r\n");
    int hlen =
        (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = sizeof(header), .at = sb_header3);
    hlen = proto_append_resp_trailer(header, sizeof(header), hlen, slot_id, cl);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }

    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = header;
    ConnPoolV.io.len = (embed_u16)hlen;
    ConnPool.send_flush(protocore_conn_pool_span());

    protocore_resp_end(slot_id, code, 0, keep, /*pre_flushed=*/EMBED_TRUE);
}

void redirect(uint8_t slot_id, int code, const char *location)
{
    if (slot_id >= MAX_CONNS)
    {
        return;
    }
    const TcpConn *conn = &conn_pool[slot_id];
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &conn->state) != CONN_ACTIVE ||
        conn->pcb == NULL)
    {
        HttpConnV.slot = slot_id;
        HttpConn.reset(protocore_http_conn_span());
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
    size_t sb_header4 = 0;
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header4,
                            .text = "HTTP/1.1 ");
    sb_header4 = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = sizeof(header), .at = sb_header4,
                            .sval = (int64_t)(code));
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header4,
                            .text = " ");
    HttpV.code = code;
    Http.status_text(protocore_http_span());
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header4,
                            .text = HttpV.text);
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header4,
                            .text = "\r\nLocation: ");
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header4,
                            .text = location);
    sb_header4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header4,
                            .text = "\r\nContent-Length: 0\r\n");
    int hlen =
        (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = sizeof(header), .at = sb_header4);
    hlen = proto_append_resp_trailer(header, sizeof(header), hlen, slot_id, cl);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }

    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = header;
    ConnPoolV.io.len = (embed_u16)hlen;
    ConnPool.send_flush(protocore_conn_pool_span());

    protocore_resp_end(slot_id, code, 0, keep, /*pre_flushed=*/EMBED_TRUE);
}
