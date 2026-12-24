// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocore_h3_conn.c
 * @brief HTTP/3 application engine over QUIC streams (see protocore_h3_conn.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

#if PROTOCORE_ENABLE_HTTP3

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/h3_conn/h3_conn.h"
#include "network_drivers/presentation/http/http3/h3_frame/h3_frame.h"
#include "network_drivers/presentation/http/http3/qpack/qpack.h"
#include "network_drivers/presentation/http/http3/quic_conn/quic_conn.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"

static uint8_t qpack_work[16]; // the borrow an entry takes; Qpack never reads it

static uint8_t h3_frame_work[16]; // the borrow an entry takes; H3Frame never reads it

static uint8_t quic_varint_work[16]; // the borrow an entry takes; QuicVarint never reads it

EMBED_BEGIN_DECLS

// HTTP/3 stream roles (a mutually-exclusive internal role, not a wire value).
EMBED_ENUM_BYTE(H3StreamRole, H3_ROLE_FREE = 0,
                H3_ROLE_REQUEST,   ///< client-initiated bidirectional request stream
                H3_ROLE_CONTROL,   ///< client control stream (type 0x00)
                H3_ROLE_QPACK_ENC, ///< client QPACK encoder stream (type 0x02)
                H3_ROLE_QPACK_DEC, ///< client QPACK decoder stream (type 0x03)
                H3_ROLE_OTHER_UNI, ///< an unknown unidirectional stream (drained/ignored)
);

// Per-stream state. The bytes it reassembles into are the span at a fixed offset. Thus only what is
// not derivable lives here.
typedef struct
{
    uint64_t id;          ///< stream id (UINT64_MAX = free)
    H3StreamRole role;    ///< stream role
    embed_bool type_read; ///< a unidirectional stream's type varint has been consumed
    embed_bool responded; ///< a response has been sent on this request stream
    uint8_t *buf;         ///< PROTOCORE_H3_STREAM_BUF bytes of the connection's span
    size_t buf_len;
} H3Stream;

// The one definition, private to this TU. It sits at H3_OFF_CTX in the caller's span. Thus its size
// never leaves this file and no consumer can name it.
typedef struct
{
    uint8_t *b;  ///< the connection's span, bound once and held for its life
    uint8_t *qc; ///< the QUIC connection's context span, under this one
    H3FieldFn on_field;
    H3RequestFn on_request;
    void *app;
    H3Settings peer_settings;
    embed_bool control_opened;     ///< our control + QPACK streams have been opened
    embed_bool peer_settings_seen; ///< the peer's one SETTINGS frame arrived (sec 6.2.1)
    uint64_t next_uni_id;          ///< next server-initiated unidirectional stream id (3, 7, 11, ...)
    H3Stream streams[PROTOCORE_H3_MAX_STREAMS];
} H3ConnCtx;

// The caller hands these bytes to every entry; PROTOCORE_H3_CONN_BORROW is what it must give, and
// the assert below is this file checking it got that much.
// H3ConnNs::respond builds its response HEADERS frame from a fixed 256-byte QPACK block into a
// PROTOCORE_H3_STREAM_BUF output buffer, which is why that builder's failure guard carries a coverage
// exclusion. PROTOCORE_H3_STREAM_BUF is an overridable macro (h3_conn.h). Thus pin the relationship here
// and not let a shrunken buffer silently make the excluded path reachable: 256 bytes of QPACK
// plus the frame's type + length varints (at most 8 each).
static_assert(PROTOCORE_H3_STREAM_BUF >= 256 + 16,
              "PROTOCORE_H3_STREAM_BUF must hold a whole response HEADERS frame: the 256-byte QPACK field section "
              "H3ConnNs::respond builds plus the H3 frame type and length varints");

// The caller's span, split: the context, then the streams grouped by field so each region's stride
// is a power of two and stream i reaches its bytes with a shift and not a multiply.
#define H3_OFF_CTX 0u
#define H3_OFF_BUF ((size_t)PROTOCORE_H3_CONN_CTX)
#define H3_OFF_BODY (H3_OFF_BUF + (size_t)PROTOCORE_H3_MAX_STREAMS * PROTOCORE_H3_STREAM_BUF)
#define H3_OFF_QPACK (H3_OFF_BODY + (size_t)PROTOCORE_H3_STREAM_BUF)
#define H3_OFF_BLOCK (H3_OFF_QPACK + (size_t)PROTOCORE_H3_QPACK_SCRATCH)
#define H3_OFF_OUT (H3_OFF_BLOCK + (size_t)PROTOCORE_H3_QPACK_BLOCK)
static_assert(sizeof(H3ConnCtx) <= PROTOCORE_H3_CONN_CTX,
              "PROTOCORE_H3_CONN_CTX is short of the connection context - raise it in protocore_config.h, "
              "which derives PROTOCORE_H3_CONN_BORROW and PROTOCORE_PLAINTEXT_ARENA_SIZE from it");
static_assert(H3_OFF_OUT + (size_t)PROTOCORE_H3_STREAM_BUF <= PROTOCORE_H3_CONN_BORROW,
              "PROTOCORE_H3_CONN_BORROW is short of the context, one reassembly region per stream, and the body "
              "and QPACK regions a dispatch reads - raise it in protocore_config.h");
// The shortest Huffman code has 5 bits (RFC 7541 appendix B). Thus a field in the stream buffer decodes to 8/5 of its
// bytes at most, after a name of the static table. A smaller scratch cannot tell a long field from a bad one.
static_assert(PROTOCORE_H3_QPACK_SCRATCH >= (size_t)PROTOCORE_H3_STREAM_BUF * 8u / 5u + 64u,
              "PROTOCORE_H3_QPACK_SCRATCH is short of the largest field that PROTOCORE_H3_STREAM_BUF can have");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(H3_OFF_CTX % _Alignof(H3ConnCtx) == 0,
              "H3_OFF_CTX is not a multiple of alignof(H3ConnCtx) - H3_CTX() would return a misaligned "
              "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's span.
#define H3_CTX(w)                                                                                                      \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const H3ConnCtx *)(const void *)((w) + H3_OFF_CTX),                                          \
        default: (H3ConnCtx *)(void *)((w) + H3_OFF_CTX))
// H3_OFF_CTX is 0. Thus a callback is handed back the span it was bound with.
#define H3_SPAN(c) _Generic((c), const uint8_t *: (const uint8_t *)(const void *)(c), default: (uint8_t *)(void *)(c))

// The connection's bytes, split by offset over its streams. Idempotent: a connection initialised
// again keeps the borrow it already holds, because the persistent end is never given back.
static embed_bool h3_conn_slot_storage(H3ConnCtx *h3)
{
    uint8_t *base = h3->b;
    if (base == NULL)
    {
        return EMBED_FALSE;
    }
    for (size_t i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
    {
        h3->streams[i].buf = base + H3_OFF_BUF + i * PROTOCORE_H3_STREAM_BUF;
    }
    return EMBED_TRUE;
}

static H3Stream *protocore_h3_stream_get(H3ConnCtx *h3, uint64_t id, embed_bool create)
{
    H3Stream *free_slot = NULL;
    for (size_t i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
    {
        if (h3->streams[i].role != H3_ROLE_FREE && h3->streams[i].id == id)
        {
            return &h3->streams[i];
        }
        if (!free_slot && h3->streams[i].role == H3_ROLE_FREE)
        {
            free_slot = &h3->streams[i];
        }
    }
    if (!create || !free_slot)
    {
        return NULL;
    }
    uint8_t *buf = free_slot->buf;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = free_slot, .val = 0, .bytes = sizeof(*free_slot));
    free_slot->buf = buf;
    free_slot->id = id;
    return free_slot;
}

// What the fields of one section are given to.
typedef struct
{
    H3ConnCtx *h3;
    uint64_t stream_id;
    embed_bool malformed; ///< a trailer section has a pseudo-header
} FieldSink;

// Give a field of the request to the application.
static embed_bool give_field(void *ctx, const char *name, size_t nlen, const char *value, size_t vlen)
{
    const FieldSink *const sink = (const FieldSink *)ctx;
    sink->h3->on_field(sink->h3->app, H3_SPAN(sink->h3), sink->stream_id, name, nlen, value, vlen);
    return EMBED_TRUE;
}

// RFC 9114 sec 4.3: a pseudo-header in a trailer section makes the request malformed. No other trailer field has a use.
static embed_bool judge_trailer(void *ctx, const char *name, size_t nlen, const char *value, size_t vlen)
{
    (void)value;
    (void)vlen;
    if (nlen > 0u && name[0] == ':')
    {
        ((FieldSink *)ctx)->malformed = EMBED_TRUE;
    }
    return EMBED_TRUE;
}

// Close the connection with an RFC 9114 sec 8.1 error code. HTTP/3 errors are the application's,
// so they travel in a CONNECTION_CLOSE of type 0x1d. In the transport variant the same number
// would name a completely different condition.
static void h3_fail(H3ConnCtx *h3, uint64_t error_code)
{
    if (h3->qc)
    {
        QuicConnV.close_args.error_code = error_code;
        QuicConn.close_app(h3->qc);
    }
}

static embed_bool h3_conn_reply(const uint8_t *work, H3ConnCtx *h3, uint64_t stream_id, int status,
                                const char *content_type, const uint8_t *body, size_t body_len);

// RFC 9114 sec 7.2.4 to 7.2.8: the frames that a client must not send on a request stream. The last four are types of
// HTTP/2 that HTTP/3 keeps reserved.
static embed_bool frame_forbidden(uint64_t type)
{
    switch (type)
    {
    case H3_CANCEL_PUSH:
    case H3_SETTINGS:
    case H3_PUSH_PROMISE:
    case H3_GOAWAY:
    case H3_MAX_PUSH_ID:
    case 0x02u:
    case 0x06u:
    case 0x08u:
    case 0x09u:
        return EMBED_TRUE;
    default:
        return EMBED_FALSE;
    }
}

// What the frames of one request give.
typedef struct
{
    const uint8_t *section; ///< the encoded header section, or NULL before the HEADERS frame
    size_t section_len;
    size_t body_len; ///< the DATA payloads, at H3_OFF_BODY
    FieldSink sink;
} H3Message;

// Decode a field section, and close the connection when it does not decode (RFC 9204 sec 2.2).
static embed_bool decode_section(H3ConnCtx *h3, const uint8_t *section, size_t len, QpackEmitFn emit, FieldSink *sink)
{
    char *const scratch = (char *)(h3->b + H3_OFF_QPACK); // Explicit cast reads the region as text
    if (!Qpack.decode(qpack_work, section, len, scratch, PROTOCORE_H3_QPACK_SCRATCH, emit, sink))
    {
        h3_fail(h3, PROTOCORE_QPACK_ERR_DECODE);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Take one whole frame of the request at @p payload. RFC 9114 sec 4.1: one HEADERS frame, then DATA frames, then one
// HEADERS frame at most with the trailers. The function closes the connection on another order, and gives false.
static embed_bool take_frame(H3ConnCtx *h3, H3Message *msg, embed_bool *trailers, const H3FrameHeader *fr,
                             const uint8_t *payload)
{
    const size_t len = (size_t)fr->length; // Explicit cast narrows a length that the stream buffer bounds
    if (frame_forbidden(fr->type))
    {
        h3_fail(h3, H3_FRAME_UNEXPECTED);
        return EMBED_FALSE;
    }
    if (fr->type != H3_DATA && fr->type != H3_HEADERS)
    {
        return EMBED_TRUE; // sec 9: a frame of an unknown type has no effect
    }
    if (*trailers || (fr->type == H3_DATA && msg->section == NULL))
    {
        h3_fail(h3, H3_FRAME_UNEXPECTED);
        return EMBED_FALSE;
    }
    if (fr->type == H3_DATA)
    {
        // The body region has the size of the stream buffer, and each payload has a frame header in that buffer. Thus
        // the sum of the payloads fits.
        if (len > 0u)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h3->b + H3_OFF_BODY + msg->body_len, .src = payload, .bytes = len);
        }
        msg->body_len += len;
        return EMBED_TRUE;
    }
    if (msg->section == NULL)
    {
        msg->section = payload;
        msg->section_len = len;
        return EMBED_TRUE;
    }
    *trailers = EMBED_TRUE;
    return decode_section(h3, payload, len, judge_trailer, &msg->sink);
}

// Answer a request with a status and no body.
static void refuse_request(H3ConnCtx *h3, const H3Stream *st, int status)
{
    (void)h3_conn_reply(qpack_work, h3, st->id, status, NULL, NULL, 0u);
}

// The client ended the request stream. Read its frames, give the fields and the body to the application, or refuse it.
static void dispatch_request(H3ConnCtx *h3, const H3Stream *st)
{
    H3Message msg = {.sink = {.h3 = h3, .stream_id = st->id}};
    embed_bool trailers = EMBED_FALSE;
    size_t off = 0u;
    while (off < st->buf_len)
    {
        H3FrameHeader fr;
        // RFC 9114 sec 7.1: a stream that ends in a frame is a connection error.
        if (!H3Frame.parse_header(h3_frame_work, st->buf + off, st->buf_len - off, &fr) ||
            fr.length > st->buf_len - off - fr.header_len)
        {
            h3_fail(h3, H3_FRAME_ERROR);
            return;
        }
        if (!take_frame(h3, &msg, &trailers, &fr, st->buf + off + fr.header_len))
        {
            return;
        }
        // Explicit cast narrows a length that the stream buffer bounds
        off += fr.header_len + (size_t)fr.length;
    }
    // RFC 9114 sec 4.1.2: a server can answer a malformed request with a 400.
    if (msg.section == NULL || msg.sink.malformed)
    {
        refuse_request(h3, st, 400);
        return;
    }
    if (h3->on_request != NULL && h3->on_field != NULL &&
        decode_section(h3, msg.section, msg.section_len, give_field, &msg.sink))
    {
        h3->on_request(h3->app, H3_SPAN(h3), st->id, h3->b + H3_OFF_BODY, msg.body_len);
    }
}

// Append the bytes to the stream. False when they do not fit, and the stream then does not change.
static embed_bool append(H3Stream *st, const uint8_t *data, size_t len)
{
    if (len > PROTOCORE_H3_STREAM_BUF - st->buf_len)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = st->buf + st->buf_len, .src = data, .bytes = len);
    st->buf_len += len;
    return EMBED_TRUE;
}

// The status for a request that does not fit the stream buffer. A first HEADERS frame that the buffer has whole puts
// the excess in the body, and gives 413 (RFC 9110 sec 15.5.14). If not, the fields are too large: 431 (RFC 6585 sec 5).
static int excess_status(const H3Stream *st)
{
    H3FrameHeader fr;
    if (H3Frame.parse_header(h3_frame_work, st->buf, st->buf_len, &fr) && fr.type == H3_HEADERS &&
        fr.length <= st->buf_len - fr.header_len)
    {
        return 413;
    }
    return 431;
}

// Read the leading stream-type varint of a uni stream and set st->role; consumes it from the buffer.
// Returns false if more bytes are needed (nothing consumed).
static embed_bool protocore_h3_classify_uni_stream(H3ConnCtx *h3, H3Stream *st)
{
    uint64_t type = 0;
    size_t c = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, st->buf, st->buf_len, &type, &c);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE; // need more bytes for the varint
    }
    st->type_read = EMBED_TRUE;
    if (type == 0x00)
    {
        // sec 6.2.1: one control stream per peer. A second one claiming the role is fatal.
        for (size_t i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
        {
            if (&h3->streams[i] != st && h3->streams[i].role == H3_ROLE_CONTROL)
            {
                h3_fail(h3, H3_STREAM_CREATION_ERROR);
                return EMBED_FALSE;
            }
        }
        st->role = H3_ROLE_CONTROL;
    }
    else if (type == 0x02)
    {
        st->role = H3_ROLE_QPACK_ENC;
    }
    else if (type == 0x03)
    {
        st->role = H3_ROLE_QPACK_DEC;
    }
    else
    {
        st->role = H3_ROLE_OTHER_UNI;
    }
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = st->buf, .src = st->buf + c, .bytes = st->buf_len - c);
    st->buf_len -= c;
    return EMBED_TRUE;
}

// Parse whatever complete frames the control stream holds (SETTINGS first), consuming them.
static void protocore_h3_consume_control(H3ConnCtx *h3, H3Stream *st)
{
    size_t off = 0;
    while (off < st->buf_len)
    {
        H3FrameHeader fr;
        embed_bool h3_frame_ok = H3Frame.parse_header(h3_frame_work, st->buf + off, st->buf_len - off, &fr);
        // The loop stops at a header that does not parse, or at a frame that is not complete yet.
        if (!h3_frame_ok || off + fr.header_len + fr.length > st->buf_len)
        {
            break;
        }
        // sec 6.2.1: SETTINGS is the first frame on the control stream, and sec 7.2.4 permits
        // exactly one - a second would let the peer reconfigure the connection mid-flight.
        if (fr.type != H3_SETTINGS && !h3->peer_settings_seen)
        {
            h3_fail(h3, H3_MISSING_SETTINGS);
            return;
        }
        if (fr.type == H3_SETTINGS)
        {
            if (h3->peer_settings_seen)
            {
                h3_fail(h3, H3_FRAME_UNEXPECTED);
                return;
            }
            h3->peer_settings_seen = EMBED_TRUE;
            H3Frame.settings_defaults(h3_frame_work, &h3->peer_settings);
            const embed_bool h3_settings_ok = H3Frame.parse_settings(h3_frame_work, st->buf + off + fr.header_len,
                                                                     (size_t)fr.length, &h3->peer_settings);
            if (!h3_settings_ok)
            {
                h3_fail(h3, H3_SETTINGS_ERROR);
                return;
            }
        }
        off += fr.header_len + (size_t)fr.length;
    }
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = st->buf, .src = st->buf + off, .bytes = st->buf_len - off);
    st->buf_len -= off;
}

static void on_stream_data(void *app, uint8_t *, uint64_t stream_id, const uint8_t *data, size_t len, embed_bool fin)
{
    H3ConnCtx *h3 = (H3ConnCtx *)app;
    H3Stream *st = protocore_h3_stream_get(h3, stream_id, EMBED_TRUE);
    if (!st)
    {
        return;
    }

    if (st->role == H3_ROLE_FREE)
    {
        st->role = (stream_id & 0x03) == 0x00 ? H3_ROLE_REQUEST : H3_ROLE_OTHER_UNI;
    }

    if (st->responded)
    {
        return; // the answer went out before the end of the request, and its remainder has no use
    }
    if (!append(st, data, len))
    {
        if (st->role == H3_ROLE_REQUEST)
        {
            refuse_request(h3, st, excess_status(st));
            // RFC 9114 sec 4.1: the client does not need to send the remainder of the request.
            QuicConnV.stream_stop_args.stream_id = stream_id;
            QuicConnV.stream_stop_args.error_code = H3_NO_ERROR;
            QuicConn.stream_stop(h3->qc);
            return;
        }
        if (st->role == H3_ROLE_CONTROL)
        {
            h3_fail(h3, H3_EXCESSIVE_LOAD); // no frame that this server reads there is as long
            return;
        }
    }

    // A unidirectional stream begins with a stream-type varint; classify it once.
    if (st->role != H3_ROLE_REQUEST && !st->type_read && st->buf_len >= 1 && !protocore_h3_classify_uni_stream(h3, st))
    {
        return; // need more bytes for the varint, or the stream was refused
    }

    if (st->role == H3_ROLE_CONTROL)
    {
        protocore_h3_consume_control(h3, st);
        return;
    }
    if (st->role != H3_ROLE_REQUEST)
    {
        st->buf_len = 0; // QPACK/other uni streams: nothing to do (static-table only)
        return;
    }

    if (fin)
    {
        dispatch_request(h3, st);
    }
}

// The stream ended, and its entry is free. RFC 9114 sec 6.2.1 and RFC 9204 sec 4.2: a control stream and a QPACK stream
// stay open for the life of the connection.
static void on_stream_closed(void *app, uint8_t *, uint64_t stream_id)
{
    H3ConnCtx *h3 = (H3ConnCtx *)app;
    H3Stream *const st = protocore_h3_stream_get(h3, stream_id, EMBED_FALSE);
    if (!st)
    {
        return;
    }
    const H3StreamRole role = st->role;
    st->role = H3_ROLE_FREE;
    st->id = UINT64_MAX;
    if (role == H3_ROLE_CONTROL || role == H3_ROLE_QPACK_ENC || role == H3_ROLE_QPACK_DEC)
    {
        h3_fail(h3, H3_CLOSED_CRITICAL_STREAM);
    }
}

static void on_handshake_done(void *app, uint8_t *qc)
{
    H3ConnCtx *h3 = (H3ConnCtx *)app;
    if (h3->control_opened)
    {
        return;
    }
    h3->control_opened = EMBED_TRUE;

    // Server control stream (id 3): stream type 0x00 + SETTINGS.
    uint8_t buf[64];
    size_t quic_varint_n = QuicVarint.encode(quic_varint_work, buf, sizeof(buf), 0x00);
    size_t p = quic_varint_n;
    static const uint64_t ids[] = {H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, H3_SETTINGS_QPACK_BLOCKED_STREAMS};
    static const uint64_t vals[] = {0, 0};
    size_t h3_frame_n = H3Frame.build_settings(h3_frame_work, buf + p, sizeof(buf) - p, ids, vals, 2);
    p += h3_frame_n;
    QuicConnV.stream_send_args.stream_id = 3;
    QuicConnV.stream_send_args.data = buf;
    QuicConnV.stream_send_args.len = p;
    QuicConnV.stream_send_args.fin = EMBED_FALSE;
    QuicConn.stream_send(qc);

    // QPACK encoder (id 7, type 0x02) and decoder (id 11, type 0x03) streams: type byte only.
    uint8_t t;
    quic_varint_n = QuicVarint.encode(quic_varint_work, &t, 1, 0x02);
    size_t n = quic_varint_n;
    QuicConnV.stream_send_args.stream_id = 7;
    QuicConnV.stream_send_args.data = &t;
    QuicConnV.stream_send_args.len = n;
    QuicConnV.stream_send_args.fin = EMBED_FALSE;
    QuicConn.stream_send(qc);
    quic_varint_n = QuicVarint.encode(quic_varint_work, &t, 1, 0x03);
    n = quic_varint_n;
    QuicConnV.stream_send_args.stream_id = 11;
    QuicConnV.stream_send_args.data = &t;
    QuicConnV.stream_send_args.len = n;
    QuicConnV.stream_send_args.fin = EMBED_FALSE;
    QuicConn.stream_send(qc);
    h3->next_uni_id = 15;
}

static void h3_conn_open(const uint8_t *work, H3ConnCtx *h3, uint8_t *qc, const H3ConnAppArgs *app)
{
    uint8_t *base = h3->b; // the span is the connection's, bound before this call
    EMBED_CALL(memor.set, MemoriaCfg, .dst = h3, .val = 0, .bytes = sizeof(*h3));
    h3->b = base;
    if (!h3_conn_slot_storage(h3))
    {
        return; // no bytes to run out of; the connection answers nothing
    }
    // The span carries the previous connection's requests; the context leads it. Thus only the stream
    // regions past it are cleared.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = h3->b + H3_OFF_BUF, .val = 0,
               .bytes = PROTOCORE_H3_CONN_BORROW - H3_OFF_BUF);
    h3->qc = qc;
    h3->on_field = app->on_field;
    h3->on_request = app->on_request;
    h3->app = app->app;
    h3->next_uni_id = 3;
    for (size_t i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
    {
        h3->streams[i].id = UINT64_MAX;
    }
    H3Frame.settings_defaults(work, &h3->peer_settings);

    QuicConnCallbacks cb = {on_stream_data, on_handshake_done, h3, on_stream_closed};
    QuicConnV.cb = cb;
    QuicConn.callbacks(qc);
}

static embed_bool h3_conn_reply(const uint8_t *work, H3ConnCtx *h3, uint64_t stream_id, int status,
                                const char *content_type, const uint8_t *body, size_t body_len)
{
    H3Stream *st = protocore_h3_stream_get(h3, stream_id, EMBED_FALSE);
    if (st)
    {
        st->responded = EMBED_TRUE;
    }

    // The bytes this response is built out of: the QPACK field section and the frames carrying it.
    // Both live for the call.
    uint8_t *block = h3->b + H3_OFF_BLOCK;
    uint8_t *out = h3->b + H3_OFF_OUT;

    // QPACK field section: prefix + :status + optional content-type + content-length.
    size_t qpack_n = Qpack.encode_prefix(work, block, PROTOCORE_H3_QPACK_BLOCK);
    size_t bp = qpack_n;
    char st3[4];
    st3[0] = (char)('0' + (status / 100) % 10);
    st3[1] = (char)('0' + (status / 10) % 10);
    st3[2] = (char)('0' + status % 10);
    st3[3] = '\0';
    qpack_n = Qpack.encode_header(work, block + bp, PROTOCORE_H3_QPACK_BLOCK - bp, ":status", 7, st3, 3);
    bp += qpack_n;
    if (content_type)
    {
        // Cap above the largest content-type that can fit this block even at QPACK-Huffman's best
        // 5-bit/char (~PROTOCORE_H3_QPACK_BLOCK * 8/5). Thus an over-long value trips the encode's reject
        // below instead of being truncated into a fittable length (see the matching protocore_h2_conn note).
        qpack_n = Qpack.encode_header(
            work, block + bp, PROTOCORE_H3_QPACK_BLOCK - bp, "content-type", 12, content_type,
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = content_type, .cap = (size_t)PROTOCORE_H3_QPACK_BLOCK * 2));
        bp += qpack_n;
    }
    char clen[16];
    size_t cl = 0;
    {
        // decimal content-length without stdlib
        char tmp[16];
        size_t n = 0;
        size_t v = body_len;
        do
        {
            tmp[n++] = (char)('0' + v % 10);
            v /= 10;
        } while (v);
        while (n)
        {
            clen[cl++] = tmp[--n];
        }
    }
    qpack_n = Qpack.encode_header(work, block + bp, PROTOCORE_H3_QPACK_BLOCK - bp, "content-length", 14, clen, cl);
    bp += qpack_n;

    // HEADERS frame + DATA frame, sent on the request stream with FIN.
    size_t h3_frame_n = H3Frame.build_headers(work, out, PROTOCORE_H3_STREAM_BUF, block, bp);
    size_t op = h3_frame_n;
    if (!op)
    {
        return EMBED_FALSE;
        // fits
    }
    if (body_len)
    {
        h3_frame_n = H3Frame.build_data(work, out + op, PROTOCORE_H3_STREAM_BUF - op, body, body_len);
        size_t dn = h3_frame_n;
        if (!dn)
        {
            return EMBED_FALSE;
        }
        op += dn;
    }
    QuicConnV.stream_send_args.stream_id = stream_id;
    QuicConnV.stream_send_args.data = out;
    QuicConnV.stream_send_args.len = op;
    QuicConnV.stream_send_args.fin = EMBED_TRUE;
    QuicConn.stream_send(h3->qc);
    const embed_bool sent = (QuicConnV.n == op);
    return sent;
}

// --- the entries -----------------------------------------------------------

// The bound span, as this file's connection. Every entry starts here.
static H3ConnCtx *h3_bound(uint8_t *work)
{
    return work ? H3_CTX(work) : NULL;
}

void protocore_h3_conn_init(uint8_t *work)
{
    H3ConnCtx *h3 = h3_bound(work);
    H3ConnV.ok = EMBED_FALSE;
    if (!h3 || !H3ConnV.bind.qc)
    {
        return;
    }
    h3->b = work; // survives the wipe inside h3_conn_open
    h3_conn_open(work, h3, H3ConnV.bind.qc, &H3ConnV.app_args);
    H3ConnV.ok = (h3->b != NULL);
}

void protocore_h3_conn_respond(uint8_t *work)
{
    H3ConnCtx *h3 = h3_bound(work);
    H3ConnV.ok = EMBED_FALSE;
    if (!h3)
    {
        return;
    }
    H3ConnV.ok =
        h3_conn_reply(work, h3, H3ConnV.respond_args.stream_id, H3ConnV.respond_args.status,
                      H3ConnV.respond_args.content_type, H3ConnV.respond_args.body, H3ConnV.respond_args.body_len);
}

/** @brief The operands and the outcome. */
H3ConnVars H3ConnV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_ENABLE_HTTP3
