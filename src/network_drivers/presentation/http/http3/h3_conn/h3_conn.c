// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h3_conn.c
 * @brief HTTP/3 application engine over QUIC streams (see h3_conn.h).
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
#include "network_drivers/presentation/http/http_head/http_head.h" // the fields of an answer
#include "network_drivers/presentation/http/http_tokens/http_tokens.h"
#include "shared/octets/octets.h"

static embed_u8 qpack_work[16]; // the borrow an entry takes; Qpack never reads it

static embed_u8 h3_frame_work[16]; // the borrow an entry takes; H3Frame never reads it

static embed_u8 quic_varint_work[16]; // the borrow an entry takes; QuicVarint never reads it

EMBED_BEGIN_DECLS

// The role of an HTTP/3 stream. A stream has one role, and no role goes on the wire.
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
    embed_u64 id;         ///< stream id (0xFFFFFFFFFFFFFFFFULL = free)
    H3StreamRole role;    ///< stream role
    embed_bool type_read; ///< the type varint of a unidirectional stream came
    embed_bool responded; ///< this request stream has its response
    embed_bool head_read; ///< the search for an Expect field in the header section is over
    embed_bool whole;     ///< the request is here from its first byte to its end, and has no answer yet
    embed_bool id_open;   ///< the stream ID of a QPACK Stream Cancellation has more octets to come
    embed_u8 *buf;        ///< PROTOCORE_H3_STREAM_BUF bytes of the connection's span
    embed_word buf_len;
} H3Stream;

// The one definition, private to this TU. It sits at H3_OFF_CTX in the caller's span. Thus its size
// never leaves this file and no consumer can name it.
typedef struct
{
    embed_u8 *b;  ///< the connection's span, for its whole life
    embed_u8 *qc; ///< the QUIC connection's context span, under this one
    H3FieldFn on_field;
    H3RequestFn on_request;
    H3ReadyFn ready;
    void *app;
    H3Settings peer_settings;
    embed_bool control_opened;     ///< our control and QPACK streams are open
    embed_bool peer_settings_seen; ///< the peer's one SETTINGS frame arrived (sec 6.2.1)
    embed_bool goaway_seen;        ///< the peer sent a GOAWAY, and goaway_id has its push ID
    embed_u64 goaway_id;           ///< the push ID of the last GOAWAY (sec 5.2)
    embed_u64 max_push_id;         ///< the push ID of the last MAX_PUSH_ID, 0 before the first one (sec 7.2.7)
    embed_u64 next_uni_id;         ///< next server-initiated unidirectional stream id (3, 7, 11, ...)
    H3Stream streams[PROTOCORE_H3_MAX_STREAMS];
} H3ConnCtx;

// A response goes out in frames that the output region holds. The type and the length of a frame have 16 bytes at most.
#define H3_FRAME_ADDS 16u
EMBED_STATIC_ASSERT(PROTOCORE_H3_STREAM_BUF >= PROTOCORE_H3_QPACK_BLOCK + H3_FRAME_ADDS,
                    "PROTOCORE_H3_STREAM_BUF must hold a whole response HEADERS frame: the QPACK field section of "
                    "PROTOCORE_H3_QPACK_BLOCK bytes, and the frame type and length");
// A field section is not longer than the HTTP/1.1 text of its fields. Each literal has a prefix of 3 bytes at most. A
// line of the text has a separator and an end of 3 bytes or more.
EMBED_STATIC_ASSERT(PROTOCORE_H3_QPACK_BLOCK >= RESP_HDR_BUF_SIZE,
                    "PROTOCORE_H3_QPACK_BLOCK must hold the fields of the largest response head");

// Each entry takes the PROTOCORE_H3_CONN_BORROW bytes of the caller. The context is first, and then each region at its
// offset. The stride of a stream region is a power of two. Thus a stream gets to its bytes with a shift.
#define H3_OFF_CTX 0u
#define H3_OFF_BUF ((embed_word)PROTOCORE_H3_CONN_CTX)
#define H3_OFF_BODY (H3_OFF_BUF + (embed_word)PROTOCORE_H3_MAX_STREAMS * PROTOCORE_H3_STREAM_BUF)
#define H3_OFF_QPACK (H3_OFF_BODY + (embed_word)PROTOCORE_H3_STREAM_BUF)
#define H3_OFF_BLOCK (H3_OFF_QPACK + (embed_word)PROTOCORE_H3_QPACK_SCRATCH)
#define H3_OFF_OUT (H3_OFF_BLOCK + (embed_word)PROTOCORE_H3_QPACK_BLOCK)
EMBED_STATIC_ASSERT(EMBED_SIZEOF(H3ConnCtx) <= PROTOCORE_H3_CONN_CTX,
                    "PROTOCORE_H3_CONN_CTX is short of the connection context - raise it in protocore_config.h, "
                    "which derives PROTOCORE_H3_CONN_BORROW from it");
EMBED_STATIC_ASSERT(H3_OFF_OUT + (embed_word)PROTOCORE_H3_STREAM_BUF <= PROTOCORE_H3_CONN_BORROW,
                    "PROTOCORE_H3_CONN_BORROW is short of the context, one reassembly region per stream, and the body "
                    "and QPACK regions a dispatch reads - raise it in protocore_config.h");
// The shortest Huffman code has 5 bits (RFC 7541 appendix B). Thus a field in the stream buffer decodes to 8/5 of its
// bytes at most, after a name of the static table. A smaller scratch cannot tell a long field from a bad one.
EMBED_STATIC_ASSERT(PROTOCORE_H3_QPACK_SCRATCH >= (embed_word)PROTOCORE_H3_STREAM_BUF * 8u / 5u + 64u,
                    "PROTOCORE_H3_QPACK_SCRATCH is short of the largest field that PROTOCORE_H3_STREAM_BUF can have");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(H3_OFF_CTX % EMBED_ALIGNOF(H3ConnCtx) == 0,
                    "H3_OFF_CTX is not a multiple of alignof(H3ConnCtx) - H3_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's span.
#define H3_CTX(w)                                                                                                      \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const H3ConnCtx *)(const void *)((w) + H3_OFF_CTX),                                         \
        default: (H3ConnCtx *)(void *)((w) + H3_OFF_CTX))
// H3_OFF_CTX is 0. Thus a callback gets the same span that the caller bound.
#define H3_SPAN(c)                                                                                                     \
    _Generic((c), const embed_u8 *: (const embed_u8 *)(const void *)(c), default: (embed_u8 *)(void *)(c))

// The connection's bytes, split by offset over its streams. A second init keeps the borrow of the first one, because
// the persistent end takes nothing back.
static embed_bool h3_conn_slot_storage(H3ConnCtx *h3)
{
    embed_u8 *base = h3->b;
    if (base == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
    {
        h3->streams[i].buf = base + H3_OFF_BUF + i * PROTOCORE_H3_STREAM_BUF;
    }
    return EMBED_TRUE;
}

static H3Stream *protocore_h3_stream_get(H3ConnCtx *h3, embed_u64 id, embed_bool create)
{
    H3Stream *free_slot = EMBED_NULL;
    for (embed_word i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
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
        return EMBED_NULL;
    }
    embed_u8 *buf = free_slot->buf;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = free_slot, .val = 0, .bytes = EMBED_SIZEOF(*free_slot));
    free_slot->buf = buf;
    free_slot->id = id;
    return free_slot;
}

// The destination of the fields of one section.
typedef struct
{
    H3ConnCtx *h3;
    embed_u64 stream_id;
    embed_bool malformed; ///< a trailer section has a pseudo-header
} FieldSink;

// Give a field of the request to the application.
static embed_bool give_field(void *ctx, const char *name, embed_word nlen, const char *value, embed_word vlen)
{
    const FieldSink *const sink = (const FieldSink *)ctx;
    sink->h3->on_field(sink->h3->app, H3_SPAN(sink->h3), sink->stream_id, name, nlen, value, vlen);
    return EMBED_TRUE;
}

// RFC 9114 sec 4.3: a pseudo-header in a trailer section makes the request malformed. No other trailer field has a use.
static embed_bool judge_trailer(void *ctx, const char *name, embed_word nlen, const char *value, embed_word vlen)
{
    (void)value;
    (void)vlen;
    if (nlen > 0u && name[0] == ':')
    {
        ((FieldSink *)ctx)->malformed = EMBED_TRUE;
    }
    return EMBED_TRUE;
}

// Close the connection with an error code of RFC 9114 sec 8.1. An HTTP/3 error is one of the application. Thus it goes
// in a CONNECTION_CLOSE of type 0x1d. The same number in the transport type names another error.
static void h3_fail(H3ConnCtx *h3, embed_u64 error_code)
{
    if (h3->qc)
    {
        QuicConnV.close_args.error_code = error_code;
        QuicConn.close_app(h3->qc);
    }
}

static embed_bool answer_head(H3ConnCtx *h3, embed_u64 stream_id, const char *head, embed_word head_len,
                              embed_bool end);

// RFC 9114 sec 7.2.4 to 7.2.8: the frames that a client must not send on a request stream. The last four are types of
// HTTP/2 that HTTP/3 keeps reserved.
static embed_bool frame_forbidden(embed_u64 type)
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
    const embed_u8 *section; ///< the encoded header section, or EMBED_NULL before the HEADERS frame
    embed_word section_len;
    embed_word body_len; ///< the DATA payloads, at H3_OFF_BODY
    FieldSink sink;
} H3Message;

// Decode a field section, and close the connection when it does not decode (RFC 9204 sec 2.2).
static embed_bool decode_section(H3ConnCtx *h3, const embed_u8 *section, embed_word len, QpackEmitFn emit,
                                 FieldSink *sink)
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
                             const embed_u8 *payload)
{
    const embed_word len = (embed_word)fr->length; // Explicit cast narrows a length that the stream buffer bounds
    if (frame_forbidden(fr->type))
    {
        h3_fail(h3, H3_FRAME_UNEXPECTED);
        return EMBED_FALSE;
    }
    if (fr->type != H3_DATA && fr->type != H3_HEADERS)
    {
        return EMBED_TRUE; // sec 9: a frame of an unknown type has no effect
    }
    if (*trailers || (fr->type == H3_DATA && msg->section == EMBED_NULL))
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
    if (msg->section == EMBED_NULL)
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
    static const char BAD_REQUEST[] = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    static const char TOO_LARGE[] = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n";
    static const char FIELDS_TOO_LARGE[] = "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n";
    switch (status)
    {
    case 400:
        (void)answer_head(h3, st->id, BAD_REQUEST, EMBED_SIZEOF(BAD_REQUEST) - 1u, EMBED_TRUE);
        break;
    case 413:
        (void)answer_head(h3, st->id, TOO_LARGE, EMBED_SIZEOF(TOO_LARGE) - 1u, EMBED_TRUE);
        break;
    default: // 431
        (void)answer_head(h3, st->id, FIELDS_TOO_LARGE, EMBED_SIZEOF(FIELDS_TOO_LARGE) - 1u, EMBED_TRUE);
        break;
    }
}

// Notes the expectation of a client that waits before it sends its content.
static embed_bool note_expect(void *ctx, const char *name, embed_word name_len, const char *value, embed_word value_len)
{
    static const char EXPECT[] = "expect";
    const embed_word want = EMBED_SIZEOF(EXPECT) - 1u;
    if (name_len == want && protocore_octets_eq(name, EXPECT, want) &&
        PROTOCORE_HTTP_LIST_HAS(value, value_len, "100-continue"))
    {
        *(embed_bool *)ctx = EMBED_TRUE;
    }
    return EMBED_TRUE;
}

// The request stream is still open. RFC 9110 sec 10.1.1: the server sends the 100 (Continue) after the header section,
// and it does not wait for the content. RFC 9114 sec 4.1: an interim response is a HEADERS frame in front of the final
// one. The stream does not end, and it still takes its response.
static void continue_when_expected(H3ConnCtx *h3, H3Stream *st)
{
    static const char CONTINUE[] = "HTTP/1.1 100 Continue\r\n\r\n";
    H3FrameHeader fr;
    if (st->head_read || !H3Frame.parse_header(h3_frame_work, st->buf, st->buf_len, &fr) ||
        fr.length > st->buf_len - fr.header_len)
    {
        return; // the first frame is not whole
    }
    st->head_read = EMBED_TRUE;
    embed_bool expected = EMBED_FALSE;
    char *const scratch = (char *)(h3->b + H3_OFF_QPACK); // Explicit cast reads the region as text
    // Explicit cast narrows a length that the stream buffer bounds
    const embed_word section_len = (embed_word)fr.length;
    // The end of the request closes the connection for a section that does not decode.
    if (fr.type == H3_HEADERS &&
        Qpack.decode(qpack_work, st->buf + fr.header_len, section_len, scratch, PROTOCORE_H3_QPACK_SCRATCH, note_expect,
                     &expected) &&
        expected)
    {
        (void)answer_head(h3, st->id, CONTINUE, EMBED_SIZEOF(CONTINUE) - 1u, EMBED_FALSE);
        st->responded = EMBED_FALSE;
    }
}

// The client ended the request stream. Read its frames, give the fields and the body to the application, or refuse it.
static void dispatch_request(H3ConnCtx *h3, const H3Stream *st)
{
    H3Message msg = {.sink = {.h3 = h3, .stream_id = st->id}};
    embed_bool trailers = EMBED_FALSE;
    embed_word off = 0u;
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
        off += fr.header_len + (embed_word)fr.length;
    }
    // RFC 9114 sec 4.1.2: a server can answer a malformed request with a 400.
    if (msg.section == EMBED_NULL || msg.sink.malformed)
    {
        refuse_request(h3, st, 400);
        return;
    }
    if (h3->on_request != EMBED_NULL && h3->on_field != EMBED_NULL &&
        decode_section(h3, msg.section, msg.section_len, give_field, &msg.sink))
    {
        h3->on_request(h3->app, H3_SPAN(h3), st->id, h3->b + H3_OFF_BODY, msg.body_len);
    }
}

// Give each whole request to the application, one at a time, while it is ready. A request that comes too early stays in
// its stream.
static void dispatch_whole(H3ConnCtx *h3)
{
    for (embed_word i = 0u; i < PROTOCORE_H3_MAX_STREAMS; i++)
    {
        H3Stream *const st = &h3->streams[i];
        if (st->role == H3_ROLE_REQUEST && st->whole && (h3->ready == EMBED_NULL || h3->ready(h3->app)))
        {
            st->whole = EMBED_FALSE;
            dispatch_request(h3, st);
        }
    }
}

// Append the bytes to the stream. False when they do not fit, and the stream then does not change.
static embed_bool append(H3Stream *st, const embed_u8 *data, embed_word len)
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

// If another stream of the connection has the role of @p st. RFC 9114 sec 6.2.1 and RFC 9204 sec 4.2 permit one control
// stream and one QPACK stream of each type.
static embed_bool role_taken(const H3ConnCtx *h3, const H3Stream *st, H3StreamRole role)
{
    for (embed_word i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
    {
        if (&h3->streams[i] != st && h3->streams[i].role == role)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Read the stream-type varint at the front of a unidirectional stream, set the role, and drop the varint from the
// buffer. FALSE: the varint is not whole, and the buffer keeps its bytes.
static embed_bool protocore_h3_classify_uni_stream(H3ConnCtx *h3, H3Stream *st)
{
    embed_u64 type = 0;
    embed_word c = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, st->buf, st->buf_len, &type, &c);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE; // need more bytes for the varint
    }
    st->type_read = EMBED_TRUE;
    H3StreamRole role = H3_ROLE_OTHER_UNI;
    if (type == 0x00u)
    {
        role = H3_ROLE_CONTROL;
    }
    else if (type == 0x02u)
    {
        role = H3_ROLE_QPACK_ENC;
    }
    else if (type == 0x03u)
    {
        role = H3_ROLE_QPACK_DEC;
    }
    // Sec 6.2.2: only a server can push. The type 0x01 is a push stream, and a client cannot open one.
    if (type == 0x01u || (role != H3_ROLE_OTHER_UNI && role_taken(h3, st, role)))
    {
        h3_fail(h3, H3_STREAM_CREATION_ERROR);
        return EMBED_FALSE;
    }
    st->role = role;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = st->buf, .src = st->buf + c, .bytes = st->buf_len - c);
    st->buf_len -= c;
    return EMBED_TRUE;
}

// Check one frame of the control stream behind the SETTINGS. The result is the connection error that it makes, or
// H3_NO_ERROR. RFC 9114 sec 7.2.1, 7.2.2 and 7.2.5 keep DATA, HEADERS and PUSH_PROMISE off this stream, and sec 7.2.8
// keeps the frame types of HTTP/2 off each stream. This server promises no push. Thus each push ID of a CANCEL_PUSH is
// one that no PUSH_PROMISE has (sec 7.2.3).
static embed_u64 control_frame_error(H3ConnCtx *h3, const H3FrameHeader *fr, const embed_u8 *payload)
{
    if (fr->type != H3_CANCEL_PUSH && fr->type != H3_GOAWAY && fr->type != H3_MAX_PUSH_ID)
    {
        const embed_bool misplaced =
            (embed_bool)(fr->type == H3_DATA || fr->type == H3_HEADERS || frame_forbidden(fr->type));
        return misplaced ? H3_FRAME_UNEXPECTED : H3_NO_ERROR;
    }
    embed_u64 id = 0u;
    embed_word used = 0u;
    // Explicit cast narrows a length that the stream buffer bounds. Sec 7.1: the payload has the field alone.
    if (!QuicVarint.decode(quic_varint_work, payload, (embed_word)fr->length, &id, &used) || used != fr->length)
    {
        return H3_FRAME_ERROR;
    }
    if (fr->type == H3_MAX_PUSH_ID)
    {
        const embed_bool smaller = (embed_bool)(id < h3->max_push_id);
        h3->max_push_id = id;
        return smaller ? H3_ID_ERROR : H3_NO_ERROR;
    }
    if (fr->type == H3_GOAWAY)
    {
        const embed_bool larger = (embed_bool)(h3->goaway_seen && id > h3->goaway_id);
        h3->goaway_seen = EMBED_TRUE;
        h3->goaway_id = id;
        return larger ? H3_ID_ERROR : H3_NO_ERROR;
    }
    return H3_ID_ERROR;
}

// The one octet of a Set Dynamic Table Capacity with 0 (RFC 9204 sec 4.3.1), and the two high bits of a Stream
// Cancellation (sec 4.4.2).
#define H3_QPACK_CAPACITY_ZERO 0x20u
#define H3_QPACK_CANCEL 0x40u

// Take the octets of a QPACK stream of the client. The SETTINGS of this server give a dynamic table of 0 octets. Thus
// the encoder of the client can only set the capacity to 0 (RFC 9204 sec 4.3.1). This server sends no field that needs
// an acknowledgment, and thus the decoder of the client can only cancel a stream (sec 4.4.2).
static void qpack_stream_take(H3ConnCtx *h3, H3Stream *st)
{
    embed_bool good = EMBED_TRUE;
    if (st->role == H3_ROLE_QPACK_ENC)
    {
        good = (embed_bool)(EMBED_CALL(memor.run, MemoriaCfg, .src = st->buf, .bytes = st->buf_len,
                                       .val = H3_QPACK_CAPACITY_ZERO) == st->buf_len);
    }
    for (embed_word at = 0u; st->role == H3_ROLE_QPACK_DEC && good && at < st->buf_len; at++)
    {
        const embed_u8 octet = st->buf[at];
        // RFC 9204 sec 4.4.2 has the stream ID in an integer with a prefix of 6 bits (RFC 7541 sec 5.1)
        good = (embed_bool)(st->id_open || (octet & 0xC0u) == H3_QPACK_CANCEL);
        st->id_open = st->id_open ? (embed_bool)((octet & 0x80u) != 0u) : (embed_bool)((octet & 0x3Fu) == 0x3Fu);
    }
    if (!good)
    {
        h3_fail(h3, st->role == H3_ROLE_QPACK_ENC ? PROTOCORE_QPACK_ERR_ENCODER : PROTOCORE_QPACK_ERR_DECODER);
    }
    st->buf_len = 0u;
}

// Read each whole frame of the control stream, SETTINGS first, and drop it from the buffer.
static void protocore_h3_consume_control(H3ConnCtx *h3, H3Stream *st)
{
    embed_word off = 0;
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
                                                                     (embed_word)fr.length, &h3->peer_settings);
            if (!h3_settings_ok)
            {
                h3_fail(h3, H3_SETTINGS_ERROR);
                return;
            }
        }
        else
        {
            const embed_u64 error = control_frame_error(h3, &fr, st->buf + off + fr.header_len);
            if (error != H3_NO_ERROR)
            {
                h3_fail(h3, error);
                return;
            }
        }
        off += fr.header_len + (embed_word)fr.length;
    }
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = st->buf, .src = st->buf + off, .bytes = st->buf_len - off);
    st->buf_len -= off;
}

static void on_stream_data(void *app, embed_u8 *qc, // NOSONAR(c:S995): the type of the hook has it
                           embed_u64 stream_id, const embed_u8 *data, embed_word len, embed_bool fin)
{
    (void)qc;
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
        return; // the varint is not whole, or the connection takes no such stream
    }

    if (st->role == H3_ROLE_CONTROL)
    {
        protocore_h3_consume_control(h3, st);
        return;
    }
    if (st->role == H3_ROLE_QPACK_ENC || st->role == H3_ROLE_QPACK_DEC)
    {
        qpack_stream_take(h3, st);
        return;
    }
    if (st->role != H3_ROLE_REQUEST)
    {
        st->buf_len = 0; // sec 6.2: a stream of an unknown type has no effect
        return;
    }

    if (fin)
    {
        st->whole = EMBED_TRUE;
        dispatch_whole(h3);
        return;
    }
    continue_when_expected(h3, st);
}

// The stream ended, and its entry is free. RFC 9114 sec 6.2.1 and RFC 9204 sec 4.2: a control stream and a QPACK stream
// stay open for the life of the connection.
static void on_stream_closed(void *app, embed_u8 *qc, // NOSONAR(c:S995): the type of the hook has it
                             embed_u64 stream_id)
{
    (void)qc;
    H3ConnCtx *h3 = (H3ConnCtx *)app;
    if ((stream_id & 3u) == 3u)
    {
        h3_fail(h3, H3_CLOSED_CRITICAL_STREAM); // the client asked for the end of a control stream of ours
        return;
    }
    H3Stream *const st = protocore_h3_stream_get(h3, stream_id, EMBED_FALSE);
    if (!st)
    {
        return;
    }
    const H3StreamRole role = st->role;
    st->role = H3_ROLE_FREE;
    st->id = 0xFFFFFFFFFFFFFFFFULL;
    if (role == H3_ROLE_CONTROL || role == H3_ROLE_QPACK_ENC || role == H3_ROLE_QPACK_DEC)
    {
        h3_fail(h3, H3_CLOSED_CRITICAL_STREAM);
    }
}

static void on_handshake_done(void *app, embed_u8 *qc)
{
    H3ConnCtx *h3 = (H3ConnCtx *)app;
    if (h3->control_opened)
    {
        return;
    }
    h3->control_opened = EMBED_TRUE;

    // Server control stream (id 3): stream type 0x00 + SETTINGS.
    embed_u8 buf[64];
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, buf, EMBED_SIZEOF(buf), 0x00);
    embed_word p = quic_varint_n;
    static const embed_u64 ids[] = {H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, H3_SETTINGS_QPACK_BLOCKED_STREAMS};
    static const embed_u64 vals[] = {0, 0};
    embed_word h3_frame_n = H3Frame.build_settings(h3_frame_work, buf + p, EMBED_SIZEOF(buf) - p, ids, vals, 2);
    p += h3_frame_n;
    QuicConnV.stream_send_args.stream_id = 3;
    QuicConnV.stream_send_args.data = buf;
    QuicConnV.stream_send_args.len = p;
    QuicConnV.stream_send_args.fin = EMBED_FALSE;
    QuicConn.stream_send(qc);

    // QPACK encoder (id 7, type 0x02) and decoder (id 11, type 0x03) streams: type byte only.
    embed_u8 t;
    quic_varint_n = QuicVarint.encode(quic_varint_work, &t, 1, 0x02);
    embed_word n = quic_varint_n;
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

static void h3_conn_open(const embed_u8 *work, H3ConnCtx *h3, embed_u8 *qc, const H3ConnAppArgs *app)
{
    embed_u8 *base = h3->b; // the span is the connection's, bound before this call
    EMBED_CALL(memor.set, MemoriaCfg, .dst = h3, .val = 0, .bytes = EMBED_SIZEOF(*h3));
    h3->b = base;
    if (!h3_conn_slot_storage(h3))
    {
        return; // no bytes to run out of; the connection answers nothing
    }
    // The span has the requests of the last connection. The context is at its front and stays. Thus the zeros go into
    // the stream regions behind it.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = h3->b + H3_OFF_BUF, .val = 0,
               .bytes = PROTOCORE_H3_CONN_BORROW - H3_OFF_BUF);
    h3->qc = qc;
    h3->on_field = app->on_field;
    h3->on_request = app->on_request;
    h3->ready = app->ready;
    h3->app = app->app;
    h3->next_uni_id = 3;
    for (embed_word i = 0; i < PROTOCORE_H3_MAX_STREAMS; i++)
    {
        h3->streams[i].id = 0xFFFFFFFFFFFFFFFFULL;
    }
    H3Frame.settings_defaults(work, &h3->peer_settings);

    QuicConnCallbacks cb = {on_stream_data, on_handshake_done, h3, on_stream_closed};
    QuicConnV.cb = cb;
    QuicConn.callbacks(qc);
}

// Put one whole frame of a response on its stream, and never a part of it.
static embed_bool answer_frame_send(H3ConnCtx *h3, embed_u64 stream_id, embed_word len, embed_bool end)
{
    QuicConnV.stream_send_args.stream_id = stream_id;
    QuicConn.stream_room(h3->qc);
    if (!QuicConnV.ok || len > QuicConnV.n)
    {
        return EMBED_FALSE;
    }
    QuicConnV.stream_send_args.data = h3->b + H3_OFF_OUT;
    QuicConnV.stream_send_args.len = len;
    QuicConnV.stream_send_args.fin = end;
    QuicConn.stream_send(h3->qc);
    return (embed_bool)(QuicConnV.n == len);
}

// Send the fields of an HTTP/1.1 head as the header section of the response (RFC 9114 sec 4.3.2). @p end also ends the
// stream. FALSE sends nothing: the stream has no entry, the head is malformed, or the frame does not fit.
static embed_bool answer_head(H3ConnCtx *h3, embed_u64 stream_id, const char *head, embed_word head_len, embed_bool end)
{
    H3Stream *const st = protocore_h3_stream_get(h3, stream_id, EMBED_FALSE);
    if (st)
    {
        st->responded = EMBED_TRUE;
    }
    embed_u8 *const block = h3->b + H3_OFF_BLOCK;
    embed_word used = Qpack.encode_prefix(qpack_work, block, PROTOCORE_H3_QPACK_BLOCK);
    HttpHeadCursor cursor = {.text = head, .len = head_len};
    HttpHeadStep step = protocore_http_head_next(&cursor);
    while (step == HTTP_HEAD_FIELD)
    {
        const embed_word field = Qpack.encode_header(qpack_work, block + used, PROTOCORE_H3_QPACK_BLOCK - used,
                                                     cursor.name, cursor.name_len, cursor.value, cursor.value_len);
        if (field == 0u)
        {
            return EMBED_FALSE;
        }
        used += field;
        step = protocore_http_head_next(&cursor);
    }
    if (step != HTTP_HEAD_END)
    {
        return EMBED_FALSE;
    }
    const embed_word len =
        H3Frame.build_headers(h3_frame_work, h3->b + H3_OFF_OUT, PROTOCORE_H3_STREAM_BUF, block, used);
    return answer_frame_send(h3, stream_id, len, end);
}

// The largest part of a body that goes into one DATA frame.
#define H3_DATA_PART (PROTOCORE_H3_STREAM_BUF - H3_FRAME_ADDS)

// The bytes of a body that the stream takes now. FALSE: our side of the stream ended.
static embed_bool answer_room(H3ConnCtx *h3, embed_u64 stream_id, embed_word *bytes)
{
    QuicConnV.stream_send_args.stream_id = stream_id;
    QuicConn.stream_room(h3->qc);
    const embed_word adds = (QuicConnV.n / H3_DATA_PART + 1u) * H3_FRAME_ADDS;
    *bytes = QuicConnV.n > adds ? QuicConnV.n - adds : 0u;
    return QuicConnV.ok;
}

// Send bytes of the body in DATA frames. @p end ends the stream with the last one. More bytes than the room send
// nothing, and give FALSE.
static embed_bool answer_data(H3ConnCtx *h3, embed_u64 stream_id, const embed_u8 *data, embed_word len, embed_bool end)
{
    embed_word room = 0u;
    if (!answer_room(h3, stream_id, &room) || len > room)
    {
        return EMBED_FALSE;
    }
    if (len == 0u)
    {
        return end ? answer_frame_send(h3, stream_id, 0u, EMBED_TRUE) : EMBED_TRUE;
    }
    embed_bool sent = EMBED_TRUE;
    embed_word done = 0u;
    while (sent && done < len)
    {
        const embed_word left = len - done;
        const embed_word part = left < H3_DATA_PART ? left : H3_DATA_PART;
        const embed_word frame =
            H3Frame.build_data(h3_frame_work, h3->b + H3_OFF_OUT, PROTOCORE_H3_STREAM_BUF, data + done, part);
        done += part;
        sent = answer_frame_send(h3, stream_id, frame, (embed_bool)(end && done == len));
    }
    return sent;
}

// --- the entries -----------------------------------------------------------

// The bound span, as this file's connection. Every entry starts here.
static H3ConnCtx *h3_bound(embed_u8 *work)
{
    return work ? H3_CTX(work) : EMBED_NULL;
}

void protocore_h3_conn_init(embed_u8 *work)
{
    H3ConnCtx *h3 = h3_bound(work);
    H3ConnV.ok = EMBED_FALSE;
    if (!h3 || !H3ConnV.bind.qc)
    {
        return;
    }
    h3->b = work; // survives the wipe inside h3_conn_open
    h3_conn_open(work, h3, H3ConnV.bind.qc, &H3ConnV.app_args);
    H3ConnV.ok = (h3->b != EMBED_NULL);
}

void protocore_h3_conn_resume(embed_u8 *work)
{
    H3ConnCtx *h3 = h3_bound(work);
    H3ConnV.ok = (embed_bool)(h3 != EMBED_NULL);
    if (h3)
    {
        dispatch_whole(h3);
    }
}

void protocore_h3_conn_respond_head(embed_u8 *work)
{
    H3ConnCtx *h3 = h3_bound(work);
    H3ConnV.ok =
        (embed_bool)(h3 != EMBED_NULL && answer_head(h3, H3ConnV.respond_args.stream_id, H3ConnV.respond_args.head,
                                                     H3ConnV.respond_args.head_len, H3ConnV.respond_args.end));
}

void protocore_h3_conn_respond_room(embed_u8 *work)
{
    H3ConnCtx *h3 = h3_bound(work);
    H3ConnV.n = 0u;
    H3ConnV.ok = (embed_bool)(h3 != EMBED_NULL && answer_room(h3, H3ConnV.respond_args.stream_id, &H3ConnV.n));
}

void protocore_h3_conn_respond_data(embed_u8 *work)
{
    H3ConnCtx *h3 = h3_bound(work);
    H3ConnV.ok =
        (embed_bool)(h3 != EMBED_NULL && answer_data(h3, H3ConnV.respond_args.stream_id, H3ConnV.respond_args.data,
                                                     H3ConnV.respond_args.data_len, H3ConnV.respond_args.end));
}

void protocore_h3_conn_respond_reset(embed_u8 *work)
{
    H3ConnCtx *h3 = h3_bound(work);
    H3ConnV.ok = EMBED_FALSE;
    if (h3)
    {
        QuicConnV.stream_stop_args.stream_id = H3ConnV.respond_args.stream_id;
        QuicConnV.stream_stop_args.error_code = H3ConnV.respond_args.error;
        QuicConn.stream_reset(h3->qc);
        H3ConnV.ok = QuicConnV.ok;
    }
}

/** @brief The operands and the outcome. */
H3ConnVars H3ConnV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_ENABLE_HTTP3
