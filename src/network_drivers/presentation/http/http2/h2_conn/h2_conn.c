// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h2_conn.c
 * @brief HTTP/2 connection + stream engine - implementation. See h2_conn.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http2/h2_conn/h2_conn.h"
#include "network_drivers/presentation/http/http2/h2_frame/h2_frame.h" // H2Settings, the SETTINGS ids
#include "network_drivers/presentation/http/http2/hpack/hpack.h"       // the dynamic table this context carries
#include "network_drivers/presentation/http/http_head/http_head.h"     // the fields of an answer
#include "shared/octets/octets.h"

EMBED_BEGIN_DECLS

/** @brief Per-stream state (RFC 9113 sec 5.1, server side of a client-initiated stream). A
 *  mutually exclusive internal lifecycle state, and not a wire value. */
EMBED_ENUM_BYTE(H2StreamState, H2_ST_IDLE = 0,
                H2_ST_OPEN,        ///< receive state (headers seen, no END_STREAM yet)
                H2_ST_HALF_CLOSED, ///< client finished (END_STREAM); we may still respond
                H2_ST_CLOSED, );

/** @brief What the engine takes next from the octets of the connection. */
EMBED_ENUM_BYTE(H2Phase,
                H2_PHASE_PREFACE = 0, ///< the octets of the client connection preface
                H2_PHASE_SETTINGS,    ///< the SETTINGS frame that ends the preface (RFC 9113 sec 3.4)
                H2_PHASE_FRAMES,      ///< each frame
                H2_PHASE_CLOSED, );   ///< nothing: this end sent a GOAWAY

typedef struct
{
    embed_u32 id;                  ///< stream identifier (0 = free entry)
    H2StreamState state;           ///< lifecycle state
    embed_i32 send_window;         ///< our DATA flow window that stays for this stream
    embed_bool has_content_length; ///< the request declared a content-length
    embed_bool content_length_bad; ///< that declaration was not a plain decimal number
    embed_u32 content_length;      ///< the declared value
    embed_u32 data_seen;           ///< DATA payload octets received on this stream
} H2Stream;

// The engine state of one connection. Only the state that the code cannot derive. The frame buffer, the header block,
// the HPACK scratch and the frame header are at fixed offsets in the borrow of the caller. Thus the macros below
// compute them from the pointer, and not from the context.
typedef struct
{
    H2Phase phase;
    embed_u32 error; ///< the code of the connection error that ended the read
    H2Callbacks cb;

    embed_word fhave; ///< bytes buffered for the current frame, header included
    embed_word pre;   ///< preface bytes matched so far

    embed_word hblock_len;
    embed_u32 hblock_stream;
    embed_bool hblock_end_stream;
    embed_bool hblock_trailers; ///< the block is a sec 8.1 trailer section, not the request
    embed_bool hblock_discard;  ///< the block decodes, and reaches no callback
    embed_u32 hblock_reset;     ///< the code of the RST_STREAM behind the block, or H2_NO_ERROR for none
    embed_u8 hblock_frames;     ///< CONTINUATION frames this block spanned
    embed_bool in_header_block; ///< between a non-END_HEADERS HEADERS and its END_HEADERS CONTINUATION

    EMBED_ALIGN(8) embed_u8 hdec[PROTOCORE_HPACK_BORROW]; ///< HPACK decoder table, on the alignment of its words

    H2Settings peer;            ///< the peer's settings (affect how we send)
    embed_i32 conn_send_window; ///< our connection-level DATA flow window

    H2Stream streams[PROTOCORE_H2_MAX_STREAMS];
    embed_u32 last_peer_stream; ///< highest client (odd) stream id accepted

    embed_u32 left[PROTOCORE_H2_MAX_STREAMS]; ///< the last streams that this end left before the client did
    embed_u8 left_at;                         ///< the entry of @ref left that the next one takes
} H2ConnCtx;

// The caller's borrow, split: the context, then the regions it works out of. One pointer arrives
// and every region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
// The widest frame a received frame provokes us to send: a header plus a PING's 8 opaque bytes.
#define H2_CTL_FRAME_MAX (H2_FRAME_HEADER_LEN + 8)

#define H2_CONN_OFF_CTX 0u
#define H2_CONN_OFF_FBUF (H2_CONN_OFF_CTX + EMBED_SIZEOF(H2ConnCtx))
#define H2_CONN_OFF_HBLOCK (H2_CONN_OFF_FBUF + PROTOCORE_H2_MAX_FRAME)
#define H2_CONN_OFF_HSCRATCH (H2_CONN_OFF_HBLOCK + PROTOCORE_H2_HDR_BLOCK)
#define H2_CONN_OFF_FHDR (H2_CONN_OFF_HSCRATCH + PROTOCORE_H2_HDR_BLOCK)
#define H2_CONN_OFF_CTL (H2_CONN_OFF_FHDR + PROTOCORE_H2_FRAME_HDR_CAP)
EMBED_STATIC_ASSERT(H2_CONN_OFF_CTL + H2_CTL_FRAME_MAX <= PROTOCORE_H2_CONN_BORROW,
                    "PROTOCORE_H2_CONN_BORROW is short of one connection - raise PROTOCORE_H2_CONN_RECORD"
                    " in protocore_config.h, which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(H2_CONN_OFF_CTX % EMBED_ALIGNOF(H2ConnCtx) == 0,
                    "H2_CONN_OFF_CTX is not a multiple of alignof(H2ConnCtx) - H2_CONN_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define H2_CONN_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const H2ConnCtx *)(const void *)((w) + H2_CONN_OFF_CTX),                                    \
        default: (H2ConnCtx *)(void *)((w) + H2_CONN_OFF_CTX))
#define H2_CONN_FBUF(w) ((w) + H2_CONN_OFF_FBUF)
#define H2_CONN_HBLOCK(w) ((w) + H2_CONN_OFF_HBLOCK)
#define H2_CONN_HSCRATCH(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const char *)(const void *)((w) + H2_CONN_OFF_HSCRATCH),                                    \
        default: (char *)(void *)((w) + H2_CONN_OFF_HSCRATCH))
#define H2_CONN_FHDR(w) ((w) + H2_CONN_OFF_FHDR)
#define H2_CONN_CTL(w) ((w) + H2_CONN_OFF_CTL)

static embed_u32 rd32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | p[3];
}

static void wr(const embed_u8 *work, const embed_u8 *data, embed_word len)
{
    if (H2_CONN_CTX(work)->cb.write)
    {
        H2_CONN_CTX(work)->cb.write(H2_CONN_CTX(work)->cb.io, data, len);
    }
}

// Offsets into the one borrow. Each region is a power of two. Thus each offset is a multiple of one.

static H2Stream *find_stream(embed_u8 *work, embed_u32 id)
{
    for (int i = 0; i < PROTOCORE_H2_MAX_STREAMS; i++)
    {
        if (H2_CONN_CTX(work)->streams[i].id == id && id != 0)
        {
            return &H2_CONN_CTX(work)->streams[i];
        }
    }
    return EMBED_NULL;
}

// Records the code of a connection error (RFC 9113 sec 5.4.1), and ends the read.
static embed_bool conn_error(embed_u8 *work, embed_u32 code)
{
    H2_CONN_CTX(work)->error = code;
    return EMBED_FALSE;
}

// Whether no frame opened this stream. A client opens odd streams alone, and each one has a higher number than the
// streams before it (RFC 9113 sec 5.1.1). This server opens none.
static embed_bool is_idle(const embed_u8 *work, embed_u32 id)
{
    return (embed_bool)((id & 1u) == 0u || id > H2_CONN_CTX(work)->last_peer_stream);
}

// This end left a stream with a RST_STREAM, or with the end of its answer. The client can still send on it, because
// its frames are on their way.
static void stream_left(embed_u8 *work, embed_u32 id)
{
    H2ConnCtx *const conn = H2_CONN_CTX(work);
    conn->left[conn->left_at] = id;
    // Explicit cast: the remainder is below the number of the streams, and an octet holds that number
    conn->left_at = (embed_u8)((conn->left_at + 1u) % PROTOCORE_H2_MAX_STREAMS);
}
EMBED_STATIC_ASSERT(PROTOCORE_H2_MAX_STREAMS <= 255, "H2ConnCtx.left_at is one octet");

static embed_bool this_end_left(const embed_u8 *work, embed_u32 id)
{
    for (int i = 0; i < PROTOCORE_H2_MAX_STREAMS; i++)
    {
        if (H2_CONN_CTX(work)->left[i] == id)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static H2Stream *alloc_stream(embed_u8 *work, embed_u32 id)
{
    for (int i = 0; i < PROTOCORE_H2_MAX_STREAMS; i++)
    {
        if (H2_CONN_CTX(work)->streams[i].id == 0)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = &H2_CONN_CTX(work)->streams[i], .val = 0,
                       .bytes = EMBED_SIZEOF(H2_CONN_CTX(work)->streams[i]));
            H2_CONN_CTX(work)->streams[i].id = id;
            H2_CONN_CTX(work)->streams[i].state = H2_ST_OPEN;
            H2_CONN_CTX(work)->streams[i].send_window = (embed_i32)H2_CONN_CTX(work)->peer.initial_window_size;
            return &H2_CONN_CTX(work)->streams[i];
        }
    }
    return EMBED_NULL; // at MAX_CONCURRENT_STREAMS
}

// RFC 9113 sec 6.9.2: a new SETTINGS_INITIAL_WINDOW_SIZE moves the window of each open stream by its difference. A
// window can go below zero. A window above 2^31-1 is a connection error, and gives EMBED_FALSE.
static embed_bool stream_windows_move(embed_u8 *work, embed_u32 before)
{
    // Explicit casts: each size has 31 bits. Thus 64 bits hold each sum and each difference with their signs.
    const embed_i64 step = (embed_i64)H2_CONN_CTX(work)->peer.initial_window_size - (embed_i64)before;
    for (int i = 0; i < PROTOCORE_H2_MAX_STREAMS; i++)
    {
        H2Stream *const stream = &H2_CONN_CTX(work)->streams[i];
        const embed_i64 window = (embed_i64)stream->send_window + step;
        if (stream->id != 0u && window > 2147483647)
        {
            return EMBED_FALSE;
        }
        // Explicit cast narrows: the test above bounds the window from above, and two sizes of 31 bits from below. The
        // window of a free entry has no use.
        stream->send_window = (embed_i32)window;
    }
    return EMBED_TRUE;
}

static void send_our_settings(const embed_u8 *work)
{
    static const embed_u16 ids[4] = {H2_SETTINGS_ENABLE_PUSH, H2_SETTINGS_MAX_CONCURRENT_STREAMS,
                                     H2_SETTINGS_INITIAL_WINDOW_SIZE, H2_SETTINGS_MAX_FRAME_SIZE};
    static const embed_u32 vals[4] = {0, PROTOCORE_H2_MAX_STREAMS, 65535, PROTOCORE_H2_MAX_FRAME};
    embed_u8 buf[H2_FRAME_HEADER_LEN + 4 * 6];
    H2FrameV.build_settings_args.buf = buf;
    H2FrameV.build_settings_args.cap = EMBED_SIZEOF(buf);
    H2FrameV.build_settings_args.ids = ids;
    H2FrameV.build_settings_args.vals = vals;
    H2FrameV.build_settings_args.n = 4;
    H2Frame.build_settings(work);
    embed_word n = H2FrameV.n;
    wr(work, buf, n);
}

// One size, fixed at compile time, covers every control frame that a received frame can cause. A PING ACK carries the
// 8-byte opaque payload. RST_STREAM and WINDOW_UPDATE carry 4, and a SETTINGS ACK none.

// Tells the application that a stream has a reset, sent or received. The application drops the request on it.
static void stream_reset_tell(embed_u8 *work, embed_u32 stream_id)
{
    if (H2_CONN_CTX(work)->cb.on_stream_reset)
    {
        H2_CONN_CTX(work)->cb.on_stream_reset(H2_CONN_CTX(work)->cb.app, stream_id);
    }
}

// Reset one stream (RFC 9113 sec 5.4.2: a stream error stops the stream, and not the connection). The code builds the
// frame in the borrow of the dispatcher, the stage of every outbound control frame.
static void send_rst(embed_u8 *work, embed_u32 stream_id, embed_u32 err)
{
    H2FrameV.rst_args.buf = H2_CONN_CTL(work);
    H2FrameV.rst_args.cap = H2_CTL_FRAME_MAX;
    H2FrameV.rst_args.stream_id = stream_id;
    H2FrameV.rst_args.error = err;
    H2Frame.build_rst_stream(work);
    embed_word n = H2FrameV.n;
    wr(work, H2_CONN_CTL(work), n);
    // Sec 5.1: the RST_STREAM closes the stream. Thus its entry is free, and the engine delivers no frame of it.
    stream_left(work, stream_id);
    H2Stream *const closed = find_stream(work, stream_id);
    if (closed)
    {
        closed->id = 0u;
    }
    stream_reset_tell(work, stream_id);
}

// RFC 9113 sec 6.9: a WINDOW_UPDATE that gives back @p increment octets of the window of @p stream_id. Stream 0 is the
// connection. A zero increment is a PROTOCOL_ERROR at the peer (sec 6.9). Thus the engine sends none.
static void window_give(embed_u8 *work, embed_u32 stream_id, embed_u32 increment)
{
    if (increment == 0u)
    {
        return;
    }
    H2FrameV.window_args.buf = H2_CONN_CTL(work);
    H2FrameV.window_args.cap = H2_CTL_FRAME_MAX;
    H2FrameV.window_args.stream_id = stream_id;
    H2FrameV.window_args.increment = increment;
    H2Frame.build_window_update(work);
    wr(work, H2_CONN_CTL(work), H2FrameV.n);
}

// RFC 9113 sec 8.1.1: a declared content-length must equal the sum of the DATA payloads, and must be a number. A body
// past the declared length settles at the moment that it goes over. A short one settles when the stream ends. In both
// cases the request is malformed, and that is a stream error. @return false after a reset of the stream.
static embed_bool content_length_holds(embed_u8 *work, const H2Stream *s, embed_bool end_stream)
{
    if (!s->has_content_length)
    {
        return EMBED_TRUE;
    }
    embed_bool malformed = s->content_length_bad;
    if (s->data_seen > s->content_length)
    {
        malformed = EMBED_TRUE;
    }
    if (end_stream && s->data_seen != s->content_length)
    {
        malformed = EMBED_TRUE;
    }
    if (!malformed)
    {
        return EMBED_TRUE;
    }
    send_rst(work, s->id, H2_PROTOCOL_ERROR);
    return EMBED_FALSE;
}

// One header block in decode. That is the connection, the stream of its arrival, and the borrow of the dispatcher for
// each control frame that results.
//
// It also records if the block ends the stream, and if it is a sec 8.1 trailer section and not the request. It records
// if a pseudo-header appeared in one.
typedef struct
{
    embed_u8 *work; ///< the borrow of the connection that this block goes into
    embed_u32 stream_id;
    embed_bool end_stream;
    embed_bool trailers;
    embed_bool discard; ///< the block decodes for HPACK (sec 4.3), and reaches no callback
    embed_u32 reset;    ///< the code of the RST_STREAM behind such a block, or H2_NO_ERROR for none
    embed_bool pseudo_in_trailer;
} H2Block;

// The code decodes a trailer section, but never delivers it. The HPACK dynamic table must follow every block on the
// connection, and the request before the trailer is already dispatched.
//
// Records the declared content-length of a request on its stream. Its sec 8.1.1 measures it against the DATA that
// follows. Thus the code keeps the value here, and settles it when the stream ends. A value that is not a plain decimal
// number, or does not fit 32 bits, is malformed.
static void note_content_length(embed_u8 *work, embed_u32 stream_id, const char *val, embed_word vl)
{
    H2Stream *s = find_stream(work, stream_id);
    if (!s)
    {
        return;
    }
    if (s->has_content_length)
    {
        s->content_length_bad = EMBED_TRUE; // sec 8.1.1: at most one content-length
        return;
    }
    s->has_content_length = EMBED_TRUE;
    if (vl == 0)
    {
        s->content_length_bad = EMBED_TRUE;
        return;
    }
    embed_u32 n = 0;
    for (embed_word i = 0; i < vl; i++)
    {
        const embed_u8 d = (embed_u8)(val[i] - '0');
        if (d > 9u || n > (0xFFFFFFFFu - d) / 10u)
        {
            s->content_length_bad = EMBED_TRUE;
            return;
        }
        n = n * 10u + d;
    }
    s->content_length = n;
}

static embed_bool emit_header(void *ctx, const char *name, embed_word nl, const char *val, embed_word vl)
{
    H2Block *b = (H2Block *)ctx;
    if (b->discard)
    {
        return EMBED_TRUE;
    }
    if (b->trailers)
    {
        if (nl > 0 && name[0] == ':')
        {
            b->pseudo_in_trailer = EMBED_TRUE; // sec 8.1: no pseudo-header may appear in a trailer
        }
        return EMBED_TRUE;
    }
    if (nl == 14 && protocore_octets_eq(name, "content-length", 14))
    {
        note_content_length(b->work, b->stream_id, val, vl);
    }
    if (H2_CONN_CTX(b->work)->cb.on_header)
    {
        H2_CONN_CTX(b->work)->cb.on_header(H2_CONN_CTX(b->work)->cb.app, b->stream_id, name, nl, val, vl);
    }
    return EMBED_TRUE;
}

// Decode a complete request header block and deliver it to the application.
//
// RFC 9113 sec 4.3: "A decoding error in a field block MUST be treated as a connection error (Section 5.4.1) of type
// COMPRESSION_ERROR."
static embed_bool decode_block(H2Block *b, const embed_u8 *block, embed_word len)
{
    embed_u8 *work = b->work;
    HpackV.decode_args.block = block;
    HpackV.decode_args.len = len;
    HpackV.decode_args.scratch = H2_CONN_HSCRATCH(work);
    HpackV.decode_args.scratch_cap = PROTOCORE_H2_HDR_BLOCK;
    HpackV.decode_args.emit = emit_header;
    HpackV.decode_args.ctx = b;
    Hpack.decode(H2_CONN_CTX(work)->hdec);
    if (!(HpackV.ok))
    {
        return conn_error(work, H2_COMPRESSION_ERROR);
    }
    if (b->discard)
    {
        if (b->reset != H2_NO_ERROR)
        {
            send_rst(work, b->stream_id, b->reset);
        }
        return EMBED_TRUE;
    }
    embed_bool well_formed = !b->pseudo_in_trailer;
    if (!b->trailers && H2_CONN_CTX(work)->cb.on_headers_end)
    {
        well_formed = H2_CONN_CTX(work)->cb.on_headers_end(H2_CONN_CTX(work)->cb.app, b->stream_id, b->end_stream);
    }
    if (!well_formed)
    {
        // RFC 9113 sec 8.1.1: a malformed request stops the stream, and not the connection.
        send_rst(work, b->stream_id, H2_PROTOCOL_ERROR);
        return EMBED_TRUE;
    }
    H2Stream *s = find_stream(work, b->stream_id);
    if (s)
    {
        if (b->end_stream)
        {
            s->state = H2_ST_HALF_CLOSED;
            // A request that ends with its headers has no body. Thus a declared content-length must be zero. A trailer
            // section ends the body, and the sum of the DATA before it must equal the length (sec 8.1.1).
            const embed_bool holds = content_length_holds(work, s, EMBED_TRUE);
            if (holds && b->trailers && H2_CONN_CTX(work)->cb.on_data)
            {
                H2_CONN_CTX(work)->cb.on_data(H2_CONN_CTX(work)->cb.app, b->stream_id, EMBED_NULL, 0u, EMBED_TRUE);
            }
        }
        else
        {
            s->state = H2_ST_OPEN;
        }
    }
    return EMBED_TRUE;
}

// One HEADERS frame.
//
// RFC 9113 sec 6.2: "If a HEADERS frame is received whose Stream Identifier field is 0x00, the recipient MUST respond
// with a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 5.1.1: "An endpoint that receives an unexpected stream identifier MUST respond with a connection error
// (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 5.1, half-closed (remote): "If an endpoint receives additional frames, other than WINDOW_UPDATE,
// PRIORITY, or RST_STREAM, for a stream that is in this state, it MUST respond with a stream error (Section 5.4.2) of
// type STREAM_CLOSED."
//
// RFC 9113 sec 5.1, closed: "An endpoint MUST minimally process and then discard any frames it receives in this state.
// This means updating header compression state for HEADERS and PUSH_PROMISE frames."
//
// RFC 9113 sec 4.3: "A receiver MUST terminate the connection with a connection error (Section 5.4.1) of type
// COMPRESSION_ERROR if it does not decompress a field block." Thus each block goes through the decoder. A block that is
// larger than its buffer ends the connection.
static embed_bool handle_headers(embed_u8 *work, const H2FrameHeader *h, const embed_u8 *payload)
{
    if ((h->stream_id & 1u) == 0u) // zero, or a stream of the server
    {
        return conn_error(work, H2_PROTOCOL_ERROR);
    }
    const embed_u8 *p = payload;
    embed_word plen = h->length;
    embed_u8 pad = 0;
    if (h->flags & H2_FLAG_PADDED)
    {
        if (plen < 1)
        {
            return conn_error(work, H2_FRAME_SIZE_ERROR);
        }
        pad = p[0];
        p++;
        plen--;
    }
    if (h->flags & H2_FLAG_PRIORITY)
    {
        if (plen < 5)
        {
            return conn_error(work, H2_FRAME_SIZE_ERROR);
        }
        p += 5;
        plen -= 5; // priority info accepted and ignored
    }
    if (pad > plen)
    {
        return conn_error(work, H2_PROTOCOL_ERROR);
    }
    plen -= pad; // strip the padding at the end

    embed_bool end_stream = (h->flags & H2_FLAG_END_STREAM) != 0;
    embed_bool trailers = EMBED_FALSE;
    embed_bool discard = EMBED_FALSE;
    embed_u32 reset = H2_NO_ERROR;
    if (h->stream_id <= H2_CONN_CTX(work)->last_peer_stream)
    {
        // sec 5.1.1 governs a new stream; sec 8.1 lets a second HEADERS trail an open one.
        const H2Stream *const open = find_stream(work, h->stream_id);
        if (!open && !this_end_left(work, h->stream_id))
        {
            return conn_error(work, H2_PROTOCOL_ERROR); // a new stream id must exceed every one already seen
        }
        // sec 8.1: a trailer section is the last thing the peer sends on the stream. Thus it ends the stream.
        trailers = (embed_bool)(open && open->state == H2_ST_OPEN && end_stream);
        discard = !trailers;
        if (open && discard)
        {
            reset = open->state == H2_ST_OPEN ? H2_PROTOCOL_ERROR : H2_STREAM_CLOSED;
        }
    }
    else
    {
        H2_CONN_CTX(work)->last_peer_stream = h->stream_id;
        // RFC 9113 sec 5.1.2: a stream past the advertised limit gets REFUSED_STREAM. Sec 8.7: that code tells the
        // client that the server did no work on the request. The client can send it again.
        if (alloc_stream(work, h->stream_id) == EMBED_NULL)
        {
            discard = EMBED_TRUE;
            reset = H2_REFUSED_STREAM;
        }
    }

    if (h->flags & H2_FLAG_END_HEADERS)
    {
        H2Block b = {.work = work,
                     .stream_id = h->stream_id,
                     .end_stream = end_stream,
                     .trailers = trailers,
                     .discard = discard,
                     .reset = reset,
                     .pseudo_in_trailer = EMBED_FALSE};
        return decode_block(&b, p, plen);
    }
    // Spans CONTINUATION frames: buffer the fragment.
    if (plen > PROTOCORE_H2_HDR_BLOCK)
    {
        return conn_error(work, H2_COMPRESSION_ERROR);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = H2_CONN_HBLOCK(work), .src = p, .bytes = plen);
    H2_CONN_CTX(work)->hblock_len = plen;
    H2_CONN_CTX(work)->hblock_stream = h->stream_id;
    H2_CONN_CTX(work)->hblock_end_stream = end_stream;
    H2_CONN_CTX(work)->hblock_trailers = trailers;
    H2_CONN_CTX(work)->hblock_discard = discard;
    H2_CONN_CTX(work)->hblock_reset = reset;
    H2_CONN_CTX(work)->hblock_frames = 0;
    H2_CONN_CTX(work)->in_header_block = EMBED_TRUE;
    return EMBED_TRUE;
}

// One CONTINUATION frame.
//
// RFC 9113 sec 6.10: "A CONTINUATION frame MUST be preceded by a HEADERS, PUSH_PROMISE or CONTINUATION frame without
// the END_HEADERS flag set."
static embed_bool handle_continuation(embed_u8 *work, const H2FrameHeader *h, const embed_u8 *payload)
{
    if (!H2_CONN_CTX(work)->in_header_block || h->stream_id != H2_CONN_CTX(work)->hblock_stream)
    {
        return conn_error(work, H2_PROTOCOL_ERROR);
    }
    H2_CONN_CTX(work)->hblock_frames++;
    if (H2_CONN_CTX(work)->hblock_frames > PROTOCORE_H2_MAX_CONTINUATION)
    {
        return conn_error(work, H2_COMPRESSION_ERROR); // an empty CONTINUATION adds no bytes. Thus cap the count too
    }
    if (H2_CONN_CTX(work)->hblock_len + h->length > PROTOCORE_H2_HDR_BLOCK)
    {
        return conn_error(work, H2_COMPRESSION_ERROR);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = H2_CONN_HBLOCK(work) + H2_CONN_CTX(work)->hblock_len, .src = payload,
               .bytes = h->length);
    H2_CONN_CTX(work)->hblock_len += h->length;
    if (h->flags & H2_FLAG_END_HEADERS)
    {
        H2_CONN_CTX(work)->in_header_block = EMBED_FALSE;
        H2Block b = {.work = work,
                     .stream_id = H2_CONN_CTX(work)->hblock_stream,
                     .end_stream = H2_CONN_CTX(work)->hblock_end_stream,
                     .trailers = H2_CONN_CTX(work)->hblock_trailers,
                     .discard = H2_CONN_CTX(work)->hblock_discard,
                     .reset = H2_CONN_CTX(work)->hblock_reset,
                     .pseudo_in_trailer = EMBED_FALSE};
        return decode_block(&b, H2_CONN_HBLOCK(work), H2_CONN_CTX(work)->hblock_len);
    }
    return EMBED_TRUE;
}

// One DATA frame.
//
// RFC 9113 sec 6.1: "If a DATA frame is received whose Stream Identifier field is 0x00, the recipient MUST respond with
// a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 5.1, idle: "Receiving any frame other than HEADERS or PRIORITY on a stream in this state MUST be treated
// as a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.1: "If the length of the padding is the length of the frame payload or greater, the recipient MUST
// treat this as a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
static embed_bool handle_data(embed_u8 *work, const H2FrameHeader *h, const embed_u8 *payload)
{
    if (is_idle(work, h->stream_id)) // stream 0 is even
    {
        return conn_error(work, H2_PROTOCOL_ERROR);
    }
    const embed_u8 *p = payload;
    embed_word plen = h->length;
    embed_u8 pad = 0;
    if (h->flags & H2_FLAG_PADDED)
    {
        if (plen < 1)
        {
            return conn_error(work, H2_FRAME_SIZE_ERROR);
        }
        pad = p[0];
        p++;
        plen--;
    }
    if (pad > plen)
    {
        return conn_error(work, H2_PROTOCOL_ERROR);
    }
    plen -= pad;

    // Each octet of the frame counts against the connection window, also when its stream has no use for it (sec 6.9).
    // Thus the engine gives them back here, before it looks at the stream.
    window_give(work, 0u, h->length);

    // The stream decides if the code can deliver these bytes. Thus the code resolves it before the application sees
    // them. Sec 6.1: on a stream that is no longer open, a DATA frame is a stream error of type STREAM_CLOSED. There,
    // the client already sent END_STREAM, and then sent more.
    H2Stream *s = find_stream(work, h->stream_id);
    if (!s)
    {
        // Sec 5.1: a stream at or below the last one that the peer opened, with no entry, has the closed state. After a
        // RST_STREAM from the engine, the peer can send frames that it cannot take back. The engine must ignore them.
        return EMBED_TRUE;
    }
    if (s->state != H2_ST_OPEN)
    {
        send_rst(work, h->stream_id, H2_STREAM_CLOSED);
        return EMBED_TRUE; // the stream dies, the connection lives
    }

    embed_bool end_stream = (h->flags & H2_FLAG_END_STREAM) != 0;
    // The code measures the body against the declared content-length before it delivers any of it. A request whose two
    // lengths disagree has the shape of a smuggling attempt.
    s->data_seen += (embed_u32)plen;
    if (!content_length_holds(work, s, end_stream))
    {
        return EMBED_TRUE;
    }
    if (H2_CONN_CTX(work)->cb.on_data)
    {
        H2_CONN_CTX(work)->cb.on_data(H2_CONN_CTX(work)->cb.app, h->stream_id, p, plen, end_stream);
    }
    if (end_stream)
    {
        s->state = H2_ST_HALF_CLOSED;
    }
    // Replenish the window of the stream for the bytes we consumed (whole frame length).
    window_give(work, h->stream_id, h->length);
    return EMBED_TRUE;
}

// Gives one frame to the code of its type.
//
// RFC 9113 sec 6.5: "Receipt of a SETTINGS frame with the ACK flag set and a length field value other than 0 MUST be
// treated as a connection error (Section 5.4.1) of type FRAME_SIZE_ERROR."
//
// RFC 9113 sec 6.5: "If an endpoint receives a SETTINGS frame whose Stream Identifier field is anything other than
// 0x00, the endpoint MUST respond with a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.7: "If a PING frame is received with a Stream Identifier field value other than 0x00, the recipient
// MUST respond with a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.7: "Receipt of a PING frame with a length field value other than 8 MUST be treated as a connection
// error (Section 5.4.1) of type FRAME_SIZE_ERROR."
//
// RFC 9113 sec 6.4: "If a RST_STREAM frame is received with a stream identifier of 0x00, the recipient MUST treat this
// as a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.4: "If a RST_STREAM frame identifying an idle stream is received, the recipient MUST treat this as a
// connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.4: "A RST_STREAM frame with a length other than 4 octets MUST be treated as a connection error
// (Section 5.4.1) of type FRAME_SIZE_ERROR."
//
// RFC 9113 sec 6.3: "If a PRIORITY frame is received with a stream identifier of 0x00, the recipient MUST respond with
// a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.3: "A PRIORITY frame with a length other than 5 octets MUST be treated as a stream error
// (Section 5.4.2) of type FRAME_SIZE_ERROR."
//
// RFC 9113 sec 6.8: "An endpoint MUST treat a GOAWAY frame with a stream identifier other than 0x00 as a connection
// error (Section 5.4.1) of type PROTOCOL_ERROR."
static embed_bool dispatch_frame(embed_u8 *work, H2FrameHeader h, const embed_u8 *payload)
{
    switch (h.type)
    {
    case H2_SETTINGS: {
        if (h.stream_id != 0)
        {
            return conn_error(work, H2_PROTOCOL_ERROR);
        }
        if (h.flags & H2_FLAG_ACK)
        {
            if (h.length != 0)
            {
                return conn_error(work, H2_FRAME_SIZE_ERROR);
            }
            return EMBED_TRUE;
        }
        const embed_u32 before = H2_CONN_CTX(work)->peer.initial_window_size;
        H2FrameV.settings_args.payload = payload;
        H2FrameV.settings_args.len = h.length;
        H2FrameV.settings_args.s = &H2_CONN_CTX(work)->peer;
        H2Frame.parse_settings(work);
        if (!H2FrameV.ok)
        {
            return conn_error(work, H2FrameV.error);
        }
        if (!stream_windows_move(work, before))
        {
            return conn_error(work, H2_FLOW_CONTROL_ERROR);
        }
        H2FrameV.ack_args.buf = H2_CONN_CTL(work);
        H2FrameV.ack_args.cap = H2_CTL_FRAME_MAX;
        H2Frame.build_settings_ack(work);
        wr(work, H2_CONN_CTL(work), H2FrameV.n);
        return EMBED_TRUE;
    }
    case H2_PING:
        if (h.stream_id != 0)
        {
            return conn_error(work, H2_PROTOCOL_ERROR);
        }
        if (h.length != 8)
        {
            return conn_error(work, H2_FRAME_SIZE_ERROR);
        }
        if ((h.flags & H2_FLAG_ACK) == 0)
        {
            H2FrameV.ping_args.buf = H2_CONN_CTL(work);
            H2FrameV.ping_args.cap = H2_CTL_FRAME_MAX;
            H2FrameV.ping_args.opaque = payload;
            H2Frame.build_ping_ack(work);
            embed_word n = H2FrameV.n;
            wr(work, H2_CONN_CTL(work), n);
        }
        return EMBED_TRUE;
    case H2_WINDOW_UPDATE: {
        if (h.length != 4)
        {
            return conn_error(work, H2_FRAME_SIZE_ERROR);
        }
        embed_u32 inc = rd32(payload) & 0x7FFFFFFF;
        // RFC 9113 sec 6.9: a zero increment is an error. Its sec 6.9.1 caps a window at 2^31-1, and a WINDOW_UPDATE
        // that moves it past that is a FLOW_CONTROL_ERROR. Both are connection errors on the connection window, and
        // stream errors on the window of a stream. The test of the cap subtracts from the ceiling, and does not add to
        // the window. Thus the test cannot overflow.
        if (h.stream_id == 0)
        {
            if (inc == 0 || H2_CONN_CTX(work)->conn_send_window > (embed_i32)(0x7FFFFFFFu - inc))
            {
                return conn_error(work, inc == 0 ? H2_PROTOCOL_ERROR : H2_FLOW_CONTROL_ERROR);
            }
            H2_CONN_CTX(work)->conn_send_window += (embed_i32)inc;
        }
        else
        {
            // sec 5.1: a stream id past the highest opened one is idle, and WINDOW_UPDATE there is a connection error.
            // At or below it, the stream opened and then closed. There, sec 6.9 lets the frame arrive late, and the
            // code ignores it.
            if (is_idle(work, h.stream_id))
            {
                return conn_error(work, H2_PROTOCOL_ERROR);
            }
            H2Stream *s = find_stream(work, h.stream_id);
            if (s && (inc == 0 || s->send_window > (embed_i32)(0x7FFFFFFFu - inc)))
            {
                send_rst(work, h.stream_id, inc == 0 ? H2_PROTOCOL_ERROR : H2_FLOW_CONTROL_ERROR);
                return EMBED_TRUE; // the stream dies, the connection lives
            }
            if (s)
            {
                s->send_window += (embed_i32)inc;
            }
        }
        return EMBED_TRUE;
    }
    case H2_HEADERS:
        return handle_headers(work, &h, payload);
    case H2_CONTINUATION:
        return handle_continuation(work, &h, payload);
    case H2_DATA:
        return handle_data(work, &h, payload);
    case H2_RST_STREAM: {
        // sec 6.4: RST_STREAM names a stream, and is exactly four octets. RFC 9113 sec 5.1 adds that a stream id past
        // the highest opened one is idle, and only HEADERS and PRIORITY belong there. Each is a connection error.
        if (is_idle(work, h.stream_id)) // stream 0 is even
        {
            return conn_error(work, H2_PROTOCOL_ERROR);
        }
        if (h.length != 4)
        {
            return conn_error(work, H2_FRAME_SIZE_ERROR);
        }
        H2Stream *s = find_stream(work, h.stream_id);
        if (s)
        {
            s->id = 0; // free the entry
        }
        stream_reset_tell(work, h.stream_id);
        return EMBED_TRUE;
    }
    case H2_PRIORITY:
        if (h.stream_id == 0)
        {
            return conn_error(work, H2_PROTOCOL_ERROR);
        }
        if (h.length != 5)
        {
            // A wrong length is a stream error. Thus the connection survives it. RFC 9113 sec 6.4: "RST_STREAM frames
            // MUST NOT be sent for a stream in the "idle" state." There, it is a connection error (sec 5.4.1).
            if (is_idle(work, h.stream_id))
            {
                return conn_error(work, H2_FRAME_SIZE_ERROR);
            }
            send_rst(work, h.stream_id, H2_FRAME_SIZE_ERROR);
            return EMBED_TRUE;
        }
        return EMBED_TRUE; // priority info accepted and ignored
    case H2_GOAWAY:
        if (h.stream_id != 0)
        {
            return conn_error(work, H2_PROTOCOL_ERROR);
        }
        if (h.length < 8)
        {
            return conn_error(work, H2_FRAME_SIZE_ERROR); // the two fields of 32 bits
        }
        // The client takes no new stream of this end, and this end opens none. The streams of the client go on to their
        // ends (sec 6.8). Thus the engine reads the frames behind it as before.
        return EMBED_TRUE;
    case H2_PUSH_PROMISE:
        return conn_error(work, H2_PROTOCOL_ERROR); // a client cannot push (sec 8.4)
    default:
        return EMBED_TRUE; // ignore unknown frame types (sec 4.1)
    }
}

// RFC 9113 sec 6.2: "A receiver MUST treat the receipt of any other type of frame or a frame on a different stream as a
// connection error (Section 5.4.1) of type PROTOCOL_ERROR." This is between a HEADERS frame and its END_HEADERS.
//
// RFC 9113 sec 5.5: "However, extension frames that appear in the middle of a field block (Section 4.3) are not
// permitted; these MUST be treated as a connection error (Section 5.4.1) of type PROTOCOL_ERROR."
static embed_bool process_frame(embed_u8 *work)
{
    H2FrameHeader h;
    H2FrameV.parse_args.buf = H2_CONN_FHDR(work);
    H2FrameV.parse_args.len = H2_FRAME_HEADER_LEN;
    H2Frame.parse_header(work);
    h = H2FrameV.header;
    const embed_u8 *payload = H2_CONN_FBUF(work);

    if (H2_CONN_CTX(work)->in_header_block && h.type != H2_CONTINUATION)
    {
        return conn_error(work, H2_PROTOCOL_ERROR);
    }
    // RFC 9113 sec 3.4: the preface of the client is a sequence of octets with a SETTINGS frame behind it, and that
    // frame can be empty. An acknowledgement is not that frame.
    if (H2_CONN_CTX(work)->phase == H2_PHASE_SETTINGS)
    {
        if (h.type != H2_SETTINGS || (h.flags & H2_FLAG_ACK) != 0)
        {
            return conn_error(work, H2_PROTOCOL_ERROR);
        }
        H2_CONN_CTX(work)->phase = H2_PHASE_FRAMES;
    }

    // The one borrow for whatever this frame provokes us to send. It belongs here, at the frame's
    // owner. Thus no handler below stages a frame of its own.
    const embed_bool ok = dispatch_frame(work, h, payload);
    return ok;
}

void protocore_h2_conn_init(embed_u8 *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = H2_CONN_CTX(work), .val = 0, .bytes = EMBED_SIZEOF(H2ConnCtx));
    H2_CONN_CTX(work)->cb = *H2ConnV.init_args.cb;
    H2_CONN_CTX(work)->phase = H2_PHASE_PREFACE;
    H2FrameV.settings_args.s = &H2_CONN_CTX(work)->peer;
    H2Frame.settings_defaults(work);
    H2_CONN_CTX(work)->conn_send_window = 65535;
    HpackV.init_args.max_bytes = PROTOCORE_HPACK_TABLE_BYTES;
    Hpack.dyn_init(H2_CONN_CTX(work)->hdec);
    send_our_settings(work);
}

// RFC 9113 sec 3.4: "Clients and servers MUST treat an invalid connection preface as a connection error (Section 5.4.1)
// of type PROTOCOL_ERROR."
//
// RFC 9113 sec 4.2: "An endpoint MUST send an error code of FRAME_SIZE_ERROR if a frame exceeds the size defined in
// SETTINGS_MAX_FRAME_SIZE, exceeds any limit defined for the frame type, or is too small to contain mandatory frame
// data."
static embed_bool h2_recv_run(embed_u8 *work, const embed_u8 *data, embed_word len)
{
    embed_word off = 0;
    if (H2_CONN_CTX(work)->phase == H2_PHASE_PREFACE)
    {
        while (off < len && H2_CONN_CTX(work)->pre < H2_PREFACE_LEN)
        {
            if (data[off] != (embed_u8)H2_PREFACE[H2_CONN_CTX(work)->pre])
            {
                return conn_error(work, H2_PROTOCOL_ERROR);
            }
            H2_CONN_CTX(work)->pre++;
            off++;
        }
        if (H2_CONN_CTX(work)->pre < H2_PREFACE_LEN)
        {
            return EMBED_TRUE; // preface still incomplete
        }
        H2_CONN_CTX(work)->phase = H2_PHASE_SETTINGS;
    }
    if (H2_CONN_CTX(work)->phase == H2_PHASE_CLOSED)
    {
        return EMBED_TRUE; // closing; ignore further input
    }

    while (off < len)
    {
        if (H2_CONN_CTX(work)->fhave < H2_FRAME_HEADER_LEN)
        {
            embed_word take = H2_FRAME_HEADER_LEN - H2_CONN_CTX(work)->fhave;
            if (take > len - off)
            {
                take = len - off;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = H2_CONN_FHDR(work) + H2_CONN_CTX(work)->fhave, .src = data + off,
                       .bytes = take);
            H2_CONN_CTX(work)->fhave += take;
            off += take;
            if (H2_CONN_CTX(work)->fhave < H2_FRAME_HEADER_LEN)
            {
                return EMBED_TRUE;
            }
        }
        embed_u32 plen =
            ((embed_u32)H2_CONN_FHDR(work)[0] << 16) | ((embed_u32)H2_CONN_FHDR(work)[1] << 8) | H2_CONN_FHDR(work)[2];
        if (plen > PROTOCORE_H2_MAX_FRAME)
        {
            return conn_error(work, H2_FRAME_SIZE_ERROR);
        }
        embed_word total = H2_FRAME_HEADER_LEN + plen;
        embed_word take = total - H2_CONN_CTX(work)->fhave;
        if (take > len - off)
        {
            take = len - off;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = H2_CONN_FBUF(work) + (H2_CONN_CTX(work)->fhave - H2_FRAME_HEADER_LEN),
                   .src = data + off, .bytes = take);
        H2_CONN_CTX(work)->fhave += take;
        off += take;
        if (H2_CONN_CTX(work)->fhave < total)
        {
            return EMBED_TRUE; // frame incomplete
        }
        if (!process_frame(work))
        {
            return EMBED_FALSE;
        }
        H2_CONN_CTX(work)->fhave = 0;
    }
    return EMBED_TRUE;
}

// The region that takes each frame of an answer. The decode of a header block uses it only during its own call.
#define H2_ANSWER_PART (PROTOCORE_H2_HDR_BLOCK - H2_FRAME_HEADER_LEN)
EMBED_STATIC_ASSERT(PROTOCORE_H2_HDR_BLOCK > H2_FRAME_HEADER_LEN && PROTOCORE_H2_HDR_BLOCK <= PROTOCORE_H2_MAX_FRAME,
                    "PROTOCORE_H2_HDR_BLOCK holds a frame of an answer, and each peer takes a frame of 16384 octets");

// Put the header of a frame in front of the payload in the region, and send both in one write. Thus TLS puts them in
// one record.
static void answer_frame_send(embed_u8 *work, embed_u8 type, embed_u8 flags, embed_u32 stream_id,
                              embed_word payload_len)
{
    // Explicit cast gives the text region its octets
    embed_u8 *const frame = (embed_u8 *)H2_CONN_HSCRATCH(work);
    H2FrameV.write_args.buf = frame;
    H2FrameV.write_args.cap = H2_FRAME_HEADER_LEN;
    H2FrameV.write_args.length = (embed_u32)payload_len; // explicit cast: H2_ANSWER_PART bounds the length
    H2FrameV.write_args.type = type;
    H2FrameV.write_args.flags = flags;
    H2FrameV.write_args.stream_id = stream_id;
    H2Frame.write_header(work);
    wr(work, frame, H2_FRAME_HEADER_LEN + payload_len);
}

// The answer is complete, and the entry is free. The client can still send the rest of its request.
static void answer_ends(embed_u8 *work, H2Stream *stream)
{
    stream_left(work, stream->id);
    stream->id = 0u;
}

// Send the fields of an HTTP/1.1 head as the header section of the answer (RFC 9113 sec 8.3.2). @p end also ends the
// stream. FALSE sends nothing: the stream has no entry, the head is malformed, or its fields do not fit one frame.
static embed_bool h2_respond_head_run(embed_u8 *work, embed_u32 stream_id, const char *head, embed_word head_len,
                                      embed_bool end)
{
    H2Stream *const stream = find_stream(work, stream_id);
    if (!stream)
    {
        return EMBED_FALSE;
    }
    embed_u8 *const block = (embed_u8 *)H2_CONN_HSCRATCH(work) + H2_FRAME_HEADER_LEN;
    embed_word used = 0u;
    HttpHeadCursor cursor = {.text = head, .len = head_len};
    HttpHeadStep step = protocore_http_head_next(&cursor);
    while (step == HTTP_HEAD_FIELD)
    {
        HpackV.encode_args.out = block + used;
        HpackV.encode_args.cap = H2_ANSWER_PART - used;
        HpackV.encode_args.name = cursor.name;
        HpackV.encode_args.name_len = cursor.name_len;
        HpackV.encode_args.value = cursor.value;
        HpackV.encode_args.value_len = cursor.value_len;
        Hpack.encode_header(work);
        if (HpackV.n == 0u)
        {
            return EMBED_FALSE;
        }
        used += HpackV.n;
        step = protocore_http_head_next(&cursor);
    }
    if (step != HTTP_HEAD_END)
    {
        return EMBED_FALSE;
    }
    // Explicit cast joins two flags of one octet
    const embed_u8 flags = (embed_u8)(H2_FLAG_END_HEADERS | (end ? H2_FLAG_END_STREAM : 0));
    answer_frame_send(work, H2_HEADERS, flags, stream_id, used);
    if (end)
    {
        answer_ends(work, stream);
    }
    return EMBED_TRUE;
}

// The octets of DATA that the peer takes now: the smaller one of the two windows (RFC 9113 sec 5.2.1). A SETTINGS
// frame can make the window of a stream negative (sec 6.9.2).
static embed_word answer_room(const embed_u8 *work, const H2Stream *stream)
{
    const embed_i32 connection = H2_CONN_CTX(work)->conn_send_window;
    const embed_i32 least = stream->send_window < connection ? stream->send_window : connection;
    return least > 0 ? (embed_word)least : 0u; // explicit cast: the count is positive
}

static embed_bool h2_respond_room_run(embed_u8 *work, embed_u32 stream_id, embed_word *octets)
{
    const H2Stream *const stream = find_stream(work, stream_id);
    *octets = stream ? answer_room(work, stream) : 0u;
    return (embed_bool)(stream != EMBED_NULL);
}

// Send the octets in DATA frames. @p end puts END_STREAM on the last one. RFC 9113 sec 6.9.1: a sender must not send
// more than the windows have. Thus a call with more octets sends nothing, and gives FALSE.
static embed_bool h2_respond_data_run(embed_u8 *work, embed_u32 stream_id, const embed_u8 *data, embed_word len,
                                      embed_bool end)
{
    H2Stream *const stream = find_stream(work, stream_id);
    if (!stream || len > answer_room(work, stream))
    {
        return EMBED_FALSE;
    }
    embed_u8 *const payload = (embed_u8 *)H2_CONN_HSCRATCH(work) + H2_FRAME_HEADER_LEN;
    embed_word done = 0u;
    embed_bool more = (embed_bool)(len > 0u || end);
    while (more)
    {
        const embed_word left = len - done;
        const embed_word part = left < H2_ANSWER_PART ? left : H2_ANSWER_PART;
        if (part > 0u)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = payload, .src = data + done, .bytes = part);
        }
        done += part;
        more = (embed_bool)(done < len);
        answer_frame_send(work, H2_DATA, (!more && end) ? H2_FLAG_END_STREAM : 0u, stream_id, part);
        // Explicit casts: the room bounds each part, and the room is below 2^31
        H2_CONN_CTX(work)->conn_send_window -= (embed_i32)part;
        stream->send_window -= (embed_i32)part;
    }
    if (end)
    {
        answer_ends(work, stream);
    }
    return EMBED_TRUE;
}

static void h2_goaway_run(embed_u8 *work, embed_u32 error)
{
    embed_u8 buf[H2_FRAME_HEADER_LEN + 8];
    H2FrameV.goaway_args.buf = buf;
    H2FrameV.goaway_args.cap = EMBED_SIZEOF(buf);
    H2FrameV.goaway_args.last_stream_id = H2_CONN_CTX(work)->last_peer_stream;
    H2FrameV.goaway_args.error = error;
    H2Frame.build_goaway(work);
    embed_word n = H2FrameV.n;
    wr(work, buf, n);
    H2_CONN_CTX(work)->phase = H2_PHASE_CLOSED;
}

// --- the entries ---

void protocore_h2_conn_recv(embed_u8 *work)
{
    H2ConnV.ok = h2_recv_run(work, H2ConnV.recv_args.data, H2ConnV.recv_args.len);
    H2ConnV.error = H2_CONN_CTX(work)->error;
}

void protocore_h2_conn_respond_head(embed_u8 *work)
{
    H2ConnV.ok = h2_respond_head_run(work, H2ConnV.respond_args.stream_id, H2ConnV.respond_args.head,
                                     H2ConnV.respond_args.head_len, H2ConnV.respond_args.end);
}

void protocore_h2_conn_respond_room(embed_u8 *work)
{
    H2ConnV.ok = h2_respond_room_run(work, H2ConnV.respond_args.stream_id, &H2ConnV.n);
}

void protocore_h2_conn_respond_data(embed_u8 *work)
{
    H2ConnV.ok = h2_respond_data_run(work, H2ConnV.respond_args.stream_id, H2ConnV.respond_args.data,
                                     H2ConnV.respond_args.data_len, H2ConnV.respond_args.end);
}

void protocore_h2_conn_respond_reset(embed_u8 *work)
{
    H2ConnV.ok = (embed_bool)(find_stream(work, H2ConnV.respond_args.stream_id) != EMBED_NULL);
    if (H2ConnV.ok)
    {
        send_rst(work, H2ConnV.respond_args.stream_id, H2ConnV.respond_args.error);
    }
}

void protocore_h2_conn_goaway(embed_u8 *work)
{
    h2_goaway_run(work, H2ConnV.goaway_args.error);
    H2ConnV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
H2ConnVars H2ConnV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2
