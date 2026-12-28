// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file websocket.c
 * @brief WebSocket frame parser and connection pool implementation.
 *
 * Handles RFC 6455 framing. This module handles control frames (ping/pong/close) automatically.
 * It gives data frames (text/binary) to the application layer through WS_FRAME_READY.
 *
 * **Automatic control frame handling**
 * - Ping  -> sends Pong with the same payload immediately.
 * - Close -> sends an echoed Close frame, and marks the connection WS_CLOSED.
 * - Pong  -> silently discarded (keepalive response, no action needed).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WEBSOCKET

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/websocket/websocket.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the connection of an outbound frame.
#include "server/core/worker/worker.h"                       // The persistent end that holds the state of this module.
#include "shared/utf8/utf8.h"
#include "spatium/spatium.h" // spat.ok: whether the pool had the bytes

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_WS_DEFLATE
#include "network_drivers/presentation/codec/deflate/deflate/deflate.h"
#include "network_drivers/presentation/codec/inflate/inflate.h"
#endif

WsConn ws_pool[MAX_WS_CONNS];

// The handlers of one route. They belong here, and not in the route table. A route decides where a request goes. The
// code that runs when a socket is open belongs to this module. A route carries the id that names the set. Thus no layer
// above must hold a pointer into this module.
typedef struct
{
    WsConnectHandler on_connect;
    WsMessageHandler on_message;
    WsCloseHandler on_close;
} WsRoute;

// The handler sets of each route, and the outbound fragmentation size (RFC 6455 sec 5.4) in payload bytes, 0 = one
// frame per message. Only what is not derivable: the regions live at fixed offsets in the borrow of the
// caller. Thus the macro below computes them from the pointer, and not from the context that stores them.
typedef struct
{
    WsRoute route[MAX_ROUTES]; ///< one handler set per route
    embed_u8 route_count;      ///< how many routes recorded one
    embed_u16 frag_size;       ///< outbound fragmentation size; 0 = one frame per message
} WsCtx;

// The caller's borrow, split: the context at its offset. One pointer arrives and every region is
// that pointer plus a compile-time offset. Thus the assert below proves the span covers them before
// anything runs.
#define WS_OFF_CTX 0u
EMBED_STATIC_ASSERT(WS_OFF_CTX + EMBED_SIZEOF(WsCtx) <= PROTOCORE_WS_BORROW,
                    "PROTOCORE_WS_BORROW is short of the module context - raise it in protocore_config.h,"
                    " which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(WS_OFF_CTX % EMBED_ALIGNOF(WsCtx) == 0,
                    "WS_OFF_CTX is not a multiple of alignof(WsCtx) - WS_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define WS_CTX(w)                                                                                                      \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const WsCtx *)(const void *)((w) + WS_OFF_CTX),                                             \
        default: (WsCtx *)(void *)((w) + WS_OFF_CTX))

void protocore_ws_init(embed_u8 *work)
{
    (void)work;
    for (int i = 0; i < MAX_WS_CONNS; i++)
    {
        ws_pool[i] = (WsConn){0};
        ws_pool[i].ws_id = (embed_u8)i;
    }
}

void protocore_ws_active(embed_u8 *work)
{
    (void)work;
    WsV.ok = WsV.ws_id < MAX_WS_CONNS && ws_pool[WsV.ws_id].active;
}

void protocore_ws_payload_of(embed_u8 *work)
{
    (void)work;
    WsV.text =
        (WsV.ws_id < MAX_WS_CONNS && ws_pool[WsV.ws_id].active) ? (const char *)ws_pool[WsV.ws_id].buf : EMBED_NULL;
}

void protocore_ws_alloc(embed_u8 *work)
{
    (void)work;
    WsV.found = EMBED_NULL;
    for (int i = 0; i < MAX_WS_CONNS; i++)
    {
        if (!ws_pool[i].active)
        {
            ws_pool[i] = (WsConn){0};
            ws_pool[i].ws_id = (embed_u8)i;
            ws_pool[i].slot_id = WsV.slot;
            ws_pool[i].route_id = WsV.id;
#if PROTOCORE_ENABLE_WS_DEFLATE
            ws_pool[i].pmd = WsV.pmd; // what the handshake negotiated, which nothing else can know
#endif
            ws_pool[i].active = EMBED_TRUE;
            ws_pool[i].parse_state = WS_HEADER1;
            WsV.found = &ws_pool[i];
            return;
        }
    }
}

void protocore_ws_find(embed_u8 *work)
{
    (void)work;
    WsV.found = EMBED_NULL;
    for (int i = 0; i < MAX_WS_CONNS; i++)
    {
        if (ws_pool[i].active && ws_pool[i].slot_id == WsV.slot)
        {
            WsV.found = &ws_pool[i];
            return;
        }
    }
}

void protocore_ws_free(embed_u8 *work)
{
    (void)work;
    for (int i = 0; i < MAX_WS_CONNS; i++)
    {
        if (ws_pool[i].active && ws_pool[i].slot_id == WsV.slot)
        {
            ws_pool[i] = (WsConn){0};
            ws_pool[i].ws_id = (embed_u8)i;
            return;
        }
    }
}

// Run the connect of the route for the channel that Ws.alloc took. The caller sends the answer of the handshake between
// the two. Thus a full table refuses the handshake, and the first frame of a connect handler comes behind the answer.
void protocore_ws_channel_open(embed_u8 *work)
{
    Ws.find(work);
    WsV.ok = WsV.found != EMBED_NULL;
    if (!WsV.ok)
    {
        return; // no channel on this connection
    }
    WsV.id = WsV.found->route_id;
    Ws.route_connect(work);
    if (WsV.connect_handler != EMBED_NULL)
    {
        WsV.connect_handler(WsV.found->ws_id);
    }
}

// Run the close of the route, then release the channel. RFC 9293 sec 3.6 MUST-12: the application must know that the
// connection closed. Thus the close handler runs first. A number that the code frees first can go to the next
// connection while the handler still names it. RFC 4254 sec 5.3: after the close, the number is free for a new channel.
void protocore_ws_channel_close(embed_u8 *work)
{
    Ws.find(work);
    WsV.ok = WsV.found != EMBED_NULL;
    if (!WsV.ok)
    {
        return; // no channel on this connection: nothing to inform and nothing to release
    }
    const embed_u8 ws_id = WsV.found->ws_id;
    WsV.id = WsV.found->route_id;
    Ws.route_close(work);
    if (WsV.close_handler != EMBED_NULL)
    {
        WsV.close_handler(ws_id);
    }
    Ws.free(work);
}

// Reset only the parser fields of each frame, and keep the state of a fragmented message in progress (`msg_len`,
// `msg_opcode`, `fragmenting`, `buf`). The parser uses it to continue with the next frame after it handles an
// interleaved control frame.
static void ws_reset_perframe(WsConn *ws)
{
    ws->parse_state = WS_HEADER1;
    ws->opcode = WS_OP_TEXT;
    ws->fin = EMBED_FALSE;
    ws->masked = EMBED_FALSE;
    ws->payload_len = 0;
    ws->payload_idx = 0;
    ws->len64_count = 0;
    ws->mask_key[0] = ws->mask_key[1] = ws->mask_key[2] = ws->mask_key[3] = 0;
}

void ws_reset_frame(WsConn *ws)
{
    ws_reset_perframe(ws);
    // Also clear reassembly state - a full reset between messages.
    ws->fragmenting = EMBED_FALSE;
    ws->msg_opcode = WS_OP_TEXT;
    ws->msg_len = 0;
    ws->buf[0] = '\0';
    ws->ctl_buf[0] = '\0';
}

// ---------------------------------------------------------------------------
// Frame send helpers
// ---------------------------------------------------------------------------

void protocore_ws_route_add(embed_u8 *work)
{
    if (WS_CTX(work)->route_count >= MAX_ROUTES)
    {
        WsV.u8 = PROTOCORE_WS_NONE;
        return;
    }
    WsRoute *w = &WS_CTX(work)->route[WS_CTX(work)->route_count];
    w->on_connect = WsV.route.on_connect;
    w->on_message = WsV.route.on_message;
    w->on_close = WsV.route.on_close;
    WsV.u8 = WS_CTX(work)->route_count++;
}

// Empty the handler table. A route holds the id that an add returned. Thus this call belongs with the code that empties
// the routes. If not, every new registration appends a set that nothing can get to. The bounded table then fills, and
// starts to refuse.
void protocore_ws_route_reset(embed_u8 *work)
{
    WS_CTX(work)->route_count = 0;
}

void protocore_ws_route_connect(embed_u8 *work)
{
    WsV.connect_handler = (WsV.id >= WS_CTX(work)->route_count) ? EMBED_NULL : WS_CTX(work)->route[WsV.id].on_connect;
}

void protocore_ws_route_message(embed_u8 *work)
{
    WsV.message_handler = (WsV.id >= WS_CTX(work)->route_count) ? EMBED_NULL : WS_CTX(work)->route[WsV.id].on_message;
}

void protocore_ws_route_close(embed_u8 *work)
{
    WsV.close_handler = (WsV.id >= WS_CTX(work)->route_count) ? EMBED_NULL : WS_CTX(work)->route[WsV.id].on_close;
}

void protocore_ws_set_frag_size(embed_u8 *work)
{
    WS_CTX(work)->frag_size = WsV.frag_size;
}

// Emit one WebSocket frame. b0 is the finished first header byte (FIN | RSV1 | opcode). Server frames
// are never masked (RFC 6455 sec 5.1). Returns false if a transport send fails.
//
// RFC 6455 sec 5.1: "A server MUST NOT mask any frames that it sends to the client."
//
// RFC 6455 sec 6.1: "An endpoint MUST encapsulate the /data/ in a WebSocket frame as defined in Section 5.2."
static embed_bool ws_emit_one(embed_u8 slot, embed_u8 b0, const embed_u8 *payload, embed_u16 len)
{
    embed_u8 header[4];
    embed_u8 hlen;
    header[0] = b0;
    if (len <= 125)
    {
        header[1] = (embed_u8)len;
        hlen = 2;
    }
    else
    {
        header[1] = 126;
        header[2] = (embed_u8)(len >> 8);
        header[3] = (embed_u8)len;
        hlen = 4;
    }
    ConnPoolV.slot = slot;
    ConnPoolV.io.data = header;
    ConnPoolV.io.len = hlen;
    ConnPool.send(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return EMBED_FALSE;
    }
    if (len > 0 && payload)
    {
        ConnPoolV.io.data = payload;
        ConnPoolV.io.len = len;
        ConnPool.send(protocore_conn_pool_span());
        if (!ConnPoolV.ok)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// RFC 6455 sec 6.1: "The FIN bit (frame-fin) of the last frame containing the data MUST be set to 1 as defined in
// Section 5.2."
//
// RFC 6455 sec 6.1: "The opcode (frame-opcode) of the first frame containing the data MUST be set to the appropriate
// value from Section 5.2 for data that is to be interpreted by the recipient as text or binary data."
//
// RFC 6455 sec 5.4: "the type for all fragments in a message MUST be either text, binary, or one of the reserved
// opcodes."
void protocore_ws_send_frame(embed_u8 *work)
{
    WsConn *ws = WsV.conn;
    WsOpcode opcode = WsV.frame.opcode;
    const embed_u8 *payload = WsV.frame.payload;
    embed_u16 len = WsV.frame.len;
    const embed_u8 slot = ws->slot_id;

    WsV.ok = EMBED_FALSE;
    ConnPoolV.slot = slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return;
    }

    embed_u8 rsv1 = 0; // permessage-deflate per-message "compressed" flag (RFC 7692)

#if PROTOCORE_ENABLE_WS_DEFLATE
    // Compress data frames when the handshake negotiated permessage-deflate. Control frames (close/ping/pong) never get
    // compression (RFC 7692 sec 5.1). Scratch + output come from the per-dispatch arena, and go back when this scope
    // exits. The send copies (TCP_WRITE_FLAG_COPY), and thus the buffer can go immediately. PROTOCORE_WS_DEFLATE_MAX
    // bounds what the compressor accepts. Thus the borrow below has a compile-time worst case, and cannot fail.
    //
    // A longer message goes out uncompressed, and the RSV1 flag of each message makes that legal.
    EMBED_STATIC_ASSERT(DEFLATE_SCRATCH_SIZE + PROTOCORE_WS_DEFLATE_MAX + (PROTOCORE_WS_DEFLATE_MAX / 8u) + 16u +
                                (2u * PROTOCORE_CELL_COST) <=
                            PROTOCORE_PLAIN_WORK_WS_SEND,
                        "PROTOCORE_PLAIN_WORK_WS_SEND must cover the compressor of one message");
    // `payload` below points at the compressed buffer, and the emit calls at the end of this function
    // read it. Thus the borrow spans the whole function, and each exit releases it. The function
    // releases the compressor scratch when the compressor returns.
    embed_u8 *cbuf = EMBED_NULL;
    if (ws->pmd && len > 0 && len <= PROTOCORE_WS_DEFLATE_MAX && (opcode == WS_OP_TEXT || opcode == WS_OP_BINARY))
    {
        embed_word cap = (embed_word)len + len / 8 + 16; // static-Huffman worst-case headroom
        void *const scr = protocore_plain_guard()->temporary_buf_alloc(DEFLATE_SCRATCH_SIZE, protocore_plain_owner());
        cbuf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(cap, protocore_plain_owner());
        if (scr && cbuf)
        {
            embed_word clen = 0;
            DeflateResult deflate_value = Deflate.raw(work, payload, len, cbuf, cap, &clen, scr, DEFLATE_SCRATCH_SIZE);
            DeflateResult rc = deflate_value;
            // Use it only if it made the message smaller. If not, send it uncompressed (the RSV1 flag of each message
            // makes that legal).
            //
            // The case rc != DEFLATE_OK is unreachable here. Deflate.raw returns non-OK only on ERR_SCRATCH or
            // ERR_OVERFLOW, and this call always passes the full DEFLATE_SCRATCH_SIZE. The cap = len + len/8 + 16
            // bounds the fixed-Huffman worst case exactly. All-9-bit literals are 1.125*len, and matches only make it
            // smaller. The +16 covers the fixed header/EOB/stored-trailer/4-byte-marker overhead. The test runs the
            // clen < len leg both ways; only the rc-error leg is the dead branch below.
            if (rc == DEFLATE_OK && clen < len)
            {
                payload = cbuf;
                len = (embed_u16)clen;
                rsv1 = 0x40;
            }
        }
        protocore_plain_guard()->buf_release(scr, protocore_plain_owner());
    }
#endif

    // Fragment only data frames (RFC 6455 §5.4). A control frame MUST NOT have fragments, and is small. The cases frag
    // == 0, a non-data frame, or a message that already fits give a single FIN frame (the default, unchanged).
    // Server-to-client frames never have a mask (§5.1).
    embed_bool data = (opcode == WS_OP_TEXT || opcode == WS_OP_BINARY);
    embed_u16 frag = WS_CTX(work)->frag_size;
    if (!data || frag == 0 || len <= frag)
    {
        embed_bool sent = ws_emit_one(slot, (embed_u8)(0x80 | rsv1 | (embed_u8)opcode), payload, len);
#if PROTOCORE_ENABLE_WS_DEFLATE
        protocore_plain_guard()->buf_release(cbuf, protocore_plain_owner());
#endif
        WsV.ok = sent;
        return;
    }

    // Split into <= frag-byte frames. The opcode (+ RSV1) goes in the first frame, the rest are CONTINUATION, and FIN
    // marks the last. The split does not change the compressed bytes (RFC 7692). The peer concatenates the fragment
    // payloads back into one stream before it inflates them.
    embed_u16 off = 0;
    embed_bool first = EMBED_TRUE;
    while (off < len)
    {
        embed_u16 chunk = (embed_u16)(len - off) < frag ? (embed_u16)(len - off) : frag;
        embed_bool last = (embed_u16)(off + chunk) >= len;
        embed_u8 b0 =
            (embed_u8)((last ? 0x80 : 0x00) | (first ? (rsv1 | (embed_u8)opcode) : (embed_u8)WS_OP_CONTINUATION));
        if (!ws_emit_one(slot, b0, payload + off, chunk))
        {
#if PROTOCORE_ENABLE_WS_DEFLATE
            protocore_plain_guard()->buf_release(cbuf, protocore_plain_owner());
#endif
            return;
        }
        off = (embed_u16)(off + chunk);
        first = EMBED_FALSE;
    }
#if PROTOCORE_ENABLE_WS_DEFLATE
    protocore_plain_guard()->buf_release(cbuf, protocore_plain_owner());
#endif
    WsV.ok = EMBED_TRUE;
}

void protocore_ws_close(embed_u8 *work)
{
    (void)work;
    WsConn *ws = WsV.conn;
    // Send Close frame with 2-byte status code payload
    embed_u8 payload[2] = {(embed_u8)((embed_u16)WsV.frame.code >> 8), (embed_u8)WsV.frame.code};
    WsV.frame.opcode = WS_OP_CLOSE;
    WsV.frame.payload = payload;
    WsV.frame.len = 2;
    protocore_ws_send_frame(work);

    ConnPoolV.slot = ws->slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (ConnPoolV.ok)
    {
        ConnPool.flush(protocore_conn_pool_span());
    }

    ws->parse_state = WS_CLOSED;
}

// ---------------------------------------------------------------------------
// Frame parser
// ---------------------------------------------------------------------------

// RFC 6455 §5.5: opcodes 0x8 (close), 0x9 (ping), 0xA (pong) are control frames.
static inline embed_bool ws_is_control(WsOpcode op)
{
    return ((embed_u8)op & 0x08) != 0;
}

// The code that answers a Close frame with this body: the code of the client, or the error of the body. A frame with no
// body gets 1000. RFC 6455 sec 7.4.1 reserves 1004, 1005, 1006 and 1015, and sec 7.4.2 gives 3000 to 4999 to
// applications.
//
// RFC 6455 sec 5.5.1: "If there is a body, the first two bytes of the body MUST be a 2-byte unsigned integer (in
// network byte order) representing a status code with value /code/ defined in Section 7.4."
//
// RFC 6455 sec 7.4.1: "1005 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
//
// RFC 6455 sec 7.4.1: "1006 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
//
// RFC 6455 sec 7.4.1: "1015 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
static WsCloseCode close_answer(const embed_u8 *work, const embed_u8 *body, embed_word length)
{
    if (length == 0u)
    {
        return WS_CLOSE_NORMAL;
    }
    // One byte is no code. The buffer has a NUL behind the body. Thus the second byte is always there to read.
    const embed_u16 code = (embed_u16)((embed_u16)(body[0] << 8) | body[1]);
    const embed_bool known = (embed_bool)((code >= 1000u && code <= 1003u) || (code >= 1007u && code <= 1014u) ||
                                          (code >= 3000u && code <= 4999u));
    if (length == 1u || !known)
    {
        return WS_CLOSE_PROTOCOL;
    }
    Utf8V.args.s = body + 2;
    Utf8V.args.n = length - 2u;
    Utf8.valid(work);
    return Utf8V.ok ? (WsCloseCode)code : WS_CLOSE_INVALID_PAYLOAD;
}

// Called when the full payload of a frame arrived (payload_idx == payload_len). For zero-length
// frames, that is true immediately after the parser consumes the mask key. The parser handles
// control frames in place. It assembles data frames, and delivers them as WS_FRAME_READY only when
// the FIN frame arrives.
//
// RFC 6455 sec 5.4: "An endpoint MUST be capable of handling control frames in the middle of a fragmented message."
//
// RFC 6455 sec 5.4: "Clients and servers MUST support receiving both fragmented and unfragmented messages."
//
// RFC 6455 sec 8.1: "When an endpoint is to interpret a byte stream as UTF-8 but finds that the byte stream is not, in
// fact, a valid UTF-8 stream, that endpoint MUST _Fail the WebSocket Connection_."
static void ws_finish_frame(embed_u8 *work, WsConn *ws)
{
    // ---- Control frames (ping/pong/close): use the separate ctl_buf ----
    if (ws_is_control(ws->opcode))
    {
        embed_word n =
            ws->payload_idx < EMBED_SIZEOF(ws->ctl_buf) - 1 ? ws->payload_idx : EMBED_SIZEOF(ws->ctl_buf) - 1;
        ws->ctl_buf[n] = '\0';

        if (ws->opcode == WS_OP_PING)
        {
            WsV.conn = ws;
            WsV.frame.opcode = WS_OP_PONG;
            WsV.frame.payload = ws->ctl_buf;
            WsV.frame.len = (embed_u16)ws->payload_idx;
            protocore_ws_send_frame(work);
            ConnPoolV.slot = ws->slot_id;
            ConnPool.active(protocore_conn_pool_span());
            if (ConnPoolV.ok)
            {
                ConnPool.flush(protocore_conn_pool_span());
            }
        }
        else if (ws->opcode == WS_OP_CLOSE)
        {
            WsV.conn = ws;
            WsV.frame.code = close_answer(work, ws->ctl_buf, ws->payload_idx);
            protocore_ws_close(work);
            return;
        }
        // PONG: silently ignored.

        // Continue with the next frame, and keep each partial data message.
        ws_reset_perframe(ws);
        return;
    }

    // ---- Data frames (text/binary/continuation): reassemble into buf ----
    ws->msg_len += ws->payload_idx;

    if (ws->fin)
    {
#if PROTOCORE_ENABLE_WS_DEFLATE
        // The permessage-deflate path: decompress the assembled message before delivery. The compressed bytes are in
        // ws->buf. Append the RFC 7692 00 00 ff ff marker, INFLATE into an arena buffer, and copy the result back. All
        // scratch comes from the arena of each dispatch, and goes back when this scope exits.
        if (ws->msg_compressed)
        {
            // The parser closes 1009 before msg_len passes WS_FRAME_SIZE. Thus all three borrows have a bound, and
            // cannot fail.
            EMBED_STATIC_ASSERT((2u * WS_FRAME_SIZE) + 4u + INFLATE_SCRATCH_SIZE + (3u * PROTOCORE_CELL_COST) <=
                                    PROTOCORE_PLAIN_WORK_WS_RECV,
                                "PROTOCORE_PLAIN_WORK_WS_RECV must cover the decompressor of one message");
            embed_word comp_len = ws->msg_len;
            embed_u8 *in =
                (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(comp_len + 4, protocore_plain_owner());
            embed_u8 *out =
                (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(WS_FRAME_SIZE, protocore_plain_owner());
            embed_u8 *tbl =
                (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(INFLATE_SCRATCH_SIZE, protocore_plain_owner());
            if (!in || !out || !tbl)
            {
                protocore_plain_guard()->buf_release(tbl, protocore_plain_owner());
                protocore_plain_guard()->buf_release(out, protocore_plain_owner());
                protocore_plain_guard()->buf_release(in, protocore_plain_owner());
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_PROTOCOL;
                protocore_ws_close(work); // arena exhausted: fail closed
                ws->parse_state = WS_ERROR;
                return;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = in, .src = ws->buf, .bytes = comp_len);
            in[comp_len] = 0x00;
            in[comp_len + 1] = 0x00;
            in[comp_len + 2] = 0xff;
            in[comp_len + 3] = 0xff;
            embed_word dlen = 0;
            InflateV.raw_args.src = in;
            InflateV.raw_args.src_len = comp_len + 4;
            InflateV.raw_args.dst = out;
            InflateV.raw_args.dst_cap = WS_FRAME_SIZE;
            InflateV.raw_args.out_len = &dlen;
            InflateV.raw_args.scratch = tbl;
            InflateV.raw_args.scratch_len = INFLATE_SCRATCH_SIZE;
            Inflate.raw(work);
            InflateResult rc = InflateV.value;
            if (rc == INFLATE_ERR_OVERFLOW)
            {
                protocore_plain_guard()->buf_release(tbl, protocore_plain_owner());
                protocore_plain_guard()->buf_release(out, protocore_plain_owner());
                protocore_plain_guard()->buf_release(in, protocore_plain_owner());
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_TOO_BIG;
                protocore_ws_close(work);
                ws->parse_state = WS_ERROR;
                return;
            }
            if (rc != INFLATE_OK)
            {
                protocore_plain_guard()->buf_release(tbl, protocore_plain_owner());
                protocore_plain_guard()->buf_release(out, protocore_plain_owner());
                protocore_plain_guard()->buf_release(in, protocore_plain_owner());
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_PROTOCOL;
                protocore_ws_close(work);
                ws->parse_state = WS_ERROR;
                return;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ws->buf, .src = out, .bytes = dlen);
            ws->msg_len = dlen;
            ws->msg_compressed = EMBED_FALSE;
            protocore_plain_guard()->buf_release(tbl, protocore_plain_owner());
            protocore_plain_guard()->buf_release(out, protocore_plain_owner());
            protocore_plain_guard()->buf_release(in, protocore_plain_owner());
        }
#endif
        // Whole message received - surface it to the application.
        embed_word n = ws->msg_len < WS_FRAME_SIZE ? ws->msg_len : WS_FRAME_SIZE;
        // RFC 6455 8.1: a TEXT message MUST be valid UTF-8 (checked on the fully
        // reassembled + decompressed message); otherwise fail the connection with 1007.
        Utf8V.args.s = ws->buf;
        Utf8V.args.n = n;
        Utf8.valid(work);
        if (ws->msg_opcode == WS_OP_TEXT && !Utf8V.ok)
        {
            WsV.conn = ws;
            WsV.frame.code = WS_CLOSE_INVALID_PAYLOAD;
            protocore_ws_close(work);
            ws->parse_state = WS_ERROR;
            return;
        }
        ws->buf[n] = '\0';
        ws->opcode = ws->msg_opcode;   // report the original TEXT/BINARY opcode
        ws->payload_len = ws->msg_len; // app reads payload_len / payload_idx
        ws->payload_idx = ws->msg_len;
        ws->fragmenting = EMBED_FALSE;
        ws->parse_state = WS_FRAME_READY;
    }
    else
    {
        // More fragments to come; keep buf and msg_len, read the next frame.
        ws->fragmenting = EMBED_TRUE;
        ws_reset_perframe(ws);
    }
}

// Called by parse above its definition.
void protocore_ws_feed_byte(embed_u8 *work);

// True while the parser takes octets. It stops at a whole message, and at the end of the connection.
//
// RFC 6455 sec 7.1.7: "An endpoint MUST NOT continue to attempt to process data (including a responding Close frame)
// from the remote endpoint after being instructed to _Fail the WebSocket Connection_."
static embed_bool ws_takes_octets(const WsConn *ws)
{
    return (embed_bool)(ws->parse_state != WS_FRAME_READY && ws->parse_state != WS_CLOSED &&
                        ws->parse_state != WS_ERROR);
}

// Takes the octets of the connection one at a time, because each of them is a step of the frame state machine. An octet
// behind a whole message stays in the ring for the next call.
void protocore_ws_parse(embed_u8 *work)
{
    WsConn *ws = WsV.conn;
    ConnPoolV.slot = ws->slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return;
    }

    embed_bool more = EMBED_TRUE;
    while (more && ws_takes_octets(ws))
    {
        ConnPoolV.slot = ws->slot_id; // an answer to a control frame uses the same operands
        ConnPool.read_byte(protocore_conn_pool_span());
        more = ConnPoolV.ok;
        if (more)
        {
            WsV.conn = ws;
            WsV.byte = ConnPoolV.u8;
            protocore_ws_feed_byte(work);
        }
    }
}

// RFC 6455 sec 5.1: "The server MUST close the connection upon receiving a frame that is not masked."
//
// RFC 6455 sec 5.2: "If a nonzero value is received and none of the negotiated extensions defines the meaning of such a
// nonzero value, the receiving endpoint MUST _Fail the WebSocket Connection_."
//
// RFC 6455 sec 5.2: "If an unknown opcode is received, the receiving endpoint MUST _Fail the WebSocket Connection_."
//
// RFC 6455 sec 5.4: "The fragments of one message MUST NOT be interleaved between the fragments of another message
// unless an extension has been negotiated that can interpret the interleaving."
//
// RFC 6455 sec 5.5: "All control frames MUST have a payload length of 125 bytes or less and MUST NOT be fragmented."
//
// RFC 6455 sec 10.4: "Implementations that have implementation- and/or platform-specific limitations regarding the
// frame size or total message size after reassembly from multiple frames MUST protect themselves against exceeding
// those limits."
//
// RFC 6455 sec 6.2: "A server MUST remove masking for data frames received from a client as described in Section 5.3."
//
// RFC 6455 sec 5.2: "MUST be 0 unless an extension is negotiated that defines meanings for non-zero values."
//
// RFC 6455 sec 5.4: "Control frames themselves MUST NOT be fragmented."
//
// RFC 6455 sec 6.2: "Incoming data MUST be parsed as WebSocket frames as defined in Section 5.2."
//
// RFC 6455 sec 5.2: "the following 8 bytes interpreted as a 64-bit unsigned integer (the most significant bit MUST
// be 0) are the payload length."
void protocore_ws_feed_byte(embed_u8 *work)
{
    (void)work;
    WsConn *ws = WsV.conn;
    const embed_u8 byte = WsV.byte;
    {
        switch (ws->parse_state)
        {
        case WS_HEADER1: {
            ws->fin = (byte & 0x80) != 0;
            // The parser validates the RSV bits below, when it knows the opcode / message position. RSV1 is the
            // "compressed" flag of permessage-deflate for each message.
            embed_u8 rsv = byte & 0x70;
            ws->opcode = (WsOpcode)(byte & 0x0F);
            // RFC 6455 §5.2 defines only opcodes 0x0/0x1/0x2 (data) and 0x8/0x9/0xA (control). Each other opcode MUST
            // fail the connection.
            switch (ws->opcode)
            {
            case WS_OP_CONTINUATION:
            case WS_OP_TEXT:
            case WS_OP_BINARY:
            case WS_OP_CLOSE:
            case WS_OP_PING:
            case WS_OP_PONG:
                break;
            default:
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_PROTOCOL;
                protocore_ws_close(work);
                ws->parse_state = WS_ERROR;
                return;
            }
            // RFC 6455 §5.5: a control frame MUST NOT have fragments (FIN set).
            if (ws_is_control(ws->opcode) && !ws->fin)
            {
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_PROTOCOL;
                protocore_ws_close(work);
                ws->parse_state = WS_ERROR;
                return;
            }
            // RFC 6455 §5.4: the fragment order of data frames. A continuation with no message in progress is illegal.
            // A new text/binary frame while a message is still open is illegal too, since the previous message must
            // finish first.
            const embed_bool data_frame = !ws_is_control(ws->opcode);
            const embed_bool continuation = ws->opcode == WS_OP_CONTINUATION;
            if (data_frame && continuation != (ws->fragmenting != 0))
            {
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_PROTOCOL;
                protocore_ws_close(work);
                ws->parse_state = WS_ERROR;
                return;
            }
            if (data_frame && !continuation) // the start of a new data message
            {
                ws->msg_opcode = ws->opcode;
                ws->msg_len = 0;
#if PROTOCORE_ENABLE_WS_DEFLATE
                // RSV1 on the first frame of a data message marks it compressed (RFC 7692). The parser obeys it
                // only when the handshake negotiated permessage-deflate.
                ws->msg_compressed = ws->pmd && (rsv & 0x40);
#endif
            }
            // Validate reserved bits. RSV2/RSV3 are never legal; RSV1 is legal only
            // as the per-message compression flag set above (pmd + new data frame).
#if PROTOCORE_ENABLE_WS_DEFLATE
            {
                embed_bool new_data = !ws_is_control(ws->opcode) && ws->opcode != WS_OP_CONTINUATION;
                if ((rsv & 0x30) || ((rsv & 0x40) && !(ws->pmd && new_data)))
                {
                    WsV.conn = ws;
                    WsV.frame.code = WS_CLOSE_PROTOCOL;
                    protocore_ws_close(work);
                    ws->parse_state = WS_ERROR;
                    return;
                }
            }
#else
            if (rsv)
            {
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_PROTOCOL;
                protocore_ws_close(work);
                ws->parse_state = WS_ERROR;
                return;
            }
#endif
            ws->parse_state = WS_HEADER2;
            break;
        }

        case WS_HEADER2:
            ws->masked = (byte & 0x80) != 0;
            // RFC 6455 §5.1: every client-to-server frame MUST have a mask.
            if (!ws->masked)
            {
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_PROTOCOL;
                protocore_ws_close(work);
                ws->parse_state = WS_ERROR;
                return;
            }
            {
                embed_u8 len7 = byte & 0x7F;
                // RFC 6455 §5.5: control frames MUST have payload length <= 125.
                if (ws_is_control(ws->opcode) && len7 > 125)
                {
                    WsV.conn = ws;
                    WsV.frame.code = WS_CLOSE_PROTOCOL;
                    protocore_ws_close(work);
                    ws->parse_state = WS_ERROR;
                    return;
                }
                if (len7 <= 125)
                {
                    // Masking is mandatory. Thus always consume the 4 mask bytes
                    // next - even for zero-length frames (WS_MASK3 finishes them).
                    ws->payload_len = len7;
                    // Reassembled data message must fit in WS_FRAME_SIZE.
                    if (!ws_is_control(ws->opcode) && ws->msg_len + ws->payload_len > WS_FRAME_SIZE)
                    {
                        WsV.conn = ws;
                        WsV.frame.code = WS_CLOSE_TOO_BIG;
                        protocore_ws_close(work);
                        ws->parse_state = WS_ERROR;
                        return;
                    }
                    ws->parse_state = WS_MASK0;
                }
                else if (len7 == 126)
                {
                    ws->payload_len = 0;
                    ws->parse_state = WS_LEN16_HI;
                }
                else
                {
                    // 64-bit length -- always too large
                    ws->len64_count = 0;
                    ws->parse_state = WS_LEN64;
                }
            }
            break;

        case WS_LEN16_HI:
            ws->payload_len = (embed_u32)byte << 8;
            ws->parse_state = WS_LEN16_LO;
            break;

        case WS_LEN16_LO:
            ws->payload_len |= byte;
            // A 16-bit length occurs only on data frames, because the cap of control frames is 125. The assembled
            // message must fit WS_FRAME_SIZE.
            if (ws->msg_len + ws->payload_len > WS_FRAME_SIZE)
            {
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_TOO_BIG;
                protocore_ws_close(work);
                ws->parse_state = WS_ERROR;
                return;
            }
            // Masking is mandatory; consume the 4 mask bytes next.
            ws->parse_state = WS_MASK0;
            break;

        case WS_LEN64:
            // Consume all 8 bytes then reject
            if (++ws->len64_count == 8)
            {
                WsV.conn = ws;
                WsV.frame.code = WS_CLOSE_TOO_BIG;
                protocore_ws_close(work);
                ws->parse_state = WS_ERROR;
                return;
            }
            break;

        case WS_MASK0:
            ws->mask_key[0] = byte;
            ws->parse_state = WS_MASK1;
            break;
        case WS_MASK1:
            ws->mask_key[1] = byte;
            ws->parse_state = WS_MASK2;
            break;
        case WS_MASK2:
            ws->mask_key[2] = byte;
            ws->parse_state = WS_MASK3;
            break;
        case WS_MASK3:
            ws->mask_key[3] = byte;
            if (ws->payload_len > 0)
            {
                ws->parse_state = WS_PAYLOAD;
            }
            else
            {
                ws_finish_frame(work, ws); // zero-length frame is complete now
            }
            break;

        case WS_PAYLOAD: {
            // The mask applies to each frame. Thus the keystream index is the position in the frame.
            embed_u8 unmasked = byte ^ ws->mask_key[ws->payload_idx % 4];
            if (ws_is_control(ws->opcode))
            {
                // Control payload goes to its own buffer. Thus it never changes a partly assembled data message.
                if (ws->payload_idx < EMBED_SIZEOF(ws->ctl_buf) - 1)
                {
                    ws->ctl_buf[ws->payload_idx] = unmasked;
                }
            }
            else
            {
                // Data payload appends after any earlier fragments.
                embed_u32 pos = ws->msg_len + ws->payload_idx;
                if (pos < WS_FRAME_SIZE)
                {
                    ws->buf[pos] = unmasked;
                }
            }
            ws->payload_idx++;

            if (ws->payload_idx >= ws->payload_len)
            {
                ws_finish_frame(work, ws);
            }
            break;
        }

        default:
            break;
        }
    }
}

void protocore_ws_reset_frame(embed_u8 *work)
{
    (void)work;
    ws_reset_frame(WsV.conn);
}

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ws_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_WS_BORROW));
LocusCarcerum(ws_span_site, MMGR_MAXIMUM_SECURITY(ws_span_cells));

// Designated. Thus a member's position in the struct does not decide what it binds to. This function is not an entry.
// An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ws_span(void)
{
    static embed_u8 *s_span;
    if (s_span == EMBED_NULL)
    {
        s_span = (embed_u8 *)protocore_secure_persist_from(&ws_span_site.ws_span_cells, PROTOCORE_WS_BORROW);
    }
    return s_span;
}

/** @brief The operands and the outcome. */
WsVars WsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WEBSOCKET
