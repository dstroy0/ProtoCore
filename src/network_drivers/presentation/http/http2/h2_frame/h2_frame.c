// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h2_frame.c
 * @brief HTTP/2 binary framing - implementation. See h2_frame.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http2/h2_frame/h2_frame.h"

EMBED_BEGIN_DECLS

static void wr32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)(v >> 16);
    p[2] = (embed_u8)(v >> 8);
    p[3] = (embed_u8)v;
}
static embed_u32 rd32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | p[3];
}

static embed_bool h2_parse_header_run(const embed_u8 *buf, embed_word len, H2FrameHeader *out)
{
    if (len < H2_FRAME_HEADER_LEN)
    {
        return EMBED_FALSE;
    }
    out->length = ((embed_u32)buf[0] << 16) | ((embed_u32)buf[1] << 8) | buf[2];
    out->type = buf[3];
    out->flags = buf[4];
    out->stream_id = ((embed_u32)(buf[5] & 0x7f) << 24) | ((embed_u32)buf[6] << 16) | ((embed_u32)buf[7] << 8) |
                     buf[8]; // clear the reserved bit
    return EMBED_TRUE;
}

static embed_word h2_write_header_run(embed_u8 *out, embed_word cap, embed_u32 length, embed_u8 type, embed_u8 flags,
                                      embed_u32 stream_id)
{
    if (cap < H2_FRAME_HEADER_LEN || length > 0xFFFFFF)
    {
        return 0;
    }
    out[0] = (embed_u8)(length >> 16);
    out[1] = (embed_u8)(length >> 8);
    out[2] = (embed_u8)length;
    out[3] = type;
    out[4] = flags;
    out[5] = (embed_u8)((stream_id >> 24) & 0x7f); // reserved bit stays 0
    out[6] = (embed_u8)(stream_id >> 16);
    out[7] = (embed_u8)(stream_id >> 8);
    out[8] = (embed_u8)stream_id;
    return H2_FRAME_HEADER_LEN;
}

static void h2_settings_defaults_run(H2Settings *s)
{
    s->header_table_size = 4096;
    s->enable_push = 1;
    s->max_concurrent_streams = 0xFFFFFFFFu;
    s->initial_window_size = 65535;
    s->max_frame_size = 16384;
    s->max_header_list_size = 0xFFFFFFFFu;
}

// RFC 9113 sec 6.5: "A SETTINGS frame with a length other than a multiple of 6 octets MUST be treated as a connection
// error (Section 5.4.1) of type FRAME_SIZE_ERROR."
//
// RFC 9113 sec 6.5.2, SETTINGS_ENABLE_PUSH: "Any value other than 0 or 1 MUST be treated as a connection error
// (Section 5.4.1) of type PROTOCOL_ERROR."
//
// RFC 9113 sec 6.5.2, SETTINGS_INITIAL_WINDOW_SIZE: "Values above the maximum flow-control window size of 2^31-1 MUST
// be treated as a connection error (Section 5.4.1) of type FLOW_CONTROL_ERROR."
//
// RFC 9113 sec 6.5.2, SETTINGS_MAX_FRAME_SIZE: "Values outside this range MUST be treated as a connection error
// (Section 5.4.1) of type PROTOCOL_ERROR."
static embed_bool h2_parse_settings_run(const embed_u8 *payload, embed_word len, H2Settings *s, embed_u32 *error)
{
    *error = H2_FRAME_SIZE_ERROR;
    if (len % 6 != 0) // each entry is 2-byte id + 4-byte value
    {
        return EMBED_FALSE;
    }
    *error = H2_PROTOCOL_ERROR;
    for (embed_word i = 0; i < len; i += 6)
    {
        embed_u16 id = (embed_u16)(((embed_u16)payload[i] << 8) | payload[i + 1]);
        embed_u32 val = rd32(payload + i + 2);
        switch (id)
        {
        case H2_SETTINGS_HEADER_TABLE_SIZE:
            s->header_table_size = val;
            break;
        case H2_SETTINGS_ENABLE_PUSH:
            if (val > 1)
            {
                return EMBED_FALSE; // RFC 9113 sec 6.5.2: must be 0 or 1
            }
            s->enable_push = val;
            break;
        case H2_SETTINGS_MAX_CONCURRENT_STREAMS:
            s->max_concurrent_streams = val;
            break;
        case H2_SETTINGS_INITIAL_WINDOW_SIZE:
            if (val > 0x7FFFFFFF)
            {
                *error = H2_FLOW_CONTROL_ERROR;
                return EMBED_FALSE; // must not exceed 2^31-1
            }
            s->initial_window_size = val;
            break;
        case H2_SETTINGS_MAX_FRAME_SIZE:
            if (val < 16384 || val > 16777215)
            {
                return EMBED_FALSE; // must be in [2^14, 2^24-1]
            }
            s->max_frame_size = val;
            break;
        case H2_SETTINGS_MAX_HEADER_LIST_SIZE:
            s->max_header_list_size = val;
            break;
        default:
            break; // unknown settings are ignored
        }
    }
    *error = H2_NO_ERROR;
    return EMBED_TRUE;
}

static embed_word h2_build_settings_run(embed_u8 *out, embed_word cap, const embed_u16 *ids, const embed_u32 *vals,
                                        embed_word n)
{
    embed_word payload = n * 6;
    if (cap < H2_FRAME_HEADER_LEN + payload)
    {
        return 0;
    }
    h2_write_header_run(out, cap, (embed_u32)payload, H2_SETTINGS, 0, 0);
    embed_u8 *p = out + H2_FRAME_HEADER_LEN;
    for (embed_word i = 0; i < n; i++)
    {
        p[0] = (embed_u8)(ids[i] >> 8);
        p[1] = (embed_u8)ids[i];
        wr32(p + 2, vals[i]);
        p += 6;
    }
    return H2_FRAME_HEADER_LEN + payload;
}

static embed_word h2_build_settings_ack_run(embed_u8 *out, embed_word cap)
{
    return h2_write_header_run(out, cap, 0, H2_SETTINGS, H2_FLAG_ACK, 0);
}

static embed_word h2_build_window_update_run(embed_u8 *out, embed_word cap, embed_u32 stream_id, embed_u32 increment)
{
    if (cap < H2_FRAME_HEADER_LEN + 4)
    {
        return 0;
    }
    h2_write_header_run(out, cap, 4, H2_WINDOW_UPDATE, 0, stream_id);
    wr32(out + H2_FRAME_HEADER_LEN, increment & 0x7FFFFFFF); // 31-bit, reserved bit 0
    return H2_FRAME_HEADER_LEN + 4;
}

static embed_word h2_build_rst_stream_run(embed_u8 *out, embed_word cap, embed_u32 stream_id, embed_u32 error)
{
    if (cap < H2_FRAME_HEADER_LEN + 4)
    {
        return 0;
    }
    h2_write_header_run(out, cap, 4, H2_RST_STREAM, 0, stream_id);
    wr32(out + H2_FRAME_HEADER_LEN, error);
    return H2_FRAME_HEADER_LEN + 4;
}

static embed_word h2_build_goaway_run(embed_u8 *out, embed_word cap, embed_u32 last_stream_id, embed_u32 error)
{
    if (cap < H2_FRAME_HEADER_LEN + 8)
    {
        return 0;
    }
    h2_write_header_run(out, cap, 8, H2_GOAWAY, 0, 0);
    wr32(out + H2_FRAME_HEADER_LEN, last_stream_id & 0x7FFFFFFF);
    wr32(out + H2_FRAME_HEADER_LEN + 4, error);
    return H2_FRAME_HEADER_LEN + 8;
}

static embed_word h2_build_ping_ack_run(embed_u8 *out, embed_word cap, const embed_u8 opaque[8])
{
    if (cap < H2_FRAME_HEADER_LEN + 8)
    {
        return 0;
    }
    h2_write_header_run(out, cap, 8, H2_PING, H2_FLAG_ACK, 0);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + H2_FRAME_HEADER_LEN, .src = opaque, .bytes = 8);
    return H2_FRAME_HEADER_LEN + 8;
}

static embed_word h2_build_headers_run(embed_u8 *out, embed_word cap, embed_u32 stream_id, const embed_u8 *block,
                                       embed_word block_len, embed_bool end_stream)
{
    if (cap < H2_FRAME_HEADER_LEN + block_len)
    {
        return 0;
    }
    embed_u8 flags = H2_FLAG_END_HEADERS | (end_stream ? H2_FLAG_END_STREAM : 0);
    h2_write_header_run(out, cap, (embed_u32)block_len, H2_HEADERS, flags, stream_id);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + H2_FRAME_HEADER_LEN, .src = block, .bytes = block_len);
    return H2_FRAME_HEADER_LEN + block_len;
}

static embed_word h2_build_data_run(embed_u8 *out, embed_word cap, embed_u32 stream_id, const embed_u8 *data,
                                    embed_word data_len, embed_bool end_stream)
{
    if (cap < H2_FRAME_HEADER_LEN + data_len)
    {
        return 0;
    }
    h2_write_header_run(out, cap, (embed_u32)data_len, H2_DATA, end_stream ? H2_FLAG_END_STREAM : 0, stream_id);
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + H2_FRAME_HEADER_LEN, .src = data, .bytes = data_len);
    }
    return H2_FRAME_HEADER_LEN + data_len;
}

// --- the entries ---

void protocore_h2_frame_parse_header(const embed_u8 *work)
{
    (void)work;
    H2FrameV.ok = h2_parse_header_run(H2FrameV.parse_args.buf, H2FrameV.parse_args.len, &H2FrameV.header);
}

void protocore_h2_frame_write_header(const embed_u8 *work)
{
    (void)work;
    H2FrameV.n =
        h2_write_header_run(H2FrameV.write_args.buf, H2FrameV.write_args.cap, H2FrameV.write_args.length,
                            H2FrameV.write_args.type, H2FrameV.write_args.flags, H2FrameV.write_args.stream_id);
}

void protocore_h2_frame_settings_defaults(const embed_u8 *work)
{
    (void)work;
    h2_settings_defaults_run(H2FrameV.settings_args.s);
}

void protocore_h2_frame_parse_settings(const embed_u8 *work)
{
    (void)work;
    H2FrameV.ok = h2_parse_settings_run(H2FrameV.settings_args.payload, H2FrameV.settings_args.len,
                                        H2FrameV.settings_args.s, &H2FrameV.error);
}

void protocore_h2_frame_build_settings(const embed_u8 *work)
{
    (void)work;
    H2FrameV.n = h2_build_settings_run(H2FrameV.build_settings_args.buf, H2FrameV.build_settings_args.cap,
                                       H2FrameV.build_settings_args.ids, H2FrameV.build_settings_args.vals,
                                       H2FrameV.build_settings_args.n);
}

void protocore_h2_frame_build_settings_ack(const embed_u8 *work)
{
    (void)work;
    H2FrameV.n = h2_build_settings_ack_run(H2FrameV.ack_args.buf, H2FrameV.ack_args.cap);
}

void protocore_h2_frame_build_window_update(const embed_u8 *work)
{
    (void)work;
    H2FrameV.n = h2_build_window_update_run(H2FrameV.window_args.buf, H2FrameV.window_args.cap,
                                            H2FrameV.window_args.stream_id, H2FrameV.window_args.increment);
}

void protocore_h2_frame_build_rst_stream(const embed_u8 *work)
{
    (void)work;
    H2FrameV.n = h2_build_rst_stream_run(H2FrameV.rst_args.buf, H2FrameV.rst_args.cap, H2FrameV.rst_args.stream_id,
                                         H2FrameV.rst_args.error);
}

void protocore_h2_frame_build_goaway(const embed_u8 *work)
{
    (void)work;
    H2FrameV.n = h2_build_goaway_run(H2FrameV.goaway_args.buf, H2FrameV.goaway_args.cap,
                                     H2FrameV.goaway_args.last_stream_id, H2FrameV.goaway_args.error);
}

void protocore_h2_frame_build_ping_ack(const embed_u8 *work)
{
    (void)work;
    H2FrameV.n = h2_build_ping_ack_run(H2FrameV.ping_args.buf, H2FrameV.ping_args.cap, H2FrameV.ping_args.opaque);
}

void protocore_h2_frame_build_headers(const embed_u8 *work)
{
    (void)work;
    H2FrameV.n = h2_build_headers_run(H2FrameV.headers_args.buf, H2FrameV.headers_args.cap,
                                      H2FrameV.headers_args.stream_id, H2FrameV.headers_args.block,
                                      H2FrameV.headers_args.block_len, H2FrameV.headers_args.end_stream);
}

void protocore_h2_frame_build_data(const embed_u8 *work)
{
    (void)work;
    H2FrameV.n = h2_build_data_run(H2FrameV.data_args.buf, H2FrameV.data_args.cap, H2FrameV.data_args.stream_id,
                                   H2FrameV.data_args.data, H2FrameV.data_args.data_len, H2FrameV.data_args.end_stream);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
H2FrameVars H2FrameV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2
