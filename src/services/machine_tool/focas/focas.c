// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file focas.c
 * @brief FANUC FOCAS Ethernet builder + parser (pure, host-tested). All fields big-endian.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FOCAS

#include "memoria_operor/memoria_operor.h"
#include "services/machine_tool/focas/focas.h"

EMBED_BEGIN_DECLS

// FOCAS is big-endian throughout.
static embed_word put16be(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)(v & 0xFF);
    return 2;
}

static embed_word put32be(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)((v >> 24) & 0xFF);
    p[1] = (embed_u8)((v >> 16) & 0xFF);
    p[2] = (embed_u8)((v >> 8) & 0xFF);
    p[3] = (embed_u8)(v & 0xFF);
    return 4;
}

static embed_u16 get16be(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | p[1]);
}

static embed_u32 get32be(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

// Write the 10-octet envelope (magic + version + type + payload length). Returns FOCAS_FRAME_HDR_LEN,
// or 0 if the buffer cannot hold the header plus its declared payload.
static embed_word write_envelope(embed_u8 *buf, embed_word cap, FocasFrameType type, embed_u16 payload_len)
{
    if (!buf || cap < (embed_word)FOCAS_FRAME_HDR_LEN + payload_len)
    {
        return 0;
    }
    buf[0] = 0xA0;
    buf[1] = 0xA0;
    buf[2] = 0xA0;
    buf[3] = 0xA0;
    embed_word p = 4;
    p += put16be(buf + p, FOCAS_PROTO_VERSION);
    p += put16be(buf + p, (embed_u16)type); // wire byte in
    p += put16be(buf + p, payload_len);
    return p; // == FOCAS_FRAME_HDR_LEN
}

embed_word protocore_focas_build_open(embed_u8 *buf, embed_word cap)
{
    embed_word p = write_envelope(buf, cap, FOCAS_FRAME_TYPE_OPEN_REQ, 2);
    if (!p)
    {
        return 0;
    }
    p += put16be(buf + p, FOCAS_FRAME_DST);
    return p;
}

embed_word protocore_focas_build_close(embed_u8 *buf, embed_word cap)
{
    return write_envelope(buf, cap, FOCAS_FRAME_TYPE_CLOSE_REQ, 0);
}

embed_word protocore_focas_build_request(embed_u8 *buf, embed_word cap, FocasCmd cmd, embed_i32 v1, embed_i32 v2,
                                         embed_i32 v3, embed_i32 v4, embed_i32 v5, const embed_u8 *extra,
                                         embed_word extra_len)
{
    if (extra_len && !extra)
    {
        return 0;
    }
    if (extra_len > 0xFFFF - (embed_word)FOCAS_REQ_BODY_LEN)
    {
        return 0;
    }
    embed_u16 payload_len = (embed_u16)(FOCAS_REQ_BODY_LEN + extra_len);
    embed_word p = write_envelope(buf, cap, FOCAS_FRAME_TYPE_COMMAND_REQ, payload_len);
    if (!p)
    {
        return 0;
    }
    p += put16be(buf + p, cmd.c1);
    p += put16be(buf + p, cmd.c2);
    p += put16be(buf + p, cmd.c3);
    p += put32be(buf + p, (embed_u32)v1);
    p += put32be(buf + p, (embed_u32)v2);
    p += put32be(buf + p, (embed_u32)v3);
    p += put32be(buf + p, (embed_u32)v4);
    p += put32be(buf + p, (embed_u32)v5);
    if (extra_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = extra, .bytes = extra_len);
        p += extra_len;
    }
    return p;
}

embed_word protocore_focas_build_sysinfo(embed_u8 *buf, embed_word cap)
{
    return protocore_focas_build_request(buf, cap, FOCAS_CMD_SYS_INFO, 0, 0, 0, 0, 0, EMBED_NULL, 0);
}

embed_word protocore_focas_build_read_alarm(embed_u8 *buf, embed_word cap)
{
    return protocore_focas_build_request(buf, cap, FOCAS_CMD_READ_ALARM, 0, 0, 0, 0, 0, EMBED_NULL, 0);
}

embed_word protocore_focas_build_read_param(embed_u8 *buf, embed_word cap, embed_i32 first, embed_i32 last,
                                            embed_i32 axis)
{
    return protocore_focas_build_request(buf, cap, FOCAS_CMD_READ_CNC_PARAM, first, last, axis, 0, 0, EMBED_NULL, 0);
}

embed_word protocore_focas_build_read_macro(embed_u8 *buf, embed_word cap, embed_i32 first, embed_i32 last)
{
    return protocore_focas_build_request(buf, cap, FOCAS_CMD_READ_MACRO, first, last, 0, 0, 0, EMBED_NULL, 0);
}

embed_word protocore_focas_build_read_position(embed_u8 *buf, embed_word cap, embed_i32 kind, embed_i32 axis)
{
    return protocore_focas_build_request(buf, cap, FOCAS_CMD_READ_POSITION, kind, axis, 0, 0, 0, EMBED_NULL, 0);
}

embed_word protocore_focas_build_read_feedrate(embed_u8 *buf, embed_word cap)
{
    return protocore_focas_build_request(buf, cap, FOCAS_CMD_READ_FEEDRATE, 0, 0, 0, 0, 0, EMBED_NULL, 0);
}

embed_word protocore_focas_build_read_spindle(embed_u8 *buf, embed_word cap)
{
    return protocore_focas_build_request(buf, cap, FOCAS_CMD_READ_SPINDLE, 0, 0, 0, 0, 0, EMBED_NULL, 0);
}

embed_bool protocore_focas_parse_frame(const embed_u8 *buf, embed_word len, FocasFrame *out)
{
    if (!buf || !out || len < (embed_word)FOCAS_FRAME_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    if (buf[0] != 0xA0 || buf[1] != 0xA0 || buf[2] != 0xA0 || buf[3] != 0xA0)
    {
        return EMBED_FALSE;
    }
    out->version = get16be(buf + 4);
    out->type = (FocasFrameType)get16be(buf + 6); // wire byte out
    out->payload_len = get16be(buf + 8);
    if ((embed_word)FOCAS_FRAME_HDR_LEN + out->payload_len > len)
    {
        return EMBED_FALSE;
    }
    out->payload = buf + FOCAS_FRAME_HDR_LEN;
    return EMBED_TRUE;
}

embed_bool protocore_focas_parse_response(const embed_u8 *payload, embed_word payload_len, FocasResponse *out)
{
    if (!payload || !out || payload_len < (embed_word)FOCAS_RESP_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    out->c1 = get16be(payload);
    out->c2 = get16be(payload + 2);
    out->c3 = get16be(payload + 4);
    out->status = (embed_i16)get16be(payload + 6); // signed FOCAS return code
    out->data_len = get16be(payload + 12);
    if ((embed_word)FOCAS_RESP_HDR_LEN + out->data_len > payload_len)
    {
        return EMBED_FALSE;
    }
    out->data = payload + FOCAS_RESP_HDR_LEN;
    return EMBED_TRUE;
}

embed_bool protocore_focas_parse_command_frame(const embed_u8 *buf, embed_word len, FocasResponse *out)
{
    FocasFrame f;
    if (!protocore_focas_parse_frame(buf, len, &f))
    {
        return EMBED_FALSE;
    }
    if (f.type != FOCAS_FRAME_TYPE_COMMAND_RESP)
    {
        return EMBED_FALSE;
    }
    return protocore_focas_parse_response(f.payload, f.payload_len, out);
}

embed_bool protocore_focas_parse_sysinfo(const embed_u8 *data, embed_word data_len, FocasSysInfo *out)
{
    if (!data || !out || data_len < (embed_word)FOCAS_SYSINFO_LEN)
    {
        return EMBED_FALSE;
    }
    out->add_info = get16be(data);
    out->max_axis = get16be(data + 2);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->cnc_type, .src = data + 4, .bytes = 2);
    out->cnc_type[2] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->mt_type, .src = data + 6, .bytes = 2);
    out->mt_type[2] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->series, .src = data + 8, .bytes = 4);
    out->series[4] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->version, .src = data + 12, .bytes = 4);
    out->version[4] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->axes, .src = data + 16, .bytes = 2);
    out->axes[2] = '\0';
    return EMBED_TRUE;
}

embed_bool protocore_focas_parse_alarm(const embed_u8 *data, embed_word data_len, embed_u32 *alarm_status)
{
    if (!data || !alarm_status || data_len < 4)
    {
        return EMBED_FALSE;
    }
    *alarm_status = get32be(data);
    return EMBED_TRUE;
}

embed_bool protocore_focas_decode8(const embed_u8 *chunk, embed_word len, FocasValue *out)
{
    if (!chunk || !out || len < (embed_word)FOCAS_VALUE_LEN)
    {
        return EMBED_FALSE;
    }
    out->data = (embed_i32)get32be(chunk);
    out->base = chunk[5];
    out->exp = chunk[7];
    // The 0xFFFF sentinel (octets 6-7) marks "no value"; only base 2 and 10 are decimal-scaled.
    out->valid = !(chunk[6] == 0xFF && chunk[7] == 0xFF) && (out->base == 2 || out->base == 10);
    return out->valid;
}

embed_i64 protocore_focas_value_micro(const FocasValue *v)
{
    if (!v || !v->valid)
    {
        return 0;
    }
    // 32 bits times a million fits in 64. Each division cuts toward zero, and thus the whole of them does so too.
    embed_i64 value = (embed_i64)v->data * 1000000;
    for (embed_u8 i = 0; i < v->exp; i++)
    {
        value /= v->base;
    }
    return value;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FOCAS
