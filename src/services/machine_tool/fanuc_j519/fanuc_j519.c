// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file fanuc_j519.c
 * @brief FANUC Stream Motion (J519) UDP codec - builders + parsers (see fanuc_j519.h).
 *
 * Straight-line field packing at fixed offsets: every packet is a constant size. Thus each builder
 * checks @p cap once up front and each parser requires the exact length. All integers big-endian
 * through mmgr/endian.h. Floats are IEEE-754 binary32 moved through a embed_u32 with
 * memcpy (no type punning, no strict-aliasing UB) - the same approach as the OPC UA Variant codec.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FANUC_J519

#include "memoria_operor/memoria_operor.h"
#include "services/machine_tool/fanuc_j519/fanuc_j519.h"

#include "endian/endian.h"

EMBED_BEGIN_DECLS

// --- float <-> big-endian binary32 -----------------------------------------------------------
static embed_word wr_f32be(embed_u8 *p, float v)
{
    embed_u32 u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &u, .src = &v, .bytes = 4);
    return EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p, .val = u, .width = MMGR_ENDIAN_32);
}
static float rd_f32be(const embed_u8 *p)
{
    embed_u32 u = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p, .width = MMGR_ENDIAN_32);
    float v;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &v, .src = &u, .bytes = 4);
    return v;
}

// Pack/unpack a run of @p n consecutive binary32 at @p p.
static void wr_f32_block(embed_u8 *p, const float *src, embed_word n)
{
    for (embed_word k = 0; k < n; k++)
    {
        wr_f32be(p + 4 * k, src[k]);
    }
}
static void rd_f32_block(const embed_u8 *p, float *dst, embed_word n)
{
    for (embed_word k = 0; k < n; k++)
    {
        dst[k] = rd_f32be(p + 4 * k);
    }
}

// Every packet opens with { type, version } - written once here so no builder repeats it.
static void wr_header(embed_u8 *buf, J519Type type, embed_u32 version_no)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 0, .val = (embed_u32)type, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 4, .val = version_no, .width = MMGR_ENDIAN_32);
}

// A parser accepts only its own exact length and type code (the type space is shared per direction,
// so length is what actually separates Start from Status and Request from Ack).
static embed_bool hdr_ok(const embed_u8 *buf, embed_word len, embed_word want_len, J519Type want_type)
{
    return buf && len == want_len &&
           (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 0, .width = MMGR_ENDIAN_32) ==
               (embed_u32)want_type;
}

// --- header ---------------------------------------------------------------------------------------

embed_bool protocore_j519_peek(const embed_u8 *buf, embed_word len, embed_u32 *type, embed_u32 *version_no)
{
    if (!buf || len < 8)
    {
        return EMBED_FALSE;
    }
    if (type)
    {
        *type = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 0, .width = MMGR_ENDIAN_32);
    }
    if (version_no)
    {
        *version_no = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 4, .width = MMGR_ENDIAN_32);
    }
    return EMBED_TRUE;
}

// --- PC -> robot: build ---------------------------------------------------------------------------

embed_word protocore_j519_build_start(embed_u8 *buf, embed_word cap, embed_u32 version_no)
{
    if (!buf || cap < PROTOCORE_J519_LEN_START)
    {
        return 0;
    }
    wr_header(buf, J519_START_OR_STATUS, version_no);
    return PROTOCORE_J519_LEN_START;
}

embed_word protocore_j519_build_stop(embed_u8 *buf, embed_word cap, embed_u32 version_no)
{
    if (!buf || cap < PROTOCORE_J519_LEN_STOP)
    {
        return 0;
    }
    wr_header(buf, J519_STOP, version_no);
    return PROTOCORE_J519_LEN_STOP;
}

embed_word protocore_j519_build_motion(embed_u8 *buf, embed_word cap, const J519MotionCommand *cmd)
{
    if (!buf || !cmd || cap < PROTOCORE_J519_LEN_MOTION)
    {
        return 0;
    }
    wr_header(buf, J519_MOTION, cmd->version_no);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 8, .val = cmd->sequence_no, .width = MMGR_ENDIAN_32);
    buf[12] = cmd->last_data;
    buf[13] = cmd->read_io_type;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 14, .val = cmd->read_io_index, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 16, .val = cmd->read_io_mask, .width = MMGR_ENDIAN_16);
    buf[18] = cmd->data_style;
    buf[19] = cmd->write_io_type;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 20, .val = cmd->write_io_index, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 22, .val = cmd->write_io_mask, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 24, .val = cmd->write_io_value, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 26, .val = 0, .width = MMGR_ENDIAN_16); // unused
    wr_f32_block(buf + 28, cmd->joint_data, PROTOCORE_J519_AXES);
    return PROTOCORE_J519_LEN_MOTION;
}

embed_word protocore_j519_build_request(embed_u8 *buf, embed_word cap, const J519Request *req)
{
    if (!buf || !req || cap < PROTOCORE_J519_LEN_REQUEST)
    {
        return 0;
    }
    wr_header(buf, J519_REQUEST_OR_ACK, req->version_no);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 8, .val = req->axis_no, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 12, .val = req->threshold_type, .width = MMGR_ENDIAN_32);
    return PROTOCORE_J519_LEN_REQUEST;
}

// --- PC -> robot: parse ---------------------------------------------------------------------------

embed_bool protocore_j519_parse_motion(const embed_u8 *buf, embed_word len, J519MotionCommand *out)
{
    if (!out || !hdr_ok(buf, len, PROTOCORE_J519_LEN_MOTION, J519_MOTION))
    {
        return EMBED_FALSE;
    }
    out->version_no = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 4, .width = MMGR_ENDIAN_32);
    out->sequence_no = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 8, .width = MMGR_ENDIAN_32);
    out->last_data = buf[12];
    out->read_io_type = buf[13];
    out->read_io_index =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 14, .width = MMGR_ENDIAN_16);
    out->read_io_mask = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 16, .width = MMGR_ENDIAN_16);
    out->data_style = buf[18];
    out->write_io_type = buf[19];
    out->write_io_index =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 20, .width = MMGR_ENDIAN_16);
    out->write_io_mask =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 22, .width = MMGR_ENDIAN_16);
    out->write_io_value =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 24, .width = MMGR_ENDIAN_16);
    // octets 26..27 are unused padding - not surfaced
    rd_f32_block(buf + 28, out->joint_data, PROTOCORE_J519_AXES);
    return EMBED_TRUE;
}

embed_bool protocore_j519_parse_request(const embed_u8 *buf, embed_word len, J519Request *out)
{
    if (!out || !hdr_ok(buf, len, PROTOCORE_J519_LEN_REQUEST, J519_REQUEST_OR_ACK))
    {
        return EMBED_FALSE;
    }
    out->version_no = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 4, .width = MMGR_ENDIAN_32);
    out->axis_no = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 8, .width = MMGR_ENDIAN_32);
    out->threshold_type =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 12, .width = MMGR_ENDIAN_32);
    return EMBED_TRUE;
}

// --- robot -> PC: build ---------------------------------------------------------------------------

embed_word protocore_j519_build_status(embed_u8 *buf, embed_word cap, const J519RobotStatus *st)
{
    if (!buf || !st || cap < PROTOCORE_J519_LEN_STATUS)
    {
        return 0;
    }
    wr_header(buf, J519_START_OR_STATUS, st->version_no);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 8, .val = st->sequence_no, .width = MMGR_ENDIAN_32);
    buf[12] = st->status;
    buf[13] = st->read_io_type;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 14, .val = st->read_io_index, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 16, .val = st->read_io_mask, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 18, .val = st->read_io_value, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 20, .val = st->time_stamp, .width = MMGR_ENDIAN_32);
    wr_f32_block(buf + 24, st->cartesian_pose, PROTOCORE_J519_AXES);
    wr_f32_block(buf + 60, st->joint_pose, PROTOCORE_J519_AXES);
    wr_f32_block(buf + 96, st->motor_current, PROTOCORE_J519_AXES);
    return PROTOCORE_J519_LEN_STATUS;
}

embed_word protocore_j519_build_ack(embed_u8 *buf, embed_word cap, const J519Ack *ack)
{
    if (!buf || !ack || cap < PROTOCORE_J519_LEN_ACK)
    {
        return 0;
    }
    wr_header(buf, J519_REQUEST_OR_ACK, ack->version_no);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 8, .val = ack->axis_no, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 12, .val = ack->threshold_type, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 16, .val = ack->max_cart_speed, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 20, .val = ack->unknown0, .width = MMGR_ENDIAN_32);
    wr_f32_block(buf + 24, ack->threshold_no_load, PROTOCORE_J519_THRESHOLDS);
    wr_f32_block(buf + 104, ack->threshold_max_load, PROTOCORE_J519_THRESHOLDS);
    return PROTOCORE_J519_LEN_ACK;
}

// --- robot -> PC: parse ---------------------------------------------------------------------------

embed_bool protocore_j519_parse_status(const embed_u8 *buf, embed_word len, J519RobotStatus *out)
{
    if (!out || !hdr_ok(buf, len, PROTOCORE_J519_LEN_STATUS, J519_START_OR_STATUS))
    {
        return EMBED_FALSE;
    }
    out->version_no = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 4, .width = MMGR_ENDIAN_32);
    out->sequence_no = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 8, .width = MMGR_ENDIAN_32);
    out->status = buf[12];
    out->read_io_type = buf[13];
    out->read_io_index =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 14, .width = MMGR_ENDIAN_16);
    out->read_io_mask = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 16, .width = MMGR_ENDIAN_16);
    out->read_io_value =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 18, .width = MMGR_ENDIAN_16);
    out->time_stamp = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 20, .width = MMGR_ENDIAN_32);
    rd_f32_block(buf + 24, out->cartesian_pose, PROTOCORE_J519_AXES);
    rd_f32_block(buf + 60, out->joint_pose, PROTOCORE_J519_AXES);
    rd_f32_block(buf + 96, out->motor_current, PROTOCORE_J519_AXES);
    return EMBED_TRUE;
}

embed_bool protocore_j519_parse_ack(const embed_u8 *buf, embed_word len, J519Ack *out)
{
    if (!out || !hdr_ok(buf, len, PROTOCORE_J519_LEN_ACK, J519_REQUEST_OR_ACK))
    {
        return EMBED_FALSE;
    }
    out->version_no = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 4, .width = MMGR_ENDIAN_32);
    out->axis_no = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 8, .width = MMGR_ENDIAN_32);
    out->threshold_type =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 12, .width = MMGR_ENDIAN_32);
    out->max_cart_speed =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 16, .width = MMGR_ENDIAN_32);
    out->unknown0 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 20, .width = MMGR_ENDIAN_32);
    rd_f32_block(buf + 24, out->threshold_no_load, PROTOCORE_J519_THRESHOLDS);
    rd_f32_block(buf + 104, out->threshold_max_load, PROTOCORE_J519_THRESHOLDS);
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FANUC_J519
