// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file melsec.c
 * @brief Mitsubishi MELSEC MC binary 3E builder + parser (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_MELSEC

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/melsec/melsec.h"

#include "endian/endian.h"

EMBED_BEGIN_DECLS

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_melsec_build_read(const uint8_t *work)
{
    (void)work;
    uint8_t *buf = MelsecV.build_read_args.buf;
    embed_word cap = MelsecV.build_read_args.cap;
    uint8_t device_code = MelsecV.build_read_args.device_code;
    uint32_t head_device = MelsecV.build_read_args.head_device;
    uint16_t points = MelsecV.build_read_args.points;
    uint16_t monitoring_timer = MelsecV.build_read_args.monitoring_timer;

    if (!buf || cap < MELSEC_3E_READ_REQ_LEN)
    {
        MelsecV.n = 0;
        return;
    }
    embed_word p = 0;
    buf[p++] = MELSEC_3E_REQ_SUBHEADER0;
    buf[p++] = MELSEC_3E_REQ_SUBHEADER1;
    buf[p++] = MELSEC_NETWORK_DEFAULT;
    buf[p++] = MELSEC_PROTOCORE_DEFAULT;
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = MELSEC_DEST_IO_DEFAULT,
                    .width = MMGR_ENDIAN_16);
    buf[p++] = MELSEC_DEST_MULTIDROP_DEFAULT;
    // request data length = the octets from the monitoring timer onward:
    // timer(2) + command(2) + subcommand(2) + head device(3) + device code(1) + points(2) = 12
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = MELSEC_3E_READ_REQ_DATA_LEN,
                    .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = monitoring_timer, .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = MELSEC_CMD_BATCH_READ,
                    .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = MELSEC_SUBCMD_WORD, .width = MMGR_ENDIAN_16);
    buf[p++] = (uint8_t)(head_device & 0xFF); // head device number, 3 octets little-endian
    buf[p++] = (uint8_t)((head_device >> 8) & 0xFF);
    buf[p++] = (uint8_t)((head_device >> 16) & 0xFF);
    buf[p++] = device_code;
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = points, .width = MMGR_ENDIAN_16);
    MelsecV.n = p; // == MELSEC_3E_READ_REQ_LEN
}

void protocore_melsec_build_write(const uint8_t *work)
{
    (void)work;
    uint8_t *buf = MelsecV.build_write_args.buf;
    embed_word cap = MelsecV.build_write_args.cap;
    uint8_t device_code = MelsecV.build_write_args.device_code;
    uint32_t head_device = MelsecV.build_write_args.head_device;
    uint16_t points = MelsecV.build_write_args.points;
    uint16_t monitoring_timer = MelsecV.build_write_args.monitoring_timer;
    const uint8_t *data = MelsecV.build_write_args.data;
    embed_word data_len = MelsecV.build_write_args.data_len;

    if (!buf || (data_len && !data))
    {
        MelsecV.n = 0;
        return;
    }
    if (data_len > (embed_word)(0xFFFFu - MELSEC_3E_READ_REQ_DATA_LEN)) // the request-length field is 16-bit
    {
        MelsecV.n = 0;
        return;
    }
    if (cap < MELSEC_3E_READ_REQ_LEN + data_len)
    {
        MelsecV.n = 0;
        return;
    }
    embed_word p = 0;
    buf[p++] = MELSEC_3E_REQ_SUBHEADER0;
    buf[p++] = MELSEC_3E_REQ_SUBHEADER1;
    buf[p++] = MELSEC_NETWORK_DEFAULT;
    buf[p++] = MELSEC_PROTOCORE_DEFAULT;
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = MELSEC_DEST_IO_DEFAULT,
                    .width = MMGR_ENDIAN_16);
    buf[p++] = MELSEC_DEST_MULTIDROP_DEFAULT;
    // request data length = the fixed 12 (timer..points) plus the write data octets.
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p,
                    .val = (uint16_t)(MELSEC_3E_READ_REQ_DATA_LEN + data_len), .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = monitoring_timer, .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = MELSEC_CMD_BATCH_WRITE,
                    .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = MELSEC_SUBCMD_WORD, .width = MMGR_ENDIAN_16);
    buf[p++] = (uint8_t)(head_device & 0xFF); // head device number, 3 octets little-endian
    buf[p++] = (uint8_t)((head_device >> 8) & 0xFF);
    buf[p++] = (uint8_t)((head_device >> 16) & 0xFF);
    buf[p++] = device_code;
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = points, .width = MMGR_ENDIAN_16);
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = data, .bytes = data_len);
        p += data_len;
    }
    MelsecV.n = p; // == MELSEC_3E_READ_REQ_LEN + data_len
}

void protocore_melsec_parse_response(const uint8_t *work)
{
    (void)work;
    const uint8_t *buf = MelsecV.parse_response_args.buf;
    embed_word len = MelsecV.parse_response_args.len;
    MelsecResponse *out = MelsecV.parse_response_args.out;

    // subheader(2)+net(1)+pc(1)+io(2)+multidrop(1)+length(2)+endcode(2) = MELSEC_3E_RES_MIN_LEN
    if (!buf || !out || len < MELSEC_3E_RES_MIN_LEN)
    {
        MelsecV.ok = EMBED_FALSE;
        return;
    }
    if (buf[0] != MELSEC_3E_RES_SUBHEADER0 || buf[1] != MELSEC_3E_RES_SUBHEADER1)
    {
        MelsecV.ok = EMBED_FALSE;
        return;
    }
    // covers the end code + the response data
    uint16_t data_length = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + MELSEC_3E_RES_LEN_OFFSET,
                                                .width = MMGR_ENDIAN_16);
    if (data_length < MELSEC_ENDCODE_LEN)
    {
        MelsecV.ok = EMBED_FALSE;
        return;
    }
    if (MELSEC_3E_RES_DATALEN_BASE + (embed_word)data_length > len)
    {
        MelsecV.ok = EMBED_FALSE;
        return;
    }
    out->end_code = (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + MELSEC_3E_RES_DATALEN_BASE,
                                         .width = MMGR_ENDIAN_16);
    out->data = buf + MELSEC_3E_RES_DATA_OFFSET;
    out->data_len = (embed_word)data_length - MELSEC_ENDCODE_LEN; // minus the 2-octet end code
    MelsecV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
MelsecVars MelsecV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MELSEC
