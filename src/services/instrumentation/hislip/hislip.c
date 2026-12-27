// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hislip.c
 * @brief HiSLIP (IVI-6.1) message codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HISLIP

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/instrumentation/hislip/hislip.h"

#include "endian/endian.h"

EMBED_BEGIN_DECLS

embed_word protocore_hislip_build_header(embed_u8 *buf, embed_word cap, HislipMsg type, embed_u8 control,
                                         embed_u32 parameter, embed_u64 payload_len)
{
    if (!buf || cap < PROTOCORE_HISLIP_HEADER_LEN)
    {
        return 0;
    }
    buf[0] = 'H';
    buf[1] = 'S';
    buf[2] = (embed_u8)(type);
    buf[3] = control;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 4, .val = parameter, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 8, .val = payload_len, .width = MMGR_ENDIAN_64);
    return PROTOCORE_HISLIP_HEADER_LEN;
}

embed_bool protocore_hislip_parse_header(const embed_u8 *buf, embed_word len, HislipHeader *out)
{
    if (!buf || !out || len < PROTOCORE_HISLIP_HEADER_LEN || buf[0] != 'H' || buf[1] != 'S')
    {
        return EMBED_FALSE;
    }
    out->type = (HislipMsg)(buf[2]);
    out->control = buf[3];
    out->parameter = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 4, .width = MMGR_ENDIAN_32);
    out->payload_len = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 8, .width = MMGR_ENDIAN_64);
    return EMBED_TRUE;
}

// Build a header + optional payload into buf; returns total or 0 on overflow / bad input.
static embed_word build_with_payload(embed_u8 *buf, embed_word cap, HislipMsg type, embed_u8 control,
                                     embed_u32 parameter, const embed_u8 *payload, embed_word payload_len)
{
    if (!buf || (payload_len && !payload))
    {
        return 0;
    }
    embed_word total = PROTOCORE_HISLIP_HEADER_LEN + payload_len;
    if (cap < total)
    {
        return 0;
    }
    protocore_hislip_build_header(buf, cap, type, control, parameter, payload_len);
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + PROTOCORE_HISLIP_HEADER_LEN, .src = payload,
                   .bytes = payload_len);
    }
    return total;
}

embed_word protocore_hislip_build_initialize(embed_u8 *buf, embed_word cap, embed_u16 protocol_version,
                                             embed_u16 vendor_id, const char *sub_address)
{
    embed_word sub_len = sub_address ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sub_address, .cap = cap) : 0;
    embed_u32 parameter = ((embed_u32)protocol_version << 16) | vendor_id;
    return build_with_payload(buf, cap, HISLIP_MSG_INITIALIZE, 0, parameter, (const embed_u8 *)sub_address, sub_len);
}

embed_word protocore_hislip_build_initialize_response(embed_u8 *buf, embed_word cap, embed_u8 control,
                                                      embed_u16 protocol_version, embed_u16 session_id)
{
    embed_u32 parameter = ((embed_u32)protocol_version << 16) | session_id;
    return protocore_hislip_build_header(buf, cap, HISLIP_MSG_INITIALIZE_RESPONSE, control, parameter, 0);
}

embed_word protocore_hislip_build_async_initialize(embed_u8 *buf, embed_word cap, embed_u16 session_id)
{
    return protocore_hislip_build_header(buf, cap, HISLIP_MSG_ASYNC_INITIALIZE, 0, session_id, 0);
}

embed_word protocore_hislip_build_async_initialize_response(embed_u8 *buf, embed_word cap, embed_u8 control,
                                                            embed_u16 server_vendor_id)
{
    return protocore_hislip_build_header(buf, cap, HISLIP_MSG_ASYNC_INITIALIZE_RESPONSE, control, server_vendor_id, 0);
}

embed_word protocore_hislip_build_data(embed_u8 *buf, embed_word cap, embed_bool is_end, embed_u8 control,
                                       embed_u32 message_id, const embed_u8 *payload, embed_word payload_len)
{
    HislipMsg type = is_end ? HISLIP_MSG_DATA_END : HISLIP_MSG_DATA;
    return build_with_payload(buf, cap, type, control, message_id, payload, payload_len);
}

embed_u32 protocore_hislip_next_message_id(embed_u32 id)
{
    return id + 2; // unsigned 32-bit wrap is well-defined
}

embed_bool protocore_hislip_parse_initialize(const embed_u8 *buf, embed_word len, HislipInitialize *out)
{
    HislipHeader h;
    if (!out || !protocore_hislip_parse_header(buf, len, &h) || h.type != HISLIP_MSG_INITIALIZE)
    {
        return EMBED_FALSE;
    }
    if (h.payload_len > (embed_u64)(len - PROTOCORE_HISLIP_HEADER_LEN)) // the sub-address must be fully present
    {
        return EMBED_FALSE;
    }
    out->protocol_version = (embed_u16)(h.parameter >> 16);
    out->vendor_id = (embed_u16)(h.parameter & 0xFFFF);
    out->sub_address = (const char *)(buf + PROTOCORE_HISLIP_HEADER_LEN);
    out->sub_address_len = (embed_word)h.payload_len;
    return EMBED_TRUE;
}

embed_bool protocore_hislip_parse_initialize_response(const embed_u8 *buf, embed_word len,
                                                      HislipInitializeResponse *out)
{
    HislipHeader h;
    if (!out || !protocore_hislip_parse_header(buf, len, &h) || h.type != HISLIP_MSG_INITIALIZE_RESPONSE)
    {
        return EMBED_FALSE;
    }
    out->protocol_version = (embed_u16)(h.parameter >> 16);
    out->session_id = (embed_u16)(h.parameter & 0xFFFF);
    out->overlap = (h.control & PROTOCORE_HISLIP_INITRESP_OVERLAP) != 0;
    out->encryption_mandatory = (h.control & PROTOCORE_HISLIP_INITRESP_ENC_MANDATORY) != 0;
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HISLIP
