// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file profinet.c
 * @brief PROFINET DCP frame codec (see profinet.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_PROFINET

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/profinet/profinet.h"

EMBED_BEGIN_DECLS

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_profinet_dcp_header(const uint8_t *work)
{
    (void)work;
    uint16_t frame_id = ProfinetV.dcp_header_args.frame_id;
    uint8_t service_id = ProfinetV.dcp_header_args.service_id;
    uint8_t service_type = ProfinetV.dcp_header_args.service_type;
    uint32_t xid = ProfinetV.dcp_header_args.xid;
    uint16_t response_delay = ProfinetV.dcp_header_args.response_delay;
    uint16_t data_length = ProfinetV.dcp_header_args.data_length;
    uint8_t *out = ProfinetV.dcp_header_args.out;
    embed_word cap = ProfinetV.dcp_header_args.cap;

    if (!out || cap < PN_DCP_HDR_LEN)
    {
        ProfinetV.n = 0;
        return;
    }
    out[0] = (uint8_t)(frame_id >> 8);
    out[1] = (uint8_t)frame_id;
    out[2] = service_id;
    out[3] = service_type;
    out[4] = (uint8_t)(xid >> 24);
    out[5] = (uint8_t)(xid >> 16);
    out[6] = (uint8_t)(xid >> 8);
    out[7] = (uint8_t)xid;
    out[8] = (uint8_t)(response_delay >> 8);
    out[9] = (uint8_t)response_delay;
    out[10] = (uint8_t)(data_length >> 8);
    out[11] = (uint8_t)data_length;
    ProfinetV.n = PN_DCP_HDR_LEN;
}

void protocore_profinet_dcp_block(const uint8_t *work)
{
    (void)work;
    uint8_t option = ProfinetV.dcp_block_args.option;
    uint8_t suboption = ProfinetV.dcp_block_args.suboption;
    const uint8_t *value = ProfinetV.dcp_block_args.value;
    embed_word value_len = ProfinetV.dcp_block_args.value_len;
    uint8_t *out = ProfinetV.dcp_block_args.out;
    embed_word cap = ProfinetV.dcp_block_args.cap;

    if (!out || (value_len && !value) || value_len > 0xFFFF)
    {
        ProfinetV.n = 0;
        return;
    }
    embed_bool pad = (value_len & 1) != 0; // pad to an even total length
    embed_word n = 4 + value_len + (pad ? 1 : 0);
    if (n > cap)
    {
        ProfinetV.n = 0;
        return;
    }
    out[0] = option;
    out[1] = suboption;
    out[2] = (uint8_t)(value_len >> 8);
    out[3] = (uint8_t)value_len;
    if (value_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4, .src = value, .bytes = value_len);
    }
    if (pad)
    {
        out[4 + value_len] = 0x00;
    }
    ProfinetV.n = n;
}

void protocore_profinet_dcp_parse_header(const uint8_t *work)
{
    (void)work;
    const uint8_t *frame = ProfinetV.dcp_parse_header_args.frame;
    embed_word len = ProfinetV.dcp_parse_header_args.len;
    PnDcpHeader *out = ProfinetV.dcp_parse_header_args.out;

    if (!frame || !out || len < PN_DCP_HDR_LEN)
    {
        ProfinetV.ok = EMBED_FALSE;
        return;
    }
    out->frame_id = (uint16_t)((frame[0] << 8) | frame[1]);
    out->service_id = frame[2];
    out->service_type = frame[3];
    out->xid = ((uint32_t)frame[4] << 24) | ((uint32_t)frame[5] << 16) | ((uint32_t)frame[6] << 8) | frame[7];
    out->response_delay = (uint16_t)((frame[8] << 8) | frame[9]);
    out->data_length = (uint16_t)((frame[10] << 8) | frame[11]);
    ProfinetV.ok = EMBED_TRUE;
}

void protocore_profinet_dcp_walk(const uint8_t *work)
{
    (void)work;
    const uint8_t *blocks = ProfinetV.dcp_walk_args.blocks;
    embed_word len = ProfinetV.dcp_walk_args.len;
    protocore_pn_dcp_block_cb cb = ProfinetV.dcp_walk_args.cb;
    void *arg = ProfinetV.dcp_walk_args.arg;

    embed_word off = 0;
    while (off + 4 <= len)
    {
        uint8_t option = blocks[off];
        uint8_t suboption = blocks[off + 1];
        uint16_t blen = (uint16_t)((blocks[off + 2] << 8) | blocks[off + 3]);
        if (off + 4 + blen > len)
        {
            ProfinetV.ok = EMBED_FALSE;
            return;
        }
        if (cb)
        {
            cb(option, suboption, blen ? (blocks + off + 4) : NULL, blen, arg);
        }
        embed_word adv = 4 + blen + ((blen & 1) ? 1 : 0); // skip the even-pad filler
        off += adv;
    }
    ProfinetV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
ProfinetVars ProfinetV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PROFINET
