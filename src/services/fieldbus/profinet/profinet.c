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

void protocore_profinet_dcp_header(const embed_u8 *work)
{
    (void)work;
    embed_u16 frame_id = ProfinetV.dcp_header_args.frame_id;
    embed_u8 service_id = ProfinetV.dcp_header_args.service_id;
    embed_u8 service_type = ProfinetV.dcp_header_args.service_type;
    embed_u32 xid = ProfinetV.dcp_header_args.xid;
    embed_u16 response_delay = ProfinetV.dcp_header_args.response_delay;
    embed_u16 data_length = ProfinetV.dcp_header_args.data_length;
    embed_u8 *out = ProfinetV.dcp_header_args.out;
    embed_word cap = ProfinetV.dcp_header_args.cap;

    if (!out || cap < PN_DCP_HDR_LEN)
    {
        ProfinetV.n = 0;
        return;
    }
    out[0] = (embed_u8)(frame_id >> 8);
    out[1] = (embed_u8)frame_id;
    out[2] = service_id;
    out[3] = service_type;
    out[4] = (embed_u8)(xid >> 24);
    out[5] = (embed_u8)(xid >> 16);
    out[6] = (embed_u8)(xid >> 8);
    out[7] = (embed_u8)xid;
    out[8] = (embed_u8)(response_delay >> 8);
    out[9] = (embed_u8)response_delay;
    out[10] = (embed_u8)(data_length >> 8);
    out[11] = (embed_u8)data_length;
    ProfinetV.n = PN_DCP_HDR_LEN;
}

void protocore_profinet_dcp_block(const embed_u8 *work)
{
    (void)work;
    embed_u8 option = ProfinetV.dcp_block_args.option;
    embed_u8 suboption = ProfinetV.dcp_block_args.suboption;
    const embed_u8 *value = ProfinetV.dcp_block_args.value;
    embed_word value_len = ProfinetV.dcp_block_args.value_len;
    embed_u8 *out = ProfinetV.dcp_block_args.out;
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
    out[2] = (embed_u8)(value_len >> 8);
    out[3] = (embed_u8)value_len;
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

void protocore_profinet_dcp_parse_header(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *frame = ProfinetV.dcp_parse_header_args.frame;
    embed_word len = ProfinetV.dcp_parse_header_args.len;
    PnDcpHeader *out = ProfinetV.dcp_parse_header_args.out;

    if (!frame || !out || len < PN_DCP_HDR_LEN)
    {
        ProfinetV.ok = EMBED_FALSE;
        return;
    }
    out->frame_id = (embed_u16)((frame[0] << 8) | frame[1]);
    out->service_id = frame[2];
    out->service_type = frame[3];
    out->xid = ((embed_u32)frame[4] << 24) | ((embed_u32)frame[5] << 16) | ((embed_u32)frame[6] << 8) | frame[7];
    out->response_delay = (embed_u16)((frame[8] << 8) | frame[9]);
    out->data_length = (embed_u16)((frame[10] << 8) | frame[11]);
    ProfinetV.ok = EMBED_TRUE;
}

void protocore_profinet_dcp_walk(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *blocks = ProfinetV.dcp_walk_args.blocks;
    embed_word len = ProfinetV.dcp_walk_args.len;
    protocore_pn_dcp_block_cb cb = ProfinetV.dcp_walk_args.cb;
    void *arg = ProfinetV.dcp_walk_args.arg;

    embed_word off = 0;
    while (off + 4 <= len)
    {
        embed_u8 option = blocks[off];
        embed_u8 suboption = blocks[off + 1];
        embed_u16 blen = (embed_u16)((blocks[off + 2] << 8) | blocks[off + 3]);
        if (off + 4 + blen > len)
        {
            ProfinetV.ok = EMBED_FALSE;
            return;
        }
        if (cb)
        {
            cb(option, suboption, blen ? (blocks + off + 4) : EMBED_NULL, blen, arg);
        }
        embed_word adv = 4u + (embed_word)blen + (blen & 1u); // skip the even-pad filler
        off += adv;
    }
    ProfinetV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
ProfinetVars ProfinetV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PROFINET
