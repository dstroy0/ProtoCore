// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rawl2.c
 * @brief Raw Layer-2 Ethernet frame codec (see rawl2.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_RAWL2

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/rawl2/rawl2.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC32_ISO_HDLC

EMBED_BEGIN_DECLS

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_rawl2_build(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *dst = Rawl2V.build_args.dst;
    const embed_u8 *src = Rawl2V.build_args.src;
    embed_u16 ethertype = Rawl2V.build_args.ethertype;
    const embed_u8 *payload = Rawl2V.build_args.payload;
    embed_word payload_len = Rawl2V.build_args.payload_len;
    embed_u8 *out = Rawl2V.build_args.out;
    embed_word cap = Rawl2V.build_args.cap;

    if (!dst || !src || !out || (payload_len && !payload))
    {
        Rawl2V.n = 0;
        return;
    }
    embed_word n = ETH_HDR_LEN + payload_len;
    if (n > cap)
    {
        Rawl2V.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = dst, .bytes = ETH_ALEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + ETH_ALEN, .src = src, .bytes = ETH_ALEN);
    out[12] = (embed_u8)(ethertype >> 8);
    out[13] = (embed_u8)ethertype;
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + ETH_HDR_LEN, .src = payload, .bytes = payload_len);
    }
    Rawl2V.n = n;
}

void protocore_rawl2_build_vlan(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *dst = Rawl2V.build_vlan_args.dst;
    const embed_u8 *src = Rawl2V.build_vlan_args.src;
    embed_u8 pcp = Rawl2V.build_vlan_args.pcp;
    embed_bool dei = Rawl2V.build_vlan_args.dei;
    embed_u16 vid = Rawl2V.build_vlan_args.vid;
    embed_u16 ethertype = Rawl2V.build_vlan_args.ethertype;
    const embed_u8 *payload = Rawl2V.build_vlan_args.payload;
    embed_word payload_len = Rawl2V.build_vlan_args.payload_len;
    embed_u8 *out = Rawl2V.build_vlan_args.out;
    embed_word cap = Rawl2V.build_vlan_args.cap;

    if (!dst || !src || !out || (payload_len && !payload))
    {
        Rawl2V.n = 0;
        return;
    }
    embed_word n = ETH_VLAN_HDR_LEN + payload_len;
    if (n > cap)
    {
        Rawl2V.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = dst, .bytes = ETH_ALEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + ETH_ALEN, .src = src, .bytes = ETH_ALEN);
    out[12] = (embed_u8)(ETH_TPID_8021Q >> 8);
    out[13] = (embed_u8)ETH_TPID_8021Q;
    embed_u16 tci = (embed_u16)(((pcp & 0x7) << 13) | ((dei ? 1 : 0) << 12) | (vid & 0x0FFF));
    out[14] = (embed_u8)(tci >> 8);
    out[15] = (embed_u8)tci;
    out[16] = (embed_u8)(ethertype >> 8);
    out[17] = (embed_u8)ethertype;
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + ETH_VLAN_HDR_LEN, .src = payload, .bytes = payload_len);
    }
    Rawl2V.n = n;
}

void protocore_rawl2_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *frame = Rawl2V.parse_args.frame;
    embed_word len = Rawl2V.parse_args.len;
    EthFrame *out = Rawl2V.parse_args.out;

    if (!frame || !out || len < ETH_HDR_LEN)
    {
        Rawl2V.ok = EMBED_FALSE;
        return;
    }
    out->dst = frame;
    out->src = frame + ETH_ALEN;
    embed_u16 et = (embed_u16)((frame[12] << 8) | frame[13]);
    if (et == ETH_TPID_8021Q)
    {
        if (len < ETH_VLAN_HDR_LEN)
        {
            Rawl2V.ok = EMBED_FALSE;
            return;
        }
        embed_u16 tci = (embed_u16)((frame[14] << 8) | frame[15]);
        out->vlan = EMBED_TRUE;
        out->pcp = (embed_u8)((tci >> 13) & 0x7);
        out->vid = (embed_u16)(tci & 0x0FFF);
        out->ethertype = (embed_u16)((frame[16] << 8) | frame[17]);
        out->payload = frame + ETH_VLAN_HDR_LEN;
        out->payload_len = len - ETH_VLAN_HDR_LEN;
    }
    else
    {
        out->vlan = EMBED_FALSE;
        out->pcp = 0;
        out->vid = 0;
        out->ethertype = et;
        out->payload = frame + ETH_HDR_LEN;
        out->payload_len = len - ETH_HDR_LEN;
    }
    Rawl2V.ok = EMBED_TRUE;
}

void protocore_rawl2_fcs(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *bytes = Rawl2V.fcs_args.bytes;
    embed_word len = Rawl2V.fcs_args.len;

    // CRC-32/ISO-HDLC (the Ethernet FCS): reflected poly 0xEDB88320, init/xorout 0xFFFFFFFF.
    CrcV.args.params = &PROTOCORE_CRC32_ISO_HDLC;
    CrcV.args.data = bytes;
    CrcV.args.len = len;
    Crc.compute(work);
    Rawl2V.u32 = CrcV.value;
}

/** @brief The operands and the outcome. */
Rawl2Vars Rawl2V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_RAWL2
