// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dmx.c
 * @brief DMX512 + RDM (ANSI E1.20) codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DMX

#include "memoria_operor/memoria_operor.h"
#include "server/peripherals/dmx/dmx.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_dmx_rdm_checksum(const embed_u8 *work);

void protocore_dmx_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = DmxV.build_args.buf;
    embed_word cap = DmxV.build_args.cap;
    embed_u8 start_code = DmxV.build_args.start_code;
    const embed_u8 *channels = DmxV.build_args.channels;
    embed_u16 n = DmxV.build_args.n;

    if (!buf || n > DMX_MAX_CHANNELS || (n && !channels))
    {
        DmxV.n = 0;
        return;
    }
    embed_word total = (embed_word)1 + n;
    if (cap < total)
    {
        DmxV.n = 0;
        return;
    }
    buf[0] = start_code;
    if (n)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 1, .src = channels, .bytes = n);
    }
    DmxV.n = total;
}

void protocore_dmx_get_channel(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = DmxV.get_channel_args.buf;
    embed_word len = DmxV.get_channel_args.len;
    embed_u16 ch = DmxV.get_channel_args.ch;

    if (!buf || ch < 1 || ch > DMX_MAX_CHANNELS || (embed_word)ch >= len)
    {
        DmxV.u8 = 0;
        return; // slot ch lives at buf[ch] (buf[0] is the start code)
    }
    DmxV.u8 = buf[ch];
}

void protocore_dmx_rdm_uid(const embed_u8 *work)
{
    (void)work;
    embed_u16 manufacturer = DmxV.rdm_uid_args.manufacturer;
    embed_u32 device = DmxV.rdm_uid_args.device;

    DmxV.uid = ((embed_u64)manufacturer << 32) | device;
}

void protocore_dmx_rdm_checksum(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = DmxV.rdm_checksum_args.buf;
    embed_word len = DmxV.rdm_checksum_args.len;

    embed_u16 s = 0;
    for (embed_word i = 0; i < len; i++)
    {
        s = (embed_u16)(s + buf[i]);
    }
    DmxV.checksum = s;
}

// Write a 48-bit UID big-endian (manufacturer high).
static void put_uid(embed_u8 *p, embed_u64 uid)
{
    p[0] = (embed_u8)(uid >> 40);
    p[1] = (embed_u8)(uid >> 32);
    p[2] = (embed_u8)(uid >> 24);
    p[3] = (embed_u8)(uid >> 16);
    p[4] = (embed_u8)(uid >> 8);
    p[5] = (embed_u8)uid;
}

static embed_u64 get_uid(const embed_u8 *p)
{
    return ((embed_u64)p[0] << 40) | ((embed_u64)p[1] << 32) | ((embed_u64)p[2] << 24) | ((embed_u64)p[3] << 16) |
           ((embed_u64)p[4] << 8) | (embed_u64)p[5];
}

void protocore_dmx_rdm_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = DmxV.rdm_build_args.buf;
    embed_word cap = DmxV.rdm_build_args.cap;
    const RdmPacket *p = DmxV.rdm_build_args.p;
    const embed_u8 *pdata = DmxV.rdm_build_args.pdata;
    embed_u8 pdl = DmxV.rdm_build_args.pdl;

    if (!buf || !p || (pdl && !pdata))
    {
        DmxV.n = 0;
        return;
    }
    embed_u8 ml = (embed_u8)(24 + pdl); // message length: SC..end of parameter data (excludes checksum)
    embed_word total = (embed_word)ml + 2;
    if (cap < total)
    {
        DmxV.n = 0;
        return;
    }
    buf[0] = RDM_SC;
    buf[1] = RDM_SUB_SC;
    buf[2] = ml;
    put_uid(buf + 3, p->dest_uid);
    put_uid(buf + 9, p->src_uid);
    buf[15] = p->tn;
    buf[16] = p->port_id;
    buf[17] = p->msg_count;
    buf[18] = (embed_u8)(p->sub_device >> 8); // sub-device, big-endian
    buf[19] = (embed_u8)p->sub_device;
    buf[20] = p->cc;
    buf[21] = (embed_u8)(p->pid >> 8); // PID, big-endian
    buf[22] = (embed_u8)p->pid;
    buf[23] = pdl;
    if (pdl)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 24, .src = pdata, .bytes = pdl);
    }
    DmxV.rdm_checksum_args.buf = buf;
    DmxV.rdm_checksum_args.len = ml;
    protocore_dmx_rdm_checksum(work);
    embed_u16 cs = DmxV.checksum; // checksum over SC..end of parameter data
    buf[ml] = (embed_u8)(cs >> 8);
    buf[ml + 1] = (embed_u8)cs;
    DmxV.n = total;
}

void protocore_dmx_rdm_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = DmxV.rdm_parse_args.buf;
    embed_word len = DmxV.rdm_parse_args.len;
    RdmPacket *out = DmxV.rdm_parse_args.out;
    embed_word *consumed = DmxV.rdm_parse_args.consumed;

    if (!buf || !out || len < RDM_OVERHEAD)
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }
    if (buf[0] != RDM_SC || buf[1] != RDM_SUB_SC)
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 ml = buf[2];
    if (ml < 24)
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 pdl = buf[23];
    if (ml != (embed_u8)(24 + pdl))
    {
        DmxV.ok = EMBED_FALSE;
        return; // message length must match the declared PDL
    }
    embed_word total = (embed_word)ml + 2;
    if (len < total)
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }
    embed_u16 cs = (embed_u16)((buf[ml] << 8) | buf[ml + 1]);
    DmxV.rdm_checksum_args.buf = buf;
    DmxV.rdm_checksum_args.len = ml;
    protocore_dmx_rdm_checksum(work);
    if (cs != DmxV.checksum)
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }

    out->dest_uid = get_uid(buf + 3);
    out->src_uid = get_uid(buf + 9);
    out->tn = buf[15];
    out->port_id = buf[16];
    out->msg_count = buf[17];
    out->sub_device = (embed_u16)((buf[18] << 8) | buf[19]);
    out->cc = buf[20];
    out->pid = (embed_u16)((buf[21] << 8) | buf[22]);
    out->pdl = pdl;
    out->pdata = pdl ? buf + 24 : EMBED_NULL;
    if (consumed)
    {
        *consumed = total;
    }
    DmxV.ok = EMBED_TRUE;
}

void protocore_dmx_rdm_decode_disc_response(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = DmxV.rdm_decode_disc_response_args.buf;
    embed_word len = DmxV.rdm_decode_disc_response_args.len;
    embed_u64 *uid = DmxV.rdm_decode_disc_response_args.uid;

    if (!buf || !uid)
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }
    // Skip the optional preamble (up to 7 octets of 0xFE), then require the 0xAA separator.
    embed_word p = 0;
    while (p < len && p < 7 && buf[p] == 0xFE)
    {
        p++;
    }
    if (p >= len || buf[p] != 0xAA)
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }
    p++;
    if (len - p < 16) // 12 encoded UID octets + 4 encoded checksum octets
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }
    const embed_u8 *euid = buf + p;
    // The checksum is the 16-bit additive sum of the 12 encoded UID octets.
    embed_u16 sum = 0;
    for (int i = 0; i < 12; i++)
    {
        sum = (embed_u16)(sum + euid[i]);
    }
    embed_u8 csum_hi = (embed_u8)(euid[12] & euid[13]); // AND the two encoded copies to recover the octet
    embed_u8 csum_lo = (embed_u8)(euid[14] & euid[15]);
    if ((embed_u16)(((embed_u16)csum_hi << 8) | csum_lo) != sum)
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }
    // Recover the 6 UID octets (MSB first); each is the AND of its 0xAA / 0x55 encoded copies.
    embed_u64 u = 0;
    for (int i = 0; i < 6; i++)
    {
        u = (u << 8) | (embed_u8)(euid[i * 2] & euid[i * 2 + 1]);
    }
    *uid = u;
    DmxV.ok = EMBED_TRUE;
}

void protocore_dmx_rdm_build_disc_response(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = DmxV.rdm_build_disc_response_args.buf;
    embed_word cap = DmxV.rdm_build_disc_response_args.cap;
    embed_u64 uid = DmxV.rdm_build_disc_response_args.uid;
    embed_u8 preamble_len = DmxV.rdm_build_disc_response_args.preamble_len;

    if (!buf || preamble_len > 7) // E1.20 allows 0..7 preamble octets
    {
        DmxV.n = 0;
        return;
    }
    embed_word total = (embed_word)preamble_len + 1 + 16; // preamble + 0xAA separator + 12 UID + 4 checksum octets
    if (cap < total)
    {
        DmxV.n = 0;
        return;
    }
    embed_word p = 0;
    for (embed_u8 i = 0; i < preamble_len; i++)
    {
        buf[p++] = 0xFE;
    }
    buf[p++] = 0xAA;
    // Encode the 6 UID octets (MSB first): each byte b -> (b | 0xAA), (b | 0x55); sum the encoded octets.
    embed_u16 sum = 0;
    for (int i = 0; i < 6; i++)
    {
        embed_u8 b = (embed_u8)(uid >> (8 * (5 - i)));
        embed_u8 e0 = (embed_u8)(b | 0xAA);
        embed_u8 e1 = (embed_u8)(b | 0x55);
        buf[p++] = e0;
        buf[p++] = e1;
        sum = (embed_u16)(sum + e0 + e1);
    }
    embed_u8 csum_hi = (embed_u8)(sum >> 8);
    embed_u8 csum_lo = (embed_u8)(sum & 0xFF);
    buf[p++] = (embed_u8)(csum_hi | 0xAA);
    buf[p++] = (embed_u8)(csum_hi | 0x55);
    buf[p++] = (embed_u8)(csum_lo | 0xAA);
    buf[p++] = (embed_u8)(csum_lo | 0x55);
    DmxV.n = p;
}

void protocore_dmx_rdm_build_device_info(const embed_u8 *work)
{
    (void)work;
    embed_u8 *pdata = DmxV.rdm_build_device_info_args.pdata;
    embed_word cap = DmxV.rdm_build_device_info_args.cap;
    const RdmDeviceInfo *info = DmxV.rdm_build_device_info_args.info;

    if (!pdata || !info || cap < PROTOCORE_RDM_DEVICE_INFO_PDL)
    {
        DmxV.n = 0;
        return;
    }
    pdata[0] = info->proto_major;
    pdata[1] = info->proto_minor;
    pdata[2] = (embed_u8)(info->device_model_id >> 8); // all multi-octet fields big-endian
    pdata[3] = (embed_u8)info->device_model_id;
    pdata[4] = (embed_u8)(info->product_category >> 8);
    pdata[5] = (embed_u8)info->product_category;
    pdata[6] = (embed_u8)(info->software_version_id >> 24);
    pdata[7] = (embed_u8)(info->software_version_id >> 16);
    pdata[8] = (embed_u8)(info->software_version_id >> 8);
    pdata[9] = (embed_u8)info->software_version_id;
    pdata[10] = (embed_u8)(info->dmx_footprint >> 8);
    pdata[11] = (embed_u8)info->dmx_footprint;
    pdata[12] = info->current_personality;
    pdata[13] = info->personality_count;
    pdata[14] = (embed_u8)(info->dmx_start_address >> 8);
    pdata[15] = (embed_u8)info->dmx_start_address;
    pdata[16] = (embed_u8)(info->sub_device_count >> 8);
    pdata[17] = (embed_u8)info->sub_device_count;
    pdata[18] = info->sensor_count;
    DmxV.n = PROTOCORE_RDM_DEVICE_INFO_PDL;
}

void protocore_dmx_rdm_parse_device_info(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *pdata = DmxV.rdm_parse_device_info_args.pdata;
    embed_u8 pdl = DmxV.rdm_parse_device_info_args.pdl;
    RdmDeviceInfo *out = DmxV.rdm_parse_device_info_args.out;

    if (!pdata || !out || pdl < PROTOCORE_RDM_DEVICE_INFO_PDL)
    {
        DmxV.ok = EMBED_FALSE;
        return;
    }
    out->proto_major = pdata[0];
    out->proto_minor = pdata[1];
    out->device_model_id = (embed_u16)((pdata[2] << 8) | pdata[3]);
    out->product_category = (embed_u16)((pdata[4] << 8) | pdata[5]);
    out->software_version_id =
        ((embed_u32)pdata[6] << 24) | ((embed_u32)pdata[7] << 16) | ((embed_u32)pdata[8] << 8) | (embed_u32)pdata[9];
    out->dmx_footprint = (embed_u16)((pdata[10] << 8) | pdata[11]);
    out->current_personality = pdata[12];
    out->personality_count = pdata[13];
    out->dmx_start_address = (embed_u16)((pdata[14] << 8) | pdata[15]);
    out->sub_device_count = (embed_u16)((pdata[16] << 8) | pdata[17]);
    out->sensor_count = pdata[18];
    DmxV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
DmxVars DmxV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DMX
