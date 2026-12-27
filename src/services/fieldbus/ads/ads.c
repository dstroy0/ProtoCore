// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ads.c
 * @brief Beckhoff ADS / AMS builder + parser (pure, host-tested). All fields little-endian.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_ADS

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/ads/ads.h"

#include "endian/endian.h"

EMBED_BEGIN_DECLS

// Write the AMS/TCP header (with the final total length) + the 32-octet AMS header. The caller appends the
// payload: `fixed_len` octets of fields, then `data_len` octets of data. Returns ADS_HDR_LEN, or 0 if too small.
static embed_word write_header(embed_u8 *buf, embed_word cap, const AdsRequest *r, AdsCommand cmd, embed_u32 fixed_len,
                               embed_u32 data_len)
{
    if (!buf || !r || cap < (embed_word)ADS_HDR_LEN + fixed_len)
    {
        return 0;
    }
    // The caller gives the data length. A sum with it can wrap in 32 bits, and the difference cannot.
    if (data_len > cap - (embed_word)ADS_HDR_LEN - fixed_len)
    {
        return 0;
    }
    const embed_u32 payload_len = fixed_len + data_len; // cbData
    embed_word p = 0;
    // AMS/TCP header: reserved(2) + length(4). length covers the AMS header + payload.
    buf[p++] = 0x00;
    buf[p++] = 0x00;
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = (embed_u32)ADS_AMS_HDR_LEN + payload_len,
                    .width = MMGR_ENDIAN_32);
    // AMS header.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = r->target.net_id, .bytes = ADS_NET_ID_LEN);
    p += ADS_NET_ID_LEN;
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = r->target.port, .width = MMGR_ENDIAN_16);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = r->source.net_id, .bytes = ADS_NET_ID_LEN);
    p += ADS_NET_ID_LEN;
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = r->source.port, .width = MMGR_ENDIAN_16);
    // wire byte in
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = (embed_u16)cmd, .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = ADS_STATE_REQUEST, .width = MMGR_ENDIAN_16);
    // cbData
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = payload_len, .width = MMGR_ENDIAN_32);
    // error code (0 on a request)
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = 0, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = r->invoke_id, .width = MMGR_ENDIAN_32);
    return p; // == ADS_HDR_LEN
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_ads_build_read_device_info(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = AdsV.build_read_device_info_args.buf;
    embed_word cap = AdsV.build_read_device_info_args.cap;
    const AdsRequest *r = AdsV.build_read_device_info_args.r;

    AdsV.n = write_header(buf, cap, r, ADS_COMMAND_READ_DEVICE_INFO, 0, 0);
}

void protocore_ads_build_read_state(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = AdsV.build_read_state_args.buf;
    embed_word cap = AdsV.build_read_state_args.cap;
    const AdsRequest *r = AdsV.build_read_state_args.r;

    AdsV.n = write_header(buf, cap, r, ADS_COMMAND_READ_STATE, 0, 0);
}

void protocore_ads_build_read(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = AdsV.build_read_args.buf;
    embed_word cap = AdsV.build_read_args.cap;
    const AdsRequest *r = AdsV.build_read_args.r;
    embed_u32 index_group = AdsV.build_read_args.index_group;
    embed_u32 index_offset = AdsV.build_read_args.index_offset;
    embed_u32 read_len = AdsV.build_read_args.read_len;

    embed_word p = write_header(buf, cap, r, ADS_COMMAND_READ, 12, 0);
    if (!p)
    {
        AdsV.n = 0;
        return;
    }
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = index_group, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = index_offset, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = read_len, .width = MMGR_ENDIAN_32);
    AdsV.n = p;
}

void protocore_ads_build_write(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = AdsV.build_write_args.buf;
    embed_word cap = AdsV.build_write_args.cap;
    const AdsRequest *r = AdsV.build_write_args.r;
    embed_u32 index_group = AdsV.build_write_args.index_group;
    embed_u32 index_offset = AdsV.build_write_args.index_offset;
    const embed_u8 *data = AdsV.build_write_args.data;
    embed_u32 len = AdsV.build_write_args.len;

    if (len && !data)
    {
        AdsV.n = 0;
        return;
    }
    embed_word p = write_header(buf, cap, r, ADS_COMMAND_WRITE, 12, len);
    if (!p)
    {
        AdsV.n = 0;
        return;
    }
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = index_group, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = index_offset, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = len, .width = MMGR_ENDIAN_32);
    if (len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = data, .bytes = len);
        p += len;
    }
    AdsV.n = p;
}

void protocore_ads_build_read_write(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = AdsV.build_read_write_args.buf;
    embed_word cap = AdsV.build_read_write_args.cap;
    const AdsRequest *r = AdsV.build_read_write_args.r;
    embed_u32 index_group = AdsV.build_read_write_args.index_group;
    embed_u32 index_offset = AdsV.build_read_write_args.index_offset;
    embed_u32 read_len = AdsV.build_read_write_args.read_len;
    const embed_u8 *write_data = AdsV.build_read_write_args.write_data;
    embed_u32 write_len = AdsV.build_read_write_args.write_len;

    if (write_len && !write_data)
    {
        AdsV.n = 0;
        return;
    }
    embed_word p = write_header(buf, cap, r, ADS_COMMAND_READ_WRITE, 16, write_len);
    if (!p)
    {
        AdsV.n = 0;
        return;
    }
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = index_group, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = index_offset, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = read_len, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = write_len, .width = MMGR_ENDIAN_32);
    if (write_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = write_data, .bytes = write_len);
        p += write_len;
    }
    AdsV.n = p;
}

void protocore_ads_build_write_control(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = AdsV.build_write_control_args.buf;
    embed_word cap = AdsV.build_write_control_args.cap;
    const AdsRequest *r = AdsV.build_write_control_args.r;
    embed_u16 protocore_ads_state = AdsV.build_write_control_args.protocore_ads_state;
    embed_u16 device_state = AdsV.build_write_control_args.device_state;
    const embed_u8 *data = AdsV.build_write_control_args.data;
    embed_u32 len = AdsV.build_write_control_args.len;

    if (len && !data)
    {
        AdsV.n = 0;
        return;
    }
    embed_word p = write_header(buf, cap, r, ADS_COMMAND_WRITE_CONTROL, 8, len);
    if (!p)
    {
        AdsV.n = 0;
        return;
    }
    p +=
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = protocore_ads_state, .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = device_state, .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = len, .width = MMGR_ENDIAN_32);
    if (len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = data, .bytes = len);
        p += len;
    }
    AdsV.n = p;
}

void protocore_ads_build_add_notification(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = AdsV.build_add_notification_args.buf;
    embed_word cap = AdsV.build_add_notification_args.cap;
    const AdsRequest *r = AdsV.build_add_notification_args.r;
    embed_u32 index_group = AdsV.build_add_notification_args.index_group;
    embed_u32 index_offset = AdsV.build_add_notification_args.index_offset;
    embed_u32 length = AdsV.build_add_notification_args.length;
    AdsTransMode mode = AdsV.build_add_notification_args.mode;
    embed_u32 max_delay = AdsV.build_add_notification_args.max_delay;
    embed_u32 cycle_time = AdsV.build_add_notification_args.cycle_time;

    // IndexGroup + IndexOffset + Length + TransMode + MaxDelay + CycleTime + Reserved(16) = 40.
    embed_word p = write_header(buf, cap, r, ADS_COMMAND_ADD_NOTIFICATION, 40, 0);
    if (!p)
    {
        AdsV.n = 0;
        return;
    }
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = index_group, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = index_offset, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = length, .width = MMGR_ENDIAN_32);
    // wire byte in
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = (embed_u32)mode, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = max_delay, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = cycle_time, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = buf + p, .val = 0, .bytes = 16); // reserved
    p += 16;
    AdsV.n = p;
}

void protocore_ads_build_del_notification(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = AdsV.build_del_notification_args.buf;
    embed_word cap = AdsV.build_del_notification_args.cap;
    const AdsRequest *r = AdsV.build_del_notification_args.r;
    embed_u32 notification_handle = AdsV.build_del_notification_args.notification_handle;

    embed_word p = write_header(buf, cap, r, ADS_COMMAND_DEL_NOTIFICATION, 4, 0);
    if (!p)
    {
        AdsV.n = 0;
        return;
    }
    p +=
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = notification_handle, .width = MMGR_ENDIAN_32);
    AdsV.n = p;
}

void protocore_ads_parse_ams_header(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = AdsV.parse_ams_header_args.buf;
    embed_word len = AdsV.parse_ams_header_args.len;
    AdsAmsHeader *out = AdsV.parse_ams_header_args.out;

    if (!buf || !out || len < (embed_word)ADS_HDR_LEN)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    if (buf[0] != 0x00 || buf[1] != 0x00) // AMS/TCP reserved
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    // AMS header + payload
    embed_u32 frame_len =
        (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 2, .width = MMGR_ENDIAN_32);
    if (frame_len < (embed_u32)ADS_AMS_HDR_LEN)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
    if (frame_len > len - (embed_word)ADS_AMSTCP_HDR_LEN)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    const embed_u8 *a = buf + ADS_AMSTCP_HDR_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->target.net_id, .src = a, .bytes = ADS_NET_ID_LEN);
    out->target.port = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = a + 6, .width = MMGR_ENDIAN_16);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->source.net_id, .src = a + 8, .bytes = ADS_NET_ID_LEN);
    out->source.port = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = a + 14, .width = MMGR_ENDIAN_16);
    // wire byte out
    out->cmd =
        (AdsCommand)(embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = a + 16, .width = MMGR_ENDIAN_16);
    out->state_flags = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = a + 18, .width = MMGR_ENDIAN_16);
    out->data_len = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = a + 20, .width = MMGR_ENDIAN_32);
    out->error_code = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = a + 24, .width = MMGR_ENDIAN_32);
    out->invoke_id = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = a + 28, .width = MMGR_ENDIAN_32);
    // cbData must fit inside the frame the AMS/TCP length promised.
    if (out->data_len > frame_len - (embed_u32)ADS_AMS_HDR_LEN)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    out->data = a + ADS_AMS_HDR_LEN;
    AdsV.ok = EMBED_TRUE;
}

void protocore_ads_parse_read(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = AdsV.parse_read_args.data;
    embed_word data_len = AdsV.parse_read_args.data_len;
    AdsReadResult *out = AdsV.parse_read_args.out;

    if (!data || !out || data_len < 8)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    out->result = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data, .width = MMGR_ENDIAN_32);
    out->len = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + 4, .width = MMGR_ENDIAN_32);
    if (out->len > data_len - 8u)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    out->data = data + 8;
    AdsV.ok = EMBED_TRUE;
}

void protocore_ads_parse_result(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = AdsV.parse_result_args.data;
    embed_word data_len = AdsV.parse_result_args.data_len;
    embed_u32 *result = AdsV.parse_result_args.result;

    if (!data || !result || data_len < 4)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    *result = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data, .width = MMGR_ENDIAN_32);
    AdsV.ok = EMBED_TRUE;
}

void protocore_ads_parse_read_state(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = AdsV.parse_read_state_args.data;
    embed_word data_len = AdsV.parse_read_state_args.data_len;
    AdsReadStateResult *out = AdsV.parse_read_state_args.out;

    if (!data || !out || data_len < 8)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    out->result = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data, .width = MMGR_ENDIAN_32);
    out->protocore_ads_state =
        (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + 4, .width = MMGR_ENDIAN_16);
    out->device_state = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + 6, .width = MMGR_ENDIAN_16);
    AdsV.ok = EMBED_TRUE;
}

void protocore_ads_parse_read_device_info(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = AdsV.parse_read_device_info_args.data;
    embed_word data_len = AdsV.parse_read_device_info_args.data_len;
    AdsDeviceInfo *out = AdsV.parse_read_device_info_args.out;

    if (!data || !out || data_len < 4 + 4 + ADS_DEVICE_NAME_LEN)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    out->result = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data, .width = MMGR_ENDIAN_32);
    out->version_major = data[4];
    out->version_minor = data[5];
    out->version_build =
        (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + 6, .width = MMGR_ENDIAN_16);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->device_name, .src = data + 8, .bytes = ADS_DEVICE_NAME_LEN);
    out->device_name[ADS_DEVICE_NAME_LEN] = '\0'; // the field can have no NUL
    AdsV.ok = EMBED_TRUE;
}

void protocore_ads_parse_add_notification(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = AdsV.parse_add_notification_args.data;
    embed_word data_len = AdsV.parse_add_notification_args.data_len;
    embed_u32 *result = AdsV.parse_add_notification_args.result;
    embed_u32 *handle = AdsV.parse_add_notification_args.handle;

    if (!data || !result || !handle || data_len < 8)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    *result = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data, .width = MMGR_ENDIAN_32);
    *handle = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + 4, .width = MMGR_ENDIAN_32);
    AdsV.ok = EMBED_TRUE;
}

void protocore_ads_parse_notification(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = AdsV.parse_notification_args.data;
    embed_word data_len = AdsV.parse_notification_args.data_len;
    AdsNotificationSampleFn on_sample = AdsV.parse_notification_args.on_sample;
    void *user = AdsV.parse_notification_args.user;

    // Length(4) + Stamps(4), then per stamp: Timestamp(8) + Samples(4) + samples.
    if (!data || !on_sample || data_len < 8)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    // octets after this field
    embed_u32 length = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data, .width = MMGR_ENDIAN_32);
    embed_u32 stamps = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + 4, .width = MMGR_ENDIAN_32);
    if (length > data_len - 4u)
    {
        AdsV.ok = EMBED_FALSE;
        return;
    }
    embed_word p = 8;
    for (embed_u32 s = 0; s < stamps; s++)
    {
        if (p + 12 > data_len) // timestamp(8) + samples(4)
        {
            AdsV.ok = EMBED_FALSE;
            return;
        }
        embed_u64 timestamp = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + p, .width = MMGR_ENDIAN_64);
        embed_u32 samples =
            (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + p + 8, .width = MMGR_ENDIAN_32);
        p += 12;
        for (embed_u32 i = 0; i < samples; i++)
        {
            if (p + 8 > data_len) // handle(4) + size(4)
            {
                AdsV.ok = EMBED_FALSE;
                return;
            }
            embed_u32 handle =
                (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + p, .width = MMGR_ENDIAN_32);
            embed_u32 size =
                (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = data + p + 4, .width = MMGR_ENDIAN_32);
            p += 8;
            if (size > data_len - p)
            {
                AdsV.ok = EMBED_FALSE;
                return;
            }
            on_sample(handle, data + p, size, timestamp, user);
            p += size;
        }
    }
    AdsV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
AdsVars AdsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ADS
