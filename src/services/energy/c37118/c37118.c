// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file c37118.c
 * @brief IEEE C37.118.2 synchrophasor frame builder + parser (pure, host-tested).
 */

#include "services/energy/c37118/c37118.h"
#include "memoria_operor/memoria_operor.h"

#if PROTOCORE_ENABLE_C37118

#include "endian/endian.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC16_IBM_3740

static uint8_t crc_work[16]; // the borrow an entry takes; Crc never reads it

EMBED_BEGIN_DECLS

uint16_t protocore_c37118_crc(const uint8_t *data, embed_word len)
{
    // IEEE C37.118 uses CRC-CCITT (poly 0x1021, init 0xFFFF, unreflected), cataloged as CRC-16/IBM-3740.
    CrcV.args.params = &PROTOCORE_CRC16_IBM_3740;
    CrcV.args.data = data;
    CrcV.args.len = len;
    Crc.compute(crc_work);
    return (uint16_t)CrcV.value;
}

embed_word protocore_c37118_build_frame(uint8_t *buf, embed_word cap, uint8_t type, uint8_t version, uint16_t idcode,
                                        uint32_t soc, uint32_t fracsec, const uint8_t *payload, embed_word payload_len)
{
    if (!buf || (payload_len && !payload))
    {
        return 0;
    }
    embed_word total = C37118_MIN_FRAME + payload_len; // 14 header + payload + 2 CHK
    if (total > 0xFFFF || total > cap)
    {
        return 0;
    }
    embed_word p = 0;
    buf[p++] = C37118_SYNC_LEADER;
    buf[p++] = (uint8_t)(((type & C37118_TYPE_MASK) << C37118_TYPE_SHIFT) | (version & C37118_VERSION_MASK));
    p += EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + p, .val = (uint16_t)total, .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + p, .val = idcode, .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + p, .val = soc, .width = MMGR_ENDIAN_32);
    p += EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + p, .val = fracsec, .width = MMGR_ENDIAN_32);
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = payload, .bytes = payload_len);
        p += payload_len;
    }
    uint16_t crc = protocore_c37118_crc(buf, p); // over everything before CHK
    p += EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + p, .val = crc, .width = MMGR_ENDIAN_16);
    return p;
}

embed_word protocore_c37118_build_command(uint8_t *buf, embed_word cap, uint16_t idcode, uint32_t soc, uint32_t fracsec,
                                          uint16_t cmd)
{
    uint8_t payload[2];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = payload, .val = cmd, .width = MMGR_ENDIAN_16);
    return protocore_c37118_build_frame(buf, cap, C37118_TYPE_CMD, C37118_VERSION_2011, idcode, soc, fracsec, payload,
                                        2);
}

embed_bool protocore_c37118_parse_frame(const uint8_t *buf, embed_word len, C37118Frame *out)
{
    if (!buf || !out || len < C37118_MIN_FRAME)
    {
        return EMBED_FALSE;
    }
    if (buf[0] != C37118_SYNC_LEADER)
    {
        return EMBED_FALSE;
    }
    uint16_t framesize = (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 2, .width = MMGR_ENDIAN_16);
    if (framesize < C37118_MIN_FRAME || framesize > len)
    {
        return EMBED_FALSE; // out of range / not fully buffered
    }
    uint16_t want = protocore_c37118_crc(buf, (embed_word)framesize - 2);
    uint16_t got =
        (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + framesize - 2, .width = MMGR_ENDIAN_16);
    if (want != got)
    {
        return EMBED_FALSE; // CHK mismatch
    }
    out->type = (uint8_t)((buf[1] >> C37118_TYPE_SHIFT) & C37118_TYPE_MASK);
    out->version = (uint8_t)(buf[1] & C37118_VERSION_MASK);
    out->framesize = framesize;
    out->idcode = (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 4, .width = MMGR_ENDIAN_16);
    out->soc = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 6, .width = MMGR_ENDIAN_32);
    out->fracsec = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + 10, .width = MMGR_ENDIAN_32);
    out->data = buf + 14;
    out->data_len = (embed_word)framesize - C37118_MIN_FRAME;
    return EMBED_TRUE;
}

embed_bool protocore_c37118_parse_command(const C37118Frame *f, uint16_t *cmd)
{
    if (!f || f->type != C37118_TYPE_CMD || f->data_len < 2)
    {
        return EMBED_FALSE;
    }
    if (cmd)
    {
        *cmd = (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = f->data, .width = MMGR_ENDIAN_16);
    }
    return EMBED_TRUE;
}

embed_bool protocore_c37118_decode_stat(const C37118Frame *f, C37118Stat *out)
{
    if (!f || !out || f->type != C37118_TYPE_DATA || f->data_len < 2)
    {
        return EMBED_FALSE;
    }
    // STAT is the first word of the data payload, big-endian
    uint16_t s = (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = f->data, .width = MMGR_ENDIAN_16);
    out->raw = s;
    out->data_valid = (s & 0x8000u) == 0;             // bit 15: 0 = valid
    out->pmu_error = (s & 0x4000u) != 0;              // bit 14
    out->in_sync = (s & 0x2000u) == 0;                // bit 13: 0 = in sync
    out->sorted_by_arrival = (s & 0x1000u) != 0;      // bit 12
    out->trigger = (s & 0x0800u) != 0;                // bit 11
    out->config_change = (s & 0x0400u) != 0;          // bit 10
    out->data_modified = (s & 0x0200u) != 0;          // bit 9
    out->time_quality = (uint8_t)((s >> 6) & 0x07u);  // bits 8-6
    out->unlocked_time = (uint8_t)((s >> 4) & 0x03u); // bits 5-4
    out->trigger_reason = (uint8_t)(s & 0x0Fu);       // bits 3-0
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_C37118
