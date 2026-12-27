// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mbplus.c
 * @brief Modbus Plus HDLC token-bus frame codec (see mbplus.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_MBPLUS

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/mbplus/mbplus.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC16_X25

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_mbplus_crc(const uint8_t *work);

void protocore_mbplus_crc(const uint8_t *work)
{
    (void)work;
    const uint8_t *bytes = MbplusV.crc_args.bytes;
    embed_word len = MbplusV.crc_args.len;

    // CRC-16/X-25: poly 0x1021 reflected, init 0xFFFF, xorout 0xFFFF - cataloged as CRC-16/IBM-SDLC.
    CrcV.args.params = &PROTOCORE_CRC16_X25;
    CrcV.args.data = bytes;
    CrcV.args.len = len;
    Crc.compute(work);
    MbplusV.value = (uint16_t)CrcV.value;
}

void protocore_mbplus_build(const uint8_t *work)
{
    uint8_t address = MbplusV.build_args.address;
    uint8_t control = MbplusV.build_args.control;
    const uint8_t *payload = MbplusV.build_args.payload;
    embed_word payload_len = MbplusV.build_args.payload_len;
    uint8_t *out = MbplusV.build_args.out;
    embed_word cap = MbplusV.build_args.cap;

    if (!out || (payload_len && !payload) || address < 1 || address > MBPLUS_MAX_STATION)
    {
        MbplusV.n = 0;
        return;
    }
    embed_word n = 1 + 1 + 1 + payload_len + 2 + 1; // 7E addr ctrl payload CRClo CRChi 7E
    if (n > cap)
    {
        MbplusV.n = 0;
        return;
    }
    embed_word i = 0;
    out[i++] = MBPLUS_FLAG;
    embed_word body = i;
    out[i++] = address;
    out[i++] = control;
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = payload, .bytes = payload_len);
        i += payload_len;
    }
    MbplusV.crc_args.bytes = out + body;
    MbplusV.crc_args.len = (i - body);
    protocore_mbplus_crc(work);
    uint16_t crc = MbplusV.value; // over addr..last payload
    out[i++] = (uint8_t)crc;      // CRC low byte first
    out[i++] = (uint8_t)(crc >> 8);
    out[i++] = MBPLUS_FLAG;
    MbplusV.n = i;
}

void protocore_mbplus_parse(const uint8_t *work)
{
    const uint8_t *frame = MbplusV.parse_args.frame;
    embed_word len = MbplusV.parse_args.len;
    MbPlusFrame *out = MbplusV.parse_args.out;

    // Min: 7E addr ctrl CRClo CRChi 7E = 6 bytes.
    if (!frame || !out || len < 6)
    {
        MbplusV.ok = EMBED_FALSE;
        return;
    }
    if (frame[0] != MBPLUS_FLAG || frame[len - 1] != MBPLUS_FLAG)
    {
        MbplusV.ok = EMBED_FALSE;
        return;
    }
    // Body is frame[1 .. len-2), the CRC is the last 2 body bytes.
    embed_word body_end = len - 1;     // index of the trailing flag
    embed_word crc_pos = body_end - 2; // low byte of the CRC
    embed_word covered = crc_pos - 1;  // number of bytes (addr..payload) the CRC covers
    MbplusV.crc_args.bytes = frame + 1;
    MbplusV.crc_args.len = covered;
    protocore_mbplus_crc(work);
    uint16_t want = MbplusV.value;
    uint16_t got = (uint16_t)(frame[crc_pos] | (frame[crc_pos + 1] << 8));
    if (want != got)
    {
        MbplusV.ok = EMBED_FALSE;
        return;
    }
    out->address = frame[1];
    out->control = frame[2];
    out->payload = (covered > 2) ? (frame + 3) : NULL;
    out->payload_len = covered - 2; // minus addr + ctrl
    MbplusV.ok = EMBED_TRUE;
}

void protocore_mbplus_next_token(const uint8_t *work)
{
    (void)work;
    uint8_t current = MbplusV.next_token_args.current;
    uint8_t max_station = MbplusV.next_token_args.max_station;

    if (max_station < 1)
    {
        MbplusV.value = 1;
        return;
    }
    MbplusV.value = (current >= max_station) ? 1 : (uint8_t)(current + 1);
}

/** @brief The operands and the outcome. */
MbplusVars MbplusV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MBPLUS
