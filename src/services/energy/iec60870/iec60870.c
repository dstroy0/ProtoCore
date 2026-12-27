// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file iec60870.c
 * @brief IEC 60870-5-101 / -104 telecontrol codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_IEC60870

#include "memoria_operor/memoria_operor.h"
#include "services/energy/iec60870/iec60870.h"

#include "verba_scribo/verba_scribo.h" // verba_fractio.is_nan

// --- -104 APCI ---

EMBED_BEGIN_DECLS

embed_word protocore_iec104_build_i(uint8_t *buf, embed_word cap, uint16_t ns, uint16_t nr, const uint8_t *asdu,
                                    embed_word asdu_len)
{
    if (!buf || (asdu_len && !asdu) || asdu_len > 249) // APDU length octet maxes at 253 (= 4 + 249)
    {
        return 0;
    }
    embed_word total = IEC104_APCI_LEN + asdu_len;
    if (cap < total)
    {
        return 0;
    }
    buf[0] = IEC_START_104;
    buf[1] = (uint8_t)(4 + asdu_len);      // APDU length: 4 control octets + ASDU
    buf[2] = (uint8_t)((ns << 1) & 0xFEu); // I-format: bit0 of octet 1 is 0
    buf[3] = (uint8_t)((ns >> 7) & 0xFFu);
    buf[4] = (uint8_t)((nr << 1) & 0xFEu);
    buf[5] = (uint8_t)((nr >> 7) & 0xFFu);
    if (asdu_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 6, .src = asdu, .bytes = asdu_len);
    }
    return total;
}

embed_word protocore_iec104_build_s(uint8_t *buf, embed_word cap, uint16_t nr)
{
    if (!buf || cap < IEC104_APCI_LEN)
    {
        return 0;
    }
    buf[0] = IEC_START_104;
    buf[1] = 4;
    buf[2] = 0x01; // S-format
    buf[3] = 0x00;
    buf[4] = (uint8_t)((nr << 1) & 0xFEu);
    buf[5] = (uint8_t)((nr >> 7) & 0xFFu);
    return IEC104_APCI_LEN;
}

embed_word protocore_iec104_build_u(uint8_t *buf, embed_word cap, uint8_t u_cmd)
{
    if (!buf || cap < IEC104_APCI_LEN)
    {
        return 0;
    }
    buf[0] = IEC_START_104;
    buf[1] = 4;
    buf[2] = u_cmd; // U-format: bits 0-1 are 11 in every defined command
    buf[3] = 0x00;
    buf[4] = 0x00;
    buf[5] = 0x00;
    return IEC104_APCI_LEN;
}

embed_bool protocore_iec104_parse(const uint8_t *buf, embed_word len, Iec104Apci *out, embed_word *consumed)
{
    if (!buf || !out || len < 2 || buf[0] != IEC_START_104)
    {
        return EMBED_FALSE;
    }
    uint8_t L = buf[1];
    if (L < 4)
    {
        return EMBED_FALSE;
    }
    embed_word total = (embed_word)2 + L;
    if (len < total)
    {
        return EMBED_FALSE;
    }
    uint8_t c0 = buf[2];
    out->ns = 0;
    out->nr = 0;
    out->u_cmd = 0;
    out->asdu = NULL;
    out->asdu_len = 0;
    if ((c0 & 0x01u) == 0) // I-format
    {
        out->format = IEC104_I;
        out->ns = (uint16_t)((buf[2] >> 1) | ((uint16_t)buf[3] << 7));
        out->nr = (uint16_t)((buf[4] >> 1) | ((uint16_t)buf[5] << 7));
        out->asdu_len = (embed_word)(L - 4);
        out->asdu = out->asdu_len ? buf + 6 : NULL;
    }
    else if ((c0 & 0x03u) == 0x01u) // S-format
    {
        out->format = IEC104_S;
        out->nr = (uint16_t)((buf[4] >> 1) | ((uint16_t)buf[5] << 7));
    }
    else // U-format (bits 0-1 == 11)
    {
        out->format = IEC104_U;
        out->u_cmd = c0;
    }
    if (consumed)
    {
        *consumed = total;
    }
    return EMBED_TRUE;
}

// --- ASDU header + IOA ---

embed_word protocore_iec_asdu_build_header(uint8_t *buf, embed_word cap, const IecAsduHeader *h)
{
    if (!buf || !h || cap < 6)
    {
        return 0;
    }
    buf[0] = h->type_id;
    buf[1] = (uint8_t)((h->sq ? 0x80u : 0u) | (h->count & 0x7Fu)); // variable structure qualifier
    buf[2] = (uint8_t)((h->test ? 0x80u : 0u) | (h->negative ? 0x40u : 0u) | (h->cot & 0x3Fu));
    buf[3] = h->orig_addr;
    buf[4] = (uint8_t)(h->common_addr & 0xFFu); // common address, little-endian
    buf[5] = (uint8_t)((h->common_addr >> 8) & 0xFFu);
    return 6;
}

embed_bool protocore_iec_asdu_parse_header(const uint8_t *buf, embed_word len, IecAsduHeader *out, embed_word *consumed)
{
    if (!buf || !out || len < 6)
    {
        return EMBED_FALSE;
    }
    out->type_id = buf[0];
    out->sq = (buf[1] & 0x80u) != 0;
    out->count = (uint8_t)(buf[1] & 0x7Fu);
    out->test = (buf[2] & 0x80u) != 0;
    out->negative = (buf[2] & 0x40u) != 0;
    out->cot = (uint8_t)(buf[2] & 0x3Fu);
    out->orig_addr = buf[3];
    out->common_addr = (uint16_t)(buf[4] | ((uint16_t)buf[5] << 8));
    if (consumed)
    {
        *consumed = 6;
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_put_ioa(uint8_t *buf, embed_word cap, uint32_t ioa)
{
    if (!buf || cap < 3)
    {
        return 0;
    }
    buf[0] = (uint8_t)(ioa & 0xFFu);
    buf[1] = (uint8_t)((ioa >> 8) & 0xFFu);
    buf[2] = (uint8_t)((ioa >> 16) & 0xFFu);
    return 3;
}

uint32_t protocore_iec_get_ioa(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

// --- typed information objects ---

embed_word protocore_iec_io_build_sp(uint8_t *buf, embed_word cap, uint32_t ioa, embed_bool on, uint8_t quality)
{
    if (!buf || cap < 4)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    buf[3] = (uint8_t)((on ? 0x01u : 0u) | (quality & 0xF0u)); // SIQ: SPI (bit 0) + quality (bits 4..7)
    return 4;
}

embed_bool protocore_iec_io_parse_sp(const uint8_t *buf, embed_word len, uint32_t *ioa, embed_bool *on,
                                     uint8_t *quality)
{
    if (!buf || len < 4)
    {
        return EMBED_FALSE;
    }
    if (ioa)
    {
        *ioa = protocore_iec_get_ioa(buf);
    }
    if (on)
    {
        *on = (buf[3] & 0x01u) != 0;
    }
    if (quality)
    {
        *quality = (uint8_t)(buf[3] & 0xF0u);
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_float(uint8_t *buf, embed_word cap, uint32_t ioa, float value, uint8_t qds)
{
    if (!buf || cap < 8)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    uint32_t bits;
    // the IEEE-754 bit pattern, written little-endian (endian-safe)
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &value, .bytes = 4);
    buf[3] = (uint8_t)bits;
    buf[4] = (uint8_t)(bits >> 8);
    buf[5] = (uint8_t)(bits >> 16);
    buf[6] = (uint8_t)(bits >> 24);
    buf[7] = qds;
    return 8;
}

embed_bool protocore_iec_io_parse_float(const uint8_t *buf, embed_word len, uint32_t *ioa, float *value, uint8_t *qds)
{
    if (!buf || len < 8)
    {
        return EMBED_FALSE;
    }
    if (ioa)
    {
        *ioa = protocore_iec_get_ioa(buf);
    }
    if (value)
    {
        uint32_t bits =
            (uint32_t)buf[3] | ((uint32_t)buf[4] << 8) | ((uint32_t)buf[5] << 16) | ((uint32_t)buf[6] << 24);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = value, .src = &bits, .bytes = 4);
    }
    if (qds)
    {
        *qds = buf[7];
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_scaled(uint8_t *buf, embed_word cap, uint32_t ioa, int16_t value, uint8_t qds)
{
    if (!buf || cap < 6)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    uint16_t u = (uint16_t)value; // two's-complement wire form, little-endian
    buf[3] = (uint8_t)u;
    buf[4] = (uint8_t)(u >> 8);
    buf[5] = qds;
    return 6;
}

embed_bool protocore_iec_io_parse_scaled(const uint8_t *buf, embed_word len, uint32_t *ioa, int16_t *value,
                                         uint8_t *qds)
{
    if (!buf || len < 6)
    {
        return EMBED_FALSE;
    }
    if (ioa)
    {
        *ioa = protocore_iec_get_ioa(buf);
    }
    if (value)
    {
        *value = (int16_t)((uint16_t)buf[3] | ((uint16_t)buf[4] << 8));
    }
    if (qds)
    {
        *qds = buf[5];
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_normalized(uint8_t *buf, embed_word cap, uint32_t ioa, float value, uint8_t qds)
{
    if (!buf || cap < 6 ||
        EMBED_CALL(verba_fractio.is_nan, VerbaFractioCfg, .real = value)) // a NaN has no normalized form
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    // The clamp comes before the cast. C gives no result for a cast of a float past the integer type.
    float nva = value * 32768.0f;
    if (nva > 32767.0f)
    {
        nva = 32767.0f;
    }
    if (nva < -32768.0f)
    {
        nva = -32768.0f;
    }
    uint16_t u = (uint16_t)(int16_t)nva; // two's-complement wire form, little-endian
    buf[3] = (uint8_t)u;
    buf[4] = (uint8_t)(u >> 8);
    buf[5] = qds;
    return 6;
}

embed_bool protocore_iec_io_parse_normalized(const uint8_t *buf, embed_word len, uint32_t *ioa, float *value,
                                             uint8_t *qds)
{
    if (!buf || len < 6)
    {
        return EMBED_FALSE;
    }
    if (ioa)
    {
        *ioa = protocore_iec_get_ioa(buf);
    }
    if (value)
    {
        int16_t nva = (int16_t)((uint16_t)buf[3] | ((uint16_t)buf[4] << 8));
        *value = (float)nva / 32768.0f;
    }
    if (qds)
    {
        *qds = buf[5];
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_counter(uint8_t *buf, embed_word cap, uint32_t ioa, int32_t value, uint8_t seq)
{
    if (!buf || cap < 8)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    uint32_t u = (uint32_t)value; // two's-complement wire form, little-endian
    buf[3] = (uint8_t)u;
    buf[4] = (uint8_t)(u >> 8);
    buf[5] = (uint8_t)(u >> 16);
    buf[6] = (uint8_t)(u >> 24);
    buf[7] = seq; // sequence notation: SQ (bits 0..4) + CY / CA / IV
    return 8;
}

embed_bool protocore_iec_io_parse_counter(const uint8_t *buf, embed_word len, uint32_t *ioa, int32_t *value,
                                          uint8_t *seq)
{
    if (!buf || len < 8)
    {
        return EMBED_FALSE;
    }
    if (ioa)
    {
        *ioa = protocore_iec_get_ioa(buf);
    }
    if (value)
    {
        *value =
            (int32_t)((uint32_t)buf[3] | ((uint32_t)buf[4] << 8) | ((uint32_t)buf[5] << 16) | ((uint32_t)buf[6] << 24));
    }
    if (seq)
    {
        *seq = buf[7];
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_sc(uint8_t *buf, embed_word cap, uint32_t ioa, embed_bool on, embed_bool select)
{
    if (!buf || cap < 4)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    buf[3] = (uint8_t)((on ? IEC_SCO_ON : 0u) | (select ? IEC_SCO_SE : 0u)); // SCO: SCS (bit 0) + S/E (bit 7)
    return 4;
}

embed_bool protocore_iec_io_parse_sc(const uint8_t *buf, embed_word len, uint32_t *ioa, embed_bool *on,
                                     embed_bool *select)
{
    if (!buf || len < 4)
    {
        return EMBED_FALSE;
    }
    if (ioa)
    {
        *ioa = protocore_iec_get_ioa(buf);
    }
    if (on)
    {
        *on = (buf[3] & IEC_SCO_ON) != 0;
    }
    if (select)
    {
        *select = (buf[3] & IEC_SCO_SE) != 0;
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_dp(uint8_t *buf, embed_word cap, uint32_t ioa, uint8_t dpi, uint8_t quality)
{
    if (!buf || cap < 4)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    buf[3] = (uint8_t)((dpi & IEC_DP_MASK) | (quality & 0xF0u)); // DIQ: DPI (bits 0..1) + quality (bits 4..7)
    return 4;
}

embed_bool protocore_iec_io_parse_dp(const uint8_t *buf, embed_word len, uint32_t *ioa, uint8_t *dpi, uint8_t *quality)
{
    if (!buf || len < 4)
    {
        return EMBED_FALSE;
    }
    if (ioa)
    {
        *ioa = protocore_iec_get_ioa(buf);
    }
    if (dpi)
    {
        *dpi = (uint8_t)(buf[3] & IEC_DP_MASK);
    }
    if (quality)
    {
        *quality = (uint8_t)(buf[3] & 0xF0u);
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_dc(uint8_t *buf, embed_word cap, uint32_t ioa, uint8_t dcs, uint8_t qu,
                                     embed_bool select)
{
    if (!buf || cap < 4)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    // DCO: DCS (bits 0..1) + QU (bits 2..6) + S/E (bit 7).
    buf[3] = (uint8_t)((dcs & IEC_DP_MASK) | ((qu & IEC_DCO_QU_MASK) << IEC_DCO_QU_SHIFT) | (select ? IEC_DCO_SE : 0u));
    return 4;
}

embed_bool protocore_iec_io_parse_dc(const uint8_t *buf, embed_word len, uint32_t *ioa, uint8_t *dcs, uint8_t *qu,
                                     embed_bool *select)
{
    if (!buf || len < 4)
    {
        return EMBED_FALSE;
    }
    if (ioa)
    {
        *ioa = protocore_iec_get_ioa(buf);
    }
    if (dcs)
    {
        *dcs = (uint8_t)(buf[3] & IEC_DP_MASK);
    }
    if (qu)
    {
        *qu = (uint8_t)((buf[3] >> IEC_DCO_QU_SHIFT) & IEC_DCO_QU_MASK);
    }
    if (select)
    {
        *select = (buf[3] & IEC_DCO_SE) != 0;
    }
    return EMBED_TRUE;
}

// --- -101 FT1.2 link frames ---

static uint8_t sum8(const uint8_t *p, embed_word n)
{
    uint8_t s = 0;
    for (embed_word i = 0; i < n; i++)
    {
        s = (uint8_t)(s + p[i]);
    }
    return s;
}

embed_word protocore_iec101_build_fixed(uint8_t *buf, embed_word cap, uint8_t control, uint8_t addr)
{
    if (!buf || cap < 5)
    {
        return 0;
    }
    buf[0] = IEC_START_FIXED;
    buf[1] = control;
    buf[2] = addr;
    buf[3] = (uint8_t)(control + addr); // checksum over control + address
    buf[4] = IEC_STOP;
    return 5;
}

embed_word protocore_iec101_build_variable(uint8_t *buf, embed_word cap, uint8_t control, uint8_t addr,
                                           const uint8_t *asdu, uint8_t asdu_len)
{
    if (!buf || (asdu_len && !asdu) || asdu_len > 253)
    {
        return 0;
    }
    uint8_t L = (uint8_t)(2 + asdu_len); // L counts control + address + ASDU
    embed_word total = (embed_word)6 + L;
    if (cap < total)
    {
        return 0;
    }
    buf[0] = IEC_START_104; // 0x68
    buf[1] = L;
    buf[2] = L;
    buf[3] = IEC_START_104;
    buf[4] = control;
    buf[5] = addr;
    if (asdu_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 6, .src = asdu, .bytes = asdu_len);
    }
    buf[4 + L] = sum8(buf + 4, L); // checksum over control..end of ASDU
    buf[5 + L] = IEC_STOP;
    return total;
}

embed_bool protocore_iec101_parse(const uint8_t *buf, embed_word len, Iec101Frame *out, embed_word *consumed)
{
    if (!buf || !out || len < 1)
    {
        return EMBED_FALSE;
    }
    out->fixed = EMBED_FALSE;
    out->control = 0;
    out->addr = 0;
    out->asdu = NULL;
    out->asdu_len = 0;

    if (buf[0] == IEC_START_FIXED)
    {
        if (len < 5 || buf[4] != IEC_STOP || buf[3] != (uint8_t)(buf[1] + buf[2]))
        {
            return EMBED_FALSE;
        }
        out->fixed = EMBED_TRUE;
        out->control = buf[1];
        out->addr = buf[2];
        if (consumed)
        {
            *consumed = 5;
        }
        return EMBED_TRUE;
    }
    if (buf[0] == IEC_START_104)
    {
        if (len < 4)
        {
            return EMBED_FALSE;
        }
        uint8_t L = buf[1];
        if (L < 2 || buf[2] != L || buf[3] != IEC_START_104)
        {
            return EMBED_FALSE;
        }
        embed_word total = (embed_word)6 + L;
        if (len < total || buf[5 + L] != IEC_STOP || sum8(buf + 4, L) != buf[4 + L])
        {
            return EMBED_FALSE;
        }
        out->control = buf[4];
        out->addr = buf[5];
        out->asdu_len = (uint8_t)(L - 2);
        out->asdu = out->asdu_len ? buf + 6 : NULL;
        if (consumed)
        {
            *consumed = total;
        }
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IEC60870
