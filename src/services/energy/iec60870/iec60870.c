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

embed_word protocore_iec104_build_i(embed_u8 *buf, embed_word cap, embed_u16 ns, embed_u16 nr, const embed_u8 *asdu,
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
    buf[1] = (embed_u8)(4 + asdu_len);                 // APDU length: 4 control octets + ASDU
    buf[2] = (embed_u8)(((embed_u32)ns << 1) & 0xFEu); // I-format: bit0 of octet 1 is 0
    buf[3] = (embed_u8)((ns >> 7) & 0xFFu);
    buf[4] = (embed_u8)(((embed_u32)nr << 1) & 0xFEu);
    buf[5] = (embed_u8)((nr >> 7) & 0xFFu);
    if (asdu_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 6, .src = asdu, .bytes = asdu_len);
    }
    return total;
}

embed_word protocore_iec104_build_s(embed_u8 *buf, embed_word cap, embed_u16 nr)
{
    if (!buf || cap < IEC104_APCI_LEN)
    {
        return 0;
    }
    buf[0] = IEC_START_104;
    buf[1] = 4;
    buf[2] = 0x01; // S-format
    buf[3] = 0x00;
    buf[4] = (embed_u8)(((embed_u32)nr << 1) & 0xFEu);
    buf[5] = (embed_u8)((nr >> 7) & 0xFFu);
    return IEC104_APCI_LEN;
}

embed_word protocore_iec104_build_u(embed_u8 *buf, embed_word cap, embed_u8 u_cmd)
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

embed_bool protocore_iec104_parse(const embed_u8 *buf, embed_word len, Iec104Apci *out, embed_word *consumed)
{
    if (!buf || !out || len < 2 || buf[0] != IEC_START_104)
    {
        return EMBED_FALSE;
    }
    embed_u8 L = buf[1];
    if (L < 4)
    {
        return EMBED_FALSE;
    }
    embed_word total = (embed_word)2 + L;
    if (len < total)
    {
        return EMBED_FALSE;
    }
    embed_u8 c0 = buf[2];
    out->ns = 0;
    out->nr = 0;
    out->u_cmd = 0;
    out->asdu = EMBED_NULL;
    out->asdu_len = 0;
    if ((c0 & 0x01u) == 0) // I-format
    {
        out->format = IEC104_I;
        out->ns = (embed_u16)((buf[2] >> 1) | ((embed_u16)buf[3] << 7));
        out->nr = (embed_u16)((buf[4] >> 1) | ((embed_u16)buf[5] << 7));
        out->asdu_len = (embed_word)(L - 4);
        out->asdu = out->asdu_len ? buf + 6 : EMBED_NULL;
    }
    else if ((c0 & 0x03u) == 0x01u) // S-format
    {
        out->format = IEC104_S;
        out->nr = (embed_u16)((buf[4] >> 1) | ((embed_u16)buf[5] << 7));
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

embed_word protocore_iec_asdu_build_header(embed_u8 *buf, embed_word cap, const IecAsduHeader *h)
{
    if (!buf || !h || cap < 6)
    {
        return 0;
    }
    buf[0] = h->type_id;
    buf[1] = (embed_u8)((h->sq ? 0x80u : 0u) | (h->count & 0x7Fu)); // variable structure qualifier
    buf[2] = (embed_u8)((h->test ? 0x80u : 0u) | (h->negative ? 0x40u : 0u) | (h->cot & 0x3Fu));
    buf[3] = h->orig_addr;
    buf[4] = (embed_u8)(h->common_addr & 0xFFu); // common address, little-endian
    buf[5] = (embed_u8)((h->common_addr >> 8) & 0xFFu);
    return 6;
}

embed_bool protocore_iec_asdu_parse_header(const embed_u8 *buf, embed_word len, IecAsduHeader *out,
                                           embed_word *consumed)
{
    if (!buf || !out || len < 6)
    {
        return EMBED_FALSE;
    }
    out->type_id = buf[0];
    out->sq = (buf[1] & 0x80u) != 0;
    out->count = (embed_u8)(buf[1] & 0x7Fu);
    out->test = (buf[2] & 0x80u) != 0;
    out->negative = (buf[2] & 0x40u) != 0;
    out->cot = (embed_u8)(buf[2] & 0x3Fu);
    out->orig_addr = buf[3];
    out->common_addr = (embed_u16)(buf[4] | ((embed_u16)buf[5] << 8));
    if (consumed)
    {
        *consumed = 6;
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_put_ioa(embed_u8 *buf, embed_word cap, embed_u32 ioa)
{
    if (!buf || cap < 3)
    {
        return 0;
    }
    buf[0] = (embed_u8)(ioa & 0xFFu);
    buf[1] = (embed_u8)((ioa >> 8) & 0xFFu);
    buf[2] = (embed_u8)((ioa >> 16) & 0xFFu);
    return 3;
}

embed_u32 protocore_iec_get_ioa(const embed_u8 *p)
{
    return (embed_u32)p[0] | ((embed_u32)p[1] << 8) | ((embed_u32)p[2] << 16);
}

// --- typed information objects ---

embed_word protocore_iec_io_build_sp(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_bool on, embed_u8 quality)
{
    if (!buf || cap < 4)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    buf[3] = (embed_u8)((on ? 0x01u : 0u) | (quality & 0xF0u)); // SIQ: SPI (bit 0) + quality (bits 4..7)
    return 4;
}

embed_bool protocore_iec_io_parse_sp(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_bool *on,
                                     embed_u8 *quality)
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
        *quality = (embed_u8)(buf[3] & 0xF0u);
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_float(embed_u8 *buf, embed_word cap, embed_u32 ioa, float value, embed_u8 qds)
{
    if (!buf || cap < 8)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    embed_u32 bits;
    // the IEEE-754 bit pattern, written little-endian (endian-safe)
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &value, .bytes = 4);
    buf[3] = (embed_u8)bits;
    buf[4] = (embed_u8)(bits >> 8);
    buf[5] = (embed_u8)(bits >> 16);
    buf[6] = (embed_u8)(bits >> 24);
    buf[7] = qds;
    return 8;
}

embed_bool protocore_iec_io_parse_float(const embed_u8 *buf, embed_word len, embed_u32 *ioa, float *value,
                                        embed_u8 *qds)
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
        embed_u32 bits =
            (embed_u32)buf[3] | ((embed_u32)buf[4] << 8) | ((embed_u32)buf[5] << 16) | ((embed_u32)buf[6] << 24);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = value, .src = &bits, .bytes = 4);
    }
    if (qds)
    {
        *qds = buf[7];
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_scaled(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_i16 value, embed_u8 qds)
{
    if (!buf || cap < 6)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    embed_u16 u = (embed_u16)value; // two's-complement wire form, little-endian
    buf[3] = (embed_u8)u;
    buf[4] = (embed_u8)(u >> 8);
    buf[5] = qds;
    return 6;
}

embed_bool protocore_iec_io_parse_scaled(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_i16 *value,
                                         embed_u8 *qds)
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
        *value = (embed_i16)((embed_u16)buf[3] | ((embed_u16)buf[4] << 8));
    }
    if (qds)
    {
        *qds = buf[5];
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_normalized(embed_u8 *buf, embed_word cap, embed_u32 ioa, float value, embed_u8 qds)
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
    embed_u16 u = (embed_u16)(embed_i16)nva; // two's-complement wire form, little-endian
    buf[3] = (embed_u8)u;
    buf[4] = (embed_u8)(u >> 8);
    buf[5] = qds;
    return 6;
}

embed_bool protocore_iec_io_parse_normalized(const embed_u8 *buf, embed_word len, embed_u32 *ioa, float *value,
                                             embed_u8 *qds)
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
        embed_i16 nva = (embed_i16)((embed_u16)buf[3] | ((embed_u16)buf[4] << 8));
        *value = (float)nva / 32768.0f;
    }
    if (qds)
    {
        *qds = buf[5];
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_counter(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_i32 value, embed_u8 seq)
{
    if (!buf || cap < 8)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    embed_u32 u = (embed_u32)value; // two's-complement wire form, little-endian
    buf[3] = (embed_u8)u;
    buf[4] = (embed_u8)(u >> 8);
    buf[5] = (embed_u8)(u >> 16);
    buf[6] = (embed_u8)(u >> 24);
    buf[7] = seq; // sequence notation: SQ (bits 0..4) + CY / CA / IV
    return 8;
}

embed_bool protocore_iec_io_parse_counter(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_i32 *value,
                                          embed_u8 *seq)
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
        *value = (embed_i32)((embed_u32)buf[3] | ((embed_u32)buf[4] << 8) | ((embed_u32)buf[5] << 16) |
                             ((embed_u32)buf[6] << 24));
    }
    if (seq)
    {
        *seq = buf[7];
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_sc(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_bool on, embed_bool select)
{
    if (!buf || cap < 4)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    buf[3] = (embed_u8)((on ? IEC_SCO_ON : 0u) | (select ? IEC_SCO_SE : 0u)); // SCO: SCS (bit 0) + S/E (bit 7)
    return 4;
}

embed_bool protocore_iec_io_parse_sc(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_bool *on,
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

embed_word protocore_iec_io_build_dp(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_u8 dpi, embed_u8 quality)
{
    if (!buf || cap < 4)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    buf[3] = (embed_u8)((dpi & IEC_DP_MASK) | (quality & 0xF0u)); // DIQ: DPI (bits 0..1) + quality (bits 4..7)
    return 4;
}

embed_bool protocore_iec_io_parse_dp(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_u8 *dpi,
                                     embed_u8 *quality)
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
        *dpi = (embed_u8)(buf[3] & IEC_DP_MASK);
    }
    if (quality)
    {
        *quality = (embed_u8)(buf[3] & 0xF0u);
    }
    return EMBED_TRUE;
}

embed_word protocore_iec_io_build_dc(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_u8 dcs, embed_u8 qu,
                                     embed_bool select)
{
    if (!buf || cap < 4)
    {
        return 0;
    }
    protocore_iec_put_ioa(buf, cap, ioa);
    // DCO: DCS (bits 0..1) + QU (bits 2..6) + S/E (bit 7).
    buf[3] =
        (embed_u8)((dcs & IEC_DP_MASK) | ((qu & IEC_DCO_QU_MASK) << IEC_DCO_QU_SHIFT) | (select ? IEC_DCO_SE : 0u));
    return 4;
}

embed_bool protocore_iec_io_parse_dc(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_u8 *dcs, embed_u8 *qu,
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
        *dcs = (embed_u8)(buf[3] & IEC_DP_MASK);
    }
    if (qu)
    {
        *qu = (embed_u8)((buf[3] >> IEC_DCO_QU_SHIFT) & IEC_DCO_QU_MASK);
    }
    if (select)
    {
        *select = (buf[3] & IEC_DCO_SE) != 0;
    }
    return EMBED_TRUE;
}

// --- -101 FT1.2 link frames ---

static embed_u8 sum8(const embed_u8 *p, embed_word n)
{
    embed_u8 s = 0;
    for (embed_word i = 0; i < n; i++)
    {
        s = (embed_u8)(s + p[i]);
    }
    return s;
}

embed_word protocore_iec101_build_fixed(embed_u8 *buf, embed_word cap, embed_u8 control, embed_u8 addr)
{
    if (!buf || cap < 5)
    {
        return 0;
    }
    buf[0] = IEC_START_FIXED;
    buf[1] = control;
    buf[2] = addr;
    buf[3] = (embed_u8)(control + addr); // checksum over control + address
    buf[4] = IEC_STOP;
    return 5;
}

embed_word protocore_iec101_build_variable(embed_u8 *buf, embed_word cap, embed_u8 control, embed_u8 addr,
                                           const embed_u8 *asdu, embed_u8 asdu_len)
{
    if (!buf || (asdu_len && !asdu) || asdu_len > 253)
    {
        return 0;
    }
    embed_u8 L = (embed_u8)(2 + asdu_len); // L counts control + address + ASDU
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

embed_bool protocore_iec101_parse(const embed_u8 *buf, embed_word len, Iec101Frame *out, embed_word *consumed)
{
    if (!buf || !out || len < 1)
    {
        return EMBED_FALSE;
    }
    out->fixed = EMBED_FALSE;
    out->control = 0;
    out->addr = 0;
    out->asdu = EMBED_NULL;
    out->asdu_len = 0;

    if (buf[0] == IEC_START_FIXED)
    {
        if (len < 5 || buf[4] != IEC_STOP || buf[3] != (embed_u8)(buf[1] + buf[2]))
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
        embed_u8 L = buf[1];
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
        out->asdu_len = (embed_u8)(L - 2);
        out->asdu = out->asdu_len ? buf + 6 : EMBED_NULL;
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
