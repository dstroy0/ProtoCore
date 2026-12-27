// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mbus.c
 * @brief Wired M-Bus (EN 13757) frame + data-record codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_MBUS

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/mbus/mbus.h"

EMBED_BEGIN_DECLS

// The M-Bus checksum is the 8-bit arithmetic sum of the covered octets.
static embed_u8 checksum(const embed_u8 *p, embed_word n)
{
    embed_u8 s = 0;
    for (embed_word i = 0; i < n; i++)
    {
        s = (embed_u8)(s + p[i]);
    }
    return s;
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_mbus_build_short(const embed_u8 *work);
void protocore_mbus_dif_data_len(const embed_u8 *work);

void protocore_mbus_build_ack(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = MbusV.build_ack_args.buf;
    embed_word cap = MbusV.build_ack_args.cap;

    if (!buf || cap < 1)
    {
        MbusV.n = 0;
        return;
    }
    buf[0] = MBUS_ACK;
    MbusV.n = 1;
}

void protocore_mbus_build_short(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = MbusV.build_short_args.buf;
    embed_word cap = MbusV.build_short_args.cap;
    embed_u8 c = MbusV.build_short_args.c;
    embed_u8 a = MbusV.build_short_args.a;

    if (!buf || cap < 5)
    {
        MbusV.n = 0;
        return;
    }
    buf[0] = MBUS_START_SHORT;
    buf[1] = c;
    buf[2] = a;
    buf[3] = (embed_u8)(c + a); // checksum over C + A
    buf[4] = MBUS_STOP;
    MbusV.n = 5;
}

void protocore_mbus_build_long(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = MbusV.build_long_args.buf;
    embed_word cap = MbusV.build_long_args.cap;
    embed_u8 c = MbusV.build_long_args.c;
    embed_u8 a = MbusV.build_long_args.a;
    embed_u8 ci = MbusV.build_long_args.ci;
    const embed_u8 *data = MbusV.build_long_args.data;
    embed_u8 data_len = MbusV.build_long_args.data_len;

    if (!buf || data_len > MBUS_MAX_DATA || (data_len && !data))
    {
        MbusV.n = 0;
        return;
    }
    embed_u8 L = (embed_u8)(3 + data_len); // L counts C + A + CI + user data
    embed_word total = (embed_word)6 + L;  // 68 L L 68 [L octets] CS 16
    if (cap < total)
    {
        MbusV.n = 0;
        return;
    }
    buf[0] = MBUS_START_LONG;
    buf[1] = L;
    buf[2] = L;
    buf[3] = MBUS_START_LONG;
    buf[4] = c;
    buf[5] = a;
    buf[6] = ci;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 7, .src = data, .bytes = data_len);
    }
    buf[4 + L] = checksum(buf + 4, L); // sum of C..end of user data
    buf[5 + L] = MBUS_STOP;
    MbusV.n = total;
}

void protocore_mbus_build_snd_nke(const embed_u8 *work)
{
    embed_u8 *buf = MbusV.build_snd_nke_args.buf;
    embed_word cap = MbusV.build_snd_nke_args.cap;
    embed_u8 a = MbusV.build_snd_nke_args.a;

    MbusV.build_short_args.buf = buf;
    MbusV.build_short_args.cap = cap;
    MbusV.build_short_args.c = MBUS_C_SND_NKE;
    MbusV.build_short_args.a = a;
    protocore_mbus_build_short(work);
}

void protocore_mbus_build_req_ud2(const embed_u8 *work)
{
    embed_u8 *buf = MbusV.build_req_ud2_args.buf;
    embed_word cap = MbusV.build_req_ud2_args.cap;
    embed_u8 a = MbusV.build_req_ud2_args.a;
    embed_bool fcb = MbusV.build_req_ud2_args.fcb;

    MbusV.build_short_args.buf = buf;
    MbusV.build_short_args.cap = cap;
    MbusV.build_short_args.c = (embed_u8)(fcb ? 0x7Bu : MBUS_C_REQ_UD2);
    MbusV.build_short_args.a = a;
    protocore_mbus_build_short(work);
}

void protocore_mbus_build_req_ud1(const embed_u8 *work)
{
    embed_u8 *buf = MbusV.build_req_ud1_args.buf;
    embed_word cap = MbusV.build_req_ud1_args.cap;
    embed_u8 a = MbusV.build_req_ud1_args.a;
    embed_bool fcb = MbusV.build_req_ud1_args.fcb;

    MbusV.build_short_args.buf = buf;
    MbusV.build_short_args.cap = cap;
    MbusV.build_short_args.c = (embed_u8)(fcb ? 0x7Au : MBUS_C_REQ_UD1);
    MbusV.build_short_args.a = a;
    protocore_mbus_build_short(work);
}

void protocore_mbus_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = MbusV.parse_args.buf;
    embed_word len = MbusV.parse_args.len;
    MbusFrame *out = MbusV.parse_args.out;
    embed_word *consumed = MbusV.parse_args.consumed;

    if (!buf || !out || len < 1)
    {
        MbusV.ok = EMBED_FALSE;
        return;
    }
    out->type = MBUS_FRAME_NONE;
    out->c = 0;
    out->a = 0;
    out->ci = 0;
    out->data = EMBED_NULL;
    out->data_len = 0;

    if (buf[0] == MBUS_ACK)
    {
        out->type = MBUS_FRAME_ACK;
        if (consumed)
        {
            *consumed = 1;
        }
        MbusV.ok = EMBED_TRUE;
        return;
    }
    if (buf[0] == MBUS_START_SHORT)
    {
        if (len < 5 || buf[4] != MBUS_STOP)
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        if (buf[3] != (embed_u8)(buf[1] + buf[2]))
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        out->type = MBUS_FRAME_SHORT;
        out->c = buf[1];
        out->a = buf[2];
        if (consumed)
        {
            *consumed = 5;
        }
        MbusV.ok = EMBED_TRUE;
        return;
    }
    if (buf[0] == MBUS_START_LONG)
    {
        if (len < 4)
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        embed_u8 L = buf[1];
        if (L < 3 || buf[2] != L || buf[3] != MBUS_START_LONG)
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        embed_word total = (embed_word)6 + L;
        if (len < total || buf[5 + L] != MBUS_STOP)
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        if (checksum(buf + 4, L) != buf[4 + L])
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        out->type = MBUS_FRAME_LONG;
        out->c = buf[4];
        out->a = buf[5];
        out->ci = buf[6];
        out->data_len = (embed_u8)(L - 3);
        out->data = out->data_len ? buf + 7 : EMBED_NULL;
        if (consumed)
        {
            *consumed = total;
        }
        MbusV.ok = EMBED_TRUE;
        return;
    }
    MbusV.ok = EMBED_FALSE;
}

// EN 13757-3: the octets of the data field for each coding of the four low DIF bits. The variable coding
// carries its length in the LVAR octet. The readout and special codings carry no data.
static const embed_u8 MBUS_DIF_DATA_LEN[16] = {0, 1, 2, 3, 4, 4, 6, 8, 0, 1, 2, 3, 4, 0, 6, 0};

void protocore_mbus_dif_data_len(const embed_u8 *work)
{
    (void)work;
    MbusV.value = MBUS_DIF_DATA_LEN[MbusV.dif_data_len_args.coding & 0x0Fu];
}

void protocore_mbus_record_next(const embed_u8 *work)
{
    const embed_u8 *body = MbusV.record_next_args.body;
    embed_word len = MbusV.record_next_args.len;
    embed_word *pos = MbusV.record_next_args.pos;
    MbusRecord *out = MbusV.record_next_args.out;

    if (!body || !pos || !out || *pos >= len)
    {
        MbusV.ok = EMBED_FALSE;
        return;
    }
    embed_word p = *pos;
    embed_u8 dif = body[p++];
    embed_u8 coding = (embed_u8)(dif & 0x0Fu);

    // Skip the DIFE extension chain (each DIFE's high bit flags another).
    embed_u8 ext = dif;
    while (ext & 0x80u)
    {
        if (p >= len)
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        ext = body[p++];
    }

    out->dif = dif;
    out->coding = coding;
    out->vif = 0;
    out->data = EMBED_NULL;
    out->data_len = 0;

    // EN 13757-3: the data of the manufacturer has no VIF, and goes to the end of the telegram.
    if (dif == PROTOCORE_MBUS_DIF_MANUFACTURER || dif == PROTOCORE_MBUS_DIF_MORE_FOLLOW)
    {
        const embed_word rest = len - p;
        if (rest > 0xFFu)
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        // Explicit cast narrows a count that the test above bounds to one octet
        out->data_len = (embed_u8)rest;
        out->data = rest ? body + p : EMBED_NULL;
        *pos = len;
        MbusV.ok = EMBED_TRUE;
        return;
    }
    if (coding == (embed_u8)MBUS_DIF_SPECIAL) // an idle filler: no VIF, no data
    {
        *pos = p;
        MbusV.ok = EMBED_TRUE;
        return;
    }

    // VIF (mandatory) + its VIFE extension chain.
    if (p >= len)
    {
        MbusV.ok = EMBED_FALSE;
        return;
    }
    out->vif = body[p++];
    ext = out->vif;
    while (ext & 0x80u)
    {
        if (p >= len)
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        ext = body[p++];
    }

    embed_u8 dlen;
    if (coding == (embed_u8)MBUS_DIF_VARIABLE)
    {
        if (p >= len)
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        embed_u8 lvar = body[p++];
        if (lvar > 0xBFu)
        {
            MbusV.ok = EMBED_FALSE; // only the LVAR raw/ASCII form (0x00..0xBF) is supported
            return;
        }
        dlen = lvar;
    }
    else
    {
        MbusV.dif_data_len_args.coding = coding;
        protocore_mbus_dif_data_len(work);
        dlen = MbusV.value;
    }

    if (p + dlen > len)
    {
        MbusV.ok = EMBED_FALSE;
        return;
    }
    out->data = dlen ? body + p : EMBED_NULL;
    out->data_len = dlen;
    *pos = p + dlen;
    MbusV.ok = EMBED_TRUE;
}

// --- record value + unit decoding ---

// Decode a little-endian signed integer of @p n (1..8) octets (M-Bus INT8..INT64), sign-extended.
static embed_bool mbus_decode_int(const embed_u8 *d, embed_u8 n, embed_i64 *out)
{
    if (n == 0 || n > 8)
    {
        return EMBED_FALSE;
    }
    embed_u64 u = 0;
    for (int i = (int)n - 1; i >= 0; i--)
    {
        u = (u << 8) | d[i]; // little-endian
    }
    if (n < 8 && (d[n - 1] & 0x80u))
    {
        u |= ~(embed_u64)0 << (n * 8); // sign-extend the negative
    }
    *out = (embed_i64)u;
    return EMBED_TRUE;
}

// Decode a packed-BCD value of @p n (1..6) octets (M-Bus BCD2..BCD12); a 0xF top nibble marks negative.
static embed_bool mbus_decode_bcd(const embed_u8 *d, embed_u8 n, embed_i64 *out)
{
    if (n == 0 || n > 6)
    {
        return EMBED_FALSE;
    }
    embed_bool neg = (embed_u8)(d[n - 1] >> 4) == 0x0Fu; // a 0xF top nibble marks a negative value
    embed_i64 v = 0;
    embed_i64 mult = 1;
    for (embed_u8 i = 0; i < n; i++)
    {
        embed_u8 lo = (embed_u8)(d[i] & 0x0Fu);
        embed_u8 hi = (embed_u8)(d[i] >> 4);
        if (i == (embed_u8)(n - 1) && neg)
        {
            hi = 0;
        }
        if (lo > 9 || hi > 9) // an invalid BCD nibble
        {
            return EMBED_FALSE;
        }
        v += (embed_i64)(hi * 10 + lo) * mult;
        mult *= 100;
    }
    *out = neg ? -v : v;
    return EMBED_TRUE;
}

void protocore_mbus_record_value_int(const embed_u8 *work)
{
    (void)work;
    const MbusRecord *r = MbusV.record_value_int_args.r;
    embed_i64 *out = MbusV.record_value_int_args.out;

    if (!r || !out || !r->data)
    {
        MbusV.ok = EMBED_FALSE;
        return;
    }
    const embed_u8 *d = r->data;
    embed_u8 n = r->data_len;
    switch ((MbusDifCoding)r->coding)
    {
    case MBUS_DIF_INT8:
    case MBUS_DIF_INT16:
    case MBUS_DIF_INT24:
    case MBUS_DIF_INT32:
    case MBUS_DIF_INT48:
    case MBUS_DIF_INT64:
        MbusV.ok = mbus_decode_int(d, n, out);
        return;
    case MBUS_DIF_BCD2:
    case MBUS_DIF_BCD4:
    case MBUS_DIF_BCD6:
    case MBUS_DIF_BCD8:
    case MBUS_DIF_BCD12:
        MbusV.ok = mbus_decode_bcd(d, n, out);
        return;
    default:
        MbusV.ok = EMBED_FALSE; // real / variable / no-data codings are not integers
        return;
    }
}

void protocore_mbus_record_value_real(const embed_u8 *work)
{
    (void)work;
    const MbusRecord *r = MbusV.record_value_real_args.r;
    float *out = MbusV.record_value_real_args.out;

    if (!r || !out || !r->data || (MbusDifCoding)r->coding != MBUS_DIF_REAL32 || r->data_len < 4)
    {
        MbusV.ok = EMBED_FALSE;
        return;
    }
    embed_u32 bits = (embed_u32)r->data[0] | ((embed_u32)r->data[1] << 8) | ((embed_u32)r->data[2] << 16) |
                     ((embed_u32)r->data[3] << 24);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = &bits, .bytes = 4);
    MbusV.ok = EMBED_TRUE;
}

void protocore_mbus_vif_decode(const embed_u8 *work)
{
    (void)work;
    embed_u8 vif = MbusV.vif_decode_args.vif;
    MbusUnit *unit = MbusV.vif_decode_args.unit;
    embed_i8 *exp10 = MbusV.vif_decode_args.exp10;

    MbusUnit u = MBUS_UNIT_UNKNOWN;
    embed_i8 e = 0;
    embed_u8 v = (embed_u8)(vif & 0x7Fu); // ignore the VIF extension bit
    if (v <= 0x07)
    {
        u = MBUS_UNIT_WH;
        e = (embed_i8)((v & 7) - 3); // energy 10^(nnn-3) Wh
    }
    else if (v <= 0x0F)
    {
        u = MBUS_UNIT_J;
        e = (embed_i8)(v & 7); // energy 10^(nnn) J
    }
    else if (v <= 0x17)
    {
        u = MBUS_UNIT_M3;
        e = (embed_i8)((v & 7) - 6); // volume 10^(nnn-6) m3
    }
    else if (v <= 0x1F)
    {
        u = MBUS_UNIT_KG;
        e = (embed_i8)((v & 7) - 3); // mass 10^(nnn-3) kg
    }
    else if (v >= 0x28 && v <= 0x2F)
    {
        u = MBUS_UNIT_W;
        e = (embed_i8)((v & 7) - 3); // power 10^(nnn-3) W
    }
    else if (v >= 0x30 && v <= 0x37)
    {
        u = MBUS_UNIT_J_PER_H;
        e = (embed_i8)(v & 7); // power 10^(nnn) J/h
    }
    else if (v >= 0x38 && v <= 0x3F)
    {
        u = MBUS_UNIT_M3_PER_H;
        e = (embed_i8)((v & 7) - 6); // volume flow 10^(nnn-6) m3/h
    }
    else if ((v >= 0x58 && v <= 0x5F) || (v >= 0x64 && v <= 0x67))
    {
        // Flow/return (0x58..0x5F) and external (0x64..0x67) temperatures are both degrees Celsius at
        // the same 10^(nn-3) scale. So they share one branch (the VIF only distinguishes them semantically).
        u = MBUS_UNIT_CELSIUS;
        e = (embed_i8)((v & 3) - 3);
    }
    else if (v >= 0x60 && v <= 0x63)
    {
        u = MBUS_UNIT_K;
        e = (embed_i8)((v & 3) - 3); // temperature difference 10^(nn-3) K
    }
    else if (v >= 0x68 && v <= 0x6B)
    {
        u = MBUS_UNIT_BAR;
        e = (embed_i8)((v & 3) - 3); // pressure 10^(nn-3) bar
    }
    if (unit)
    {
        *unit = u;
    }
    if (exp10)
    {
        *exp10 = e;
    }
    MbusV.ok = u != MBUS_UNIT_UNKNOWN;
}

void protocore_mbus_parse_var_header(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = MbusV.parse_var_header_args.body;
    embed_word len = MbusV.parse_var_header_args.len;
    MbusVarHeader *out = MbusV.parse_var_header_args.out;

    if (!body || !out || len < MBUS_VAR_HEADER_LEN)
    {
        MbusV.ok = EMBED_FALSE;
        return;
    }
    // Identification number: 4 octets of BCD, least-significant octet first.
    embed_u32 id = 0;
    for (int i = 3; i >= 0; i--)
    {
        embed_u8 hi = (embed_u8)(body[i] >> 4);
        embed_u8 lo = (embed_u8)(body[i] & 0x0Fu);
        if (hi > 9 || lo > 9) // the identification number must be valid BCD
        {
            MbusV.ok = EMBED_FALSE;
            return;
        }
        id = id * 100u + (embed_u32)(hi * 10u + lo);
    }
    out->id = id;
    // Manufacturer: a 15-bit value packing three letters, each (n + 64) => 'A'..'Z' (EN 13757-3 §6.3.1).
    embed_u16 man = (embed_u16)(body[4] | (body[5] << 8));
    out->manufacturer_raw = man;
    out->manufacturer[0] = (char)(((man >> 10) & 0x1Fu) + 64u);
    out->manufacturer[1] = (char)(((man >> 5) & 0x1Fu) + 64u);
    out->manufacturer[2] = (char)((man & 0x1Fu) + 64u);
    out->manufacturer[3] = '\0';
    out->version = body[6];
    out->medium = body[7];
    out->access_no = body[8];
    out->status = body[9];
    out->signature = (embed_u16)(body[10] | (body[11] << 8));
    MbusV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
MbusVars MbusV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MBUS
