// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nmea0183.c
 * @brief NMEA 0183 sentence codec (pure, host-tested).
 */

#include "services/timing_position/nmea0183/nmea0183.h"
#include "memoria_operor/memoria_operor.h"

#if PROTOCORE_ENABLE_NMEA0183

#include "cellularum_laboro/cellularum_laboro.h"

EMBED_BEGIN_DECLS

embed_u8 protocore_nmea0183_checksum(const char *s, embed_word len)
{
    embed_u8 cs = 0;
    for (embed_word i = 0; i < len; i++)
    {
        cs ^= (embed_u8)s[i];
    }
    return cs;
}

static char hex_digit(embed_u8 v)
{
    v &= 0x0Fu;
    return (char)(v < 10 ? ('0' + v) : ('A' + v - 10));
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    return -1;
}

embed_word protocore_nmea0183_build(char *buf, embed_word cap, const char *body)
{
    if (!buf || !body)
    {
        return 0;
    }
    embed_word blen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = body, .cap = cap);
    embed_word total = 1 + blen + 1 + 2 + 2; // '$' + body + '*' + HH + CRLF
    if (cap < total + 1)                     // + NUL
    {
        return 0;
    }
    embed_u8 cs = protocore_nmea0183_checksum(body, blen);
    embed_word p = 0;
    buf[p++] = '$';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = body, .bytes = blen);
    p += blen;
    buf[p++] = '*';
    buf[p++] = hex_digit((embed_u8)(cs >> 4));
    buf[p++] = hex_digit(cs);
    buf[p++] = '\r';
    buf[p++] = '\n';
    buf[p] = '\0';
    return p;
}

embed_bool protocore_nmea0183_parse(const char *s, embed_word len, Nmea0183 *out)
{
    if (!s || !out || len < 4 || (s[0] != '$' && s[0] != '!'))
    {
        return EMBED_FALSE;
    }

    // Find the '*' that introduces the checksum. The search stops at a CR or a LF, which end the sentence. It also
    // stops at a NUL, which no sentence carries. Thus a NUL before the '*' refuses the sentence. A NUL adds nothing to
    // the XOR of the checksum, and the checksum alone does not catch it.
    const embed_word star = 1u + EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s + 1, .cap = len - 1u,
                                            .other = "*\r\n", .other_cap = EMBED_SIZEOF("*\r\n"), .ci = EMBED_FALSE);
    if (star >= len || s[star] != '*' || star + 2 >= len) // need two checksum hex digits after '*'
    {
        return EMBED_FALSE;
    }

    int hi = hex_val(s[star + 1]);
    int lo = hex_val(s[star + 2]);
    if (hi < 0 || lo < 0)
    {
        return EMBED_FALSE;
    }
    embed_u8 expect = (embed_u8)((hi << 4) | lo);
    if (protocore_nmea0183_checksum(s + 1, star - 1) != expect)
    {
        return EMBED_FALSE;
    }

    // Split the payload s[1..star-1] on commas (field 0 is the address).
    embed_u8 fc = 0;
    embed_word fstart = 1;
    for (embed_word i = 1; i <= star; i++)
    {
        if (i == star || s[i] == ',')
        {
            if (fc < PROTOCORE_NMEA0183_MAX_FIELDS)
            {
                out->fields[fc] = s + fstart;
                out->field_len[fc] = (embed_u8)(i - fstart);
                fc++;
            }
            fstart = i + 1;
        }
    }
    out->field_count = fc;

    // Derive talker / type from the address field (field 0).
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out->talker, .val = 0, .bytes = EMBED_SIZEOF(out->talker));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out->type, .val = 0, .bytes = EMBED_SIZEOF(out->type));
    // The split always ends at the '*'. Thus field 0 is always present.
    const embed_u8 address_len = out->field_len[0];
    const char *const address = out->fields[0];
    for (embed_u8 i = 0; i < 2 && i < address_len; i++)
    {
        out->talker[i] = address[i];
    }
    for (embed_u8 i = 0; i < 3 && (embed_u8)(2 + i) < address_len; i++)
    {
        out->type[i] = address[2 + i];
    }
    return EMBED_TRUE;
}

// The bound of a count of field_fixed. One more digit fits into 63 bits then.
#define NMEA_FIXED_MOST 9000000000000000000ULL

// Read the decimal number at the start of the @p left octets at @p at as a whole count of 10^-decimals.
static embed_bool fixed_read(const char *at, embed_word left, embed_word decimals, embed_i64 *out)
{
    static const char DIGITS[] = "0123456789";
    const embed_bool negative = (embed_bool)(left != 0u && at[0] == '-');
    if (negative || (left != 0u && at[0] == '+'))
    {
        at++;
        left--;
    }
    const embed_word whole = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = at, .cap = left, .other = DIGITS);
    embed_word fraction = 0u;
    if (whole < left && at[whole] == '.')
    {
        fraction =
            EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = at + whole + 1u, .cap = left - whole - 1u, .other = DIGITS);
    }
    if (whole + fraction == 0u)
    {
        return EMBED_FALSE;
    }
    embed_u64 total = 0u;
    // Each digit is a step of the value. A decimal that the field does not have is a 0.
    for (embed_word step = 0u; step < whole + decimals; step++)
    {
        if (total > NMEA_FIXED_MOST / 10u)
        {
            return EMBED_FALSE;
        }
        char digit = '0';
        if (step < whole)
        {
            digit = at[step];
        }
        else if (step - whole < fraction)
        {
            digit = at[step + 1u];
        }
        total = total * 10u + (embed_u64)(digit - '0'); // explicit cast: a digit is 0 to 9
    }
    *out = negative ? -(embed_i64)total : (embed_i64)total; // explicit casts: the magnitude is below 2^63
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_field_fixed(const Nmea0183 *m, embed_u8 idx, embed_u8 decimals, embed_i64 *out)
{
    if (!m || !out || idx >= m->field_count)
    {
        return EMBED_FALSE;
    }
    return fixed_read(m->fields[idx], m->field_len[idx], decimals, out);
}

// Read field @p idx as thousandths. A field with no number, or with one past 32 bits, leaves @p out as it is.
static embed_bool field_milli(const Nmea0183 *m, embed_u8 idx, embed_i32 *out)
{
    embed_i64 value = 0;
    if (!protocore_nmea0183_field_fixed(m, idx, 3u, &value) || value > 0x7FFFFFFF || value < -0x7FFFFFFF)
    {
        return EMBED_FALSE;
    }
    *out = (embed_i32)value; // explicit cast: the test bounds it
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_field_int(const Nmea0183 *m, embed_u8 idx, long *out)
{
    if (!m || !out || idx >= m->field_count || m->field_len[idx] == 0)
    {
        return EMBED_FALSE;
    }
    const char *end = m->fields[idx];
    long v = EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = m->fields[idx], .end = &end);
    if (end == m->fields[idx])
    {
        return EMBED_FALSE;
    }
    *out = v;
    return EMBED_TRUE;
}

// The coordinate in field @p idx (ddmm.mmmm), with the hemisphere letter in the field after it, in 1e-7 degrees. A
// field with no number, with no letter, or past 180 degrees leaves @p out as it is.
static void nmea_coord(const Nmea0183 *m, embed_u8 idx, embed_i32 *out)
{
    embed_i64 value = 0;
    if (!protocore_nmea0183_field_fixed(m, idx, 7u, &value) || m->field_len[idx + 1u] == 0u)
    {
        return;
    }
    // The last two whole digits are minutes. A 60th of them, to the nearest count, is the part of a degree.
    const embed_i64 minutes = value % 1000000000;
    const embed_i64 degrees = value / 1000000000 * 10000000 + (minutes + 30) / 60;
    if (degrees < 0 || degrees > 1800000000)
    {
        return;
    }
    const char hemi = m->fields[idx + 1u][0];
    const embed_bool below = (embed_bool)(hemi == 'S' || hemi == 's' || hemi == 'W' || hemi == 'w');
    *out = (embed_i32)(below ? -degrees : degrees); // explicit cast: the test bounds it
}

// Split an hhmmss.ss time field into hour / minute / second (all 0 on a too-short field). Each caller proves first
// that the sentence has field idx.
static void nmea_time(const Nmea0183 *m, embed_u8 idx, embed_u8 *h, embed_u8 *mi, embed_u32 *thousandths)
{
    *h = 0;
    *mi = 0;
    *thousandths = 0u;
    if (m->field_len[idx] < 6)
    {
        return;
    }
    const char *f = m->fields[idx];
    *h = (embed_u8)((f[0] - '0') * 10 + (f[1] - '0'));
    *mi = (embed_u8)((f[2] - '0') * 10 + (f[3] - '0'));
    embed_i64 value = 0;
    // The seconds are the rest of the field. Two digits and their thousandths fit in 32 bits.
    if (fixed_read(f + 4, (embed_word)m->field_len[idx] - 4u, 3u, &value) && value >= 0 && value < 100000)
    {
        *thousandths = (embed_u32)value; // explicit cast: the test bounds it
    }
}

// Split a ddmmyy date field into day / month / (2-digit) year. The caller proves first that the sentence has field
// idx.
static void nmea_date(const Nmea0183 *m, embed_u8 idx, embed_u8 *d, embed_u8 *mo, embed_u8 *y)
{
    *d = 0;
    *mo = 0;
    *y = 0;
    if (m->field_len[idx] < 6)
    {
        return;
    }
    const char *f = m->fields[idx];
    *d = (embed_u8)((f[0] - '0') * 10 + (f[1] - '0'));
    *mo = (embed_u8)((f[2] - '0') * 10 + (f[3] - '0'));
    *y = (embed_u8)((f[4] - '0') * 10 + (f[5] - '0'));
}

embed_bool protocore_nmea0183_parse_gga(const Nmea0183 *m, protocore_nmea_gga *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "GGA", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 10) // need through altitude (field 9)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    nmea_time(m, 1, &out->hour, &out->minute, &out->second_ms);
    nmea_coord(m, 2, &out->lat_e7);
    nmea_coord(m, 4, &out->lon_e7);
    long q = 0;
    if (protocore_nmea0183_field_int(m, 6, &q))
    {
        out->fix_quality = (embed_u8)q;
    }
    long ns = 0;
    if (protocore_nmea0183_field_int(m, 7, &ns))
    {
        out->num_sats = (embed_u8)ns;
    }
    (void)field_milli(m, 8, &out->hdop_milli); // stays 0 if empty (out was zeroed)
    (void)field_milli(m, 9, &out->alt_mm);     // altitude MSL, field 10 is the 'M' unit
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_rmc(const Nmea0183 *m, protocore_nmea_rmc *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "RMC", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 10) // need through date (field 9)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    nmea_time(m, 1, &out->hour, &out->minute, &out->second_ms);
    out->valid = (m->field_len[2] >= 1 && (m->fields[2][0] == 'A' || m->fields[2][0] == 'a'));
    nmea_coord(m, 3, &out->lat_e7);
    nmea_coord(m, 5, &out->lon_e7);
    (void)field_milli(m, 7, &out->speed_mknots);
    (void)field_milli(m, 8, &out->course_mdeg);
    nmea_date(m, 9, &out->day, &out->month, &out->year);
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_gsv(const Nmea0183 *m, protocore_nmea_gsv *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "GSV", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 4) // header: totalMsgs, msgNum, satsInView
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    long v = 0;
    if (protocore_nmea0183_field_int(m, 1, &v))
    {
        out->total_msgs = (embed_u8)v;
    }
    if (protocore_nmea0183_field_int(m, 2, &v))
    {
        out->msg_num = (embed_u8)v;
    }
    if (protocore_nmea0183_field_int(m, 3, &v))
    {
        out->sats_in_view = (embed_u8)v;
    }

    // Satellite records begin at field 4, four fields each (PRN, elevation, azimuth, SNR).
    embed_u8 records = (embed_u8)((m->field_count - 4) / 4);
    if (records > 4)
    {
        records = 4;
    }
    out->sat_count = records;
    for (embed_u8 i = 0; i < records; i++)
    {
        embed_u8 base = (embed_u8)(4 + i * 4);
        protocore_nmea_gsv_sat *s = &out->sats[i];
        if (protocore_nmea0183_field_int(m, base, &v))
        {
            s->prn = (embed_u8)v;
        }
        if (protocore_nmea0183_field_int(m, (embed_u8)(base + 1), &v))
        {
            s->elev_deg = (embed_i16)v;
        }
        if (protocore_nmea0183_field_int(m, (embed_u8)(base + 2), &v))
        {
            s->azim_deg = (embed_i16)v;
        }
        // SNR is blank for a satellite in view but not tracked.
        s->snr_valid = protocore_nmea0183_field_int(m, (embed_u8)(base + 3), &v);
        if (s->snr_valid)
        {
            s->snr_db = (embed_u8)v;
        }
    }
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_zda(const Nmea0183 *m, protocore_nmea_zda *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "ZDA", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 5) // need through year (field 4)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    nmea_time(m, 1, &out->hour, &out->minute, &out->second_ms);
    long v = 0;
    if (protocore_nmea0183_field_int(m, 2, &v))
    {
        out->day = (embed_u8)v;
    }
    if (protocore_nmea0183_field_int(m, 3, &v))
    {
        out->month = (embed_u8)v;
    }
    if (protocore_nmea0183_field_int(m, 4, &v))
    {
        out->year = (embed_u16)v;
    }
    // The local-zone offset is optional; a receiver commonly leaves both fields blank.
    if (protocore_nmea0183_field_int(m, 5, &v))
    {
        out->zone_hours = (embed_i8)v;
    }
    if (protocore_nmea0183_field_int(m, 6, &v))
    {
        out->zone_minutes = (embed_u8)v;
    }
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_vtg(const Nmea0183 *m, protocore_nmea_vtg *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "VTG", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 9) // need through the km/h unit (field 8)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    (void)field_milli(m, 1, &out->course_true_mdeg); // stays 0 if empty (out was zeroed)
    (void)field_milli(m, 3, &out->course_mag_mdeg);
    (void)field_milli(m, 5, &out->speed_mknots);
    (void)field_milli(m, 7, &out->speed_m_per_h);
    // The mode indicator (field 9) is NMEA 2.3+; older receivers omit it.
    if (m->field_count > 9 && m->field_len[9] >= 1)
    {
        out->mode = m->fields[9][0];
    }
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_gsa(const Nmea0183 *m, protocore_nmea_gsa *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "GSA", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 18) // need through VDOP (field 17)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    if (m->field_len[1] >= 1)
    {
        out->mode = m->fields[1][0];
    }
    long v = 0;
    if (protocore_nmea0183_field_int(m, 2, &v))
    {
        out->fix_type = (embed_u8)v;
    }
    // Fields 3..14 are the (up to 12) PRNs used; unused slots are blank and skipped.
    embed_u8 cnt = 0;
    for (embed_u8 f = 3; f <= 14; f++)
    {
        if (protocore_nmea0183_field_int(m, f, &v))
        {
            out->sats[cnt++] = (embed_u8)v;
        }
    }
    out->sat_count = cnt;
    (void)field_milli(m, 15, &out->pdop_milli);
    (void)field_milli(m, 16, &out->hdop_milli);
    (void)field_milli(m, 17, &out->vdop_milli);
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_mwv(const Nmea0183 *m, protocore_nmea_mwv *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "MWV", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 6) // need through status (field 5)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    (void)field_milli(m, 1, &out->wind_angle_mdeg); // stays 0 if empty (out was zeroed)
    if (m->field_len[2] >= 1)
    {
        out->reference = m->fields[2][0];
    }
    (void)field_milli(m, 3, &out->wind_speed_milli);
    if (m->field_len[4] >= 1)
    {
        out->speed_units = m->fields[4][0];
    }
    out->valid = (m->field_len[5] >= 1 && (m->fields[5][0] == 'A' || m->fields[5][0] == 'a'));
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_dpt(const Nmea0183 *m, protocore_nmea_dpt *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "DPT", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 3) // need depth (field 1) + offset (field 2)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    (void)field_milli(m, 1, &out->depth_mm); // stays 0 if empty (out was zeroed)
    (void)field_milli(m, 2, &out->offset_mm);
    out->has_range = field_milli(m, 3, &out->range_mm); // the range scale is optional
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_hdg(const Nmea0183 *m, protocore_nmea_hdg *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "HDG", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 6) // heading + dev + dir + var + dir
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    (void)field_milli(m, 1, &out->heading_mdeg);
    embed_i32 dev = 0;
    if (field_milli(m, 2, &dev)) // field 3 is the E/W direction (West -> negative)
    {
        out->deviation_mdeg = (m->field_len[3] >= 1 && (m->fields[3][0] == 'W' || m->fields[3][0] == 'w')) ? -dev : dev;
    }
    embed_i32 var = 0;
    if (field_milli(m, 4, &var)) // field 5 is the E/W direction
    {
        out->variation_mdeg = (m->field_len[5] >= 1 && (m->fields[5][0] == 'W' || m->fields[5][0] == 'w')) ? -var : var;
    }
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_gll(const Nmea0183 *m, protocore_nmea_gll *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "GLL", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 7) // need through status (field 6)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    nmea_coord(m, 1, &out->lat_e7);
    nmea_coord(m, 3, &out->lon_e7);
    nmea_time(m, 5, &out->hour, &out->minute, &out->second_ms);
    out->valid = (m->field_len[6] >= 1 && (m->fields[6][0] == 'A' || m->fields[6][0] == 'a'));
    // The FAA mode indicator (field 7) is NMEA 2.3+; older receivers omit it.
    if (m->field_count > 7 && m->field_len[7] >= 1)
    {
        out->mode = m->fields[7][0];
    }
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_vhw(const Nmea0183 *m, protocore_nmea_vhw *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "VHW", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 8) // need through speed km/h (field 7)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    (void)field_milli(m, 1, &out->heading_true_mdeg); // heading true; stays 0 if empty (out was zeroed)
    (void)field_milli(m, 3, &out->heading_mag_mdeg);  // heading magnetic
    (void)field_milli(m, 5, &out->speed_mknots);      // speed through water, knots
    (void)field_milli(m, 7, &out->speed_m_per_h);     // speed through water, km/h
    return EMBED_TRUE;
}

embed_bool protocore_nmea0183_parse_vlw(const Nmea0183 *m, protocore_nmea_vlw *out)
{
    if (!m || !out ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = m->type, .other = "VLW", .cap = EMBED_SIZEOF(m->type),
                    .ci = EMBED_FALSE) ||
        m->field_count < 4) // need through the trip distance (field 3)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    (void)field_milli(m, 1, &out->total_water_mnm); // total cumulative; stays 0 if empty (out was zeroed)
    (void)field_milli(m, 3, &out->trip_water_mnm);  // since the last reset
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NMEA0183
