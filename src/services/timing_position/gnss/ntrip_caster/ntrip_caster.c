// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntrip_caster.c
 * @brief NTRIP caster protocol codec - request parse + response / source-table build. See ntrip_caster.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NTRIP_CASTER

#include "cellularum_laboro/cellularum_laboro.h" // cellul.find: the version of the Ntrip-Version header
#include "memoria_operor/memoria_operor.h"
#include "services/timing_position/gnss/ntrip_caster/ntrip_caster.h"
#include "shared/octets/octets.h"      // protocore_octet_find: the end of a header line
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

static char lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

// Case-insensitive: does the line at [s,end) begin with prefix?
static embed_bool ci_prefix(const char *s, const char *end, const char *prefix)
{
    while (*prefix)
    {
        if (s >= end || lower(*s) != lower(*prefix))
        {
            return EMBED_FALSE;
        }
        s++;
        prefix++;
    }
    return EMBED_TRUE;
}

// Skip spaces / tabs.
static const char *skip_ws(const char *s, const char *end)
{
    while (s < end && (*s == ' ' || *s == '\t'))
    {
        s++;
    }
    return s;
}

// Format a degree value to 2 decimals with integer math (newlib-nano often stubs %f). The caller checked the value.
// Thus the hundredths fit an int, and the text fits 16 characters.
static void fmt_deg2(char *out, embed_word cap, double v)
{
    int hundredths = (int)(v * 100.0 + (v >= 0.0 ? 0.5 : -0.5));
    int whole = hundredths / 100;
    int frac = hundredths % 100;
    if (frac < 0)
    {
        frac = -frac;
    }
    const char *sign = (v < 0.0 && whole == 0) ? "-" : ""; // preserve "-0.xx"
    embed_word sb_out = 0;
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = sign);
    sb_out = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .sval = (embed_i64)(whole));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = ".");
    sb_out = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u32)(frac), .min = 2);
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out);
}

// Find the request header block terminator (CRLFCRLF, or bare LFLF fallback). On success sets *hend
// just past the blank line and returns true; returns false if the block is incomplete (need more bytes).
static embed_bool find_header_end(const char *buf, embed_word len, embed_word *hend)
{
    for (embed_word i = 0; i < len; i++)
    {
        if (i + 3 < len && buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
        {
            *hend = i + 4;
            return EMBED_TRUE;
        }
        if (i + 1 < len && buf[i] == '\n' && buf[i + 1] == '\n')
        {
            *hend = i + 2;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Scan the header lines in [buf,end) for Ntrip-Version and Authorization: Basic, filling out.
static void scan_headers(const char *buf, const char *end, NtripRequest *out)
{
    const char *line = buf;
    while (line < end)
    {
        // The block ends on a newline (find_header_end). Thus each line has one, and the search finds it.
        const char *const le = (const char *)protocore_octet_find(line, (embed_word)(end - line), '\n');
        const char *lend = le; // exclusive; trim a trailing '\r'
        if (lend > line && *(lend - 1) == '\r')
        {
            lend--;
        }

        if (ci_prefix(line, lend, "ntrip-version:"))
        {
            const char *const v = line + 14;
            if (EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = v, .cap = (embed_word)(lend - v), .other = "2.0",
                           .other_cap = EMBED_SIZEOF("2.0"), .ci = EMBED_FALSE)) // "Ntrip/2.0"
            {
                out->version = NTRIP_V2;
            }
        }
        else if (ci_prefix(line, lend, "authorization:"))
        {
            const char *v = skip_ws(line + 14, lend);
            if (ci_prefix(v, lend, "basic "))
            {
                v = skip_ws(v + 6, lend);
                out->auth_b64 = v;
                out->auth_b64_len = (embed_u16)(lend - v);
            }
        }
        line = le + 1;
    }
}

embed_bool protocore_ntrip_request_parse(const char *buf, embed_word len, NtripRequest *out)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    out->version = NTRIP_V1;

    // Find the end of the request header block (blank line): CRLFCRLF, or bare LFLF as a fallback.
    embed_word hend = 0;
    if (!find_header_end(buf, len, &hend))
    {
        return EMBED_FALSE; // need more bytes
    }
    out->complete = EMBED_TRUE;

    const char *end = buf + hend;

    // Request line: "GET <target> HTTP/1.x".
    const char *p = buf;
    if (!ci_prefix(p, end, "GET "))
    {
        out->is_get = EMBED_FALSE; // malformed / unsupported method
        return EMBED_TRUE;
    }
    out->is_get = EMBED_TRUE;
    p = skip_ws(p + 4, end);
    const char *target = p;
    // The block ends on a newline (find_header_end). Thus the scan stops there at the latest.
    while (*p != ' ' && *p != '\r' && *p != '\n' && *p != '?')
    {
        p++;
    }
    embed_word tlen = (embed_word)(p - target);

    if (tlen == 0 || (tlen == 1 && target[0] == '/'))
    {
        out->want_sourcetable = EMBED_TRUE; // "GET /" -> list the source table
    }
    else
    {
        const char *mp = target;
        embed_word mlen = tlen;
        if (mp[0] == '/') // strip the leading slash
        {
            mp++;
            mlen--;
        }
        if (mlen >= EMBED_SIZEOF(out->mountpoint))
        {
            mlen = EMBED_SIZEOF(out->mountpoint) - 1;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->mountpoint, .src = mp, .bytes = mlen);
        out->mountpoint[mlen] = '\0';
    }

    // Scan the header lines for Ntrip-Version and Authorization.
    scan_headers(buf, end, out);
    return EMBED_TRUE;
}

embed_word protocore_ntrip_build_stream_response(char *out, embed_word cap, NtripVersion version)
{
    // One builder, branching only on which response line goes in it: the version picks the text,
    // not a separate copy of the build-and-check.
    embed_word sb_out = 0;
    sb_out = EMBED_CALL(
        verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out,
        .text = (version == NTRIP_V2)
                    ? "HTTP/1.1 200 OK\r\nNtrip-Version: Ntrip/2.0\r\nServer: ProtoCore/2.0\r\nContent-Type: "
                      "gnss/data\r\nConnection: close\r\n\r\n"
                    : "ICY 200 OK\r\n\r\n");
    embed_word n = EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out);
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .cap = cap, .at = sb_out))
    {
        return 0;
    }
    return n;
}

embed_word protocore_ntrip_build_error_response(char *out, embed_word cap, NtripVersion version)
{
    int n;
    if (version == NTRIP_V2)
    {
        embed_word sb_out4 = 0;
        // The mountpoint names no resource the caster serves: RFC 9110 sec 15.5.5.
        sb_out4 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out4,
                             .text = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out4);
    }
    else
    {
        embed_word sb_out5 = 0;
        sb_out5 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out5,
                             .text = "ERROR - Bad Request\r\n");
        n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out5);
    }
    if (n == 0) // the frame is a fixed literal. Thus a zero length can only mean it did not fit
    {
        return 0;
    }
    return (embed_word)n;
}

embed_word protocore_ntrip_build_unauthorized_response(char *out, embed_word cap, NtripVersion version)
{
    int n;
    if (version == NTRIP_V2)
    {
        embed_word sb_out6 = 0;
        sb_out6 = EMBED_CALL(
            verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out6,
            .text = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"NTRIP\"\r\nContent-Length: "
                    "0\r\nConnection: close\r\n\r\n");
        n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out6);
    }
    else
    {
        embed_word sb_out7 = 0;
        sb_out7 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out7,
                             .text = "ERROR - Bad Password\r\n");
        n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out7);
    }
    if (n == 0) // the frame is a fixed literal. Thus a zero length can only mean it did not fit
    {
        return 0;
    }
    return (embed_word)n;
}

embed_word protocore_ntrip_build_str_record(char *out, embed_word cap, const NtripMount *m)
{
    if (!m || !m->mountpoint)
    {
        return 0;
    }
    // A NaN fails each compare. Thus it gets no record, as a coordinate that is not on the Earth does.
    if (!(m->lat_deg >= -90.0 && m->lat_deg <= 90.0 && m->lon_deg >= -360.0 && m->lon_deg <= 360.0))
    {
        return 0;
    }
    char lat[16];
    char lon[16];
    fmt_deg2(lat, EMBED_SIZEOF(lat), m->lat_deg);
    fmt_deg2(lon, EMBED_SIZEOF(lon), m->lon_deg);
    const char *ident = m->identifier ? m->identifier : "";
    const char *fmtd = m->format_details ? m->format_details : "1005(1)";
    const char *nav = m->nav_system ? m->nav_system : "GPS";
    const char *ctry = m->country ? m->country : "";
    const char *gen = m->generator ? m->generator : "PC";
    // STR;mount;identifier;format;format-details;carrier;nav;network;country;lat;lon;nmea;solution;
    //     generator;compr;auth;fee;bitrate;misc   (carrier 0 = station reference only, no observations)
    embed_word sb_out8 = 0;
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = "STR;");
    sb_out8 =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = m->mountpoint);
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ";");
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ident);
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ";RTCM 3.3;");
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = fmtd);
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ";0;");
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = nav);
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ";none;");
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ctry);
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ";");
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = lat);
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ";");
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = lon);
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ";");
    sb_out8 = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out8,
                         .sval = (embed_i64)(m->nmea_required ? 1 : 0));
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ";0;");
    sb_out8 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = gen);
    sb_out8 =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out8, .text = ";none;N;N;9600;");
    int n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out8);
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .cap = cap, .at = sb_out8))
    {
        return 0;
    }
    return (embed_word)n;
}

embed_word protocore_ntrip_build_sourcetable(char *out, embed_word cap, NtripVersion version, const NtripMount *mounts,
                                             embed_word mount_count)
{
    static const char ENDLINE[] = "ENDSOURCETABLE\r\n";

    // Pass 1: compute the body length (records + CRLFs + ENDSOURCETABLE) with a scratch record buffer.
    embed_word body_len = 0;
    char rec[192];
    for (embed_word i = 0; i < mount_count; i++)
    {
        embed_word rn = protocore_ntrip_build_str_record(rec, EMBED_SIZEOF(rec), &mounts[i]);
        if (rn == 0)
        {
            return 0;
        }
        body_len += rn + 2; // + CRLF
    }
    body_len += EMBED_SIZEOF(ENDLINE) - 1;

    // Pass 2: header with the computed length, then the records, then ENDSOURCETABLE.
    int hn;
    if (version == NTRIP_V2)
    {
        embed_word sb_out9 = 0;
        sb_out9 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out9,
                       .text = "HTTP/1.1 200 OK\r\nNtrip-Version: Ntrip/2.0\r\nServer: ProtoCore/2.0\r\nContent-Type: "
                               "gnss/sourcetable\r\nContent-Length: ");
        sb_out9 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out9,
                             .val = (embed_u32)((unsigned)body_len));
        sb_out9 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out9,
                             .text = "\r\nConnection: close\r\n\r\n");
        hn = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out9);
    }
    else
    {
        embed_word sb_out10 = 0;
        sb_out10 = EMBED_CALL(
            verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out10,
            .text = "SOURCETABLE 200 OK\r\nServer: ProtoCore/1.0\r\nContent-Type: text/plain\r\nContent-Length: ");
        sb_out10 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out10,
                              .val = (embed_u32)((unsigned)body_len));
        sb_out10 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out10, .text = "\r\n\r\n");
        hn = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out10);
    }
    if (hn == 0) // the frame always has a literal prefix. Thus a zero length means it did not fit
    {
        return 0;
    }

    embed_word pos = (embed_word)hn;
    for (embed_word i = 0; i < mount_count; i++)
    {
        embed_word rn = protocore_ntrip_build_str_record(out + pos, cap - pos, &mounts[i]);
        if (rn == 0 || pos + rn + 2 >= cap)
        {
            return 0;
        }
        pos += rn;
        out[pos++] = '\r';
        out[pos++] = '\n';
    }
    if (pos + (EMBED_SIZEOF(ENDLINE) - 1) >= cap)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = ENDLINE, .bytes = EMBED_SIZEOF(ENDLINE) - 1);
    pos += EMBED_SIZEOF(ENDLINE) - 1;
    out[pos] = '\0';
    return pos;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTRIP_CASTER
