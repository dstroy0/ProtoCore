// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file haas_mdc.c
 * @brief Haas Machine Data Collection (MDC) Q-command codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HAAS_MDC

#include "services/machine_tool/haas_mdc/haas_mdc.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul: the runs of spaces, commas and digits
#include "memoria_operor/memoria_operor.h"       // memor.chr: the delimiters of a frame
#include "verba_scribo/verba_scribo.h"           // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

// The octets that can come before a DPRNT line, and those that can come after it. DC2 (0x12) is the POPEN of the
// program, and DC4 (0x14) is its PCLOS.
#define HAAS_DPRNT_LEAD ">\r\n\x12"
#define HAAS_DPRNT_TAIL "\r\n\x14"

// Take the spaces at both ends off [s, s+len). The call updates s and len in place.
static void trim(const char **s, embed_word *len)
{
    const embed_word lead = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = *s, .cap = *len, .other = " ");
    *s += lead;
    *len -= lead;
    *len -= EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = *s, .cap = *len, .other = " ");
}

// Whether a parsed field is the text lit, and has no octet more or less.
static embed_bool field_is(const HaasMdcResp *r, embed_word idx, const char *lit)
{
    if (idx >= r->n_fields)
    {
        return EMBED_FALSE;
    }
    const embed_word fl = r->field_len[idx];
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = lit, .cap = fl + 1u) == fl &&
           EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = r->field[idx], .other = lit, .cap = fl);
}

// The unsigned decimal number in a field with no spaces at its ends. A field with another octet, an empty field and a
// number past 32 bits give false.
static embed_bool parse_u32(const char *s, embed_word len, embed_u32 *out)
{
    if (len == 0 || EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = s, .cap = len, .other = "0123456789") != len)
    {
        return EMBED_FALSE;
    }
    embed_u32 v = 0;
    for (embed_word i = 0; i < len; i++)
    {
        const embed_u32 digit = (embed_u32)(s[i] - '0'); // 0 to 9: the span above has digits alone
        if (v > (0xFFFFFFFFu - digit) / 10u)
        {
            return EMBED_FALSE;
        }
        v = v * 10u + digit;
    }
    *out = v;
    return EMBED_TRUE;
}

embed_word protocore_haas_mdc_build_q(char *buf, embed_word cap, embed_u16 qnum)
{
    if (!buf || cap == 0)
    {
        return 0;
    }
    embed_word sb_q = 0;
    sb_q = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_q, .text = "?Q",
                      .text_len = EMBED_SIZEOF("?Q") - 1);
    sb_q = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_q, .val = qnum);
    // [NGC] Query Format: the query is "terminated with a new line"
    sb_q = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = buf, .cap = cap, .at = sb_q, .ch = '\n');
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = cap, .at = sb_q);
}

embed_word protocore_haas_mdc_build_var(char *buf, embed_word cap, embed_u32 var)
{
    if (!buf || cap == 0)
    {
        return 0;
    }
    embed_word sb_var = 0;
    sb_var = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_var, .text = "?Q600 ",
                        .text_len = EMBED_SIZEOF("?Q600 ") - 1);
    sb_var = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_var, .val = var);
    // the ?Q600 line is a query in the ?Q### family, same sentence
    sb_var = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = buf, .cap = cap, .at = sb_var, .ch = '\n');
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = cap, .at = sb_var);
}

embed_bool protocore_haas_mdc_parse(const char *buf, embed_word len, HaasMdcResp *out)
{
    if (!buf || !out)
    {
        return EMBED_FALSE;
    }
    out->n_fields = 0;

    // Haas publishes two frames for the same CSV payload, one for each transport. The RS-232 frame of Setting 143 is
    // "<STX><CSV response><ETB><CR/LF><0x3E>". Its payload is between STX and the first ETB after it. The Ethernet
    // frame of the NGC has no STX and no ETB: "Responses from the control begin with > and end with /r/n". The parser
    // looks for the RS-232 frame first. Thus a prompt and a CR/LF of the last reply are in no field.
    const char *p = EMBED_NULL;
    embed_word plen = 0;

    const char *const stx = EMBED_CALL(memor.chr, MemoriaCfg, .src = buf, .bytes = len, .val = PROTOCORE_HAAS_MDC_STX);
    if (stx != EMBED_NULL)
    {
        p = stx + 1;
        const embed_word rest =
            len - (embed_word)(p - buf); // p is in the buffer or at its end. Thus the difference fits
        const char *const etb =
            EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = rest, .val = PROTOCORE_HAAS_MDC_ETB);
        if (etb == EMBED_NULL)
        {
            return EMBED_FALSE; // the rest of the frame is still to come
        }
        plen = (embed_word)(etb - p); // etb is at p or behind it
    }
    else
    {
        // The NGC frame BEGINS with the prompt and ENDS with CR/LF. Thus both bound the payload the
        // same way STX and ETB do. A prompt anywhere else is the tail of the previous reply, and a
        // reply with no terminator yet is incomplete and not empty.
        if (len < 2u || buf[0] != PROTOCORE_HAAS_MDC_PROMPT)
        {
            return EMBED_FALSE;
        }
        p = buf + 1;
        plen = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = p, .cap = len - 1u, .other = "\r\n");
        if (plen == len - 1u)
        {
            return EMBED_FALSE;
        }
    }
    trim(&p, &plen);
    if (plen == 0)
    {
        return EMBED_FALSE; // a frame with no payload answers no query
    }

    // Split the CSV payload, and take the spaces at both ends off each field. The parse drops a field past the cap.
    embed_word start = 0;
    while (start <= plen && out->n_fields < PROTOCORE_HAAS_MDC_MAX_FIELDS)
    {
        const char *f = p + start;
        embed_word fl = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = f, .cap = plen - start, .other = ",");
        start += fl + 1u;
        trim(&f, &fl);
        out->field[out->n_fields] = f;
        out->field_len[out->n_fields] = fl;
        out->n_fields++;
    }
    return EMBED_TRUE;
}

embed_bool protocore_haas_mdc_field(const HaasMdcResp *r, embed_word idx, const char **p, embed_word *l)
{
    if (!r || idx >= r->n_fields)
    {
        return EMBED_FALSE;
    }
    if (p)
    {
        *p = r->field[idx];
    }
    if (l)
    {
        *l = r->field_len[idx];
    }
    return EMBED_TRUE;
}

embed_bool protocore_haas_mdc_value(const HaasMdcResp *r, const char **p, embed_word *l)
{
    return protocore_haas_mdc_field(r, 1, p, l);
}

embed_bool protocore_haas_mdc_is_error(const HaasMdcResp *r)
{
    return r && field_is(r, 0, "UNKNOWN");
}

embed_bool protocore_haas_mdc_parse_status(const HaasMdcResp *r, HaasMdcStatus *out)
{
    if (!r || !out)
    {
        return EMBED_FALSE;
    }
    out->busy = EMBED_FALSE;
    out->program = EMBED_NULL;
    out->program_len = 0;
    out->status = EMBED_NULL;
    out->status_len = 0;
    out->parts = 0;
    out->parts_valid = EMBED_FALSE;

    if (field_is(r, 0, "STATUS"))
    {
        // Busy collapse: `STATUS, BUSY`.
        out->busy = EMBED_TRUE;
        if (r->n_fields >= 2)
        {
            out->status = r->field[1];
            out->status_len = r->field_len[1];
        }
        return EMBED_TRUE;
    }
    if (field_is(r, 0, "PROGRAM") && r->n_fields >= 3)
    {
        // `PROGRAM, Oxxxxx, <status>, PARTS, n`.
        out->program = r->field[1];
        out->program_len = r->field_len[1];
        out->status = r->field[2];
        out->status_len = r->field_len[2];
        if (r->n_fields >= 5)
        {
            embed_u32 n = 0;
            if (parse_u32(r->field[4], r->field_len[4], &n))
            {
                out->parts = n;
                out->parts_valid = EMBED_TRUE;
            }
        }
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

embed_bool protocore_haas_mdc_parse_macro(const HaasMdcResp *r, embed_u32 *var, const char **value,
                                          embed_word *value_len)
{
    if (!r || r->n_fields < 3 || !field_is(r, 0, "MACRO"))
    {
        return EMBED_FALSE;
    }
    embed_u32 v = 0;
    if (!parse_u32(r->field[1], r->field_len[1], &v))
    {
        return EMBED_FALSE;
    }
    if (var)
    {
        *var = v;
    }
    if (value)
    {
        *value = r->field[2];
    }
    if (value_len)
    {
        *value_len = r->field_len[2];
    }
    return EMBED_TRUE;
}

embed_bool protocore_haas_mdc_dprnt_line(const char *buf, embed_word len, const char **text, embed_word *text_len)
{
    if (!buf || len == 0)
    {
        return EMBED_FALSE;
    }
    // A framed Q response carries an STX - not a DPRNT push.
    if (EMBED_CALL(memor.chr, MemoriaCfg, .src = buf, .bytes = len, .val = PROTOCORE_HAAS_MDC_STX) != EMBED_NULL)
    {
        return EMBED_FALSE;
    }

    // Strip a leading prompt / newline / POPEN (DC2).
    const embed_word lead = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = buf, .cap = len, .other = HAAS_DPRNT_LEAD);
    const char *const p = buf + lead;
    embed_word n = len - lead;
    // Take CR, LF and PCLOS (DC4) off the end. A space inside the line stays, because a DPRNT `*` is a space.
    n -= EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = p, .cap = n, .other = HAAS_DPRNT_TAIL);
    if (n == 0)
    {
        return EMBED_FALSE;
    }
    if (text)
    {
        *text = p;
    }
    if (text_len)
    {
        *text_len = n;
    }
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HAAS_MDC
