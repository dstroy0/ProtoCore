// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file gpib.c
 * @brief GPIB-over-LAN (Prologix-style) `++` command codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_GPIB

#include "memoria_operor/memoria_operor.h"
#include "services/instrumentation/gpib/gpib.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

embed_word protocore_gpib_command(char *buf, embed_word cap, const char *cmd)
{
    if (!buf || cap == 0 || !cmd)
    {
        return 0;
    }
    embed_word sb_cmd = 0;
    sb_cmd = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_cmd, .text = "++",
                        .text_len = EMBED_SIZEOF("++") - 1);
    sb_cmd = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_cmd, .text = cmd);
    sb_cmd = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_cmd, .text = "\n",
                        .text_len = EMBED_SIZEOF("\n") - 1);
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = cap, .at = sb_cmd);
}

embed_word protocore_gpib_addr(char *buf, embed_word cap, embed_u8 pad, int sad)
{
    if (!buf || cap == 0 || pad > 30)
    {
        return 0;
    }
    embed_word sb_addr = 0;
    sb_addr = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_addr, .text = "++addr ",
                         .text_len = EMBED_SIZEOF("++addr ") - 1);
    sb_addr = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_addr, .val = pad);
    if (sad >= 0)
    {
        sb_addr = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = buf, .cap = cap, .at = sb_addr, .ch = ' ');
        sb_addr = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_addr, .sval = sad);
    }
    sb_addr = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_addr, .text = "\n",
                         .text_len = EMBED_SIZEOF("\n") - 1);
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = cap, .at = sb_addr);
}

embed_word protocore_gpib_read(char *buf, embed_word cap, GpibRead mode, embed_u8 ch)
{
    if (!buf || cap == 0)
    {
        return 0;
    }
    embed_word sb_read = 0;
    switch (mode)
    {
    case UNTIL_EOI:
        sb_read = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_read,
                             .text = "++read eoi\n", .text_len = EMBED_SIZEOF("++read eoi\n") - 1);
        break;
    case UNTIL_CHAR:
        sb_read = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_read,
                             .text = "++read ", .text_len = EMBED_SIZEOF("++read ") - 1);
        sb_read = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_read, .val = ch);
        sb_read = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_read, .text = "\n",
                             .text_len = EMBED_SIZEOF("\n") - 1);
        break;
    case UNTIL_TIMEOUT:
    default:
        sb_read = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_read,
                             .text = "++read\n", .text_len = EMBED_SIZEOF("++read\n") - 1);
        break;
    }
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = cap, .at = sb_read);
}

embed_word protocore_gpib_spoll(char *buf, embed_word cap, int pad, int sad)
{
    if (!buf || cap == 0)
    {
        return 0;
    }
    embed_word sb_spoll = 0;
    sb_spoll = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_spoll, .text = "++spoll",
                          .text_len = EMBED_SIZEOF("++spoll") - 1);
    if (pad >= 0)
    {
        sb_spoll = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = buf, .cap = cap, .at = sb_spoll, .ch = ' ');
        sb_spoll = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_spoll, .sval = pad);
        if (sad >= 0)
        {
            sb_spoll = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = buf, .cap = cap, .at = sb_spoll, .ch = ' ');
            sb_spoll =
                EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_spoll, .sval = sad);
        }
    }
    sb_spoll = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_spoll, .text = "\n",
                          .text_len = EMBED_SIZEOF("\n") - 1);
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = cap, .at = sb_spoll);
}

embed_word protocore_gpib_eos(char *buf, embed_word cap, GpibEos eos)
{
    if (!buf || cap == 0)
    {
        return 0;
    }
    embed_word sb_eos = 0;
    sb_eos = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_eos, .text = "++eos ",
                        .text_len = EMBED_SIZEOF("++eos ") - 1);
    // the wire field IS the enumerator's decimal value
    sb_eos =
        EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_eos, .sval = (embed_i64)eos);
    sb_eos = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_eos, .text = "\n",
                        .text_len = EMBED_SIZEOF("\n") - 1);
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = cap, .at = sb_eos);
}

embed_word protocore_gpib_build_data(embed_u8 *buf, embed_word cap, const embed_u8 *src, embed_word len)
{
    if (!buf || cap == 0 || (len && !src))
    {
        return 0;
    }
    embed_word o = 0;
    for (embed_word i = 0; i < len; i++)
    {
        embed_u8 c = src[i];
        embed_bool esc = (c == 13 || c == 10 || c == 27 || c == 43); // CR / LF / ESC / '+'
        embed_word need = esc ? 2 : 1;
        if (o + need + 1 > cap) // + 1 reserves room for the trailing '\n'
        {
            return 0;
        }
        if (esc)
        {
            buf[o++] = 27; // leading ESC
        }
        buf[o++] = c;
    }
    buf[o++] = '\n'; // the unescaped line terminator
    return o;
}

embed_bool protocore_gpib_is_command(const char *line, embed_word len)
{
    return line && len >= 2 && line[0] == '+' && line[1] == '+';
}

// Trim leading and trailing spaces / CR / LF from [s, s+len); updates s and len.
static void trim(const char **s, embed_word *len)
{
    const char *p = *s;
    embed_word n = *len;
    while (n && (p[n - 1] == '\r' || p[n - 1] == '\n' || p[n - 1] == ' '))
    {
        n--;
    }
    while (n && (*p == ' '))
    {
        p++;
        n--;
    }
    *s = p;
    *len = n;
}

embed_bool protocore_gpib_parse_decimal(const char *s, embed_word len, embed_u32 *out)
{
    if (!s)
    {
        return EMBED_FALSE;
    }
    trim(&s, &len);
    if (len == 0)
    {
        return EMBED_FALSE;
    }
    embed_u32 v = 0;
    for (embed_word i = 0; i < len; i++)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            return EMBED_FALSE;
        }
        v = v * 10 + (embed_u32)(s[i] - '0');
    }
    if (out)
    {
        *out = v;
    }
    return EMBED_TRUE;
}

embed_bool protocore_gpib_parse_addr(const char *s, embed_word len, embed_u8 *pad, int *sad)
{
    if (!s)
    {
        return EMBED_FALSE;
    }
    trim(&s, &len);
    if (len == 0)
    {
        return EMBED_FALSE;
    }
    // primary
    embed_word i = 0;
    embed_u32 p = 0;
    embed_bool any = EMBED_FALSE;
    while (i < len && s[i] >= '0' && s[i] <= '9')
    {
        p = p * 10 + (embed_u32)(s[i] - '0');
        i++;
        any = EMBED_TRUE;
    }
    if (!any || p > 30)
    {
        return EMBED_FALSE;
    }
    // optional secondary after spaces
    int sad_val = -1;
    while (i < len && s[i] == ' ')
    {
        i++;
    }
    if (i < len)
    {
        embed_u32 sa = 0;
        embed_bool sany = EMBED_FALSE;
        while (i < len && s[i] >= '0' && s[i] <= '9')
        {
            sa = sa * 10 + (embed_u32)(s[i] - '0');
            i++;
            sany = EMBED_TRUE;
        }
        if (!sany || i != len || sa < 96 || sa > 126)
        {
            return EMBED_FALSE;
        }
        sad_val = (int)sa;
    }
    if (i != len)
    {
        return EMBED_FALSE;
    }
    if (pad)
    {
        *pad = (embed_u8)p;
    }
    if (sad)
    {
        *sad = sad_val;
    }
    return EMBED_TRUE;
}

embed_bool protocore_gpib_parse_version(const char *s, embed_word len, const char **ver, embed_word *ver_len)
{
    if (!s)
    {
        return EMBED_FALSE;
    }
    static const char key[] = "version ";
    const embed_word klen = EMBED_SIZEOF(key) - 1;
    if (len < klen)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i + klen <= len; i++)
    {
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = s + i, .other = key, .bytes = klen) == 0)
        {
            const char *v = s + i + klen;
            embed_word vlen = len - i - klen;
            trim(&v, &vlen);
            if (vlen == 0)
            {
                return EMBED_FALSE;
            }
            if (ver)
            {
                *ver = v;
            }
            if (ver_len)
            {
                *ver_len = vlen;
            }
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_GPIB
