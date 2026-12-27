// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file atc.c
 * @brief ATC field-I/O interop snapshot (see atc.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_ATC

#include "cellularum_laboro/cellularum_laboro.h" // cellul.eq: the FIO point name lookup
#include "services/machine_tool/atc/atc.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

static embed_word put_json_str(char *out, embed_word cap, embed_word at, const char *s)
{
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = "\"");
    for (const char *p = s ? s : ""; *p; p++)
    {
        if (*p == '"' || *p == '\\')
        {
            char esc[3] = {'\\', *p, '\0'};
            at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = esc);
        }
        else
        {
            at = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = cap, .at = at, .ch = *p);
        }
    }
    return EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = "\"");
}

static embed_word put_u8(char *out, embed_word cap, embed_word at, embed_u8 v)
{
    char t[4];
    int n = 0;
    do
    {
        t[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    char o[4];
    for (int i = 0; i < n; i++)
    {
        o[i] = t[n - 1 - i];
    }
    o[n] = '\0';
    return EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = o);
}

// Append the points of one direction (outputs or inputs) as a JSON array.
static embed_word put_array(char *out, embed_word cap, embed_word at, const AtcFieldIo *io, embed_bool outputs)
{
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = "[");
    embed_bool first = EMBED_TRUE;
    for (embed_word i = 0; i < io->count; i++)
    {
        if (io->points[i].is_output != outputs)
        {
            continue;
        }
        if (!first)
        {
            at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = ",");
        }
        first = EMBED_FALSE;
        at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = "{\"name\":");
        at = put_json_str(out, cap, at, io->points[i].name);
        at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = ",\"value\":");
        at = put_u8(out, cap, at, io->points[i].value);
        at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = "}");
    }
    return EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = "]");
}

embed_word protocore_atc_snapshot_json(const AtcFieldIo *io, char *out, embed_word cap)
{
    if (!io || !out || (io->count && !io->points))
    {
        return 0;
    }
    embed_word b = 0;
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "{\"inputs\":");
    b = put_array(out, cap, b, io, EMBED_FALSE);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = ",\"outputs\":");
    b = put_array(out, cap, b, io, EMBED_TRUE);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "}");
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .cap = cap, .at = b))
    {
        return 0;
    }
    out[b] = '\0';
    return b;
}

embed_bool protocore_atc_set_output(AtcFieldIo *io, const char *name, embed_u8 value)
{
    if (!io || !name || !io->points)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < io->count; i++)
    {
        if (io->points[i].is_output && io->points[i].name &&
            EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = io->points[i].name, .other = name, .cap = MAX_KEY_LEN,
                       .ci = EMBED_FALSE))
        {
            io->points[i].value = value;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

embed_u8 protocore_atc_get(const AtcFieldIo *io, const char *name, embed_bool *found)
{
    if (found)
    {
        *found = EMBED_FALSE;
    }
    if (!io || !name || !io->points)
    {
        return 0;
    }
    for (embed_word i = 0; i < io->count; i++)
    {
        if (io->points[i].name && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = io->points[i].name, .other = name,
                                             .cap = MAX_KEY_LEN, .ci = EMBED_FALSE))
        {
            if (found)
            {
                *found = EMBED_TRUE;
            }
            return io->points[i].value;
        }
    }
    return 0;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ATC
