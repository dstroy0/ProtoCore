// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file utmc.c
 * @brief UTMC common-database codec (see utmc.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_UTMC

#include "memoria_operor/memoria_operor.h"
#include "services/transportation/utmc/utmc.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

static embed_word put_u(char *out, embed_word cap, embed_word at, embed_u32 v)
{
    return EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = at, .val = v);
}

embed_word protocore_utmc_request(const char *object_id, char *out, embed_word cap)
{
    if (!out || cap == 0)
    {
        return 0;
    }
    embed_word b = 0;
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b,
                   .text = "<?xml version=\"1.0\"?><UTMCRequest><object id=\"");
    b = EMBED_CALL(verba_textus.xml, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = object_id);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "\"/></UTMCRequest>");
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = b);
}

embed_word protocore_utmc_response(const char *object_id, const char *value, embed_u8 quality, const char *timestamp,
                                   char *out, embed_word cap)
{
    if (!out || cap == 0)
    {
        return 0;
    }
    embed_word b2 = 0;
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2,
                    .text = "<?xml version=\"1.0\"?><UTMCResponse><object id=\"");
    b2 = EMBED_CALL(verba_textus.xml, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = object_id);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = "\" value=\"");
    b2 = EMBED_CALL(verba_textus.xml, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = value);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = "\" quality=\"");
    b2 = put_u(out, cap, b2, quality);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = "\" timestamp=\"");
    b2 = EMBED_CALL(verba_textus.xml, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = timestamp);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = "\"/></UTMCResponse>");
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = b2);
}

embed_word protocore_utmc_parse_request(const char *xml, embed_word len, char *out, embed_word cap)
{
    if (!xml || !out || cap == 0)
    {
        return 0;
    }
    // Find `id="` and copy up to the next quote.
    const char *key = "id=\"";
    embed_word kl = 4;
    for (embed_word i = 0; i + kl < len; i++)
    {
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = xml + i, .other = key, .bytes = kl) != 0)
        {
            continue;
        }
        embed_word j = i + kl;
        embed_word k = 0;
        while (j < len && xml[j] != '"')
        {
            if (k + 1 >= cap)
            {
                return 0;
            }
            out[k++] = xml[j++];
        }
        if (j >= len) // unterminated
        {
            return 0;
        }
        out[k] = '\0';
        return k;
    }
    return 0;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_UTMC
