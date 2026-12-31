// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file openadr.c
 * @brief OpenADR 3.0 JSON codec (see openadr.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_OPENADR

#include "services/energy/openadr/openadr.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

static embed_word put_u64(char *out, embed_word cap, embed_word at, embed_u64 v)
{
    return EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = out, .cap = cap, .at = at, .val = v);
}

// Write a value in thousandths with 3 decimal places.
static embed_word put_milli(char *out, embed_word cap, embed_word at, embed_i64 value)
{
    // Explicit casts: the difference from 0 in 64 unsigned bits is the magnitude, also of the smallest value
    const embed_u64 magnitude = value < 0 ? 0u - (embed_u64)value : (embed_u64)value;
    if (value < 0)
    {
        at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = "-");
    }
    at = put_u64(out, cap, at, magnitude / 1000u);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = ".");
    return EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = cap, .at = at,
                      .val = (embed_u32)(magnitude % 1000u), .min = 3); // explicit cast: below 1000
}

embed_word protocore_openadr_event(const char *program_id, const char *event_name, const OpenAdrInterval *intervals,
                                   embed_word count, char *out, embed_word cap)
{
    if (!out || (count && !intervals))
    {
        return 0;
    }
    embed_word b = 0;
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b,
                   .text = "{\"objectType\":\"EVENT\",\"programID\":");
    b = EMBED_CALL(verba_textus.json, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = program_id);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = ",\"eventName\":");
    b = EMBED_CALL(verba_textus.json, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = event_name);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = ",\"intervals\":[");
    for (embed_word i = 0; i < count; i++)
    {
        if (i)
        {
            b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = ",");
        }
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "{\"id\":");
        b = put_u64(out, cap, b, i);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b,
                       .text = ",\"interval\":{\"start\":");
        b = put_u64(out, cap, b, intervals[i].start);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = ",\"duration\":");
        b = put_u64(out, cap, b, intervals[i].duration);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b,
                       .text = "},\"payloads\":[{\"type\":");
        b = EMBED_CALL(verba_textus.json, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = intervals[i].type);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = ",\"values\":[");
        b = put_milli(out, cap, b, intervals[i].value_milli);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "]}]}");
    }
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "]}");
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = b);
}

embed_word protocore_openadr_report(const char *program_id, const char *event_id, const char *resource_name,
                                    embed_i64 value_milli, embed_u32 timestamp, char *out, embed_word cap)
{
    if (!out)
    {
        return 0;
    }
    embed_word b2 = 0;
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2,
                    .text = "{\"objectType\":\"REPORT\",\"programID\":");
    b2 = EMBED_CALL(verba_textus.json, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = program_id);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = ",\"eventID\":");
    b2 = EMBED_CALL(verba_textus.json, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = event_id);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2,
                    .text = ",\"resources\":[{\"resourceName\":");
    b2 = EMBED_CALL(verba_textus.json, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = resource_name);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2,
                    .text = ",\"intervals\":[{\"interval\":{\"start\":");
    b2 = put_u64(out, cap, b2, timestamp);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2,
                    .text = "},\"payloads\":[{\"type\":\"READING\",\"values\":[");
    b2 = put_milli(out, cap, b2, value_milli);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = "]}]}]}]}");
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = b2);
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OPENADR
