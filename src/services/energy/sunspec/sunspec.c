// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sunspec.c
 * @brief SunSpec Modbus model-chain walker + point readers + map writer (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SUNSPEC

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/energy/sunspec/sunspec.h"

EMBED_BEGIN_DECLS

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

embed_bool protocore_sunspec_check_marker(const uint8_t *regs, embed_word len)
{
    return regs && len >= 4 && be32(regs) == SUNSPEC_MARKER;
}

embed_bool protocore_sunspec_begin(const uint8_t *regs, embed_word len, embed_word *offset)
{
    if (!offset || !protocore_sunspec_check_marker(regs, len))
    {
        return EMBED_FALSE;
    }
    *offset = 4; // past the 2-register marker
    return EMBED_TRUE;
}

embed_bool protocore_sunspec_next_model(const uint8_t *regs, embed_word len, embed_word *offset, SunSpecModel *out)
{
    if (!regs || !offset || !out)
    {
        return EMBED_FALSE;
    }
    embed_word o = *offset;
    if (o + 4 > len) // need the [id][length] header
    {
        return EMBED_FALSE;
    }
    uint16_t id = be16(regs + o);
    uint16_t length = be16(regs + o + 2);
    if (id == SUNSPEC_END_MODEL)
    {
        return EMBED_FALSE; // map terminator
    }
    embed_word body_len = (embed_word)length * 2;
    if (o + 4 + body_len > len) // body must be fully buffered
    {
        return EMBED_FALSE;
    }
    out->id = id;
    out->length = length;
    out->body = regs + o + 4;
    out->body_len = body_len;
    *offset = o + 4 + body_len;
    return EMBED_TRUE;
}

uint16_t protocore_sunspec_u16(const uint8_t *body, embed_word reg)
{
    return be16(body + reg * 2);
}

int16_t protocore_sunspec_i16(const uint8_t *body, embed_word reg)
{
    return (int16_t)be16(body + reg * 2);
}

uint32_t protocore_sunspec_u32(const uint8_t *body, embed_word reg)
{
    return be32(body + reg * 2);
}

int32_t protocore_sunspec_i32(const uint8_t *body, embed_word reg)
{
    return (int32_t)be32(body + reg * 2);
}

embed_bool protocore_sunspec_string(const uint8_t *body, embed_word reg, embed_word nregs, char *out,
                                    embed_word out_cap)
{
    if (!body || !out || out_cap == 0)
    {
        return EMBED_FALSE;
    }
    embed_word avail = nregs * 2;
    embed_word i = 0;
    const uint8_t *p = body + reg * 2;
    for (; i < avail && i < out_cap - 1; i++)
    {
        if (p[i] == 0) // NUL padding ends the content
        {
            break;
        }
        out[i] = (char)p[i];
    }
    out[i] = '\0';
    return EMBED_TRUE;
}

// ---- writer ----

void protocore_sunspec_writer_init(SunSpecWriter *w, uint8_t *buf, embed_word cap)
{
    w->buf = buf;
    w->cap = cap;
    w->pos = 0;
    w->error = EMBED_FALSE;
}

static embed_bool ss_put(SunSpecWriter *w, const uint8_t *p, embed_word n)
{
    if (w->error)
    {
        return EMBED_FALSE;
    }
    if (w->pos + n > w->cap)
    {
        w->error = EMBED_TRUE;
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->buf + w->pos, .src = p, .bytes = n);
    w->pos += n;
    return EMBED_TRUE;
}

embed_bool protocore_sunspec_write_u16(SunSpecWriter *w, uint16_t v)
{
    uint8_t b[2] = {(uint8_t)(v >> 8), (uint8_t)v};
    return ss_put(w, b, 2);
}

embed_bool protocore_sunspec_write_i16(SunSpecWriter *w, int16_t v)
{
    return protocore_sunspec_write_u16(w, (uint16_t)v);
}

embed_bool protocore_sunspec_write_u32(SunSpecWriter *w, uint32_t v)
{
    uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    return ss_put(w, b, 4);
}

embed_bool protocore_sunspec_write_i32(SunSpecWriter *w, int32_t v)
{
    return protocore_sunspec_write_u32(w, (uint32_t)v);
}

embed_bool protocore_sunspec_write_marker(SunSpecWriter *w)
{
    return protocore_sunspec_write_u32(w, SUNSPEC_MARKER);
}

embed_bool protocore_sunspec_write_model_header(SunSpecWriter *w, uint16_t id, uint16_t length)
{
    return protocore_sunspec_write_u16(w, id) && protocore_sunspec_write_u16(w, length);
}

embed_bool protocore_sunspec_write_string(SunSpecWriter *w, const char *s, embed_word nregs)
{
    if (!s)
    {
        return EMBED_FALSE;
    }
    embed_word field = nregs * 2;
    if (w->error)
    {
        return EMBED_FALSE;
    }
    if (w->pos + field > w->cap)
    {
        w->error = EMBED_TRUE;
        return EMBED_FALSE;
    }
    embed_word slen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = field);
    for (embed_word i = 0; i < field; i++)
    {
        w->buf[w->pos + i] = (i < slen) ? (uint8_t)s[i] : 0; // NUL-pad the remainder
    }
    w->pos += field;
    return EMBED_TRUE;
}

embed_bool protocore_sunspec_write_end_model(SunSpecWriter *w)
{
    return protocore_sunspec_write_u16(w, SUNSPEC_END_MODEL) && protocore_sunspec_write_u16(w, 0);
}

embed_word protocore_sunspec_writer_finish(const SunSpecWriter *w)
{
    return w->error ? 0 : w->pos;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SUNSPEC
