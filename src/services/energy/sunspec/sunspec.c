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

static embed_u16 be16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | p[1]);
}

static embed_u32 be32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | p[3];
}

embed_bool protocore_sunspec_check_marker(const embed_u8 *regs, embed_word len)
{
    return regs && len >= 4 && be32(regs) == SUNSPEC_MARKER;
}

embed_bool protocore_sunspec_begin(const embed_u8 *regs, embed_word len, embed_word *offset)
{
    if (!offset || !protocore_sunspec_check_marker(regs, len))
    {
        return EMBED_FALSE;
    }
    *offset = 4; // past the 2-register marker
    return EMBED_TRUE;
}

embed_bool protocore_sunspec_next_model(const embed_u8 *regs, embed_word len, embed_word *offset, SunSpecModel *out)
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
    embed_u16 id = be16(regs + o);
    embed_u16 length = be16(regs + o + 2);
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

embed_u16 protocore_sunspec_u16(const embed_u8 *body, embed_word reg)
{
    return be16(body + reg * 2);
}

embed_i16 protocore_sunspec_i16(const embed_u8 *body, embed_word reg)
{
    return (embed_i16)be16(body + reg * 2);
}

embed_u32 protocore_sunspec_u32(const embed_u8 *body, embed_word reg)
{
    return be32(body + reg * 2);
}

embed_i32 protocore_sunspec_i32(const embed_u8 *body, embed_word reg)
{
    return (embed_i32)be32(body + reg * 2);
}

embed_bool protocore_sunspec_string(const embed_u8 *body, embed_word reg, embed_word nregs, char *out,
                                    embed_word out_cap)
{
    if (!body || !out || out_cap == 0)
    {
        return EMBED_FALSE;
    }
    embed_word avail = nregs * 2;
    embed_word i = 0;
    const embed_u8 *p = body + reg * 2;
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

void protocore_sunspec_writer_init(SunSpecWriter *w, embed_u8 *buf, embed_word cap)
{
    w->buf = buf;
    w->cap = cap;
    w->pos = 0;
    w->error = EMBED_FALSE;
}

static embed_bool ss_put(SunSpecWriter *w, const embed_u8 *p, embed_word n)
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

embed_bool protocore_sunspec_write_u16(SunSpecWriter *w, embed_u16 v)
{
    embed_u8 b[2] = {(embed_u8)(v >> 8), (embed_u8)v};
    return ss_put(w, b, 2);
}

embed_bool protocore_sunspec_write_i16(SunSpecWriter *w, embed_i16 v)
{
    return protocore_sunspec_write_u16(w, (embed_u16)v);
}

embed_bool protocore_sunspec_write_u32(SunSpecWriter *w, embed_u32 v)
{
    embed_u8 b[4] = {(embed_u8)(v >> 24), (embed_u8)(v >> 16), (embed_u8)(v >> 8), (embed_u8)v};
    return ss_put(w, b, 4);
}

embed_bool protocore_sunspec_write_i32(SunSpecWriter *w, embed_i32 v)
{
    return protocore_sunspec_write_u32(w, (embed_u32)v);
}

embed_bool protocore_sunspec_write_marker(SunSpecWriter *w)
{
    return protocore_sunspec_write_u32(w, SUNSPEC_MARKER);
}

embed_bool protocore_sunspec_write_model_header(SunSpecWriter *w, embed_u16 id, embed_u16 length)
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
        w->buf[w->pos + i] = (i < slen) ? (embed_u8)s[i] : 0; // NUL-pad the remainder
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
