// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hostlink.c
 * @brief Omron Host Link (C-mode) frame builder + parser (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HOSTLINK

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/hostlink/hostlink.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_hostlink_build(const embed_u8 *work);
void protocore_hostlink_fcs(const embed_u8 *work);

void protocore_hostlink_fcs(const embed_u8 *work)
{
    (void)work;
    const char *data = HostlinkV.fcs_args.data;
    embed_word len = HostlinkV.fcs_args.len;

    embed_u8 f = 0;
    for (embed_word i = 0; i < len; i++)
    {
        f ^= (embed_u8)data[i];
    }
    HostlinkV.value = f;
}

static char hex_digit(embed_u8 v)
{
    return (char)(v < 10 ? '0' + v : 'A' + (v - 10));
}

// Parse one hex digit (0-9 A-F a-f) into 0..15, or -1 if invalid.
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

void protocore_hostlink_build(const embed_u8 *work)
{
    char *buf = HostlinkV.build_args.buf;
    embed_word cap = HostlinkV.build_args.cap;
    embed_u8 node = HostlinkV.build_args.node;
    const char *header_code = HostlinkV.build_args.header_code;
    const char *text = HostlinkV.build_args.text;
    embed_word text_len = HostlinkV.build_args.text_len;

    if (!buf || !header_code || node > 99 || (text_len && !text))
    {
        HostlinkV.n = 0;
        return;
    }
    if (header_code[0] == '\0' || header_code[1] == '\0') // need exactly 2 header characters
    {
        HostlinkV.n = 0;
        return;
    }
    embed_word total = 1 + 2 + 2 + text_len + 2 + 2; // @ + UU + XX + text + FCS + *CR
    if (total >= cap)                                // need room for the frame + a NUL terminator
    {
        HostlinkV.n = 0;
        return;
    }

    embed_word p = 0;
    buf[p++] = '@';
    buf[p++] = (char)('0' + node / 10);
    buf[p++] = (char)('0' + node % 10);
    buf[p++] = header_code[0];
    buf[p++] = header_code[1];
    if (text_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = text, .bytes = text_len);
        p += text_len;
    }
    HostlinkV.fcs_args.data = buf;
    HostlinkV.fcs_args.len = p;
    protocore_hostlink_fcs(work);
    embed_u8 f = HostlinkV.value; // XOR over '@' .. end of text
    buf[p++] = hex_digit((embed_u8)(f >> 4));
    buf[p++] = hex_digit((embed_u8)(f & 0x0F));
    buf[p++] = '*';
    buf[p++] = '\r';
    buf[p] = '\0'; // NUL-terminate so callers may treat the ASCII frame as a string (matches protocore_sdi12_build)
    HostlinkV.n = p;
}

void protocore_hostlink_parse(const embed_u8 *work)
{
    const char *buf = HostlinkV.parse_args.buf;
    embed_word len = HostlinkV.parse_args.len;
    HostlinkFrame *out = HostlinkV.parse_args.out;

    // minimum: @ UU XX FF * CR = 1 + 2 + 2 + 2 + 1 + 1 = 9
    if (!buf || !out || len < 9)
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }
    if (buf[0] != '@' || buf[len - 1] != '\r' || buf[len - 2] != '*')
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }
    if (buf[1] < '0' || buf[1] > '9' || buf[2] < '0' || buf[2] > '9')
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }

    embed_word fcs_pos = len - 4; // the two FCS chars precede '*' CR
    int hi = hex_val(buf[fcs_pos]);
    int lo = hex_val(buf[fcs_pos + 1]);
    if (hi < 0 || lo < 0)
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 got = (embed_u8)((hi << 4) | lo);
    HostlinkV.fcs_args.data = buf;
    HostlinkV.fcs_args.len = fcs_pos;
    protocore_hostlink_fcs(work);
    if (HostlinkV.value != got) // XOR over '@' .. last text char
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }

    out->node = (embed_u8)((buf[1] - '0') * 10 + (buf[2] - '0'));
    out->header_code[0] = buf[3];
    out->header_code[1] = buf[4];
    out->header_code[2] = '\0';
    out->text = buf + 5;
    out->text_len = fcs_pos - 5;
    HostlinkV.ok = EMBED_TRUE;
}

void protocore_hostlink_end_code(const embed_u8 *work)
{
    (void)work;
    const HostlinkFrame *f = HostlinkV.end_code_args.f;
    embed_u8 *code = HostlinkV.end_code_args.code;

    if (!f || f->text_len < 2)
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }
    int hi = hex_val(f->text[0]);
    int lo = hex_val(f->text[1]);
    if (hi < 0 || lo < 0)
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }
    if (code)
    {
        *code = (embed_u8)((hi << 4) | lo);
    }
    HostlinkV.ok = EMBED_TRUE;
}

void protocore_hostlink_build_read(const embed_u8 *work)
{
    char *buf = HostlinkV.build_read_args.buf;
    embed_word cap = HostlinkV.build_read_args.cap;
    embed_u8 node = HostlinkV.build_read_args.node;
    embed_u16 address = HostlinkV.build_read_args.address;
    embed_u16 count = HostlinkV.build_read_args.count;

    if (address > 9999 || count > 9999 || count == 0)
    {
        HostlinkV.n = 0;
        return;
    }
    char text[8]; // 4-digit beginning word address + 4-digit word count, zero-padded decimal
    text[0] = (char)('0' + (address / 1000) % 10);
    text[1] = (char)('0' + (address / 100) % 10);
    text[2] = (char)('0' + (address / 10) % 10);
    text[3] = (char)('0' + address % 10);
    text[4] = (char)('0' + (count / 1000) % 10);
    text[5] = (char)('0' + (count / 100) % 10);
    text[6] = (char)('0' + (count / 10) % 10);
    text[7] = (char)('0' + count % 10);
    HostlinkV.build_args.buf = buf;
    HostlinkV.build_args.cap = cap;
    HostlinkV.build_args.node = node;
    HostlinkV.build_args.header_code = "RD";
    HostlinkV.build_args.text = text;
    HostlinkV.build_args.text_len = EMBED_SIZEOF(text);
    protocore_hostlink_build(work);
    HostlinkV.build_args.text = EMBED_NULL;
}

void protocore_hostlink_read_word(const embed_u8 *work)
{
    (void)work;
    const HostlinkFrame *f = HostlinkV.read_word_args.f;
    embed_word index = HostlinkV.read_word_args.index;
    embed_u16 *out = HostlinkV.read_word_args.out;

    if (!f || !out)
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }
    // A read response's text is the 2-char end code followed by 4-hex-char word values.
    // The test divides the length. A product with a large index wraps.
    if (f->text_len < 2u || index >= (f->text_len - 2u) / 4u)
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }
    const embed_word pos = 2u + index * 4u;
    int a = hex_val(f->text[pos]);
    int b = hex_val(f->text[pos + 1]);
    int c = hex_val(f->text[pos + 2]);
    int d = hex_val(f->text[pos + 3]);
    if (a < 0 || b < 0 || c < 0 || d < 0)
    {
        HostlinkV.ok = EMBED_FALSE;
        return;
    }
    *out = (embed_u16)((a << 12) | (b << 8) | (c << 4) | d);
    HostlinkV.ok = EMBED_TRUE;
}

void protocore_hostlink_build_write(const embed_u8 *work)
{
    char *buf = HostlinkV.build_write_args.buf;
    embed_word cap = HostlinkV.build_write_args.cap;
    embed_u8 node = HostlinkV.build_write_args.node;
    embed_u16 address = HostlinkV.build_write_args.address;
    const embed_u16 *words = HostlinkV.build_write_args.words;
    embed_word word_count = HostlinkV.build_write_args.word_count;

    if (!buf || node > 99 || address > 9999 || word_count == 0 || !words)
    {
        HostlinkV.n = 0;
        return;
    }
    if (word_count > cap / 4) // fail closed before word_count*4 could overflow / exceed the buffer
    {
        HostlinkV.n = 0;
        return;
    }
    // @ + UU + WR + addr(4) + word_count*4 hex + FCS(2) + *CR, plus a NUL terminator.
    embed_word total = 1 + 2 + 2 + 4 + word_count * 4 + 2 + 2;
    if (total >= cap)
    {
        HostlinkV.n = 0;
        return;
    }

    embed_word p = 0;
    buf[p++] = '@';
    buf[p++] = (char)('0' + node / 10);
    buf[p++] = (char)('0' + node % 10);
    buf[p++] = 'W';
    buf[p++] = 'R';
    buf[p++] = (char)('0' + (address / 1000) % 10);
    buf[p++] = (char)('0' + (address / 100) % 10);
    buf[p++] = (char)('0' + (address / 10) % 10);
    buf[p++] = (char)('0' + address % 10);
    for (embed_word i = 0; i < word_count; i++)
    {
        embed_u16 w = words[i];
        buf[p++] = hex_digit((embed_u8)((w >> 12) & 0x0F));
        buf[p++] = hex_digit((embed_u8)((w >> 8) & 0x0F));
        buf[p++] = hex_digit((embed_u8)((w >> 4) & 0x0F));
        buf[p++] = hex_digit((embed_u8)(w & 0x0F));
    }
    HostlinkV.fcs_args.data = buf;
    HostlinkV.fcs_args.len = p;
    protocore_hostlink_fcs(work);
    embed_u8 f = HostlinkV.value; // XOR over '@' .. last data char
    buf[p++] = hex_digit((embed_u8)(f >> 4));
    buf[p++] = hex_digit((embed_u8)(f & 0x0F));
    buf[p++] = '*';
    buf[p++] = '\r';
    buf[p] = '\0'; // NUL-terminate so callers may treat the ASCII frame as a string
    HostlinkV.n = p;
}

/** @brief The operands and the outcome. */
HostlinkVars HostlinkV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HOSTLINK
