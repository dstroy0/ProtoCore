// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dnc.c
 * @brief CNC RS-232 DNC drip-feed codec implementation (see dnc.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DNC

#include "services/machine_tool/dnc/dnc/dnc.h"

EMBED_BEGIN_DECLS

// EIA RS-244 punched-tape code. One source of truth for both translation directions.
// Each EIA byte is the 8-track hole pattern (bit 0 = channel 1 .. bit 7 = channel 8) with
// odd parity in channel 5 (0x10): every entry has an odd number of set bits. The digit and
// letter values follow the standard zone (6+7 / 7 / 6) + BCD-digit + parity construction and
// are individually parity-checked by the host tests.
typedef struct
{
    char ascii;
    embed_u8 eia;
} DncEiaPair;

static const DncEiaPair DNC_EIA_MAP[] = {
    // digits (BCD in channels 1-4; 0 is channel 6)
    {'0', 0x20},
    {'1', 0x01},
    {'2', 0x02},
    {'3', 0x13},
    {'4', 0x04},
    {'5', 0x15},
    {'6', 0x16},
    {'7', 0x07},
    {'8', 0x08},
    {'9', 0x19},
    // A-I (channels 6+7 zone + digit 1-9)
    {'A', 0x61},
    {'B', 0x62},
    {'C', 0x73},
    {'D', 0x64},
    {'E', 0x75},
    {'F', 0x76},
    {'G', 0x67},
    {'H', 0x68},
    {'I', 0x79},
    // J-R (channel 7 zone + digit 1-9)
    {'J', 0x51},
    {'K', 0x52},
    {'L', 0x43},
    {'M', 0x54},
    {'N', 0x45},
    {'O', 0x46},
    {'P', 0x57},
    {'Q', 0x58},
    {'R', 0x49},
    // S-Z (channel 6 zone + digit 2-9)
    {'S', 0x32},
    {'T', 0x23},
    {'U', 0x34},
    {'V', 0x25},
    {'W', 0x26},
    {'X', 0x37},
    {'Y', 0x38},
    {'Z', 0x29},
    // NC punctuation + controls (EIA has no lowercase, no ':' '(' ')')
    {' ', 0x10},
    {'.', 0x6B},
    {'-', 0x40},
    {'+', 0x70},
    {'/', 0x31},
    {'\t', 0x3E},
    // the '%' rewind-stop is EIA End-of-Record
    {'%', (embed_u8)DNC_EIA_EOR},
};

static const embed_word DNC_EIA_MAP_LEN = EMBED_SIZEOF(DNC_EIA_MAP) / EMBED_SIZEOF(DNC_EIA_MAP[0]);

embed_u8 protocore_dnc_iso_to_eia(char c)
{
    for (embed_word i = 0; i < DNC_EIA_MAP_LEN; i++)
    {
        if (DNC_EIA_MAP[i].ascii == c)
        {
            return DNC_EIA_MAP[i].eia;
        }
    }
    return 0xFF; // no EIA representation - fail closed
}

char protocore_dnc_eia_to_iso(embed_u8 b)
{
    for (embed_word i = 0; i < DNC_EIA_MAP_LEN; i++)
    {
        if (DNC_EIA_MAP[i].eia == b)
        {
            return DNC_EIA_MAP[i].ascii;
        }
    }
    return 0; // unknown EIA code (e.g. blank / runout)
}

embed_u8 protocore_dnc_iso_add_parity(embed_u8 ascii7)
{
    embed_u8 v = ascii7 & 0x7F;
    embed_u8 x = v;
    embed_u8 p = 0;
    while (x) // p = 1 when v has an odd number of set bits
    {
        p ^= 1;
        x &= (embed_u8)(x - 1);
    }
    return (embed_u8)(v | (p ? 0x80 : 0x00)); // even parity: set bit 7 to make the total even
}

void protocore_dnc_flow_init(DncFlow *f)
{
    f->paused = EMBED_FALSE;
}

embed_bool protocore_dnc_flow_feed(DncFlow *f, embed_u8 rx)
{
    if (rx == (embed_u8)DNC_XOFF)
    {
        f->paused = EMBED_TRUE;
        return EMBED_TRUE;
    }
    if (rx == (embed_u8)DNC_XON)
    {
        f->paused = EMBED_FALSE;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// Append one End-of-Block to out[n..]; returns the new count or 0 on overflow.
static embed_word dnc_put_eob(const DncCfg *cfg, embed_u8 *out, embed_word cap, embed_word n)
{
    if (cfg->code == DNC_CODE_EIA)
    {
        if (n >= cap)
        {
            return 0;
        }
        out[n++] = (embed_u8)DNC_EIA_EOB;
        return n;
    }
    if (cfg->crlf)
    {
        embed_u8 cr = cfg->even_parity ? protocore_dnc_iso_add_parity(0x0D) : 0x0D;
        if (n >= cap)
        {
            return 0;
        }
        out[n++] = cr;
    }
    embed_u8 lf = cfg->even_parity ? protocore_dnc_iso_add_parity(0x0A) : 0x0A;
    if (n >= cap)
    {
        return 0;
    }
    out[n++] = lf;
    return n;
}

embed_word protocore_dnc_encode_block(const DncCfg *cfg, const char *line, embed_word line_len, embed_u8 *out,
                                      embed_word out_cap)
{
    embed_word n = 0;
    for (embed_word i = 0; i < line_len; i++)
    {
        embed_u8 b;
        if (cfg->code == DNC_CODE_EIA)
        {
            embed_u8 e = protocore_dnc_iso_to_eia(line[i]);
            if (e == 0xFF)
            {
                return 0; // non-representable character - fail closed
            }
            b = e;
        }
        else
        {
            b = (embed_u8)line[i] & 0x7F;
            if (cfg->even_parity)
            {
                b = protocore_dnc_iso_add_parity(b);
            }
        }
        if (n >= out_cap)
        {
            return 0;
        }
        out[n++] = b;
    }
    return dnc_put_eob(cfg, out, out_cap, n);
}

embed_word protocore_dnc_encode_marker(const DncCfg *cfg, embed_u8 *out, embed_word out_cap)
{
    embed_word n = 0;
    if (cfg->code == DNC_CODE_EIA)
    {
        if (n >= out_cap)
        {
            return 0;
        }
        out[n++] = (embed_u8)DNC_EIA_EOR;
    }
    else
    {
        embed_u8 pct = cfg->even_parity ? protocore_dnc_iso_add_parity(0x25) : 0x25;
        if (n >= out_cap)
        {
            return 0;
        }
        out[n++] = pct;
    }
    return dnc_put_eob(cfg, out, out_cap, n);
}

embed_word protocore_dnc_encode_leader(const DncCfg *cfg, embed_u8 *out, embed_word out_cap)
{
    embed_u16 n = cfg->leader_len;
    if ((embed_word)n > out_cap)
    {
        return 0;
    }
    for (embed_u16 i = 0; i < n; i++)
    {
        out[i] = 0x00; // NUL runout - skipped by the reader until the first '%'
    }
    return n;
}

void protocore_dnc_decode_init(DncDecoder *d, DncCode code)
{
    d->code = code;
    d->len = 0;
    d->overflow = EMBED_FALSE;
    d->in_program = EMBED_FALSE;
    d->line_ready = EMBED_FALSE;
    d->line[0] = 0;
}

DncEvent protocore_dnc_decode_feed(DncDecoder *d, embed_u8 wire)
{
    // The line delivered by the previous call is now consumed; start fresh.
    if (d->line_ready)
    {
        d->line_ready = EMBED_FALSE;
        d->len = 0;
        d->line[0] = 0;
    }

    // Note: XON/XOFF are NOT filtered here. Flow control rides the reverse channel
    // (controller -> sender), handled by protocore_dnc_flow_feed; this decodes the forward program
    // stream, where 0x13 is the EIA data character '3', not DC3.
    embed_bool is_eob = EMBED_FALSE;
    embed_bool is_marker = EMBED_FALSE;
    embed_u8 ascii = 0;

    if (d->code == DNC_CODE_EIA)
    {
        if (wire == (embed_u8)DNC_EIA_EOB)
        {
            is_eob = EMBED_TRUE;
        }
        else if (wire == (embed_u8)DNC_EIA_EOR)
        {
            is_marker = EMBED_TRUE;
        }
        else
        {
            ascii = (embed_u8)protocore_dnc_eia_to_iso(wire); // 0 for blank/runout/unknown -> ignored
        }
    }
    else
    {
        embed_u8 v = wire & 0x7F; // strip even parity
        if (v == '\n')
        {
            is_eob = EMBED_TRUE;
        }
        else if (v == '%')
        {
            is_marker = EMBED_TRUE;
        }
        else if (v == '\r' || v == 0x00 || v == (embed_u8)DNC_EIA_DEL)
        {
            ascii = 0; // CR / NUL / DEL runout - ignored
        }
        else
        {
            ascii = v;
        }
    }

    if (is_marker)
    {
        d->len = 0; // a marker stands alone; discard any partial block
        d->overflow = EMBED_FALSE;
        d->line[0] = 0;
        if (!d->in_program)
        {
            d->in_program = EMBED_TRUE;
            return DNC_EV_PROG_START;
        }
        d->in_program = EMBED_FALSE;
        return DNC_EV_PROG_END;
    }

    if (is_eob)
    {
        if (d->overflow)
        {
            d->overflow = EMBED_FALSE;
            d->len = 0;
            d->line[0] = 0;
            return DNC_EV_OVERFLOW;
        }
        if (d->len == 0)
        {
            return DNC_EV_NONE; // blank block (leader / CR LF pair) - nothing to report
        }
        d->line[d->len] = 0;
        d->line_ready = EMBED_TRUE; // keep line/len valid for the caller until the next feed
        return DNC_EV_LINE;
    }

    if (ascii == 0)
    {
        return DNC_EV_NONE; // ignored character
    }

    if (d->overflow)
    {
        return DNC_EV_NONE; // dropping the rest of an over-long block until its EOB
    }
    if (d->len >= PROTOCORE_DNC_LINE_MAX)
    {
        d->overflow = EMBED_TRUE;
        return DNC_EV_NONE;
    }
    d->line[d->len++] = (char)ascii;
    return DNC_EV_NONE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNC
