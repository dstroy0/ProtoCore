// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file proxy_protocol.c
 * @brief HAProxy PROXY protocol v1 / v2 parser + builder (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_PROXY_PROTOCOL

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/proxy_protocol/proxy_protocol.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

static const embed_u8 kV2Sig[PROXY_V2_SIG_LEN] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
                                                  0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};

static embed_u16 rd16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | p[1]);
}

static embed_u32 rd32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | p[3];
}

// Parse a dotted-quad IPv4 in [s, s+n) into a host-order uint32; false on malformed.
static embed_bool parse_ipv4(const char *s, embed_word n, embed_u32 *out)
{
    embed_u32 v = 0;
    int octets = 0;
    embed_word i = 0;
    while (octets < 4)
    {
        if (i >= n || s[i] < '0' || s[i] > '9')
        {
            return EMBED_FALSE;
        }
        embed_u32 o = 0;
        embed_word digits = 0;
        const embed_bool zero_first = s[i] == '0';
        while (i < n && s[i] >= '0' && s[i] <= '9')
        {
            o = o * 10 + (embed_u32)(s[i] - '0');
            i++;
            if (++digits > 3 || o > 255)
            {
                return EMBED_FALSE;
            }
        }
        if (zero_first && digits > 1) // sec 2.1 does not permit a leading zero
        {
            return EMBED_FALSE;
        }
        v = (v << 8) | o;
        octets++;
        if (octets < 4)
        {
            if (i >= n || s[i] != '.')
            {
                return EMBED_FALSE;
            }
            i++;
        }
    }
    if (i != n) // junk after the number
    {
        return EMBED_FALSE;
    }
    *out = v;
    return EMBED_TRUE;
}

static embed_bool parse_u16(const char *s, embed_word n, embed_u16 *out)
{
    // n == 0 is never true here. Both call sites (below, in parse_v1) pass a token from the
    // space-delimited tokenizer of parse_v1. That tokenizer records only tokens of length >= 1.
    if (n == 0 || n > 5 || (n > 1 && s[0] == '0')) // sec 2.1 does not permit a leading zero
    {
        return EMBED_FALSE;
    }
    embed_u32 v = 0;
    for (embed_word i = 0; i < n; i++)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            return EMBED_FALSE;
        }
        v = v * 10 + (embed_u32)(s[i] - '0');
    }
    if (v > 0xFFFF)
    {
        return EMBED_FALSE;
    }
    *out = (embed_u16)v;
    return EMBED_TRUE;
}

// Parse the v1 text header (already known to start with "PROXY ").
static embed_bool parse_v1(const embed_u8 *buf, embed_word len, ProxyInfo *out, embed_word *consumed)
{
    // Find the CRLF at the end of the line. The line has 107 octets at most.
    embed_word crlf = len;
    embed_word scan = len < 108 ? len : 108;
    for (embed_word i = 0; i + 1 < scan; i++)
    {
        if (buf[i] == '\r' && buf[i + 1] == '\n')
        {
            crlf = i;
            break;
        }
    }
    if (crlf == len)
    {
        return EMBED_FALSE; // line not complete
    }
    if (crlf + 2 > 107)
    {
        return EMBED_FALSE; // the line, with its CRLF, has 107 octets at most
    }

    const char *s = (const char *)buf;
    // Tokenize the line by single spaces.
    const char *tok[6];
    embed_word tlen[6];
    embed_word ntok = 0;
    embed_word i = 0;
    while (i < crlf && ntok < 6)
    {
        while (i < crlf && s[i] == ' ')
        {
            i++;
        }
        if (i >= crlf)
        {
            break;
        }
        embed_word start = i;
        while (i < crlf && s[i] != ' ')
        {
            i++;
        }
        tok[ntok] = s + start;
        tlen[ntok] = i - start;
        ntok++;
    }
    out->version = 1;
    out->has_addr = EMBED_FALSE;
    out->src_addr = 0;
    out->dst_addr = 0;
    out->src_port = 0;
    out->dst_port = 0;
    *consumed = crlf + 2;
    // "PROXY TCP4 <src> <dst> <sport> <dport>". TCP4, TCP6 and UNKNOWN are the published family
    // tokens. Any other sequence does not match the protocol, and the parse drops it.
    embed_bool tcp4 = (ntok == 6 && tlen[1] == 4 &&
                       EMBED_CALL(memor.cmp, MemoriaCfg, .src = tok[1], .other = "TCP4", .bytes = 4) == 0);
    embed_bool tcp6 = (ntok == 6 && tlen[1] == 4 &&
                       EMBED_CALL(memor.cmp, MemoriaCfg, .src = tok[1], .other = "TCP6", .bytes = 4) == 0);
    embed_bool unknown = (ntok >= 2 && tlen[1] == 7 &&
                          EMBED_CALL(memor.cmp, MemoriaCfg, .src = tok[1], .other = "UNKNOWN", .bytes = 7) == 0);
    if (!tcp4 && !tcp6 && !unknown)
    {
        return EMBED_FALSE;
    }
    if (tcp4)
    {
        // A TCP4 line whose fields are outside the published ranges is the same mismatch.
        if (!parse_ipv4(tok[2], tlen[2], &out->src_addr) || !parse_ipv4(tok[3], tlen[3], &out->dst_addr) ||
            !parse_u16(tok[4], tlen[4], &out->src_port) || !parse_u16(tok[5], tlen[5], &out->dst_port))
        {
            return EMBED_FALSE;
        }
        out->has_addr = EMBED_TRUE;
    }
    return EMBED_TRUE;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_proxy_protocol_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = ProxyProtocolV.parse_args.buf;
    embed_word len = ProxyProtocolV.parse_args.len;
    ProxyInfo *out = ProxyProtocolV.parse_args.out;
    embed_word *consumed = ProxyProtocolV.parse_args.consumed;

    if (!buf || !out || !consumed)
    {
        ProxyProtocolV.ok = EMBED_FALSE;
        return;
    }

    // v2: the 12-octet binary signature.
    if (len >= PROXY_V2_SIG_LEN &&
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = buf, .other = kV2Sig, .bytes = PROXY_V2_SIG_LEN) == 0)
    {
        if (len < 16) // signature + ver_cmd + fam + 2-octet length
        {
            ProxyProtocolV.ok = EMBED_FALSE;
            return;
        }
        embed_u8 ver_cmd = buf[12];
        embed_u8 fam = buf[13];
        embed_u16 addr_len = rd16(buf + 14);
        embed_word total = 16 + (embed_word)addr_len;
        if (total > len)
        {
            ProxyProtocolV.ok = EMBED_FALSE; // address block not fully buffered
            return;
        }
        if ((ver_cmd & 0xF0) != 0x20) // must be version 2
        {
            ProxyProtocolV.ok = EMBED_FALSE;
            return;
        }
        if ((ver_cmd & 0x0Fu) > 0x1u) // LOCAL and PROXY are the assigned commands
        {
            ProxyProtocolV.ok = EMBED_FALSE;
            return;
        }
        // AF_UNSPEC/AF_INET/AF_INET6/AF_UNIX over UNSPEC/STREAM/DGRAM are the assigned pairs.
        if ((fam >> 4) > 0x3u || (fam & 0x0Fu) > 0x2u)
        {
            ProxyProtocolV.ok = EMBED_FALSE;
            return;
        }
        out->version = 2;
        out->has_addr = EMBED_FALSE;
        out->src_addr = 0;
        out->dst_addr = 0;
        out->src_port = 0;
        out->dst_port = 0;
        if (ver_cmd == PROXY_V2_VER_CMD_PROXY && fam == PROXY_V2_FAM_TCP4 && addr_len >= 12)
        {
            out->src_addr = rd32(buf + 16);
            out->dst_addr = rd32(buf + 20);
            out->src_port = rd16(buf + 24);
            out->dst_port = rd16(buf + 26);
            out->has_addr = EMBED_TRUE;
        }
        *consumed = total;
        ProxyProtocolV.ok = EMBED_TRUE;
        return;
    }

    // v1: the "PROXY " text prefix.
    if (len >= 6 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = buf, .other = "PROXY ", .bytes = 6) == 0)
    {
        ProxyProtocolV.ok = parse_v1(buf, len, out, consumed);
        return;
    }

    ProxyProtocolV.ok = EMBED_FALSE; // no PROXY header present
}

void protocore_proxy_protocol_v1_build(const embed_u8 *work)
{
    (void)work;
    char *buf = ProxyProtocolV.v1_build_args.buf;
    embed_word cap = ProxyProtocolV.v1_build_args.cap;
    embed_u32 src_addr = ProxyProtocolV.v1_build_args.src_addr;
    embed_u32 dst_addr = ProxyProtocolV.v1_build_args.dst_addr;
    embed_u16 src_port = ProxyProtocolV.v1_build_args.src_port;
    embed_u16 dst_port = ProxyProtocolV.v1_build_args.dst_port;

    if (!buf)
    {
        ProxyProtocolV.n = 0;
        return;
    }
    embed_word sb_buf = 0;
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = "PROXY TCP4 ");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)((src_addr >> 24) & 0xFF)));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = ".");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)((src_addr >> 16) & 0xFF)));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = ".");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)((src_addr >> 8) & 0xFF)));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = ".");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)(src_addr & 0xFF)));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = " ");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)((dst_addr >> 24) & 0xFF)));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = ".");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)((dst_addr >> 16) & 0xFF)));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = ".");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)((dst_addr >> 8) & 0xFF)));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = ".");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)(dst_addr & 0xFF)));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = " ");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)src_port));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = " ");
    sb_buf = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = buf, .cap = cap, .at = sb_buf,
                        .val = (embed_u32)((unsigned)dst_port));
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = cap, .at = sb_buf, .text = "\r\n");
    int n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = cap, .at = sb_buf);
    // n < 0 is never true here: the format string uses only %u conversions (no wide/multibyte
    // specifiers). Thus snprintf can't fail with an encoding error for this call.
    if (n < 0 || (embed_word)n >= cap)
    {
        ProxyProtocolV.n = 0;
        return;
    }
    ProxyProtocolV.n = (embed_word)n;
}

void protocore_proxy_protocol_v2_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = ProxyProtocolV.v2_build_args.buf;
    embed_word cap = ProxyProtocolV.v2_build_args.cap;
    embed_u32 src_addr = ProxyProtocolV.v2_build_args.src_addr;
    embed_u32 dst_addr = ProxyProtocolV.v2_build_args.dst_addr;
    embed_u16 src_port = ProxyProtocolV.v2_build_args.src_port;
    embed_u16 dst_port = ProxyProtocolV.v2_build_args.dst_port;

    const embed_word total = 16 + 12; // header + TCP/IPv4 address block
    if (!buf || cap < total)
    {
        ProxyProtocolV.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = kV2Sig, .bytes = PROXY_V2_SIG_LEN);
    buf[12] = PROXY_V2_VER_CMD_PROXY;
    buf[13] = PROXY_V2_FAM_TCP4;
    buf[14] = 0x00; // address-block length (12), big-endian
    buf[15] = 0x0C;
    buf[16] = (embed_u8)(src_addr >> 24);
    buf[17] = (embed_u8)(src_addr >> 16);
    buf[18] = (embed_u8)(src_addr >> 8);
    buf[19] = (embed_u8)(src_addr);
    buf[20] = (embed_u8)(dst_addr >> 24);
    buf[21] = (embed_u8)(dst_addr >> 16);
    buf[22] = (embed_u8)(dst_addr >> 8);
    buf[23] = (embed_u8)(dst_addr);
    buf[24] = (embed_u8)(src_port >> 8);
    buf[25] = (embed_u8)(src_port);
    buf[26] = (embed_u8)(dst_port >> 8);
    buf[27] = (embed_u8)(dst_port);
    ProxyProtocolV.n = total;
}

/** @brief The operands and the outcome. */
ProxyProtocolVars ProxyProtocolV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PROXY_PROTOCOL
