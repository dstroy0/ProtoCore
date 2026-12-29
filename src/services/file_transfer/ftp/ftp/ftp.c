// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ftp.c
 * @brief FTP client wire codec implementation (see ftp.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FTP

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/file_transfer/ftp/ftp/ftp.h"

EMBED_BEGIN_DECLS

static const embed_word FTP_SENT = (embed_word)-1; // "overflowed" sentinel threaded through the emitters

/** @brief The octets of a reply code and the character behind it (RFC 959 sec 4.2). */
#define FTP_REPLY_HEAD 4u
/** @brief The octets of the shortest group of RFC 2428 sec 3, which has one digit: (|||1|). */
#define FTP_EPSV_LEAST 7u

// Append raw bytes; propagates the overflow sentinel.
static embed_word protocore_ftp_emit(char *buf, embed_word cap, embed_word n, const char *s, embed_word slen)
{
    // Overflow-safe bound: n <= cap is invariant (every non-sentinel return is <= cap), but guard
    // n > cap explicitly so cap - n provably cannot underflow. Written as subtraction so a huge
    // slen cannot wrap n + slen.
    if (n == FTP_SENT || n > cap || slen > cap - n)
    {
        return FTP_SENT; // caller passes n from 0 or a prior emit's return,
                         // which the invariant above keeps <= cap
    }
    // The guard above proves n + slen <= cap. Thus this write stays inside buf[0, cap). S3519 can't link
    // buf's size to the separate cap parameter and follows an infeasible path.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + n, .src = s,
               .bytes = slen); // NOSONAR - bound proven above; analyzer follows an infeasible path
    return n + slen;
}

// Append an unsigned decimal; propagates the overflow sentinel.
static embed_word protocore_ftp_emit_uint(char *buf, embed_word cap, embed_word n, unsigned v)
{
    if (n == FTP_SENT)
    {
        return FTP_SENT;
    }
    char rev[10];
    int ri = 0;
    if (v == 0)
    {
        rev[ri++] = '0';
    }
    else
    {
        while (v)
        {
            rev[ri++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    if ((embed_word)ri > cap - n) // n <= cap invariant (checked above); subtraction form can't overflow
    {
        return FTP_SENT;
    }
    for (int k = 0; k < ri; k++)
    {
        buf[n + (embed_word)k] = rev[ri - 1 - k];
    }
    return n + (embed_word)ri;
}

// Finish: on no overflow and room for the NUL, terminate and return the length; else 0.
static embed_word protocore_ftp_finish(char *buf, embed_word cap, embed_word n)
{
    if (n == FTP_SENT || n >= cap) // no room for the NUL (n == cap); n <= cap invariant avoids n + 1 overflow
    {
        return 0;
    }
    buf[n] = 0;
    return n;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_ftp_build_command(const embed_u8 *work)
{
    (void)work;
    char *buf = FtpV.build_command_args.buf;
    embed_word cap = FtpV.build_command_args.cap;
    const char *verb = FtpV.build_command_args.verb;
    const char *arg = FtpV.build_command_args.arg;

    if (!buf || !verb || !verb[0])
    {
        FtpV.n = 0;
        return;
    }
    embed_word n = 0;
    n = protocore_ftp_emit(buf, cap, n, verb, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = verb, .cap = cap));
    if (arg && arg[0])
    {
        n = protocore_ftp_emit(buf, cap, n, " ", 1);
        n = protocore_ftp_emit(buf, cap, n, arg, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = arg, .cap = cap));
    }
    n = protocore_ftp_emit(buf, cap, n, "\r\n", 2);
    FtpV.n = protocore_ftp_finish(buf, cap, n);
}

void protocore_ftp_build_port(const embed_u8 *work)
{
    (void)work;
    char *buf = FtpV.build_port_args.buf;
    embed_word cap = FtpV.build_port_args.cap;
    const embed_u8 *ip = FtpV.build_port_args.ip;
    embed_u16 port = FtpV.build_port_args.port;

    if (!buf || !ip)
    {
        FtpV.n = 0;
        return;
    }
    embed_word n = 0;
    n = protocore_ftp_emit(buf, cap, n, "PORT ", 5);
    for (int i = 0; i < 4; i++)
    {
        n = protocore_ftp_emit_uint(buf, cap, n, ip[i]);
        n = protocore_ftp_emit(buf, cap, n, ",", 1);
    }
    n = protocore_ftp_emit_uint(buf, cap, n, (unsigned)(port >> 8));
    n = protocore_ftp_emit(buf, cap, n, ",", 1);
    n = protocore_ftp_emit_uint(buf, cap, n, (unsigned)(port & 0xFF));
    n = protocore_ftp_emit(buf, cap, n, "\r\n", 2);
    FtpV.n = protocore_ftp_finish(buf, cap, n);
}

void protocore_ftp_build_eprt(const embed_u8 *work)
{
    (void)work;
    char *buf = FtpV.build_eprt_args.buf;
    embed_word cap = FtpV.build_eprt_args.cap;
    const char *ip_str = FtpV.build_eprt_args.ip_str;
    embed_bool ipv6 = FtpV.build_eprt_args.ipv6;
    embed_u16 port = FtpV.build_eprt_args.port;

    if (!buf || !ip_str || !ip_str[0])
    {
        FtpV.n = 0;
        return;
    }
    embed_word n = 0;
    n = protocore_ftp_emit(buf, cap, n, "EPRT |", 6);
    n = protocore_ftp_emit(buf, cap, n, ipv6 ? "2" : "1", 1);
    n = protocore_ftp_emit(buf, cap, n, "|", 1);
    n = protocore_ftp_emit(buf, cap, n, ip_str, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ip_str, .cap = cap));
    n = protocore_ftp_emit(buf, cap, n, "|", 1);
    n = protocore_ftp_emit_uint(buf, cap, n, port);
    n = protocore_ftp_emit(buf, cap, n, "|\r\n", 3);
    FtpV.n = protocore_ftp_finish(buf, cap, n);
}

static embed_bool protocore_ftp_is_3digit(const char *p)
{
    return p[0] >= '0' && p[0] <= '9' && p[1] >= '0' && p[1] <= '9' && p[2] >= '0' && p[2] <= '9';
}

static int protocore_ftp_code3(const char *p)
{
    return (p[0] - '0') * 100 + (p[1] - '0') * 10 + (p[2] - '0');
}

// Index just past the LF of the line starting at @p start, or 0 if the line is not yet complete.
static embed_word protocore_ftp_line_end(const char *buf, embed_word len, embed_word start)
{
    for (embed_word i = start; i < len; i++)
    {
        if (buf[i] == '\n')
        {
            return i + 1;
        }
    }
    return 0;
}

void protocore_ftp_parse_reply(const embed_u8 *work)
{
    (void)work;
    const char *buf = FtpV.parse_reply_args.buf;
    embed_word len = FtpV.parse_reply_args.len;
    int *code = FtpV.parse_reply_args.code;
    embed_word *consumed = FtpV.parse_reply_args.consumed;

    if (!buf || len < 4 || !protocore_ftp_is_3digit(buf))
    {
        FtpV.ok = EMBED_FALSE;
        return;
    }
    int first = protocore_ftp_code3(buf);
    char sep = buf[3];

    if (sep == ' ')
    {
        embed_word eol = protocore_ftp_line_end(buf, len, 0);
        if (!eol)
        {
            FtpV.ok = EMBED_FALSE; // line not fully received
            return;
        }
        *code = first;
        *consumed = eol;
        FtpV.ok = EMBED_TRUE;
        return;
    }
    if (sep != '-')
    {
        FtpV.ok = EMBED_FALSE; // malformed: the separator must be SP or '-'
        return;
    }

    // Multiline: end at the first line that begins with the same code followed by a space.
    embed_word pos = protocore_ftp_line_end(buf, len, 0);
    if (!pos)
    {
        FtpV.ok = EMBED_FALSE;
        return;
    }
    while (pos < len)
    {
        if (len - pos >= 4 && protocore_ftp_is_3digit(buf + pos) && protocore_ftp_code3(buf + pos) == first &&
            buf[pos + 3] == ' ')
        {
            embed_word eol = protocore_ftp_line_end(buf, len, pos);
            if (!eol)
            {
                FtpV.ok = EMBED_FALSE; // terminator line not fully received
                return;
            }
            *code = first;
            *consumed = eol;
            FtpV.ok = EMBED_TRUE;
            return;
        }
        embed_word eol = protocore_ftp_line_end(buf, len, pos);
        if (!eol)
        {
            FtpV.ok = EMBED_FALSE; // partial continuation line; need more
            return;
        }
        pos = eol;
    }
    FtpV.ok = EMBED_FALSE; // no terminator yet
}

void protocore_ftp_parse_pasv(const embed_u8 *work)
{
    (void)work;
    const char *buf = FtpV.parse_pasv_args.buf;
    embed_word len = FtpV.parse_pasv_args.len;
    embed_u8 *ip = FtpV.parse_pasv_args.ip;
    embed_u16 *port = FtpV.parse_pasv_args.port;

    if (!buf || !ip || !port)
    {
        FtpV.ok = EMBED_FALSE;
        return;
    }
    // RFC 1123 sec 4.1.2.6: the parentheses of RFC 959 can be absent. The first digit behind the reply code starts the
    // host number.
    if (len < FTP_REPLY_HEAD || !protocore_ftp_is_3digit(buf))
    {
        FtpV.ok = EMBED_FALSE;
        return;
    }
    embed_word i = FTP_REPLY_HEAD;
    i += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = buf + i, .cap = len - i, .other = "0123456789");

    unsigned nums[6];
    for (int ni = 0; ni < 6; ni++)
    {
        if (i >= len || buf[i] < '0' || buf[i] > '9')
        {
            FtpV.ok = EMBED_FALSE; // the guard above guarantees at least one digit in this field
            return;
        }
        unsigned v = 0;
        while (i < len && buf[i] >= '0' && buf[i] <= '9')
        {
            v = v * 10 + (unsigned)(buf[i] - '0');
            if (v > 255)
            {
                FtpV.ok = EMBED_FALSE;
                return;
            }
            i++;
        }
        nums[ni] = v;
        if (ni < 5)
        {
            if (i >= len || buf[i] != ',')
            {
                FtpV.ok = EMBED_FALSE;
                return;
            }
            i++;
        }
    }
    ip[0] = (embed_u8)nums[0];
    ip[1] = (embed_u8)nums[1];
    ip[2] = (embed_u8)nums[2];
    ip[3] = (embed_u8)nums[3];
    *port = (embed_u16)(nums[4] * 256 + nums[5]);
    FtpV.ok = EMBED_TRUE;
}

void protocore_ftp_parse_epsv(const embed_u8 *work)
{
    (void)work;
    const char *buf = FtpV.parse_epsv_args.buf;
    embed_word len = FtpV.parse_epsv_args.len;
    embed_u16 *port = FtpV.parse_epsv_args.port;

    if (!buf || !port)
    {
        FtpV.ok = EMBED_FALSE;
        return;
    }
    embed_word i = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = buf, .cap = len, .other = "(");
    // RFC 2428 sec 3: the parentheses hold <d><d><d><tcp-port><d>. The first two fields are blank, thus the three
    // delimiters are together. Sec 2 has the delimiter from ASCII 33 to 126.
    if (len < FTP_EPSV_LEAST || i > len - FTP_EPSV_LEAST)
    {
        FtpV.ok = EMBED_FALSE;
        return;
    }
    const char d = buf[i + 1u];
    if (d < '!' || d > '~' || buf[i + 2u] != d || buf[i + 3u] != d || buf[i + 4u] < '0' || buf[i + 4u] > '9')
    {
        FtpV.ok = EMBED_FALSE;
        return;
    }
    i += 4u;
    unsigned v = 0;
    while (i < len && buf[i] >= '0' && buf[i] <= '9')
    {
        v = v * 10 + (unsigned)(buf[i] - '0');
        if (v > 65535)
        {
            FtpV.ok = EMBED_FALSE;
            return;
        }
        i++;
    }
    if (len - i < 2u || buf[i] != d || buf[i + 1u] != ')')
    {
        FtpV.ok = EMBED_FALSE;
        return;
    }
    *port = (embed_u16)v;
    FtpV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
FtpVars FtpV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FTP
