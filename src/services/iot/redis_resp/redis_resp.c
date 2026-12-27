// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file redis_resp.c
 * @brief The RESP command encoder and the RESP cursor parser.
 *
 * The call encode_command writes a command into the caller's buffer. The text "Sending commands to a Redis
 * server" gives its form, bulk strings in one array. The call parse_reply decodes the one value at the head of the
 * octets. The value goes into the reply of the handle, and its count of octets goes into n.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_REDIS

#include "services/iot/redis_resp/redis_resp.h"

#include "cellularum_laboro/cellularum_laboro.h" // The length of an argument, the end of a line, and the doubles.
#include "memoria_operor/memoria_operor.h"       // memor.cpy: the argument octets an encode moves

EMBED_BEGIN_DECLS

// Write "<first_byte><decimal n>\r\n" into buf at *pos and advance it. The digits come lowest first
// into tmp, and go out in the other order. False when the prefix would reach cap with the NUL reserved.
static embed_bool put_len_prefix(char *buf, embed_word cap, embed_word *pos, char first_byte, embed_word n)
{
    char tmp[20];
    int t = 0;
    if (n == 0)
    {
        tmp[t++] = '0';
    }
    while (n)
    {
        tmp[t++] = (char)('0' + (n % 10));
        n /= 10;
    }
    if (*pos + 1u + (embed_word)t + 2u >= cap)
    {
        return EMBED_FALSE;
    }
    buf[(*pos)++] = first_byte;
    while (t)
    {
        buf[(*pos)++] = tmp[--t];
    }
    buf[(*pos)++] = '\r';
    buf[(*pos)++] = '\n';
    return EMBED_TRUE;
}

// The largest positive value of an Integer. The largest negative one is one more.
#define RESP_INT_MAX_MAGNITUDE ((embed_u64)9223372036854775807ll)

// Read a base-10 integer, an optional leading sign included, from [buf+from, buf+end). A number past 64 bits is an
// error, because a length that wraps puts the reader out of step with the server.
static embed_bool parse_int(const embed_u8 *buf, embed_word from, embed_word end, embed_i64 *out)
{
    embed_word i = from;
    const embed_bool neg = buf[i] == '-';
    if (neg || buf[i] == '+')
    {
        i++;
    }
    if (i >= end)
    {
        return EMBED_FALSE;
    }
    const embed_u64 most = RESP_INT_MAX_MAGNITUDE + (neg ? 1u : 0u);
    embed_u64 v = 0;
    for (; i < end; i++)
    {
        if (buf[i] < '0' || buf[i] > '9')
        {
            return EMBED_FALSE;
        }
        const embed_u64 digit = (embed_u64)(buf[i] - '0'); // 0 to 9
        if (v > (most - digit) / 10u)
        {
            return EMBED_FALSE;
        }
        v = v * 10u + digit;
    }
    *out = neg ? (embed_i64)(0ULL - v) : (embed_i64)v; // negated in two's complement, then reinterpreted
    return EMBED_TRUE;
}

// Whether the slice [buf+from, buf+end) is the text s of n letters, in either case.
static embed_bool slice_ieq(const embed_u8 *buf, embed_word from, embed_word end, const char *s, embed_word n)
{
    return end - from == n && EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = (const char *)buf + from, .other = s,
                                         .cap = n, .ci = EMBED_TRUE);
}

// The Doubles special forms `,inf\r\n`, `,-inf\r\n` and `,nan\r\n`, the leading '+' accepted. True with
// *out set when [from,end) is one of them, false with *out untouched otherwise.
static embed_bool parse_double_special(const embed_u8 *buf, embed_word from, embed_word end, double *out)
{
    if (slice_ieq(buf, from, end, "inf", 3u) || slice_ieq(buf, from, end, "+inf", 4u))
    {
        *out = 1e308 * 10.0; // overflows to +infinity
        return EMBED_TRUE;
    }
    if (slice_ieq(buf, from, end, "-inf", 4u))
    {
        *out = -1e308 * 10.0;
        return EMBED_TRUE;
    }
    if (slice_ieq(buf, from, end, "nan", 3u))
    {
        double inf = 1e308 * 10.0;
        *out = inf * 0.0; // infinity times zero is NaN
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// Decode a Doubles line, `,[<+|->]<integral>[.<fractional>][<E|e>[sign]<exponent>]\r\n` or one of the
// special forms, into a double. The number must fill the line.
static embed_bool parse_double(const embed_u8 *buf, embed_word from, embed_word end, double *out)
{
    if (parse_double_special(buf, from, end, out))
    {
        return EMBED_TRUE;
    }
    // cellul.to_double skips white space in front of the number. RESP has none there, and the CR of an empty line is
    // white space too. Thus the CR at the end always stops the read.
    const char *const line = (const char *)buf + from;
    if (EMBED_CALL(cellul.ws, CatenaFinitaCfg, .src = line, .cap = 1u))
    {
        return EMBED_FALSE;
    }
    const char *stop = line;
    *out = EMBED_CALL(cellul.to_double, TransfiguroCfg, .src = line, .end = &stop);
    return stop == (const char *)buf + end;
}

// Octets in front of the data of a Verbatim string: three of the encoding, then the colon.
#define RESP_VERBATIM_PREFIX 4u

// The length-prefixed bodies: Bulk strings ($), Bulk errors (!), Verbatim strings (=). Checks the
// declared length and the CRLF at its end against the buffered octets; `$-1` is the Null bulk string.
static embed_bool parse_bulk_body(const embed_u8 *work, embed_u8 first_byte, embed_word header_from,
                                  embed_word header_to, embed_word after_header)
{
    (void)work;
    const embed_u8 *buf = RespV.wire.buf;
    const embed_word len = RespV.wire.len;
    embed_i64 blen;
    if (!parse_int(buf, header_from, header_to, &blen))
    {
        return EMBED_FALSE;
    }
    // The Null bulk string is the length -1 exactly ("Null bulk strings"). No other negative length
    // has an encoding. Thus it is a malformed reply.
    if (first_byte == '$' && blen == -1)
    {
        RespV.reply.type = RESP_NULL;
        RespV.n = after_header;
        return EMBED_TRUE;
    }
    if (blen < 0)
    {
        return EMBED_FALSE;
    }
    // The test compares the declared length with the octets that remain. The sum after_header + blen + 2 can wrap a
    // 32-bit embed_word.
    if (after_header + 2 > len || (embed_u64)blen > (embed_u64)(len - after_header - 2))
    {
        return EMBED_FALSE; // the body and its CRLF are not fully buffered
    }
    if (buf[after_header + (embed_word)blen] != '\r' || buf[after_header + (embed_word)blen + 1] != '\n')
    {
        return EMBED_FALSE; // the terminator is not where the length puts it
    }
    if (first_byte == '$')
    {
        RespV.reply.type = RESP_BULK_STRING;
    }
    else if (first_byte == '!')
    {
        RespV.reply.type = RESP_BULK_ERROR;
    }
    else
    {
        if (blen < (embed_i64)RESP_VERBATIM_PREFIX || buf[after_header + RESP_VERBATIM_PREFIX - 1u] != ':')
        {
            return EMBED_FALSE;
        }
        RespV.reply.type = RESP_VERBATIM_STRING;
    }
    RespV.reply.str = (const char *)(buf + after_header);
    RespV.reply.str_len = (embed_word)blen;
    RespV.n = after_header + (embed_word)blen + 2; // the body and the CRLF at its end
    return EMBED_TRUE;
}

// The aggregate headers whose children follow: Arrays (*), Sets (~), Pushes (>). This call reads
// the count only, and the caller parses each element next. The text `*-1` is the Null array.
static embed_bool parse_aggregate(const embed_u8 *work, embed_u8 first_byte, embed_word header_from,
                                  embed_word header_to, embed_word after_header)
{
    (void)work;
    const embed_u8 *buf = RespV.wire.buf;
    embed_i64 elements;
    if (!parse_int(buf, header_from, header_to, &elements))
    {
        return EMBED_FALSE;
    }
    // The Null array is the length -1 exactly ("Null arrays"), as for the Null bulk string above.
    if (first_byte == '*' && elements == -1)
    {
        RespV.reply.type = RESP_NULL;
        RespV.n = after_header;
        return EMBED_TRUE;
    }
    if (elements < 0)
    {
        return EMBED_FALSE;
    }
    if (first_byte == '*')
    {
        RespV.reply.type = RESP_ARRAY;
    }
    else if (first_byte == '~')
    {
        RespV.reply.type = RESP_SET;
    }
    else
    {
        RespV.reply.type = RESP_PUSH;
    }
    RespV.reply.ival = elements;
    RespV.reply.count = elements;
    RespV.n = after_header; // the header alone
    return EMBED_TRUE;
}

// Build the array of bulk strings a client sends ("Sending commands to a Redis server") from
// ns->command into ns->out, NUL-terminate it, and report its length in ns->n.
void protocore_resp_encode_command(const embed_u8 *work)
{
    (void)work;
    char *buf = RespV.out.buf;
    const embed_word cap = RespV.out.cap;
    const char *const *argv = RespV.command.argv;
    const embed_word *argv_len = RespV.command.argv_len;
    const embed_word argc = RespV.command.argc;

    RespV.ok = EMBED_FALSE;
    RespV.n = 0;
    if (!buf || cap == 0 || !argv || argc == 0)
    {
        return;
    }
    embed_word pos = 0;
    if (!put_len_prefix(buf, cap, &pos, '*', argc))
    {
        return;
    }
    for (embed_word i = 0; i < argc; i++)
    {
        if (!argv[i])
        {
            return;
        }
        const embed_word alen =
            argv_len ? argv_len[i] : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = argv[i], .cap = cap);
        if (!put_len_prefix(buf, cap, &pos, '$', alen))
        {
            return;
        }
        // The octets, their CRLF and the NUL. The caller gives the length, and the prefix left pos below cap. A sum
        // with the length can wrap, and the difference cannot.
        if (alen >= cap - pos || cap - pos - alen < 3u)
        {
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + pos, .src = argv[i], .bytes = alen);
        pos += alen;
        buf[pos++] = '\r';
        buf[pos++] = '\n';
    }
    buf[pos] = '\0';
    RespV.n = pos;
    RespV.ok = EMBED_TRUE;
}

// Decode the value at the head of ns->wire into ns->reply, and report the octets it occupied in
// ns->n. An aggregate header reports the header alone and its child count.
void protocore_resp_parse_reply(const embed_u8 *work)
{
    const embed_u8 *buf = RespV.wire.buf;
    const embed_word len = RespV.wire.len;

    RespV.ok = EMBED_FALSE;
    RespV.n = 0;
    if (!buf || len < 3) // the shortest value is a first byte and its CRLF
    {
        return;
    }

    const embed_word header_from = 1;
    const char *const crlf =
        EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (const char *)buf + header_from, .cap = len - header_from,
                   .other = "\r\n", .other_cap = EMBED_SIZEOF("\r\n"), .other_len = EMBED_SIZEOF("\r\n") - 1u);
    if (crlf == EMBED_NULL)
    {
        return; // the header line is not fully buffered
    }
    const embed_word header_to = (embed_word)(crlf - (const char *)buf); // crlf points past header_from
    const embed_word after_header = header_to + 2;                       // past the CRLF terminator

    RespV.reply.str = EMBED_NULL;
    RespV.reply.str_len = 0;
    RespV.reply.ival = 0;
    RespV.reply.dval = 0;
    RespV.reply.count = 0;

    switch (buf[0])
    {
    // Simple strings (+) and Simple errors (-): the line itself, CRLF excluded.
    case '+':
    case '-':
        RespV.reply.type = (buf[0] == '+') ? RESP_SIMPLE_STRING : RESP_SIMPLE_ERROR;
        RespV.reply.str = (const char *)(buf + header_from);
        RespV.reply.str_len = header_to - header_from;
        RespV.n = after_header;
        RespV.ok = EMBED_TRUE;
        return;

    case ':': { // Integers: a signed, base-10, 64-bit value
        embed_i64 v;
        if (!parse_int(buf, header_from, header_to, &v))
        {
            return;
        }
        RespV.reply.type = RESP_INTEGER;
        RespV.reply.ival = v;
        RespV.n = after_header;
        RespV.ok = EMBED_TRUE;
        return;
    }

    // The length-prefixed bodies: Bulk strings ($), Bulk errors (!), Verbatim strings (=).
    case '$':
    case '!':
    case '=':
        RespV.ok = parse_bulk_body(work, buf[0], header_from, header_to, after_header);
        return;

    // The aggregates whose children follow: Arrays (*), Sets (~), Pushes (>).
    case '*':
    case '~':
    case '>':
        RespV.ok = parse_aggregate(work, buf[0], header_from, header_to, after_header);
        return;

    case '%': { // Maps: N entries. Thus 2N children follow, one per key and one per value
        embed_i64 entries;
        if (!parse_int(buf, header_from, header_to, &entries) || entries < 0 || entries > 9223372036854775807ll / 2)
        {
            return;
        }
        const embed_i64 children = entries * 2;
        RespV.reply.type = RESP_MAP;
        RespV.reply.ival = children;
        RespV.reply.count = children;
        RespV.n = after_header;
        RespV.ok = EMBED_TRUE;
        return;
    }

    case '_': // Nulls
        RespV.reply.type = RESP_NULL;
        RespV.n = after_header;
        RespV.ok = EMBED_TRUE;
        return;

    case '#': { // Booleans: exactly one octet, 't' or 'f'
        if (header_to - header_from != 1 || (buf[header_from] != 't' && buf[header_from] != 'f'))
        {
            return;
        }
        RespV.reply.type = RESP_BOOLEAN;
        RespV.reply.ival = (buf[header_from] == 't') ? 1 : 0;
        RespV.n = after_header;
        RespV.ok = EMBED_TRUE;
        return;
    }

    case ',': // Doubles: the text has the value, and dval comes from it
        if (!parse_double(buf, header_from, header_to, &RespV.reply.dval))
        {
            return;
        }
        RespV.reply.type = RESP_DOUBLE;
        RespV.reply.str = (const char *)(buf + header_from);
        RespV.reply.str_len = header_to - header_from;
        RespV.n = after_header;
        RespV.ok = EMBED_TRUE;
        return;

    case '(': // Big numbers: the digits stay text
        RespV.reply.type = RESP_BIG_NUMBER;
        RespV.reply.str = (const char *)(buf + header_from);
        RespV.reply.str_len = header_to - header_from;
        RespV.n = after_header;
        RespV.ok = EMBED_TRUE;
        return;

    default: // no RESP type claims this first byte
        return;
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
RespVars RespV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_REDIS
