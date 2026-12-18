// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file redis_resp.c
 * @brief The RESP command encoder and the RESP cursor parser.
 *
 * encode_command writes the array of bulk strings of "Sending commands to a Redis server" into the
 * caller's buffer. parse_reply decodes the one value at the head of the buffered octets, leaves it
 * in ns->reply, and reports the octets it occupied in ns->n.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_REDIS

#include "services/iot/redis_resp/redis_resp.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the bounded length of a NUL-terminated argument
#include "memoria_operor/memoria_operor.h"       // memor.cpy: the argument octets an encode moves

EMBED_BEGIN_DECLS

// Write "<first_byte><decimal n>\r\n" into buf at *pos and advance it. The digits fall out low first
// into tmp and are emitted reversed. False when the prefix would reach cap with the NUL reserved.
static embed_bool put_len_prefix(char *buf, size_t cap, size_t *pos, char first_byte, size_t n)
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
    if (*pos + 1u + (size_t)t + 2u >= cap)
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

// Index of the '\r' of the CRLF terminator that ends the line starting at buf[from], or len when no
// CRLF is buffered.
static size_t find_crlf(const uint8_t *buf, size_t len, size_t from)
{
    for (size_t i = from; i + 1 < len; i++)
    {
        if (buf[i] == '\r' && buf[i + 1] == '\n')
        {
            return i;
        }
    }
    return len;
}

// Read a base-10 integer, an optional leading '-' included, from [buf+from, buf+end).
static embed_bool parse_int(const uint8_t *buf, size_t from, size_t end, int64_t *out)
{
    if (from >= end)
    {
        return EMBED_FALSE;
    }
    embed_bool neg = EMBED_FALSE;
    size_t i = from;
    if (buf[i] == '-')
    {
        neg = EMBED_TRUE;
        i++;
    }
    if (i >= end)
    {
        return EMBED_FALSE;
    }
    uint64_t v = 0; // accumulated unsigned. Thus a digit run past the signed maximum still wraps defined
    for (; i < end; i++)
    {
        if (buf[i] < '0' || buf[i] > '9')
        {
            return EMBED_FALSE;
        }
        v = v * 10u + (uint64_t)(buf[i] - '0');
    }
    *out = neg ? (int64_t)(0ULL - v) : (int64_t)v; // negated in two's complement, then reinterpreted
    return EMBED_TRUE;
}

// Compare the slice [buf+from, buf+end) to the NUL-terminated s, folding ASCII letters to lower case.
static embed_bool slice_ieq(const uint8_t *buf, size_t from, size_t end, const char *s)
{
    for (size_t i = from; i < end; i++, s++)
    {
        if (*s == '\0')
        {
            return EMBED_FALSE;
        }
        uint8_t a = buf[i];
        if (a >= 'A' && a <= 'Z')
        {
            a = (uint8_t)(a + 32);
        }
        char b = *s;
        if (b >= 'A' && b <= 'Z')
        {
            b = (char)(b + 32);
        }
        if (a != (uint8_t)b)
        {
            return EMBED_FALSE;
        }
    }
    return *s == '\0';
}

// The Doubles special forms `,inf\r\n`, `,-inf\r\n` and `,nan\r\n`, the leading '+' accepted. True with
// *out set when [from,end) is one of them, false with *out untouched otherwise.
static embed_bool parse_double_special(const uint8_t *buf, size_t from, size_t end, double *out)
{
    if (slice_ieq(buf, from, end, "inf") || slice_ieq(buf, from, end, "+inf"))
    {
        *out = 1e308 * 10.0; // overflows to +infinity
        return EMBED_TRUE;
    }
    if (slice_ieq(buf, from, end, "-inf"))
    {
        *out = -1e308 * 10.0;
        return EMBED_TRUE;
    }
    if (slice_ieq(buf, from, end, "nan"))
    {
        double inf = 1e308 * 10.0;
        *out = inf * 0.0; // infinity times zero is NaN
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// Read the optional [(E|e) [sign] digits] exponent at *i, advancing it. No exponent leaves *exp at 0
// and returns true; an 'E' with no digits after it returns false.
static embed_bool parse_exponent(const uint8_t *buf, size_t *i, size_t end, int *exp)
{
    *exp = 0;
    if (!(*i < end && (buf[*i] == 'e' || buf[*i] == 'E')))
    {
        return EMBED_TRUE;
    }
    (*i)++;
    embed_bool eneg = EMBED_FALSE;
    if (*i < end && (buf[*i] == '+' || buf[*i] == '-'))
    {
        eneg = (buf[*i] == '-');
        (*i)++;
    }
    embed_bool edig = EMBED_FALSE;
    while (*i < end && buf[*i] >= '0' && buf[*i] <= '9')
    {
        if (*exp < 1000000) // clamped: anything larger saturates the double to infinity or zero
        {
            *exp = *exp * 10 + (buf[*i] - '0');
        }
        edig = EMBED_TRUE;
        (*i)++;
    }
    if (!edig)
    {
        return EMBED_FALSE;
    }
    if (eneg)
    {
        *exp = -*exp;
    }
    return EMBED_TRUE;
}

// Decode a Doubles line, `,[<+|->]<integral>[.<fractional>][<E|e>[sign]<exponent>]\r\n` or one of the
// special forms, into a double. The raw text stays authoritative in str.
static embed_bool parse_double(const uint8_t *buf, size_t from, size_t end, double *out)
{
    if (parse_double_special(buf, from, end, out))
    {
        return EMBED_TRUE;
    }

    size_t i = from;
    embed_bool neg = EMBED_FALSE;
    if (i < end && (buf[i] == '+' || buf[i] == '-'))
    {
        neg = (buf[i] == '-');
        i++;
    }
    double mant = 0.0;
    embed_bool any = EMBED_FALSE;
    for (; i < end && buf[i] >= '0' && buf[i] <= '9'; i++)
    {
        mant = mant * 10.0 + (buf[i] - '0');
        any = EMBED_TRUE;
    }
    if (i < end && buf[i] == '.')
    {
        i++;
        double scale = 0.1;
        for (; i < end && buf[i] >= '0' && buf[i] <= '9'; i++)
        {
            mant += (buf[i] - '0') * scale;
            scale *= 0.1;
            any = EMBED_TRUE;
        }
    }
    if (!any)
    {
        return EMBED_FALSE;
    }
    int exp = 0;
    if (!parse_exponent(buf, &i, end, &exp))
    {
        return EMBED_FALSE;
    }
    if (i != end)
    {
        return EMBED_FALSE; // octets left over after the number
    }
    double scale = 1.0;
    int e = exp < 0 ? -exp : exp;
    for (int k = 0; k < e; k++)
    {
        scale *= 10.0;
    }
    mant = (exp < 0) ? (mant / scale) : (mant * scale);
    *out = neg ? -mant : mant;
    return EMBED_TRUE;
}

// The length-prefixed bodies: Bulk strings ($), Bulk errors (!), Verbatim strings (=). Checks the
// declared length and its trailing CRLF against the buffered octets; `$-1` is the Null bulk string.
static embed_bool parse_bulk_body(const uint8_t *work, uint8_t first_byte, size_t header_from, size_t header_to,
                                  size_t after_header)
{
    (void)work;
    const uint8_t *buf = RespV.wire.buf;
    const size_t len = RespV.wire.len;
    int64_t blen;
    if (!parse_int(buf, header_from, header_to, &blen))
    {
        return EMBED_FALSE;
    }
    // The Null bulk string is the length -1 exactly ("Null bulk strings"). No other negative length
    // has an encoding. Thus it is a malformed reply and not another spelling of null.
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
    // Compares the declared length against what remains, never forming after_header + blen + 2,
    // which wraps a 32-bit size_t.
    if (after_header + 2 > len || (uint64_t)blen > (uint64_t)(len - after_header - 2))
    {
        return EMBED_FALSE; // the body and its CRLF are not fully buffered
    }
    if (buf[after_header + (size_t)blen] != '\r' || buf[after_header + (size_t)blen + 1] != '\n')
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
        RespV.reply.type = RESP_VERBATIM_STRING;
    }
    RespV.reply.str = (const char *)(buf + after_header);
    RespV.reply.str_len = (size_t)blen;
    RespV.n = after_header + (size_t)blen + 2; // the body and its trailing CRLF
    return EMBED_TRUE;
}

// The aggregate headers whose children follow: Arrays (*), Sets (~), Pushes (>). Only the count is
// read here, and the caller parses each element next; `*-1` is the Null array.
static embed_bool parse_aggregate(const uint8_t *work, uint8_t first_byte, size_t header_from, size_t header_to,
                                  size_t after_header)
{
    (void)work;
    const uint8_t *buf = RespV.wire.buf;
    int64_t elements;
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
void protocore_resp_encode_command(const uint8_t *work)
{
    (void)work;
    char *buf = RespV.out.buf;
    const size_t cap = RespV.out.cap;
    const char *const *argv = RespV.command.argv;
    const size_t *argv_len = RespV.command.argv_len;
    const size_t argc = RespV.command.argc;

    RespV.ok = EMBED_FALSE;
    RespV.n = 0;
    if (!buf || cap == 0 || !argv || argc == 0)
    {
        return;
    }
    size_t pos = 0;
    if (!put_len_prefix(buf, cap, &pos, '*', argc))
    {
        return;
    }
    for (size_t i = 0; i < argc; i++)
    {
        if (!argv[i])
        {
            return;
        }
        const size_t alen =
            argv_len ? argv_len[i] : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = argv[i], .cap = cap);
        if (!put_len_prefix(buf, cap, &pos, '$', alen))
        {
            return;
        }
        if (pos + alen + 2 >= cap) // the octets and their CRLF, the NUL still reserved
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
void protocore_resp_parse_reply(const uint8_t *work)
{
    const uint8_t *buf = RespV.wire.buf;
    const size_t len = RespV.wire.len;

    RespV.ok = EMBED_FALSE;
    RespV.n = 0;
    if (!buf || len < 3) // the shortest value is a first byte and its CRLF
    {
        return;
    }

    const size_t crlf = find_crlf(buf, len, 1);
    if (crlf == len)
    {
        return; // the header line is not fully buffered
    }
    const size_t header_from = 1;
    const size_t header_to = crlf;
    const size_t after_header = crlf + 2; // past the CRLF terminator

    RespV.reply.str = NULL;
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
        int64_t v;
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
        int64_t entries;
        if (!parse_int(buf, header_from, header_to, &entries) || entries < 0)
        {
            return;
        }
        const int64_t children = (int64_t)((uint64_t)entries * 2u); // doubled unsigned, then reinterpreted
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

    case ',': // Doubles: the text is authoritative, dval is decoded from it
        RespV.reply.type = RESP_DOUBLE;
        RespV.reply.str = (const char *)(buf + header_from);
        RespV.reply.str_len = header_to - header_from;
        parse_double(buf, header_from, header_to, &RespV.reply.dval);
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
