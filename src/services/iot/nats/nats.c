// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nats.c
 * @brief The NATS client protocol: the operation builders and the inbound operation parser.
 *
 * A build writes one control line into the caller's buffer, and the payload of an operation that has one. Its
 * cursor has a bound and stops at the first overflow. The parser splits the control line at the head of the
 * buffer at each space or tab. It reports the octets of the whole operation. The file nats.h has the grammar
 * and its source.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NATS

#include "services/iot/nats/nats.h"

#include "cellularum_laboro/cellularum_laboro.h" // The length of a field, the name of an operation and its delimiters.
#include "memoria_operor/memoria_operor.h"       // memor.cpy: the octets that an operation carries

EMBED_BEGIN_DECLS

// The terminator every protocol message ends with (NATS Protocol, Protocol conventions: Newlines).
#define NATS_CRLF "\r\n"
#define NATS_CRLF_LEN 2u

// The octets between two fields (Protocol conventions: Field Delimiter), and with them the octets that no field has.
#define NATS_DELIMITERS " \t"
#define NATS_NOT_IN_A_FIELD " \t\r\n"

// Fields a MSG control line carries: subject, sid, [reply-to], #bytes.
#define NATS_MSG_FIELDS 4u

// Fields an HMSG control line carries: subject, sid, [reply-to], #header bytes, #total bytes.
#define NATS_HMSG_FIELDS 5u

// Octets in the operation names a parse steps past before it reads the fields.
#define NATS_OP_LEN_MSG 3u  // MSG
#define NATS_OP_LEN_HMSG 4u // HMSG
#define NATS_OP_LEN_ARG 4u  // -ERR and INFO, whose remainder is one argument

/** @brief A bounded append cursor over the caller's buffer; ok clears at the first overflow. */
typedef struct
{
    char *p;        ///< the output buffer
    embed_word cap; ///< octets it holds
    embed_word pos; ///< octets written so far
    embed_bool ok;  ///< every append so far fit
} Buf;

// Append n octets.
static void put_bytes(Buf *b, const embed_u8 *d, embed_word n)
{
    // pos never passes cap. A sum with the length can wrap, and the difference cannot.
    if (!b->ok || n > b->cap - b->pos)
    {
        b->ok = EMBED_FALSE;
        return;
    }
    if (n)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->p + b->pos, .src = d, .bytes = n);
    }
    b->pos += n;
}

// Append a NUL-terminated string.
static void put_str(Buf *b, const char *s)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = b->cap + 1);
    put_bytes(b, (const embed_u8 *)s, n);
}

// Append a text of the caller that must have none of the octets in `banned`. An octet that ends the line puts a second
// operation on the wire, and a delimiter moves each field behind it. An empty text is no field.
static void put_field(Buf *b, const char *s, const char *banned)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = b->cap + 1);
    if (n == 0 || EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s, .cap = n, .other = banned) != n)
    {
        b->ok = EMBED_FALSE;
        return;
    }
    put_bytes(b, (const embed_u8 *)s, n);
}

// Append a count as decimal digits, most significant first. The digits come lowest first. Thus the call counts them,
// and then fills their place in the output from its end.
static void put_uint(Buf *b, embed_u64 v)
{
    embed_word digits = 1u;
    for (embed_u64 rest = v / 10u; rest != 0u; rest /= 10u)
    {
        digits++;
    }
    if (!b->ok || digits > b->cap - b->pos)
    {
        b->ok = EMBED_FALSE;
        return;
    }
    embed_u64 rest = v;
    for (embed_word at = b->pos + digits; at > b->pos; at--)
    {
        // Explicit cast narrows one decimal digit, which is 9 at most
        b->p[at - 1u] = (char)('0' + (char)(rest % 10u));
        rest /= 10u;
    }
    b->pos += digits;
}

// Report the octets that the cursor wrote, and put a NUL behind them when there is room. A stopped cursor
// reports 0 octets and a false outcome.
static void finish(const embed_u8 *work, Buf *b)
{
    (void)work;
    if (!b->ok)
    {
        NatsV.n = 0;
        NatsV.ok = EMBED_FALSE;
        return;
    }
    if (b->pos < b->cap)
    {
        b->p[b->pos] = '\0';
    }
    NatsV.n = b->pos;
    NatsV.ok = EMBED_TRUE;
}

// CONNECT {"option_name":option_value,...}
void protocore_nats_connect(const embed_u8 *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf || !NatsV.client.options)
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "CONNECT ");
    put_field(&b, NatsV.client.options, "\r\n");
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// PUB <subject> [reply-to] <#bytes>CRLF[payload]CRLF
void protocore_nats_pub(const embed_u8 *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf || !NatsV.publish.subject || (NatsV.publish.payload_len && !NatsV.publish.payload))
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "PUB ");
    put_field(&b, NatsV.publish.subject, NATS_NOT_IN_A_FIELD);
    if (NatsV.publish.reply_to)
    {
        put_str(&b, " ");
        put_field(&b, NatsV.publish.reply_to, NATS_NOT_IN_A_FIELD);
    }
    put_str(&b, " ");
    put_uint(&b, NatsV.publish.payload_len);
    put_str(&b, NATS_CRLF);
    put_bytes(&b, NatsV.publish.payload, NatsV.publish.payload_len);
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// HPUB <subject> [reply-to] <#header bytes> <#total bytes>CRLF[headers][payload]CRLF. The header section
// ends in its own CR LF CR LF. The count of #total bytes has the header section and the payload.
void protocore_nats_hpub(const embed_u8 *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf || !NatsV.publish.subject || !NatsV.headers.block || NatsV.headers.bytes == 0 ||
        (NatsV.publish.payload_len && !NatsV.publish.payload))
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "HPUB ");
    put_field(&b, NatsV.publish.subject, NATS_NOT_IN_A_FIELD);
    if (NatsV.publish.reply_to)
    {
        put_str(&b, " ");
        put_field(&b, NatsV.publish.reply_to, NATS_NOT_IN_A_FIELD);
    }
    put_str(&b, " ");
    put_uint(&b, NatsV.headers.bytes);
    put_str(&b, " ");
    put_uint(&b, NatsV.headers.bytes + NatsV.publish.payload_len);
    put_str(&b, NATS_CRLF);
    put_bytes(&b, (const embed_u8 *)NatsV.headers.block, NatsV.headers.bytes);
    put_bytes(&b, NatsV.publish.payload, NatsV.publish.payload_len);
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// SUB <subject> [queue group] <sid>
void protocore_nats_sub(const embed_u8 *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf || !NatsV.subscription.subject || !NatsV.subscription.sid)
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "SUB ");
    put_field(&b, NatsV.subscription.subject, NATS_NOT_IN_A_FIELD);
    if (NatsV.subscription.queue_group)
    {
        put_str(&b, " ");
        put_field(&b, NatsV.subscription.queue_group, NATS_NOT_IN_A_FIELD);
    }
    put_str(&b, " ");
    put_field(&b, NatsV.subscription.sid, NATS_NOT_IN_A_FIELD);
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// UNSUB <sid> [max_msgs]
void protocore_nats_unsub(const embed_u8 *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf || !NatsV.subscription.sid)
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "UNSUB ");
    put_field(&b, NatsV.subscription.sid, NATS_NOT_IN_A_FIELD);
    if (NatsV.subscription.with_max)
    {
        put_str(&b, " ");
        put_uint(&b, NatsV.subscription.max_msgs);
    }
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// PING
void protocore_nats_ping(const embed_u8 *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf)
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "PING" NATS_CRLF);
    finish(work, &b);
}

// PONG
void protocore_nats_pong(const embed_u8 *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf)
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "PONG" NATS_CRLF);
    finish(work, &b);
}

// Decimal parse of the field [s, s+n), which is never empty. False on a non-digit, and on a count past an embed_word.
// A count that wraps puts the reader out of step with the server.
static embed_bool parse_uint(const char *s, embed_word n, embed_word *out)
{
    embed_word v = 0;
    for (embed_word i = 0; i < n; i++)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            return EMBED_FALSE;
        }
        const embed_word digit = (embed_word)(s[i] - '0'); // 0 to 9
        if (v > (PROTOCORE_WORD_MAX - digit) / 10u)
        {
            return EMBED_FALSE;
        }
        v = v * 10u + digit;
    }
    *out = v;
    return EMBED_TRUE;
}

// True when the control line opens with the operation name op of n letters, and ends there or at a delimiter. The name
// has no case (NATS Protocol, Protocol conventions).
static embed_bool verb_is(const char *buf, embed_word line_len, const char *op, embed_word n)
{
    if (line_len < n ||
        !EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = buf, .other = op, .cap = n, .ci = EMBED_TRUE))
    {
        return EMBED_FALSE;
    }
    return line_len == n || buf[n] == ' ' || buf[n] == '\t';
}

// Split the control line from index `from` into at most `max` fields, and give the count of fields. A space or a tab
// delimits, and repeated whitespace counts as one delimiter (NATS Protocol, Protocol conventions: Field Delimiter).
// A line with more after the last field gives 0 fields.
static embed_word split_fields(const char *buf, embed_word line_len, embed_word from, const char **tok,
                               embed_word *tlen, embed_word max)
{
    embed_word ntok = 0;
    embed_word i = from;
    embed_word n = 0;
    do
    {
        i += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = buf + i, .cap = line_len - i, .other = NATS_DELIMITERS);
        n = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = buf + i, .cap = line_len - i, .other = NATS_DELIMITERS);
        if (n != 0 && ntok < max)
        {
            tok[ntok] = buf + i;
            tlen[ntok] = n;
            ntok++;
            i += n;
        }
        else
        {
            n = 0; // the end of the line, one field too many, or a NUL
        }
    } while (n != 0);
    return i == line_len ? ntok : 0u;
}

// Whether the CR LF that ends the octets of a MSG is at index `at`.
static embed_bool ends_at(const char *buf, embed_word at)
{
    return buf[at] == '\r' && buf[at + 1] == '\n';
}

// Decode the operation at the head of in.buf into msg, and report the octets it occupies.
void protocore_nats_parse(const embed_u8 *work)
{
    (void)work;
    NatsV.ok = EMBED_FALSE;
    NatsV.consumed = 0;

    const char *buf = NatsV.in.buf;
    const embed_word len = NatsV.in.len;
    NatsMsg *out = &NatsV.msg;
    if (!buf)
    {
        return;
    }
    const char *const crlf = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = buf, .cap = len, .other = NATS_CRLF,
                                        .other_cap = EMBED_SIZEOF(NATS_CRLF), .other_len = NATS_CRLF_LEN);
    if (crlf == EMBED_NULL)
    {
        return; // control line not fully buffered
    }
    const embed_word line_len = (embed_word)(crlf - buf); // crlf is at buf or past it
    const embed_word after_line = line_len + NATS_CRLF_LEN;

    out->subject = EMBED_NULL;
    out->sid = EMBED_NULL;
    out->reply_to = EMBED_NULL;
    out->arg = EMBED_NULL;
    out->subject_len = 0;
    out->sid_len = 0;
    out->reply_to_len = 0;
    out->arg_len = 0;
    out->payload = EMBED_NULL;
    out->payload_len = 0;
    out->headers = EMBED_NULL;
    out->header_bytes = 0;

    if (verb_is(buf, line_len, "PING", 4u))
    {
        out->op = NATS_OP_PING;
        NatsV.consumed = after_line;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "PONG", 4u))
    {
        out->op = NATS_OP_PONG;
        NatsV.consumed = after_line;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "+OK", 3u))
    {
        out->op = NATS_OP_OK;
        NatsV.consumed = after_line;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "-ERR", 4u) || verb_is(buf, line_len, "INFO", 4u))
    {
        out->op = (buf[0] == '-') ? NATS_OP_ERR : NATS_OP_INFO;
        embed_word a = NATS_OP_LEN_ARG; // "-ERR" and "INFO" are both four octets
        a += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = buf + a, .cap = line_len - a, .other = NATS_DELIMITERS);
        out->arg = buf + a;
        out->arg_len = line_len - a;
        NatsV.consumed = after_line;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "MSG", 3u))
    {
        // MSG <subject> <sid> [reply-to] <#bytes>
        const char *tok[NATS_MSG_FIELDS];
        embed_word tlen[NATS_MSG_FIELDS];
        embed_word ntok = split_fields(buf, line_len, NATS_OP_LEN_MSG, tok, tlen, NATS_MSG_FIELDS);
        if (ntok != 3 && ntok != NATS_MSG_FIELDS) // subject sid [reply-to] #bytes
        {
            return;
        }
        embed_word size;
        if (!parse_uint(tok[ntok - 1], tlen[ntok - 1], &size)) // the last field is #bytes
        {
            return;
        }
        // The test compares #bytes with the octets that are behind the line. The sum after_line + size + NATS_CRLF_LEN
        // can wrap a 32-bit embed_word.
        if (after_line + NATS_CRLF_LEN > len || size > len - after_line - NATS_CRLF_LEN)
        {
            return; // payload plus its terminator not fully buffered
        }
        if (!ends_at(buf, after_line + size))
        {
            return; // #bytes does not agree with the octets
        }
        out->op = NATS_OP_MSG;
        out->subject = tok[0];
        out->subject_len = tlen[0];
        out->sid = tok[1];
        out->sid_len = tlen[1];
        if (ntok == NATS_MSG_FIELDS)
        {
            out->reply_to = tok[2];
            out->reply_to_len = tlen[2];
        }
        out->payload = (const embed_u8 *)(buf + after_line);
        out->payload_len = size;
        NatsV.consumed = after_line + size + NATS_CRLF_LEN;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "HMSG", 4u))
    {
        // HMSG <subject> <sid> [reply-to] <#header bytes> <#total bytes>
        const char *tok[NATS_HMSG_FIELDS];
        embed_word tlen[NATS_HMSG_FIELDS];
        embed_word ntok = split_fields(buf, line_len, NATS_OP_LEN_HMSG, tok, tlen, NATS_HMSG_FIELDS);
        if (ntok != 4 && ntok != NATS_HMSG_FIELDS) // subject sid [reply-to] #header bytes #total bytes
        {
            return;
        }
        embed_word hdr_len;
        embed_word total_size;
        if (!parse_uint(tok[ntok - 2], tlen[ntok - 2], &hdr_len) ||
            !parse_uint(tok[ntok - 1], tlen[ntok - 1], &total_size))
        {
            return;
        }
        if (hdr_len > total_size) // #header bytes is part of #total bytes
        {
            return;
        }
        // The same test for #total bytes.
        if (after_line + NATS_CRLF_LEN > len || total_size > len - after_line - NATS_CRLF_LEN)
        {
            return; // header section plus payload plus terminator not fully buffered
        }
        if (!ends_at(buf, after_line + total_size))
        {
            return; // #total bytes does not agree with the octets
        }
        out->op = NATS_OP_MSG;
        out->subject = tok[0];
        out->subject_len = tlen[0];
        out->sid = tok[1];
        out->sid_len = tlen[1];
        if (ntok == NATS_HMSG_FIELDS)
        {
            out->reply_to = tok[2];
            out->reply_to_len = tlen[2];
        }
        out->headers = buf + after_line;
        out->header_bytes = hdr_len;
        out->payload = (const embed_u8 *)(buf + after_line + hdr_len);
        out->payload_len = total_size - hdr_len;
        NatsV.consumed = after_line + total_size + NATS_CRLF_LEN;
        NatsV.ok = EMBED_TRUE;
        return;
    }

    out->op = NATS_OP_UNKNOWN;
    NatsV.consumed = after_line;
    NatsV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
NatsVars NatsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NATS
