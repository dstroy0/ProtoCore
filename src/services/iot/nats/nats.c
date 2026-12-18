// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nats.c
 * @brief The NATS client protocol: the operation builders and the inbound operation parser.
 *
 * A builder lays one control line, and a payload where the operation carries one, into the caller's
 * buffer through a bounded cursor that stops at the first overflow. The parser splits the control
 * line at the head of the caller's buffer on space or tab and reports the octets the whole operation
 * occupies. See nats.h for the grammar and the reference it comes from.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NATS

#include "services/iot/nats/nats.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the bounded length of a caller's NUL-terminated field
#include "memoria_operor/memoria_operor.h" // memor.cpy / memor.cmp: the spans an operation is laid from and matched against

EMBED_BEGIN_DECLS

// The terminator every protocol message ends with (NATS Protocol, Protocol conventions: Newlines).
#define NATS_CRLF "\r\n"
#define NATS_CRLF_LEN 2u

// Decimal digits a 64-bit count needs.
#define NATS_UINT_DIGITS 20u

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
    char *p;       ///< the buffer being written
    size_t cap;    ///< octets it holds
    size_t pos;    ///< octets written so far
    embed_bool ok; ///< every append so far fit
} Buf;

// Append a NUL-terminated string. A null string or a run past cap stops the cursor.
static void put_str(Buf *b, const char *s)
{
    if (!s)
    {
        b->ok = EMBED_FALSE;
        return;
    }
    if (!b->ok)
    {
        return;
    }
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = b->cap + 1);
    if (b->pos + n > b->cap)
    {
        b->ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->p + b->pos, .src = s, .bytes = n);
    b->pos += n;
}

// Append n octets.
static void put_bytes(Buf *b, const uint8_t *d, size_t n)
{
    if (!b->ok)
    {
        return;
    }
    if (b->pos + n > b->cap)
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

// Append one octet.
static void put_ch(Buf *b, char c)
{
    if (!b->ok)
    {
        return;
    }
    if (b->pos + 1 > b->cap)
    {
        b->ok = EMBED_FALSE;
        return;
    }
    b->p[b->pos++] = c;
}

// Append a count as decimal digits, most significant first.
static void put_uint(Buf *b, uint64_t v)
{
    char tmp[NATS_UINT_DIGITS];
    size_t n = 0;
    char rev[NATS_UINT_DIGITS];
    size_t r = 0;
    if (v == 0)
    {
        rev[r++] = '0';
    }
    while (v)
    {
        rev[r++] = (char)('0' + (int)(v % 10));
        v /= 10;
    }
    while (r)
    {
        tmp[n++] = rev[--r];
    }
    put_bytes(b, (const uint8_t *)tmp, n);
}

// Report the octets the cursor wrote, NUL-terminating when one byte is left over. A stopped cursor
// reports 0 octets and a false outcome.
static void finish(const uint8_t *work, Buf *b)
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
void protocore_nats_connect(const uint8_t *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf || !NatsV.client.options)
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "CONNECT ");
    put_str(&b, NatsV.client.options);
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// PUB <subject> [reply-to] <#bytes>CRLF[payload]CRLF
void protocore_nats_pub(const uint8_t *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf || !NatsV.publish.subject || (NatsV.publish.payload_len && !NatsV.publish.payload))
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "PUB ");
    put_str(&b, NatsV.publish.subject);
    if (NatsV.publish.reply_to)
    {
        put_ch(&b, ' ');
        put_str(&b, NatsV.publish.reply_to);
    }
    put_ch(&b, ' ');
    put_uint(&b, NatsV.publish.payload_len);
    put_str(&b, NATS_CRLF);
    put_bytes(&b, NatsV.publish.payload, NatsV.publish.payload_len);
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// HPUB <subject> [reply-to] <#header bytes> <#total bytes>CRLF[headers][payload]CRLF, where the
// header section carries its own terminating CR LF CR LF and #total bytes counts it plus the payload.
void protocore_nats_hpub(const uint8_t *work)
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
    put_str(&b, NatsV.publish.subject);
    if (NatsV.publish.reply_to)
    {
        put_ch(&b, ' ');
        put_str(&b, NatsV.publish.reply_to);
    }
    put_ch(&b, ' ');
    put_uint(&b, NatsV.headers.bytes);
    put_ch(&b, ' ');
    put_uint(&b, NatsV.headers.bytes + NatsV.publish.payload_len);
    put_str(&b, NATS_CRLF);
    put_bytes(&b, (const uint8_t *)NatsV.headers.block, NatsV.headers.bytes);
    put_bytes(&b, NatsV.publish.payload, NatsV.publish.payload_len);
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// SUB <subject> [queue group] <sid>
void protocore_nats_sub(const uint8_t *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf || !NatsV.subscription.subject || !NatsV.subscription.sid)
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "SUB ");
    put_str(&b, NatsV.subscription.subject);
    if (NatsV.subscription.queue_group)
    {
        put_ch(&b, ' ');
        put_str(&b, NatsV.subscription.queue_group);
    }
    put_ch(&b, ' ');
    put_str(&b, NatsV.subscription.sid);
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// UNSUB <sid> [max_msgs]
void protocore_nats_unsub(const uint8_t *work)
{
    NatsV.n = 0;
    NatsV.ok = EMBED_FALSE;
    if (!NatsV.out.buf || !NatsV.subscription.sid)
    {
        return;
    }
    Buf b = {NatsV.out.buf, NatsV.out.cap, 0, EMBED_TRUE};
    put_str(&b, "UNSUB ");
    put_str(&b, NatsV.subscription.sid);
    if (NatsV.subscription.with_max)
    {
        put_ch(&b, ' ');
        put_uint(&b, NatsV.subscription.max_msgs);
    }
    put_str(&b, NATS_CRLF);
    finish(work, &b);
}

// PING
void protocore_nats_ping(const uint8_t *work)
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
void protocore_nats_pong(const uint8_t *work)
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

// Index of the CR LF that ends the control line, or len when it is not buffered yet.
static size_t find_crlf(const char *buf, size_t len)
{
    for (size_t i = 0; i + 1 < len; i++)
    {
        if (buf[i] == '\r' && buf[i + 1] == '\n')
        {
            return i;
        }
    }
    return len;
}

// Decimal parse of [s, s+n); false on an empty run or a non-digit.
static embed_bool parse_uint(const char *s, size_t n, size_t *out)
{
    if (n == 0)
    {
        return EMBED_FALSE;
    }
    size_t v = 0;
    for (size_t i = 0; i < n; i++)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            return EMBED_FALSE;
        }
        v = v * 10 + (size_t)(s[i] - '0');
    }
    *out = v;
    return EMBED_TRUE;
}

// True when the control line opens with the operation name op and ends there or at a delimiter.
static embed_bool verb_is(const char *buf, size_t line_len, const char *op)
{
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = op, .cap = line_len + 1);
    if (line_len < n)
    {
        return EMBED_FALSE;
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = buf, .other = op, .bytes = n) != 0)
    {
        return EMBED_FALSE;
    }
    return line_len == n || buf[n] == ' ' || buf[n] == '\t';
}

// Split the control line from index `from` into at most `max` fields and report how many were found.
// A space or a tab delimits, and repeated whitespace counts as one delimiter (NATS Protocol,
// Protocol conventions: Field Delimiter).
static size_t split_fields(const char *buf, size_t line_len, size_t from, const char **tok, size_t *tlen, size_t max)
{
    size_t ntok = 0;
    size_t i = from;
    while (i < line_len && ntok < max)
    {
        while (i < line_len && (buf[i] == ' ' || buf[i] == '\t'))
        {
            i++;
        }
        if (i >= line_len)
        {
            break;
        }
        size_t start = i;
        while (i < line_len && buf[i] != ' ' && buf[i] != '\t')
        {
            i++;
        }
        tok[ntok] = buf + start;
        tlen[ntok] = i - start;
        ntok++;
    }
    return ntok;
}

// Decode the operation at the head of in.buf into msg, and report the octets it occupies.
void protocore_nats_parse(const uint8_t *work)
{
    (void)work;
    NatsV.ok = EMBED_FALSE;
    NatsV.consumed = 0;

    const char *buf = NatsV.in.buf;
    const size_t len = NatsV.in.len;
    NatsMsg *out = &NatsV.msg;
    if (!buf)
    {
        return;
    }
    size_t crlf = find_crlf(buf, len);
    if (crlf == len)
    {
        return; // control line not fully buffered
    }
    size_t line_len = crlf;
    size_t after_line = crlf + NATS_CRLF_LEN;

    out->subject = NULL;
    out->sid = NULL;
    out->reply_to = NULL;
    out->arg = NULL;
    out->subject_len = 0;
    out->sid_len = 0;
    out->reply_to_len = 0;
    out->arg_len = 0;
    out->payload = NULL;
    out->payload_len = 0;
    out->headers = NULL;
    out->header_bytes = 0;

    if (verb_is(buf, line_len, "PING"))
    {
        out->op = NATS_OP_PING;
        NatsV.consumed = after_line;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "PONG"))
    {
        out->op = NATS_OP_PONG;
        NatsV.consumed = after_line;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "+OK"))
    {
        out->op = NATS_OP_OK;
        NatsV.consumed = after_line;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "-ERR") || verb_is(buf, line_len, "INFO"))
    {
        out->op = (buf[0] == '-') ? NATS_OP_ERR : NATS_OP_INFO;
        size_t a = NATS_OP_LEN_ARG; // "-ERR" and "INFO" are both four octets
        while (a < line_len && (buf[a] == ' ' || buf[a] == '\t'))
        {
            a++;
        }
        out->arg = buf + a;
        out->arg_len = line_len - a;
        NatsV.consumed = after_line;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "MSG"))
    {
        // MSG <subject> <sid> [reply-to] <#bytes>
        const char *tok[NATS_MSG_FIELDS];
        size_t tlen[NATS_MSG_FIELDS];
        size_t ntok = split_fields(buf, line_len, NATS_OP_LEN_MSG, tok, tlen, NATS_MSG_FIELDS);
        if (ntok != 3 && ntok != NATS_MSG_FIELDS) // subject sid [reply-to] #bytes
        {
            return;
        }
        size_t size;
        if (!parse_uint(tok[ntok - 1], tlen[ntok - 1], &size)) // the last field is #bytes
        {
            return;
        }
        // Bound #bytes against the remaining capacity without adding it (a 32-bit size_t would wrap
        // if we computed after_line + size + NATS_CRLF_LEN first).
        if (after_line + NATS_CRLF_LEN > len || size > len - after_line - NATS_CRLF_LEN)
        {
            return; // payload plus its terminator not fully buffered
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
        out->payload = (const uint8_t *)(buf + after_line);
        out->payload_len = size;
        NatsV.consumed = after_line + size + NATS_CRLF_LEN;
        NatsV.ok = EMBED_TRUE;
        return;
    }
    if (verb_is(buf, line_len, "HMSG"))
    {
        // HMSG <subject> <sid> [reply-to] <#header bytes> <#total bytes>
        const char *tok[NATS_HMSG_FIELDS];
        size_t tlen[NATS_HMSG_FIELDS];
        size_t ntok = split_fields(buf, line_len, NATS_OP_LEN_HMSG, tok, tlen, NATS_HMSG_FIELDS);
        if (ntok != 4 && ntok != NATS_HMSG_FIELDS) // subject sid [reply-to] #header bytes #total bytes
        {
            return;
        }
        size_t hdr_len;
        size_t total_size;
        if (!parse_uint(tok[ntok - 2], tlen[ntok - 2], &hdr_len) ||
            !parse_uint(tok[ntok - 1], tlen[ntok - 1], &total_size))
        {
            return;
        }
        if (hdr_len > total_size) // #header bytes is part of #total bytes
        {
            return;
        }
        // Bound #total bytes against the remaining capacity without overflowing size_t.
        if (after_line + NATS_CRLF_LEN > len || total_size > len - after_line - NATS_CRLF_LEN)
        {
            return; // header section plus payload plus terminator not fully buffered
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
        out->payload = (const uint8_t *)(buf + after_line + hdr_len);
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
