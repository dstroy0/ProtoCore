// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file stomp.c
 * @brief The STOMP 1.2 frame codec: the sec 9 grammar over caller buffers. See stomp.h.
 *
 * The community at stomp.github.io publishes the specification of STOMP 1.2.
 *
 * build() writes `command EOL *( header EOL ) EOL *OCTET EMBED_NULL` (sec 9), with the sec 4.1 form of each header
 * entry. parse() reads the same grammar in place. It gives the command, the header entries and the body as parts of the
 * buffer of the caller. The module holds nothing between calls. Thus it has no storage member.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_STOMP

#include "services/iot/stomp/stomp.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len, eq, span: the bounded text walks
#include "memoria_operor/memoria_operor.h"       // memor.cpy, cmp, chr: the spans of a frame

EMBED_BEGIN_DECLS

/** @brief Octets a lookup reads from its header-name needle. Sec 4.5 leaves every size limit open. */
#define PROTOCORE_STOMP_HEADER_NAME_MAX 128

/** @brief The header-name whose value is the body octet count (sec 4.3.1). */
#define PROTOCORE_STOMP_CONTENT_LENGTH "content-length"

/** @brief Its octet count. */
#define PROTOCORE_STOMP_CONTENT_LENGTH_LEN 14

// Append one octet to buf[pos..cap) and advance pos. False on overflow.
static embed_bool put_octet(char *buf, embed_word cap, embed_word *pos, char c)
{
    if (*pos >= cap)
    {
        return EMBED_FALSE;
    }
    buf[(*pos)++] = c;
    return EMBED_TRUE;
}

// The second octet of the sec 4.1 escape of @p c, or NUL for an octet that has no escape.
static char escape_of(char c)
{
    switch (c)
    {
    case '\r':
        return 'r';
    case '\n':
        return 'n';
    case ':':
        return 'c';
    case '\\':
        return '\\';
    default:
        return '\0';
    }
}

// Append a NUL-terminated string in its sec 4.1 form. False on overflow.
static embed_bool put_escaped(char *buf, embed_word cap, embed_word *pos, const char *s)
{
    for (; *s; s++)
    {
        const char escape = escape_of(*s);
        if (escape != '\0' && !put_octet(buf, cap, pos, '\\'))
        {
            return EMBED_FALSE;
        }
        if (!put_octet(buf, cap, pos, escape != '\0' ? escape : *s))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Append a NUL-terminated string as it is. False on overflow, and for a string with an octet of @p refused, because
// that octet ends the string for the peer.
static embed_bool put_raw(char *buf, embed_word cap, embed_word *pos, const char *s, const char *refused)
{
    const embed_word room = cap - *pos;
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = room + 1u);
    if (len > room || EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = s, .cap = len, .other = refused) != len)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + *pos, .src = s, .bytes = len);
    *pos += len;
    return EMBED_TRUE;
}

// Sec 4.1: the frames CONNECT and CONNECTED have no escapes, because a STOMP 1.0 peer does not know them.
static embed_bool has_escapes(const char *command)
{
    return (embed_bool)(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = command, .cap = EMBED_SIZEOF("CONNECT"),
                                    .other = "CONNECT", .other_cap = EMBED_SIZEOF("CONNECT")) &&
                        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = command, .cap = EMBED_SIZEOF("CONNECTED"),
                                    .other = "CONNECTED", .other_cap = EMBED_SIZEOF("CONNECTED")));
}

// Read an unsigned base-10 count from [s, s+len). False on empty, on a non-digit, and for a count that can pass
// PROTOCORE_WORD_MAX.
static embed_bool parse_len(const char *s, embed_word len, embed_word *out)
{
    if (len == 0)
    {
        return EMBED_FALSE;
    }
    embed_word v = 0;
    for (embed_word i = 0; i < len; i++)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            return EMBED_FALSE;
        }
        if (v > (PROTOCORE_WORD_MAX - 9) / 10)
        {
            return EMBED_FALSE;
        }
        v = v * 10 + (embed_word)(s[i] - '0');
    }
    *out = v;
    return EMBED_TRUE;
}

// The index of the first @p octet in buf[at..len), or len when there is none.
static embed_word index_of(const char *buf, embed_word at, embed_word len, char octet)
{
    const char *const hit = (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = buf + at, .bytes = len - at,
                                                     .val = (embed_u8)octet); // Explicit cast: the same 8 bits
    return hit == EMBED_NULL ? len : (embed_word)(hit - buf); // Explicit cast: the hit is at or after the start
}

// Octets of the line from start to the LF at index nl, without a CR at its end (sec 9: EOL = [CR] LF).
static embed_word line_len(const char *buf, embed_word start, embed_word nl)
{
    embed_word end = nl;
    if (end > start && buf[end - 1] == '\r')
    {
        end--;
    }
    return end - start;
}

// Write one frame (sec 9) into ns->buf.out and report its octet count in ns->n.
void protocore_stomp_build(const embed_u8 *work)
{
    (void)work;
    char *out = StompV.buf.out;
    const embed_word cap = StompV.buf.cap;
    const StompBuildArgs *a = &StompV.build_args;

    StompV.ok = EMBED_FALSE;
    StompV.n = 0;
    if (!out || cap == 0 || !a->command || (a->header_count && (!a->header_names || !a->header_values)))
    {
        return;
    }

    embed_word pos = 0;

    // command EOL. An empty command, or one with an EOL in it, is another frame for the peer.
    if (a->command[0] == '\0' || !put_raw(out, cap, &pos, a->command, "\r\n") || !put_octet(out, cap, &pos, '\n'))
    {
        return;
    }

    // *( header EOL ): header-name ":" header-value.
    const embed_bool escapes = has_escapes(a->command);
    for (embed_word i = 0; i < a->header_count; i++)
    {
        const char *const name = a->header_names[i];
        const char *const value = a->header_values[i];
        if (!name || !value)
        {
            return;
        }
        const embed_bool name_put =
            escapes ? put_escaped(out, cap, &pos, name) : put_raw(out, cap, &pos, name, "\r\n:");
        if (!name_put || !put_octet(out, cap, &pos, ':'))
        {
            return;
        }
        const embed_bool value_put =
            escapes ? put_escaped(out, cap, &pos, value) : put_raw(out, cap, &pos, value, "\r\n");
        if (!value_put || !put_octet(out, cap, &pos, '\n'))
        {
            return;
        }
    }

    // EOL *OCTET EMBED_NULL: the blank line, the body, the EMBED_NULL at the end.
    if (!put_octet(out, cap, &pos, '\n'))
    {
        return;
    }
    if (a->body_len)
    {
        // pos <= cap here. Thus cap - pos is the room, and it never wraps.
        if (!a->body || a->body_len > cap - pos)
        {
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = a->body, .bytes = a->body_len);
        pos += a->body_len;
    }
    if (!put_octet(out, cap, &pos, '\0'))
    {
        return;
    }
    StompV.n = pos;
    StompV.ok = EMBED_TRUE;
}

// Take one frame from the head of ns->buf.in into *ns->frame (sec 9), reporting the octets it
// occupied in ns->consumed.
void protocore_stomp_parse(const embed_u8 *work)
{
    (void)work;
    const char *buf = StompV.buf.in;
    const embed_word len = StompV.buf.len;
    StompFrame *f = StompV.frame;

    StompV.ok = EMBED_FALSE;
    StompV.consumed = 0;
    if (!buf || !f)
    {
        return;
    }

    // Step over the EOL of a heart-beat (sec 5.4) and the *( EOL ) behind a frame (sec 9).
    const embed_word i = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = buf, .cap = len, .other = "\r\n");
    if (i >= len)
    {
        return;
    }

    f->command = EMBED_NULL;
    f->command_len = 0;
    f->header_count = 0;
    f->body = EMBED_NULL;
    f->body_len = 0;

    // command EOL.
    embed_word nl = index_of(buf, i, len, '\n');
    if (nl >= len)
    {
        return; // the line of the command has no end yet
    }
    f->command = buf + i; // its first octet is no EOL, thus the command is not empty
    f->command_len = line_len(buf, i, nl);
    embed_word cur = nl + 1;

    // *( header EOL ) up to the blank line that ends them.
    embed_word content_length = 0;
    embed_bool have_content_length = EMBED_FALSE;
    while (cur < len)
    {
        nl = index_of(buf, cur, len, '\n');
        if (nl >= len)
        {
            return; // the line of the header entry has no end yet
        }
        embed_word ll = line_len(buf, cur, nl);
        if (ll == 0)
        {
            cur = nl + 1; // the blank line: the body starts here
            break;
        }
        // header = header-name ":" header-value, split at the first colon (sec 9).
        const embed_word line_end = cur + ll;
        const char *const colon_at =
            (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = buf + cur, .bytes = ll, .val = ':');
        if (colon_at == EMBED_NULL)
        {
            return; // header entry with no colon
        }
        const embed_word colon = (embed_word)(colon_at - buf);
        const StompHeader entry = {
            .name = buf + cur,
            .name_len = colon - cur,
            .value = buf + colon + 1,
            .value_len = line_end - (colon + 1),
        };
        // The first content-length entry sizes the body (sec 4.3.1, sec 4.4), also past the last entry that the frame
        // keeps. A value that is no count of digits, or one that an embed_word does not hold, fails the frame.
        if (!have_content_length && entry.name_len == PROTOCORE_STOMP_CONTENT_LENGTH_LEN &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = entry.name, .other = PROTOCORE_STOMP_CONTENT_LENGTH,
                       .bytes = PROTOCORE_STOMP_CONTENT_LENGTH_LEN) == 0)
        {
            if (!parse_len(entry.value, entry.value_len, &content_length))
            {
                return;
            }
            have_content_length = EMBED_TRUE;
        }
        if (f->header_count < PROTOCORE_STOMP_MAX_HEADERS)
        {
            f->headers[f->header_count] = entry;
            f->header_count++;
        }
        cur = nl + 1;
    }

    // *OCTET EMBED_NULL.
    if (have_content_length)
    {
        // cur <= len here. Thus len - cur is the room left and never wraps. Sec 4.3.1 reads exactly
        // content_length octets, then the EMBED_NULL that ends the frame.
        if (content_length >= len - cur)
        {
            return;
        }
        if (buf[cur + content_length] != '\0')
        {
            return; // the stated count does not land on the EMBED_NULL
        }
        f->body = buf + cur;
        f->body_len = content_length;
        StompV.consumed = cur + content_length + 1;
        StompV.ok = EMBED_TRUE;
        return;
    }
    // No content-length: the body runs to the first EMBED_NULL.
    const embed_word b = index_of(buf, cur, len, '\0');
    if (b >= len)
    {
        return; // the EMBED_NULL is not here yet
    }
    f->body = buf + cur;
    f->body_len = b - cur;
    StompV.consumed = b + 1;
    StompV.ok = EMBED_TRUE;
}

// Find ns->lookup.name among the frame's header entries and report its raw header-value. The walk
// runs in wire order and stops at the first match (sec 4.4).
void protocore_stomp_header(const embed_u8 *work)
{
    (void)work;
    const StompFrame *f = StompV.frame;
    const char *name = StompV.lookup.name;

    StompV.ok = EMBED_FALSE;
    StompV.value = EMBED_NULL;
    StompV.value_len = 0;
    if (!f || !name)
    {
        return;
    }
    const embed_word nlen =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = PROTOCORE_STOMP_HEADER_NAME_MAX);
    for (embed_word i = 0; i < f->header_count; i++)
    {
        if (f->headers[i].name_len == nlen &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = f->headers[i].name, .other = name, .bytes = nlen) == 0)
        {
            StompV.value = f->headers[i].value;
            StompV.value_len = f->headers[i].value_len;
            StompV.ok = EMBED_TRUE;
            return;
        }
    }
}

// Decode the sec 4.1 escapes in ns->buf.in into ns->buf.out and report the decoded octet count in
// ns->n.
void protocore_stomp_unescape(const embed_u8 *work)
{
    (void)work;
    char *dst = StompV.buf.out;
    const embed_word cap = StompV.buf.cap;
    const char *src = StompV.buf.in;
    const embed_word src_len = StompV.buf.len;

    StompV.ok = EMBED_FALSE;
    StompV.n = 0;
    if (!dst || !src)
    {
        return;
    }
    embed_word pos = 0;
    embed_word i = 0;
    while (i < src_len)
    {
        char c = src[i];
        if (c == '\\')
        {
            if (i + 1 >= src_len)
            {
                return; // an escape with no second octet
            }
            char e = src[++i];
            switch (e)
            {
            case 'r':
                c = '\r';
                break;
            case 'n':
                c = '\n';
                break;
            case 'c':
                c = ':';
                break;
            case '\\':
                c = '\\';
                break;
            default:
                return; // sec 4.1: an undefined escape sequence is a fatal protocol error
            }
        }
        if (pos + 1 > cap)
        {
            return;
        }
        dst[pos++] = c;
        i++;
    }
    StompV.n = pos;
    StompV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
StompVars StompV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_STOMP
