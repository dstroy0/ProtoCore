// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file grpcweb.c
 * @brief The gRPC-Web framing codec: the Length-Prefixed-Message builders and the frame parser.
 *
 * The builders write Compressed-Flag, Message-Length and Message into the caller's buffer
 * (grpc/grpc doc/PROTOCOL-HTTP2.md "Requests"). frame_trailers sets the 8th (MSB) bit of the frame
 * byte and lays the trailer-section down as `*( field-line CRLF )` with lower-case names
 * (grpc/grpc doc/PROTOCOL-WEB.md "Protocol differences vs gRPC over HTTP2", RFC 9112 sec 7.1.2).
 * parse reads one frame back, and the two Trailers reads pull Status and Status-Message out of a
 * decoded section. Every call works on the caller's octets and touches no socket.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_GRPC_WEB

#include "services/iot/grpcweb/grpcweb.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the bounded length of a field-line's text
#include "memoria_operor/memoria_operor.h" // memor.cpy / memor.cmp: the spans a frame is assembled from and matched on
#include "shared/octets/octets.h"

EMBED_BEGIN_DECLS

// Write Message-Length as a 4 byte unsigned integer, big endian.
static void put_be32(embed_u8 *buf, embed_u32 v)
{
    buf[0] = (embed_u8)(v >> 24);
    buf[1] = (embed_u8)(v >> 16);
    buf[2] = (embed_u8)(v >> 8);
    buf[3] = (embed_u8)v;
}

// Read a 4 byte big-endian unsigned integer.
static embed_u32 get_be32(const embed_u8 *buf)
{
    return ((embed_u32)buf[0] << 24) | ((embed_u32)buf[1] << 16) | ((embed_u32)buf[2] << 8) | (embed_u32)buf[3];
}

// Append a NUL-terminated string at *pos and advance it. False when it would pass cap. The length
// is read no further than cap, and *pos is past the prefix. Thus a longer string fails the test.
static embed_bool put_str(embed_u8 *buf, embed_word cap, embed_word *pos, const char *s)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = cap);
    if (*pos + n > cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + *pos, .src = s, .bytes = n);
    *pos += n;
    return EMBED_TRUE;
}

// Append a non-negative value at *pos as 1*DIGIT, no leading zero, and advance it. False on a
// negative value or when the digits would pass cap.
static embed_bool put_int(embed_u8 *buf, embed_word cap, embed_word *pos, embed_i32 v)
{
    if (v < 0)
    {
        return EMBED_FALSE;
    }
    const embed_u32 u = (embed_u32)v;
    embed_u32 scale = 1;
    embed_word n = 1;
    while (u / scale >= 10u)
    {
        scale *= 10u;
        n++;
    }
    if (*pos + n > cap)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < n; i++)
    {
        buf[*pos + i] = (embed_u8)('0' + (u / scale) % 10u);
        scale /= 10u;
    }
    *pos += n;
    return EMBED_TRUE;
}

// Find a lower-case field-name at the start of a field-line in [body, body+len) and report the
// offset of its field-value. A line starts at offset 0 or just past a '\n'. False when absent.
static embed_bool find_key(const embed_u8 *body, embed_word len, const char *key, embed_word klen, embed_word *value_at)
{
    for (embed_word i = 0; i + klen <= len; i++)
    {
        if ((i == 0 || body[i - 1] == '\n') && protocore_octets_eq(body + i, key, klen))
        {
            *value_at = i + klen;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Build one Length-Prefixed-Message from ns->msg into ns->out, under the frame byte in msg.flags.
void protocore_grpc_web_frame(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = GrpcWebV.out.buf;
    const embed_word body_len = GrpcWebV.msg.body_len;
    GrpcWebV.ok = EMBED_FALSE;
    GrpcWebV.n = 0;
    // Message-Length is a 4 byte field, and an embed_word fits it. The builder refuses a body that makes the sum wrap.
    if (!buf || (body_len && !GrpcWebV.msg.body) || body_len > PROTOCORE_WORD_MAX - PROTOCORE_GRPCWEB_PREFIX_LEN)
    {
        return;
    }
    const embed_word total = (embed_word)PROTOCORE_GRPCWEB_PREFIX_LEN + body_len;
    if (total > GrpcWebV.out.cap)
    {
        return;
    }
    buf[0] = GrpcWebV.msg.flags;
    put_be32(buf + 1, (embed_u32)body_len);
    if (body_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + PROTOCORE_GRPCWEB_PREFIX_LEN, .src = GrpcWebV.msg.body,
                   .bytes = body_len);
    }
    GrpcWebV.n = total;
    GrpcWebV.ok = EMBED_TRUE;
}

// Frame a Message, taking its Compressed-Flag from msg.compressed and leaving the MSB clear.
void protocore_grpc_web_frame_message(const embed_u8 *work)
{
    GrpcWebV.msg.flags = 0;
    if (GrpcWebV.msg.compressed)
    {
        GrpcWebV.msg.flags = PROTOCORE_GRPCWEB_COMPRESSED;
    }
    protocore_grpc_web_frame(work);
}

// If @p s is empty, or has only the octets that Status-Message can have (grpc/grpc doc/PROTOCOL-HTTP2.md "Responses"):
// the space to the tilde. The caller percent-encodes each other octet. A raw CR LF would start a second field-line.
static embed_bool is_percent_encoded(const char *s, embed_word cap)
{
    static const char ALLOWED[] = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
                                  "abcdefghijklmnopqrstuvwxyz{|}~";
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = cap);
    return (embed_bool)(EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = s, .cap = len, .other = ALLOWED) == len);
}

// Build a trailers frame: the prefix, then `grpc-status:<Status>\r\n` and, when a Status-Message is
// given, `grpc-message:<text>\r\n`. The prefix is reserved first and patched once the section ends.
void protocore_grpc_web_frame_trailers(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = GrpcWebV.out.buf;
    const embed_word cap = GrpcWebV.out.cap;
    GrpcWebV.ok = EMBED_FALSE;
    GrpcWebV.n = 0;
    if (!buf || cap < PROTOCORE_GRPCWEB_PREFIX_LEN)
    {
        return;
    }
    embed_word pos = PROTOCORE_GRPCWEB_PREFIX_LEN;
    if (!put_str(buf, cap, &pos, "grpc-status:") || !put_int(buf, cap, &pos, GrpcWebV.trailers.status) ||
        !put_str(buf, cap, &pos, "\r\n"))
    {
        return;
    }
    const char *message = GrpcWebV.trailers.message;
    if (message && message[0] &&
        (!is_percent_encoded(message, cap) || !put_str(buf, cap, &pos, "grpc-message:") ||
         !put_str(buf, cap, &pos, message) || !put_str(buf, cap, &pos, "\r\n")))
    {
        return;
    }
    buf[0] = PROTOCORE_GRPCWEB_TRAILERS;
    put_be32(buf + 1, (embed_u32)(pos - PROTOCORE_GRPCWEB_PREFIX_LEN));
    GrpcWebV.n = pos;
    GrpcWebV.ok = EMBED_TRUE;
}

// Decode the Length-Prefixed-Message at the head of ns->in into ns->parsed, and report the octets
// it spans in ns->n. False while fewer than the prefix plus Message-Length octets are buffered.
void protocore_grpc_web_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = GrpcWebV.in.data;
    const embed_word len = GrpcWebV.in.len;
    GrpcWebV.ok = EMBED_FALSE;
    GrpcWebV.n = 0;
    if (!buf || len < PROTOCORE_GRPCWEB_PREFIX_LEN)
    {
        return;
    }
    const embed_u32 body_len = get_be32(buf + 1);
    // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
    if (body_len > len - (embed_word)PROTOCORE_GRPCWEB_PREFIX_LEN)
    {
        return;
    }
    GrpcWebV.parsed.flags = buf[0];
    GrpcWebV.parsed.compressed = (buf[0] & PROTOCORE_GRPCWEB_COMPRESSED) != 0;
    GrpcWebV.parsed.trailers = (buf[0] & PROTOCORE_GRPCWEB_TRAILERS) != 0;
    GrpcWebV.parsed.body = buf + PROTOCORE_GRPCWEB_PREFIX_LEN;
    GrpcWebV.parsed.body_len = body_len;
    GrpcWebV.n = (embed_word)PROTOCORE_GRPCWEB_PREFIX_LEN + body_len;
    GrpcWebV.ok = EMBED_TRUE;
}

// Read Status, the "grpc-status" 1*DIGIT field-value, out of the trailer-section in ns->in.
void protocore_grpc_web_trailers_status(const embed_u8 *work)
{
    (void)work;
    static const char key[] = "grpc-status:";
    const embed_u8 *body = GrpcWebV.in.data;
    const embed_word len = GrpcWebV.in.len;
    embed_word j = 0;
    GrpcWebV.ok = EMBED_FALSE;
    GrpcWebV.i32 = 0;
    if (!body || !find_key(body, len, key, EMBED_SIZEOF(key) - 1, &j))
    {
        return;
    }
    if (j >= len || body[j] < '0' || body[j] > '9')
    {
        return;
    }
    // Clamped on every digit. Thus the accumulator stays at or below 2147483647 and the next
    // multiply-add stays inside embed_i64 however long a digit run the section carries.
    embed_i64 v = 0;
    for (; j < len && body[j] >= '0' && body[j] <= '9'; j++)
    {
        v = v * 10 + (body[j] - '0');
        if (v > 2147483647)
        {
            v = 2147483647;
        }
    }
    GrpcWebV.i32 = (embed_i32)v;
    GrpcWebV.ok = EMBED_TRUE;
}

// Read Status-Message, the "grpc-message" field-value, out of the trailer-section in ns->in. The
// slice runs to the end of its field-line and stays Percent-Encoded. Thus decoding is the caller's.
void protocore_grpc_web_trailers_message(const embed_u8 *work)
{
    (void)work;
    static const char key[] = "grpc-message:";
    const embed_u8 *body = GrpcWebV.in.data;
    const embed_word len = GrpcWebV.in.len;
    embed_word start = 0;
    GrpcWebV.ok = EMBED_FALSE;
    GrpcWebV.text = EMBED_NULL;
    GrpcWebV.text_len = 0;
    if (!body || !find_key(body, len, key, EMBED_SIZEOF(key) - 1, &start))
    {
        return;
    }
    embed_word j = start;
    while (j < len && body[j] != '\r' && body[j] != '\n')
    {
        j++;
    }
    GrpcWebV.text = (const char *)(body + start);
    GrpcWebV.text_len = j - start;
    GrpcWebV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
GrpcWebVars GrpcWebV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_GRPC_WEB
