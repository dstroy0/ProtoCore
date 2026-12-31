// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_frame.c
 * @brief The QUIC frames: read one, and write one. See quic_frame.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP3

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"

#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"

/** @brief RFC 9000 sec 16: the largest value of a varint, which bounds the end of a stream too (sec 19.8). */
#define QUIC_VALUE_MAX ((1ULL << 62) - 1u)

/** @brief RFC 9000 sec 19.11 and sec 19.14: the largest count of streams. */
#define QUIC_STREAMS_MAX (1ULL << 60)

/** @brief RFC 9000 sec 19.15: the longest connection ID. */
#define QUIC_CID_MAX 20u

/** @brief RFC 9000 sec 19.15: the octets of a stateless reset token. */
#define QUIC_RESET_TOKEN_LEN 16u

// Decode a varint at buf[*pos], and step *pos past it. Returns false when the buffer ends before the varint.
static embed_bool rd(const embed_u8 *work, const embed_u8 *buf, embed_word len, embed_word *pos, embed_u64 *v)
{
    embed_word c = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(work, buf + *pos, len - *pos, v, &c);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE;
    }
    *pos += c;
    return EMBED_TRUE;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_quic_frame_parse(const embed_u8 *work, const embed_u8 *buf, embed_word len, QuicFrameHeader *out)
{
    embed_word n = 0;

    embed_word pos = 0;
    embed_u64 type = 0;
    if (!rd(work, buf, len, &pos, &type))
    {
        return 0;
    }
    out->type = type;

    if (type == QUIC_FT_PADDING || type == QUIC_FT_PING || type == QUIC_FT_HANDSHAKE_DONE)
    {
        return pos;
    }

    if (type == QUIC_FT_ACK || type == QUIC_FT_ACK_ECN)
    {
        if (!rd(work, buf, len, &pos, &out->ack.largest) || !rd(work, buf, len, &pos, &out->ack.delay) ||
            !rd(work, buf, len, &pos, &out->ack.range_count) || !rd(work, buf, len, &pos, &out->ack.first_range))
        {
            return 0;
        }
        // Sec 19.3.1: a range that goes below packet number zero is a FRAME_ENCODING_ERROR.
        if (out->ack.first_range > out->ack.largest)
        {
            return 0;
        }
        embed_u64 low = out->ack.largest - out->ack.first_range;
        out->ack.ranges = buf + pos;
        for (embed_u64 i = 0; i < out->ack.range_count; i++)
        {
            embed_u64 gap = 0;
            embed_u64 length = 0;
            if (!rd(work, buf, len, &pos, &gap) || !rd(work, buf, len, &pos, &length) || low < gap + 2u ||
                low - gap - 2u < length)
            {
                return 0;
            }
            low = low - gap - 2u - length;
        }
        out->ack.ranges_len = (embed_word)(buf + pos - out->ack.ranges); // Explicit cast gives a distance in the buffer
        if (type == QUIC_FT_ACK_ECN)                                     // skip the three ECN counts
        {
            embed_u64 tmp = 0;
            if (!rd(work, buf, len, &pos, &tmp) || !rd(work, buf, len, &pos, &tmp) || !rd(work, buf, len, &pos, &tmp))
            {
                return 0;
            }
        }
        return pos;
    }

    if (type == QUIC_FT_CRYPTO)
    {
        if (!rd(work, buf, len, &pos, &out->crypto.offset) || !rd(work, buf, len, &pos, &out->crypto.length))
        {
            return 0;
        }
        // Sec 19.6: the end of the data is a varint value at most.
        if (pos + out->crypto.length > len || out->crypto.offset > QUIC_VALUE_MAX - out->crypto.length)
        {
            return 0;
        }
        out->crypto.data = buf + pos;
        pos += (embed_word)out->crypto.length;
        return pos;
    }

    if (type >= QUIC_FT_STREAM && type <= 0x0f)
    {
        if (!rd(work, buf, len, &pos, &out->stream.id))
        {
            return 0;
        }
        out->stream.offset = 0;
        if ((type & QUIC_STREAM_OFF) && !rd(work, buf, len, &pos, &out->stream.offset))
        {
            return 0;
        }
        if (type & QUIC_STREAM_LEN)
        {
            if (!rd(work, buf, len, &pos, &out->stream.length))
            {
                return 0;
            }
        }
        else
        {
            out->stream.length = len - pos; // absent Length -> Stream Data runs to the packet end
        }
        // Sec 19.8: the end of the data is a varint value at most.
        if (pos + out->stream.length > len || out->stream.offset > QUIC_VALUE_MAX - out->stream.length)
        {
            return 0;
        }
        out->stream.data = buf + pos;
        out->stream.fin = (embed_u8)((type & QUIC_STREAM_FIN) ? 1 : 0);
        pos += (embed_word)out->stream.length;
        return pos;
    }

    if (type == QUIC_FT_MAX_DATA)
    {
        if (!rd(work, buf, len, &pos, &out->max_data.max))
        {
            return 0;
        }
        return pos;
    }

    if (type == QUIC_FT_CONNECTION_CLOSE || type == QUIC_FT_CONNECTION_CLOSE_APP)
    {
        out->close.app = (embed_u8)((type == QUIC_FT_CONNECTION_CLOSE_APP) ? 1 : 0);
        out->close.frame_type = 0;
        if (!rd(work, buf, len, &pos, &out->close.error_code))
        {
            return 0;
        }
        // the close by the transport has the type of the frame that caused it
        if (type == QUIC_FT_CONNECTION_CLOSE && !rd(work, buf, len, &pos, &out->close.frame_type))
        {
            return 0;
        }
        if (!rd(work, buf, len, &pos, &out->close.reason_len))
        {
            return 0;
        }
        if (pos + out->close.reason_len > len)
        {
            return 0;
        }
        out->close.reason = buf + pos;
        pos += (embed_word)out->close.reason_len;
        return pos;
    }

    // The server does not act on these, and a client can send them. A frame that does not parse is an error for the
    // connection (RFC 9000 sec 12.4). Thus the parser reads their fields too.
    if (type == QUIC_FT_MAX_STREAMS_BIDI || type == QUIC_FT_MAX_STREAMS_UNI || type == QUIC_FT_DATA_BLOCKED ||
        type == QUIC_FT_STREAMS_BLOCKED_BIDI || type == QUIC_FT_STREAMS_BLOCKED_UNI ||
        type == QUIC_FT_RETIRE_CONNECTION_ID)
    {
        embed_u64 v = 0; // one varint
        const embed_bool counts = (embed_bool)(type != QUIC_FT_DATA_BLOCKED && type != QUIC_FT_RETIRE_CONNECTION_ID);
        if (!rd(work, buf, len, &pos, &v) || (counts && v > QUIC_STREAMS_MAX))
        {
            return 0;
        }
        return pos;
    }
    if (type == QUIC_FT_STOP_SENDING || type == QUIC_FT_MAX_STREAM_DATA || type == QUIC_FT_STREAM_DATA_BLOCKED ||
        type == QUIC_FT_RESET_STREAM)
    {
        out->stream_ctl.size = 0;
        if (!rd(work, buf, len, &pos, &out->stream_ctl.id) || !rd(work, buf, len, &pos, &out->stream_ctl.value))
        {
            return 0;
        }
        if (type == QUIC_FT_RESET_STREAM && !rd(work, buf, len, &pos, &out->stream_ctl.size))
        {
            return 0;
        }
        return pos;
    }
    if (type == QUIC_FT_NEW_TOKEN)
    {
        embed_u64 tlen = 0; // token length + token bytes
        // Sec 19.7: a token is not empty.
        if (!rd(work, buf, len, &pos, &tlen) || tlen == 0u || pos + tlen > len)
        {
            return 0;
        }
        pos += (embed_word)tlen;
        return pos;
    }
    if (type == QUIC_FT_NEW_CONNECTION_ID)
    {
        QuicNewIdFrame *const id = &out->new_id;
        if (!rd(work, buf, len, &pos, &id->sequence) || !rd(work, buf, len, &pos, &id->retire) || pos >= len)
        {
            return 0;
        }
        const embed_word cidlen = buf[pos++];
        // Sec 19.15: a connection ID has 1 to 20 octets, and the second varint is not above the sequence number.
        if (cidlen == 0u || cidlen > QUIC_CID_MAX || id->retire > id->sequence ||
            pos + cidlen + QUIC_RESET_TOKEN_LEN > len)
        {
            return 0;
        }
        id->id = buf + pos;
        id->id_len = (embed_u8)cidlen; // explicit cast: at most QUIC_CID_MAX
        pos += cidlen + QUIC_RESET_TOKEN_LEN;
        return pos;
    }
    if (type == QUIC_FT_PATH_CHALLENGE || type == QUIC_FT_PATH_RESPONSE)
    {
        if (len - pos < PROTOCORE_QUIC_PATH_DATA_LEN)
        {
            return 0;
        }
        out->path.data = buf + pos;
        pos += PROTOCORE_QUIC_PATH_DATA_LEN;
        return pos;
    }

    n = 0; // a genuinely unknown / reserved frame type
    return n;
}

embed_word protocore_quic_frame_build_padding(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_word n)
{
    (void)work;

    if (n > cap)
    {
        return 0;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = n);
    return n;
}

embed_word protocore_quic_frame_build_ping(const embed_u8 *work, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (cap < 1)
    {
        return 0;
    }
    out[0] = QUIC_FT_PING;
    return 1;
}

embed_word protocore_quic_frame_build_handshake_done(const embed_u8 *work, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (cap < 1)
    {
        return 0;
    }
    out[0] = QUIC_FT_HANDSHAKE_DONE;
    return 1;
}

// Append a varint; returns false on overflow.
static embed_bool wr(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_word *pos, embed_u64 v)
{
    embed_word quic_varint_n = QuicVarint.encode(work, out + *pos, cap - *pos, v);
    embed_word c = quic_varint_n;
    if (!c)
    {
        return EMBED_FALSE;
    }
    *pos += c;
    return EMBED_TRUE;
}

embed_word protocore_quic_frame_build_ack(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 largest,
                                          embed_u64 delay, embed_u64 first_range)
{
    embed_word pos = 0;
    if (!wr(work, out, cap, &pos, QUIC_FT_ACK) || !wr(work, out, cap, &pos, largest) ||
        !wr(work, out, cap, &pos, delay) || !wr(work, out, cap, &pos, 0) /* ACK Range Count */ ||
        !wr(work, out, cap, &pos, first_range))
    {
        return 0;
    }
    return pos;
}

embed_word protocore_quic_frame_build_crypto(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 offset,
                                             const embed_u8 *data, embed_word len)
{
    embed_word pos = 0;
    if (!wr(work, out, cap, &pos, QUIC_FT_CRYPTO) || !wr(work, out, cap, &pos, offset) ||
        !wr(work, out, cap, &pos, len))
    {
        return 0;
    }
    if (pos + len > cap)
    {
        return 0;
    }
    if (len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = data, .bytes = len);
    }
    return pos + len;
}

embed_word protocore_quic_frame_build_stream(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 id,
                                             embed_u64 offset, const embed_u8 *data, embed_word len, embed_bool fin)
{
    embed_u64 type = QUIC_FT_STREAM | QUIC_STREAM_LEN | (offset ? QUIC_STREAM_OFF : 0) | (fin ? QUIC_STREAM_FIN : 0);
    embed_word pos = 0;
    if (!wr(work, out, cap, &pos, type) || !wr(work, out, cap, &pos, id))
    {
        return 0;
    }
    if (offset && !wr(work, out, cap, &pos, offset))
    {
        return 0;
    }
    if (!wr(work, out, cap, &pos, len))
    {
        return 0;
    }
    if (pos + len > cap)
    {
        return 0;
    }
    if (len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = data, .bytes = len);
    }
    return pos + len;
}

embed_word protocore_quic_frame_build_max_data(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 max)
{
    embed_word pos = 0;
    if (!wr(work, out, cap, &pos, QUIC_FT_MAX_DATA) || !wr(work, out, cap, &pos, max))
    {
        return 0;
    }
    return pos;
}

embed_word protocore_quic_frame_build_ack_ranges(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 largest,
                                                 embed_u64 seen)
{
    // Each run of set bits is a range, and each run of clear bits before the next one is a gap. The first pass counts
    // the ranges after the first one, because the count comes before them in the frame.
    embed_u64 starts = seen & ~(seen << 1); // the first bit of each run
    embed_u64 count = 0;
    for (starts &= starts - 1u; starts != 0u; starts &= starts - 1u)
    {
        count++;
    }
    embed_word pos = 0;
    if (!wr(work, out, cap, &pos, QUIC_FT_ACK) || !wr(work, out, cap, &pos, largest) || !wr(work, out, cap, &pos, 0) ||
        !wr(work, out, cap, &pos, count))
    {
        return 0;
    }
    embed_u64 left = seen;
    for (;;)
    {
        embed_u64 run = 0;
        for (; (left & 1u) != 0u; left >>= 1)
        {
            run++;
        }
        if (!wr(work, out, cap, &pos, run - 1u)) // sec 19.3.1: a length is one less than its packets
        {
            return 0;
        }
        if (left == 0u)
        {
            return pos;
        }
        embed_u64 gap = 0;
        for (; (left & 1u) == 0u; left >>= 1)
        {
            gap++;
        }
        if (!wr(work, out, cap, &pos, gap - 1u))
        {
            return 0;
        }
    }
}

embed_word protocore_quic_frame_build_max_streams(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_bool uni,
                                                  embed_u64 max)
{
    embed_word pos = 0;
    if (!wr(work, out, cap, &pos, uni ? QUIC_FT_MAX_STREAMS_UNI : QUIC_FT_MAX_STREAMS_BIDI) ||
        !wr(work, out, cap, &pos, max))
    {
        return 0;
    }
    return pos;
}

embed_word protocore_quic_frame_build_reset_stream(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 id,
                                                   embed_u64 error, embed_u64 size)
{
    embed_word pos = 0;
    if (!wr(work, out, cap, &pos, QUIC_FT_RESET_STREAM) || !wr(work, out, cap, &pos, id) ||
        !wr(work, out, cap, &pos, error) || !wr(work, out, cap, &pos, size))
    {
        return 0;
    }
    return pos;
}

embed_word protocore_quic_frame_build_stop_sending(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 id,
                                                   embed_u64 error)
{
    embed_word pos = 0;
    if (!wr(work, out, cap, &pos, QUIC_FT_STOP_SENDING) || !wr(work, out, cap, &pos, id) ||
        !wr(work, out, cap, &pos, error))
    {
        return 0;
    }
    return pos;
}

// Write a frame that has the eight octets of a path test.
static embed_word path_frame(embed_u8 *out, embed_word cap, embed_u8 type, const embed_u8 *data)
{
    if (cap < 1u + PROTOCORE_QUIC_PATH_DATA_LEN)
    {
        return 0;
    }
    out[0] = type;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 1, .src = data, .bytes = PROTOCORE_QUIC_PATH_DATA_LEN);
    return 1u + PROTOCORE_QUIC_PATH_DATA_LEN;
}

embed_word protocore_quic_frame_build_path_response(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                    const embed_u8 *data)
{
    (void)work;
    return path_frame(out, cap, QUIC_FT_PATH_RESPONSE, data);
}

embed_word protocore_quic_frame_build_path_challenge(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                     const embed_u8 *data)
{
    (void)work;
    return path_frame(out, cap, QUIC_FT_PATH_CHALLENGE, data);
}

embed_word protocore_quic_frame_build_retire_id(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 sequence)
{
    embed_word pos = 0;
    if (!wr(work, out, cap, &pos, QUIC_FT_RETIRE_CONNECTION_ID) || !wr(work, out, cap, &pos, sequence))
    {
        return 0;
    }
    return pos;
}

embed_word protocore_quic_frame_build_connection_close(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                       embed_bool app, embed_u64 error_code, embed_u64 frame_type,
                                                       const char *reason, embed_word reason_len)
{
    embed_word pos = 0;
    // RFC 9000 sec 19.19: the application variant (0x1d) carries error codes from the application
    // protocol's own space and omits the Frame Type field entirely.
    embed_u64 type = QUIC_FT_CONNECTION_CLOSE;
    if (app)
    {
        type = QUIC_FT_CONNECTION_CLOSE_APP;
    }
    if (!wr(work, out, cap, &pos, type) || !wr(work, out, cap, &pos, error_code))
    {
        return 0;
    }
    if (!app && !wr(work, out, cap, &pos, frame_type))
    {
        return 0;
    }
    if (!wr(work, out, cap, &pos, reason_len))
    {
        return 0;
    }
    if (pos + reason_len > cap)
    {
        return 0;
    }
    if (reason_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = reason, .bytes = reason_len);
    }
    return pos + reason_len;
}

#endif // PROTOCORE_ENABLE_HTTP3
