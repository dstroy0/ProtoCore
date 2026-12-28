// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_tp.c
 * @brief QUIC transport parameters codec (see quic_tp.h).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP3

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_tp/quic_tp.h"

#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_quic_tp_defaults(const embed_u8 *work, QuicTransportParams *tp)
{
    (void)work;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = tp, .val = 0, .bytes = EMBED_SIZEOF(*tp));
    tp->max_udp_payload_size = 65527;
    tp->ack_delay_exponent = 3;
    tp->max_ack_delay = 25;
    tp->active_connection_id_limit = 2;
}

// An encode in progress: the output, its capacity, and the octets that it has. An append that does not fit clears ok,
// and each append after it does nothing.
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    embed_word n;
    embed_bool ok;
} TpWriter;

// Append the varint @p value.
static void put_varint(const embed_u8 *work, TpWriter *w, embed_u64 value)
{
    const embed_word n = w->ok ? QuicVarint.encode(work, w->out + w->n, w->cap - w->n, value) : 0u;
    w->ok = n != 0u;
    w->n += n;
}

// Append one parameter: ID (varint) || Length (varint) || the octets of the value.
static void put_param(const embed_u8 *work, TpWriter *w, embed_u64 id, const embed_u8 *val, embed_word val_len)
{
    put_varint(work, w, id);
    put_varint(work, w, val_len);
    if (!w->ok || val_len > w->cap - w->n)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->out + w->n, .src = val, .bytes = val_len);
    w->n += val_len;
}

// Append a parameter whose value is a varint. A value past 62 bits has no varint, and it clears ok.
static void put_varint_param(const embed_u8 *work, TpWriter *w, embed_u64 id, embed_u64 value)
{
    put_varint(work, w, id);
    put_varint(work, w, QuicVarint.len(work, value));
    put_varint(work, w, value);
}

embed_word protocore_quic_tp_encode(const embed_u8 *work, const QuicTransportParams *tp, embed_u8 *out, embed_word cap)
{
    TpWriter w = {out, cap, 0u, EMBED_TRUE};
    if (tp->has_original_dcid)
    {
        put_param(work, &w, QUIC_TP_ORIGINAL_DCID, tp->original_dcid, tp->original_dcid_len);
    }
    if (tp->has_initial_scid)
    {
        put_param(work, &w, QUIC_TP_INITIAL_SCID, tp->initial_scid, tp->initial_scid_len);
    }
    if (tp->has_retry_scid)
    {
        put_param(work, &w, QUIC_TP_RETRY_SCID, tp->retry_scid, tp->retry_scid_len);
    }
    put_varint_param(work, &w, QUIC_TP_INITIAL_MAX_DATA, tp->initial_max_data);
    put_varint_param(work, &w, QUIC_TP_INITIAL_MAX_SD_BIDI_LOCAL, tp->initial_max_sd_bidi_local);
    put_varint_param(work, &w, QUIC_TP_INITIAL_MAX_SD_BIDI_REMOTE, tp->initial_max_sd_bidi_remote);
    put_varint_param(work, &w, QUIC_TP_INITIAL_MAX_SD_UNI, tp->initial_max_sd_uni);
    put_varint_param(work, &w, QUIC_TP_INITIAL_MAX_STREAMS_BIDI, tp->initial_max_streams_bidi);
    put_varint_param(work, &w, QUIC_TP_INITIAL_MAX_STREAMS_UNI, tp->initial_max_streams_uni);
    put_varint_param(work, &w, QUIC_TP_MAX_IDLE_TIMEOUT, tp->max_idle_timeout);
    put_varint_param(work, &w, QUIC_TP_MAX_UDP_PAYLOAD_SIZE, tp->max_udp_payload_size);
    put_varint_param(work, &w, QUIC_TP_ACTIVE_CID_LIMIT, tp->active_connection_id_limit);
    if (tp->disable_active_migration)
    {
        put_param(work, &w, QUIC_TP_DISABLE_ACTIVE_MIGRATION, EMBED_NULL, 0u);
    }
    return w.ok ? w.n : 0u;
}

// Decode the varint that IS the whole value of a varint-valued parameter (must consume exactly len).
static embed_bool value_varint(const embed_u8 *work, const embed_u8 *val, embed_word len, embed_u64 *out)
{
    embed_word consumed = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(work, val, len, out, &consumed);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE;
    }
    return consumed == len;
}

// Copy a connection-ID value (<= QUIC_MAX_CID_LEN) into a fixed field.
static embed_bool copy_cid(const embed_u8 *val, embed_word len, embed_u8 *dst, embed_u8 *dst_len, embed_bool *has)
{
    if (len > QUIC_MAX_CID_LEN)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = val, .bytes = len);
    *dst_len = (embed_u8)len;
    *has = EMBED_TRUE;
    return EMBED_TRUE;
}

// Apply a connection-ID transport parameter. *handled is set true if id names a CID param (whether or
// not the copy succeeded). False leaves it for another category. Returns false only on a bad value.
static embed_bool quic_tp_apply_cid(embed_u64 id, const embed_u8 *val, embed_word vlen, QuicTransportParams *tp,
                                    embed_bool *handled)
{
    *handled = EMBED_TRUE;
    switch (id)
    {
    case QUIC_TP_ORIGINAL_DCID:
        return copy_cid(val, vlen, tp->original_dcid, &tp->original_dcid_len, &tp->has_original_dcid);
    case QUIC_TP_INITIAL_SCID:
        return copy_cid(val, vlen, tp->initial_scid, &tp->initial_scid_len, &tp->has_initial_scid);
    case QUIC_TP_RETRY_SCID:
        return copy_cid(val, vlen, tp->retry_scid, &tp->retry_scid_len, &tp->has_retry_scid);
    default:
        *handled = EMBED_FALSE;
        return EMBED_TRUE;
    }
}

// Apply a varint-valued transport parameter with its RFC 9000 range checks. *handled is set as above.
static embed_bool quic_tp_apply_varint(const embed_u8 *work, embed_u64 id, const embed_u8 *val, embed_word vlen,
                                       QuicTransportParams *tp, embed_bool *handled)
{
    *handled = EMBED_TRUE;
    switch (id)
    {
    case QUIC_TP_MAX_IDLE_TIMEOUT:
        return value_varint(work, val, vlen, &tp->max_idle_timeout);
    case QUIC_TP_MAX_UDP_PAYLOAD_SIZE:
        return value_varint(work, val, vlen, &tp->max_udp_payload_size) && tp->max_udp_payload_size >= 1200;
    case QUIC_TP_INITIAL_MAX_DATA:
        return value_varint(work, val, vlen, &tp->initial_max_data);
    case QUIC_TP_INITIAL_MAX_SD_BIDI_LOCAL:
        return value_varint(work, val, vlen, &tp->initial_max_sd_bidi_local);
    case QUIC_TP_INITIAL_MAX_SD_BIDI_REMOTE:
        return value_varint(work, val, vlen, &tp->initial_max_sd_bidi_remote);
    case QUIC_TP_INITIAL_MAX_SD_UNI:
        return value_varint(work, val, vlen, &tp->initial_max_sd_uni);
    // RFC 9000 sec 4.6: a count past 2^60 would place a stream id outside the 62-bit varint space.
    case QUIC_TP_INITIAL_MAX_STREAMS_BIDI:
        return value_varint(work, val, vlen, &tp->initial_max_streams_bidi) &&
               tp->initial_max_streams_bidi <= (1ULL << 60);
    case QUIC_TP_INITIAL_MAX_STREAMS_UNI:
        return value_varint(work, val, vlen, &tp->initial_max_streams_uni) &&
               tp->initial_max_streams_uni <= (1ULL << 60);
    case QUIC_TP_ACK_DELAY_EXPONENT:
        return value_varint(work, val, vlen, &tp->ack_delay_exponent) && tp->ack_delay_exponent <= 20;
    case QUIC_TP_MAX_ACK_DELAY:
        return value_varint(work, val, vlen, &tp->max_ack_delay) && tp->max_ack_delay < (1u << 14);
    case QUIC_TP_ACTIVE_CID_LIMIT:
        return value_varint(work, val, vlen, &tp->active_connection_id_limit) && tp->active_connection_id_limit >= 2;
    default:
        *handled = EMBED_FALSE;
        return EMBED_TRUE;
    }
}

// Dispatch one parsed transport parameter to tp; false on a malformed / out-of-range value. Unknown
// (GREASE) IDs are silently ignored, matching RFC 9000 §7.4.1.
static embed_bool quic_tp_apply(const embed_u8 *work, embed_u64 id, const embed_u8 *val, embed_word vlen,
                                QuicTransportParams *tp)
{
    embed_bool handled = EMBED_FALSE;
    if (!quic_tp_apply_cid(id, val, vlen, tp, &handled))
    {
        return EMBED_FALSE;
    }
    if (handled)
    {
        return EMBED_TRUE;
    }
    if (!quic_tp_apply_varint(work, id, val, vlen, tp, &handled))
    {
        return EMBED_FALSE;
    }
    if (handled)
    {
        return EMBED_TRUE;
    }
    if (id == QUIC_TP_DISABLE_ACTIVE_MIGRATION)
    {
        if (vlen != 0)
        {
            return EMBED_FALSE;
        }
        tp->disable_active_migration = EMBED_TRUE;
    }
    return EMBED_TRUE; // unknown / GREASE: skip
}

embed_bool protocore_quic_tp_parse(const embed_u8 *work, const embed_u8 *buf, embed_word len, QuicTransportParams *tp)
{
    embed_bool ok = EMBED_FALSE;
    QuicTp.defaults(work, tp);
    embed_u32 seen = 0; // dup-guard bitmask over the known IDs (all < 32)

    embed_word off = 0;
    while (off < len)
    {
        embed_u64 id = 0;
        embed_u64 vlen = 0;
        embed_word c = 0;
        embed_bool quic_varint_ok = QuicVarint.decode(work, buf + off, len - off, &id, &c);
        if (!quic_varint_ok)
        {
            return EMBED_FALSE;
        }
        off += c;
        quic_varint_ok = QuicVarint.decode(work, buf + off, len - off, &vlen, &c);
        if (!quic_varint_ok)
        {
            return EMBED_FALSE;
        }
        off += c;
        if (off + vlen > len)
        {
            return EMBED_FALSE;
        }
        const embed_u8 *val = buf + off;
        off += (embed_word)vlen;

        if (id < 32)
        {
            embed_u32 bit = 1u << id;
            if (seen & bit)
            {
                ok = EMBED_FALSE; // a known parameter must not appear twice
                return ok;
            }
            seen |= bit;
        }

        if (id == QUIC_TP_ORIGINAL_DCID || id == QUIC_TP_STATELESS_RESET_TOKEN ||
            id == PROTOCORE_QUIC_TP_PREF_ADDRESS || id == QUIC_TP_RETRY_SCID)
        {
            tp->server_only = EMBED_TRUE;
        }

        if (!quic_tp_apply(work, id, val, (embed_word)vlen, tp))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_HTTP3
