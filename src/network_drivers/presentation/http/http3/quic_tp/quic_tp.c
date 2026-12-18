// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocore_quic_tp.c
 * @brief QUIC transport parameters codec (see protocore_quic_tp.h).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP3

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_tp/quic_tp.h"

#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_quic_tp_defaults(const uint8_t *work, QuicTransportParams *tp)
{
    (void)work;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = tp, .val = 0, .bytes = sizeof(*tp));
    tp->max_udp_payload_size = 65527;
    tp->ack_delay_exponent = 3;
    tp->max_ack_delay = 25;
    tp->active_connection_id_limit = 2;
}

// Append one parameter: ID (varint) || Length (varint) || raw value bytes.
static embed_bool put_param(const uint8_t *work, uint8_t *out, size_t cap, size_t *p, uint64_t id, const uint8_t *val,
                            size_t val_len)
{
    size_t quic_varint_n = QuicVarint.encode(work, out + *p, cap - *p, id);
    size_t n = quic_varint_n;
    if (!n)
    {
        return EMBED_FALSE;
    }
    *p += n;
    quic_varint_n = QuicVarint.encode(work, out + *p, cap - *p, val_len);
    n = quic_varint_n;
    if (!n)
    {
        return EMBED_FALSE;
    }
    *p += n;
    if (val_len)
    {
        // Overflow-safe check (*p <= cap holds after the varint encodes): avoids the *p + val_len
        // size_t wraparound an analyzer flags as a possible destination overflow (cpp:S3519).
        if (val_len > cap - *p)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + *p, .src = val, .bytes = val_len);
        *p += val_len;
    }
    return EMBED_TRUE;
}

// Append a varint-valued parameter (Value is itself a varint).
static embed_bool put_varint_param(const uint8_t *work, uint8_t *out, size_t cap, size_t *p, uint64_t id,
                                   uint64_t value)
{
    uint8_t v[8];
    size_t quic_varint_n = QuicVarint.encode(work, v, sizeof(v), value);
    size_t vlen = quic_varint_n;
    if (!vlen)
    {
        return EMBED_FALSE;
    }
    return put_param(work, out, cap, p, id, v, vlen);
}

size_t protocore_quic_tp_encode(const uint8_t *work, const QuicTransportParams *tp, uint8_t *out, size_t cap)
{
    size_t p = 0;
    embed_bool ok = EMBED_TRUE;
    if (tp->has_original_dcid)
    {
        // This is the first assignment in the ok-chain (ok is still its line-64 default). Thus the
        // "ok already false" arm of this && can never fire.
        ok = ok && put_param(work, out, cap, &p, QUIC_TP_ORIGINAL_DCID, tp->original_dcid, tp->original_dcid_len);
    }
    if (tp->has_initial_scid)
    {
        ok = ok && put_param(work, out, cap, &p, QUIC_TP_INITIAL_SCID, tp->initial_scid, tp->initial_scid_len);
    }
    if (tp->has_retry_scid)
    {
        ok = ok && put_param(work, out, cap, &p, QUIC_TP_RETRY_SCID, tp->retry_scid, tp->retry_scid_len);
    }

    ok = ok && put_varint_param(work, out, cap, &p, QUIC_TP_INITIAL_MAX_DATA, tp->initial_max_data);
    ok = ok && put_varint_param(work, out, cap, &p, QUIC_TP_INITIAL_MAX_SD_BIDI_LOCAL, tp->initial_max_sd_bidi_local);
    ok = ok && put_varint_param(work, out, cap, &p, QUIC_TP_INITIAL_MAX_SD_BIDI_REMOTE, tp->initial_max_sd_bidi_remote);
    ok = ok && put_varint_param(work, out, cap, &p, QUIC_TP_INITIAL_MAX_SD_UNI, tp->initial_max_sd_uni);
    ok = ok && put_varint_param(work, out, cap, &p, QUIC_TP_INITIAL_MAX_STREAMS_BIDI, tp->initial_max_streams_bidi);
    ok = ok && put_varint_param(work, out, cap, &p, QUIC_TP_INITIAL_MAX_STREAMS_UNI, tp->initial_max_streams_uni);
    ok = ok && put_varint_param(work, out, cap, &p, QUIC_TP_MAX_IDLE_TIMEOUT, tp->max_idle_timeout);
    ok = ok && put_varint_param(work, out, cap, &p, QUIC_TP_MAX_UDP_PAYLOAD_SIZE, tp->max_udp_payload_size);
    ok = ok && put_varint_param(work, out, cap, &p, QUIC_TP_ACTIVE_CID_LIMIT, tp->active_connection_id_limit);
    if (tp->disable_active_migration)
    {
        ok = ok && put_param(work, out, cap, &p, QUIC_TP_DISABLE_ACTIVE_MIGRATION, NULL, 0);
    }

    return ok ? p : 0;
}

// Decode the varint that IS the whole value of a varint-valued parameter (must consume exactly len).
static embed_bool value_varint(const uint8_t *work, const uint8_t *val, size_t len, uint64_t *out)
{
    size_t consumed = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(work, val, len, out, &consumed);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE;
    }
    return consumed == len;
}

// Copy a connection-ID value (<= QUIC_MAX_CID_LEN) into a fixed field.
static embed_bool copy_cid(const uint8_t *val, size_t len, uint8_t *dst, uint8_t *dst_len, embed_bool *has)
{
    if (len > QUIC_MAX_CID_LEN)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = val, .bytes = len);
    *dst_len = (uint8_t)len;
    *has = EMBED_TRUE;
    return EMBED_TRUE;
}

// Apply a connection-ID transport parameter. *handled is set true if id names a CID param (whether or
// not the copy succeeded). False leaves it for another category. Returns false only on a bad value.
static embed_bool quic_tp_apply_cid(uint64_t id, const uint8_t *val, size_t vlen, QuicTransportParams *tp,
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
static embed_bool quic_tp_apply_varint(const uint8_t *work, uint64_t id, const uint8_t *val, size_t vlen,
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
static embed_bool quic_tp_apply(const uint8_t *work, uint64_t id, const uint8_t *val, size_t vlen,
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

embed_bool protocore_quic_tp_parse(const uint8_t *work, const uint8_t *buf, size_t len, QuicTransportParams *tp)
{
    embed_bool ok = EMBED_FALSE;
    QuicTp.defaults(work, tp);
    uint32_t seen = 0; // dup-guard bitmask over the known IDs (all < 32)

    size_t off = 0;
    while (off < len)
    {
        uint64_t id = 0;
        uint64_t vlen = 0;
        size_t c = 0;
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
        const uint8_t *val = buf + off;
        off += vlen;

        if (id < 32)
        {
            uint32_t bit = 1u << id;
            if (seen & bit)
            {
                ok = EMBED_FALSE; // a known parameter must not appear twice
                return ok;
            }
            seen |= bit;
        }

        if (!quic_tp_apply(work, id, val, vlen, tp))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_HTTP3
