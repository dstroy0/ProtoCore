// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file common.h
 * @brief The UDP wire protocol: what a received datagram looks like in the ring, and how one goes
 *        in and comes back out.
 *
 * A datagram is a message. Thus a ring of them carries a fixed 21-byte header before each payload,
 * and not a byte stream:
 *
 * @verbatim
 *     offset  width  field
 *     0       1      family   4 for IPv4, 6 for IPv6
 *     1       2      port     big-endian
 *     3       2      len      big-endian, payload bytes that follow the header
 *     5       16     addr     network order, IPv4 in the first four
 *     21      len    payload
 * @endverbatim
 *
 * The code writes and reads every field at a stated width, in network byte order. Thus the bytes in
 * the ring are the same bytes on every target. An mmgr_span builds the header, and an mmgr_cspan
 * reads it. Both carry the bound, and latch an overrun.
 *
 * The layout is the contract. Thus this file shows it, and it is not opaque. It is internal to
 * transport/udp: no table, no exported symbol.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_UDP_COMMON_H
#define PROTOCORE_UDP_COMMON_H

#include "endian/endian.h"                     // The address as two big-endian words (magna_extremitas).
#include "memoria_anularis/memoria_anularis.h" // The SPSC ring of the datagrams (mmgr_ring).
#include "octetus_introitus_exitus/octetus_introitus_exitus.h" // The byteio put / put_be / take_be over a span.
#include "shared/ip/ip.h" // The address that a datagram carries, in network order (protocore_ip).

EMBED_BEGIN_DECLS

/** @brief Bytes a queued datagram spends on its header, ahead of the payload. */
#define PROTOCORE_UDP_DGRAM_HDR 21u

/** @brief Who a queued datagram is from or to, and how long its payload is. */
typedef struct
{
    protocore_ip addr; ///< peer address, network order
    embed_u16 port;    ///< peer port
    embed_u16 len;     ///< payload bytes after the header
} protocore_udp_dgram;

/** @brief Write the header of @p d into @p w at its cursor. */
EMBED_INLINE void protocore_udp_dgram_encode(mmgr_span *w, const protocore_udp_dgram *d)
{
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = w, .byte = (embed_u8)d->addr.family);
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = d->port, .bytes = 2);
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = d->len, .bytes = 2);
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w,
               .value = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = d->addr.bytes, .width = MMGR_ENDIAN_64),
               .bytes = 8);
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w,
               .value = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = d->addr.bytes + 8, .width = MMGR_ENDIAN_64),
               .bytes = 8);
}

/**
 * @brief Read a header out of @p r at its cursor into @p d.
 *
 * A family byte that is neither 4 nor 6 leaves the address empty. Thus a caller cannot route on a
 * value the parser did not recognize.
 */
EMBED_INLINE embed_bool protocore_udp_dgram_decode(mmgr_cspan *r, protocore_udp_dgram *d)
{
    embed_u64 family = 0;
    embed_u64 port = 0;
    embed_u64 len = 0;
    embed_u64 hi = 0;
    embed_u64 lo = 0;
    if (!EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = r, .out = &family, .bytes = 1) ||
        !EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = r, .out = &port, .bytes = 2) ||
        !EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = r, .out = &len, .bytes = 2) ||
        !EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = r, .out = &hi, .bytes = 8) ||
        !EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = r, .out = &lo, .bytes = 8))
    {
        return EMBED_FALSE;
    }
    d->addr.family = PROTOCORE_IP_NONE;
    if (family == (embed_u64)PROTOCORE_IP_V4)
    {
        d->addr.family = PROTOCORE_IP_V4;
    }
    else if (family == (embed_u64)PROTOCORE_IP_V6)
    {
        d->addr.family = PROTOCORE_IP_V6;
    }
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = d->addr.bytes, .val = hi, .width = MMGR_ENDIAN_64);
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = d->addr.bytes + 8, .val = lo, .width = MMGR_ENDIAN_64);
    d->port = (embed_u16)port;
    d->len = (embed_u16)len;
    return EMBED_TRUE;
}

/**
 * @brief Dequeue one datagram: @p d takes the header, @p stage takes the payload.
 *
 * @p hdr is a staging buffer of the caller, of ::PROTOCORE_UDP_DGRAM_HDR bytes or more. Only the consumer
 * writes it. The call peeks the header, consumes it, then reads exactly its payload length. Thus the tail always lands
 * on the next entry boundary. Reports false when the ring holds no whole entry.
 */
EMBED_INLINE embed_bool protocore_udp_dgram_take(mmgr_ring *ring, embed_u8 *hdr, protocore_udp_dgram *d,
                                                 embed_u8 *stage, embed_word stage_cap)
{
    if (EMBED_CALL(anularis.available, AnularisCfg, .ring = ring) < PROTOCORE_UDP_DGRAM_HDR)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(anularis.peek, AnularisCfg, .ring = ring, .dst = hdr, .bytes = PROTOCORE_UDP_DGRAM_HDR, .offset = 0);
    mmgr_cspan r = {.buf = hdr, .len = PROTOCORE_UDP_DGRAM_HDR, .pos = 0, .err = EMBED_FALSE};
    if (!protocore_udp_dgram_decode(&r, d))
    {
        return EMBED_FALSE;
    }
    if (d->len > stage_cap)
    {
        // Nothing queues a payload longer than the stage. Thus a length past it means the ring lost its
        // entry boundary. Drop the whole ring and not read past one.
        EMBED_CALL(anularis.consume, AnularisCfg, .ring = ring,
                   .bytes = EMBED_CALL(anularis.available, AnularisCfg, .ring = ring));
        return EMBED_FALSE;
    }
    if (EMBED_CALL(anularis.available, AnularisCfg, .ring = ring) < (PROTOCORE_UDP_DGRAM_HDR + (embed_word)d->len))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(anularis.consume, AnularisCfg, .ring = ring, .bytes = PROTOCORE_UDP_DGRAM_HDR);
    (void)EMBED_CALL(anularis.read, AnularisCfg, .ring = ring, .dst = stage, .bytes = d->len);
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_UDP_COMMON_H
