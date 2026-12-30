// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_packet.c
 * @brief QUIC packet headers and packet-number coding - implementation. See quic_packet.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP3

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"

static embed_u32 rd_be32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | p[3];
}
static void wr_be32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)(v >> 16);
    p[2] = (embed_u8)(v >> 8);
    p[3] = (embed_u8)v;
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_bool protocore_quic_packet_is_long_header(const embed_u8 *work, embed_u8 first)
{
    (void)work;

    return (first & 0x80) != 0;
}

embed_bool protocore_quic_packet_parse_long_header(const embed_u8 *work, const embed_u8 *buf, embed_word len,
                                                   QuicLongHeader *out)
{
    (void)work;

    if (len < 7 || !(buf[0] & 0x80)) // first byte + version(4) + dcid_len(1) + scid_len(1)
    {
        return EMBED_FALSE;
    }
    out->first = buf[0];
    out->version = rd_be32(buf + 1);
    // RFC 9000 sec 17.2: every long-header packet carries the Fixed Bit except a Version
    // Negotiation packet, which is the only one with version 0. Without it the packet is not valid
    // in this version and is discarded.
    if (out->version != 0 && !(buf[0] & 0x40))
    {
        return EMBED_FALSE;
    }
    out->type = (embed_u8)((buf[0] & 0x30) >> 4);
    embed_word pos = 5;
    embed_u8 dcl = buf[pos++];
    if (dcl > QUIC_MAX_CID_LEN || pos + dcl + 1 > len) // +1 for the SCID length byte
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->dcid, .src = buf + pos, .bytes = dcl);
    out->dcid_len = dcl;
    pos += dcl;
    embed_u8 scl = buf[pos++];
    if (scl > QUIC_MAX_CID_LEN || pos + scl > len)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->scid, .src = buf + pos, .bytes = scl);
    out->scid_len = scl;
    pos += scl;
    out->hdr_len = pos;
    return EMBED_TRUE;
}

embed_word protocore_quic_packet_build_long_header(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u8 type,
                                                   embed_u32 version, const embed_u8 *dcid, embed_u8 dcid_len,
                                                   const embed_u8 *scid, embed_u8 scid_len, embed_u8 pn_len)
{
    (void)work;

    if (dcid_len > QUIC_MAX_CID_LEN || scid_len > QUIC_MAX_CID_LEN || pn_len < 1 || pn_len > 4)
    {
        return 0;
    }
    // The first octet, the version, and one length for each Connection ID take 7 octets.
    embed_word need = 7u + (embed_word)dcid_len + (embed_word)scid_len;
    if (need > cap)
    {
        return 0;
    }
    // 1 Fixed(1) type(2) reserved(00) pn_len-1(2). Reserved bits are 0 before header protection.
    out[0] = (embed_u8)(0x80 | 0x40 | ((type & 0x03) << 4) | ((pn_len - 1) & 0x03));
    wr_be32(out + 1, version);
    embed_word pos = 5;
    out[pos++] = dcid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = dcid, .bytes = dcid_len);
    pos += dcid_len;
    out[pos++] = scid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = scid, .bytes = scid_len);
    pos += scid_len;
    return pos;
}

embed_bool protocore_quic_packet_parse_short_header(const embed_u8 *work, const embed_u8 *buf, embed_word len,
                                                    embed_u8 dcid_len, QuicShortHeader *out)
{
    (void)work;

    // RFC 9000 sec 17.3.1 states the same Fixed Bit requirement, and a short header is never a
    // Version Negotiation packet. Thus it holds here without exception.
    if (dcid_len > QUIC_MAX_CID_LEN || len < (embed_word)1 + dcid_len || (buf[0] & 0x80) || !(buf[0] & 0x40))
    {
        return EMBED_FALSE;
    }
    out->first = buf[0];
    out->spin = (embed_u8)((buf[0] & 0x20) ? 1 : 0);
    out->key_phase = (embed_u8)((buf[0] & 0x04) ? 1 : 0);
    out->pn_len = (embed_u8)((buf[0] & 0x03) + 1);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->dcid, .src = buf + 1, .bytes = dcid_len);
    out->dcid_len = dcid_len;
    out->hdr_len = (embed_word)1 + dcid_len;
    return EMBED_TRUE;
}

embed_word protocore_quic_packet_build_version_negotiation(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                           const embed_u8 *dcid, embed_u8 dcid_len,
                                                           const embed_u8 *scid, embed_u8 scid_len,
                                                           const embed_u32 *versions, embed_word nversions)
{
    (void)work;

    // Sec 17.2.1: the IDs are the ones of the client, and another version can have IDs of up to 255 octets.
    embed_word need = 7u + (embed_word)dcid_len + (embed_word)scid_len + nversions * 4u;
    if (need > cap)
    {
        return 0;
    }
    out[0] = 0x80 | 0x40; // header form + the recommended set Fixed-Bit position (sec 17.2.1)
    wr_be32(out + 1, 0);  // Version = 0 marks a Version Negotiation packet
    embed_word pos = 5;
    out[pos++] = dcid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = dcid, .bytes = dcid_len);
    pos += dcid_len;
    out[pos++] = scid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = scid, .bytes = scid_len);
    pos += scid_len;
    for (embed_word i = 0; i < nversions; i++)
    {
        wr_be32(out + pos, versions[i]);
        pos += 4;
    }
    return pos;
}

embed_u8 protocore_quic_packet_pn_length(const embed_u8 *work, embed_u64 full_pn, embed_i64 largest_acked)
{
    (void)work;

    // num_unacked = full_pn + 1 when nothing acked, else full_pn - largest_acked (RFC 9000 A.2).
    embed_u64 num_unacked = (largest_acked < 0) ? (full_pn + 1) : (full_pn - (embed_u64)largest_acked);
    // Smallest k in 1..4 with 2^(8k) >= 2 * num_unacked (i.e. min_bits = log2(n)+1 rounded up to bytes).
    for (embed_u8 k = 1; k < 4; k++)
    {
        if (((embed_u64)1 << (8 * k)) >= (num_unacked << 1))
        {
            return k;
        }
    }
    return 4;
}

embed_word protocore_quic_packet_pn_encode(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 full_pn,
                                           embed_i64 largest_acked)
{
    embed_u8 quic_packet_u8 = QuicPacket.pn_length(work, full_pn, largest_acked);
    embed_u8 n = quic_packet_u8;
    if (n > cap)
    {
        return 0;
    }
    for (embed_u8 i = 0; i < n; i++)
    {
        out[i] = (embed_u8)(full_pn >> (8 * (n - 1 - i))); // truncate to the n least-significant bytes, big-endian
    }
    return n;
}

embed_u64 protocore_quic_packet_pn_decode(const embed_u8 *work, embed_u64 largest_pn, embed_u64 truncated_pn,
                                          embed_u8 pn_nbits)
{
    (void)work;

    embed_u64 expected = largest_pn + 1;
    embed_u64 pn_win = (embed_u64)1 << pn_nbits;
    embed_u64 pn_hwin = pn_win / 2;
    embed_u64 pn_mask = pn_win - 1;
    embed_u64 candidate = (expected & ~pn_mask) | (truncated_pn & pn_mask);
    // candidate <= expected - pn_hwin, guarded against underflow and the 2^62 ceiling.
    if (candidate + pn_hwin <= expected && candidate < (((embed_u64)1 << 62) - pn_win))
    {
        return candidate + pn_win;
    }
    if (candidate > expected + pn_hwin && candidate >= pn_win)
    {
        return candidate - pn_win;
    }
    return candidate;
}

#endif // PROTOCORE_ENABLE_HTTP3
