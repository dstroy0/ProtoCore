// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Render the mock's UDP send log as a libpcap capture.
//
// protocore_net_host.h records what the core handed to the stack: destination, ports, TOS, payload. That
// is a datagram without its headers. Thus this file synthesizes the IPv4 or IPv6 header and the UDP
// header around each one and frames the result with shared/pcap/pcap.h at DLT_RAW, whose
// records start at the IP header. What comes out is a .pcap Wireshark opens and a test parses.
//
// Separate from protocore_net_host.h on purpose: that header is parsed from inside protocore_config.h,
// before embed_types.h supplies EMBED_INLINE. So it cannot include pcap.h. A test includes
// this one afterwards, when it can.
//
// The source address is 0.0.0.0 / :: because the mock has no interface address to claim.
//
// test/ is exempt from the src/ style rules. Thus this reads as plain host C.

#ifndef PROTOCORE_PROTOCORE_NET_PCAP_H
#define PROTOCORE_PROTOCORE_NET_PCAP_H

#include "memoria_operor/memoria_operor.h"
#include "protocore_config.h" // must be complete before pcap.h is reached
#include "shared/pcap/pcap.h" // PROTOCORE_DLT_RAW, the global and record headers

#include "protocore_net_host.h" // the log this renders

#define PROTOCORE_NET_PCAP_IP4_HDR 20
#define PROTOCORE_NET_PCAP_IP6_HDR 40
#define PROTOCORE_NET_PCAP_UDP_HDR 8
#define PROTOCORE_NET_PCAP_TTL 64
#define PROTOCORE_NET_PCAP_PROTO_UDP 17

/** @brief The largest packet a logged datagram can render to. */
#define PROTOCORE_NET_PCAP_MAX_PKT                                                                                     \
    (PROTOCORE_NET_PCAP_IP6_HDR + PROTOCORE_NET_PCAP_UDP_HDR + PROTOCORE_NET_HOST_DGRAM_LEN)

// Sum @p n bytes into a running one's-complement accumulator, big-endian pairs, odd tail padded.
static inline embed_u32 protocore_net_pcap_sum(embed_u32 acc, const embed_u8 *p, embed_word n)
{
    embed_word i = 0;
    while (i + 1 < n)
    {
        acc += ((embed_u32)p[i] << 8) | (embed_u32)p[i + 1];
        i += 2;
    }
    if (i < n)
    {
        acc += (embed_u32)p[i] << 8;
    }
    return acc;
}

// Fold the carries down and complement: the checksum as it goes on the wire.
static inline embed_u16 protocore_net_pcap_fold(embed_u32 acc)
{
    while (acc >> 16)
    {
        acc = (acc & 0xFFFFu) + (acc >> 16);
    }
    return (embed_u16)(~acc & 0xFFFFu);
}

static inline void protocore_net_pcap_put16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)v;
}

/**
 * @brief Build the IP + UDP packet for one logged datagram.
 *
 * The UDP checksum covers the pseudo-header, the UDP header and the payload; a computed zero goes
 * on the wire as 0xFFFF, which is what RFC 768 reserves it to mean.
 * @return the packet length, or 0 if @p d is null, its family is unset, or @p cap is too small.
 */
static inline embed_word protocore_net_pcap_packet(const protocore_net_host_dgram *d, embed_u8 *out, embed_word cap)
{
    if (!d || !out)
    {
        return 0;
    }
    int v6 = (d->type == PROTOCORE_NET_TYPE_V6);
    if (!v6 && d->type != PROTOCORE_NET_TYPE_V4)
    {
        return 0;
    }
    embed_word ip_len = v6 ? PROTOCORE_NET_PCAP_IP6_HDR : PROTOCORE_NET_PCAP_IP4_HDR;
    embed_word udp_len = PROTOCORE_NET_PCAP_UDP_HDR + d->len;
    embed_word total = ip_len + udp_len;
    if (cap < total)
    {
        return 0;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0), .bytes = (total));

    const embed_u8 *src = out + (v6 ? 8 : 12); // the zeroed source, for the pseudo-header
    if (v6)
    {
        out[0] = 0x60u | (embed_u8)(d->tos >> 4);
        out[1] = (embed_u8)((d->tos & 0x0Fu) << 4);
        protocore_net_pcap_put16(out + 4, (embed_u16)udp_len);
        out[6] = PROTOCORE_NET_PCAP_PROTO_UDP;
        out[7] = PROTOCORE_NET_PCAP_TTL;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + 24), .src = (d->addr), .bytes = (16));
    }
    else
    {
        out[0] = 0x45u; // version 4, 5 words of header
        out[1] = d->tos;
        protocore_net_pcap_put16(out + 2, (embed_u16)total);
        out[8] = PROTOCORE_NET_PCAP_TTL;
        out[9] = PROTOCORE_NET_PCAP_PROTO_UDP;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + 16), .src = (d->addr), .bytes = (4));
        protocore_net_pcap_put16(out + 10,
                                 protocore_net_pcap_fold(protocore_net_pcap_sum(0, out, PROTOCORE_NET_PCAP_IP4_HDR)));
    }

    embed_u8 *udp = out + ip_len;
    protocore_net_pcap_put16(udp + 0, d->src_port);
    protocore_net_pcap_put16(udp + 2, d->dst_port);
    protocore_net_pcap_put16(udp + 4, (embed_u16)udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (udp + PROTOCORE_NET_PCAP_UDP_HDR), .src = (d->data), .bytes = (d->len));

    embed_word addr_len = v6 ? 16u : 4u;
    embed_u32 acc = protocore_net_pcap_sum(0, src, addr_len);
    acc = protocore_net_pcap_sum(acc, v6 ? out + 24 : out + 16, addr_len);
    acc += (embed_u32)udp_len + (embed_u32)PROTOCORE_NET_PCAP_PROTO_UDP;
    acc = protocore_net_pcap_sum(acc, udp, udp_len);
    embed_u16 ck = protocore_net_pcap_fold(acc);
    if (ck == 0)
    {
        ck = 0xFFFFu;
    }
    protocore_net_pcap_put16(udp + 6, ck);
    return total;
}

/**
 * @brief Render the whole log as a .pcap: the global header, then one record per datagram.
 * @return bytes written, or 0 if @p cap cannot hold the capture.
 */
static inline embed_word protocore_net_pcap_render(embed_u8 *out, embed_word cap)
{
    embed_u8 pcap_work[16]; // the borrow an entry takes; Pcap never reads it
    if (!out)
    {
        return 0;
    }
    PcapV.args.out = out;
    PcapV.args.cap = cap;
    PcapV.args.linktype = PROTOCORE_DLT_RAW;
    Pcap.global_header(pcap_work);
    if (PcapV.n == 0)
    {
        return 0;
    }
    embed_word w = PROTOCORE_PCAP_GLOBAL_HDR_LEN;
    for (embed_word i = 0; i < protocore_net_host_udp_count(); i++)
    {
        const protocore_net_host_dgram *d = protocore_net_host_udp_at(i);
        if (cap < w + PROTOCORE_PCAP_REC_HDR_LEN)
        {
            return 0;
        }
        embed_word n =
            protocore_net_pcap_packet(d, out + w + PROTOCORE_PCAP_REC_HDR_LEN, cap - w - PROTOCORE_PCAP_REC_HDR_LEN);
        if (n == 0)
        {
            return 0;
        }
        PcapV.args.out = out + w;
        PcapV.args.cap = cap - w;
        PcapV.rec.ts_sec = d->ms / 1000u;
        PcapV.rec.ts_usec = (d->ms % 1000u) * 1000u;
        PcapV.rec.caplen = (embed_u32)n;
        PcapV.rec.origlen = (embed_u32)n;
        Pcap.record_header(pcap_work);
        w += PROTOCORE_PCAP_REC_HDR_LEN + n;
    }
    return w;
}

#endif // PROTOCORE_PROTOCORE_NET_PCAP_H
