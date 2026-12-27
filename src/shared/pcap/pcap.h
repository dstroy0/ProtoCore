// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pcap.h
 * @brief libpcap file framing - the classic global + per-record headers, link-type agnostic.
 *
 * One owner for the PCAP framing shared by every capture feature (Wi-Fi promiscuous capture,
 * CAN / bus listen-only capture, ...): each writes its frames with the matching DLT link type so
 * the forwarded stream is a valid `.pcap` a wired Wireshark / tcpdump opens directly. Header-only
 * and pure (little-endian byte writes, no heap, no stdlib), host-identical.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PCAP_H
#define PROTOCORE_PCAP_H

#include "endian/endian.h" // parva_extremitas.wr - libpcap headers are little-endian

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/** @brief libpcap header sizes. */
#define PROTOCORE_PCAP_GLOBAL_HDR_LEN 24
#define PROTOCORE_PCAP_REC_HDR_LEN 16

/** @brief Common libpcap DLT link-layer types. */
#define PROTOCORE_DLT_IEEE802_11 105         ///< raw 802.11 (Wi-Fi promiscuous capture)
#define PROTOCORE_DLT_CAN_SOCKETCAN 227      ///< Linux SocketCAN classic/FD frames
#define PROTOCORE_DLT_ETHERNET 1             ///< IEEE 802.3 Ethernet
#define PROTOCORE_DLT_IEEE802_15_4_NOFCS 230 ///< raw 802.15.4 MAC frame, no FCS
#define PROTOCORE_DLT_IEEE802_15_4_TAP 283   ///< 802.15.4 with a TAP pseudo-header (RSSI / channel TLVs)
#define PROTOCORE_DLT_RAW 101                ///< the record starts at the IP header, with no link layer

/** @brief Where a header is written, and the link type the file declares. */
typedef struct
{
    embed_u8 *out;      ///< where the header lands
    embed_word cap;     ///< how much room it has
    embed_u32 linktype; ///< the DLT_* link type of the frames that follow
} PcapArgs;

/** @brief What one captured frame's record header states. */
typedef struct
{
    embed_u32 ts_sec;  ///< capture time, whole seconds
    embed_u32 ts_usec; ///< and microseconds within that second
    embed_u32 caplen;  ///< octets actually stored
    embed_u32 origlen; ///< octets the frame had on the wire
} PcapRecArgs;

/**
 * @brief The two libpcap headers a capture file is built from.
 *
 * @var PcapVars::args
 *                               where a header is written, and the link type the file declares
 * @var PcapVars::rec
 *                               what one captured frame's record header states
 * @var PcapVars::n
 *                               octets written, or 0 when the buffer is too small
 * @var PcapNs::global_header
 *                             the 24-byte file header (little-endian, microsecond timestamps)
 * @var PcapNs::record_header
 *                             the 16-byte per-frame header
 *
 * No storage member: both headers are written into the caller's buffer.
 */
typedef struct
{
    PcapArgs args;
    PcapRecArgs rec;
    embed_word n;
} PcapVars;

/** @brief The operands and the outcome. */
extern PcapVars PcapV;

/** @brief The entries. */
typedef struct
{
    void (*const global_header)(const embed_u8 *work);
    void (*const record_header)(const embed_u8 *work);
} PcapNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in PcapV, or a region of the borrow at a fixed offset.
void protocore_pcap_global_header(const embed_u8 *work);
void protocore_pcap_record_header(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Pcap.global_header(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const PcapNs Pcap __attribute__((unused)) = {
    .global_header = protocore_pcap_global_header,
    .record_header = protocore_pcap_record_header,
};

EMBED_END_DECLS

#endif // PROTOCORE_PCAP_H
