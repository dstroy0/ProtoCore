// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_PROMISC_H
#define PROTOCORE_PROMISC_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file promisc.h
 * @brief Wi-Fi promiscuous (monitor) capture (PROTOCORE_ENABLE_PROMISC) - passive 802.11 sniffing.
 *
 * A read-only capture path: instead of joining a network and terminating traffic, listen to
 * every 802.11 frame on a channel and hand it to a sink. The canonical wiring feeds the sink
 * into the forwarding plane (network_drivers/network/forward). Thus captured Wi-Fi frames are bridged to another
 * interface (e.g. Ethernet) for a wired collector - "capture on Wi-Fi, forward to Ethernet".
 *
 * Two host-testable pieces plus the ESP32 radio binding:
 * - wifi_frame_parse(): decode the 802.11 MAC header (type/subtype, the to/from-DS address
 * layout -> src / dst / bssid, sequence number, header length). Pure.
 * - pcap_* : build the classic libpcap global + per-record headers (DLT_IEEE802_11) so a
 * forwarded frame is a valid PCAP stream a wired Wireshark / tcpdump can read. Pure.
 * - protocore_promisc_begin() / _set_channel() / _end(): monitor-mode bring-up whose rx
 * callback copies each frame (with RSSI + channel) to the registered sink. ESP32 only.
 *
 * Capture is strictly passive (no injection) and fail-closed: the sink is expected to drop, not
 * block, when its downstream is full. Thus the live data path is never stalled.
 *
 * @c work is PROTOCORE_PROMISC_BORROW bytes the CALLER took, at an address it knows. It is not held past the call. Thus
 * nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief 802.11 frame type (frame-control bits 2-3). */
EMBED_ENUM_BYTE(WifiFrameType, WIFI_FT_MGMT = 0, WIFI_FT_CTRL = 1, WIFI_FT_DATA = 2, WIFI_FT_EXT = 3, );

/** @brief Decoded 802.11 MAC header. src / dst / bssid point into the frame (6 bytes) or null. */
typedef struct
{
    WifiFrameType type; ///< WifiFrameType
    embed_u8 subtype;   ///< 0..15
    embed_bool to_ds;
    embed_bool from_ds;
    embed_bool protected_frame; ///< the Protected-Frame (WEP/CCMP) bit
    embed_bool is_qos;          ///< QoS data subtype (adds 2 header bytes)
    embed_u16 seq;              ///< 12-bit sequence number
    embed_u16 hdr_len;          ///< MAC header length (bytes)
    const embed_u8 *dst;        ///< destination (receiver) MAC, per the to/from-DS layout
    const embed_u8 *src;        ///< source (transmitter) MAC
    const embed_u8 *bssid;      ///< BSSID (null for a WDS 4-address frame)
} WifiFrameInfo;

/**
 * @brief Sink for one captured frame: the raw 802.11 bytes plus radio metadata.
 * @param frame   the 802.11 MAC frame (points into the driver buffer; copy if retained).
 * @param len     frame length in bytes.
 * @param rssi    received signal strength (dBm).
 * @param channel the channel it was captured on.
 */
typedef void (*protocore_promisc_sink_fn)(const embed_u8 *frame, embed_u16 len, embed_i8 rssi, embed_u8 channel);

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*wifi_frame_parse)(const embed_u8 *, const embed_u8 *, embed_u16, WifiFrameInfo *);
    embed_bool (*begin)(embed_u8 *, embed_u8, protocore_promisc_sink_fn);
    void (*set_channel)(const embed_u8 *, embed_u8);
    void (*end)(embed_u8 *);
} PromiscNs;
PROTOCORE_NS_LAYOUT(PromiscNs, wifi_frame_parse, begin, set_channel, end);

/**
 * @brief Parse an 802.11 MAC header (IEEE 802.11 §9.2 / §9.3.2, the .
 * @param work PROTOCORE_PROMISC_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param frame Frame
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_promisc_wifi_frame_parse(const embed_u8 *work, const embed_u8 *frame, embed_u16 len,
                                              WifiFrameInfo *out);
/**
 * @brief Start promiscuous capture on channel; every frame is delivered to .
 * @param work PROTOCORE_PROMISC_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param channel Channel
 * @param sink Sink
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_promisc_begin(embed_u8 *work, embed_u8 channel, protocore_promisc_sink_fn sink);
/**
 * @brief Retune the capture to a different channel (1..14).
 * @param work PROTOCORE_PROMISC_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param channel Channel
 */
void protocore_promisc_set_channel(const embed_u8 *work, embed_u8 channel);
/**
 * @brief Stop promiscuous capture.
 * @param work PROTOCORE_PROMISC_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_promisc_end(embed_u8 *work);

/**
 * @brief Sink for one captured frame: the raw 802.11 bytes plus radio metadata.
 * @param frame   the 802.11 MAC frame (points into the driver buffer; copy if retained).
 * @param len     frame length in bytes.
 * @param rssi    received signal strength (dBm).
 * @param channel the channel it was captured on.
 */
typedef void (*protocore_promisc_sink_fn)(const embed_u8 *frame, embed_u16 len, embed_i8 rssi, embed_u8 channel);
/**
 * @brief The PROTOCORE_PROMISC_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_promisc_span(void);

/** @brief Module namespace. */
PROTOCORE_NS PromiscNs Promisc PROTOCORE_UNUSED = {.wifi_frame_parse = protocore_promisc_wifi_frame_parse,
                                                   .begin = protocore_promisc_begin,
                                                   .set_channel = protocore_promisc_set_channel,
                                                   .end = protocore_promisc_end};

EMBED_END_DECLS

#endif // PROTOCORE_PROMISC_H
