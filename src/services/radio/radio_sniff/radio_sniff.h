// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_RADIO_SNIFF_H
#define PROTOCORE_RADIO_SNIFF_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file radio_sniff.h
 * @brief Receive-only radio channel sniffer -> pcap capture records (PROTOCORE_ENABLE_RADIO_SNIFF).
 *
 * The RF gateway drivers (CC1101, LoRa, the Thread 802.15.4 RCP) can run receive-only - sniff a channel
 * without joining - and the frames they pull off the air belong in the same capture pipeline as the CAN
 * and Wi-Fi captures (shared/protocore_pcap). For 802.15.4 that means wrapping each frame in the
 * Wireshark IEEE 802.15.4 **TAP** pseudo-header so the per-frame RSSI and channel travel with it, then a
 * standard pcap record, giving a `.pcap` a wired Wireshark opens with the radio metadata intact.
 *
 * This is that pure framing: ::protocore_radiosniff_global writes the pcap global header (DLT TAP), and
 * ::protocore_radiosniff_tap_record writes one record (TAP header + RSSI/channel TLVs + the MAC frame). The
 * radio drivers own the receive; this owns the on-wire capture bytes. No heap, no stdlib, host-testable.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */

// PROTOCORE_RADIO_SNIFF_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief The TAP pseudo-header length this codec emits: 4 header + RSSI TLV(8) + channel TLV(8). */
#define RADIO_SNIFF_TAP_LEN 20

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*global_header)(const embed_u8 *, embed_u8 *, embed_word);
    embed_u32 (*i2f32)(const embed_u8 *, embed_i32);
    embed_word (*tap_record)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *, embed_word, embed_i32,
                             embed_u16, embed_u32, embed_u32);
} RadioSniffNs;
PROTOCORE_NS_LAYOUT(RadioSniffNs, global_header, i2f32, tap_record);

/**
 * @brief Write the pcap global header for a TAP-framed 802.15.4 sniff. 24, .
 * @param work PROTOCORE_RADIO_SNIFF_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @return The embed_word.
 */
embed_word protocore_radio_sniff_global_header(const embed_u8 *work, embed_u8 *out, embed_word cap);
/**
 * @brief Encode a signed integer dBm value as an IEEE-754 float32 .
 * @param work PROTOCORE_RADIO_SNIFF_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param dbm Dbm
 * @return The embed_u32.
 */
embed_u32 protocore_radio_sniff_i2f32(const embed_u8 *work, embed_i32 dbm);
/**
 * @brief Write one capture record: a pcap record header, the 802.15.4 TAP .
 * @param work PROTOCORE_RADIO_SNIFF_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param frame Frame
 * @param flen Flen
 * @param rssi_dbm Rssi dbm
 * @param channel Channel
 * @param ts_sec Ts sec
 * @param ts_usec Ts usec
 * @return The embed_word.
 */
embed_word protocore_radio_sniff_tap_record(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *frame,
                                            embed_word flen, embed_i32 rssi_dbm, embed_u16 channel, embed_u32 ts_sec,
                                            embed_u32 ts_usec);

/** @brief Module namespace. */
PROTOCORE_NS RadioSniffNs RadioSniff PROTOCORE_UNUSED = {.global_header = protocore_radio_sniff_global_header,
                                                         .i2f32 = protocore_radio_sniff_i2f32,
                                                         .tap_record = protocore_radio_sniff_tap_record};

EMBED_END_DECLS

#endif // PROTOCORE_RADIO_SNIFF_H
