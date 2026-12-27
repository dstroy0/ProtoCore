// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_ZIGBEE_H
#define PROTOCORE_ZIGBEE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file zigbee.h
 * @brief Zigbee EZSP / ASH framing codec (PROTOCORE_ENABLE_ZIGBEE) - Silicon Labs NCP.
 *
 * The ASH (Asynchronous Serial Host, UG101) data-link layer that carries EZSP frames to a
 * Silicon Labs EmberZNet network co-processor over UART - a Zigbee network bridged to the
 * web. Each ASH frame is a control byte + payload + a CRC-16/CCITT, byte-stuffed so the
 * reserved control bytes never appear in the body, and terminated by a Flag byte (0x7E):
 *
 * [control | payload | CRC16(hi,lo)] --byte-stuffed--> ... | 0x7E
 *
 * The reserved bytes that get stuffed (as 0x7D followed by byte XOR 0x20) are the Flag
 * 0x7E, the Escape 0x7D, XON 0x11, XOFF 0x13, Substitute 0x18, and Cancel 0x1A.
 *
 * protocore_ash_frame_encode() wraps a control byte + payload into a stuffed, CRC'd, flag-terminated
 * frame; protocore_ash_frame_decode() finds the flag, removes the stuffing, and verifies the CRC.
 * protocore_ash_crc16() is the shared CRC. The EZSP command the payload carries (version query, an
 * incoming APS message, a network-init) is the application's. Pure - you carry the bytes
 * over your UART - so it is fully host-testable.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_ZIGBEE_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief ASH markers / reset control bytes. */
#define ASH_FLAG 0x7E   ///< frame delimiter
#define ASH_ESCAPE 0x7D ///< byte-stuffing escape
#define ASH_RST 0xC0    ///< reset control byte
#define ASH_RSTACK 0xC1 ///< reset acknowledge
#define ASH_ERROR 0xC2  ///< error

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_u16 (*ash_crc16)(const embed_u8 *, const embed_u8 *, embed_u16);
    embed_u16 (*ash_frame_encode)(const embed_u8 *, embed_u8, const embed_u8 *, embed_u16, embed_u8 *, embed_u16);
    int (*ash_frame_decode)(const embed_u8 *, const embed_u8 *, embed_u16, embed_u8 *, embed_u8 *, embed_u16,
                            embed_u16 *);
} ZigbeeNs;
PROTOCORE_NS_LAYOUT(ZigbeeNs, ash_crc16, ash_frame_encode, ash_frame_decode);

/**
 * @brief CRC-16/CCITT (polynomial 0x1021, MSB-first, init 0xFFFF) over buf.
 * @param work PROTOCORE_ZIGBEE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @return The embed_u16.
 */
embed_u16 protocore_zigbee_ash_crc16(const embed_u8 *work, const embed_u8 *buf, embed_u16 len);
/**
 * @brief Encode an ASH frame: [control | payload] + CRC-16, byte-stuffed, .
 * @param work PROTOCORE_ZIGBEE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param control Control
 * @param payload Payload
 * @param len Len
 * @param out Out
 * @param cap Cap
 * @return The embed_u16.
 */
embed_u16 protocore_zigbee_ash_frame_encode(const embed_u8 *work, embed_u8 control, const embed_u8 *payload,
                                            embed_u16 len, embed_u8 *out, embed_u16 cap);
/**
 * @brief Decode one ASH frame from the front of raw: find the flag, remove .
 * @param work PROTOCORE_ZIGBEE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param raw Raw
 * @param len Len
 * @param control Control
 * @param payload Payload
 * @param pay_cap Pay cap
 * @param pay_len Pay len
 * @return The int.
 */
int protocore_zigbee_ash_frame_decode(const embed_u8 *work, const embed_u8 *raw, embed_u16 len, embed_u8 *control,
                                      embed_u8 *payload, embed_u16 pay_cap, embed_u16 *pay_len);

/** @brief Module namespace. */
PROTOCORE_NS ZigbeeNs Zigbee PROTOCORE_UNUSED = {.ash_crc16 = protocore_zigbee_ash_crc16,
                                                 .ash_frame_encode = protocore_zigbee_ash_frame_encode,
                                                 .ash_frame_decode = protocore_zigbee_ash_frame_decode};

EMBED_END_DECLS

#endif // PROTOCORE_ZIGBEE_H
