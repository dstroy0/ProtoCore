// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_ZWAVE_H
#define PROTOCORE_ZWAVE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file zwave.h
 * @brief Z-Wave Serial API frame codec (PROTOCORE_ENABLE_ZWAVE) - Silicon Labs controller.
 *
 * The host-side Serial API of a Silicon Labs 500 / 700-series Z-Wave controller reached
 * over UART: a Z-Wave mesh bridged to the web. The host and the controller exchange **data
 * frames**:
 *
 * SOF (0x01) | LEN | Type | Command | Data... | Checksum
 *
 * where LEN counts Type + Command + Data + Checksum, Type is 0x00 (REQ) or 0x01 (RES), and
 * the checksum is 0xFF XOR-folded over LEN through the last Data byte. Each data frame is
 * acknowledged by a single-byte **ACK (0x06)**, or rejected with **NAK (0x15)** / **CAN
 * (0x18)**.
 *
 * protocore_zwave_build_frame() assembles a data frame carrying a function command, protocore_zwave_parse_frame()
 * frames + verifies one, and protocore_zwave_is_ack() / protocore_zwave_is_nak() / protocore_zwave_is_can() /
 * protocore_zwave_build_ack() handle the flow-control bytes. The per-command payload (GetVersion,
 * SendData, AddNodeToNetwork, an ApplicationCommandHandler report, ...) is the application's.
 * Pure - you carry the bytes over your UART - so it is fully host-testable.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_ZWAVE_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief Z-Wave Serial API control bytes / frame markers. */
#define ZWAVE_SOF 0x01 ///< start of a data frame
#define ZWAVE_ACK 0x06 ///< frame acknowledged
#define ZWAVE_NAK 0x15 ///< frame rejected (checksum)
#define ZWAVE_CAN 0x18 ///< frame cancelled (retransmit)

/** @brief Data-frame type. */
EMBED_ENUM_BYTE(protocore_zwave_type,
                ZWAVE_REQ = 0x00, ///< request
                ZWAVE_RES = 0x01, ///< response
);

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_u16 (*build_frame)(const embed_u8 *, protocore_zwave_type, embed_u8, const embed_u8 *, embed_u8, embed_u8 *,
                             embed_u16);
    int (*parse_frame)(const embed_u8 *, const embed_u8 *, embed_u16, embed_u8 *, embed_u8 *, const embed_u8 **,
                       embed_u8 *);
    embed_bool (*is_ack)(const embed_u8 *, embed_u8);
    embed_bool (*is_nak)(const embed_u8 *, embed_u8);
    embed_bool (*is_can)(const embed_u8 *, embed_u8);
    embed_u16 (*build_ack)(const embed_u8 *, embed_u8 *, embed_u16);
} ZwaveNs;
PROTOCORE_NS_LAYOUT(ZwaveNs, build_frame, parse_frame, is_ack, is_nak, is_can, build_ack);

/**
 * @brief Assemble a data frame carrying type + cmd + data into out.
 * @param work PROTOCORE_ZWAVE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param type Type
 * @param cmd Cmd
 * @param data Data
 * @param data_len Data len
 * @param out Out
 * @param cap Cap
 * @return the total frame length, or 0 if it would not fit @p cap or @p data_len exceeds
 *         PROTOCORE_ZWAVE_MAX_DATA.
 */
embed_u16 protocore_zwave_build_frame(const embed_u8 *work, protocore_zwave_type type, embed_u8 cmd,
                                      const embed_u8 *data, embed_u8 data_len, embed_u8 *out, embed_u16 cap);
/**
 * @brief Frame one data frame from the front of raw and verify the checksum.
 * @param work PROTOCORE_ZWAVE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param raw Raw
 * @param len Len
 * @param[out] type      set to the frame type (REQ / RES).
 * @param[out] cmd       set to the function command byte.
 * @param[out] pdata     set to the first payload byte (points into @p raw).
 * @param[out] pdata_len set to the payload length.
 * @return the frame length consumed (> 0), 0 if the call needs more bytes, or -1 if @p raw[0]
 *         does not start a valid data frame. A frame is not valid with no SOF, a bad length or a
 *         bad checksum. A single control byte (ACK / NAK / CAN) is not a data frame. Test it with
 *         the helpers below before you call this.
 */
int protocore_zwave_parse_frame(const embed_u8 *work, const embed_u8 *raw, embed_u16 len, embed_u8 *type, embed_u8 *cmd,
                                const embed_u8 **pdata, embed_u8 *pdata_len);
/**
 * @brief True if b is the ACK control byte.
 * @param work PROTOCORE_ZWAVE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param b B
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_zwave_is_ack(const embed_u8 *work, embed_u8 b);
/**
 * @brief True if b is the NAK control byte.
 * @param work PROTOCORE_ZWAVE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param b B
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_zwave_is_nak(const embed_u8 *work, embed_u8 b);
/**
 * @brief True if b is the CAN control byte.
 * @param work PROTOCORE_ZWAVE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param b B
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_zwave_is_can(const embed_u8 *work, embed_u8 b);
/**
 * @brief Write the single ACK byte into out. 1, or 0 if cap < 1.
 * @param work PROTOCORE_ZWAVE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @return The embed_u16.
 */
embed_u16 protocore_zwave_build_ack(const embed_u8 *work, embed_u8 *out, embed_u16 cap);

/** @brief Module namespace. */
PROTOCORE_NS ZwaveNs Zwave PROTOCORE_UNUSED = {.build_frame = protocore_zwave_build_frame,
                                               .parse_frame = protocore_zwave_parse_frame,
                                               .is_ack = protocore_zwave_is_ack,
                                               .is_nak = protocore_zwave_is_nak,
                                               .is_can = protocore_zwave_is_can,
                                               .build_ack = protocore_zwave_build_ack};

EMBED_END_DECLS

#endif // PROTOCORE_ZWAVE_H
