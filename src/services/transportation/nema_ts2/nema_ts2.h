// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nema_ts2.h
 * @brief NEMA TS 2 traffic-cabinet SDLC frame codec (PROTOCORE_ENABLE_NEMA_TS2).
 *
 * NEMA TS 2 links the devices inside a traffic-signal control cabinet - the controller, the Malfunction
 * Management Unit (MMU), the Bus Interface Units (BIUs) and detector racks - over a synchronous SDLC
 * bus. Each transaction is an SDLC frame:
 *
 *     [address][control][frame-type][data...][FCS-16]
 *
 * where the FCS is the HDLC/X.25 CRC-16 (CRC-16/X-25: reflected poly 0x1021, init 0xFFFF, xorout 0xFFFF)
 * over address..last-data, transmitted low byte first. This builds and validates those frames (the
 * frame-type identifies command / status / detector frames per the TS 2 frame set). The synchronous
 * serial PHY and the BIU/detector timing are the hardware-gated part. Pure, zero heap, host-testable.
 */

#ifndef PROTOCORE_NEMA_TS2_H
#define PROTOCORE_NEMA_TS2_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_NEMA_TS2

EMBED_BEGIN_DECLS

/** @brief Common TS 2 frame types (the third octet). */
// NEMA TS2 frame types: wire values compared. Thus integer constants in a namespacing struct.
typedef struct
{
#define NEMA_TS2_FT_CMD_LOADSWITCH 0      ///< controller -> BIU: load-switch (signal-head) drivers.
#define NEMA_TS2_FT_STATUS_LOADSWITCH 128 ///< BIU -> controller: load-switch status (frame type + 128).
#define NEMA_TS2_FT_CMD_MMU 3             ///< controller <-> MMU status frame.
#define NEMA_TS2_FT_DETECTOR 9            ///< detector BIU -> controller: detector call/status.
} NemaTs2;

/** @brief HDLC/X.25 CRC-16 (CRC-16/X-25) over @p len bytes. */
embed_u16 protocore_nema_ts2_crc(const embed_u8 *bytes, embed_word len);

/**
 * @brief Build a TS 2 SDLC frame: [address][control][frame_type][data...][FCS lo][FCS hi].
 * @return the frame length (3 + data_len + 2), or 0 on overflow / bad args.
 */
embed_word protocore_nema_ts2_build(embed_u8 address, embed_u8 control, embed_u8 frame_type, const embed_u8 *data,
                                    embed_word data_len, embed_u8 *out, embed_word cap);

/** @brief A parsed TS 2 frame (data points into the input). */
typedef struct
{
    embed_u8 address;
    embed_u8 control;
    embed_u8 frame_type;
    const embed_u8 *data;
    embed_word data_len;
} NemaTs2Frame;

/** @brief Validate the FCS and parse a TS 2 frame. @return true if the CRC matches and it is well-formed. */
embed_bool protocore_nema_ts2_parse(const embed_u8 *frame, embed_word len, NemaTs2Frame *out);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NEMA_TS2

#endif // PROTOCORE_NEMA_TS2_H
