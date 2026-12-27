// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file df1.h
 * @brief Allen-Bradley DF1 full-duplex frame codec (PROTOCORE_ENABLE_DF1) - zero-heap framing +
 *        DLE byte-stuffing + BCC/CRC for the Rockwell serial PLC link layer.
 *
 * A DF1 full-duplex message frame (AB pub. 1770-6.5.16):
 * @code
 *   DLE STX  <application data, DLE bytes doubled>  DLE ETX  BCC | CRC
 * @endcode
 *  - A data byte equal to DLE (0x10) is transmitted twice (DLE DLE); the doubled DLE is
 *    counted only once in the BCC/CRC.
 *  - BCC: the 2's complement of the modulo-256 sum of the application data bytes (the ETX
 *    is NOT included). One octet.
 *  - CRC: CRC-16 (poly X16+X15+X2+X0 = 0x8005, init 0x0000, reflected) over the application
 *    data bytes AND the ETX byte. Two octets, transmitted low byte first.
 *
 * This is the data-link framing layer; the DST/SRC/CMD/STS/TNS application header lives
 * inside the application data. Field definitions verified against the 1770-6.5.16 manual.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DF1_H
#define PROTOCORE_DF1_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_DF1

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

#define DF1_DLE 0x10
#define DF1_STX 0x02
#define DF1_ETX 0x03

/** @brief Which error check the frame carries. */
EMBED_ENUM_BYTE(Df1Check,
                DF1_CHECK_BCC, ///< 1-octet block check character
                DF1_CHECK_CRC  ///< 2-octet CRC-16
);

/** @brief What bcc takes: data, len. */
typedef struct
{
    const embed_u8 *data;
    embed_word len;
} Df1BccArgs;

/** @brief What crc takes: data, len. */
typedef struct
{
    const embed_u8 *data;
    embed_word len;
} Df1CrcArgs;

/** @brief What build_frame takes: buf, cap, data, data_len, check. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const embed_u8 *data;
    embed_word data_len;
    Df1Check check; ///< DF1_CHECK_BCC (1 octet) or DF1_CHECK_CRC (2 octets, low byte first; CRC over the data + ETX)
} Df1BuildFrameArgs;

/** @brief What parse_frame takes: buf, len, check, out, out_cap, ... */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    Df1Check check;
    embed_u8 *out;       ///< receives the de-stuffed application data
    embed_word out_cap;  ///< capacity of out
    embed_word *out_len; ///< receives the application-data length
} Df1ParseFrameArgs;

/**
 * @brief Allen-Bradley DF1 full-duplex frame codec (PROTOCORE_ENABLE_DF1) - zero-heap framing + DLE byte-stuffing +
 * BCC/CRC for the Rockwell serial PLC link layer.
 *
 * A caller sets the members a call takes, invokes it through ::Df1 with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Df1.bcc_args.data = ...;
 *   Df1.bcc_args.len = ...;
 *   Df1.bcc(work);
 *   // Result: Df1.value
 * @endcode
 *
 * @var Df1Vars::bcc_args
 *                         what bcc takes: data, len
 * @var Df1Vars::crc_args
 *                         what crc takes: data, len
 * @var Df1Vars::build_frame_args
 *                                 what build_frame takes: buf, cap, data, data_len, check
 * @var Df1Vars::parse_frame_args
 *                                 what parse_frame takes: buf, len, check, out, out_cap,
 * @var Df1Vars::ok
 *                   true on a complete, check-valid frame; false on bad framing, ...
 * @var Df1Vars::value
 *                      the value a call reports
 * @var Df1Vars::u16
 *                    what a call reports
 * @var Df1Vars::n
 *                  total octets written, or 0 on overflow / bad input
 * @var Df1Ns::bcc
 *                  BCC: 2's complement of the modulo-256 sum of [data, data+len)
 * @var Df1Ns::crc
 *                  CRC-16/ARC (poly 0x8005 / 0xA001 reflected, init 0) over [data, ...
 * @var Df1Ns::build_frame
 *                          build a full-duplex frame around data: DLE STX + stuffed data + DLE ...
 * @var Df1Ns::parse_frame
 *                          parse + validate a full-duplex frame, un-stuffing the application ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    Df1BccArgs bcc_args;
    Df1CrcArgs crc_args;
    Df1BuildFrameArgs build_frame_args;
    Df1ParseFrameArgs parse_frame_args;
    embed_bool ok;
    embed_u8 value;
    embed_u16 u16;
    embed_word n;
} Df1Vars;

/** @brief The operands and the outcome. */
extern Df1Vars Df1V;

/** @brief The entries. */
typedef struct
{
    void (*const bcc)(const embed_u8 *work);
    void (*const crc)(const embed_u8 *work);
    void (*const build_frame)(const embed_u8 *work);
    void (*const parse_frame)(const embed_u8 *work);
} Df1Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Df1V, or a region of the borrow at a fixed offset.
void protocore_df1_bcc(const embed_u8 *work);
void protocore_df1_crc(const embed_u8 *work);
void protocore_df1_build_frame(const embed_u8 *work);
void protocore_df1_parse_frame(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Df1.bcc(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Df1Ns Df1 __attribute__((unused)) = {
    .bcc = protocore_df1_bcc,
    .crc = protocore_df1_crc,
    .build_frame = protocore_df1_build_frame,
    .parse_frame = protocore_df1_parse_frame,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DF1

#endif // PROTOCORE_DF1_H
