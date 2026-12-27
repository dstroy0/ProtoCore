// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file directnet.h
 * @brief AutomationDirect / Koyo DirectNET serial frame codec (PROTOCORE_ENABLE_DIRECTNET).
 *
 * DirectNET is the AutomationDirect (Koyo) DirectLOGIC-PLC master-slave serial protocol for reading and
 * writing V-memory. A transaction is a control-char-delimited frame with an LRC checksum. This builds
 * the two framed messages the master sends:
 *
 *  - **Header/enquiry**: `SOH [slave-hex][type][addr-hex 4][blocks-hex 2] ETB [LRC]` - the request that
 *    announces a read/write of N data blocks at a V-memory address.
 *  - **Data frame**: `STX [data...] ETX [LRC]` - the payload block.
 *
 * The LRC is the longitudinal XOR of the framed bytes (between the start control char and the LRC,
 * inclusive of the terminating ETB/ETX). This provides the framing + LRC + the ASCII-hex field helpers;
 * the UART transport + the ACK/NAK handshake sequencing are the device step. Pure, zero heap,
 * host-testable.
 */

#ifndef PROTOCORE_DIRECTNET_H
#define PROTOCORE_DIRECTNET_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_DIRECTNET

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief DirectNET control bytes: wire values compared/emitted. Thus integer constants in a struct. */
#define DNET_ENQ 0x05
#define DNET_ACK 0x06
#define DNET_NAK 0x15
#define DNET_SOH 0x01
#define DNET_STX 0x02
#define DNET_ETX 0x03
#define DNET_ETB 0x17
#define DNET_EOT 0x04
#define DNET_READ 0x30  ///< request type: read ('0').
#define DNET_WRITE 0x38 ///< request type: write ('8').

/** @brief What lrc takes: bytes, len. */
typedef struct
{
    const embed_u8 *bytes;
    embed_word len;
} DirectnetLrcArgs;

/** @brief What header takes: slave, type, address, blocks, out, cap. */
typedef struct
{
    embed_u8 slave;    ///< station number 0..99 (emitted as two ASCII-hex digits)
    embed_u8 type;     ///< DNET_READ or DNET_WRITE
    embed_u16 address; ///< V-memory octal address, emitted as 4 ASCII-hex digits
    embed_u8 blocks;   ///< number of data blocks, emitted as 2 ASCII-hex digits
    embed_u8 *out;
    embed_word cap;
} DirectnetHeaderArgs;

/** @brief What data takes: data, data_len, out, cap. */
typedef struct
{
    const embed_u8 *data;
    embed_word data_len;
    embed_u8 *out;
    embed_word cap;
} DirectnetDataArgs;

/** @brief What data_parse takes: frame, len, data, data_len. */
typedef struct
{
    const embed_u8 *frame;
    embed_word len;
    const embed_u8 **data;
    embed_word *data_len;
} DirectnetDataParseArgs;

/**
 * @brief AutomationDirect / Koyo DirectNET serial frame codec (PROTOCORE_ENABLE_DIRECTNET).
 *
 * A caller sets the members a call takes, invokes it through ::Directnet with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Directnet.lrc_args.bytes = ...;
 *   Directnet.lrc_args.len = ...;
 *   Directnet.lrc(work);
 *   // Result: Directnet.value
 * @endcode
 *
 * @var DirectnetVars::lrc_args
 *                               what lrc takes: bytes, len
 * @var DirectnetVars::header_args
 *                                  what header takes: slave, type, address, blocks, out, cap
 * @var DirectnetVars::data_args
 *                                what data takes: data, data_len, out, cap
 * @var DirectnetVars::data_parse_args
 *                                      what data_parse takes: frame, len, data, data_len
 * @var DirectnetVars::ok
 *                         true if it is well-formed and the LRC matches; sets data / data_len ...
 * @var DirectnetVars::value
 *                            the value a call reports
 * @var DirectnetVars::n
 *                        the frame length, or 0 on overflow. The LRC covers slave..ETB
 * @var DirectnetNs::lrc
 *                        longitudinal XOR checksum (the DirectNET LRC) over len bytes
 * @var DirectnetNs::header
 *                           build a DirectNET header frame: SOH + ...
 * @var DirectnetNs::data
 *                         build a DirectNET data frame: STX + data + ETX + LRC. The LRC ...
 * @var DirectnetNs::data_parse
 *                               validate a DirectNET data frame (STX..ETX + LRC) and expose its ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    DirectnetLrcArgs lrc_args;
    DirectnetHeaderArgs header_args;
    DirectnetDataArgs data_args;
    DirectnetDataParseArgs data_parse_args;
    embed_bool ok;
    embed_u8 value;
    embed_word n;
} DirectnetVars;

/** @brief The operands and the outcome. */
extern DirectnetVars DirectnetV;

/** @brief The entries. */
typedef struct
{
    void (*const lrc)(const embed_u8 *work);
    void (*const header)(const embed_u8 *work);
    void (*const data)(const embed_u8 *work);
    void (*const data_parse)(const embed_u8 *work);
} DirectnetNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in DirectnetV, or a region of the borrow at a fixed offset.
void protocore_directnet_lrc(const embed_u8 *work);
void protocore_directnet_header(const embed_u8 *work);
void protocore_directnet_data(const embed_u8 *work);
void protocore_directnet_data_parse(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Directnet.lrc(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const DirectnetNs Directnet __attribute__((unused)) = {
    .lrc = protocore_directnet_lrc,
    .header = protocore_directnet_header,
    .data = protocore_directnet_data,
    .data_parse = protocore_directnet_data_parse,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DIRECTNET

#endif // PROTOCORE_DIRECTNET_H
