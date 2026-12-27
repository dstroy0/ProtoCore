// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file interbus.h
 * @brief INTERBUS summation-frame fieldbus codec (PROTOCORE_ENABLE_INTERBUS).
 *
 * INTERBUS (Phoenix Contact) is a ring fieldbus with a distinctive **summation frame**: instead of
 * addressing each device, one frame circulates the whole ring and every device is a shift-register slice
 * of it - the master clocks the frame around, each device reads its input slot and writes its output
 * slot as the bits pass through. A cycle frame is:
 *
 *   [loopback word : 2][device data words...][FCS : 2 (CRC-16/CCITT)]
 *
 * The loopback word (0xFFFF -> 0x0000) detects the ring is closed; each device slice is a fixed number of
 * 16-bit words (its process image). This codec assembles the summation frame from a list of per-device
 * word slices and disassembles a received frame back into those slices, plus the CRC. The physical ring
 * (the shift-register clocking) is hardware-gated; this is the summation-frame + process-image layer.
 * Pure, zero heap, no stdlib, host-testable.
 */

#ifndef PROTOCORE_INTERBUS_H
#define PROTOCORE_INTERBUS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_INTERBUS

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief the loopback word that opens a summation frame. */
#define PROTOCORE_INTERBUS_LOOPBACK 0xFFFF

/** @brief What fcs takes: bytes, len. */
typedef struct
{
    const embed_u8 *bytes;
    embed_word len;
} InterbusFcsArgs;

/** @brief What build takes: words, word_count, out, cap. */
typedef struct
{
    const embed_u16 *words; ///< the concatenated device data words (big-endian on the wire)
    embed_word word_count;  ///< number of 16-bit words across all device slices
    embed_u8 *out;          ///< output byte buffer
    embed_word cap;         ///< its capacity
} InterbusBuildArgs;

/** @brief What parse takes: frame, len, out_words, max_words, ... */
typedef struct
{
    const embed_u8 *frame; ///< the received frame
    embed_word len;        ///< its length
    embed_u16 *out_words;  ///< buffer for the decoded 16-bit words
    embed_word max_words;  ///< its capacity (in words)
    embed_word *out_count; ///< set to the number of words decoded
} InterbusParseArgs;

/**
 * @brief INTERBUS summation-frame fieldbus codec (PROTOCORE_ENABLE_INTERBUS).
 *
 * A caller sets the members a call takes, invokes it through ::Interbus with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Interbus.fcs_args.bytes = ...;
 *   Interbus.fcs_args.len = ...;
 *   Interbus.fcs(work);
 *   // Result: Interbus.value
 * @endcode
 *
 * @var InterbusVars::fcs_args
 *                              what fcs takes: bytes, len
 * @var InterbusVars::build_args
 *                                what build takes: words, word_count, out, cap
 * @var InterbusVars::parse_args
 *                                what parse takes: frame, len, out_words, max_words,
 * @var InterbusVars::ok
 *                        true if the loopback word + FCS are valid and the words fit ...
 * @var InterbusVars::value
 *                           the value a call reports
 * @var InterbusVars::n
 *                       the frame length (2 + word_count*2 + 2), or 0 on overflow. Layout: ...
 * @var InterbusNs::fcs
 *                       CRC-16/CCITT-FALSE (the INTERBUS FCS) over len bytes
 * @var InterbusNs::build
 *                         assemble a summation frame from per-device 16-bit word slices
 * @var InterbusNs::parse
 *                         disassemble a summation frame back into device data words
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    InterbusFcsArgs fcs_args;
    InterbusBuildArgs build_args;
    InterbusParseArgs parse_args;
    embed_bool ok;
    embed_u16 value;
    embed_word n;
} InterbusVars;

/** @brief The operands and the outcome. */
extern InterbusVars InterbusV;

/** @brief The entries. */
typedef struct
{
    void (*const fcs)(const embed_u8 *work);
    void (*const build)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
} InterbusNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in InterbusV, or a region of the borrow at a fixed offset.
void protocore_interbus_fcs(const embed_u8 *work);
void protocore_interbus_build(const embed_u8 *work);
void protocore_interbus_parse(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Interbus.fcs(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const InterbusNs Interbus __attribute__((unused)) = {
    .fcs = protocore_interbus_fcs,
    .build = protocore_interbus_build,
    .parse = protocore_interbus_parse,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_INTERBUS

#endif // PROTOCORE_INTERBUS_H
