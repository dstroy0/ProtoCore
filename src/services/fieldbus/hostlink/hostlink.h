// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hostlink.h
 * @brief Omron Host Link (C-mode) frame codec (PROTOCORE_ENABLE_HOSTLINK) - zero-heap ASCII
 *        command/response framing for the Omron serial host-link protocol, the RS-232/485
 *        sibling of FINS.
 *
 * A Host Link frame is ASCII:
 * @code
 *   @ UU XX <text> FF * CR
 * @endcode
 *  - `@` start, `UU` the 2-digit unit/node number, `XX` the 2-char header code (e.g. `RD`),
 *    `<text>` the data, `FF` the 2-hex-char FCS, then the `*` + CR (0x0D) terminator.
 *  - FCS = the 8-bit XOR of every character from `@` through the last text character,
 *    rendered as two uppercase hex digits.
 *  - A response's text begins with a 2-char end code (00 = normal).
 *
 * This is the frame codec (build + FCS-validated parse); the serial transport is the app's.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HOSTLINK_H
#define PROTOCORE_HOSTLINK_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_HOSTLINK

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief A parsed frame; @ref text points INTO the source buffer (after the header, before the FCS). */
typedef struct
{
    embed_u8 node;
    char header_code[3]; ///< 2 chars + NUL
    const char *text;
    embed_word text_len;
} HostlinkFrame;

/** @brief What fcs takes: data, len. */
typedef struct
{
    const char *data;
    embed_word len;
} HostlinkFcsArgs;

/** @brief What build takes: buf, cap, node, header_code, text, ... */
typedef struct
{
    char *buf;
    embed_word cap;
    embed_u8 node;           ///< unit/node number (0-99, rendered as 2 BCD-style digits)
    const char *header_code; ///< the 2-character header code (e.g. "RD"); must be 2 chars
    const char *text;
    embed_word text_len;
} HostlinkBuildArgs;

/** @brief What parse takes: buf, len, out. */
typedef struct
{
    const char *buf;
    embed_word len;
    HostlinkFrame *out;
} HostlinkParseArgs;

/** @brief What end_code takes: f, code. */
typedef struct
{
    const HostlinkFrame *f;
    embed_u8 *code;
} HostlinkEndCodeArgs;

/** @brief What build_read takes: buf, cap, node, address, count. */
typedef struct
{
    char *buf;
    embed_word cap;
    embed_u8 node;
    embed_u16 address;
    embed_u16 count;
} HostlinkBuildReadArgs;

/** @brief What read_word takes: f, index, out. */
typedef struct
{
    const HostlinkFrame *f;
    embed_word index;
    embed_u16 *out;
} HostlinkReadWordArgs;

/** @brief What build_write takes: buf, cap, node, address, words, ... */
typedef struct
{
    char *buf;
    embed_word cap;
    embed_u8 node;
    embed_u16 address;
    const embed_u16 *words;
    embed_word word_count;
} HostlinkBuildWriteArgs;

/**
 * @brief Omron Host Link (C-mode) frame codec (PROTOCORE_ENABLE_HOSTLINK) - zero-heap ASCII command/response framing
 * for the Omron serial host-link protocol, the RS-232/485 sibling of FINS.
 *
 * A caller sets the members a call takes, invokes it through ::Hostlink with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Hostlink.fcs_args.data = ...;
 *   Hostlink.fcs_args.len = ...;
 *   Hostlink.fcs(work);
 *   // Result: Hostlink.value
 * @endcode
 *
 * @var HostlinkVars::fcs_args
 *                              what fcs takes: data, len
 * @var HostlinkVars::build_args
 *                                what build takes: buf, cap, node, header_code, text,
 * @var HostlinkVars::parse_args
 *                                what parse takes: buf, len, out
 * @var HostlinkVars::end_code_args
 *                                   what end_code takes: f, code
 * @var HostlinkVars::build_read_args
 *                                     what build_read takes: buf, cap, node, address, count
 * @var HostlinkVars::read_word_args
 *                                    what read_word takes: f, index, out
 * @var HostlinkVars::build_write_args
 *                                      what build_write takes: buf, cap, node, address, words,
 * @var HostlinkVars::ok
 *                        true on a complete, FCS-valid `@...*CR` frame; false otherwise
 * @var HostlinkVars::value
 *                           the value a call reports
 * @var HostlinkVars::n
 *                       total characters written (NOT counting the NUL), or 0 on overflow / ...
 * @var HostlinkNs::fcs
 *                       FCS: 8-bit XOR of [data, data+len)
 * @var HostlinkNs::build
 *                         build a frame: `@UU` + header_code(2) + text + FCS(2 hex) + `*` + CR
 * @var HostlinkNs::parse
 *                         parse + FCS-validate a frame (command or response)
 * @var HostlinkNs::end_code
 *                            read a response's 2-char end code (the first two text characters) ...
 * @var HostlinkNs::build_read
 *                              build an RD (DM-area read) command: `@UU` + `RD` + a 4-digit ...
 * @var HostlinkNs::read_word
 *                             extract word index (0-based) from an RD response's text: a ...
 * @var HostlinkNs::build_write
 *                               build a WR (DM-area write) command: `@UU` + `WR` + a 4-digit ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    HostlinkFcsArgs fcs_args;
    HostlinkBuildArgs build_args;
    HostlinkParseArgs parse_args;
    HostlinkEndCodeArgs end_code_args;
    HostlinkBuildReadArgs build_read_args;
    HostlinkReadWordArgs read_word_args;
    HostlinkBuildWriteArgs build_write_args;
    embed_bool ok;
    embed_u8 value;
    embed_word n;
} HostlinkVars;

/** @brief The operands and the outcome. */
extern HostlinkVars HostlinkV;

/** @brief The entries. */
typedef struct
{
    void (*const fcs)(const embed_u8 *work);
    void (*const build)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
    void (*const end_code)(const embed_u8 *work);
    void (*const build_read)(const embed_u8 *work);
    void (*const read_word)(const embed_u8 *work);
    void (*const build_write)(const embed_u8 *work);
} HostlinkNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HostlinkV, or a region of the borrow at a fixed offset.
void protocore_hostlink_fcs(const embed_u8 *work);
void protocore_hostlink_build(const embed_u8 *work);
void protocore_hostlink_parse(const embed_u8 *work);
void protocore_hostlink_end_code(const embed_u8 *work);
void protocore_hostlink_build_read(const embed_u8 *work);
void protocore_hostlink_read_word(const embed_u8 *work);
void protocore_hostlink_build_write(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Hostlink.fcs(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const HostlinkNs Hostlink __attribute__((unused)) = {
    .fcs = protocore_hostlink_fcs,
    .build = protocore_hostlink_build,
    .parse = protocore_hostlink_parse,
    .end_code = protocore_hostlink_end_code,
    .build_read = protocore_hostlink_build_read,
    .read_word = protocore_hostlink_read_word,
    .build_write = protocore_hostlink_build_write,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HOSTLINK

#endif // PROTOCORE_HOSTLINK_H
