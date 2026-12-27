// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cclink.h
 * @brief CC-Link (CLPA) cyclic fieldbus frame codec (PROTOCORE_ENABLE_CCLINK).
 *
 * CC-Link is Mitsubishi's (CLPA) factory fieldbus. The classic CC-Link master polls remote stations
 * over RS-485 exchanging a cyclic process image split into bit devices (RX/RY - remote input/output
 * bits) and word devices (RWr/RWw - remote registers). This codec builds/validates the cyclic frame a
 * master/station exchanges:
 *
 *     [station][command][RX/RY bit data...][RWr/RWw word data...][sum-checksum]
 *
 * A station's process image is a fixed BSS block; this frames it. The checksum is the low byte of the
 * arithmetic sum of the framed bytes. The RS-485 timing and the CC-Link IE Field (Gigabit) PHY are the
 * hardware-gated part; this is the frame + process-image accessors. Pure, zero heap, host-testable.
 */

#ifndef PROTOCORE_CCLINK_H
#define PROTOCORE_CCLINK_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_CCLINK

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

// CC-Link command bytes: wire values compared/emitted. Thus integer constants in a namespacing struct.
#define CCLINK_CMD_REFRESH 0x01 ///< cyclic refresh (master <-> station process image).
#define CCLINK_CMD_POLL 0x02    ///< poll a station.
#define CCLINK_CMD_TEST 0x0F    ///< line test.

/** @brief A parsed CC-Link frame (payload points into the input; caller knows the bit/word split). */
typedef struct
{
    embed_u8 station;
    embed_u8 command;
    const embed_u8 *payload; ///< the bit+word data region.
    embed_word payload_len;
} CcLinkFrame;

/** @brief What sum takes: bytes, len. */
typedef struct
{
    const embed_u8 *bytes;
    embed_word len;
} CclinkSumArgs;

/** @brief What build takes: station, command, bits, bit_len, words, ... */
typedef struct
{
    embed_u8 station;      ///< station number 0..63
    embed_u8 command;      ///< CCLINK_CMD_*
    const embed_u8 *bits;  ///< the RX/RY bit-device bytes (may be null if bit_len == 0)
    embed_word bit_len;    ///< number of bit-device bytes
    const embed_u8 *words; ///< the RWr/RWw word-device bytes (little-endian words; may be null if word_len == 0)
    embed_word word_len;   ///< number of word-device bytes
    embed_u8 *out;
    embed_word cap;
} CclinkBuildArgs;

/** @brief What parse takes: frame, len, out. */
typedef struct
{
    const embed_u8 *frame;
    embed_word len;
    CcLinkFrame *out;
} CclinkParseArgs;

/** @brief What get_bit takes: bits, bit_len, index. */
typedef struct
{
    const embed_u8 *bits;
    embed_word bit_len;
    embed_word index;
} CclinkGetBitArgs;

/** @brief What set_bit takes: bits, bit_len, index, value. */
typedef struct
{
    embed_u8 *bits;
    embed_word bit_len;
    embed_word index;
    embed_bool value;
} CclinkSetBitArgs;

/** @brief What get_word takes: words, word_len, index. */
typedef struct
{
    const embed_u8 *words;
    embed_word word_len;
    embed_word index;
} CclinkGetWordArgs;

/**
 * @brief CC-Link (CLPA) cyclic fieldbus frame codec (PROTOCORE_ENABLE_CCLINK).
 *
 * A caller sets the members a call takes, invokes it through ::Cclink with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Cclink.sum_args.bytes = ...;
 *   Cclink.sum_args.len = ...;
 *   Cclink.sum(work);
 *   // Result: Cclink.value
 * @endcode
 *
 * @var CclinkVars::sum_args
 *                            what sum takes: bytes, len
 * @var CclinkVars::build_args
 *                              what build takes: station, command, bits, bit_len, words,
 * @var CclinkVars::parse_args
 *                              what parse takes: frame, len, out
 * @var CclinkVars::get_bit_args
 *                                what get_bit takes: bits, bit_len, index
 * @var CclinkVars::set_bit_args
 *                                what set_bit takes: bits, bit_len, index, value
 * @var CclinkVars::get_word_args
 *                                 what get_word takes: words, word_len, index
 * @var CclinkVars::ok
 *                      a call's true/false outcome
 * @var CclinkVars::value
 *                         the value a call reports
 * @var CclinkVars::n
 *                     the frame length (2 + bit_len + word_len + 1), or 0 on overflow / ...
 * @var CclinkNs::sum
 *                     arithmetic-sum checksum: low byte of the sum of len bytes
 * @var CclinkNs::build
 *                       build a CC-Link cyclic frame: ...
 * @var CclinkNs::parse
 *                       validate the checksum and parse a CC-Link frame. true if the ...
 * @var CclinkNs::get_bit
 *                         read bit index (0-based) from a bit-device byte array
 * @var CclinkNs::set_bit
 *                         set/clear bit index in a bit-device byte array (no-op if out of ...
 * @var CclinkNs::get_word
 *                          read word index (0-based, little-endian) from a word-device byte ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    CclinkSumArgs sum_args;
    CclinkBuildArgs build_args;
    CclinkParseArgs parse_args;
    CclinkGetBitArgs get_bit_args;
    CclinkSetBitArgs set_bit_args;
    CclinkGetWordArgs get_word_args;
    embed_bool ok;
    embed_u8 value; ///< the checksum a sum reports
    embed_u16 u16;  ///< the word a get_word reports: its own member, since value is an octet
    embed_word n;
} CclinkVars;

/** @brief The operands and the outcome. */
extern CclinkVars CclinkV;

/** @brief The entries. */
typedef struct
{
    void (*const sum)(const embed_u8 *work);
    void (*const build)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
    void (*const get_bit)(const embed_u8 *work);
    void (*const set_bit)(const embed_u8 *work);
    void (*const get_word)(const embed_u8 *work);
} CclinkNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in CclinkV, or a region of the borrow at a fixed offset.
void protocore_cclink_sum(const embed_u8 *work);
void protocore_cclink_build(const embed_u8 *work);
void protocore_cclink_parse(const embed_u8 *work);
void protocore_cclink_get_bit(const embed_u8 *work);
void protocore_cclink_set_bit(const embed_u8 *work);
void protocore_cclink_get_word(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Cclink.sum(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const CclinkNs Cclink __attribute__((unused)) = {
    .sum = protocore_cclink_sum,
    .build = protocore_cclink_build,
    .parse = protocore_cclink_parse,
    .get_bit = protocore_cclink_get_bit,
    .set_bit = protocore_cclink_set_bit,
    .get_word = protocore_cclink_get_word,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CCLINK

#endif // PROTOCORE_CCLINK_H
