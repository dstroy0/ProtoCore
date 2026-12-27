// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hex.h
 * @brief Base-16 conversion between raw bytes and their ASCII digits.
 *
 * Four operations cover every hex site in the library: one nibble out, one digit in, a machine
 * word out, and a byte run in either direction. Each writes into a caller-owned buffer, takes no
 * heap and no `<stdlib.h>`, and is inline so an unused one costs nothing.
 *
 * The decoders report failure through a negative return and not a sentinel digit. Thus a
 * malformed byte can never be mistaken for a valid zero.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HEX_H
#define PROTOCORE_HEX_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @brief The two digit tables: the only thing this module owns.
 *
 * One definition for the whole library and not a copy per translation unit. Immutable. Thus a
 * site that only needs a digit indexes it directly instead of going through a call.
 */
typedef struct
{
    const char *lower; ///< the 16 hex digits, lowercase
    const char *upper; ///< the 16 hex digits, uppercase - for the protocols that specify capitals
} HexStorage;

/** @brief The digit tables every hex site reads. */
extern const HexStorage PROTOCORE_HEX;

/** @brief What a digit conversion names: one nibble, or one character. */
typedef struct
{
    embed_u8 nibble;  ///< the nibble a digit lookup renders
    char ch;          ///< the character a value lookup reads
    embed_u32 v;      ///< the value a u32 render writes
    embed_bool upper; ///< render A-F and not a-f
} HexArgs;

/** @brief The buffers a run conversion moves between. */
typedef struct
{
    const embed_u8 *in; ///< the bytes an encode reads
    const char *text;   ///< the characters a decode reads
    embed_u32 n;        ///< how many bytes to encode, or how many characters to decode
    char *out;          ///< where an encode or a u32 render writes
    embed_u8 *bytes;    ///< where a decode writes
    embed_u32 cap;      ///< how much room that has
} HexIoArgs;

/**
 * @brief Hex digits, and the conversions both directions.
 *
 * A caller sets the members a call takes, invokes it through ::Hex, and reads the outcome off the
 * same handle. The digit tables are internal.
 *
 * @var HexVars::args
 *                         one nibble, or one character
 * @var HexVars::io
 *                         the buffers a run conversion moves between
 * @var HexVars::ch
 *                         the digit a lookup rendered
 * @var HexVars::i8
 *                         the value a digit lookup read, or -1 when it is not a hex digit
 * @var HexVars::u8
 *                         digits a u32 render wrote (1..8)
 * @var HexVars::i32
 *                         bytes a decode wrote, or -1 on a refusal
 * @var HexNs::digit
 *                       the hex character for a nibble
 * @var HexNs::val
 *                       the value of a hex character
 * @var HexNs::u32
 *                       render a value as lowercase hex, most significant digit first
 * @var HexNs::encode
 *                       render a byte run as hex characters plus a NUL
 * @var HexNs::decode
 *                       read a hex run back into bytes
 * @var HexNs::uri_decode
 *                       read the path of a URI, with its escapes, into plain text
 * @var HexNs::uri_encode
 *                       write plain text as the path of a URI
 *
 * u32 writes no `0x` prefix, no NUL, and no leading zeros, which is the form the HTTP/1.1 chunked
 * size line takes. Zero renders as a single "0" and @c io.out needs room for 8 characters.
 *
 * encode needs @c io.out to hold 2 * @c io.n + 1; the caller owns that bound, since a byte run has
 * no self-describing end. decode refuses an odd length or a result larger than @c io.cap without
 * writing anything; a bad digit stops the run where it is found.
 *
 * uri_decode and uri_encode read @c io.n characters at @c io.text, and write at most @c io.cap at @c io.out with the
 * NUL (RFC 3986 sec 2.1). The result in @c i32 is the length, or -1 when the text does not fit. uri_decode also
 * refuses a '%' with no two hex digits after it. It refuses the escape of a NUL, because that octet ends the text.
 * uri_encode leaves the '/' between two segments as it is.
 */
typedef struct
{
    HexArgs args;
    HexIoArgs io;
    char ch;
    embed_i8 i8;
    embed_u8 u8;
    embed_i32 i32;
} HexVars;

/** @brief The operands and the outcome. */
extern HexVars HexV;

/** @brief The entries. */
typedef struct
{
    void (*const digit)(const embed_u8 *work);
    void (*const val)(const embed_u8 *work);
    void (*const u32)(const embed_u8 *work);
    void (*const encode)(const embed_u8 *work);
    void (*const decode)(const embed_u8 *work);
    void (*const uri_decode)(const embed_u8 *work);
    void (*const uri_encode)(const embed_u8 *work);
} HexNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HexV, or a region of the borrow at a fixed offset.
void protocore_hex_digit(const embed_u8 *work);
void protocore_hex_val(const embed_u8 *work);
void protocore_hex_u32(const embed_u8 *work);
void protocore_hex_encode(const embed_u8 *work);
void protocore_hex_decode(const embed_u8 *work);
void protocore_hex_uri_decode(const embed_u8 *work);
void protocore_hex_uri_encode(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Hex.digit(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const HexNs Hex __attribute__((unused)) = {
    .digit = protocore_hex_digit,
    .val = protocore_hex_val,
    .u32 = protocore_hex_u32,
    .encode = protocore_hex_encode,
    .decode = protocore_hex_decode,
    .uri_decode = protocore_hex_uri_decode,
    .uri_encode = protocore_hex_uri_encode,
};

EMBED_END_DECLS

#endif // PROTOCORE_HEX_H
