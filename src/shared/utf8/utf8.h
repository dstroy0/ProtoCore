// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file utf8.h
 * @brief UTF-8 (RFC 3629): the check of a run, and its form in UTF-16LE (RFC 2781).
 *
 * WebSocket refuses a text message that is not UTF-8 (RFC 6455 sec 8.1), and MQTT refuses such a string (MQTT sec
 * 1.5.3). SMB and NTLM have their names and paths in UTF-16LE. Each of them uses this decoder.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_UTF8_H
#define PROTOCORE_UTF8_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/** @brief The octet run a check walks. */
typedef struct
{
    const embed_u8 *s; ///< the octets
    embed_word n;      ///< how many
} Utf8Args;

/** @brief A text, and the place of its UTF-16LE form. */
typedef struct
{
    const char *text; ///< the text in UTF-8, up to its NUL. EMBED_NULL is a text of no octets.
    embed_u8 *out;    ///< the place of the result. With EMBED_NULL, the call counts the octets and writes none.
    embed_word cap;   ///< the octets at @p out
    embed_bool upper; ///< give each letter in upper case
} Utf16Args;

/**
 * @brief The operands and the outcome of the two calls.
 *
 * @var Utf8Vars::args
 *                          the octet run that Utf8.valid reads
 * @var Utf8Vars::utf16_args
 *                          the text that Utf8.to_utf16le converts
 * @var Utf8Vars::n
 *                          the octets of the UTF-16LE form, with no terminator. Zero when ok is false.
 * @var Utf8Vars::ok
 *                          the octets are UTF-8. For Utf8.to_utf16le, the result also fits.
 *
 * RFC 3629 sec 3 and sec 10: each call refuses an overlong form, a surrogate (U+D800 to U+DFFF) and a value above
 * U+10FFFF. It also refuses a bad continuation octet, and a sequence that the end of the run cuts.
 *
 * The upper case is the simple mapping of Unicode for the letters of Basic Latin, Latin-1, Latin Extended-A, Greek and
 * Cyrillic up to U+045F. Each other letter stays as it is.
 */
typedef struct
{
    Utf8Args args;
    Utf16Args utf16_args;
    embed_word n;
    embed_bool ok;
} Utf8Vars;

/** @brief The operands and the outcome. */
extern Utf8Vars Utf8V;

/** @brief The entries. */
typedef struct
{
    void (*const valid)(const embed_u8 *work);
    void (*const to_utf16le)(const embed_u8 *work);
} Utf8Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Utf8V, or a region of the borrow at a fixed offset.
void protocore_utf8_valid(const embed_u8 *work);
void protocore_utf8_to_utf16le(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Utf8.valid(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Utf8Ns Utf8 __attribute__((unused)) = {
    .valid = protocore_utf8_valid,
    .to_utf16le = protocore_utf8_to_utf16le,
};

EMBED_END_DECLS

#endif // PROTOCORE_UTF8_H
