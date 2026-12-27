// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file stomp.h
 * @brief The STOMP 1.2 frame codec: the sec 9 grammar, built and parsed over caller buffers.
 *
 * A community publishes STOMP 1.2 at https://stomp.github.io/stomp-specification-1.2.html. Each section number here is
 * of that specification.
 *
 * Sec 9 Augmented BNF gives the frame:
 *
 *     frame       = command EOL *( header EOL ) EOL *OCTET EMBED_NULL *( EOL )
 *     header      = header-name ":" header-value
 *     header-name = 1*<any OCTET except CR or LF or ":">
 *     EOL         = [CR] LF
 *
 * Sec 4 gives the octets. A command and its EOL come first, and an EOL is a line feed with an optional carriage return
 * before it. Header entries of the form `<key>:<value>` follow. A blank line ends them, and the body starts there. Sec
 * 6 names the client commands, sec 7 the server commands.
 *
 * Sec 4.3.1: a content-length header gives the number of octets of the body, and the body can have EMBED_NULL octets
 * then. A EMBED_NULL octet also ends such a frame. With no such header the body runs to the first EMBED_NULL.
 *
 * Sec 4.1 Value Encoding escapes four octets inside a header-name or header-value: `\r` is CR,
 * `\n` is LF, `\c` is colon, `\\` is backslash. An undefined escape sequence "MUST be treated as a
 * fatal protocol error". Thus an unescape reports zero octets on one.
 *
 * Sec 4.4 Repeated Header Entries: "only the first header entry SHOULD be used as the value of
 * header entry" - the entry a lookup reports.
 *
 * Sec 5.4: a sender with no frame to send "MUST send an end-of-line (EOL)", and sec 9
 * trails a frame with `*( EOL )`. A parse steps over those octets ahead of a command and counts
 * them in @c consumed.
 *
 * The parser copies nothing. The command, each header entry and the body are parts of the buffer of the caller, and a
 * header-value keeps its escapes. The builder writes the escapes of each header entry. Sec 4.1 has no escapes in the
 * frames CONNECT and CONNECTED. There, the builder refuses an entry with a CR or an LF, and a header-name with a colon.
 *
 * The module exports one symbol, @ref Stomp. Everything in stomp.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_STOMP_H
#define PROTOCORE_STOMP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_STOMP

EMBED_BEGIN_DECLS

/** @brief One header entry (sec 9 `header = header-name ":" header-value`), sliced from the source. */
typedef struct
{
    const char *name;     ///< the header-name octets, not NUL-terminated
    embed_word name_len;  ///< how many
    const char *value;    ///< the header-value octets, still escaped (sec 4.1)
    embed_word value_len; ///< how many
} StompHeader;

/** @brief One parsed frame (sec 9). Each pointer leads into the source buffer. */
typedef struct
{
    const char *command;                              ///< the command octets (sec 6, sec 7)
    embed_word command_len;                           ///< how many
    StompHeader headers[PROTOCORE_STOMP_MAX_HEADERS]; ///< the header entries, in wire order
    embed_word header_count;                          ///< how many, capped at PROTOCORE_STOMP_MAX_HEADERS
    const char *body;                                 ///< the body octets (sec 4.2)
    embed_word body_len;                              ///< how many
} StompFrame;

/** @brief The caller buffer a codec runs over. */
typedef struct
{
    char *out;      ///< where a build or an unescape writes its octets
    embed_word cap; ///< how many it holds
    const char *in; ///< the octets a parse or an unescape reads
    embed_word len; ///< how many
} StompBufArgs;

/** @brief The frame a build emits: its command, its header entries, and its body (sec 9). */
typedef struct
{
    const char *command;              ///< the command it writes (sec 6 client-command, sec 7 server-command)
    const char *const *header_names;  ///< NUL-terminated header-name strings, @c header_count of them
    const char *const *header_values; ///< NUL-terminated header-value strings, parallel to @c header_names
    embed_word header_count;          ///< how many header entries
    const char *body;                 ///< the body octets (sec 4.2); EMBED_NULL for an empty body
    embed_word body_len;              ///< how many
} StompBuildArgs;

/** @brief The header entry a lookup names (sec 4.4 takes the first entry with that name). */
typedef struct
{
    const char *name; ///< the header-name to match, NUL-terminated
} StompLookupArgs;

/**
 * @brief The STOMP 1.2 frame codec (stomp.github.io).
 *
 * A caller points @c frame at its own ::StompFrame and sets the members of the call. It makes the call through ::Stomp,
 * and it reads the outcome here.
 *
 * No storage member: both buffers and the frame are the caller's, and the codec holds nothing
 * between calls.
 *
 * @var StompVars::frame
 *                             the frame a parse fills and a lookup searches
 * @var StompVars::buf
 *                             the caller buffer a build writes and a parse reads
 * @var StompVars::build_args
 *                             the command, header entries and body a build emits
 * @var StompVars::lookup
 *                             the header-name a lookup matches
 * @var StompVars::ok
 *                             a call's true/false outcome
 * @var StompVars::n
 *                             octets that a build wrote, with the EMBED_NULL, or that an unescape decoded; 0 on failure
 * @var StompVars::consumed
 *                             octets the parsed frame occupied, its leading EOLs included
 * @var StompVars::value
 *                             the raw, still escaped header-value a lookup found
 * @var StompVars::value_len
 *                             how many
 * @var StompNs::build
 *                           write `command EOL *( header EOL ) EOL body EMBED_NULL` into @c buf.out, with the escapes
 *                           of each header entry (sec 4.1, sec 9)
 * @var StompNs::parse
 *                           take one frame from the head of @c buf.in into @c *frame, the body sized by
 *                           content-length when present (sec 4.3.1)
 * @var StompNs::header
 *                           find @c lookup.name among @c *frame header entries, first match wins (sec 4.4)
 * @var StompNs::unescape
 *                           decode the sec 4.1 escapes in @c buf.in into @c buf.out
 */
typedef struct
{
    StompFrame *frame;         ///< the frame a parse fills and a lookup searches
    StompBufArgs buf;          ///< the caller buffer a codec runs over
    StompBuildArgs build_args; ///< what a build emits
    StompLookupArgs lookup;    ///< what a lookup matches
    embed_bool ok;
    embed_word n;
    embed_word consumed;
    const char *value;
    embed_word value_len;
} StompVars;

/** @brief The operands and the outcome. */
extern StompVars StompV;

/** @brief The entries. */
typedef struct
{
    void (*const build)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
    void (*const header)(const embed_u8 *work);
    void (*const unescape)(const embed_u8 *work);
} StompNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in StompV, or a region of the borrow at a fixed offset.
void protocore_stomp_build(const embed_u8 *work);
void protocore_stomp_parse(const embed_u8 *work);
void protocore_stomp_header(const embed_u8 *work);
void protocore_stomp_unescape(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Stomp.build(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const StompNs Stomp __attribute__((unused)) = {
    .build = protocore_stomp_build,
    .parse = protocore_stomp_parse,
    .header = protocore_stomp_header,
    .unescape = protocore_stomp_unescape,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_STOMP

#endif // PROTOCORE_STOMP_H
