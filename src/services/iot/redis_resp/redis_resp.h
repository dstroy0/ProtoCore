// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file redis_resp.h
 * @brief RESP, the Redis serialization protocol: the command encoder and the reply parser
 *        (PROTOCORE_ENABLE_REDIS).
 *
 * The governing specification is not an IETF document and carries no RFC number. It is the Redis
 * project's "Redis serialization protocol specification"
 * (https://redis.io/docs/latest/develop/reference/protocol-spec), whose RESP3 half is also
 * specified in redis/redis-specifications, protocol/RESP3.md. Section names below are that
 * document's headings.
 *
 * "Sending commands to a Redis server": a client sends the server "an array consisting of only bulk
 * strings", the first bulk string being the command's name and the rest its arguments. Thus
 * `LLEN mylist` goes out as `*2\r\n$4\r\nLLEN\r\n$6\r\nmylist\r\n`. An encode builds that array.
 *
 * "RESP protocol description" gives the first byte of every type. RESP2 (Redis 2.0): Simple strings
 * `+`, Simple errors `-`, Integers `:`, Bulk strings `$` with Null bulk strings `$-1\r\n`, and
 * Arrays `*` with Null arrays `*-1\r\n`. RESP3 (Redis 6.0, negotiated by the HELLO command of
 * "Client handshake") adds Nulls `_`, Booleans `#`, Doubles `,`, Big numbers `(`, Bulk errors `!`,
 * Verbatim strings `=`, Maps `%`, Sets `~` and Pushes `>`. Any other first byte, the Attributes
 * type `|` included, fails the parse.
 *
 * The parser is a cursor. One call decodes the value at the head of the buffered octets and reports
 * how many octets that value occupied. An aggregate header (Arrays, Sets, Pushes, Maps) reports the
 * header alone and the count of children that follow, and the caller parses each child from the
 * remaining octets: a map of N entries reports 2*N children, one per key and one per value. Nothing
 * recurses and nothing is allocated.
 *
 * A decoded string points into the buffer that was parsed and is never copied. Thus a caller walking
 * an aggregate takes what it needs from @ref RespVars::reply before the next parse overwrites it.
 *
 * The module exports one symbol, @ref Resp. Everything in redis_resp.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_REDIS_RESP_H
#define PROTOCORE_REDIS_RESP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_REDIS

EMBED_BEGIN_DECLS

/** @brief The decoded type, named after the "RESP protocol description" table of first bytes. */
EMBED_ENUM_BYTE(RespType,
                RESP_SIMPLE_STRING,   ///< Simple strings (+); the text in str/str_len
                RESP_SIMPLE_ERROR,    ///< Simple errors (-); the message in str/str_len
                RESP_INTEGER,         ///< Integers (:); the signed 64-bit value in ival
                RESP_BULK_STRING,     ///< Bulk strings ($); the octets in str/str_len
                RESP_ARRAY,           ///< Arrays (*); the element count in count
                RESP_NULL,            ///< Null bulk strings ($-1), Null arrays (*-1), and RESP3 Nulls (_)
                RESP_BOOLEAN,         ///< Booleans (#); 0 or 1 in ival
                RESP_DOUBLE,          ///< Doubles (,); the text in str/str_len and its value in dval
                RESP_BIG_NUMBER,      ///< Big numbers ((); the digits in str/str_len
                RESP_BULK_ERROR,      ///< Bulk errors (!); the message in str/str_len
                RESP_VERBATIM_STRING, ///< Verbatim strings (=); str holds the 3-octet encoding, ':' and the data
                RESP_MAP,             ///< Maps (%); count = 2 * entries
                RESP_SET,             ///< Sets (~); the element count in count
                RESP_PUSH,            ///< Pushes (>); the element count in count
);

/** @brief One decoded value. Every string member points into the parsed octets; nothing is copied. */
typedef struct
{
    RespType type;      ///< which type the first byte named
    embed_i64 ival;     ///< the Integers value, 0 or 1 for Booleans, the child count for an aggregate
    double dval;        ///< the Doubles value, decoded from str, which stays authoritative
    const char *str;    ///< the octets of a string, an error, a big number, a verbatim string or a double
    embed_word str_len; ///< how many octets @ref RespReply::str holds
    embed_i64 count;    ///< children following an Arrays, Sets, Pushes or Maps header (Maps = 2 * entries)
} RespReply;

/** @brief "Sending commands to a Redis server": the array of bulk strings a client sends. */
typedef struct
{
    const char *const *argv;    ///< the bulk strings, the command's name first, then its arguments
    const embed_word *argv_len; ///< per-string octet counts, or EMBED_NULL to measure each NUL-terminated string
    embed_word argc;            ///< how many bulk strings the array carries
} RespCommandArgs;

/** @brief Where an encoded command lands. */
typedef struct
{
    char *buf;      ///< the buffer an encode writes the command into
    embed_word cap; ///< how much room it has, the terminating NUL included
} RespOutArgs;

/** @brief The buffered reply octets a parse reads. */
typedef struct
{
    const embed_u8 *buf; ///< the head of the octets still to decode
    embed_word len;      ///< how many of them are buffered
} RespWireArgs;

/**
 * @brief The RESP codec: one command out, one value in.
 *
 * A caller sets the members a call takes, invokes it through ::Resp, and reads the outcome off the
 * same handle.
 *
 * No slot member: the codec holds no rows. Thus no call names one.
 *
 * @var RespVars::command
 *                         the array of bulk strings an encode builds ("Sending commands to a Redis server")
 * @var RespVars::out
 *                         the buffer that array is written into
 * @var RespVars::wire
 *                         the buffered reply octets a parse decodes from
 * @var RespVars::ok
 *                         a call's true/false outcome
 * @var RespVars::n
 *                         the octets an encode wrote excluding the NUL, or the octets a parse consumed, 0 on failure
 * @var RespVars::reply
 *                         the value a parse decoded
 * @var RespNs::encode_command
 *                              build `*<argc>\r\n$<len>\r\n<arg>\r\n...` from @c command into @c out
 * @var RespNs::parse_reply
 *                              decode the one value at the head of @c wire into @c reply
 */
typedef struct
{
    RespCommandArgs command; ///< what a client sends
    RespOutArgs out;         ///< where the encoded command lands
    RespWireArgs wire;       ///< what a parse reads
    embed_bool ok;
    embed_word n;
    RespReply reply;
} RespVars;

/** @brief The operands and the outcome. */
extern RespVars RespV;

/** @brief The entries. */
typedef struct
{
    void (*const encode_command)(const embed_u8 *work);
    void (*const parse_reply)(const embed_u8 *work);
} RespNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in RespV, or a region of the borrow at a fixed offset.
void protocore_resp_encode_command(const embed_u8 *work);
void protocore_resp_parse_reply(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Resp.encode_command(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const RespNs Resp __attribute__((unused)) = {
    .encode_command = protocore_resp_encode_command,
    .parse_reply = protocore_resp_parse_reply,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_REDIS

#endif // PROTOCORE_REDIS_RESP_H
