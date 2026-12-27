// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nats.h
 * @brief The NATS client protocol (PROTOCORE_ENABLE_NATS): the client-to-server operations a device
 *        writes, and the server-to-client operations it reads.
 *
 * NATS is not an IETF protocol and no RFC governs it. The specification followed here is the NATS
 * project's client protocol reference, "NATS Protocol" (docs.nats.io, Reference > Protocols >
 * Client), whose Overview and one section per operation - INFO, CONNECT, PUB, HPUB, SUB, UNSUB, MSG,
 * HMSG, PING/PONG, +OK/ERR - carry the syntax written below. The wire conventions come from that
 * document's "Protocol conventions" section, kept in the nats-io/nats.docs repository at
 * docs/nats_protocol/nats-protocol.html.
 *
 * Protocol conventions: a space or a tab delimits the fields of a protocol message and repeated
 * whitespace counts as one delimiter; CR LF terminates every protocol message and ends a PUB or MSG
 * payload; subject names, reply subject (INBOX) names included, are case-sensitive, non-empty
 * alphanumeric strings with no embedded whitespace, optionally token-delimited by the dot.
 *
 * The operations, as the reference writes them:
 *
 *     CONNECT {"option_name":option_value,...}<CRLF>
 *     PUB   <subject> [reply-to] <#bytes><CRLF>[payload]<CRLF>
 *     HPUB  <subject> [reply-to] <#header bytes> <#total bytes><CRLF>[headers]<CRLF><CRLF>[payload]<CRLF>
 *     SUB   <subject> [queue group] <sid><CRLF>
 *     UNSUB <sid> [max_msgs]<CRLF>
 *     PING<CRLF>
 *     PONG<CRLF>
 *     INFO  {"option_name":option_value,...}<CRLF>
 *     MSG   <subject> <sid> [reply-to] <#bytes><CRLF>[payload]<CRLF>
 *     HMSG  <subject> <sid> [reply-to] <#header bytes> <#total bytes><CRLF>[headers]<CRLF><CRLF>[payload]<CRLF>
 *     +OK<CRLF>
 *     -ERR <error message><CRLF>
 *
 * `#header` bytes counts the header section with its last CR LF CR LF. `#total` bytes counts that section
 * and the payload. Thus an HPUB takes the whole section as one span.
 *
 * The Overview states operation names are case insensitive. The parser here matches them in the
 * upper case a server writes.
 *
 * A builder writes one operation into the caller's buffer and reports its length. The parser decodes
 * the operation at the head of the caller's inbound buffer and reports the octets it occupies.
 * Pure: no state, no allocation, no I/O.
 *
 * The module exports one symbol, @ref Nats. Everything in nats.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NATS_H
#define PROTOCORE_NATS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_NATS

EMBED_BEGIN_DECLS

/** @brief The server-to-client operation a parse decoded (NATS Protocol). */
EMBED_ENUM_BYTE(NatsOp,
                NATS_OP_MSG,     ///< MSG, or HMSG when the header section is set: subject, sid, reply-to, payload
                NATS_OP_INFO,    ///< INFO: the options JSON lands in @c arg
                NATS_OP_PING,    ///< PING
                NATS_OP_PONG,    ///< PONG
                NATS_OP_OK,      ///< +OK
                NATS_OP_ERR,     ///< -ERR: the error message lands in @c arg
                NATS_OP_UNKNOWN, ///< an operation name this decoder does not carry
);

/**
 * @brief One decoded protocol message. Every span points into the caller's inbound buffer.
 */
typedef struct
{
    NatsOp op;               ///< which operation the control line named
    const char *subject;     ///< MSG / HMSG subject
    embed_word subject_len;  ///< its length
    const char *sid;         ///< MSG / HMSG subscription id
    embed_word sid_len;      ///< its length
    const char *reply_to;    ///< MSG / HMSG reply-to subject, absent when the field was not written
    embed_word reply_to_len; ///< its length, 0 when absent
    const char *headers;     ///< HMSG header section, EMBED_NULL for a header-less MSG
    embed_word header_bytes; ///< the `#header` bytes field, with the last CR LF CR LF in it
    const embed_u8 *payload; ///< MSG payload, the header section excluded
    embed_word payload_len;  ///< its length: `#bytes` for a MSG, `#total` bytes less `#header` bytes for an HMSG
    const char *arg;         ///< the INFO options JSON or the -ERR error message
    embed_word arg_len;      ///< its length
} NatsMsg;

/** @brief Where a builder writes one protocol message. */
typedef struct
{
    char *buf;      ///< the buffer the operation is written into
    embed_word cap; ///< octets it holds, the NUL a builder adds when there is room included
} NatsOutArgs;

/** @brief What a CONNECT tells the server about the client. */
typedef struct
{
    const char *options; ///< the JSON object CONNECT carries: {"option_name":option_value,...}
} NatsClientArgs;

/** @brief What a PUB or an HPUB publishes. */
typedef struct
{
    const char *subject;     ///< the subject it publishes to
    const char *reply_to;    ///< the reply-to subject; EMBED_NULL leaves the optional field off
    const embed_u8 *payload; ///< the payload octets
    embed_word payload_len;  ///< how many, the `#bytes` a PUB writes
} NatsPublishArgs;

/** @brief The header section an HPUB carries (NATS Protocol, HPUB). */
typedef struct
{
    const char *block; ///< the section: the NATS/1.0 version line, name: value lines, CR LF CR LF
    embed_word bytes;  ///< its length, the `#header` bytes field, the terminator included
} NatsHeadersArgs;

/** @brief The subscription a SUB opens and an UNSUB ends. */
typedef struct
{
    const char *subject;     ///< SUB: the subject the subscription matches
    const char *queue_group; ///< SUB: the queue group; EMBED_NULL leaves the optional field off
    const char *sid;         ///< the alphanumeric subscription id the client generates
    embed_u32 max_msgs;      ///< UNSUB: messages to deliver before the subscription ends
    embed_bool with_max;     ///< UNSUB: write max_msgs; false ends the subscription at once
} NatsSubscriptionArgs;

/** @brief The inbound octets a parse reads. */
typedef struct
{
    const char *buf; ///< the receive buffer, one protocol message at its head
    embed_word len;  ///< octets buffered
} NatsInboundArgs;

/**
 * @brief The NATS client protocol codec.
 *
 * A caller sets the members a call takes, invokes it through ::Nats, and reads the outcome off the
 * same handle.
 *
 * No slot member: the codec keeps no rows. Thus no call names one.
 *
 * A builder reports the octets it wrote in @c n and clears @c ok when the operation did not fit
 * @c out.cap or an argument it needs is absent. It NUL-terminates when a byte is left over, and the
 * reported length excludes that NUL.
 *
 * parse reports true once the whole operation is buffered: the control line for every operation,
 * and the payload plus its trailing CR LF for a MSG or an HMSG. An operation name it does not carry
 * reports ::NATS_OP_UNKNOWN and consumes the control line, which is what the server answers with
 * `-ERR 'Unknown Protocol Operation'`.
 *
 * No storage member: every octet a call touches belongs to the caller. Thus nothing survives a call.
 *
 * @var NatsVars::out
 *                              where a builder writes the operation
 * @var NatsVars::client
 *                              the options a CONNECT declares
 * @var NatsVars::publish
 *                              the subject, reply-to and payload a PUB or an HPUB carries
 * @var NatsVars::headers
 *                              the header section an HPUB carries
 * @var NatsVars::subscription
 *                              the subscription a SUB opens or an UNSUB ends
 * @var NatsVars::in
 *                              the inbound octets a parse reads
 * @var NatsVars::ok
 *                              a call's true/false outcome
 * @var NatsVars::n
 *                              octets a builder wrote, 0 when it wrote none
 * @var NatsVars::consumed
 *                              octets the decoded operation occupies. Thus a caller can advance @c in.buf
 * @var NatsVars::msg
 *                              the decoded operation, its spans pointing into @c in.buf
 * @var NatsNs::connect
 *                            write `CONNECT <options>` from @c client into @c out
 * @var NatsNs::pub
 *                            write `PUB <subject> [reply-to] <#bytes>` and the payload from @c publish
 * @var NatsNs::hpub
 *                            the same with @c headers ahead of the payload, both lengths written
 * @var NatsNs::sub
 *                            write `SUB <subject> [queue group] <sid>` from @c subscription
 * @var NatsNs::unsub
 *                            write `UNSUB <sid> [max_msgs]` from @c subscription
 * @var NatsNs::ping
 *                            write `PING`
 * @var NatsNs::pong
 *                            write `PONG`
 * @var NatsNs::parse
 *                            decode the operation at the head of @c in into @c msg
 */
typedef struct
{
    NatsOutArgs out;                   ///< where a builder writes
    NatsClientArgs client;             ///< what a CONNECT declares
    NatsPublishArgs publish;           ///< what a PUB or an HPUB carries
    NatsHeadersArgs headers;           ///< the header section an HPUB carries
    NatsSubscriptionArgs subscription; ///< what a SUB opens or an UNSUB ends
    NatsInboundArgs in;                ///< what a parse reads
    embed_bool ok;
    embed_word n;
    embed_word consumed;
    NatsMsg msg;
} NatsVars;

/** @brief The operands and the outcome. */
extern NatsVars NatsV;

/** @brief The entries. */
typedef struct
{
    void (*const connect)(const embed_u8 *work);
    void (*const pub)(const embed_u8 *work);
    void (*const hpub)(const embed_u8 *work);
    void (*const sub)(const embed_u8 *work);
    void (*const unsub)(const embed_u8 *work);
    void (*const ping)(const embed_u8 *work);
    void (*const pong)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
} NatsNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in NatsV, or a region of the borrow at a fixed offset.
void protocore_nats_connect(const embed_u8 *work);
void protocore_nats_pub(const embed_u8 *work);
void protocore_nats_hpub(const embed_u8 *work);
void protocore_nats_sub(const embed_u8 *work);
void protocore_nats_unsub(const embed_u8 *work);
void protocore_nats_ping(const embed_u8 *work);
void protocore_nats_pong(const embed_u8 *work);
void protocore_nats_parse(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Nats.connect(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const NatsNs Nats __attribute__((unused)) = {
    .connect = protocore_nats_connect,
    .pub = protocore_nats_pub,
    .hpub = protocore_nats_hpub,
    .sub = protocore_nats_sub,
    .unsub = protocore_nats_unsub,
    .ping = protocore_nats_ping,
    .pong = protocore_nats_pong,
    .parse = protocore_nats_parse,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NATS

#endif // PROTOCORE_NATS_H
