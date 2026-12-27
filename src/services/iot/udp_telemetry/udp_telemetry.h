// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_telemetry.h
 * @brief One point in line protocol, cast to a collector as one UDP datagram
 *        (PROTOCORE_ENABLE_UDP_TELEMETRY).
 *
 * The payload is line protocol, the text format InfluxData specifies for a point. That is a vendor
 * specification, published as "Line protocol" in the InfluxData documentation (InfluxDB v2,
 * reference/syntax/line-protocol; InfluxDB v1, write_protocols/line_protocol_reference). No IETF
 * document governs it and it carries no RFC number.
 *
 * The syntax that reference gives is
 *
 *     <measurement>[,<tag_key>=<tag_value>...] <field_key>=<field_value>[,...] [<timestamp>]
 *
 * and it names four elements: measurement (required), tag set (optional), field set (required, at
 * least one entry) and timestamp (optional, Unix nanoseconds by default). A field value carries its
 * type in its suffix: `i` signed integer, `u` unsigned integer, no suffix float. Tag keys and tag
 * values escape comma, equals and space with a backslash ("Special characters").
 *
 * The transport is UDP, RFC 768. Its "User Interface" section names the send: "an operation that
 * allows a datagram to be sent, specifying the data, source and destination ports and addresses to
 * be sent". RFC 768 also states "delivery and duplicate protection are not guaranteed". Thus a write
 * reports only that the stack took the octets: nothing is acknowledged and nothing is retried.
 *
 * A line is built into a buffer the caller owns, one element per call, and this module holds the
 * position in it. That buffer has to outlive the calls between a measurement and its write. Nothing
 * here allocates. A build with no network stack builds lines and refuses every send.
 *
 * The module exports one symbol, @ref UdpTelemetry. Everything in udp_telemetry.c has internal
 * linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_UDP_TELEMETRY_H
#define PROTOCORE_UDP_TELEMETRY_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_UDP_TELEMETRY

EMBED_BEGIN_DECLS

/** @brief RFC 768 "User Interface": the destination address and port every datagram carries. */
typedef struct
{
    const char *addr; ///< the collector's address as text, v4 or v6, parsed once by a begin
    embed_u16 port;   ///< its UDP port
} UdpTelemetryCollectorArgs;

/** @brief Where one line is built, and the measurement it opens with (line protocol element 1). */
typedef struct
{
    char *buf;               ///< the caller's buffer; it outlives the calls that build into it
    embed_word cap;          ///< how much room it has, the NUL included
    const char *measurement; ///< the measurement name; EMBED_NULL opens the line with nothing
} UdpTelemetryLineArgs;

/** @brief One tag set entry, `,tag_key=tag_value` (line protocol element 2). */
typedef struct
{
    const char *key;   ///< the tag key; comma, equals and space are escaped
    const char *value; ///< its tag value, escaped the same way; EMBED_NULL writes nothing after the equals
} UdpTelemetryTagArgs;

/** @brief One field set entry, `field_key=field_value` (line protocol element 3). */
typedef struct
{
    const char *key;   ///< the field key
    embed_i64 i64;     ///< the value a field_int writes, suffixed `i`
    embed_u64 u64;     ///< the value a field_uint writes, suffixed `u`
    float f32;         ///< the value a field_float writes, unsuffixed
    embed_u8 decimals; ///< digits after the point a field_float writes
} UdpTelemetryFieldArgs;

/** @brief The trailing timestamp (line protocol element 4). */
typedef struct
{
    embed_i64 unix_ns; ///< the point's time in Unix nanoseconds, the default precision
} UdpTelemetryTimestampArgs;

/** @brief The octets one datagram carries. */
typedef struct
{
    const char *data; ///< the bytes a send hands the stack
    embed_word len;   ///< how many
} UdpTelemetryPayloadArgs;

/**
 * @brief The line protocol caster.
 *
 * A caller sets the members a call takes, invokes it through ::UdpTelemetry, and reads the outcome
 * off the same handle. A measurement opens a line, tag and field_* append its elements in that
 * order, and a write sends the whole line as one datagram.
 *
 * No slot member: one collector, one line at a time. Thus no call names a row.
 *
 * @var UdpTelemetryVars::collector
 *                                     where the datagrams go (RFC 768 "User Interface")
 * @var UdpTelemetryVars::line
 *                                     the buffer a line is built in and the measurement it opens with
 * @var UdpTelemetryVars::tags
 *                                     one tag set entry
 * @var UdpTelemetryVars::fields
 *                                     one field set entry, in the width the call takes
 * @var UdpTelemetryVars::time
 *                                     the trailing timestamp
 * @var UdpTelemetryVars::payload
 *                                     the octets a send hands the stack
 * @var UdpTelemetryVars::ok
 *                                     a call's true/false outcome; on a build call, the line is a
 *                                   complete point so far
 * @var UdpTelemetryVars::overflow
 *                                     an append did not fit; every later append is a no-op
 * @var UdpTelemetryVars::n
 *                                     octets the line holds, the NUL excluded
 * @var UdpTelemetryNs::begin
 *                                   parse the collector address and store it with its port
 * @var UdpTelemetryNs::measurement
 *                                   bind @c line and open it with the measurement
 * @var UdpTelemetryNs::tag
 *                                   append one tag set entry, before any field
 * @var UdpTelemetryNs::field_int
 *                                   append `field_key=<i64>i`
 * @var UdpTelemetryNs::field_uint
 *                                   append `field_key=<u64>u`
 * @var UdpTelemetryNs::field_float
 *                                   append `field_key=<f32>` to @c decimals places
 * @var UdpTelemetryNs::timestamp
 *                                   append the trailing timestamp, after the field set
 * @var UdpTelemetryNs::send
 *                                   send @c payload to the collector as one datagram
 * @var UdpTelemetryNs::write
 *                                   send the built line as one datagram; an incomplete line sends
 *                                   nothing
 */
typedef struct
{
    UdpTelemetryCollectorArgs collector; ///< where the datagrams go
    UdpTelemetryLineArgs line;           ///< where a line is built
    UdpTelemetryTagArgs tags;            ///< one tag set entry
    UdpTelemetryFieldArgs fields;        ///< one field set entry
    UdpTelemetryTimestampArgs time;      ///< the trailing timestamp
    UdpTelemetryPayloadArgs payload;     ///< what a send carries
    embed_bool ok;
    embed_bool overflow;
    embed_word n;
} UdpTelemetryVars;

/** @brief The operands and the outcome. */
extern UdpTelemetryVars UdpTelemetryV;

/** @brief The entries. */
typedef struct
{
    void (*const begin)(embed_u8 *work);
    void (*const measurement)(embed_u8 *work);
    void (*const tag)(embed_u8 *work);
    void (*const field_int)(embed_u8 *work);
    void (*const field_uint)(embed_u8 *work);
    void (*const field_float)(embed_u8 *work);
    void (*const timestamp)(embed_u8 *work);
    void (*const send)(embed_u8 *work);
    void (*const write)(embed_u8 *work);
} UdpTelemetryNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in UdpTelemetryV, or a region of the borrow at a fixed offset.
void protocore_udp_telemetry_begin(embed_u8 *work);
void protocore_udp_telemetry_measurement(embed_u8 *work);
void protocore_udp_telemetry_tag(embed_u8 *work);
void protocore_udp_telemetry_field_int(embed_u8 *work);
void protocore_udp_telemetry_field_uint(embed_u8 *work);
void protocore_udp_telemetry_field_float(embed_u8 *work);
void protocore_udp_telemetry_timestamp(embed_u8 *work);
void protocore_udp_telemetry_send(embed_u8 *work);
void protocore_udp_telemetry_write(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `UdpTelemetry.begin(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const UdpTelemetryNs UdpTelemetry __attribute__((unused)) = {
    .begin = protocore_udp_telemetry_begin,
    .measurement = protocore_udp_telemetry_measurement,
    .tag = protocore_udp_telemetry_tag,
    .field_int = protocore_udp_telemetry_field_int,
    .field_uint = protocore_udp_telemetry_field_uint,
    .field_float = protocore_udp_telemetry_field_float,
    .timestamp = protocore_udp_telemetry_timestamp,
    .send = protocore_udp_telemetry_send,
    .write = protocore_udp_telemetry_write,
};

/**
 * @brief The PROTOCORE_UDP_TELEMETRY_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_udp_telemetry_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_UDP_TELEMETRY

#endif // PROTOCORE_UDP_TELEMETRY_H
