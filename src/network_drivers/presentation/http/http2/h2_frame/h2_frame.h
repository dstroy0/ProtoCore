// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h2_frame.h
 * @brief HTTP/2 binary framing (RFC 9113 sec 4 + sec 6).
 *
 * Every HTTP/2 frame is a 9-byte header (24-bit length, 8-bit type, 8-bit flags, 1 reserved bit
 * + 31-bit stream id) followed by a type-specific payload. This module parses that header and
 * builds the frames the server sends (SETTINGS + its ACK, WINDOW_UPDATE, RST_STREAM, GOAWAY,
 * PING ACK, HEADERS, DATA) and reads a SETTINGS payload. Pure and host-tested; no I/O.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_H2_FRAME_H
#define PROTOCORE_H2_FRAME_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2

EMBED_BEGIN_DECLS

/** @brief The client connection preface that opens every HTTP/2 connection (RFC 9113 sec 3.4). */
#define H2_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define H2_PREFACE_LEN 24
#define H2_FRAME_HEADER_LEN 9

/** @brief Frame types (RFC 9113 sec 6). */
// Frame type octet (RFC 9113 sec 6): wire values compared against a parsed type byte. Thus integer
// constants in a namespacing struct.
#define H2_DATA 0x0
#define H2_HEADERS 0x1
#define H2_PRIORITY 0x2
#define H2_RST_STREAM 0x3
#define H2_SETTINGS 0x4
#define H2_PUSH_PROMISE 0x5
#define H2_PING 0x6
#define H2_GOAWAY 0x7
#define H2_WINDOW_UPDATE 0x8
#define H2_CONTINUATION 0x9

/** @brief Frame flags (meaning is per-type; RFC 9113 sec 6). */
#define H2_FLAG_END_STREAM 0x01  ///< DATA / HEADERS
#define H2_FLAG_ACK 0x01         ///< SETTINGS / PING
#define H2_FLAG_END_HEADERS 0x04 ///< HEADERS / CONTINUATION / PUSH_PROMISE
#define H2_FLAG_PADDED 0x08      ///< DATA / HEADERS / PUSH_PROMISE
#define H2_FLAG_PRIORITY 0x20    ///< HEADERS

/** @brief SETTINGS parameter identifiers (RFC 9113 sec 6.5.2; the 16-bit wire id). */
#define H2_SETTINGS_HEADER_TABLE_SIZE 0x1
#define H2_SETTINGS_ENABLE_PUSH 0x2
#define H2_SETTINGS_MAX_CONCURRENT_STREAMS 0x3
#define H2_SETTINGS_INITIAL_WINDOW_SIZE 0x4
#define H2_SETTINGS_MAX_FRAME_SIZE 0x5
#define H2_SETTINGS_MAX_HEADER_LIST_SIZE 0x6

/** @brief Error codes (RFC 9113 sec 7; the 32-bit wire code). */
#define H2_NO_ERROR 0x0
#define H2_PROTOCOL_ERROR 0x1
#define H2_INTERNAL_ERROR 0x2
#define H2_FLOW_CONTROL_ERROR 0x3
#define H2_SETTINGS_TIMEOUT 0x4
#define H2_STREAM_CLOSED 0x5
#define H2_FRAME_SIZE_ERROR 0x6
#define H2_REFUSED_STREAM 0x7
#define H2_CANCEL 0x8
#define H2_COMPRESSION_ERROR 0x9
#define H2_CONNECT_ERROR 0xa
#define H2_ENHANCE_YOUR_CALM 0xb
#define H2_INADEQUATE_SECURITY 0xc
#define H2_HTTP_1_1_REQUIRED 0xd

/** @brief A parsed frame header. */
typedef struct
{
    embed_u32 length;    ///< payload length (24-bit)
    embed_u8 type;       ///< frame type
    embed_u8 flags;      ///< frame flags
    embed_u32 stream_id; ///< stream identifier (reserved bit cleared)
} H2FrameHeader;

/** @brief The six settings we track, with RFC defaults after ::H2FrameNs::settings_defaults. */
typedef struct
{
    embed_u32 header_table_size;      ///< default 4096
    embed_u32 enable_push;            ///< default 1
    embed_u32 max_concurrent_streams; ///< default "unlimited" (0xFFFFFFFF here)
    embed_u32 initial_window_size;    ///< default 65535
    embed_u32 max_frame_size;         ///< default 16384
    embed_u32 max_header_list_size;   ///< default "unlimited" (0xFFFFFFFF here)
} H2Settings;

/** @brief RFC 9113 sec 4.1: the 9-octet header a parse reads. */
typedef struct
{
    const embed_u8 *buf; ///< the bytes to read
    embed_word len;      ///< how many are available
} H2FrameParseArgs;

/** @brief RFC 9113 sec 4.1: the 9-octet header a write emits. */
typedef struct
{
    embed_u8 *buf;       ///< where the header is written
    embed_word cap;      ///< how much room it has
    embed_u32 length;    ///< the payload length it declares
    embed_u8 type;       ///< the frame type
    embed_u8 flags;      ///< the frame flags
    embed_u32 stream_id; ///< the stream it belongs to
} H2FrameWriteArgs;

/** @brief The settings block a defaults fill or a parse applies to. */
typedef struct
{
    const embed_u8 *payload; ///< the SETTINGS payload to apply; unused by a defaults fill
    embed_word len;          ///< how many bytes it carries
    H2Settings *s;           ///< the block written into
} H2FrameSettingsArgs;

/** @brief RFC 9113 sec 6.5: the (id, value) pairs a SETTINGS frame carries. */
typedef struct
{
    embed_u8 *buf;         ///< where the frame is written
    embed_word cap;        ///< how much room it has
    const embed_u16 *ids;  ///< the parameter ids
    const embed_u32 *vals; ///< their values
    embed_word n;          ///< how many pairs
} H2FrameBuildSettingsArgs;

/** @brief Where a frame that carries nothing else is written. */
typedef struct
{
    embed_u8 *buf;  ///< where the frame is written
    embed_word cap; ///< how much room it has
} H2FrameAckArgs;

/** @brief RFC 9113 sec 6.9: the increment a WINDOW_UPDATE carries. */
typedef struct
{
    embed_u8 *buf;       ///< where the frame is written
    embed_word cap;      ///< how much room it has
    embed_u32 stream_id; ///< the stream it credits
    embed_u32 increment; ///< the 31-bit credit
} H2FrameWindowArgs;

/** @brief RFC 9113 sec 6.4: the error a RST_STREAM carries. */
typedef struct
{
    embed_u8 *buf;       ///< where the frame is written
    embed_word cap;      ///< how much room it has
    embed_u32 stream_id; ///< the stream it resets
    embed_u32 error;     ///< the code it reports
} H2FrameRstArgs;

/** @brief RFC 9113 sec 6.8: what a GOAWAY reports. */
typedef struct
{
    embed_u8 *buf;            ///< where the frame is written
    embed_word cap;           ///< how much room it has
    embed_u32 last_stream_id; ///< the highest stream that will be processed
    embed_u32 error;          ///< the code it reports
} H2FrameGoawayArgs;

/** @brief RFC 9113 sec 6.7: the opaque data a PING ACK echoes. */
typedef struct
{
    embed_u8 *buf;          ///< where the frame is written
    embed_word cap;         ///< how much room it has
    const embed_u8 *opaque; ///< the 8 octets echoed back
} H2FramePingArgs;

/** @brief RFC 9113 sec 6.2: the HPACK block a HEADERS frame carries. */
typedef struct
{
    embed_u8 *buf;         ///< where the frame is written
    embed_word cap;        ///< how much room it has
    embed_u32 stream_id;   ///< the stream it opens
    const embed_u8 *block; ///< the HPACK block
    embed_word block_len;  ///< how many bytes
    embed_bool end_stream; ///< whether it closes the stream
} H2FrameHeadersArgs;

/** @brief RFC 9113 sec 6.1: the payload a DATA frame carries. */
typedef struct
{
    embed_u8 *buf;         ///< where the frame is written
    embed_word cap;        ///< how much room it has
    embed_u32 stream_id;   ///< the stream it belongs to
    const embed_u8 *data;  ///< the payload
    embed_word data_len;   ///< how many bytes
    embed_bool end_stream; ///< whether it closes the stream
} H2FrameDataArgs;

/**
 * @brief HTTP/2 frame headers, settings and builders (RFC 9113 sec 4 and 6).
 *
 * A caller sets the members a call takes, invokes it through ::H2Frame, and reads the outcome off
 * the same handle.
 *
 * @var H2FrameVars::parse_args
 *                                   the bytes a header parse reads
 * @var H2FrameVars::write_args
 *                                   what a header write emits
 * @var H2FrameVars::settings_args
 *                                   the block a defaults fill or a settings parse writes
 * @var H2FrameVars::build_settings_args
 *                                        the pairs a SETTINGS frame carries
 * @var H2FrameVars::ack_args
 *                                   where a frame carrying nothing else is written
 * @var H2FrameVars::window_args
 *                                   the increment a WINDOW_UPDATE carries
 * @var H2FrameVars::rst_args
 *                                   the error a RST_STREAM carries
 * @var H2FrameVars::goaway_args
 *                                   what a GOAWAY reports
 * @var H2FrameVars::ping_args
 *                                   the opaque data a PING ACK echoes
 * @var H2FrameVars::headers_args
 *                                   the HPACK block a HEADERS frame carries
 * @var H2FrameVars::data_args
 *                                   the payload a DATA frame carries
 * @var H2FrameVars::ok
 *                                   whether a parse read a well-formed frame
 * @var H2FrameVars::error
 *                                   the code of the connection error, when parse_settings gives FALSE
 * @var H2FrameVars::n
 *                                   bytes a build wrote, or 0 on overflow
 * @var H2FrameVars::header
 *                                   the header a parse read
 * @var H2FrameNs::parse_header
 *                                    read the 9-octet header
 * @var H2FrameNs::write_header
 *                                    write the 9-octet header
 * @var H2FrameNs::settings_defaults
 *                                    fill a block with the RFC defaults
 * @var H2FrameNs::parse_settings
 *                                    apply a SETTINGS payload to a block
 * @var H2FrameNs::build_settings
 *                                    a SETTINGS frame from (id, value) pairs
 * @var H2FrameNs::build_settings_ack
 *                                    an empty SETTINGS with the ACK flag
 * @var H2FrameNs::build_window_update
 *                                     a WINDOW_UPDATE
 * @var H2FrameNs::build_rst_stream
 *                                    a RST_STREAM
 * @var H2FrameNs::build_goaway
 *                                    a GOAWAY
 * @var H2FrameNs::build_ping_ack
 *                                    a PING with the ACK flag
 * @var H2FrameNs::build_headers
 *                                    a HEADERS frame
 * @var H2FrameNs::build_data
 *                                    a DATA frame
 *
 * Every entry takes a borrow to keep one calling convention across the tree. This module reads and
 * writes only the caller's buffers. Thus nothing is read through it.
 */
typedef struct
{
    H2FrameParseArgs parse_args;                  ///< the members ::H2FrameNs::parse_header takes
    H2FrameWriteArgs write_args;                  ///< the members ::H2FrameNs::write_header takes
    H2FrameSettingsArgs settings_args;            ///< the members the settings calls take
    H2FrameBuildSettingsArgs build_settings_args; ///< the members ::H2FrameNs::build_settings takes
    H2FrameAckArgs ack_args;                      ///< the members ::H2FrameNs::build_settings_ack takes
    H2FrameWindowArgs window_args;                ///< the members ::H2FrameNs::build_window_update takes
    H2FrameRstArgs rst_args;                      ///< the members ::H2FrameNs::build_rst_stream takes
    H2FrameGoawayArgs goaway_args;                ///< the members ::H2FrameNs::build_goaway takes
    H2FramePingArgs ping_args;                    ///< the members ::H2FrameNs::build_ping_ack takes
    H2FrameHeadersArgs headers_args;              ///< the members ::H2FrameNs::build_headers takes
    H2FrameDataArgs data_args;                    ///< the members ::H2FrameNs::build_data takes
    embed_bool ok;                                ///< whether a parse read a well-formed frame
    embed_u32 error;                              ///< the code of the error that parse_settings found
    embed_word n;                                 ///< bytes a build wrote, or 0 on overflow
    H2FrameHeader header;                         ///< the header a parse read
} H2FrameVars;

/** @brief The operands and the outcome. */
extern H2FrameVars H2FrameV;

/** @brief The entries. */
typedef struct
{
    void (*const parse_header)(const embed_u8 *work);
    void (*const write_header)(const embed_u8 *work);
    void (*const settings_defaults)(const embed_u8 *work);
    void (*const parse_settings)(const embed_u8 *work);
    void (*const build_settings)(const embed_u8 *work);
    void (*const build_settings_ack)(const embed_u8 *work);
    void (*const build_window_update)(const embed_u8 *work);
    void (*const build_rst_stream)(const embed_u8 *work);
    void (*const build_goaway)(const embed_u8 *work);
    void (*const build_ping_ack)(const embed_u8 *work);
    void (*const build_headers)(const embed_u8 *work);
    void (*const build_data)(const embed_u8 *work);
} H2FrameNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in H2FrameV, or a region of the borrow at a fixed offset.
void protocore_h2_frame_parse_header(const embed_u8 *work);
void protocore_h2_frame_write_header(const embed_u8 *work);
void protocore_h2_frame_settings_defaults(const embed_u8 *work);
void protocore_h2_frame_parse_settings(const embed_u8 *work);
void protocore_h2_frame_build_settings(const embed_u8 *work);
void protocore_h2_frame_build_settings_ack(const embed_u8 *work);
void protocore_h2_frame_build_window_update(const embed_u8 *work);
void protocore_h2_frame_build_rst_stream(const embed_u8 *work);
void protocore_h2_frame_build_goaway(const embed_u8 *work);
void protocore_h2_frame_build_ping_ack(const embed_u8 *work);
void protocore_h2_frame_build_headers(const embed_u8 *work);
void protocore_h2_frame_build_data(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `H2Frame.parse_header(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const H2FrameNs H2Frame __attribute__((unused)) = {
    .parse_header = protocore_h2_frame_parse_header,
    .write_header = protocore_h2_frame_write_header,
    .settings_defaults = protocore_h2_frame_settings_defaults,
    .parse_settings = protocore_h2_frame_parse_settings,
    .build_settings = protocore_h2_frame_build_settings,
    .build_settings_ack = protocore_h2_frame_build_settings_ack,
    .build_window_update = protocore_h2_frame_build_window_update,
    .build_rst_stream = protocore_h2_frame_build_rst_stream,
    .build_goaway = protocore_h2_frame_build_goaway,
    .build_ping_ack = protocore_h2_frame_build_ping_ack,
    .build_headers = protocore_h2_frame_build_headers,
    .build_data = protocore_h2_frame_build_data,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2

#endif // PROTOCORE_H2_FRAME_H
