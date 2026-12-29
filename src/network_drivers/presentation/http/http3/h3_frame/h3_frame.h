// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_H3_FRAME_H
#define PROTOCORE_H3_FRAME_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file h3_frame.h
 * @brief HTTP/3 framing (RFC 9114 sec 7) over QUIC varints.
 *
 * An HTTP/3 frame is `Type (varint) | Length (varint) | Frame Payload`. This module parses that
 * header and builds the frames a server uses (DATA, HEADERS carrying a QPACK field section,
 * SETTINGS, GOAWAY), reads a SETTINGS payload, and flags the reserved HTTP/2 frame types that
 * must be treated as a connection error. Pure and host-tested.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_H3_FRAME_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief HTTP/3 frame types (RFC 9114 sec 7.2 / 11.2.1). */
#define H3_DATA 0x00
#define H3_HEADERS 0x01
#define H3_CANCEL_PUSH 0x03
#define H3_SETTINGS 0x04
#define H3_PUSH_PROMISE 0x05
#define H3_GOAWAY 0x07
#define H3_MAX_PUSH_ID 0x0d

/**
 * @brief HTTP/3 error codes (RFC 9114 sec 8.1).
 *
 * These travel in a CONNECTION_CLOSE of type 0x1d, whose error code comes from the application
 * protocol's space. Sent in the transport variant (0x1c) they would be read against RFC 9000
 * sec 20.1 instead, where 0x0100-0x01ff is CRYPTO_ERROR plus a TLS alert.
 */
#define H3_NO_ERROR 0x0100
#define H3_GENERAL_PROTOCOL_ERROR 0x0101
#define H3_INTERNAL_ERROR 0x0102
#define H3_STREAM_CREATION_ERROR 0x0103
#define H3_CLOSED_CRITICAL_STREAM 0x0104
#define H3_FRAME_UNEXPECTED 0x0105
#define H3_FRAME_ERROR 0x0106
#define H3_EXCESSIVE_LOAD 0x0107
#define H3_ID_ERROR 0x0108
#define H3_SETTINGS_ERROR 0x0109
#define H3_MISSING_SETTINGS 0x010a
#define H3_REQUEST_REJECTED 0x010b
#define H3_REQUEST_CANCELLED 0x010c
#define H3_REQUEST_INCOMPLETE 0x010d
#define H3_MESSAGE_ERROR 0x010e
#define H3_CONNECT_ERROR 0x010f
#define H3_VERSION_FALLBACK 0x0110

/** @brief The connection error for a field section that does not decode (RFC 9204 sec 6). */
#define PROTOCORE_QPACK_ERR_DECODE 0x0200
#define PROTOCORE_QPACK_ERR_ENCODER 0x0201
#define PROTOCORE_QPACK_ERR_DECODER 0x0202

/** @brief SETTINGS parameter identifiers (RFC 9114 sec 7.2.4.1 + RFC 9204). */
#define H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY 0x01
#define H3_SETTINGS_MAX_FIELD_SECTION_SIZE 0x06
#define H3_SETTINGS_QPACK_BLOCKED_STREAMS 0x07

/** @brief A parsed frame header (payload begins at buf + header_len). */
typedef struct
{
    embed_u64 type;        ///< frame type
    embed_u64 length;      ///< payload length
    embed_word header_len; ///< bytes of the type + length varints
} H3FrameHeader;

/** @brief The settings we track, with defaults after ::H3FrameNs::settings_defaults. */
typedef struct
{
    embed_u64 qpack_max_table_capacity; ///< default 0
    embed_u64 max_field_section_size;   ///< default "unlimited"
    embed_u64 qpack_blocked_streams;    ///< default 0
} H3Settings;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*parse_header)(const embed_u8 *, const embed_u8 *, embed_word, H3FrameHeader *);
    embed_word (*write_header)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64);
    embed_bool (*type_reserved)(const embed_u8 *, embed_u64);
    void (*settings_defaults)(const embed_u8 *, H3Settings *);
    embed_bool (*parse_settings)(const embed_u8 *, const embed_u8 *, embed_word, H3Settings *);
    embed_word (*build_data)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *, embed_word);
    embed_word (*build_headers)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *, embed_word);
    embed_word (*build_settings)(const embed_u8 *, embed_u8 *, embed_word, const embed_u64 *, const embed_u64 *,
                                 embed_word);
    embed_word (*build_goaway)(const embed_u8 *, embed_u8 *, embed_word, embed_u64);
} H3FrameNs;
PROTOCORE_NS_LAYOUT(H3FrameNs, parse_header, write_header, type_reserved, settings_defaults, parse_settings, build_data,
                    build_headers, build_settings, build_goaway);

/**
 * @brief Parse a frame header (type + length varints) at buf. false if .
 * @param work PROTOCORE_H3_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_h3_frame_parse_header(const embed_u8 *work, const embed_u8 *buf, embed_word len,
                                           H3FrameHeader *out);
/**
 * @brief Write a frame header (type + length varints). bytes written, or 0 .
 * @param work PROTOCORE_H3_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param type Type
 * @param length Length
 * @return The embed_word.
 */
embed_word protocore_h3_frame_write_header(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 type,
                                           embed_u64 length);
/**
 * @brief True if type is a reserved HTTP/2 frame type (0x02/0x06/0x08/0x09) .
 * @param work PROTOCORE_H3_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param type Type
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_h3_frame_type_reserved(const embed_u8 *work, embed_u64 type);
/**
 * @brief Fill s with the RFC default settings.
 * @param work PROTOCORE_H3_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param s S
 */
void protocore_h3_frame_settings_defaults(const embed_u8 *work, H3Settings *s);
/**
 * @brief Apply a SETTINGS payload (id, value varint pairs) to s. false if .
 * @param work PROTOCORE_H3_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param payload Payload
 * @param len Len
 * @param s S
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_h3_frame_parse_settings(const embed_u8 *work, const embed_u8 *payload, embed_word len,
                                             H3Settings *s);
/**
 * @brief DATA frame wrapping data.
 * @param work PROTOCORE_H3_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param data Data
 * @param len Len
 * @return The embed_word.
 */
embed_word protocore_h3_frame_build_data(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *data,
                                         embed_word len);
/**
 * @brief HEADERS frame wrapping a QPACK-encoded field section block.
 * @param work PROTOCORE_H3_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param block Block
 * @param len Len
 * @return The embed_word.
 */
embed_word protocore_h3_frame_build_headers(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *block,
                                            embed_word len);
/**
 * @brief SETTINGS frame from n (id, value) pairs.
 * @param work PROTOCORE_H3_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param ids Ids
 * @param vals Vals
 * @param n N
 * @return The embed_word.
 */
embed_word protocore_h3_frame_build_settings(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u64 *ids,
                                             const embed_u64 *vals, embed_word n);
/**
 * @brief GOAWAY frame carrying stream_id (RFC 9114 sec 7.2.6).
 * @param work PROTOCORE_H3_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param stream_id Stream id
 * @return The embed_word.
 */
embed_word protocore_h3_frame_build_goaway(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 stream_id);

/** @brief Module namespace. */
PROTOCORE_NS H3FrameNs H3Frame PROTOCORE_UNUSED = {.parse_header = protocore_h3_frame_parse_header,
                                                   .write_header = protocore_h3_frame_write_header,
                                                   .type_reserved = protocore_h3_frame_type_reserved,
                                                   .settings_defaults = protocore_h3_frame_settings_defaults,
                                                   .parse_settings = protocore_h3_frame_parse_settings,
                                                   .build_data = protocore_h3_frame_build_data,
                                                   .build_headers = protocore_h3_frame_build_headers,
                                                   .build_settings = protocore_h3_frame_build_settings,
                                                   .build_goaway = protocore_h3_frame_build_goaway};

EMBED_END_DECLS

#endif // PROTOCORE_H3_FRAME_H
