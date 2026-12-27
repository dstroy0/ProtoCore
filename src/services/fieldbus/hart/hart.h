// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hart.h
 * @brief HART / HART-IP process-instrument protocol codec (PROTOCORE_ENABLE_HART).
 *
 * HART (Highway Addressable Remote Transducer, FieldComm) is the field-instrument protocol that rides
 * the 4-20 mA current loop as an FSK signal, and - as **HART-IP** - travels over UDP/TCP 5094 as the
 * gateway-friendly, front-end-free path. This is the wire codec for both:
 *
 *  - The **HART command frame**: `[delimiter][address...][command][byte-count][data...][checksum]`, where
 *    the checksum is the longitudinal XOR parity of every byte from the delimiter through the last data
 *    byte (the preamble of 0xFF sync bytes is transport, not checksummed). Short (1-byte polling) and
 *    long (5-byte unique-ID) addressing are both handled by passing the address bytes.
 *  - The **HART-IP message header** (8 octets): version, message type, message id, status, a 2-byte
 *    sequence number, and the 2-byte total message length - wraps a HART PDU for UDP/TCP transport.
 *
 * Pure, zero heap, no stdlib, host-testable. The FSK physical layer (a HART modem IC over UART) is the
 * hardware-gated path; HART-IP needs no front end.
 */

#ifndef PROTOCORE_HART_H
#define PROTOCORE_HART_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_HART

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief HART frame delimiter frame-type bits (low 3 bits) + long-address bit (bit 7). Wire values,
 *  the LONG_ADDR bit is OR'd in. Thus integer constants in a namespacing struct (cast-free). */
#define HART_DELIM_BACK 0x01      ///< burst (field device, unsolicited).
#define HART_DELIM_STX 0x02       ///< master -> field device (request).
#define HART_DELIM_ACK 0x06       ///< field device -> master (response).
#define HART_DELIM_LONG_ADDR 0x80 ///< OR into the delimiter for 5-byte unique-ID addressing.

/** @brief HART-IP message types + common message ids (wire constants). */
#define HARTIP_MSG_REQUEST 0
#define HARTIP_MSG_RESPONSE 1
#define HARTIP_MSG_PUBLISH 2
#define HARTIP_ID_SESSION_INIT 0
#define HARTIP_ID_SESSION_CLOSE 1
#define HARTIP_ID_KEEPALIVE 2
#define HARTIP_ID_TOKEN_PDU 3 ///< a HART token-passing PDU (a HART frame) is the payload.
#define HARTIP_HEADER_LEN 8

/** @brief A parsed HART frame (pointers into the input buffer). */
typedef struct
{
    embed_u8 delimiter;
    const embed_u8 *addr;
    embed_word addr_len; ///< 1 (short) or 5 (long), derived from the delimiter's long-address bit.
    embed_u8 command;
    embed_u8 byte_count;
    const embed_u8 *data;
    embed_word data_len;
} HartFrame;

/** @brief A parsed HART-IP message header + payload slice (the payload points into the input buffer). */
typedef struct
{
    embed_u8 version;        ///< HART-IP protocol version (1)
    embed_u8 msg_type;       ///< message type (HartIp::HARTIP_MSG_*)
    embed_u8 msg_id;         ///< message id (HartIp::HARTIP_ID_*)
    embed_u8 status;         ///< status / error byte (0 in a request)
    embed_u16 seq;           ///< sequence number
    embed_u16 total_len;     ///< total message length (header + payload) declared in the header
    const embed_u8 *payload; ///< the payload after the 8-octet header, or nullptr if none
    embed_word payload_len;  ///< payload length (total_len - 8)
} HartIpHeader;

/** @brief What checksum takes: bytes, len. */
typedef struct
{
    const embed_u8 *bytes;
    embed_word len;
} HartChecksumArgs;

/** @brief What build takes: delimiter, addr, addr_len, command, data, ... */
typedef struct
{
    embed_u8 delimiter;   ///< frame delimiter (e.g. HART_DELIM_STX, OR HART_DELIM_LONG_ADDR for long addressing)
    const embed_u8 *addr; ///< address bytes (1 for short, 5 for long)
    embed_word addr_len;  ///< 1 or 5
    embed_u8 command;     ///< HART command number
    const embed_u8 *data; ///< data bytes (may be null when data_len == 0)
    embed_word data_len;  ///< number of data bytes (also the frame's byte-count field)
    embed_u8 *out;        ///< output buffer
    embed_word cap;       ///< capacity of out
} HartBuildArgs;

/** @brief What parse takes: frame, len, out. */
typedef struct
{
    const embed_u8 *frame;
    embed_word len;
    HartFrame *out;
} HartParseArgs;

/** @brief What ip_build_header takes: msg_type, msg_id, status, seq, ... */
typedef struct
{
    embed_u8 msg_type;   ///< HARTIP_MSG_*
    embed_u8 msg_id;     ///< HARTIP_ID_*
    embed_u8 status;     ///< status byte (0 in a request)
    embed_u16 seq;       ///< sequence number
    embed_u16 total_len; ///< total message length including this header (header + payload)
    embed_u8 *out;
    embed_word cap;
} HartIpBuildHeaderArgs;

/** @brief What ip_parse_header takes: buf, len, out. */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    HartIpHeader *out;
} HartIpParseHeaderArgs;

/**
 * @brief HART / HART-IP process-instrument protocol codec (PROTOCORE_ENABLE_HART).
 *
 * A caller sets the members a call takes, invokes it through ::Hart with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Hart.checksum_args.bytes = ...;
 *   Hart.checksum_args.len = ...;
 *   Hart.checksum(work);
 *   // Result: Hart.value
 * @endcode
 *
 * @var HartVars::checksum_args
 *                               what checksum takes: bytes, len
 * @var HartVars::build_args
 *                            what build takes: delimiter, addr, addr_len, command, data,
 * @var HartVars::parse_args
 *                            what parse takes: frame, len, out
 * @var HartVars::ip_build_header_args
 *                                      what ip_build_header takes: msg_type, msg_id, status, seq,
 * @var HartVars::ip_parse_header_args
 *                                      what ip_parse_header takes: buf, len, out
 * @var HartVars::ok
 *                    true if the frame is well-formed and the checksum matches; fills out
 * @var HartVars::value
 *                       the value a call reports
 * @var HartVars::n
 *                   the frame length written, or 0 if it would not fit or addr_len is ...
 * @var HartNs::checksum
 *                        longitudinal XOR checksum of len bytes (the HART frame check byte)
 * @var HartNs::build
 *                     build a HART command frame (no preamble - the transport prepends ...
 * @var HartNs::parse
 *                     validate + parse a HART frame (checksum checked)
 * @var HartNs::ip_build_header
 *                               build the 8-octet HART-IP message header into out (>= 8 bytes)
 * @var HartNs::ip_parse_header
 *                               parse an 8-octet HART-IP message header and expose its payload ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    HartChecksumArgs checksum_args;
    HartBuildArgs build_args;
    HartParseArgs parse_args;
    HartIpBuildHeaderArgs ip_build_header_args;
    HartIpParseHeaderArgs ip_parse_header_args;
    embed_bool ok;
    embed_u8 value;
    embed_word n;
} HartVars;

/** @brief The operands and the outcome. */
extern HartVars HartV;

/** @brief The entries. */
typedef struct
{
    void (*const checksum)(const embed_u8 *work);
    void (*const build)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
    void (*const ip_build_header)(const embed_u8 *work);
    void (*const ip_parse_header)(const embed_u8 *work);
} HartNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HartV, or a region of the borrow at a fixed offset.
void protocore_hart_checksum(const embed_u8 *work);
void protocore_hart_build(const embed_u8 *work);
void protocore_hart_parse(const embed_u8 *work);
void protocore_hart_ip_build_header(const embed_u8 *work);
void protocore_hart_ip_parse_header(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Hart.checksum(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const HartNs Hart __attribute__((unused)) = {
    .checksum = protocore_hart_checksum,
    .build = protocore_hart_build,
    .parse = protocore_hart_parse,
    .ip_build_header = protocore_hart_ip_build_header,
    .ip_parse_header = protocore_hart_ip_parse_header,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HART

#endif // PROTOCORE_HART_H
