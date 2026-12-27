// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file proxy_protocol.h
 * @brief HAProxy PROXY protocol codec (PROTOCORE_ENABLE_PROXY_PROTOCOL). A zero-heap parser +
 *        builder for the v1 (text) and v2 (binary) headers that a load balancer / proxy puts
 *        first. Thus the server can get the real client IPv4 when it sits behind one.
 *
 * The proxy sends the header one time, before the proxied stream:
 *  - v1 (text): `PROXY TCP4 <src-ip> <dst-ip> <src-port> <dst-port>\r\n` (space-separated,
 *    CRLF-terminated; also `PROXY TCP6 ...` and `PROXY UNKNOWN\r\n`).
 *  - v2 (binary): a 12-octet signature, then ver_cmd. Its high nibble is version 2, and its low
 *    nibble is the command (0x1 PROXY / 0x0 LOCAL). Then fam: its high nibble is the address
 *    family (0x1 AF_INET), and its low nibble is the transport (0x1 STREAM). Then a 2-octet
 *    big-endian address-block length, and the address block. For TCP/IPv4 the block is src(4)
 *    dst(4) src-port(2) dst-port(2), in network order.
 *
 * This codec handles TCP/IPv4 (the library's address family); IPv6 / UNIX / LOCAL headers
 * parse to their length but yield no addresses. Format per the HAProxy PROXY protocol spec.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PROXY_PROTOCOL_H
#define PROTOCORE_PROXY_PROTOCOL_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_PROXY_PROTOCOL

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

#define PROXY_V2_SIG_LEN 12         ///< v2 signature length
#define PROXY_V2_VER_CMD_PROXY 0x21 ///< version 2 | PROXY command
#define PROXY_V2_VER_CMD_LOCAL 0x20 ///< version 2 | LOCAL command
#define PROXY_V2_FAM_TCP4 0x11      ///< AF_INET | STREAM (TCP over IPv4)

/** @brief The decoded proxied connection endpoints (IPv4, host byte order). */
typedef struct
{
    embed_u8 version;    ///< 1 or 2
    embed_bool has_addr; ///< true when the parse decoded TCP/IPv4 addresses
    embed_u32 src_addr;  ///< real client IPv4 (host order)
    embed_u32 dst_addr;  ///< proxied destination IPv4
    embed_u16 src_port;
    embed_u16 dst_port;
} ProxyInfo;

/** @brief What parse takes: buf, len, out, consumed. */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    ProxyInfo *out;
    embed_word *consumed; ///< receives the header length so the caller can skip it before the stream
} ProxyProtocolParseArgs;

/** @brief What v1_build takes: buf, cap, src_addr, dst_addr, ... */
typedef struct
{
    char *buf;
    embed_word cap;
    embed_u32 src_addr;
    embed_u32 dst_addr;
    embed_u16 src_port;
    embed_u16 dst_port;
} ProxyProtocolV1BuildArgs;

/** @brief What v2_build takes: buf, cap, src_addr, dst_addr, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u32 src_addr;
    embed_u32 dst_addr;
    embed_u16 src_port;
    embed_u16 dst_port;
} ProxyProtocolV2BuildArgs;

/**
 * @brief HAProxy PROXY protocol codec (PROTOCORE_ENABLE_PROXY_PROTOCOL) - zero-heap parser + builder for the v1 (text)
 * and v2 (binary) headers a load balancer / proxy prepends. Thus the server can recover the real client IPv4 when it
 * sits behind one.
 *
 * A caller sets the members that a call takes, and calls it through ::ProxyProtocol with the bytes
 * that it runs out of. The caller then reads the outcome off the same handle.
 *
 * @code{.c}
 *   ProxyProtocol.parse_args.buf = ...;
 *   ProxyProtocol.parse_args.len = ...;
 *   ProxyProtocol.parse_args.out = ...;
 *   ProxyProtocol.parse_args.consumed = ...;
 *   ProxyProtocol.parse(work);
 *   // Result: ProxyProtocol.ok
 * @endcode
 *
 * @var ProxyProtocolVars::parse_args
 *                                     what parse takes: buf, len, out, consumed
 * @var ProxyProtocolVars::v1_build_args
 *                                        what v1_build takes: buf, cap, src_addr, dst_addr,
 * @var ProxyProtocolVars::v2_build_args
 *                                        what v2_build takes: buf, cap, src_addr, dst_addr,
 * @var ProxyProtocolVars::ok
 *                             true if the parse read a complete v1/v2 header; false for no header or a bad one
 * @var ProxyProtocolVars::n
 *                            the count a call reports
 * @var ProxyProtocolNs::parse
 *                              detect + parse a PROXY header (v1 or v2) at the head of [buf, ...
 * @var ProxyProtocolNs::v1_build
 *                                 build a v1 (text) TCP4 header. @c n is the count of written bytes without
 *                                 the NUL, or 0 when the header does not fit
 * @var ProxyProtocolNs::v2_build
 *                                 build a v2 (binary) TCP/IPv4 PROXY header. @c n is 28, or 0 when it does not fit
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    ProxyProtocolParseArgs parse_args;
    ProxyProtocolV1BuildArgs v1_build_args;
    ProxyProtocolV2BuildArgs v2_build_args;
    embed_bool ok;
    embed_word n;
} ProxyProtocolVars;

/** @brief The operands and the outcome. */
extern ProxyProtocolVars ProxyProtocolV;

/** @brief The entries. */
typedef struct
{
    void (*const parse)(const embed_u8 *work);
    void (*const v1_build)(const embed_u8 *work);
    void (*const v2_build)(const embed_u8 *work);
} ProxyProtocolNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ProxyProtocolV, or a region of the borrow at a fixed offset.
void protocore_proxy_protocol_parse(const embed_u8 *work);
void protocore_proxy_protocol_v1_build(const embed_u8 *work);
void protocore_proxy_protocol_v2_build(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `ProxyProtocol.parse(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const ProxyProtocolNs ProxyProtocol __attribute__((unused)) = {
    .parse = protocore_proxy_protocol_parse,
    .v1_build = protocore_proxy_protocol_v1_build,
    .v2_build = protocore_proxy_protocol_v2_build,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PROXY_PROTOCOL

#endif // PROTOCORE_PROXY_PROTOCOL_H
