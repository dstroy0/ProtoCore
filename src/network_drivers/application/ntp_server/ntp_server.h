// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntp_server.h
 * @brief NTP/SNTP time server (RFC 5905 / RFC 4330 server mode) on UDP/123.
 *
 * Answers client NTP requests from the device's own clock. Stateless request/response: a
 * client sends a 48-octet packet, the server fills in the reference/receive/transmit
 * timestamps, echoes the client's transmit stamp as the origin, and sends it back. Zero
 * heap; gated by PROTOCORE_ENABLE_NTP_SERVER (default off).
 *
 * protocore_ntp_server_build_response() is pure: request bytes and an NTP-epoch time in, reply
 * bytes out. protocore_ntp_server_begin() binds UDP/123 via the transport UDP service and drives
 * it from `protocore_time_now()` (seconds) plus a `protocore_millis()`-derived sub-second fraction.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NTP_SERVER_H
#define PROTOCORE_NTP_SERVER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_NTP_SERVER

#include "network_drivers/application/ntp/ntp.h" // the complete type a public struct below holds by value

EMBED_BEGIN_DECLS

// PROTOCORE_NTP_SERVER_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/** @brief What build_response takes: req, req_len, stratum, refid, ... */
typedef struct
{
    const embed_u8 *req; ///< the received request bytes
    embed_word req_len;  ///< length of req (must be >= PROTOCORE_NTP_PACKET_LEN)
    embed_u8 stratum;    ///< stratum to advertise (1-15)
    embed_u32 refid;     ///< reference identifier (e.g. PROTOCORE_NTP_REFID_LOCL)
    embed_u32
        protocore_ntp_secs; ///< current time, seconds since the NTP epoch (Unix seconds + PROTOCORE_NTP_UNIX_OFFSET)
    embed_u32 protocore_ntp_frac; ///< sub-second fraction as a 32-bit binary fraction of a second
    embed_u8 *out;                ///< output buffer
    embed_word out_cap;           ///< capacity of out (must be >= PROTOCORE_NTP_PACKET_LEN)
} NtpServerBuildResponseArgs;

/** @brief What begin takes: stratum, refid. */
typedef struct
{
    embed_u8 stratum; ///< the stratum to advertise (1 for a GPS/reference clock, 2-15 for a relay)
    embed_u32 refid;  ///< the reference identifier to advertise (PROTOCORE_NTP_REFID_LOCL, PROTOCORE_NTP_REFID_GPS, ...
} NtpServerBeginArgs;

/**
 * @brief NTP/SNTP time server (RFC 5905 / RFC 4330 server mode) on UDP/123.
 *
 * A caller sets the members a call takes, invokes it through ::NtpServer with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   NtpServer.build_response_args.req = ...;
 *   NtpServer.build_response_args.req_len = ...;
 *   NtpServer.build_response_args.stratum = ...;
 *   NtpServer.build_response_args.refid = ...;
 *   NtpServer.build_response_args.protocore_ntp_secs = ...;
 *   NtpServer.build_response_args.protocore_ntp_frac = ...;
 *   NtpServer.build_response_args.out = ...;
 *   NtpServer.build_response_args.out_cap = ...;
 *   NtpServer.build_response(work);
 *   // Result: NtpServer.n
 * @endcode
 *
 * @var NtpServerVars::build_response_args
 *                                          what build_response takes: req, req_len, stratum, refid,
 * @var NtpServerVars::begin_args
 *                                 what begin takes: stratum, refid
 * @var NtpServerVars::ok
 *                         true if the UDP listener bound; false on a host build or if the ...
 * @var NtpServerVars::n
 *                        PROTOCORE_NTP_PACKET_LEN on success, or 0 if a length is too small
 * @var NtpServerNs::build_response
 *                                   build a server (mode 4) reply to a client NTP request. Pure - no ...
 * @var NtpServerNs::begin
 *                          start answering NTP requests on UDP/123 from the device's own ...
 *
 * @c work is PROTOCORE_NTP_SERVER_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    NtpServerBuildResponseArgs build_response_args;
    NtpServerBeginArgs begin_args;
    embed_bool ok;
    embed_word n;
} NtpServerVars;

/** @brief The operands and the outcome. */
extern NtpServerVars NtpServerV;

/** @brief The entries. */
typedef struct
{
    void (*const build_response)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
} NtpServerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in NtpServerV, or a region of the borrow at a fixed offset.
void protocore_ntp_server_build_response(const embed_u8 *work);
void protocore_ntp_server_begin(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `NtpServer.build_response(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const NtpServerNs NtpServer __attribute__((unused)) = {
    .build_response = protocore_ntp_server_build_response,
    .begin = protocore_ntp_server_begin,
};

/**
 * @brief The PROTOCORE_NTP_SERVER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_ntp_server_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTP_SERVER

#endif // PROTOCORE_NTP_SERVER_H
