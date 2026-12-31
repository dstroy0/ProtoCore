// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntrip_caster.h
 * @brief NTRIP caster protocol codec (PROTOCORE_ENABLE_NTRIP_CASTER) - the pure, host-tested core.
 *
 * NTRIP (Networked Transport of RTCM via Internet Protocol) is how a GNSS base's RTCM corrections reach
 * rovers over TCP. It is HTTP-shaped: a rover opens a connection and sends a request line
 * `GET /<mountpoint> HTTP/1.x` with headers; the caster answers and then streams raw RTCM bytes.
 *
 * Two protocol revisions are in the field and this codec speaks both:
 *  - **NTRIP 1.0** - the request omits a version header; the caster replies with the bare status line
 *    `ICY 200 OK\r\n\r\n` and then streams, or `SOURCETABLE 200 OK` + the source table for a `GET /`.
 *  - **NTRIP 2.0** - the request carries `Ntrip-Version: Ntrip/2.0`; the caster replies with a real
 *    `HTTP/1.1 200 OK` and `Content-Type: gnss/data` (or `gnss/sourcetable`) before streaming.
 *
 * This file parses a rover request (mountpoint, version, optional HTTP Basic credentials) and builds the
 * caster's responses - the stream-accept line, an error line, and the RTCM source table (one `STR;...`
 * record per mountpoint per the NTRIP source-table format, terminated by `ENDSOURCETABLE`). It touches no
 * sockets; the listener glue (ntrip_caster_listener.h) drives it and pumps bytes. Zero heap.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NTRIP_CASTER_H
#define PROTOCORE_NTRIP_CASTER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_NTRIP_CASTER

EMBED_BEGIN_DECLS

/** @brief NTRIP protocol revision detected in / used for a request or response. */
EMBED_ENUM_BYTE(NtripVersion,
                NTRIP_V1 = 1, ///< legacy: ICY 200 OK / SOURCETABLE 200 OK
                NTRIP_V2 = 2, ///< RFC-style: HTTP/1.1 200 OK, Content-Type: gnss/data
);

/** @brief A parsed NTRIP rover request. String spans point into the caller's request buffer. */
typedef struct
{
    embed_bool complete;  ///< the full request header block (up to a blank line) was present
    embed_bool is_get;    ///< the request line was a GET
    NtripVersion version; ///< NTRIP_V2 if an Ntrip-Version: Ntrip/2.0 header was present, else NTRIP_V1
    char mountpoint[PROTOCORE_NTRIP_MOUNT_MAX]; ///< requested mountpoint (empty = source-table request, "GET /")
    embed_bool want_sourcetable; ///< the target is "/", or a name that is too long for a mount: list the table
    const char *auth_b64;        ///< base64 of user:pass from an "Authorization: Basic" header, or null
    embed_u16 auth_b64_len;      ///< length of @c auth_b64 (0 if none)
} NtripRequest;

/**
 * @brief Parse an NTRIP request from the bytes buffered so far.
 *
 * @return true once the request header block is complete (a `\r\n\r\n` or `\n\n` was seen) and @p out is
 *         filled; false if more bytes are still needed. A completed request with @c is_get false is a
 *         malformed / unsupported request the caller should reject.
 */
embed_bool protocore_ntrip_request_parse(const char *buf, embed_word len, NtripRequest *out);

/**
 * @brief Build the stream-accept response the caster sends before streaming RTCM to a rover.
 * @return bytes written (excluding any NUL), or 0 on overflow. V1 = "ICY 200 OK\r\n\r\n";
 *         V2 = an HTTP/1.1 200 response with Content-Type: gnss/data.
 */
embed_word protocore_ntrip_build_stream_response(char *out, embed_word cap, NtripVersion version);

/**
 * @brief Build an error response for an unknown mountpoint / bad request.
 * @return bytes written, or 0 on overflow. V1 = a bare "SOURCETABLE 200 OK" fallback is NOT used here;
 *         this emits a 404-style line ("HTTP/1.1 404 Not Found" for V2, "ERROR - Bad Request" for V1).
 */
embed_word protocore_ntrip_build_error_response(char *out, embed_word cap, NtripVersion version);

/**
 * @brief Build the answer to a request whose method is not GET.
 * @return bytes written, or 0 on overflow. V1 = "ERROR - Bad Request". V2 = a 405 with an Allow header (RFC 9110 sec
 *         15.5.6).
 */
embed_word protocore_ntrip_build_method_response(char *out, embed_word cap, NtripVersion version);

/**
 * @brief Build an unauthorized response for a mountpoint that requires (and did not get valid) HTTP
 *        Basic credentials. V2 = "HTTP/1.1 401 Unauthorized" with a WWW-Authenticate: Basic challenge;
 *        V1 = "ERROR - Bad Password". @return bytes written, or 0 on overflow.
 */
embed_word protocore_ntrip_build_unauthorized_response(char *out, embed_word cap, NtripVersion version);

/** @brief One mountpoint's source-table (`STR;...`) description. Unset string fields default sensibly. */
typedef struct
{
    const char *mountpoint;     ///< e.g. "BASE1" (required)
    const char *identifier;     ///< source / place identifier, e.g. "Lab roof"
    const char *format_details; ///< RTCM message list, e.g. "1005(1),1006(10)"
    const char *nav_system;     ///< e.g. "GPS" or "GPS+GLO"
    const char *country;        ///< 3-char code, e.g. "USA"
    const char *generator;      ///< producing hardware/software (null -> "PC")
    embed_i32 lat_cdeg;         ///< approximate base latitude in hundredths of a degree, as the source-table has it
    embed_i32 lon_cdeg;         ///< approximate base longitude in hundredths of a degree
    embed_bool nmea_required;   ///< rover must send a GGA (1) or not (0); false for a single-base caster
} NtripMount;

/**
 * @brief Build one NTRIP source-table `STR;...` record (no trailing CRLF) for @p m into @p out.
 * @return bytes written (excluding NUL), or 0 on overflow.
 */
embed_word protocore_ntrip_build_str_record(char *out, embed_word cap, const NtripMount *m);

/**
 * @brief Build a full source-table response: the status/header block, one `STR;...\r\n` per mountpoint,
 *        then `ENDSOURCETABLE\r\n`. The Content-Length (V2) / body length (V1) is computed for you.
 * @return total bytes written (excluding NUL), or 0 on overflow.
 */
embed_word protocore_ntrip_build_sourcetable(char *out, embed_word cap, NtripVersion version, const NtripMount *mounts,
                                             embed_word mount_count);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTRIP_CASTER

#endif // PROTOCORE_NTRIP_CASTER_H
