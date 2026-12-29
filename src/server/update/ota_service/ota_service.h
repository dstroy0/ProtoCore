// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ota_service.h
 * @brief Optional authenticated OTA firmware update (PROTOCORE_ENABLE_OTA).
 *
 * Registers a POST endpoint that streams a firmware image straight into the
 * platform update API via the parser's streaming-body hook
 * (http_parser_set_stream_hooks). Thus the image never has to fit in RAM. On a
 * successful flash the device responds and reboots into the new firmware.
 * Compiled to a no-op stub when PROTOCORE_ENABLE_OTA is 0 or the platform has no updater.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_OTA_SERVICE_H
#define PROTOCORE_OTA_SERVICE_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_OTA && PROTOCORE_HAS_VENDOR_OTA

EMBED_BEGIN_DECLS

/**
 * @brief Register an authenticated streaming OTA endpoint.
 *
 * Call after begin(). The octets of a `POST @p path` with valid HTTP Basic credentials go into the flash as they
 * arrive. On success, the device replies `200` and reboots. A request with no right credentials gets `401`, and a
 * failed one gets `400`.
 *
 * One request writes the image at a time. Another update that starts while it runs gets `503`. The octets of a request
 * with no right credentials never get to the flash. A connection that ends in the middle drops its image.
 *
 * @param path    URL to accept the upload on (e.g. "/update"). Persistent string.
 * @param user    Required HTTP Basic username.
 * @param pass    Required HTTP Basic password.
 *
 * Each credential has 1 to MAX_AUTH_LEN - 1 octets, and the username has no colon. With another one, the call installs
 * no route, and OtaServiceVars::ok is false.
 *
 * @code
 * curl -u admin:s3cret --data-binary @firmware.bin http://<ip>/update
 * @endcode
 */
/** @brief What installing the upload route takes. */
typedef struct
{
    const char *path; ///< URL to accept the upload on (e.g. "/update"); a persistent string
    const char *user; ///< required HTTP Basic username
    const char *pass; ///< required HTTP Basic password
} OtaServiceArgs;

/**
 * @brief The firmware upload route.
 *
 * @var OtaServiceVars::args
 *                                what installing the route takes
 * @var OtaServiceVars::ok
 *                                begin() installed the route
 * @var OtaServiceNs::begin
 *                              install the route and the streaming-body hooks
 */
typedef struct
{
    OtaServiceArgs args;
    embed_bool ok;
} OtaServiceVars;

/** @brief The operands and the outcome. */
extern OtaServiceVars OtaServiceV;

/** @brief The entries. */
typedef struct
{
    void (*const begin)(embed_u8 *work);
} OtaServiceNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in OtaServiceV, or a region of the borrow at a fixed offset.
void protocore_ota_service_begin(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `OtaService.begin(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const OtaServiceNs OtaService __attribute__((unused)) = {
    .begin = protocore_ota_service_begin,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OTA && PROTOCORE_HAS_VENDOR_OTA

#endif // PROTOCORE_OTA_SERVICE_H
