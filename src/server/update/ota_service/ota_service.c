// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ota_service.c
 * @brief Authenticated streaming OTA firmware update (PROTOCORE_ENABLE_OTA).
 */

#include "server/update/ota_service/ota_service.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/clock/clock.h" // pcdelay

#if PROTOCORE_ENABLE_OTA && PROTOCORE_HAS_VENDOR_OTA

static embed_u8 base64_work[16]; // the borrow an entry takes; Base64 never reads it

#include "network_drivers/presentation/codec/base64/base64.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "protocore.h"
#include "shared/mime/mime.h"

EMBED_BEGIN_DECLS

// All OTA-service state, owned by one instance (internal linkage): the server handle, the
// route path, the Basic-auth credentials, and the per-upload flags (one upload at a time on
// this single-task device). Grouped so it is one named owner, unreachable cross-TU.
typedef struct
{
    const char *path;
    char user[MAX_AUTH_LEN];
    char pass[MAX_AUTH_LEN];
    embed_bool authed; ///< Credentials validated for the current upload.
    embed_bool active; ///< The platform opened an image write for the current upload.
    embed_bool error;  ///< A write failed during the current upload.
} OtaCtx;
static OtaCtx s_ota;

/// @brief Validate the request's HTTP Basic credentials against s_ota.user/s_ota.pass.
static embed_bool ota_check_auth(HttpReq *req)
{
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Authorization");
    const char *h = http_parser_text;
    if (!h || !EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = h, .other = "Basic ", .cap = 6, .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }

    embed_u8 decoded[MAX_AUTH_LEN * 2 + 2];
    Base64V.decode_args.src = h + 6;
    Base64V.decode_args.dst = decoded;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(decoded) - 1;
    Base64.decode(base64_work);
    embed_word n = Base64V.n;
    if (n == 0)
    {
        return EMBED_FALSE;
    }
    decoded[n] = '\0';

    const char *colon =
        (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = decoded, .bytes = n, .val = (embed_u8)':');
    if (!colon)
    {
        return EMBED_FALSE;
    }
    embed_word ulen = (embed_word)(colon - (const char *)decoded);
    const char *pass = colon + 1;
    return (ulen == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_ota.user, .cap = EMBED_SIZEOF(s_ota.user))) &&
           (EMBED_CALL(memor.cmp, MemoriaCfg, .src = decoded, .other = s_ota.user, .bytes = ulen) == 0) &&
           EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = pass, .other = s_ota.pass, .cap = EMBED_SIZEOF(s_ota.pass),
                      .ci = EMBED_FALSE);
}

/// @brief Stream-begin hook: accept POST @p s_ota.path, and open an image write if authorized.
static embed_bool ota_stream_begin(HttpReq *req)
{
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "POST", .cap = EMBED_SIZEOF("POST"),
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    if (!s_ota.path || !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->path, .other = s_ota.path,
                                   .cap = MAX_PATH_LEN, .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }

    s_ota.authed = ota_check_auth(req);
    s_ota.active = EMBED_FALSE;
    s_ota.error = EMBED_FALSE;
    if (s_ota.authed)
    {
        if (protocore_platform_ota_begin())
        {
            s_ota.active = EMBED_TRUE;
        }
        else
        {
            s_ota.error = EMBED_TRUE;
        }
    }
    // Stream regardless so the body is consumed and the route handler can reply;
    // when unauthorized/!active the data hook simply discards.
    return EMBED_TRUE;
}

/// @brief Stream-data hook: write one chunk of the image.
static void ota_stream_data(HttpReq *req, const embed_u8 *data, embed_word len)
{
    (void)req; // a single OTA image streams at a time
    if (s_ota.authed && s_ota.active && !s_ota.error)
    {
        if (!protocore_platform_ota_write(data, len))
        {
            s_ota.error = EMBED_TRUE;
        }
    }
}

/// @brief HttpRoute handler (runs at PARSE_COMPLETE): finalize and reply, then reboot.
static void ota_handle(embed_u8 slot_id, HttpReq *req)
{
    if (!req->body_streaming)
    {
        send_text(slot_id, 400, PROTOCORE_MIME_TEXT_PLAIN, "POST a raw firmware image");
        return;
    }
    if (!s_ota.authed)
    {
        send_text(slot_id, 401, PROTOCORE_MIME_TEXT_PLAIN, "Unauthorized");
        return;
    }
    embed_bool ok = s_ota.active && !s_ota.error && protocore_platform_ota_end();
    if (!ok)
    {
        if (s_ota.active)
        {
            protocore_platform_ota_abort();
        }
        send_text(slot_id, 400, PROTOCORE_MIME_TEXT_PLAIN, "Update failed");
        return;
    }
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_PLAIN, "OK - rebooting");
    pcdelay(150); // let the response flush before the reboot
    protocore_platform_restart();
}

void protocore_ota_service_begin(embed_u8 *work)
{
    (void)work;
    const char *path = OtaServiceV.args.path;
    const char *user = OtaServiceV.args.user;
    const char *pass = OtaServiceV.args.pass;

    s_ota.path = path;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_ota.user, .src = user ? user : "",
               .cap = EMBED_SIZEOF(s_ota.user));
    s_ota.user[EMBED_SIZEOF(s_ota.user) - 1] = '\0';
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_ota.pass, .src = pass ? pass : "",
               .cap = EMBED_SIZEOF(s_ota.pass));
    s_ota.pass[EMBED_SIZEOF(s_ota.pass) - 1] = '\0';

    HttpParser.set_stream_hooks(protocore_http_parser_span(), ota_stream_begin, ota_stream_data, EMBED_NULL);
    on_http(path, HTTP_POST, ota_handle);
}

/** @brief The operands and the outcome. */
OtaServiceVars OtaServiceV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OTA && PROTOCORE_HAS_VENDOR_OTA
