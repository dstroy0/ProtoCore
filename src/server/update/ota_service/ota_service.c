// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ota_service.c
 * @brief Authenticated streaming OTA firmware update (PROTOCORE_ENABLE_OTA).
 */

#include "server/update/ota_service/ota_service.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/base64/base64.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "protocore.h"
#include "server/clock/clock.h" // pcdelay
#include "shared/mime/mime.h"
#include "shared/octets/octets.h"
#include "src/common.h" // The compare in constant time (span.eq).

#if PROTOCORE_ENABLE_OTA && PROTOCORE_HAS_VENDOR_OTA

static embed_u8 base64_work[16]; // the borrow an entry takes; Base64 never reads it

EMBED_BEGIN_DECLS

// The state of the update route, in one owner of internal linkage. The device has one open image. Thus one request owns
// it, and the octets of each other request never get to it.
typedef struct
{
    const char *path; ///< the route, or EMBED_NULL before the install
    char user[MAX_AUTH_LEN];
    char pass[MAX_AUTH_LEN];
    const HttpReq *writer; ///< the request whose octets go into the open image, or EMBED_NULL
    embed_bool error;      ///< a write of that request failed
} OtaCtx;
static OtaCtx s_ota;

// The Basic credentials of the request are those of the route (RFC 7617 sec 2). The compare of each part takes the same
// time for each wrong one of the right length. An octet of zero inside the password does not end it.
static embed_bool ota_check_auth(const HttpReq *req)
{
    const char *const h = HttpParser.get_header(protocore_http_parser_span(), req, "Authorization");
    // RFC 9110 sec 11.1: "It uses a case-insensitive token to identify the authentication scheme".
    if (!h || !EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = h, .other = "Basic ", .cap = 6, .ci = EMBED_TRUE))
    {
        return EMBED_FALSE;
    }

    embed_u8 decoded[MAX_AUTH_LEN * 2 + 2];
    Base64V.decode_args.src = h + 6;
    Base64V.decode_args.dst = decoded;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(decoded);
    Base64.decode(base64_work);
    const embed_word n = Base64V.n;
    const embed_u8 *const colon = protocore_octet_find(decoded, n, (embed_u8)':');
    if (!colon)
    {
        return EMBED_FALSE;
    }
    const embed_word ulen = (embed_word)(colon - decoded); // explicit cast: the colon is inside the octets
    const embed_word plen = n - ulen - 1u;
    const embed_bool user_ok =
        (embed_bool)(ulen == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_ota.user, .cap = MAX_AUTH_LEN) &&
                     span.eq(decoded, (const embed_u8 *)s_ota.user, ulen)); // explicit cast: the octets of the text
    const embed_bool pass_ok =
        (embed_bool)(plen == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_ota.pass, .cap = MAX_AUTH_LEN) &&
                     span.eq(colon + 1, (const embed_u8 *)s_ota.pass, plen)); // explicit cast: the octets of the text
    return (embed_bool)(user_ok && pass_ok);
}

// Drop the open image, when there is one.
static void ota_image_drop(void)
{
    if (s_ota.writer != EMBED_NULL)
    {
        protocore_platform_ota_abort();
        s_ota.writer = EMBED_NULL;
    }
}

// The begin hook of a body: take each POST to the route. The request gets the image when its credentials are right and
// no other request writes one. The hook takes the body of each other request too, and drops it. Thus the handler can
// answer.
static embed_bool ota_stream_begin(HttpReq *req) // NOSONAR(c:S995): the type of the hook has this parameter
{
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "POST", .cap = EMBED_SIZEOF("POST"),
                    .ci = EMBED_FALSE) ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->path, .other = s_ota.path, .cap = MAX_PATH_LEN,
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    const embed_bool taken = (embed_bool)(s_ota.writer != EMBED_NULL && s_ota.writer->body_streaming);
    if (taken || !ota_check_auth(req))
    {
        return EMBED_TRUE;
    }
    ota_image_drop(); // a request that ended with no answer can leave its image open
    if (protocore_platform_ota_begin())
    {
        s_ota.writer = req;
        s_ota.error = EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// The data hook: write one part of the image. Only the request that owns the image writes.
static void ota_stream_data(HttpReq *req, const embed_u8 *data,
                            embed_word len) // NOSONAR(c:S995): the type of the hook has this parameter
{
    if (req == s_ota.writer && !s_ota.error && !protocore_platform_ota_write(data, len))
    {
        s_ota.error = EMBED_TRUE;
    }
}

// The abort hook: the connection of a request ended before its body did.
static void ota_stream_abort(HttpReq *req) // NOSONAR(c:S995): the type of the hook has this parameter
{
    if (req == s_ota.writer)
    {
        ota_image_drop();
    }
}

// The route handler, behind the whole body: end the image, answer, and start again.
static void ota_handle(embed_u8 slot_id, HttpReq *req)
{
    if (!req->body_streaming)
    {
        send_text(slot_id, 400, PROTOCORE_MIME_TEXT_PLAIN, "POST a raw firmware image");
        return;
    }
    if (!ota_check_auth(req))
    {
        // RFC 9110 sec 15.5.2: "The server generating a 401 response MUST send a WWW-Authenticate header field".
        proto_add_response_header(slot_id, "WWW-Authenticate", "Basic realm=\"update\"");
        send_text(slot_id, 401, PROTOCORE_MIME_TEXT_PLAIN, "Unauthorized");
        return;
    }
    if (req != s_ota.writer)
    {
        send_text(slot_id, 503, PROTOCORE_MIME_TEXT_PLAIN,
                  "No image to write: another update runs, or the flash refused");
        return;
    }
    if (s_ota.error)
    {
        ota_image_drop();
        send_text(slot_id, 400, PROTOCORE_MIME_TEXT_PLAIN, "Update failed");
        return;
    }
    // The end closes the image, also one that is not valid.
    s_ota.writer = EMBED_NULL;
    if (!protocore_platform_ota_end())
    {
        send_text(slot_id, 400, PROTOCORE_MIME_TEXT_PLAIN, "Update failed");
        return;
    }
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_PLAIN, "OK - rebooting");
    pcdelay(150); // let the response flush before the reboot
    protocore_platform_restart();
}

// Copy a credential that has one octet or more and fits its buffer. A cut one would be another credential.
static embed_bool credential_take(char *out, const char *text)
{
    const embed_word length =
        (text != EMBED_NULL) ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MAX_AUTH_LEN) : 0u;
    if (length == 0u || length >= MAX_AUTH_LEN)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = out, .src = text, .cap = MAX_AUTH_LEN);
    return EMBED_TRUE;
}

void protocore_ota_service_begin(embed_u8 *work) // NOSONAR(c:S995): each entry has this parameter
{
    (void)work;
    const char *const path = OtaServiceV.args.path;
    // RFC 7617 sec 2: "a user-id containing a colon character is invalid", because the first colon ends the user-id.
    OtaServiceV.ok = (embed_bool)(path != EMBED_NULL && credential_take(s_ota.user, OtaServiceV.args.user) &&
                                  credential_take(s_ota.pass, OtaServiceV.args.pass) &&
                                  EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = s_ota.user, .cap = MAX_AUTH_LEN,
                                             .byte = (embed_u8)':') == EMBED_NULL);
    if (!OtaServiceV.ok)
    {
        return;
    }
    ota_image_drop();
    s_ota.path = path;
    HttpParser.set_stream_hooks(protocore_http_parser_span(), ota_stream_begin, ota_stream_data, ota_stream_abort);
    on_http(path, HTTP_POST, ota_handle);
}

/** @brief The operands and the outcome. */
OtaServiceVars OtaServiceV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OTA && PROTOCORE_HAS_VENDOR_OTA
