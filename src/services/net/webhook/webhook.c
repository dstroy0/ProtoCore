// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file webhook.c
 * @brief The IFTTT Maker target URI and JSON content builders, and the POST that sends them.
 *
 * The builders are pure: they write the region of the caller and read nothing else. The send gives
 * the target URI (RFC 9110 sec 7.1) and the content (RFC 9110 sec 6.4) to the outbound HTTP client.
 * It sends them as a POST (RFC 9110 sec 9.3.3) of type application/json (RFC 9110 sec 8.3). It
 * reports the status code that comes back (RFC 9110 sec 15.1). No IETF standard defines the webhook
 * pattern itself.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WEBHOOK

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: bounded length, no stdlib
#include "memoria_operor/memoria_operor.h"       // memor.cpy
#include "services/net/webhook/webhook.h"
#include "verba_scribo/verba_scribo.h" // verba_scribo: the bounded frame builder that makes the URI

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_HTTP_CLIENT
#include "services/net/http_client/http_client.h"
#endif
#include "shared/mime/mime.h" // PROTOCORE_MIME_JSON: the Content-Type of a POST (RFC 9110 sec 8.3).
// The two fixed path segments of the Maker target URI, with the event and the key between them
// (RFC 3986 sec 3.3).
#define PROTOCORE_IFTTT_MAKER_ROOT "https://maker.ifttt.com/trigger/"
#define PROTOCORE_IFTTT_MAKER_KEY_SEG "/with/key/"

// The frames a trigger builds into, on its own stack.
#define PROTOCORE_WEBHOOK_URI_CAP 160u
#define PROTOCORE_WEBHOOK_CONTENT_CAP 256u

// Append the NUL-terminated s at *pos, terminator included in the bound. Leaves the region
// untouched and reports false when the whole string would not fit.
static embed_bool json_append(char *out, embed_word cap, embed_word *pos, const char *s)
{
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = cap + 1);
    if (*pos + n >= cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + *pos, .src = s, .bytes = n);
    *pos += n;
    out[*pos] = '\0';
    return EMBED_TRUE;
}

// Append s as the body of a JSON string. Put a reverse solidus before each quotation mark and each
// reverse solidus (RFC 8259 sec 7). Copy each other octet as it is.
static embed_bool json_append_escaped(char *out, embed_word cap, embed_word *pos, const char *s)
{
    for (; *s; s++)
    {
        char c = *s;
        if (c == '"' || c == '\\')
        {
            if (*pos + 2 >= cap)
            {
                return EMBED_FALSE;
            }
            out[(*pos)++] = '\\';
            out[(*pos)++] = c;
        }
        else
        {
            if (*pos + 1 >= cap)
            {
                return EMBED_FALSE;
            }
            out[(*pos)++] = c;
        }
        out[*pos] = '\0';
    }
    return EMBED_TRUE;
}

// Build "https://maker.ifttt.com/trigger/<event>/with/key/<key>" into the build region: an https
// URI (RFC 9110 sec 4.2.2) whose last two segments are the event and the key.
void protocore_webhook_ifttt_url(const embed_u8 *work)
{
    (void)work;
    char *out = WebhookV.build.out;
    const embed_word cap = WebhookV.build.cap;
    const char *event = WebhookV.ifttt.event;
    const char *key = WebhookV.ifttt.key;

    WebhookV.n = 0;
    if (!out || cap == 0 || !event || !key)
    {
        if (out && cap)
        {
            out[0] = '\0';
        }
        return;
    }
    embed_word sb_uri = 0;
    sb_uri = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_uri,
                        .text = PROTOCORE_IFTTT_MAKER_ROOT);
    sb_uri = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_uri, .text = event);
    sb_uri = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_uri,
                        .text = PROTOCORE_IFTTT_MAKER_KEY_SEG);
    sb_uri = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_uri, .text = key);
    const int w = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_uri);
    // The builder is the overflow signal: it refuses the frame and not truncating. Thus there is
    // no would-be length to compare against cap.
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_uri))
    {
        out[0] = '\0';
        return;
    }
    WebhookV.n = w;
}

// Build the object {"value1":..,"value2":..,"value3":..} into the build region: begin-object,
// members separated by a value-separator, end-object (RFC 8259 sec 4). A EMBED_NULL value omits its
// member. Thus three NULLs yield {}.
void protocore_webhook_ifttt_payload(const embed_u8 *work)
{
    (void)work;
    char *out = WebhookV.build.out;
    const embed_word cap = WebhookV.build.cap;
    const char *const names[3] = {"value1", "value2", "value3"};
    const char *const vals[3] = {WebhookV.ifttt.value1, WebhookV.ifttt.value2, WebhookV.ifttt.value3};

    WebhookV.n = 0;
    if (!out || cap == 0)
    {
        return;
    }
    out[0] = '\0';
    embed_word pos = 0;
    embed_bool ok = json_append(out, cap, &pos, "{");
    embed_bool first = EMBED_TRUE;
    for (int i = 0; i < 3; i++)
    {
        if (!ok)
        {
            break;
        }
        if (!vals[i])
        {
            continue;
        }
        // The test above stops the loop when ok is false. Thus ok is true at this point.
        if (!first)
        {
            ok = json_append(out, cap, &pos, ",");
        }
        first = EMBED_FALSE;
        ok = ok && json_append(out, cap, &pos, "\"");
        ok = ok && json_append(out, cap, &pos, names[i]);
        ok = ok && json_append(out, cap, &pos, "\":\"");
        ok = ok && json_append_escaped(out, cap, &pos, vals[i]);
        ok = ok && json_append(out, cap, &pos, "\"");
    }
    ok = ok && json_append(out, cap, &pos, "}");
    if (!ok)
    {
        out[0] = '\0';
        return;
    }
    WebhookV.n = (int)pos;
}

#if PROTOCORE_ENABLE_HTTP_CLIENT

// POST the content to the target URI (RFC 9110 sec 9.3.3), typed application/json
// (RFC 9110 sec 8.3), its length measured for the Content-Length the client sends
// (RFC 9110 sec 8.6). Reports the status code (RFC 9110 sec 15.1) or a negative transport error.
void protocore_webhook_post(const embed_u8 *work)
{
    (void)work;
    const char *target_uri = WebhookV.request.target_uri;
    const char *content = WebhookV.request.content;
    if (!target_uri || !content)
    {
        WebhookV.i32 = (int)HTTP_CLIENT_ERR_URL;
        return;
    }
    HttpClientV.target.url = target_uri;
    HttpClientV.request.content_type = PROTOCORE_MIME_JSON;
    HttpClientV.request.body = (const embed_u8 *)content;
    HttpClientV.request.body_len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = content, .cap = PROTOCORE_HTTP_CLIENT_BUF_SIZE);
    // The borrow of the HTTP client, and not the one of this module, as oauth2.c post_and_parse does.
    HttpClient.post(protocore_http_client_span());
    // Explicit cast keeps each value, because int has 32 bits on each target that links a network stack
    WebhookV.i32 = (int)HttpClientV.status;
}

#else // no outbound HTTP client in this build

// The build cannot send. Thus each POST reports -1 and makes no request.
void protocore_webhook_post(const embed_u8 *work)
{
    (void)work;
    WebhookV.i32 = -1;
}

#endif // PROTOCORE_ENABLE_HTTP_CLIENT

// Build the target URI and the object into this call's own frames, then POST them. A build that
// does not fit reports -1 and sends nothing. The frames die at return. Thus the handle stops naming
// them before the call ends.
void protocore_webhook_ifttt_trigger(const embed_u8 *work)
{
    char uri[PROTOCORE_WEBHOOK_URI_CAP];
    char content[PROTOCORE_WEBHOOK_CONTENT_CAP];

    WebhookV.build.out = uri;
    WebhookV.build.cap = EMBED_SIZEOF(uri);
    protocore_webhook_ifttt_url(work);
    if (WebhookV.n == 0)
    {
        WebhookV.build.out = EMBED_NULL;
        WebhookV.i32 = -1;
        return;
    }
    WebhookV.build.out = content;
    WebhookV.build.cap = EMBED_SIZEOF(content);
    protocore_webhook_ifttt_payload(work);
    if (WebhookV.n == 0)
    {
        WebhookV.build.out = EMBED_NULL;
        WebhookV.i32 = -1;
        return;
    }
    WebhookV.request.target_uri = uri;
    WebhookV.request.content = content;
    protocore_webhook_post(work);
    WebhookV.request.target_uri = EMBED_NULL;
    WebhookV.request.content = EMBED_NULL;
    WebhookV.build.out = EMBED_NULL;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
WebhookVars WebhookV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WEBHOOK
