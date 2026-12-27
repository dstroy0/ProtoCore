// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dashboard_routes.c
 * @brief The dashboard's route callbacks: the page, the layout JSON, the value stream, and the
 *        inbound control socket. See dashboard.h.
 *
 * Only the callbacks live here. The dispatcher sets their signatures. Thus they hold no state, and they reach the
 * module through its namespace. The entries that register them are in
 * dashboard.c with the rest of the surface. Thus the whole namespace is one initializer.
 */

#include "server/web/dashboard/dashboard.h"

#if PROTOCORE_ENABLE_DASHBOARD

// The dashboard needs SSE. The check of that need is in protocore_config.h.

#include "network_drivers/application/web_assets/web_assets.h" // PROTOCORE_DASHBOARD_PAGE
#include "protocore.h"
#include "server/core/worker/worker.h" // the temporary cells of the plaintext cellblock
#include "shared/mime/mime.h"
EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_WEBSOCKET
#include "network_drivers/presentation/http/websocket/websocket.h" // ws_pool for inbound control messages
#endif

void dash_page_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    // No instance test: a handler only runs because begin() registered its route.
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_HTML, PROTOCORE_DASHBOARD_PAGE);
}

// The layout JSON goes into a temporary cell, and the handler gives the cell back before it returns. A pool with no
// room answers 503 (RFC 9110 sec 15.6.4). A layout that does not fit the cell answers 500 (RFC 9110 sec 15.6.1).
void dash_layout_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    char *const buf =
        (char *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_DASHBOARD_JSON_BUF, protocore_plain_owner());
    if (!buf)
    {
        send_text(slot_id, 503, PROTOCORE_MIME_TEXT_PLAIN, "Service Unavailable");
        return;
    }
    DashboardV.layout_json_args.out = buf;
    DashboardV.layout_json_args.cap = PROTOCORE_DASHBOARD_JSON_BUF;
    Dashboard.layout_json(protocore_dashboard_span());
    DashboardV.layout_json_args.out = EMBED_NULL;
    if (DashboardV.value > 0)
    {
        send_text(slot_id, 200, PROTOCORE_MIME_JSON, buf);
    }
    else
    {
        send_text(slot_id, 500, PROTOCORE_MIME_TEXT_PLAIN, "Internal Server Error");
    }
    protocore_plain_guard()->buf_release(buf, protocore_plain_owner());
}

// Seed a new subscriber with the latest readings. The JSON goes into a temporary cell, and the call gives the cell
// back before it returns. With a pool that has no room, the subscriber gets the next publish and no seed.
void dash_sse_connect(embed_u8 protocore_sse_id)
{
    char *const buf =
        (char *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_DASHBOARD_JSON_BUF, protocore_plain_owner());
    if (!buf)
    {
        return;
    }
    DashboardV.values_json_args.out = buf;
    DashboardV.values_json_args.cap = PROTOCORE_DASHBOARD_JSON_BUF;
    Dashboard.values_json(protocore_dashboard_span());
    DashboardV.values_json_args.out = EMBED_NULL;
    if (DashboardV.value > 0)
    {
        protocore_sse_send(protocore_sse_id, buf, EMBED_NULL, EMBED_NULL);
    }
    protocore_plain_guard()->buf_release(buf, protocore_plain_owner());
}

#if PROTOCORE_ENABLE_WEBSOCKET
void dash_ws_connect(embed_u8 ws_id)
{
    (void)ws_id;
}
void dash_ws_message(embed_u8 ws_id)
{
    // Control widgets send {"k":"<key>","v":<num>}; parse + dispatch to the callback.
    if (ws_id < MAX_WS_CONNS)
    {
        WsV.ws_id = ws_id;
        Ws.payload_of(protocore_ws_span());
        DashboardV.dispatch_control_args.msg = WsV.text;
        Dashboard.dispatch_control(protocore_dashboard_span());
    }
}
void dash_ws_close(embed_u8 ws_id)
{
    (void)ws_id;
}
#endif

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DASHBOARD
