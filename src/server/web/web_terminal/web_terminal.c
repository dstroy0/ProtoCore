// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file web_terminal.c
 * @brief Browser web-serial terminal over WebSocket (PROTOCORE_ENABLE_WEB_TERMINAL).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WEB_TERMINAL

#include "protocore.h"                 // MAX_PATH_LEN, MAX_WS_CONNS, HttpReq, send_text
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/web/web_terminal/web_terminal.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

// Dependency (WEB_TERMINAL requires WEBSOCKET) is enforced centrally in protocore_config.h.

#include "network_drivers/application/web_assets/web_assets.h" // PROTOCORE_TERMINAL_PAGE
#include "shared/mime/mime.h"

// ---------------------------------------------------------------------------
// State (all static / BSS - no heap)
// ---------------------------------------------------------------------------
// All web-terminal state, owned by one instance (internal linkage): the server handle, the
// command callback, the WebSocket path, and which ws slots are terminal browsers. Grouped so
// it is one named owner, unreachable cross-TU. (The route/ws handlers are fixed-signature
// callbacks. Thus they reach this single owner directly.)
typedef struct
{
    TermCommandCb cb;
    char ws_path[MAX_PATH_LEN];
    embed_bool is_client[MAX_WS_CONNS]; // which ws slots are terminal browsers
} WebTerminalCtx;

// Static storage duration zero-initializes every field: cb is null, ws_path is empty, and no slot
// is marked a terminal client until a WebSocket connects.
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define WEB_TERMINAL_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    WEB_TERMINAL_OFF_CTX + EMBED_SIZEOF(WebTerminalCtx) <= PROTOCORE_WEB_TERMINAL_BORROW,
    "PROTOCORE_WEB_TERMINAL_BORROW is short of the module context - raise it in protocore_config.h, which\n"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    WEB_TERMINAL_OFF_CTX % EMBED_ALIGNOF(WebTerminalCtx) == 0,
    "WEB_TERMINAL_OFF_CTX is not a multiple of alignof(WebTerminalCtx) - WEB_TERMINAL_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define WEB_TERMINAL_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const WebTerminalCtx *)(const void *)((w) + WEB_TERMINAL_OFF_CTX),                          \
        default: (WebTerminalCtx *)(void *)((w) + WEB_TERMINAL_OFF_CTX))

// ---- internal route handlers ----------------------------------------------

static void term_page_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    // This route only exists once protocore_web_terminal_begin() installed it. Thus there is nothing to
    // test: the handler running IS the proof the service started.
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_HTML, PROTOCORE_TERMINAL_PAGE);
}

static void term_ws_connect(embed_u8 ws_id)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    embed_u8 *work = protocore_web_terminal_span();
    // ws_id always addresses a real pool slot: the WebSocket layer numbers ws_pool[i].ws_id = i for
    // i < MAX_WS_CONNS and dispatches every route callback as cb(ws->ws_id). Thus the bound check
    // cannot fail. Same reasoning for the ws_id checks in term_ws_message / term_ws_close below.
    if (ws_id < MAX_WS_CONNS)
    {
        WEB_TERMINAL_CTX(work)->is_client[ws_id] = EMBED_TRUE;
    }
    // As in term_page_handler: this handler is only reachable once begin() registered the route.
    ws_send_text(ws_id, "ProtoCore terminal ready\n");
}

static void term_ws_message(embed_u8 ws_id)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    embed_u8 *work = protocore_web_terminal_span();
    // Branch-excluded for the ws_id bound only (see term_ws_connect); the cb arms are both
    // exercised by the suite (with and without a registered command callback).
    if (WEB_TERMINAL_CTX(work)->cb && ws_id < MAX_WS_CONNS)
    {
        WsV.ws_id = ws_id;
        Ws.payload_of(protocore_ws_span());
        WEB_TERMINAL_CTX(work)->cb(WsV.text, ws_id);
    }
}

static void term_ws_close(embed_u8 ws_id)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    embed_u8 *work = protocore_web_terminal_span();
    if (ws_id < MAX_WS_CONNS)
    {
        WEB_TERMINAL_CTX(work)->is_client[ws_id] = EMBED_FALSE;
    }
}

// ---- public API -----------------------------------------------------------

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_WEB_TERMINAL_BORROW persistent bytes
} WebTerminalOwnCtx;
static WebTerminalOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(web_terminal_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_WEB_TERMINAL_BORROW));
LocusCarcerum(web_terminal_span_site, MMGR_MAXIMUM_SECURITY(web_terminal_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_web_terminal_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&web_terminal_span_site.web_terminal_span_cells,
                                                                 PROTOCORE_WEB_TERMINAL_BORROW);
    }
    return s_own.borrow;
}

void protocore_web_terminal_begin(embed_u8 *work)
{
    (void)work;
    const char *path = WebTerminalV.begin_args.path;

    for (embed_u8 i = 0; i < MAX_WS_CONNS; i++)
    {
        WEB_TERMINAL_CTX(work)->is_client[i] = EMBED_FALSE;
    }

    if (!path || !path[0])
    {
        path = "/terminal";
    }
    char *const sb_ws_path_buf = WEB_TERMINAL_CTX(work)->ws_path;
    const embed_word sb_ws_path_cap = EMBED_SIZEOF(WEB_TERMINAL_CTX(work)->ws_path);
    embed_word sb_ws_path = 0;
    sb_ws_path = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_ws_path_buf, .cap = sb_ws_path_cap,
                            .at = sb_ws_path, .text = path);
    sb_ws_path = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_ws_path_buf, .cap = sb_ws_path_cap,
                            .at = sb_ws_path, .text = "/ws");
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_ws_path_buf, .cap = sb_ws_path_cap, .at = sb_ws_path) ==
        0)
    {
        WEB_TERMINAL_CTX(work)->ws_path[0] = '\0';
    }

    on_http(path, HTTP_GET, term_page_handler);
    on_ws(WEB_TERMINAL_CTX(work)->ws_path, term_ws_connect, term_ws_message, term_ws_close);
}

void protocore_web_terminal_on_command(embed_u8 *work)
{
    (void)work;
    TermCommandCb cb = WebTerminalV.on_command_args.cb;

    WEB_TERMINAL_CTX(work)->cb = cb;
}

void protocore_web_terminal_print(embed_u8 *work)
{
    (void)work;
    const char *s = WebTerminalV.print_args.s;

    if (!s)
    {
        return;
    }
    for (embed_u8 i = 0; i < MAX_WS_CONNS; i++)
    {
        if (WEB_TERMINAL_CTX(work)->is_client[i])
        {
            WsV.ws_id = i;
            Ws.active(protocore_ws_span());
            if (WsV.ok)
            {
                ws_send_text(i, s);
            }
        }
    }
}

void protocore_web_terminal_println(embed_u8 *work)
{
    (void)work;
    const char *s = WebTerminalV.println_args.s;

    // The line borrows its bytes, and gives them back after the print. The print operand then names no text.
    char *const buf = (char *)protocore_plain_guard()->temporary_buf_alloc(TERM_TX_BUF_SIZE, protocore_plain_owner());
    if (buf == EMBED_NULL)
    {
        return;
    }
    embed_word sb_buf = 0;
    sb_buf = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = TERM_TX_BUF_SIZE, .at = sb_buf,
                        .text = s ? s : "");
    sb_buf =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = buf, .cap = TERM_TX_BUF_SIZE, .at = sb_buf, .text = "\n");
    // The print reads the text to its terminator. Thus the terminator goes in before the print.
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = buf, .cap = TERM_TX_BUF_SIZE, .at = sb_buf) == 0)
    {
        buf[0] = '\0';
    }
    WebTerminalV.print_args.s = buf;
    protocore_web_terminal_print(work);
    WebTerminalV.print_args.s = EMBED_NULL;
    protocore_plain_guard()->buf_release(buf, protocore_plain_owner());
}

void protocore_web_terminal_client_count(embed_u8 *work)
{
    (void)work;
    WebTerminalV.value = 0;

    embed_u8 n = 0;
    for (embed_u8 i = 0; i < MAX_WS_CONNS; i++)
    {
        if (WEB_TERMINAL_CTX(work)->is_client[i])
        {
            WsV.ws_id = i;
            Ws.active(protocore_ws_span());
            if (WsV.ok)
            {
                n++;
            }
        }
    }
    WebTerminalV.value = n;
    return;
}

/** @brief The operands and the outcome. */
WebTerminalVars WebTerminalV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WEB_TERMINAL
