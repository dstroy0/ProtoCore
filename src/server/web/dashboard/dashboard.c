// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dashboard.c
 * @brief Dashboard widget table + JSON serializers (PROTOCORE_ENABLE_DASHBOARD).
 *
 * It owns the widget table and the value array. It writes them as the layout JSON and the values JSON of the page,
 * and it registers the routes that serve them. The serializers have no side effect, and the suite tests them
 * directly. The route callbacks that begin() installs are in dashboard_routes.c, which holds no state.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DASHBOARD

#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/web/dashboard/dashboard.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"                 // on_http / on_sse / on_ws: the tables the begin entry installs on
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

// The white space octets that a control message can have around its name separator (RFC 8259 sec 2): the space and
// the horizontal tab. The NUL ends the set.
static const char kControlGap[] = " \t";

// The quotation mark alone. The NUL ends the set.
static const char kQuote[] = "\"";

// The octets of the key of one control message, with its terminator.
#define DASHBOARD_CONTROL_KEY_LEN 32u

// All dashboard state, in one instance with internal linkage. It has the widget table, the value of each widget, and
// the inbound-control callback. Thus the state has one named owner, and no other translation unit can reach it.
typedef struct
{
    const protocore_widget *widgets;
    uint8_t count;
    float values[PROTOCORE_DASHBOARD_MAX_WIDGETS];
    protocore_control_cb control_cb;
    // True after begin() registers the routes. A route handler cannot run before that, because begin() registers it.
    // The application calls publish() on its own schedule. Thus a publish can come first.
    embed_bool started;
    char stream_path[MAX_PATH_LEN];
#if PROTOCORE_ENABLE_WEBSOCKET
    char ws_path[MAX_PATH_LEN];
#endif
} DashboardCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define DASHBOARD_OFF_CTX 0u
static_assert(DASHBOARD_OFF_CTX + sizeof(DashboardCtx) <= PROTOCORE_DASHBOARD_BORROW,
              "PROTOCORE_DASHBOARD_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(
    DASHBOARD_OFF_CTX % _Alignof(DashboardCtx) == 0,
    "DASHBOARD_OFF_CTX is not a multiple of alignof(DashboardCtx) - DASHBOARD_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define DASHBOARD_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const DashboardCtx *)(const void *)((w) + DASHBOARD_OFF_CTX),                                \
        default: (DashboardCtx *)(void *)((w) + DASHBOARD_OFF_CTX))

static const char *widget_type_name(protocore_widget_type t)
{
    switch (t)
    {
    case PROTOCORE_WIDGET_GAUGE:
        return "gauge";
    case PROTOCORE_WIDGET_BAR:
        return "bar";
    case PROTOCORE_WIDGET_SPARKLINE:
        return "sparkline";
    case PROTOCORE_WIDGET_CHART:
        return "chart";
    case PROTOCORE_WIDGET_BUTTON:
        return "button";
    case PROTOCORE_WIDGET_TOGGLE:
        return "toggle";
    case PROTOCORE_WIDGET_SLIDER:
        return "slider";
    default:
        return "value";
    }
}

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_DASHBOARD_BORROW persistent bytes
} DashboardOwnCtx;
static DashboardOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(dashboard_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DASHBOARD_BORROW));
LocusCarcerum(dashboard_span_site, MMGR_MINIMUM_SECURITY(dashboard_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_dashboard_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&dashboard_span_site.dashboard_span_cells,
                                                             PROTOCORE_DASHBOARD_BORROW);
    }
    return s_own.span;
}

void protocore_dashboard_configure(uint8_t *work);
void protocore_dashboard_parse_control(const uint8_t *work);
void protocore_dashboard_values_json(uint8_t *work);

void protocore_dashboard_configure(uint8_t *work)
{
    const protocore_widget *widgets = DashboardV.configure_args.widgets;
    uint8_t count = DashboardV.configure_args.count;

    DASHBOARD_CTX(work)->widgets = widgets;
    DASHBOARD_CTX(work)->count = count;
    if (count > PROTOCORE_DASHBOARD_MAX_WIDGETS)
    {
        DASHBOARD_CTX(work)->count = PROTOCORE_DASHBOARD_MAX_WIDGETS;
    }
    // The IEEE 754 encoding of +0.0 has all bits zero. Thus a zero fill sets each reading to 0.0f.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = DASHBOARD_CTX(work)->values, .val = 0u,
               .bytes = sizeof(DASHBOARD_CTX(work)->values));
}

void protocore_dashboard_set(uint8_t *work)
{
    const char *key = DashboardV.set_args.key;
    float value = DashboardV.set_args.value;

    if (!key || !DASHBOARD_CTX(work)->widgets)
    {
        DashboardV.ok = EMBED_FALSE;
        return;
    }
    for (uint8_t i = 0; i < DASHBOARD_CTX(work)->count; i++)
    {
        if (DASHBOARD_CTX(work)->widgets[i].key &&
            EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = DASHBOARD_CTX(work)->widgets[i].key, .other = key,
                       .cap = MAX_KEY_LEN, .ci = EMBED_FALSE))
        {
            DASHBOARD_CTX(work)->values[i] = value;
            DashboardV.ok = EMBED_TRUE;
            return;
        }
    }
    DashboardV.ok = EMBED_FALSE;
}

// The layout is a JSON array of widget objects. The values document is one flat object of key and number pairs. Each
// document opens, writes one frame for each widget, and closes. The first field of each frame is the comma between
// items. The item index selects it, and !!i is 0 or 1. Thus the separator comes from a table, with no branch.
static const char *const PROTOCORE_JSON_SEP[2] = {"", ","};

static const mmgr_field DASH_ARRAY_OPEN[] = {{MMGR_FK_LIT, 0, 1, "["}, MMGR_END};
static const mmgr_field DASH_ARRAY_CLOSE[] = {{MMGR_FK_LIT, 0, 1, "]"}, MMGR_END};
static const mmgr_field DASH_WIDGET[] = {
    MMGR_STR,                           // "," from the second widget on
    {MMGR_FK_LIT, 0, 8, "{\"type\":"},  //
    MMGR_JSON,                          // type name
    {MMGR_FK_LIT, 0, 9, ",\"label\":"}, //
    MMGR_JSON,                          //
    {MMGR_FK_LIT, 0, 7, ",\"key\":"},   //
    MMGR_JSON,                          //
    {MMGR_FK_LIT, 0, 7, ",\"min\":"},   //
    {MMGR_FK_G, 0, 0, NULL},            // width 0 == 6 significant digits, the %g default
    {MMGR_FK_LIT, 0, 7, ",\"max\":"},   //
    {MMGR_FK_G, 0, 0, NULL},            //
    {MMGR_FK_LIT, 0, 8, ",\"unit\":"},  //
    MMGR_JSON,                          //
    {MMGR_FK_LIT, 0, 1, "}"},           //
    MMGR_END,
};

static const mmgr_field DASH_OBJECT_OPEN[] = {{MMGR_FK_LIT, 0, 1, "{"}, MMGR_END};
static const mmgr_field DASH_OBJECT_CLOSE[] = {{MMGR_FK_LIT, 0, 1, "}"}, MMGR_END};
static const mmgr_field DASH_VALUE[] = {
    MMGR_STR,                 // "," from the second pair on
    MMGR_JSON,                // key
    {MMGR_FK_LIT, 0, 1, ":"}, //
    {MMGR_FK_G, 0, 0, NULL},  // the reading
    MMGR_END,
};

void protocore_dashboard_layout_json(uint8_t *work)
{
    char *out = DashboardV.layout_json_args.out;
    uint32_t cap = DashboardV.layout_json_args.cap;

    if (!out || cap == 0)
    {
        DashboardV.value = 0;
        return;
    }
    out[0] = '\0';
    if (!DASHBOARD_CTX(work)->widgets)
    {
        DashboardV.value = 0;
        return;
    }
    // Each arm empties the buffer before it reports 0. A frame that did not fit leaves the document open. A caller
    // that measures the buffer and does not read the count then sends the fragment.
    if (EMBED_CALL(numer.append, NumerosCfg, .out = out, .cap = cap, .spec = DASH_ARRAY_OPEN, .vals = NULL,
                   .nvals = 0) == 0)
    {
        out[0] = '\0';
        DashboardV.value = 0;
        return;
    }
    for (uint8_t i = 0; i < DASHBOARD_CTX(work)->count; i++)
    {
        const protocore_widget *w = &DASHBOARD_CTX(work)->widgets[i];
        if (EMBED_CALL(numer.append, NumerosCfg, .out = out, .cap = cap, .spec = DASH_WIDGET,
                       .vals = (const mmgr_fval[]){MMGR_VSTR(PROTOCORE_JSON_SEP[!!i]),
                                                   MMGR_VJSON(widget_type_name(w->type)), MMGR_VJSON(w->label),
                                                   MMGR_VJSON(w->key), MMGR_VG((double)w->min), MMGR_VG((double)w->max),
                                                   MMGR_VJSON(w->unit)},
                       .nvals = 7) == 0)
        {
            out[0] = '\0';
            DashboardV.value = 0;
            return;
        }
    }
    size_t n = EMBED_CALL(numer.append, NumerosCfg, .out = out, .cap = cap, .spec = DASH_ARRAY_CLOSE, .vals = NULL,
                          .nvals = 0);
    if (n == 0)
    {
        out[0] = '\0';
    }
    DashboardV.value = (int32_t)n;
}

void protocore_dashboard_values_json(uint8_t *work)
{
    char *out = DashboardV.values_json_args.out;
    uint32_t cap = DashboardV.values_json_args.cap;

    if (!out || cap == 0)
    {
        DashboardV.value = 0;
        return;
    }
    out[0] = '\0';
    if (!DASHBOARD_CTX(work)->widgets)
    {
        DashboardV.value = 0;
        return;
    }
    if (EMBED_CALL(numer.append, NumerosCfg, .out = out, .cap = cap, .spec = DASH_OBJECT_OPEN, .vals = NULL,
                   .nvals = 0) == 0)
    {
        out[0] = '\0';
        DashboardV.value = 0;
        return;
    }
    for (uint8_t i = 0; i < DASHBOARD_CTX(work)->count; i++)
    {
        if (EMBED_CALL(numer.append, NumerosCfg, .out = out, .cap = cap, .spec = DASH_VALUE,
                       .vals = (const mmgr_fval[]){MMGR_VSTR(PROTOCORE_JSON_SEP[!!i]),
                                                   MMGR_VJSON(DASHBOARD_CTX(work)->widgets[i].key),
                                                   MMGR_VG((double)DASHBOARD_CTX(work)->values[i])},
                       .nvals = 3) == 0)
        {
            out[0] = '\0';
            DashboardV.value = 0;
            return;
        }
    }
    size_t n = EMBED_CALL(numer.append, NumerosCfg, .out = out, .cap = cap, .spec = DASH_OBJECT_CLOSE, .vals = NULL,
                          .nvals = 0);
    if (n == 0)
    {
        out[0] = '\0';
    }
    DashboardV.value = (int32_t)n;
}

// ---------------------------------------------------------------------------
// Controls (inbound WebSocket messages)
// ---------------------------------------------------------------------------

void protocore_dashboard_on_control(uint8_t *work)
{
    protocore_control_cb cb = DashboardV.on_control_args.cb;

    DASHBOARD_CTX(work)->control_cb = cb;
}

// Find the value of the member @p quoted_name in a {"k":...,"v":...} object. Give the octet after the ':' and the white
// space after it, or NULL. @p quoted_name has its quotation marks. Thus it matches only a member name of the message,
// and not a widget key that has k or v in it.
static const char *control_value_ptr(const char *s, const char *quoted_name)
{
    const size_t s_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = 0xFFFF);
    const size_t name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = quoted_name, .cap = 0xFFFF);
    const char *p = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = s, .cap = s_len + 1u, .other = quoted_name,
                               .other_cap = name_len + 1u, .ci = EMBED_FALSE);
    if (!p)
    {
        return NULL;
    }
    p += name_len;
    p += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p, .cap = 0xFFFF, .other = kControlGap,
                    .other_cap = sizeof(kControlGap));
    if (*p != ':')
    {
        return NULL;
    }
    p++;
    p += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p, .cap = 0xFFFF, .other = kControlGap,
                    .other_cap = sizeof(kControlGap));
    return p;
}

void protocore_dashboard_parse_control(const uint8_t *work)
{
    (void)work;
    const char *msg = DashboardV.parse_control_args.msg;
    char *key_out = DashboardV.parse_control_args.key_out;
    size_t key_cap = DashboardV.parse_control_args.key_cap;
    float *value_out = DashboardV.parse_control_args.value_out;

    if (!msg || !key_out || key_cap == 0 || !value_out)
    {
        DashboardV.ok = EMBED_FALSE;
        return;
    }
    key_out[0] = '\0';
    const char *kp = control_value_ptr(msg, "\"k\"");
    const char *vp = control_value_ptr(msg, "\"v\"");
    if (!kp || !vp || *kp != '"')
    {
        DashboardV.ok = EMBED_FALSE;
        return;
    }
    kp++;
    // The run stops at the closing quotation mark or at the NUL. A key with no closing mark, or a key with no room for
    // its terminator, is a refusal.
    const size_t run = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = kp, .cap = key_cap, .other = kQuote,
                                  .other_cap = sizeof(kQuote));
    if (run + 1u > key_cap || kp[run] != '"')
    {
        DashboardV.ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key_out, .src = kp, .bytes = run);
    key_out[run] = '\0';
    const char *end = NULL;
    float v = EMBED_CALL(cellul.to_float, TransfiguroCfg, .src = vp, .end = &end);
    if (end == vp)
    {
        DashboardV.ok = EMBED_FALSE;
        return; // no numeric value
    }
    *value_out = v;
    DashboardV.ok = EMBED_TRUE;
}

void protocore_dashboard_dispatch_control(uint8_t *work)
{
    const char *msg = DashboardV.dispatch_control_args.msg;

    // The key goes into a temporary cell, and the call gives the cell back before it returns. A pool with no room is a
    // refusal, and the callback does not run.
    DashboardV.ok = EMBED_FALSE;
    char *const key =
        (char *)protocore_plain_guard()->temporary_buf_alloc(DASHBOARD_CONTROL_KEY_LEN, protocore_plain_owner());
    if (!key)
    {
        return;
    }
    float value = 0.0f;
    DashboardV.parse_control_args.msg = msg;
    DashboardV.parse_control_args.key_out = key;
    DashboardV.parse_control_args.key_cap = DASHBOARD_CONTROL_KEY_LEN;
    DashboardV.parse_control_args.value_out = &value;
    protocore_dashboard_parse_control(work);
    DashboardV.parse_control_args.value_out = NULL;
    DashboardV.parse_control_args.key_out = NULL;
    if (DashboardV.ok && DASHBOARD_CTX(work)->control_cb)
    {
        DASHBOARD_CTX(work)->control_cb(key, value);
    }
    DashboardV.ok = DashboardV.ok && DASHBOARD_CTX(work)->control_cb != NULL;
    protocore_plain_guard()->buf_release(key, protocore_plain_owner());
}

// ---------------------------------------------------------------------------
// Server wiring
// ---------------------------------------------------------------------------
//
// The entries live here with the rest of the namespace. Thus the whole surface is one initializer. The file
// dashboard_routes.c holds only the route callbacks that the entries register. The dispatcher sets their signatures.
// Thus this file declares them, and the header does not.

void dash_page_handler(uint8_t slot_id, HttpReq *req);
void dash_layout_handler(uint8_t slot_id, HttpReq *req);
void dash_sse_connect(uint8_t protocore_sse_id);
#if PROTOCORE_ENABLE_WEBSOCKET
void dash_ws_connect(uint8_t ws_id);
void dash_ws_message(uint8_t ws_id);
void dash_ws_close(uint8_t ws_id);
#endif

// Write @p base and then @p suffix into the MAX_PATH_LEN octets of @p out, with the terminator. Give false when the
// path does not fit.
static embed_bool route_path(char *out, const char *base, const char *suffix)
{
    size_t at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = MAX_PATH_LEN, .at = 0u, .text = base);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = MAX_PATH_LEN, .at = at, .text = suffix);
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = MAX_PATH_LEN, .at = at) != 0;
}

// Register the routes of the dashboard under the base path, and bind the widget table. The layout path goes into a
// temporary cell, because on_http() copies each path. The stream and socket paths stay in the context, because a
// publish names the stream later. A path that does not fit, or a pool with no room, registers no route. Then the
// dashboard stays not started.
void protocore_dashboard_begin(uint8_t *work)
{
    const char *path = DashboardV.begin_args.path;

    DashboardV.configure_args.widgets = DashboardV.begin_args.widgets;
    DashboardV.configure_args.count = DashboardV.begin_args.count;
    protocore_dashboard_configure(work);
    DASHBOARD_CTX(work)->started = EMBED_FALSE;

    if (!path || !path[0])
    {
        path = "/dashboard";
    }
    char *const layout_path =
        (char *)protocore_plain_guard()->temporary_buf_alloc(MAX_PATH_LEN, protocore_plain_owner());
    if (!layout_path)
    {
        return;
    }
    embed_bool fits = route_path(layout_path, path, "/layout") &&
                      route_path(DASHBOARD_CTX(work)->stream_path, path, "/stream") &&
                      EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = MAX_PATH_LEN) < MAX_PATH_LEN;
#if PROTOCORE_ENABLE_WEBSOCKET
    fits = fits && route_path(DASHBOARD_CTX(work)->ws_path, path, "/ws");
#endif
    if (fits)
    {
        on_http(path, HTTP_GET, dash_page_handler);
        on_http(layout_path, HTTP_GET, dash_layout_handler);
        on_sse(DASHBOARD_CTX(work)->stream_path, dash_sse_connect);
#if PROTOCORE_ENABLE_WEBSOCKET
        on_ws(DASHBOARD_CTX(work)->ws_path, dash_ws_connect, dash_ws_message, dash_ws_close);
#endif
        DASHBOARD_CTX(work)->started = EMBED_TRUE; // last: a publish has a use only after the stream route exists
    }
    protocore_plain_guard()->buf_release(layout_path, protocore_plain_owner());
}

// Send the readings of each widget to the subscribers of the stream. The JSON goes into a temporary cell, and the call
// gives the cell back before it returns. Before begin(), or with a pool that has no room, the call sends nothing.
void protocore_dashboard_publish(uint8_t *work)
{
    if (!DASHBOARD_CTX(work)->started)
    {
        return; // no subscriber exists until begin() registers the stream route
    }
    char *const buf =
        (char *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_DASHBOARD_JSON_BUF, protocore_plain_owner());
    if (!buf)
    {
        return;
    }
    DashboardV.values_json_args.out = buf;
    DashboardV.values_json_args.cap = PROTOCORE_DASHBOARD_JSON_BUF;
    protocore_dashboard_values_json(work);
    DashboardV.values_json_args.out = NULL;
    if (DashboardV.value > 0)
    {
        protocore_sse_broadcast(DASHBOARD_CTX(work)->stream_path, buf, NULL, NULL);
    }
    protocore_plain_guard()->buf_release(buf, protocore_plain_owner());
}

/** @brief The operands and the outcome. */
DashboardVars DashboardV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DASHBOARD
