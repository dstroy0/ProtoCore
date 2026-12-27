// SpaFallback - a single-page UI that still works when the single-page UI does not.
//
// A device UI that is only a JavaScript bundle has a failure mode nobody plans for: the shell asset
// is missing after a half-finished upload, the filesystem got wiped, the browser will not run
// scripts, or the device came up degraded. On a machine you can actuate, "the page did not load" is
// not an acceptable state - an operator still has to see what is happening and be able to stop it.
//
// server/web/spa_router routes for that:
//
// ```
//   /api/...        -> PASSTHROUGH   the handlers, always - including in fallback mode
//   /app.js         -> SERVE_FILE    a real asset (a missing one is a real 404, not a rewrite)
//   /dashboard      -> SERVE_SHELL   a client route, when the SPA can actually serve it
//   /dashboard      -> SERVE_FALLBACK  ... when it cannot
// ```
//
// The fallback page is assembled from fragments with predicates and streamed in fixed-size chunks,
// so only the panels that currently apply are emitted and the page never has to fit in RAM at once.
//
// GET /             -> shell, or the fallback page
// GET /dashboard    -> same (a client-side route)
// GET /?nojs=1      -> force the fallback (what a non-scripting client would get)
// GET /api/state    -> passes through, in either mode
// GET /degrade      -> toggle the degraded flag and watch every route flip to the fallback
// GET /shell        -> toggle whether the shell asset is "present"
//
// Build flags (whole build): PROTOCORE_ENABLE_SPA_ROUTER=1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/web/spa_router/spa_router.h"
#include "shared/mime/mime.h"

static embed_u8 spa_router_work[16]; // the borrow an entry takes; SpaRouter never reads it

static const char *WIFI_SSID = "your-ssid";
static const char *WIFI_PASS = "your-password";


// Device state the UI reflects. A real build would read these from the machine.
struct HmiState
{
    bool alarm;
    bool degraded;
    bool shell_present;
};
static HmiState g_hmi = {false, false, true};

// --- the conditional fragments the fallback page is built from ------------

static bool when_alarm(void *ctx)
{
    return ((HmiState *)ctx)->alarm;
}
static bool when_ok(void *ctx)
{
    return !((HmiState *)ctx)->alarm;
}
static bool when_degraded(void *ctx)
{
    return ((HmiState *)ctx)->degraded;
}

// Plain HTML and a plain form: no JavaScript, no asset files, nothing to fail to load.
static const protocore_ui_fragment HMI_FRAGMENTS[] = {
    {"head", "<!doctype html><html><head><title>HMI</title></head><body><h1>Device HMI</h1>", nullptr},
    {"degraded", "<p><b>DEGRADED MODE</b> - the full UI is unavailable.</p>", when_degraded},
    {"alarm", "<p style=\"color:red\"><b>ALARM ACTIVE</b></p>", when_alarm},
    {"ok", "<p>Status: normal</p>", when_ok},
    {"controls", "<form method=\"POST\" action=\"/api/stop\"><button>STOP</button></form>", nullptr},
    {"foot", "<p><a href=\"/api/state\">raw state</a></p></body></html>", nullptr},
};
static const embed_word HMI_FRAGMENT_COUNT = EMBED_SIZEOF(HMI_FRAGMENTS) / EMBED_SIZEOF(HMI_FRAGMENTS[0]);

// Stream the fallback page out in small chunks, proving the page never has to fit in one buffer.
static void send_fallback(embed_u8 slot_id)
{
    char page[512];
    embed_word total = 0;
    protocore_ui_stream s;
    SpaRouterV.ui_stream_begin_args.s = &s;
    SpaRouterV.ui_stream_begin_args.frags = HMI_FRAGMENTS;
    SpaRouterV.ui_stream_begin_args.count = HMI_FRAGMENT_COUNT;
    SpaRouterV.ui_stream_begin_args.ctx = &g_hmi;
    SpaRouter.ui_stream_begin(spa_router_work);
    // A deliberately small chunk: the cursor resumes mid-fragment. Thus this produces the same bytes
    // any larger buffer would.
    for (;;)
    {
        SpaRouterV.ui_stream_next_args.s = &s;
        SpaRouterV.ui_stream_next_args.out = page + total;
        SpaRouterV.ui_stream_next_args.cap = 48 < EMBED_SIZEOF(page) - total ? 48 : EMBED_SIZEOF(page) - total;
        SpaRouter.ui_stream_next(spa_router_work);
        embed_word n = SpaRouterV.n;
        if (n == 0)
        {
            break;
        }
        total += n;
        if (total >= EMBED_SIZEOF(page) - 1)
        {
            break;
        }
    }
    page[total] = '\0';
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_HTML, page);
}

// Would this client actually run the SPA? There is no reliable header for it. Thus this is the app's
// call - here an explicit ?nojs=1 for testing. A real build might also weigh the Accept header.
static bool client_will_script(HttpReq *req)
{
    for (embed_u8 i = 0; i < req->query_count; i++)
    {
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (req->query_params[i].key), .cap = MMGR_CARCER_MAX, .other = ("nojs"), .ci = EMBED_FALSE)) == 0)
        {
            return false;
        }
    }
    return true;
}

static void ui_handler(embed_u8 slot_id, HttpReq *req)
{
    protocore_spa_ctx ctx;
    ctx.api_prefix = "/api/";
    ctx.shell_available = g_hmi.shell_present;
    ctx.client_scripting = client_will_script(req);
    ctx.degraded = g_hmi.degraded;

    SpaRouterV.route_ex_args.path = req->path;
    SpaRouterV.route_ex_args.ctx = &ctx;
    SpaRouter.route_ex(spa_router_work);
    switch (SpaRouterV.action)
    {
    case protocore_spa_action::PROTOCORE_SPA_SERVE_SHELL:
        // A real build hands this to serve_static(index.html); inline here so the example needs no
        // filesystem to demonstrate the decision.
        send_text(slot_id, 200, PROTOCORE_MIME_TEXT_HTML,
                    "<!doctype html><html><body><div id=app></div>"
                    "<script src=/app.js></script></body></html>");
        break;
    case protocore_spa_action::PROTOCORE_SPA_SERVE_FALLBACK:
        send_fallback(slot_id);
        break;
    case protocore_spa_action::PROTOCORE_SPA_SERVE_FILE:
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "no such asset\n");
        break;
    case protocore_spa_action::PROTOCORE_SPA_PASSTHROUGH:
    default:
        send_text(slot_id, 500, PROTOCORE_MIME_TEXT_PLAIN, "routed here by mistake\n");
        break;
    }
}

static void state_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    char json[128];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"alarm\":") - 1u), "{\"alarm\":"}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"degraded\":") - 1u), ",\"degraded\":"}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"shell\":") - 1u), ",\"shell\":"}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(g_hmi.alarm ? "true" : "false")), MMGR_VSTR((const char *)(g_hmi.degraded ? "true" : "false")), MMGR_VSTR((const char *)(g_hmi.shell_present ? "true" : "false"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(json), .cap = (embed_word)(EMBED_SIZEOF(json)), .spec = spec, .vals = values, .nvals = 3u); }());
    send_text(slot_id, 200, PROTOCORE_MIME_JSON, json);
}

static void stop_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    g_hmi.alarm = !g_hmi.alarm; // stand-in for a real actuation
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_PLAIN, g_hmi.alarm ? "alarm set\n" : "alarm cleared\n");
}

static void degrade_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    g_hmi.degraded = !g_hmi.degraded;
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_PLAIN, g_hmi.degraded ? "degraded\n" : "normal\n");
}

static void shell_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    g_hmi.shell_present = !g_hmi.shell_present;
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_PLAIN, g_hmi.shell_present ? "shell present\n" : "shell missing\n");
}

void setup()
{
    Serial.begin(115200);
    delay(300);

    PhysicalV.wifi.ssid = WIFI_SSID;
    PhysicalV.wifi.password = WIFI_PASS;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }

    on_http("/", HTTP_GET, ui_handler);
    on_http("/dashboard", HTTP_GET, ui_handler);
    on_http("/api/state", HTTP_GET, state_handler);
    on_http("/api/stop", HTTP_GET, stop_handler);
    on_http("/degrade", HTTP_GET, degrade_handler);
    on_http("/shell", HTTP_GET, shell_handler);
    begin_http(80, EMBED_NULL);

    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("http://%u.%u.%u.%u/\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);
}

void loop()
{
    handle();
}
