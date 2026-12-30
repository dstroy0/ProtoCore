# Sysadmin - a single-page admin console

**Layer:** Foundation (lesson) · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

This serves a complete admin dashboard with a dark theme (HTML/CSS/JS in one `PROGMEM` string). A JSON API
of hardware telemetry gives its data. It also does a clean remote reboot. It is the pattern for "send a
small web UI from flash, with no filesystem."

**Serve a page from flash (`PROGMEM`).** The whole dashboard is one `R"rawhtml(...)"` raw string literal
in flash. One call serves it, with no filesystem and no chunked transfer:

```cpp
static const char ADMIN_HTML[] PROGMEM = R"rawhtml( <!DOCTYPE html> ... )rawhtml";
...
void handle_serve_dashboard(embed_u8 slot_id, HttpReq *req) {
    send_text(slot_id, 200, "text/html", ADMIN_HTML);
}
```

**An AJAX telemetry API.** The JavaScript of the page calls `fetch()` on `/api/sysinfo`. That route writes
the live hardware statistics (heap, CPU, reset reason, WiFi RSSI/SSID/channel, IP) as a JSON object. It
builds the object with `snprintf`, into a fixed buffer:

```cpp
snprintf(response_buf, EMBED_SIZEOF(response_buf),
         "{\"free_heap\":%u,\"uptime_ms\":%lu,\"reset_reason\":\"%s\",\"wifi_rssi\":%d, ...}",
         ESP.getFreeHeap(), millis(), get_reset_reason_string(esp_reset_reason()), protocore_physical_rssi(), ...);
```

`get_reset_reason_string()` turns the ESP-IDF `enum` of the reset reason into a clear string. That is
useful to find why the device did its last reboot (`panic`, brownout, watchdog, ...).

**Auth with a header token.** Each admin endpoint needs a custom `X-Admin-Token` header (the browser sends
it from a token field). Else it returns `401`:

```cpp
const char *token = HttpParser.get_header(protocore_http_parser_span(), req, "X-Admin-Token");
return (token && strcmp(token, ADMIN_TOKEN) == 0);
```

**A clean reboot, after a delay.** This is the important method. Do not call `ESP.restart()` in the
handler, or the HTTP response never goes out. In its place, the handler answers `200` and sets a flag.
Then `loop()` does the reboot ~1 s later, after the stack sends all of the response:

```cpp
// in the handler:
send_text(slot_id, 200, "application/json", "{\"status\":\"rebooting\"}");
pending_reboot = true; reboot_trigger_ms = millis();
// in loop():
if (pending_reboot && (millis() - reboot_trigger_ms >= 1000)) { delay(100); ESP.restart(); }
```

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/Foundation/Sysadmin/Sysadmin.ino
```

Flash, then open `http://<ip>/` in a browser. The default token is `admin123`
(the page fills it in). Or call the API directly:

```sh
curl -H "X-Admin-Token: admin123" http://<ip>/api/sysinfo
curl -X POST -H "X-Admin-Token: admin123" http://<ip>/api/restart
```

## Annotated source

The complete sketch ([`Sysadmin.ino`](Sysadmin.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Sysadmin.ino
 * @brief System-administration example: a dark-themed HTML/CSS dashboard, a
 *        stats API, and a clean reboot sequencer.
 *
 * This example shows:
 *   1. Serving a single-page dashboard from a PROGMEM string.
 *   2. Responsive CSS-grid styling with dark-mode aesthetics.
 *   3. A hardware-stats endpoint (/api/sysinfo): heap, CPU, WiFi RSSI, etc.
 *   4. A clean reboot sequence: respond to the client first, then restart in
 *      loop() after a 1 s delay so the transmit buffers flush cleanly.
 *   5. Restricting admin APIs with a custom header check (X-Admin-Token).
 *
 * To run this example:
 *   - Configure SSID/PASSWORD, and upload to an ESP32.
 *   - Find the IP in the Serial Monitor and open it in a browser.
 */

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// Simple authentication token for AJAX API queries.
static const char *ADMIN_TOKEN = "admin123";

// System control flags for asynchronous reboot scheduling.
static bool pending_reboot = false;
static unsigned long reboot_trigger_ms = 0;

// --- Embedded dashboard HTML (dark theme) ---
static const char ADMIN_HTML[] PROGMEM = R"rawhtml(
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ESP32 Admin Node Console</title>
    <style>
        :root {
            --bg-color: #0b0f19;
            --card-bg: #161b2a;
            --text-color: #e2e8f0;
            --text-muted: #94a3b8;
            --accent: #6366f1;
            --accent-glow: rgba(99, 102, 241, 0.4);
            --success: #10b981;
            --danger: #ef4444;
            --border: #2e354f;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-color);
            padding: 2rem 1.5rem;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
        }
        .container { width: 100%; max-width: 900px; display: flex; flex-direction: column; gap: 2rem; }
        header {
            display: flex; justify-content: space-between; align-items: center;
            border-bottom: 1px solid var(--border); padding-bottom: 1.5rem;
        }
        .logo-area { display: flex; align-items: center; gap: 0.75rem; }
        h1 {
            font-size: 1.5rem; font-weight: 700;
            background: linear-gradient(135deg, #a5b4fc, #6366f1);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }
        .status-dot {
            width: 10px; height: 10px; background-color: var(--success);
            border-radius: 50%; box-shadow: 0 0 10px var(--success); animation: pulse 2s infinite;
        }
        @keyframes pulse {
            0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7); }
            70% { box-shadow: 0 0 0 8px rgba(16, 185, 129, 0); }
            100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
        }
        .token-input-card {
            background-color: var(--card-bg); border: 1px solid var(--border);
            border-radius: 12px; padding: 1.25rem; display: flex; gap: 1rem; align-items: center;
        }
        .token-input-card label { font-weight: 600; color: var(--text-muted); white-space: nowrap; }
        .token-input-card input {
            background-color: var(--bg-color); border: 1px solid var(--border); border-radius: 6px;
            color: var(--text-color); padding: 0.5rem 0.75rem; flex-grow: 1; font-family: monospace; outline: none;
        }
        .token-input-card input:focus { border-color: var(--accent); box-shadow: 0 0 5px var(--accent-glow); }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1.5rem; }
        .card {
            background-color: var(--card-bg); border: 1px solid var(--border); border-radius: 12px;
            padding: 1.5rem; display: flex; flex-direction: column; gap: 1rem;
            transition: transform 0.2s, border-color 0.2s;
        }
        .card:hover { transform: translateY(-2px); border-color: var(--accent); }
        .card-title {
            font-size: 0.875rem; text-transform: uppercase; letter-spacing: 0.05em;
            color: var(--text-muted); font-weight: 600;
        }
        .card-value { font-size: 1.8rem; font-weight: 700; color: #ffffff; }
        .data-list { list-style: none; display: flex; flex-direction: column; gap: 0.5rem; }
        .data-item { display: flex; justify-content: space-between; font-size: 0.9rem; }
        .data-label { color: var(--text-muted); }
        .data-value { font-weight: 500; font-family: monospace; }
        .actions { display: flex; gap: 1rem; margin-top: 1rem; }
        button {
            padding: 0.75rem 1.5rem; border: none; border-radius: 8px; cursor: pointer;
            font-weight: 600; font-size: 0.95rem; transition: background 0.2s, transform 0.1s;
            display: flex; align-items: center; justify-content: center; gap: 0.5rem;
        }
        button:active { transform: scale(0.98); }
        .btn-primary { background-color: var(--accent); color: white; }
        .btn-primary:hover { background-color: #5558e6; }
        .btn-danger { background-color: var(--danger); color: white; }
        .btn-danger:hover { background-color: #dc2626; }
        .modal {
            display: none; position: fixed; top: 0; left: 0; right: 0; bottom: 0;
            background-color: rgba(11, 15, 25, 0.85); align-items: center; justify-content: center;
            z-index: 100; backdrop-filter: blur(4px);
        }
        .modal-content {
            background-color: var(--card-bg); border: 1px solid var(--border); border-radius: 16px;
            padding: 2rem; max-width: 400px; width: 90%; text-align: center;
            display: flex; flex-direction: column; gap: 1.5rem; box-shadow: 0 10px 25px rgba(0, 0, 0, 0.5);
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="logo-area">
                <div class="status-dot"></div>
                <h1>ESP32 Admin Console</h1>
            </div>
            <span style="font-family: monospace; font-size: 0.9rem;" id="ip-addr">Node Active</span>
        </header>

        <div class="token-input-card">
            <label for="token">Access Token:</label>
            <input type="password" id="token" value="admin123" placeholder="Enter X-Admin-Token">
        </div>

        <div class="grid">
            <div class="card">
                <div class="card-title">Memory Allocation</div>
                <div class="card-value" id="free-heap">-- KB</div>
                <ul class="data-list">
                    <li class="data-item"><span class="data-label">Min Free Heap</span><span class="data-value" id="min-heap">-- KB</span></li>
                    <li class="data-item"><span class="data-label">Max Alloc Block</span><span class="data-value" id="max-alloc">-- KB</span></li>
                </ul>
            </div>

            <div class="card">
                <div class="card-title">System Metrics</div>
                <ul class="data-list" style="margin-top: 0.5rem;">
                    <li class="data-item"><span class="data-label">Uptime</span><span class="data-value" id="uptime">-- s</span></li>
                    <li class="data-item"><span class="data-label">Reset Reason</span><span class="data-value" id="reset-reason">--</span></li>
                    <li class="data-item"><span class="data-label">Chip Revision</span><span class="data-value" id="chip-rev">--</span></li>
                    <li class="data-item"><span class="data-label">CPU Freq</span><span class="data-value" id="cpu-freq">-- MHz</span></li>
                </ul>
            </div>

            <div class="card">
                <div class="card-title">Network Info</div>
                <div class="card-value" id="wifi-rssi">-- dBm</div>
                <ul class="data-list">
                    <li class="data-item"><span class="data-label">SSID</span><span class="data-value" id="wifi-ssid">--</span></li>
                    <li class="data-item"><span class="data-label">Channel</span><span class="data-value" id="wifi-channel">--</span></li>
                </ul>
            </div>
        </div>

        <div class="actions">
            <button class="btn-primary" onclick="loadStats()">Refresh Stats</button>
            <button class="btn-danger" onclick="confirmReboot()">Restart Device</button>
        </div>
    </div>

    <!-- Reboot Modal -->
    <div class="modal" id="reboot-modal">
        <div class="modal-content">
            <h2>Restart ESP32?</h2>
            <p style="color: var(--text-muted);">This will temporarily disconnect all socket sessions and reboot the node firmware.</p>
            <div class="actions" style="justify-content: center;">
                <button class="btn-primary" onclick="closeRebootModal()">Cancel</button>
                <button class="btn-danger" onclick="triggerReboot()">Confirm Restart</button>
            </div>
        </div>
    </div>

    <script>
        const getHeaders = () => ({ 'X-Admin-Token': document.getElementById('token').value });

        async function loadStats() {
            try {
                const res = await fetch('/api/sysinfo', { headers: getHeaders() });
                if (res.status === 401) { alert('Unauthorized: Invalid Access Token!'); return; }
                const data = await res.json();
                document.getElementById('free-heap').innerText = Math.round(data.free_heap / 1024) + ' KB';
                document.getElementById('min-heap').innerText = Math.round(data.min_free_heap / 1024) + ' KB';
                document.getElementById('max-alloc').innerText = Math.round(data.max_alloc_heap / 1024) + ' KB';
                document.getElementById('uptime').innerText = Math.round(data.uptime_ms / 1000) + ' s';
                document.getElementById('reset-reason').innerText = data.reset_reason;
                document.getElementById('chip-rev').innerText = 'Rev ' + data.chip_revision;
                document.getElementById('cpu-freq').innerText = data.cpu_freq_mhz + ' MHz';
                document.getElementById('wifi-rssi').innerText = data.wifi_rssi + ' dBm';
                document.getElementById('wifi-ssid').innerText = data.wifi_ssid;
                document.getElementById('wifi-channel').innerText = data.wifi_channel;
                document.getElementById('ip-addr').innerText = data.ip_address;
            } catch (err) { console.error('Failed to load system stats', err); }
        }

        function confirmReboot() { document.getElementById('reboot-modal').style.display = 'flex'; }
        function closeRebootModal() { document.getElementById('reboot-modal').style.display = 'none'; }

        async function triggerReboot() {
            closeRebootModal();
            try {
                const res = await fetch('/api/restart', { method: 'POST', headers: getHeaders() });
                if (res.status === 200) {
                    alert('Reboot signal accepted. Reconnecting in 5 seconds...');
                    setTimeout(() => window.location.reload(), 5000);
                } else {
                    alert('Error: Reboot rejected by node.');
                }
            } catch (err) { alert('Connection lost. Node is rebooting...'); }
        }

        window.onload = loadStats;
    </script>
</body>
</html>
)rawhtml";

// --- Helper Functions ---

/** @brief Translate the ESP32 reset-reason enum into a friendly string. */
const char *get_reset_reason_string(esp_reset_reason_t reason)
{
    switch (reason)
    {
    case ESP_RST_POWERON:
        return "Power On";
    case ESP_RST_EXT:
        return "External Pin Reset";
    case ESP_RST_SW:
        return "Software Reboot";
    case ESP_RST_PANIC:
        return "Software Panic / Crash";
    case ESP_RST_INT_WDT:
        return "Interrupt Watchdog";
    case ESP_RST_TASK_WDT:
        return "Task Watchdog";
    case ESP_RST_WDT:
        return "Generic Watchdog";
    case ESP_RST_DEEPSLEEP:
        return "Deep Sleep Exit";
    case ESP_RST_BROWNOUT:
        return "Brownout Event";
    case ESP_RST_SDIO:
        return "SDIO Interface Reset";
    default:
        return "Unknown";
    }
}

/** @brief Verify the admin security-token header. */
bool verify_admin_privileges(const HttpReq *req)
{
    const char *token = HttpParser.get_header(protocore_http_parser_span(), req, "X-Admin-Token");
    return (token && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (token), .cap = MMGR_CARCER_MAX, .other = (ADMIN_TOKEN), .ci = EMBED_FALSE)) == 0);
}

// --- HttpRoute Handlers ---

/** @brief GET /: serve the embedded single-page dashboard. */
void handle_serve_dashboard(embed_u8 slot_id, HttpReq *req)
{
    send_text(slot_id, 200, "text/html", ADMIN_HTML);
}

/** @brief GET /api/sysinfo: serialize hardware telemetry to JSON (auth required). */
void handle_get_sysinfo(embed_u8 slot_id, HttpReq *req)
{
    if (!verify_admin_privileges(req))
    {
        send_text(slot_id, 401, "application/json", "{\"error\":\"Unauthorized\"}");
        return;
    }

    char ssid[33];
    PhysicalV.read.text = ssid;
    PhysicalV.read.cap = EMBED_SIZEOF(ssid);
    Physical.wifi_ssid(protocore_physical_span());
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    char ip_str[16];
    ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(PhysicalV.ip[0])), MMGR_VU64((embed_u64)(PhysicalV.ip[1])), MMGR_VU64((embed_u64)(PhysicalV.ip[2])), MMGR_VU64((embed_u64)(PhysicalV.ip[3]))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(ip_str), .cap = (embed_word)(EMBED_SIZEOF(ip_str)), .spec = spec, .vals = values, .nvals = 4u); }());

    char response_buf[384];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"free_heap\":") - 1u), "{\"free_heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"min_free_heap\":") - 1u), ",\"min_free_heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"max_alloc_heap\":") - 1u), ",\"max_alloc_heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"uptime_ms\":") - 1u), ",\"uptime_ms\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"reset_reason\":\"") - 1u), ",\"reset_reason\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"chip_revision\":") - 1u), "\",\"chip_revision\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"cpu_freq_mhz\":") - 1u), ",\"cpu_freq_mhz\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"wifi_rssi\":") - 1u), ",\"wifi_rssi\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"wifi_ssid\":\"") - 1u), ",\"wifi_ssid\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"wifi_channel\":") - 1u), "\",\"wifi_channel\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ip_address\":\"") - 1u), ",\"ip_address\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(ESP.getFreeHeap())), MMGR_VU64((embed_u64)(ESP.getMinFreeHeap())), MMGR_VU64((embed_u64)(ESP.getMaxAllocHeap())), MMGR_VU64((embed_u64)(millis())), MMGR_VSTR((const char *)(get_reset_reason_string(esp_reset_reason()))), MMGR_VI64((embed_i64)(ESP.getChipRevision())), MMGR_VI64((embed_i64)(ESP.getCpuFreqMHz())), MMGR_VI64((embed_i64)(protocore_physical_rssi())), MMGR_VSTR((const char *)(ssid)), MMGR_VI64((embed_i64)(protocore_physical_channel())), MMGR_VSTR((const char *)(ip_str))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf), .cap = (embed_word)(EMBED_SIZEOF(response_buf)), .spec = spec, .vals = values, .nvals = 11u); }());

    send_text(slot_id, 200, "application/json", response_buf);
}

/** @brief POST /api/restart: acknowledge, then arm the reboot timer (auth required). */
void handle_post_restart(embed_u8 slot_id, HttpReq *req)
{
    if (!verify_admin_privileges(req))
    {
        send_text(slot_id, 401, "application/json", "{\"error\":\"Unauthorized\"}");
        return;
    }

    // Acknowledge first so the response reaches the client before we reboot.
    send_text(slot_id, 200, "application/json", "{\"status\":\"rebooting\"}");

    pending_reboot = true;
    reboot_trigger_ms = millis();
}

void setup()
{
    Serial.begin(115200);
    delay(1000);
    Serial.println("\n--- PC SysAdmin Control Console ---");

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(500);
        Serial.print(".");
    }
    Serial.println("\nWiFi Online!");
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("Access the dashboard via: http://%u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2],
                  PhysicalV.ip[3]);

    set_cors("*");

    on_http("/", HTTP_GET, handle_serve_dashboard);
    on_http("/api/sysinfo", HTTP_GET, handle_get_sysinfo);
    on_http("/api/restart", HTTP_POST, handle_post_restart);

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("SysAdmin console initialized on port 80");
}

void loop()
{
    handle();

    // Perform the scheduled reboot once the ack has had time to flush.
    if (pending_reboot && (millis() - reboot_trigger_ms >= 1000))
    {
        Serial.println("Reboot sequence triggered. Rebooting now!");
        delay(100);
        ESP.restart();
    }
}
```
