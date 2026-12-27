# WebTerminal - a browser "web serial" terminal

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_WEB_TERMINAL` (requires `PROTOCORE_ENABLE_WEBSOCKET`) `PROTOCORE_ENABLE_WEB_ASSETS`

## What this example teaches

This serves a terminal page that needs nothing else, with green text (the CRT theme of the documentation
site), and a WebSocket endpoint. That gives you a remote console in the browser. The device output streams
to each open page, and each line that you type goes to a command callback.

It uses the WebSocket layer of the library, and thus it uses no heap. The page selects `ws://` or `wss://`
by itself, and thus it works with no change when TLS is on.

**One call mounts the whole thing.** `protocore_web_terminal_begin(server, path)`
serves the page and the WebSocket; `..._on_command` registers your handler:

```cpp
WebTerminalV.begin_args.path = "/terminal";
WebTerminal.begin(protocore_web_terminal_span());
WebTerminalV.on_command_args.cb = on_command;
WebTerminal.on_command(protocore_web_terminal_span());
```

**Browser to device.** The command callback receives a typed line; respond with
`protocore_web_terminal_println` / `..._printf`, which broadcast to all open
terminals:

```cpp
void on_command(const char *line, embed_u8 client_id) {
    char out[96];
    if (strcmp(line, "heap") == 0)
        frame.build(out, EMBED_SIZEOF(out), REPLY_HEAP, (embed_u32)ESP.getFreeHeap());
    else
        frame.build(out, EMBED_SIZEOF(out), REPLY_ECHO, line);
    protocore_web_terminal_print(out);
}
```

**Device to browser.** From `loop()` you can push output any time; put it behind
`protocore_web_terminal_client_count()`, and thus you format only when a page is open:

```cpp
WebTerminal.client_count(protocore_web_terminal_span());
if (WebTerminalV.value > 0)
{
    char out[96];
    const mmgr_fval heartbeat_vals[] = {MMGR_VU32((embed_u32)millis()), MMGR_VU32((embed_u32)ESP.getFreeHeap())};
    const NumerosCfg heartbeat_build = {out, EMBED_SIZEOF(out), 0u, HEARTBEAT, heartbeat_vals, 2u};
    numer.build(&heartbeat_build);
    WebTerminalV.print_args.s = out;
    WebTerminal.print(protocore_web_terminal_span());
}
```

A plaintext alternative is [Telnet](../../L5-Session/Telnet); the raw
WebSocket primitive is [WebSocket](../WebSocket).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_WEB_ASSETS=1 -DPROTOCORE_ENABLE_WEB_TERMINAL=1 -DPROTOCORE_ENABLE_WEBSOCKET=1 -DMAX_CONNS=2" \
  --lib="." examples/L6-Presentation/WebTerminal/WebTerminal.ino
```

Flash, then browse to `http://<ip>/terminal` and type `help`.

## Annotated source

The complete sketch ([`WebTerminal.ino`](WebTerminal.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file WebTerminal.ino
 * @brief Browser "web serial" terminal over WebSocket (docs CRT theme).
 *
 * Serves a self-contained green-phosphor terminal page (matching the docs site)
 * and a WebSocket endpoint: device output streams to every open browser, and
 * each line you type is delivered to a command callback. Zero-heap - rides the
 * library's existing WebSocket layer. The page selects ws:// or wss:// itself.
 * Thus it works with no change when TLS is on.
 *
 * Flash, open Serial @ 115200 for the IP, then browse to:
 *   http://<ip>/terminal
 * Type "help". The device also prints the uptime every few seconds.
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see. The `#define` below documents intent, but for PlatformIO you must
 * enable it for the whole build, e.g. in platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_WEB_ASSETS=1 -DPROTOCORE_ENABLE_WEB_TERMINAL=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.) A define in the
 * sketch alone does not reach the separately compiled library .cpp.
 */

#define PROTOCORE_ENABLE_WEB_TERMINAL 1
#define PROTOCORE_ENABLE_WEB_ASSETS 1

#include "protocore.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/web/web_terminal/web_terminal.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// A table, declared once, gives the shape of each line. The library walks the table to build it.
// Thus nothing parses a format string at run time, and no line can come out half written.
// The fields are {kind, width, literal length, literal}; a valued field takes one argument below.
static const mmgr_field REPLY_HEAP[] = {
    {MMGR_FK_LIT, 0, 11, "free heap: "}, MMGR_U32, {MMGR_FK_LIT, 0, 7, " bytes\n"}, MMGR_END};
static const mmgr_field REPLY_UPTIME[] = {{MMGR_FK_LIT, 0, 8, "uptime: "}, MMGR_U32, {MMGR_FK_LIT, 0, 4, " ms\n"}, MMGR_END};
static const mmgr_field REPLY_ECHO[] = {{MMGR_FK_LIT, 0, 6, "echo: "}, MMGR_STR, {MMGR_FK_LIT, 0, 1, "\n"}, MMGR_END};
static const mmgr_field HEARTBEAT[] = {{MMGR_FK_LIT, 0, 7, "uptime "},
                                     MMGR_U32,
                                     {MMGR_FK_LIT, 0, 10, " ms, heap "},
                                     MMGR_U32,
                                     {MMGR_FK_LIT, 0, 1, "\n"},
                                     MMGR_END};

// Browser -> device: handle a typed command line.
void on_command(const char *line, embed_u8 client_id)
{
    (void)client_id;
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("help"), .ci = EMBED_FALSE)) == 0)
    {
        WebTerminalV.println_args.s = "commands: help, heap, uptime, <echo>";
        WebTerminal.println(protocore_web_terminal_span());
        return;
    }

    // Build the line from its spec, then hand the text to the terminal.
    char out[96];
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("heap"), .ci = EMBED_FALSE)) == 0)
    {
        const mmgr_fval reply_heap_vals[] = {MMGR_VU32((embed_u32)ESP.getFreeHeap())};
        const NumerosCfg reply_heap_build = {out, EMBED_SIZEOF(out), 0u, REPLY_HEAP, reply_heap_vals, 1u};
        numer.build(&reply_heap_build);
    }
    else if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("uptime"), .ci = EMBED_FALSE)) == 0)
    {
        const mmgr_fval reply_uptime_vals[] = {MMGR_VU32((embed_u32)millis())};
        const NumerosCfg reply_uptime_build = {out, EMBED_SIZEOF(out), 0u, REPLY_UPTIME, reply_uptime_vals, 1u};
        numer.build(&reply_uptime_build);
    }
    else
    {
        const mmgr_fval reply_echo_vals[] = {MMGR_VSTR(line)};
        const NumerosCfg reply_echo_build = {out, EMBED_SIZEOF(out), 0u, REPLY_ECHO, reply_echo_vals, 1u};
        numer.build(&reply_echo_build);
    }
    WebTerminalV.print_args.s = out;
    WebTerminal.print(protocore_web_terminal_span());
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);
    Serial.println("Open http://<ip>/terminal in a browser");

    WebTerminalV.begin_args.path = "/terminal";
    WebTerminal.begin(protocore_web_terminal_span());
    WebTerminalV.on_command_args.cb = on_command;
    WebTerminal.on_command(protocore_web_terminal_span());

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Server started on port 80");
}

void loop()
{
    handle();

    // Device -> browsers: heartbeat every 3 s (only sent when someone's watching).
    static unsigned long last = 0;
    if (millis() - last >= 3000)
    {
        last = millis();
        WebTerminal.client_count(protocore_web_terminal_span());
        if (WebTerminalV.value > 0)
        {
            char out[96];
            const mmgr_fval heartbeat_vals[] = {MMGR_VU32((embed_u32)millis()), MMGR_VU32((embed_u32)ESP.getFreeHeap())};
            const NumerosCfg heartbeat_build = {out, EMBED_SIZEOF(out), 0u, HEARTBEAT, heartbeat_vals, 2u};
            numer.build(&heartbeat_build);
            WebTerminalV.print_args.s = out;
            WebTerminal.print(protocore_web_terminal_span());
        }
    }
}
```
