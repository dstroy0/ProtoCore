# Telnet - a line-oriented Telnet console

**Layer:** L5 Session · **Build flags:** `PROTOCORE_ENABLE_TELNET`

## What this example teaches

This opens a Telnet console (RFC 854) on port 23 alongside the HTTP server. The
library does the negotiation of echo and character mode. It changes the input line for you (backspace works),
and gives each complete line to a command callback. Thus you write a small command interpreter, and not a
byte pump.

> **Plaintext warning.** Telnet has no auth and no encryption. Use it only on a
> trusted LAN; prefer [SSH](../SSH) or the WebSocket terminal for anything
> exposed.

**Open the port.** As with SSH, you add a listener that is not HTTP, and then call `begin()`. That starts
each listener, here also HTTP on 80:

```cpp
listen(23, PROTO_TELNET); // open the Telnet port
protocore_telnet_on_command(on_command);   // register the line handler
begin_http(80, EMBED_NULL);                // also start HTTP; begin() activates every listener
```

**A command handler, one line at a time.** The callback receives a complete line and the connection id.
Reply with `protocore_telnet_print` / `protocore_telnet_println` /
`protocore_telnet_frame`. This example is a minimal shell with `help`, `heap`, `uptime`,
and an echo fallback:

```cpp
void on_command(const char *line, embed_u8 conn_id)
{
    (void)conn_id;
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("help"), .ci = EMBED_FALSE)) == 0)
    {
        TelnetV.out.text = "commands: help, heap, uptime, <echo>";
        Telnet.println(protocore_telnet_span());
    }
    else if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("heap"), .ci = EMBED_FALSE)) == 0)
    {
        const mmgr_fval heap[] = {MMGR_VU32((embed_u32)ESP.getFreeHeap())};
        TelnetV.out.spec = REPLY_HEAP;
        TelnetV.out.val = heap;
        TelnetV.out.nv = 1;
        Telnet.frame(protocore_telnet_span());
    }
    else if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("uptime"), .ci = EMBED_FALSE)) == 0)
    {
        const mmgr_fval uptime[] = {MMGR_VU32((embed_u32)millis())};
        TelnetV.out.spec = REPLY_UPTIME;
        TelnetV.out.val = uptime;
        TelnetV.out.nv = 1;
        Telnet.frame(protocore_telnet_span());
    }
    else if (line[0])
    {
        const mmgr_fval echo[] = {MMGR_VSTR(line)};
        TelnetV.out.spec = REPLY_ECHO;
        TelnetV.out.val = echo;
        TelnetV.out.nv = 1;
        Telnet.frame(protocore_telnet_span());
    }
}
```

**A note on the build flag.** Set `PROTOCORE_ENABLE_TELNET` for the whole build. A `#define` in the sketch
does not get to the library, because the library is a separate compile unit. Thus give it as a `build_flag` (see the
[build_flags note](../../../docs/EXAMPLES.md)).

The sketch calls `WiFi.setSleep(false)`, and thus the radio answers quickly for an interactive session.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_TELNET=1 -DMAX_CONNS=2" \
  --lib="." examples/L5-Session/Telnet/Telnet.ino
```

Flash, read the IP on Serial, then:

```sh
telnet <ip> 23        # type "help"
```

## Annotated source

The complete sketch ([`Telnet.ino`](Telnet.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Telnet.ino
 * @brief Line-oriented Telnet console (RFC 854) on port 23 (PROTOCORE_ENABLE_TELNET).
 *
 * Opens a Telnet listener via listen(23, ProtoConn::PROTO_TELNET). The server
 * negotiates echo + character mode, edits the line for you (backspace works),
 * and delivers each completed line to the command callback; respond with
 * Telnet.print/println/printf.
 *
 * Telnet is PLAINTEXT - no auth, no encryption. Use only on a trusted LAN;
 * prefer SSH (SSH) or the WebSocket terminal (WebTerminal) otherwise.
 *
 * NOTE: this feature is compiled into the library only when PROTOCORE_ENABLE_TELNET
 * is set for the whole build (a .ino #define does not reach the separately
 * compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_TELNET=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Flash, open Serial @ 115200 for the IP, then: telnet <ip> 23  (type "help").
 */

#define PROTOCORE_ENABLE_TELNET 1

#include "protocore.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/telnet/telnet.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// A table, declared once, gives the shape of each reply. The library walks the table to build it.
// Thus nothing parses a format string at run time, and no line can come out half written.
// The fields are {kind, width, literal length, literal}; a valued field takes one argument below.
static const mmgr_field REPLY_HEAP[] = {
    {MMGR_FK_LIT, 0, 11, "free heap: "}, MMGR_U32, {MMGR_FK_LIT, 0, 8, " bytes\r\n"}, MMGR_END};
static const mmgr_field REPLY_UPTIME[] = {{MMGR_FK_LIT, 0, 8, "uptime: "}, MMGR_U32, {MMGR_FK_LIT, 0, 5, " ms\r\n"}, MMGR_END};
static const mmgr_field REPLY_ECHO[] = {{MMGR_FK_LIT, 0, 6, "echo: "}, MMGR_STR, {MMGR_FK_LIT, 0, 2, "\r\n"}, MMGR_END};

void on_command(const char *line, embed_u8 conn_id)
{
    (void)conn_id;
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("help"), .ci = EMBED_FALSE)) == 0)
    {
        TelnetV.out.text = "commands: help, heap, uptime, <echo>";
        Telnet.println(protocore_telnet_span());
    }
    else if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("heap"), .ci = EMBED_FALSE)) == 0)
    {
        const mmgr_fval heap[] = {MMGR_VU32((embed_u32)ESP.getFreeHeap())};
        TelnetV.out.spec = REPLY_HEAP;
        TelnetV.out.val = heap;
        TelnetV.out.nv = 1;
        Telnet.frame(protocore_telnet_span());
    }
    else if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("uptime"), .ci = EMBED_FALSE)) == 0)
    {
        const mmgr_fval uptime[] = {MMGR_VU32((embed_u32)millis())};
        TelnetV.out.spec = REPLY_UPTIME;
        TelnetV.out.val = uptime;
        TelnetV.out.nv = 1;
        Telnet.frame(protocore_telnet_span());
    }
    else if (line[0])
    {
        const mmgr_fval echo[] = {MMGR_VSTR(line)};
        TelnetV.out.spec = REPLY_ECHO;
        TelnetV.out.val = echo;
        TelnetV.out.nv = 1;
        Telnet.frame(protocore_telnet_span());
    }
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

    listen(23, PROTO_TELNET); // open the Telnet port
    TelnetV.cb = on_command;
    Telnet.on_command(protocore_telnet_span());

    begin_http(80, EMBED_NULL); // also start HTTP (begin() activates all listeners)
    Serial.println("Telnet on port 23 (try: telnet <ip>)");
}

void loop()
{
    handle();
}
```
