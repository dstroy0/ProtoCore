# Basic - the smallest complete server

**Layer:** Foundation (lesson) · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

This is the smallest complete server in the library and the right place to start.
It brings up WiFi, registers one route, and then services HTTP requests forever.
Nothing here is optional or gated behind a feature flag: HTTP/1.1 parsing,
routing, and the automatic error responses are always compiled in.

Read this one until the shape is clear. Then go to [Advanced](../Advanced/README.md). It adds more routes,
wildcard routes and the parse of requests, on exactly this base.

**The shape of each sketch.** A ProtoCore program has two parts. A `setup()` connects WiFi, and registers
the routes before it calls `begin_http()`. A `loop()` calls `handle()`, which drives the pipeline. All
state is in BSS, with no heap:

```cpp
void setup() { /* connect WiFi, register routes */ begin_http(80, EMBED_NULL); }
void loop()  { handle(); } // the heartbeat: every request flows through here
```

`handle()` is the heartbeat. Each call closes idle connections, and takes each event from the TCP event
queue. It gives each complete request to your handler, and sends the automatic protocol error responses.
The server does the work of each request only in this call. Thus `loop()` must never block.

**The handler signature.** Each route handler takes the `slot_id` of the connection and the request
after the parse. It answers with `send_text()`:

```cpp
void handle_root(embed_u8 slot_id, HttpReq *req)
{
    send_text(slot_id, 200, "text/plain", "Welcome to ProtoCore!");
}
```

`slot_id` identifies the connection that you answer (give it back to `send_text()`). `req` carries the
method, the path, the version, the headers, the query parameters and the body. Each buffer in `req` has a
fixed size, and the parse checks its bounds. `req->body` always has a terminal zero byte. Thus a handler
never allocates memory.

**Register a route.** `on_http()` binds a path and a method to a handler. Call it before `begin_http()`.
The method is a value of the `HttpMethod` enumeration:

```cpp
on_http("/", HTTP_GET, handle_root);
```

**Check `begin_http()`.** It returns `PROTOCORE_OK` on success, and a negative error code on
failure (the listener pool is full, or a listen error). `-1` is "true" in C. Thus test `result < 0`, and
not `!result`:

```cpp
embed_i32 result = begin_http(80, EMBED_NULL);
if (result < 0) { Serial.printf("begin() failed (error %d)\n", result); return; }
```

**Get the address of the device.** Call `Physical.egress_ip`, then read each octet, from
`PhysicalV.ip[0]` to `PhysicalV.ip[3]`, in the order of `a.b.c.d`. This library and its
examples never use the Arduino `WiFi` classes. All network traffic goes through the library transport.
Thus the same sketch works on each interface that carries the traffic.

**What the framework does for you.** You write no code for input with errors. The parser sends
`400 Bad Request` by itself, for an RFC 7230 character violation. It sends `413 Payload Too Large` when
`Content-Length` is more than `BODY_BUF_SIZE`, and `414 URI Too Long` when the path is more than
`MAX_PATH_LEN`. It sends `501 Not Implemented` when a `Transfer-Encoding` header is present, because the
server does not accept chunked request bodies. Those limits are the compile-time capacity constants in
[`protocore_config.h`](../../../src/protocore_config.h).

## Where to go next

Each method below uses this base:

| You want to...                       | See                                                       |
| ------------------------------------ | --------------------------------------------------------- |
| Add more routes and read the body    | [Advanced](../Advanced/README.md)                         |
| Match a path prefix with a wildcard  | [Advanced](../Advanced/README.md)                         |
| Read `?query=` parameters            | [Totp](../../L7-Application/Totp/README.md)               |
| Handle a `POST` body                 | [Csrf](../../L7-Application/Csrf/README.md)               |
| Install a custom 404 handler         | [Expert](../Expert/README.md)                             |
| Inspect the connection pool          | [Expert](../Expert/README.md)                             |
| See every tunable flag and constant  | [Configuration](../Configuration/README.md)               |
| Serve files from flash or an SD card | [FileServing](../../L7-Application/FileServing/README.md) |
| Allow cross-origin browser requests  | [CORS](../../L7-Application/CORS/README.md)               |

## Build and run

This example needs no feature flags. Set `SSID` / `PASSWORD` in the sketch first,
then compile for an ESP32 board:

```sh
pio ci --board=esp32dev \
  --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/Foundation/Basic/Basic.ino
```

Flash it from a PlatformIO project (`pio run -t upload`), open the serial monitor
at 115200 baud to read the assigned IP, then:

```sh
curl http://<ip>/
```

You should see `Welcome to ProtoCore!`.

If the upload itself fails, or the board never writes an IP, start with
[`docs/HARDWARE_HOOKUP.md`](../../../docs/HARDWARE_HOOKUP.md#start-here-get-a-board-blinking). It covers
the USB cable that only charges, the download mode, and the other failures that look like code problems
but are not.

## Annotated source

The complete sketch ([`Basic.ino`](Basic.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Basic.ino
 * @brief The smallest complete server: connect to WiFi, answer one route.
 *
 * This is the whole shape of a ProtoCore program. Everything else in examples/
 * is additive: more routes, optional protocols, TLS. Nothing here is optional
 * or gated behind a feature flag.
 *
 * The framework answers these without any application code:
 *   - 400 Bad Request      : RFC 7230 character violation in method/path/headers
 *   - 413 Payload Too Large: Content-Length exceeds BODY_BUF_SIZE
 *   - 414 URI Too Long     : path exceeds MAX_PATH_LEN
 *   - 501 Not Implemented  : Transfer-Encoding present (chunked not supported)
 *
 * This file is also the README's quick-start block, generated from it verbatim
 * by ci_tooling/generate/gen_readme_intro.py. Thus the two can never disagree.
 *
 * Flash to any ESP32 board, open Serial @ 115200 for the IP, then:
 *   curl http://<ip>/
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// Every handler takes the connection's slot_id and the parsed request, and
// replies through send_text(). Pass slot_id back so the reply reaches the
// connection that asked.
void handle_root(embed_u8 slot_id, HttpReq *req)
{
    send_text(slot_id, 200, "text/plain", "Welcome to ProtoCore!");
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }

    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/", HTTP_GET, handle_root);

    // begin() returns 1 on success and a negative value on failure (listener
    // pool full or a listen error). -1 is truthy. Thus test for "< 0", not "!result".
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
    // Drives the full pipeline each iteration:
    //   1. Timeout sweep (force-closes idle connections)
    //   2. Event queue drain (TCP connect/data/disconnect events)
    //   3. HttpRoute dispatch for completed requests
    //   4. Auto-sends 400 / 413 / 414 / 501 for parser error states
    // No request is processed off this call. Thus loop() must never block.
    handle();
}
```
