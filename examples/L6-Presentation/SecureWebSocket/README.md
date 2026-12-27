# SecureWebSocket - wss:// and SSE over TLS

**Layer:** L6 Presentation · **Build flags:** `PROTOCORE_ENABLE_TLS`, `PROTOCORE_ENABLE_TLS_RPK`, `PROTOCORE_ENABLE_WEBSOCKET`, `PROTOCORE_ENABLE_SSE`

## What this example teaches

WebSocket and Server-Sent Events both run over the TLS 1.3 engine of the library. TLS encrypts the
`wss://` handshake and each frame. The server sends each SSE event over the same TLS record layer. The
important point: **the handler code does not change.** You register the same `on_ws()` / `on_sse()` routes
as in the plaintext examples. Only the TLS listener is different.

**The same callback functions, on a TLS listener.** The WebSocket echo and the SSE broadcast are the same
as in [WebSocket](../WebSocket) / [ServerSentEvents](../ServerSentEvents). Only `begin_tls()` (in place of
`begin()`) makes them encrypted on 443:

```cpp
on_ws("/ws", ws_connect, ws_message, ws_close);
on_sse("/events", protocore_sse_connect);
embed_i32 result =
    begin_tls(443, SERVER_PUBLIC_KEY, EMBED_SIZEOF(SERVER_PUBLIC_KEY), SERVER_SEED, EMBED_SIZEOF(SERVER_SEED), EMBED_NULL);
```

The TLS layer is in the transport. The `wss` receive path removes the encryption of each TLS record before
the frame parser gets it. SSE only sends, over the same encrypted stream. Thus each handler still reads plaintext from
`ws_pool[ws_id].buf`, and calls `ws_send_text` / `protocore_sse_broadcast` as usual.

The key pair is the same public test key as in [HTTPS](../../L4-Transport/HTTPS): RFC 8032 §7.1, TEST 1.
Never use it in production.

## Build and run

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SSE=1 -DPROTOCORE_ENABLE_WEBSOCKET=1 -DPROTOCORE_ENABLE_TLS_RPK=1 -DPROTOCORE_ENABLE_TLS=1 -DMAX_CONNS=4" \
  --lib="." examples/L6-Presentation/SecureWebSocket/SecureWebSocket.ino
```

```sh
# browser console: new WebSocket("wss://<ip>/ws")
curl -k -N https://<ip>/events     # live SSE stream over TLS
```

## Annotated source

The complete sketch ([`SecureWebSocket.ino`](SecureWebSocket.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SecureWebSocket.ino
 * @brief Secure WebSocket (wss://) and Server-Sent Events over TLS.
 *
 * WebSocket and SSE both run over the TLS 1.3 engine of the library. TLS encrypts the wss:// handshake,
 * each frame and each SSE event. The handler code does not change: you register the same on_ws() /
 * on_sse() routes. Only PROTOCORE_ENABLE_TLS and a TLS listener are necessary. The TLS layer is in the
 * transport, and thus wss receive gives plaintext records to the frame parser. SSE only sends.
 *
 * Flash, open Serial at 115200 for the IP, then (the client cannot check a raw public key, thus -k):
 *   wss://<ip>/ws       for example a browser console:  new WebSocket("wss://<ip>/ws")
 *   curl -k -N https://<ip>/events                # live SSE stream over TLS
 *
 * WARNING: the key pair below is the public test key of RFC 8032 sec 7.1, TEST 1. Each person can read
 * it. NEVER use it in production.
 *
 * NOTE: the library sources must also see the compile flag of an optional feature. Thus for PlatformIO,
 * turn them on for the whole build, for example:
 *     build_flags = -DPROTOCORE_ENABLE_SSE=1 -DPROTOCORE_ENABLE_WEBSOCKET=1
 *                   -DPROTOCORE_ENABLE_TLS_RPK=1 -DPROTOCORE_ENABLE_TLS=1
 * (Arduino IDE: the build_opt.h beside this sketch already sets them, and thus it builds as it is.)
 */

#define PROTOCORE_ENABLE_TLS 1
#define PROTOCORE_ENABLE_TLS_RPK 1
#define PROTOCORE_ENABLE_WEBSOCKET 1
#define PROTOCORE_ENABLE_SSE 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/http/websocket/websocket.h" // ws_pool[] for the echo payload

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The Ed25519 public key (RFC 8032 sec 7.1, TEST 1). FOR THE EXAMPLE ONLY.
static const embed_u8 SERVER_PUBLIC_KEY[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

// The 32-byte seed that matches it (RFC 8032 sec 7.1, TEST 1). FOR THE EXAMPLE ONLY.
static const embed_u8 SERVER_SEED[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};

void ws_connect(embed_u8 ws_id)
{
    ws_send_text(ws_id, "secure channel up - type something");
}

void ws_message(embed_u8 ws_id)
{
    char out[WS_FRAME_SIZE + 8];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("echo: ") - 1u), "echo: "}, MMGR_STR, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)((const char *)ws_pool[ws_id].buf))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(out), .cap = (embed_word)(EMBED_SIZEOF(out)), .spec = spec, .vals = values, .nvals = 1u); }());
    ws_send_text(ws_id, out);
}

void ws_close(embed_u8 ws_id)
{
    (void)ws_id;
}

void protocore_sse_connect(embed_u8 protocore_sse_id)
{
    protocore_sse_send(protocore_sse_id, "subscribed", "tick", EMBED_NULL);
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

    on_ws("/ws", ws_connect, ws_message, ws_close);
    on_sse("/events", protocore_sse_connect);

    embed_i32 result =
        begin_tls(443, SERVER_PUBLIC_KEY, EMBED_SIZEOF(SERVER_PUBLIC_KEY), SERVER_SEED, EMBED_SIZEOF(SERVER_SEED), EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin_tls() failed (error %d)\n", result);
    }
    else
    {
        Serial.println("wss:// + TLS SSE server on :443");
    }
}

void loop()
{
    handle();

    // Push an SSE counter once a second (encrypted over TLS to subscribers).
    static embed_u32 last = 0;
    static embed_u32 n = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        char buf[24];
        ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)n++))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)), .spec = spec, .vals = values, .nvals = 1u); }());
        protocore_sse_broadcast("/events", buf, "tick", EMBED_NULL);
    }
}
```
