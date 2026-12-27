# HTTPS - deterministic TLS with no heap

**Layer:** L4 Transport · **Build flags:** `PROTOCORE_ENABLE_TLS`, `PROTOCORE_ENABLE_TLS_RPK`

## What this example teaches

This serves the same routes over HTTPS on port 443. The important part is _how_. The TLS 1.3 engine of the
library takes its state from the secure pool. Thus the TLS handshake and the session use **no heap**, and
the guarantee of deterministic behavior holds.

**One call to go encrypted.** In place of `begin(port)`, call `begin_tls()` with the server key pair, and
the server listens on 443. The credential is an Ed25519 raw public key (RFC 7250): a 32-byte public key and
the 32-byte seed that matches it.

```cpp
embed_i32 result =
    begin_tls(443, SERVER_PUBLIC_KEY, EMBED_SIZEOF(SERVER_PUBLIC_KEY), SERVER_SEED, EMBED_SIZEOF(SERVER_SEED), EMBED_NULL);
if (result < 0)
    Serial.printf("begin_tls() failed (error %d) - check the key and the seed\n", result);
```

Each handler is usual. TLS is a concern of the transport, and thus the same `send_text()` works. A
`/status` route only reports `tls:true` and the free heap. Thus you can confirm that the handshake took
nothing from the heap.

**The example key.** The key pair in the sketch is the public test key of RFC 8032 §7.1, TEST 1. Each
person can read it. Never use it in production. Make your own key, and keep the seed secret.

## Build and run

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_TLS=1 -DPROTOCORE_ENABLE_TLS_RPK=1 -DMAX_CONNS=2" \
  --lib="." examples/L4-Transport/HTTPS/HTTPS.ino
```

A client cannot check a raw public key against a certificate authority. Thus use `-k`:

```sh
curl -k https://<ip>/
openssl s_client -connect <ip>:443        # inspect the handshake
```

## Annotated source

The complete sketch ([`HTTPS.ino`](HTTPS.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file HTTPS.ino
 * @brief HTTPS through the TLS 1.3 engine of the library (PROTOCORE_ENABLE_TLS).
 *
 * Serves the same routes over TLS on port 443. The engine takes its state from the secure pool, and thus
 * the handshake and the session use no heap. The server credential is an Ed25519 raw public key
 * (RFC 7250): a 32-byte public key and the 32-byte seed that matches it.
 *
 * NOTE: the library sources must also see the compile flag of an optional service. Thus for PlatformIO,
 * turn it on for the whole build, for example:
 *     build_flags = -DPROTOCORE_ENABLE_TLS=1 -DPROTOCORE_ENABLE_TLS_RPK=1
 * (Arduino IDE: the build_opt.h beside this sketch already sets it, and thus it builds as it is.) The
 * `#define` below does not get to the library sources, which compile separately.
 *
 * Flash, open Serial at 115200 for the IP, then (the client cannot check a raw public key, thus -k):
 *   curl -k https://<ip>/
 *   openssl s_client -connect <ip>:443        # inspect the handshake
 *
 * WARNING: the key pair below is the public test key of RFC 8032 sec 7.1, TEST 1. Each person can read
 * it. NEVER use it in production. Make your own key, and keep the seed secret.
 */

#define PROTOCORE_ENABLE_TLS 1
#define PROTOCORE_ENABLE_TLS_RPK 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"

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

void handle_root(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "hello over TLS (the TLS 1.3 engine, no heap)\n");
}

void handle_status(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    char body[96];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"tls\":true,\"uptime_ms\":") - 1u), "{\"tls\":true,\"uptime_ms\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"free_heap\":") - 1u), ",\"free_heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(millis())), MMGR_VU64((embed_u64)(ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 2u); }());
    send_text(slot_id, 200, "application/json", body);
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

    on_http("/", HTTP_GET, handle_root);
    on_http("/status", HTTP_GET, handle_status);

    // Give the key pair to the TLS engine, and listen on 443.
    embed_i32 result =
        begin_tls(443, SERVER_PUBLIC_KEY, EMBED_SIZEOF(SERVER_PUBLIC_KEY), SERVER_SEED, EMBED_SIZEOF(SERVER_SEED), EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin_tls() failed (error %d) - check the key and the seed\n", result);
        return;
    }
    Serial.println("HTTPS server started on port 443  (curl -k https://<ip>/)");
}

void loop()
{
    handle();
}
```
