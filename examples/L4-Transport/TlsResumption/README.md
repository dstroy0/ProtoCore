# TlsResumption - repeat handshakes from a session ticket

**Layer:** L4 Transport · **Build flags:** `PROTOCORE_ENABLE_TLS`, `PROTOCORE_ENABLE_TLS_RESUMPTION`, `PROTOCORE_ENABLE_TLS_RPK`

## What this example teaches

This is the [HTTPS server](../HTTPS) with the session ticket of TLS 1.3 (RFC 8446 §4.6.1). After a full
handshake, the server sends one NewSessionTicket. A client that comes back offers that ticket. The handshake
then runs from the PSK of the ticket and a new X25519 exchange (the `psk_dhe_ke` mode of RFC 8446 §4.2.9).
That handshake sends no Certificate and no CertificateVerify, and thus the server makes no Ed25519
signature. The handler code does not change, because resumption is a property of the transport and a build
flag turns it on.

**Why it stays deterministic.** Each ticket is stateless. AES-256-GCM encrypts the PSK of the session into the
ticket with a key that the server holds, and the server holds nothing for each session. The two ticket keys
and 16 fresh bytes for each connection come from the secure pool, and the build knows their size. Thus the
guarantee of no heap holds for each number of clients.

**Key rotation.** One key makes the seal of each ticket in one period of `PROTOCORE_TLS_TICKET_LIFETIME_S`
(86400 seconds). The next key then makes the seal, and the key before it still opens each ticket of its
period. A ticket that no key opens, or that is older than its lifetime, gives a full handshake. A binder that
does not verify ends the handshake with `decrypt_error` (RFC 8446 §6.2).

**Check that it works.** OpenSSL 3.2 or later accepts the raw public key of the server. Keep the session of
the first connection, and offer it on the second:

```sh
openssl s_client -connect <ip>:443 -tls1_3 -enable_server_rpk -sess_out session.pem
openssl s_client -connect <ip>:443 -tls1_3 -enable_server_rpk -sess_in session.pem
```

The second connection shows `Reused, TLSv1.3`.

**The example key.** The key pair in the sketch is the public test key of RFC 8032 §7.1, TEST 1. Each person
can read it. Never use it in production. Make your own key, and keep the seed secret.

## Build and run

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_TLS=1 -DPROTOCORE_ENABLE_TLS_RESUMPTION=1 -DPROTOCORE_ENABLE_TLS_RPK=1 -DMAX_CONNS=4 -DPROTOCORE_TLS_ARENA_SIZE=32768" \
  --lib="." examples/L4-Transport/TlsResumption/TlsResumption.ino
```

## Annotated source

The complete sketch ([`TlsResumption.ino`](TlsResumption.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file TlsResumption.ino
 * @brief HTTPS with TLS 1.3 session resumption (RFC 8446 sec 2.2, PROTOCORE_ENABLE_TLS_RESUMPTION).
 *
 * This is the HTTPS example with the session ticket of TLS 1.3. After a full handshake, the server
 * sends one NewSessionTicket (RFC 8446 sec 4.6.1). A client that comes back offers the ticket, and
 * the handshake then runs from the PSK of the ticket and a new X25519 exchange (psk_dhe_ke). That
 * handshake sends no Certificate and no CertificateVerify, and thus the server makes no Ed25519
 * signature.
 *
 * Each ticket is stateless. AES-256-GCM encrypts the PSK of the session into the ticket with a key
 * that the server holds, and the server holds nothing for each session. The key changes once in each
 * PROTOCORE_TLS_TICKET_LIFETIME_S, and the key before it still opens each ticket of its period.
 * There is no call to make: the build flag turns resumption on.
 *
 * NOTE: the library sources must also see the compile flag of an optional service. Thus for
 * PlatformIO, turn it on for the whole build, for example:
 *     build_flags = -DPROTOCORE_ENABLE_TLS=1 -DPROTOCORE_ENABLE_TLS_RESUMPTION=1 -DPROTOCORE_ENABLE_TLS_RPK=1
 * (Arduino IDE: the build_opt.h beside this sketch already sets them, and thus it builds as it is.)
 *
 * Flash, open Serial at 115200 for the IP, then keep the session of the first connection and offer
 * it on the second. OpenSSL 3.2 or later accepts the raw public key of the server:
 *   openssl s_client -connect <ip>:443 -tls1_3 -enable_server_rpk -sess_out session.pem
 *   openssl s_client -connect <ip>:443 -tls1_3 -enable_server_rpk -sess_in session.pem
 * The second connection shows "Reused, TLSv1.3".
 *
 * WARNING: the key pair below is the public test key of RFC 8032 sec 7.1, TEST 1. Each person can read
 * it. NEVER use it in production. Make your own key, and keep the seed secret.
 */

#define PROTOCORE_ENABLE_TLS 1
#define PROTOCORE_ENABLE_TLS_RESUMPTION 1
#define PROTOCORE_ENABLE_TLS_RPK 1

#include "protocore.h"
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
    send_text(slot_id, 200, "text/plain", "hello over TLS 1.3 with session resumption\n");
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

    // Give the key pair to the TLS engine, and listen on 443. The engine issues and accepts the tickets.
    embed_i32 result =
        begin_tls(443, SERVER_PUBLIC_KEY, EMBED_SIZEOF(SERVER_PUBLIC_KEY), SERVER_SEED, EMBED_SIZEOF(SERVER_SEED), EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin_tls() failed (error %d) - check the key and the seed\n", result);
        return;
    }
    Serial.println("HTTPS with session resumption on port 443");
}

void loop()
{
    handle();
}
```
