# HTTPSPostQuantum - HTTPS with a post-quantum key exchange

**Layer:** L4 Transport · **Build flags:** `PROTOCORE_ENABLE_TLS`, `PROTOCORE_ENABLE_TLS_RPK`,
`PROTOCORE_ENABLE_X509`, `PROTOCORE_ENABLE_PQC_KEX`

## What this example teaches

This serves HTTPS on port 443 through the TLS 1.3 engine of the library. The key exchange is
X25519MLKEM768, a PQ/T hybrid. An attacker can record a session today and break its classical key
exchange with a quantum computer later. A hybrid stops that attack: the session key holds while one of
its two halves holds.

**The hybrid.** X25519MLKEM768 (`draft-ietf-tls-ecdhe-mlkem`, IANA group `0x11ec`) crosses ML-KEM-768
(FIPS 203) with X25519. Chrome 131, Firefox 132 and OpenSSL 3.5 offer it by default. The server picks
a group for each client:

| The client offers                        | The server answers                       |
| ---------------------------------------- | ---------------------------------------- |
| X25519MLKEM768, with a key share for it  | X25519MLKEM768                           |
| X25519MLKEM768 with no share, and X25519 | one HelloRetryRequest for X25519MLKEM768 |
| X25519 only                              | X25519                                   |

The HelloRetryRequest follows RFC 8446 §4.1.4. The client sends a second ClientHello with a share for
the hybrid, and the handshake goes on.

**A certificate that a client can verify.** `PROTOCORE_ENABLE_X509` lets `begin_tls()` take an X.509
certificate in DER, in place of a raw public key. The key in the certificate is Ed25519 (RFC 8410). The
engine derives the public key from the seed, and refuses a certificate whose key is not that key:

```cpp
embed_i32 result =
    begin_tls(443, SERVER_CERT_DER, EMBED_SIZEOF(SERVER_CERT_DER), SERVER_SEED, EMBED_SIZEOF(SERVER_SEED), EMBED_NULL);
if (result < 0)
    Serial.printf("begin_tls() failed (error %d) - check the certificate and the seed\n", result);
```

The engine holds a pointer to the certificate, and does not copy it. Thus hold the bytes for the life
of the server.

**The stack of the worker.** ML-KEM-768 Encaps peaks near 7 KB of stack. With these flags the library
sets `PROTOCORE_WORKER_TASK_STACK` to 16 KB.

**The example key.** The key is the public test key of RFC 8032 §7.1, TEST 1, and each person can read
it. Never use it in production. Make your own key and certificate, and keep the seed secret.

## Build and run

The flags must reach the library build. Thus pass them as build flags. The Arduino IDE reads them from
`build_opt.h`:

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_TLS=1 -DPROTOCORE_ENABLE_TLS_RPK=1 -DPROTOCORE_ENABLE_X509=1 -DPROTOCORE_ENABLE_PQC_KEX=1 -DMAX_CONNS=4" \
  --lib="." examples/L4-Transport/HTTPSPostQuantum/HTTPSPostQuantum.ino
```

The certificate names `protocore-pq.local`, and not the IP of the board. Thus use `-k`:

```sh
curl -k -v https://<ip>/                                    # "SSL connection using TLSv1.3 / ... / X25519MLKEM768"
openssl s_client -connect <ip>:443 -groups X25519MLKEM768   # "Negotiated TLS1.3 group: X25519MLKEM768"
openssl s_client -connect <ip>:443 -groups x25519           # "Peer Temp Key: X25519"
```

The host twin of this sketch is [`examples/host/HTTPSPostQuantum`](../../host/HTTPSPostQuantum/main.c).
The Host Examples CI job runs it against curl and OpenSSL with each of the three offers above, and
verifies its certificate.

## Annotated source

The complete sketch ([`HTTPSPostQuantum.ino`](HTTPSPostQuantum.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file HTTPSPostQuantum.ino
 * @brief An HTTPS server whose TLS 1.3 key exchange is the X25519MLKEM768 hybrid.
 *
 * X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem, IANA group 0x11ec) crosses ML-KEM-768 (FIPS 203) with X25519. The
 * session key holds while one of the two halves holds. Thus a session that an attacker records today stays secret
 * against a quantum computer later. A client that offers the group gets it. A client that offers it with no share for
 * it gets one HelloRetryRequest (RFC 8446 sec 4.1.4). A client with only X25519 gets X25519.
 *
 * The server presents an X.509 certificate with an Ed25519 key (RFC 8410). Thus curl, OpenSSL and a browser can read
 * it. Chrome 131, Firefox 132 and OpenSSL 3.5 offer X25519MLKEM768 by default.
 *
 * The build flags are in build_opt.h. They also raise the worker stack to 16 KB, because ML-KEM-768 Encaps peaks near
 * 7 KB.
 *
 * Flash, open Serial at 115200 for the IP, then (the certificate does not name the IP, thus -k):
 *   curl -k https://<ip>/
 *   openssl s_client -connect <ip>:443 -groups X25519MLKEM768
 *
 * WARNING: the key is the public test key of RFC 8032 sec 7.1, TEST 1, and each person can read it. NEVER use it in
 * production. Make your own key and certificate, and keep the seed secret.
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

#if !PROTOCORE_ENABLE_TLS || !PROTOCORE_ENABLE_TLS_RPK || !PROTOCORE_ENABLE_X509 || !PROTOCORE_ENABLE_PQC_KEX
#error "HTTPSPostQuantum needs the flags of its build_opt.h: PROTOCORE_ENABLE_TLS, _TLS_RPK, _X509 and _PQC_KEX"
#endif

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// A self-signed certificate (CN=protocore-pq) for the key of RFC 8032 sec 7.1, TEST 1. OpenSSL made it:
//   openssl req -x509 -new -key key.der -keyform DER -subj /CN=protocore-pq -days 7300 -outform DER -out cert.der
// FOR THE EXAMPLE ONLY. The engine keeps a pointer to these bytes, and does not copy them.
static const embed_u8 SERVER_CERT_DER[358] = {
    0x30, 0x82, 0x01, 0x62, 0x30, 0x82, 0x01, 0x14, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x18,
    0x89, 0xf9, 0x93, 0x31, 0xa0, 0xde, 0x37, 0x12, 0x7b, 0xf3, 0xb8, 0x9b, 0x00, 0xeb, 0xdd, 0xc7,
    0xcb, 0xfe, 0xac, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x17, 0x31, 0x15, 0x30, 0x13,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0c, 0x70, 0x72, 0x6f, 0x74, 0x6f, 0x63, 0x6f, 0x72, 0x65,
    0x2d, 0x70, 0x71, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x37, 0x31, 0x36, 0x34,
    0x30, 0x35, 0x30, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x32, 0x30, 0x32, 0x31, 0x36, 0x34, 0x30,
    0x35, 0x30, 0x5a, 0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0c,
    0x70, 0x72, 0x6f, 0x74, 0x6f, 0x63, 0x6f, 0x72, 0x65, 0x2d, 0x70, 0x71, 0x30, 0x2a, 0x30, 0x05,
    0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
    0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a, 0xa3, 0x72, 0x30, 0x70, 0x30, 0x1d, 0x06, 0x03,
    0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x5b, 0x27, 0xaa, 0x55, 0x89, 0x17, 0x97, 0x70, 0xe4,
    0x75, 0x75, 0xb1, 0x62, 0xa1, 0xde, 0xd9, 0x7b, 0x8b, 0xfc, 0x6d, 0x30, 0x1f, 0x06, 0x03, 0x55,
    0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x5b, 0x27, 0xaa, 0x55, 0x89, 0x17, 0x97, 0x70,
    0xe4, 0x75, 0x75, 0xb1, 0x62, 0xa1, 0xde, 0xd9, 0x7b, 0x8b, 0xfc, 0x6d, 0x30, 0x0f, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x11, 0x04, 0x16, 0x30, 0x14, 0x82, 0x12, 0x70, 0x72, 0x6f, 0x74, 0x6f, 0x63,
    0x6f, 0x72, 0x65, 0x2d, 0x70, 0x71, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x30, 0x05, 0x06, 0x03,
    0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x23, 0x87, 0xb3, 0xcc, 0xde, 0x99, 0xd2, 0x5f, 0x3b, 0x20,
    0x48, 0x55, 0x4e, 0xdf, 0x22, 0xd8, 0xff, 0x74, 0xd1, 0xe2, 0xce, 0x50, 0x62, 0x96, 0x62, 0xc4,
    0xc2, 0x91, 0x8d, 0x8b, 0x15, 0x1b, 0xc7, 0xcb, 0xfb, 0xf2, 0x3a, 0xab, 0x27, 0x8c, 0xa0, 0x7d,
    0x65, 0xbc, 0x7f, 0xc4, 0xa9, 0x07, 0x15, 0xe2, 0x71, 0xdd, 0xb2, 0x11, 0x3a, 0xd0, 0xab, 0xba,
    0x8d, 0x75, 0x43, 0xf2, 0xe9, 0x07,
};

// The 32-byte seed of the key in the certificate (RFC 8032 sec 7.1, TEST 1). FOR THE EXAMPLE ONLY.
static const embed_u8 SERVER_SEED[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};

void handle_root(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "hello over TLS 1.3, with the X25519MLKEM768 key exchange\n");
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

    // Give the certificate and its seed to the TLS engine, and listen on 443. The engine refuses a certificate whose
    // key is not the key of the seed.
    embed_i32 result =
        begin_tls(443, SERVER_CERT_DER, EMBED_SIZEOF(SERVER_CERT_DER), SERVER_SEED, EMBED_SIZEOF(SERVER_SEED), EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin_tls() failed (error %d) - check the certificate and the seed\n", result);
        return;
    }
    Serial.println("HTTPS server started on port 443: X25519MLKEM768, or X25519 for a classical client");
}

void loop()
{
    handle();
}
```
