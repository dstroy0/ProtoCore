# CoapBlock - CoAP block-wise transfer (large responses and uploads)

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_COAP`, `PROTOCORE_ENABLE_COAP_BLOCK`, `PROTOCORE_COAP_MAX_PAYLOAD`

## What this example teaches

A single CoAP message has to fit in one datagram, which is small. Block-wise
transfer (RFC 7959) pages a large representation across many messages, in both
directions. Two resources show each direction, on top of the plain CoAP server in [CoAP](../CoAP):

- **GET /big** returns a representation larger than one datagram. A client gets it in
  pages with the Block2 option, one block at a time. A client that does not use blocks still gets it in one
  message.
- **PUT /upload** accepts a payload uploaded with the Block1 option. Each block before
  the last gets the acknowledgment `2.31 Continue`. The last block delivers the whole payload, put together
  again, to the handler in one call.

**Each handler is usual, and the library cuts and puts together the blocks.** `h_big` only fills the full
representation. The library cuts it into blocks of the Block2 size of the client:

```cpp
void h_big(const CoapRequest *req, CoapResponse *resp) {
    const embed_word n = 512;
    for (embed_word i = 0; i < n && i < resp->payload_cap; i++)
        resp->payload[i] = (embed_u8)('0' + (int)(i % 10));
    resp->payload_len = (n < resp->payload_cap) ? n : resp->payload_cap;
    resp->content_format = CoapContentFormat::COAP_CF_TEXT;
    resp->code = (embed_u8)CoapResponseCode::COAP_RSP_CONTENT;
}
```

The library calls `h_upload` **once**, with the complete payload, put together again:

```cpp
void h_upload(const CoapRequest *req, CoapResponse *resp) {
    embed_u32 sum = 0;
    for (embed_word i = 0; i < req->payload_len; i++) sum += req->payload[i];
    Serial.printf("upload: %u bytes, checksum=%lu\n", (unsigned)req->payload_len, (unsigned long)sum);
    resp->payload_len = 0; resp->code = (embed_u8)CoapResponseCode::COAP_RSP_CHANGED;
}
```

`PROTOCORE_COAP_MAX_PAYLOAD` sizes the static reassembly buffer; set it to the largest
representation/upload you need (here 1024).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_COAP=1 -DPROTOCORE_ENABLE_COAP_BLOCK=1 -DPROTOCORE_COAP_MAX_PAYLOAD=1024 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/CoapBlock/CoapBlock.ino
```

```sh
coap-client -m get -b 64 coap://<ip>/big              # libcoap, -b = block size
coap-client -m put -b 64 -f firmware.bin coap://<ip>/upload
```

## Annotated source

The complete sketch ([`CoapBlock.ino`](CoapBlock.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file CoapBlock.ino
 * @brief CoAP block-wise transfer (RFC 7959): large responses and uploads.
 *
 * Two resources show both directions of block-wise transfer:
 *
 *  - GET /big   returns a representation larger than one datagram. A constrained
 *               client pages it with the Block2 option, one block at a time:
 *                   coap-client -m get -b 64 coap://<ip>/big   # libcoap, -b = block
 *                   aiocoap-client coap://<ip>/big             # negotiates blocks
 *
 *  - PUT /upload accepts a payload uploaded with the Block1 option. Each non-final
 *               block is acknowledged 2.31 Continue; the final block delivers the
 *               whole reassembled payload to the handler:
 *                   coap-client -m put -b 64 -f firmware.bin coap://<ip>/upload
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable it for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_COAP=1 -DPROTOCORE_ENABLE_COAP_BLOCK=1
 *                   -DPROTOCORE_COAP_MAX_PAYLOAD=1024
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_COAP 1
#define PROTOCORE_ENABLE_COAP_BLOCK 1
#define PROTOCORE_COAP_MAX_PAYLOAD 1024 // room for a multi-block representation

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/iot/coap/coap/coap.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// GET /big: render a 512-byte representation. The library slices it into blocks
// for any client that asks (Block2); a whole-datagram client still gets it inline.
void h_big(const CoapRequest *req, CoapResponse *resp)
{
    (void)req;
    const embed_word n = 512;
    for (embed_word i = 0; i < n && i < resp->payload_cap; i++)
    {
        resp->payload[i] = (embed_u8)('0' + (int)(i % 10)); // "0123456789012..."
    }
    resp->payload_len = (n < resp->payload_cap) ? n : resp->payload_cap;
    resp->content_format = COAP_CF_TEXT;
    resp->code = (embed_u8)COAP_RSP_CONTENT;
}

// PUT /upload: the library reassembles a block-wise upload and calls this once,
// with the complete payload. Summarize it (length + byte sum) over Serial.
void h_upload(const CoapRequest *req, CoapResponse *resp)
{
    embed_u32 sum = 0;
    for (embed_word i = 0; i < req->payload_len; i++)
    {
        sum += req->payload[i];
    }
    Serial.printf("upload: %u bytes, checksum=%lu\n", (unsigned)req->payload_len, (unsigned long)sum);
    resp->payload_len = 0;
    resp->code = (embed_u8)COAP_RSP_CHANGED;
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

        Coap.reset(protocore_coap_span());
    CoapV.resource.path = "/big";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_big;
    Coap.add_resource(protocore_coap_span());
    CoapV.resource.path = "/upload";
    CoapV.resource.methods = COAP_ALLOW_PUT;
    CoapV.resource.handler = h_upload;
    Coap.add_resource(protocore_coap_span());
    CoapV.bind.port = 5683;
    Coap.begin(protocore_coap_span());
    Serial.println("CoAP server on :5683");
    Serial.println("  GET coap://<ip>/big      (block-wise responses)");
    Serial.println("  PUT coap://<ip>/upload   (block-wise uploads)");
}

void loop()
{
    handle(); // the service step of the library: it gives each datagram to its handler
}
```
