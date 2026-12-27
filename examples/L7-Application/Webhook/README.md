# Webhook - outbound webhooks / IFTTT

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_HTTP_CLIENT`, `PROTOCORE_ENABLE_WEBHOOK`

## What this example teaches

A webhook pushes an event _from_ the device to some other service: Slack, Discord,
IFTTT, or your own API. This builds a small JSON payload and POSTs it through the
outbound HTTP client ([HttpClient](../HttpClient)), with a helper for the
`IFTTT Maker` `value1/2/3` shape. It fires once at boot.

**Build a payload, then POST it:**

```cpp
char body[128];
WebhookV.ifttt.value1 = "boot";
WebhookV.ifttt.value2 = "esp32";
WebhookV.ifttt.value3 = nullptr;
WebhookV.build.out = body;
WebhookV.build.cap = EMBED_SIZEOF(body);
Webhook.ifttt_payload(webhook_work);
WebhookV.request.target_uri = WEBHOOK_URL;
WebhookV.request.content = body;
Webhook.post(webhook_work);
int status = WebhookV.i32;
```

`protocore_webhook_ifttt_payload()` formats the three IFTTT values into JSON;
`protocore_webhook_post()` sends it. There is also a single call,
`protocore_ifttt_trigger(event, key, v1, v2, v3)`, which builds the `Maker` URL for you.

**The place where it sends is important.** The POST blocks. Thus the example sends it from `loop()`,
behind a `fired` flag, and not from a request handler. An outbound call that blocks inside a handler would
stop the worker that serves the server of this device.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_HTTP_CLIENT=1 -DPROTOCORE_ENABLE_WEBHOOK=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Webhook/Webhook.ino
```

```sh
# receive the POST on a host while the device boots:
nc -l 8080   # set WEBHOOK_URL to http://<this-host>:8080/hook
```

## Annotated source

The complete sketch ([`Webhook.ino`](Webhook.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Webhook.ino
 * @brief Outbound webhooks / IFTTT (PROTOCORE_ENABLE_WEBHOOK).
 *
 * Pushes an event FROM the device: builds an IFTTT Maker URL + value1/2/3 JSON
 * and POSTs it through the outbound http_client. GET /fire triggers it on demand;
 * point WEBHOOK_URL at IFTTT, a Slack/Discord incoming webhook, or your own API.
 *
 * NOTE: enable both flags for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_HTTP_CLIENT=1 -DPROTOCORE_ENABLE_WEBHOOK=1
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_HTTP_CLIENT 1
#define PROTOCORE_ENABLE_WEBHOOK 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/net/webhook/webhook.h"

static embed_u8 webhook_work[16]; // the borrow an entry takes; Webhook never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// A plain webhook endpoint (Slack/Discord/your API). For IFTTT use the helper below.
static const char *WEBHOOK_URL = "http://192.168.1.10:8080/hook";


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
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    begin_http(80, EMBED_NULL);
}

void loop()
{
    // Fire a webhook once at startup (and you could fire on any event). Done from
    // loop() (not a handler) so the blocking POST never stalls the worker that
    // serves this server.
    static bool fired = false;
    if (!fired && protocore_physical_wifi_up())
    {
        fired = true;
        char body[128];
        WebhookV.ifttt.value1 = "boot";
        WebhookV.ifttt.value2 = "esp32";
        WebhookV.ifttt.value3 = nullptr;
        WebhookV.build.out = body;
        WebhookV.build.cap = EMBED_SIZEOF(body);
        Webhook.ifttt_payload(webhook_work);
        WebhookV.request.target_uri = WEBHOOK_URL;
        WebhookV.request.content = body;
        Webhook.post(webhook_work);
        int status = WebhookV.i32;
        Serial.printf("[webhook] POST -> status %d\n", status);

        // IFTTT Maker form (needs your real key):
        //
        //   WebhookV.ifttt.event = "device_boot"; WebhookV.ifttt.key = "YOUR_IFTTT_KEY";
        //   WebhookV.ifttt.value1 = "esp32"; Webhook.ifttt_trigger(webhook_work);
    }
}
```
