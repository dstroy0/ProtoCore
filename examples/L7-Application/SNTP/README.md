# SNTP - wall-clock time via SNTP

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_NTP`

## What this example teaches

An ESP32 starts with no knowledge of the time. `protocore_ntp_begin(tz)` starts the ESP-IDF SNTP client,
and the first sync completes a few seconds later. `protocore_http_clock_date()` formats the current time
as an RFC 7231 date string. That is the same format that the HTTP `Date`/`Last-Modified` headers use.
`GET /time` returns it, or `503` until the first sync completes.

**Start the client, then format on demand.**

```cpp
NtpServiceV.begin_args.tz = "UTC0"; // POSIX TZ string; set your zone for local time
NtpServiceV.begin_args.server1 = EMBED_NULL;
NtpServiceV.begin_args.server2 = EMBED_NULL;
NtpService.begin(protocore_ntp_service_span());
```

```cpp
char date[PROTOCORE_HTTP_DATE_MAX];
NtpService.epoch(protocore_ntp_service_span());
HttpDateV.args.epoch = NtpServiceV.value;
HttpDateV.args.out = date;
HttpDateV.args.out_cap = EMBED_SIZEOF(date);
HttpDate.format(http_date_work);
if (HttpDateV.n == 0)
{
    send_text(slot_id, 503, "text/plain", "Time not synced yet");
    return;
}
send_text(slot_id, 200, "text/plain", date);
```

`protocore_http_clock_date()` returns 0 until the clock has a time. Thus the handler can tell "no time
yet" from a real value, and answer `503` until then. The TZ argument is a POSIX TZ string ("UTC0",
"EST5EDT", "CET-1CEST", ...), and thus the formatted time can be local.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_NTP=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/SNTP/SNTP.ino
```

```sh
curl http://<ip>/time   # 503 for the first few seconds, then an RFC 7231 date
```

## Annotated source

The complete sketch ([`SNTP.ino`](SNTP.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SNTP.ino
 * @brief Wall-clock time via SNTP (PROTOCORE_ENABLE_NTP).
 *
 * NtpService.begin starts the ESP-IDF SNTP client; the first sync lands a few seconds later.
 * HttpDate.format renders the NTP epoch as an RFC 9110 IMF-fixdate (empty until synced).
 * GET /time returns it.
 *
 * NOTE: this service is compiled into the library only when PROTOCORE_ENABLE_NTP
 * is set for the whole build (a .ino #define does not reach the separately
 * compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_NTP=1 -DPROTOCORE_ENABLE_UDP=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Flash, open Serial @ 115200 for the IP, then GET http://<ip>/time.
 */

#define PROTOCORE_ENABLE_NTP 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/ntp_service/ntp_service.h"
#include "shared/http_date/http_date.h"

static embed_u8 http_date_work[16]; // the borrow an entry takes; HttpDate never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


void handle_time(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    char date[PROTOCORE_HTTP_DATE_MAX];
    NtpService.epoch(protocore_ntp_service_span());
    HttpDateV.args.epoch = NtpServiceV.value;
    HttpDateV.args.out = date;
    HttpDateV.args.out_cap = EMBED_SIZEOF(date);
    HttpDate.format(http_date_work);
    if (HttpDateV.n == 0)
    {
        send_text(slot_id, 503, "text/plain", "Time not synced yet");
        return;
    }
    send_text(slot_id, 200, "text/plain", date);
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

    on_http("/time", HTTP_GET, handle_time);
    begin_http(80, EMBED_NULL);

    NtpServiceV.begin_args.tz = "UTC0"; // POSIX TZ string; set your zone for local time
    NtpServiceV.begin_args.server1 = EMBED_NULL;
    NtpServiceV.begin_args.server2 = EMBED_NULL;
    NtpService.begin(protocore_ntp_service_span());
}

void loop()
{
    handle();
}
```
