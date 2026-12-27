# mDNS - advertise the device over mDNS / DNS-SD

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_MDNS`

## What this example teaches

mDNS (multicast DNS) and DNS-SD let a client find a device on the LAN by name and by service, with no
central DNS server. `protocore_mdns_begin(hostname, port)` takes `<hostname>.local`, and announces an
`_http._tcp` service. Thus a browser or a DNS-SD tool finds the board, and nobody needs to know its IP.

**One call to take a name and announce HTTP:**

```cpp
begin_http(80, EMBED_NULL);
MdnsServiceV.begin_args.hostname = HOSTNAME;
MdnsServiceV.begin_args.http_port = 80;
MdnsService.begin(protocore_mdns_service_span());
if (MdnsServiceV.ok)
{
    MdnsServiceV.txt_args.key = "path"; // TXT records that DNS-SD browsers show
    MdnsServiceV.txt_args.value = "/";
    MdnsService.txt(protocore_mdns_service_span());
    MdnsServiceV.add_service_args.service_type = "_https"; // announce a second service
    MdnsServiceV.add_service_args.proto = "_tcp";
    MdnsServiceV.add_service_args.port = 443;
    MdnsService.add_service(protocore_mdns_service_span());
}
```

`MdnsService.txt()` adds `Bonjour` TXT key/value pairs to the primary service.
`protocore_mdns_add_service()` announces more services (here HTTPS on 443). After the flash, you can get to
the board at `http://pc-demo.local/`, and see it in each DNS-SD browser (`dns-sd -B _http._tcp`, Avahi,
`Bonjour`).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_MDNS=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/mDNS/mDNS.ino
```

```sh
ping pc-demo.local
curl http://pc-demo.local/
dns-sd -B _http._tcp           # macOS / DNS-SD: discover the advertised service
```

## Annotated source

The complete sketch ([`mDNS.ino`](mDNS.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mDNS.ino
 * @brief Advertise the device over mDNS / DNS-SD (PROTOCORE_ENABLE_MDNS).
 *
 * protocore_mdns_begin(hostname, port) makes the device reachable at
 * `<hostname>.local` and advertises an `_http._tcp` service. Thus clients on the
 * LAN can find it without knowing its IP.
 *
 * NOTE: this service is compiled into the library only when PROTOCORE_ENABLE_MDNS
 * is set for the whole build (a .ino #define does not reach the separately
 * compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_MDNS=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Flash, then browse to http://pc-demo.local/.
 */

#define PROTOCORE_ENABLE_MDNS 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/mdns_service/mdns_service.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";
static const char *HOSTNAME = "pc-demo";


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

    on_http("/", HTTP_GET,
              [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/plain", "hello via mDNS"); });
    begin_http(80, EMBED_NULL);

    MdnsServiceV.begin_args.hostname = HOSTNAME;
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    if (MdnsServiceV.ok)
    {
        // Bonjour TXT records (shown by DNS-SD browsers) + advertise HTTPS too.
        MdnsServiceV.txt_args.key = "path";
        MdnsServiceV.txt_args.value = "/";
        MdnsService.txt(protocore_mdns_service_span());
        MdnsServiceV.txt_args.key = "fw";
        MdnsServiceV.txt_args.value = "1.0";
        MdnsService.txt(protocore_mdns_service_span());
        MdnsServiceV.add_service_args.service_type = "_https";
        MdnsServiceV.add_service_args.proto = "_tcp";
        MdnsServiceV.add_service_args.port = 443;
        MdnsService.add_service(protocore_mdns_service_span());
        Serial.printf("mDNS: http://%s.local/\n", HOSTNAME);
    }
}

void loop()
{
    handle();
}
```
