# DnsResolver - DNS resolution with answer verification

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_DNS_RESOLVER`

## What this example teaches

To resolve a host name is easy. To trust the answer is the difficult part. This resolves a name to an IPv4
address, and then _verifies_ the result. It rejects each suspicious answer (`0.0.0.0`, loopback, broadcast,
multicast), which is a classic sign of DNS rebinding or a false answer. `GET /resolve?host=dns.google` returns the IP
and whether it passed verification.

**Resolve, then verify:**

```cpp
ResolverV.query.host = host;
Resolver.resolve(protocore_dns_resolver_span());  // ResolverV.state: READY, BUSY or FAILED
// ...
ResolverV.addr.ip = ResolverV.u32;
Resolver.verify(protocore_dns_resolver_span());   // ResolverV.ok is false for 0.0.0.0 / loopback / broadcast / multicast
```

`Resolver.resolve()` does the lookup; `Resolver.verify()` is the safety filter you
apply before you connect anywhere with the result.

**The lookup never blocks.** The first call for a name sends the question, and the state is BUSY until the answer
comes. Call it again with the same name to read the result. Thus a slow DNS server cannot stop the requests. The stack
holds each address for the TTL of its record.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/DnsResolver/DnsResolver.ino
```

```sh
curl "http://<ip>/resolve?host=dns.google"   # {"ip":"8.8.8.8","verified":true}
```

## Annotated source

The complete sketch ([`DnsResolver.ino`](DnsResolver.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file DnsResolver.ino
 * @brief DNS resolver with answer verification (PROTOCORE_ENABLE_DNS_RESOLVER).
 *
 * Resolves a hostname to an IPv4 address and rejects suspicious answers (0.0.0.0,
 * loopback, broadcast, multicast - DNS-rebinding / spoof indicators).
 *   GET /resolve?host=dns.google -> {"ip":"8.8.8.8","verified":true}
 *
 * The resolve never blocks. The first request for a name sends the question and answers 503, and a later request
 * gets the address. The stack holds each address for the TTL of its record.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_DNS_RESOLVER=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_DNS_RESOLVER 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/dns/dns_resolver/dns_resolver.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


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

    on_http("/resolve", HTTP_GET, [](embed_u8 id, HttpReq *req) {
        const char *host = HttpParser.get_query(protocore_http_parser_span(), req, "host");
        if (!host)
        {
            send_text(id, 400, "application/json", "{\"error\":\"missing host\"}");
            return;
        }
        // The resolver is polled: the first call sends the query, a later one finds the answer.
        ResolverV.query.host = host;
        Resolver.resolve(protocore_dns_resolver_span());
        if (ResolverV.state == PROTOCORE_DNS_BUSY)
        {
            send_text(id, 503, "application/json", "{\"error\":\"resolving, retry\"}");
            return;
        }
        if (ResolverV.state != PROTOCORE_DNS_READY)
        {
            send_text(id, 502, "application/json", "{\"error\":\"resolve failed\"}");
            return;
        }
        ResolverV.addr.ip = ResolverV.u32; // octet n of the answer is ResolverV.ip[n]
        Resolver.verify(protocore_dns_resolver_span());
        const bool verified = ResolverV.ok;
        char b[80];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"ip\":\"") - 1u), "{\"ip\":\""}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"verified\":") - 1u), "\",\"verified\":"}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(ResolverV.ip[0])), MMGR_VU64((embed_u64)(ResolverV.ip[1])), MMGR_VU64((embed_u64)(ResolverV.ip[2])), MMGR_VU64((embed_u64)(ResolverV.ip[3])), MMGR_VSTR((const char *)(verified ? "true" : "false"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 5u); }());
        send_text(id, 200, "application/json", b);
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
