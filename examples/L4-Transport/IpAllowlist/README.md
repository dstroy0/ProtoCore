# IpAllowlist - a source-IP accept-time firewall

**Layer:** L4 Transport · **Build flags:** `PROTOCORE_ENABLE_IP_ALLOWLIST`

## What this example teaches

This drops each TCP connection whose source address is outside a set of CIDR rules. It is a coarse first
firewall in front of _each_ listener (HTTP, WS, TLS, ...). The server checks it at accept time, before it
reads a byte. The rules are in a fixed BSS table, and thus there is no heap cost.

**Add rules.** The throttle features have only a flag, but the allowlist has a small API. Add CIDR rules as
text with `Tcp.listener->ip_allow_add_cidr("network/prefix")`. It accepts IPv4 and IPv6. A bare address
(no `/prefix`) is a rule for a single host (`/32` for v4, `/128` for v6):

```cpp
Tcp.listener->ip_allow_add_cidr("192.168.1.0/24"); // the local /24
Tcp.listener->ip_allow_add_cidr("10.0.0.5");       // one trusted host (-> /32)
Tcp.listener->ip_allow_add_cidr("2001:db8::/32");  // an IPv6 prefix
```

The match is a prefix compare of the full address in each family. Thus the code tests a v4 peer only
against the v4 rules, and a v6 peer only against the v6 rules. No hash loses data, and no
address conversion that a peer could use against it.

**It fails open until you add a rule.** An _empty_ allowlist allows all addresses. Thus when you turn the
feature on before you add rules, the device does not lock you out. Add at least one
rule to actually restrict access.

**Know its limits.** This filters by source IP, and an attacker can give a false source IP. Thus treat it
as a coarse first layer, and use it with the [accept throttle](../AcceptThrottle) and real authentication. It is excellent
for "only my LAN may even open a socket."

The `listener.h` include is what brings in `Tcp.listener->ip_allow_add_cidr`.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_IP_ALLOWLIST=1" \
  --lib="." examples/L4-Transport/IpAllowlist/IpAllowlist.ino
```

Connect from an address inside `192.168.1.0/24` (allowed) and from one outside it
(connection dropped at accept).

## Annotated source

The complete sketch ([`IpAllowlist.ino`](IpAllowlist.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file IpAllowlist.ino
 * @brief Restrict who may connect with a source-IP allowlist (PROTOCORE_ENABLE_IP_ALLOWLIST).
 *
 * The accept callback drops any TCP connection whose source address falls
 * outside the configured CIDR rules - a coarse first-line firewall in front of
 * every listener (HTTP, WS, etc.). An empty allowlist allows everything. Thus add
 * at least one rule. Rules live in a fixed BSS table (no heap).
 *
 * NOTE: enable the feature for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_IP_ALLOWLIST=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Here only the 192.168.1.0/24 LAN, a single host 10.0.0.5, and an IPv6 prefix
 * may connect; a spoofed source can still pass. Thus pair it with the accept throttles.
 * Rules are written as CIDR text (IPv4 or IPv6), matched against the peer's full
 * address per family - a v4 rule never admits a v6 peer and vice versa.
 */

#define PROTOCORE_ENABLE_IP_ALLOWLIST 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/tcp/tcp.h" // Tcp.listener->ip_allow_add_cidr

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    // Only these sources may connect; everything else is dropped at accept time.
    TcpListenerV.gate.cidr = "192.168.1.0/24";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span()); // local /24
    TcpListenerV.gate.cidr = "10.0.0.5";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());       // one trusted host (bare address -> /32)
    TcpListenerV.gate.cidr = "2001:db8::/32";
    TcpListener.ip_allow_add_cidr(protocore_tcp_listener_span());  // an IPv6 prefix

    on_http("/", HTTP_GET,
              [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "hello from an allowed address"); });
    begin_http(80, NULL);
}

void loop()
{
    handle();
}
```
